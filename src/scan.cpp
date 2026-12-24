#include "text_format.hpp"
#include "base_relocations.hpp"
#include "diffzilla/scan.hpp"
#include "code_fields.hpp"
#include "project_read_access.hpp"

#include "diffzilla/allocation.hpp"
#include "diffzilla/reference.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "x86_decoder.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <deque>
#include <new>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla {
namespace {

constexpr std::size_t note_limit = 64;

[[noreturn]] void refuse(const std::string& message)
{
    throw ValidationError("Cannot scan for references: " + message);
}

using detail::hex;

// Rows are pooled by family when the project is written, so any existing
// document of that family can carry the new records.
std::size_t document(Project& project, std::string_view prefix, std::string path,
                     std::vector<std::string> header)
{
    for (std::size_t index = 0; index < project.extra_tables.size(); ++index) {
        if (project.extra_tables[index].path.starts_with(prefix)) return index;
    }
    project.extra_tables.push_back({std::move(path), std::move(header), {}});
    return project.extra_tables.size() - 1;
}

// Every identity the project already holds, extended as new ones are minted.
struct IdPool {
    std::unordered_set<std::string_view> ids;
    std::deque<std::string> minted;
    std::string image_sha;

    explicit IdPool(const Project& project, const NativeTaskControl* control) : image_sha(project.image.sha256)
    {
        ids.insert(project.id);
        ids.insert(project.image.id);
        for (const auto& record : project.sections) { detail::task_checkpoint(control); ids.insert(record.id); }
        for (const auto& record : project.modules) { detail::task_checkpoint(control); ids.insert(record.id); }
        for (const auto& record : project.contributions) { detail::task_checkpoint(control); ids.insert(record.id); }
        for (const auto& record : project.symbols) { detail::task_checkpoint(control); ids.insert(record.id); }
        for (const auto& record : project.references) { detail::task_checkpoint(control); ids.insert(record.id); }
        for (const auto& record : project.types) { detail::task_checkpoint(control); ids.insert(record.id); }
        for (const auto& table : project.extra_tables) {
            for (const auto& row : table.rows) { detail::task_checkpoint(control); if (!row.empty()) ids.insert(row[0]); }
        }
    }

    // Keeps an identity the caller mints itself out of later derivations.
    void reserve(const StableId& id)
    {
        minted.push_back(id);
        ids.insert(minted.back());
    }

    StableId fresh(std::string_view kind, std::string_view key)
    {
        auto candidate = derived_id(image_sha, kind, key);
        for (unsigned attempt = 2; ids.contains(candidate); ++attempt) {
            candidate = derived_id(image_sha, kind, std::string(key) + "#" + std::to_string(attempt));
        }
        minted.push_back(candidate);
        ids.insert(minted.back());
        return candidate;
    }
};

struct Candidate {
    std::uint32_t source = 0;
    RelocationKind kind = RelocationKind::Dir32;
    std::uint32_t observed = 0;
    std::size_t owner = 0;
    std::string detail;
    bool absolute = false;
};

struct Analyzer {
    Project& draft;
    const PeImage& image;
    const ScanScope& scope;
    const NativeTaskControl* control;
    ProjectReadView model;
    ReferenceBinder binder;
    std::shared_ptr<const detail::CodeMetadataIndex> analysis_metadata;
    ZydisDecoder decoder{};
    ScanSummary summary;
    std::vector<const Contribution*> owners;
    std::vector<Candidate> candidates;
    const Contribution* owner = nullptr;
    std::size_t owner_index = 0;
    std::uint32_t first = 0;
    std::uint64_t limit = 0;
    std::size_t unmapped_here = 0;
    std::unordered_set<std::string_view> unfinished;
    // Mapped function starts inside each scanned code allocation, ascending.
    std::unordered_map<std::string_view, std::vector<std::uint32_t>> function_starts;
    const std::vector<std::uint32_t>* starts = nullptr;

    Analyzer(Project& project, const PeImage& bytes, const ScanScope& selected, const NativeTaskControl* task)
        : draft(project), image(bytes), scope(selected), control(task),
          model(detail::ProjectReadAccess::borrow(project)), binder(model)
    {
        decoder = detail::code_decoder();
    }

    void note(const std::string& text)
    {
        if (summary.notes.size() < note_limit) summary.notes.push_back(text);
        else if (summary.notes.size() == note_limit) summary.notes.push_back("further notes omitted");
    }

    bool in_range(std::uint64_t address) const
    {
        if (!scope.begin) return true;
        return address >= scope.begin->value && address + 4 <= scope.end;
    }

    std::optional<std::uint32_t> as_rva(std::uint64_t va) const
    {
        if (va < draft.image.image_base || va - draft.image.image_base >= draft.image.image_size) return {};
        return static_cast<std::uint32_t>(va - draft.image.image_base);
    }

    std::string place(const Contribution& allocation) const
    {
        const auto module = std::ranges::find(draft.modules, allocation.module_id, &Module::id);
        return "allocation " + allocation.id + (module == draft.modules.end() ? "" : " of " + module->name) + " at RVA "
            + hex(allocation.rva.value) + ".." + hex(std::uint64_t{allocation.rva.value} + allocation.size);
    }

    std::size_t available(std::uint32_t address, std::size_t want) const
    {
        while (want != 0 && !image.file_offset(Rva{address}, want)) --want;
        return want;
    }

    std::optional<std::uint32_t> word(std::uint32_t address) const
    {
        if (available(address, 4) != 4) return {};
        const auto bytes = image.read(Rva{address}, 4);
        std::uint32_t value = 0;
        for (unsigned index = 0; index < 4; ++index) {
            value |= static_cast<std::uint32_t>(std::to_integer<unsigned>(bytes[index])) << (index * 8);
        }
        return value;
    }

    void propose(RelocationKind kind, std::uint64_t source, std::uint32_t observed, const std::string& detail, bool absolute = false)
    {
        if (source < first || source + 4 > limit || !in_range(source)) return;
        candidates.push_back({static_cast<std::uint32_t>(source), kind, observed, owner_index,
                              "scan " + std::string(analyzer_version) + ": " + detail
                                  + "; observed " + hex(observed), absolute});
    }

    void scan_code()
    {
        if (!analysis_metadata) analysis_metadata = std::make_shared<detail::CodeMetadataIndex>(model, control);
        detail::CodeFieldRequest request;
        request.begin = first;
        request.end = limit;
        request.fields_begin = first;
        request.fields_end = limit;
        if (scope.begin) {
            request.fields_begin = std::max<std::uint64_t>(first, scope.begin->value);
            request.fields_end = std::min(limit, scope.end);
        }
        request.label = owner->id;
        if (starts) request.starts = *starts;
        for (const auto root : analysis_metadata->function_roots(owner->id)) {
            detail::task_checkpoint(control); request.roots.push_back(root);
        }
        if (toolchain_profile(draft.toolchain).except_list) request.seh = draft.toolchain;
        request.instructions_before = summary.instructions;
        // Only the notes the report can still show are kept; note() drops the rest.
        request.note_room = summary.notes.size() <= note_limit ? note_limit + 1 - summary.notes.size() : 0;
        auto found = detail::propose_code_fields(model, image, request, binder, analysis_metadata, control);
        if (found.limited) {
            const auto where = place(*owner);
            if (!scope.leave_out) refuse("The analysis of " + where + " reached a limit. An unfinished scan cannot withdraw saved candidates");
            summary.left_out.push_back(where + " was not scanned: the analysis of its code reached a limit");
            unfinished.insert(owner->id);
            return;
        }
        summary.instructions += found.instructions;
        unmapped_here += found.unmapped;
        // No exact reserve here: once per allocation, it would move every earlier candidate each time.
        const auto prefix = "scan " + std::string(analyzer_version) + ": ";
        for (auto& field : found.fields) {
            field.detail.insert(0, prefix);
            field.detail += "; observed " + hex(field.observed);
            candidates.push_back({field.source, field.kind, field.observed, owner_index, std::move(field.detail),
                                  field.absolute});
        }
        for (const auto& text : found.notes) note(text);
    }

    void run()
    {
        for (const auto* code : owners)
            if (code->kind == SectionKind::Code) function_starts.try_emplace(code->id);
        for (const auto& symbol : draft.symbols) {
            detail::task_checkpoint(control);
            if (symbol.kind != SymbolKind::Function || !symbol.rva) continue;
            if (const auto at = function_starts.find(symbol.contribution_id); at != function_starts.end())
                at->second.push_back(symbol.rva->value);
        }
        for (auto& [id, values] : function_starts) {
            (void)id;
            std::ranges::sort(values);
            values.erase(std::ranges::unique(values).begin(), values.end());
        }
        for (owner_index = 0; owner_index < owners.size(); ++owner_index) {
            detail::task_progress(control, "scan-contributions", owner_index, owners.size());
            owner = owners[owner_index];
            first = owner->rva.value;
            limit = std::uint64_t{first} + owner->size;
            unmapped_here = 0;
            const auto known = function_starts.find(owner->id);
            starts = known == function_starts.end() ? nullptr : &known->second;
            if (owner->kind == SectionKind::Bss) continue;
            ++summary.contributions;
            if (owner->kind == SectionKind::Code) scan_code();
            summary.unmapped += unmapped_here;
            if (unmapped_here != 0) {
                note(std::to_string(unmapped_here) + " values in " + owner->id
                     + " point inside the image where no allocation owns the bytes");
            }
        }
        detail::task_progress(control, "scan-contributions", owners.size(), owners.size());
        std::ranges::sort(candidates, [](const Candidate& a, const Candidate& b) { return a.source < b.source; });
        const auto repeated = std::ranges::unique(candidates,
            [](const Candidate& a, const Candidate& b) { return a.source == b.source; });
        candidates.erase(repeated.begin(), repeated.end());
    }
};

std::uint64_t source_records(const std::vector<std::string>& row)
{
    return row.size() > 3 ? std::strtoull(row[3].c_str(), nullptr, 10) : 0;
}

} // namespace

std::vector<detail::DataPointerHint> detail::data_pointer_hints(const ProjectReadView& model,
    const PeImage& image, Rva begin, std::uint64_t end, const NativeTaskControl* control)
{
    return data_pointer_hints_for_module(model, image, begin, end, {}, nullptr, control);
}
std::vector<detail::DataPointerHint> detail::data_pointer_hints_for_module(const ProjectReadView& model,
    const PeImage& image, Rva begin, std::uint64_t end, std::string_view module_id,
    DataPointerHintsWork* work, const NativeTaskControl* control)
{
    if (work) *work = {};
    if (model.image().sha256 != image.sha256() || model.image().image_base != image.image_base()
        || model.image().image_size != image.image_size()) refuse("the executable does not match this project");
    const ReferenceBinder binder(model);
    RelocationSources sources;
    for (const auto& reference : model.references()) {
        detail::task_checkpoint(control); if (work) ++work->references_examined;
        sources.add(reference.source);
    }
    sources.seal();
    std::vector<DataPointerHint> result;
    for (const auto& allocation : model.contributions()) {
        detail::task_checkpoint(control);
        if (!module_id.empty() && allocation.module_id != module_id) continue;
        possible_pointers(image, sources, allocation, begin.value, end, [&](Rva source, Rva destination) {
            const auto binding = binder.bind(destination);
            result.push_back({source, destination, binding ? binding->target_id : StableId{},
                binding ? binding->addend : 0, allocation.id});
        }, work ? &work->words_examined : nullptr, control);
    }
    return result;
}

std::string scan_report(const ScanSummary& summary)
{
    std::ostringstream out;
    out << "Scanned " << summary.contributions << " allocations and " << summary.instructions
        << " instructions: " << summary.added << " new relocations (" << summary.unbound << " without a target), "
        << summary.unchanged << " unchanged, " << summary.updated << " updated, "
        << summary.withdrawn << " withdrawn, " << summary.differing << " differing, "
        << summary.unproposed << " unproposed, " << summary.skipped << " skipped, "
        << summary.unmapped << " unmapped values";
    if (!out) throw std::bad_alloc{};
    return out.str();
}

ScanSummary scan_references(Project& draft, const PeImage& image, const ScanScope& scope,
                            const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (draft.image.sha256 != image.sha256() || draft.image.image_base != image.image_base()
        || draft.image.image_size != image.image_size()) {
        refuse("the executable does not match this project");
    }
    const unsigned forms = (scope.module_id.empty() ? 0u : 1u) + (scope.contribution_id.empty() ? 0u : 1u)
        + (scope.begin ? 1u : 0u);
    if (forms != 1) refuse("Choose exactly one of a module, an allocation or an address range");
    if (scope.begin && scope.end <= scope.begin->value) refuse("a range needs an end above its start");
    if (!scope.module_id.empty()
        && std::ranges::find(draft.modules, scope.module_id, &Module::id) == draft.modules.end()) {
        refuse("no module has the identity " + scope.module_id);
    }

    Analyzer analyzer(draft, image, scope, control);
    for (const auto& contribution : draft.contributions) {
        detail::task_checkpoint(control);
        if (contribution.size == 0) continue;
        if (!scope.module_id.empty() && contribution.module_id != scope.module_id) continue;
        if (!scope.contribution_id.empty() && contribution.id != scope.contribution_id) continue;
        if (scope.begin && (std::uint64_t{contribution.rva.value} + contribution.size <= scope.begin->value
                            || contribution.rva.value >= scope.end)) continue;
        if (scope.skip.contains(contribution.id)) {
            analyzer.summary.left_out.push_back(analyzer.place(contribution)
                + " was not scanned: its new or changed relocations would put a stored proof out of date");
            continue;
        }
        analyzer.owners.push_back(&contribution);
    }
    if (analyzer.owners.empty()) {
        if (!scope.skip.empty()) return analyzer.summary;
        if (!scope.contribution_id.empty()) refuse("no allocation has the identity " + scope.contribution_id);
        refuse("no allocation covers the requested scope");
    }
    std::ranges::sort(analyzer.owners, [](const Contribution* a, const Contribution* b) {
        if (a->rva.value != b->rva.value) return a->rva.value < b->rva.value;
        return a->id < b->id;
    });
    analyzer.run();
    if (std::ranges::none_of(analyzer.owners, [](const auto* owner) { return owner->kind == SectionKind::Code; }))
        return analyzer.summary;

    // Watcom's linker records addresses, so an operand without a base relocation is most likely a number, such as 5000000.
    if (toolchain_profile(draft.toolchain).names == NameScheme::Watcom)
        if (const auto addresses = detail::recorded_addresses(image); !addresses.empty()) {
            const auto left_out = std::erase_if(analyzer.candidates, [&](const Candidate& candidate) {
                if (candidate.kind != RelocationKind::Dir32 || candidate.absolute || std::ranges::binary_search(addresses, candidate.source))
                    return false;
                analyzer.note("the operand at " + hex(candidate.source) + " looks like an address, but the original has no base relocation for it");
                return true;
            });
            // First, because there can be more notes than the report shows.
            if (left_out)
                analyzer.summary.notes.insert(analyzer.summary.notes.begin(), std::to_string(left_out)
                    + (left_out == 1 ? " operand looks like an address" : " operands look like addresses")
                    + " without a base relocation in the original, and the scan recorded no relocation there");
        }

    std::unordered_set<std::string_view> target_symbols, target_owners;
    for (const auto& symbol : draft.symbols) target_symbols.insert(symbol.id);
    for (const auto& contribution : draft.contributions) target_owners.insert(contribution.id);
    const auto has_target = [&](const ProjectReference& reference) {
        return reference.target_id.starts_with("anchor:")
            ? target_owners.contains(std::string_view(reference.target_id).substr(7)) : target_symbols.contains(reference.target_id);
    };
    std::unordered_set<std::string_view> scanned;
    for (const auto* contribution : analyzer.owners) {
        detail::task_checkpoint(control);
        if (contribution->kind == SectionKind::Code && !analyzer.unfinished.contains(contribution->id)) scanned.insert(contribution->id);
    }
    std::unordered_map<std::uint32_t, std::vector<std::size_t>> existing;
    std::vector<std::uint32_t> fields;
    std::vector<std::pair<std::uint32_t, std::size_t>> scoped_records;
    for (std::size_t index = 0; index < draft.references.size(); ++index) {
        detail::task_checkpoint(control);
        const auto& reference = draft.references[index];
        if (scanned.contains(reference.contribution_id) && analyzer.in_range(reference.source.value))
            scoped_records.emplace_back(reference.source.value, index);
        // Physical fields are shared across scopes. Foreign, imported and
        // ownerless records block duplicate proposals without becoming scanner-owned.
        existing[reference.source.value].push_back(index);
        fields.push_back(reference.source.value);
    }
    std::ranges::sort(fields);

    // A scan that proposes nothing writes nothing, so its tables appear with
    // the first candidate rather than with the first run.
    const auto source_id = derived_id(draft.image.sha256, "source", "scan");
    IdPool pool(draft, control);
    pool.reserve(source_id);
    std::optional<std::size_t> sources_table, evidence_table, source_row;
    std::uint64_t records = 0;
    for (std::size_t table = 0; table < draft.extra_tables.size() && !source_row; ++table) {
        if (draft.extra_tables[table].path != "sources.csv") continue;
        const auto& rows = draft.extra_tables[table].rows;
        for (std::size_t index = 0; index < rows.size(); ++index) {
            detail::task_checkpoint(control);
            if (rows[index].empty() || rows[index][0] != source_id) continue;
            sources_table = table; source_row = index; records = source_records(rows[index]);
            break;
        }
    }
    // Create module stores the relocations of the original too, and leaves out the target where it finds no symbol.
    std::unordered_set<std::string_view> create_sources;
    for (const auto& table : draft.extra_tables) {
        if (table.path != "sources.csv") continue;
        for (const auto& row : table.rows)
            if (row.size() > 1 && row[1] == "Create module" && row[0].starts_with("create-source-")) create_sources.insert(row[0]);
    }
    std::unordered_map<std::string_view, std::string_view> allocation_modules, static_modules;
    if (!create_sources.empty()) {
        for (const auto& allocation : draft.contributions) allocation_modules.emplace(allocation.id, allocation.module_id);
        for (const auto& symbol : draft.symbols)
            if (const auto owner = allocation_modules.find(symbol.contribution_id); symbol.binding == SymbolBinding::Local && owner != allocation_modules.end())
                static_modules.emplace(symbol.id, owner->second);
    }
    const auto created = [&](std::string_view provenance) { return create_sources.contains(provenance.substr(0, provenance.find(':'))); };
    const auto from_create_module = [&](const ProjectReference& reference) { return created(reference.provenance); };
    const auto open_tables = [&] {
        if (!source_row) {
            sources_table = document(draft, "sources.csv", "sources.csv", {"id", "label", "sha256", "records"});
            auto& rows = draft.extra_tables[*sources_table].rows;
            rows.push_back({source_id, draft.image.name + "#scan", draft.image.sha256, "0"});
            source_row = rows.size() - 1;
        }
        if (!evidence_table) {
            evidence_table = document(draft, "evidence/", "evidence/idrange-00000000-100000000.csv",
                                      {"id", "kind", "entity", "source", "record", "detail"});
        }
    };

    StableId absolute_symbol;
    bool absolute_conflict = false;
    for (const auto& symbol : draft.symbols) if (symbol.name == "__except_list") {
        if (!absolute_symbol.empty() || !symbol.absolute_value || *symbol.absolute_value != 0 || symbol.rva
            || !symbol.contribution_id.empty() || symbol.size || symbol.kind != SymbolKind::Data || symbol.binding != SymbolBinding::External)
            absolute_conflict = true;
        absolute_symbol = symbol.id;
    }
    std::unordered_map<std::uint64_t, const Contribution*> constant_ends;
    if (toolchain_profile(draft.toolchain).names == NameScheme::Watcom)
        for (const auto& contribution : draft.contributions)
            if (contribution.kind != SectionKind::Code && contribution.kind != SectionKind::Bss)
                constant_ends.emplace(std::uint64_t{contribution.rva.value} + contribution.size, &contribution);
    std::optional<ProjectSymbol> proposed_absolute;
    const auto binding_for = [&](const Candidate& candidate) -> std::optional<ReferenceBinding> {
        if (!candidate.absolute) {
            auto binding = analyzer.binder.bind(Rva{candidate.observed});
            if (!binding) return binding;
            // Behind a range of Watcom's constants, the next constant can still be without an allocation. The module of the range can
            // mean its end, for example in a loop over an array. No other module knows the range.
            const auto end = constant_ends.find(candidate.observed);
            if (end == constant_ends.end() || binding->target_id != "anchor:" + end->second->id) return binding;
            if (end->second->module_id != analyzer.owners[candidate.owner]->module_id) return {};
            // Create module ends a range where the module's next constant differs from your object. Zeros only fill the section.
            const Rva behind{candidate.observed};
            if (created(end->second->provenance) && image.file_offset(behind, 1) && image.read(behind, 1)[0] != std::byte{}) return {};
            return binding;
        }
        if (absolute_symbol.empty()) {
            absolute_symbol = pool.fresh("absolute-symbol", "__except_list");
            proposed_absolute.emplace(); proposed_absolute->id = absolute_symbol;
            proposed_absolute->name = "__except_list"; proposed_absolute->absolute_value = 0;
        }
        draft.schema_version = std::max(3u, draft.schema_version);
        draft.required_features["absolute-references"] = 1;
        return ReferenceBinding{absolute_symbol, 0};
    };
    auto& summary = analyzer.summary;
    std::unordered_map<std::string_view, std::vector<std::pair<std::size_t, std::size_t>>> scan_evidence;
    for (std::size_t t = 0; t < draft.extra_tables.size(); ++t) {
        const auto& table = draft.extra_tables[t];
        if (!table.path.starts_with("evidence/")) continue;
        for (std::size_t r = 0; r < table.rows.size(); ++r) {
            detail::task_checkpoint(control);
            const auto& row = table.rows[r];
            if (row.size() == 6 && row[1] == "scan") scan_evidence[row[2]].emplace_back(t, r);
        }
    }
    std::unordered_set<std::size_t> matched;
    std::vector<ProjectReference> added;
    std::size_t reconciled = 0;
    for (const auto& candidate : analyzer.candidates) {
        detail::task_checkpoint(control);
        if (reconciled % 256 == 0)
            detail::task_progress(control, "scan-candidates", reconciled, analyzer.candidates.size());
        ++reconciled;
        const auto found = existing.find(candidate.source);
        if (candidate.absolute && absolute_conflict) {
            if (found != existing.end()) for (const auto index : found->second) matched.insert(index);
            ++summary.skipped;
            analyzer.note("Conflicting __except_list symbol claim prevents an absolute proposal at " + hex(candidate.source));
            continue;
        }
        if (found != existing.end()) {
            for (const auto index : found->second) { detail::task_checkpoint(control); matched.insert(index); }
            if (found->second.size() != 1) {
                ++summary.skipped;
                analyzer.note("multiple saved references occupy the proposed field at " + hex(candidate.source)
                              + "; all existing identities and decisions were preserved");
                continue;
            }
            auto& reference = draft.references[found->second.front()];
            const bool same_field = reference.kind == candidate.kind && (candidate.absolute
                ? reference.observed_absolute_value && *reference.observed_absolute_value == candidate.observed && !reference.observed_target
                : reference.observed_target && reference.observed_target->value == candidate.observed && !reference.observed_absolute_value);
            // Only targetless relocations of the scanner and of Create module can be revisited.
            // A bound relocation records knowledge, including an explicit target change.
            if (!scanned.contains(reference.contribution_id) || !analyzer.in_range(reference.source.value)
                || reference.state != ReferenceState::Accepted || has_target(reference)
                || !(reference.provenance.starts_with(source_id + ":") || (same_field && from_create_module(reference)))) {
                if (same_field) { ++summary.unchanged; continue; }
                ++summary.differing;
                analyzer.note("the saved reference " + reference.id + " at " + hex(candidate.source)
                              + " differs from what the analyzer now proposes");
                continue;
            }
            auto binding = binding_for(candidate);
            // Create module stored no target for an address behind the start of another module's static.
            if (binding && binding->addend != 0 && from_create_module(reference)) {
                const auto target = static_modules.find(binding->target_id);
                if (target != static_modules.end() && target->second != allocation_modules.at(reference.contribution_id)) binding.reset();
            }
            if (same_field && reference.target_id == (binding ? binding->target_id : StableId{})
                && reference.addend == (binding ? binding->addend : 0)) { ++summary.unchanged; continue; }
            reference.kind = candidate.kind;
            reference.observed_target = candidate.absolute ? std::nullopt : std::optional<Rva>{Rva{candidate.observed}};
            reference.observed_absolute_value = candidate.absolute ? std::optional<std::uint32_t>{candidate.observed} : std::nullopt;
            reference.target_id = binding ? binding->target_id : StableId{};
            reference.addend = binding ? binding->addend : 0;
            if (!binding) ++summary.unbound;
            if (const auto evidence = scan_evidence.find(reference.id); evidence != scan_evidence.end())
                for (const auto& [t, r] : evidence->second) draft.extra_tables[t].rows[r][5] = candidate.detail;
            ++summary.updated;
            summary.changed.insert(reference.contribution_id);
            continue;
        }
        const auto overlap = std::lower_bound(fields.begin(), fields.end(),
                                              candidate.source > 3 ? candidate.source - 3 : 0);
        if (overlap != fields.end() && *overlap < std::uint64_t{candidate.source} + 4) {
            ++summary.skipped;
            // The saved field is what the analyzer reached, so it is not also a miss.
            for (const auto index : existing.at(*overlap)) { detail::task_checkpoint(control); matched.insert(index); }
            analyzer.note("a proposal at " + hex(candidate.source) + " overlaps the saved field at "
                          + hex(*overlap));
            continue;
        }
        const auto binding = binding_for(candidate);
        ProjectReference reference;
        reference.id = pool.fresh("reference", hex(candidate.source));
        reference.contribution_id = analyzer.owners[candidate.owner]->id;
        reference.source = Rva{candidate.source};
        reference.kind = candidate.kind;
        reference.observed_target = candidate.absolute ? std::nullopt : std::optional<Rva>{Rva{candidate.observed}};
        reference.observed_absolute_value = candidate.absolute ? std::optional<std::uint32_t>{candidate.observed} : std::nullopt;
        reference.state = ReferenceState::Accepted;
        if (binding) { reference.target_id = binding->target_id; reference.addend = binding->addend; }
        else ++summary.unbound;
        open_tables();
        ++records;
        reference.provenance = source_id + ":" + std::to_string(records);
        draft.extra_tables[*evidence_table].rows.push_back(
            {pool.fresh("evidence-scan", hex(candidate.source)), "scan", reference.id,
             source_id, std::to_string(records), candidate.detail});
        summary.changed.insert(reference.contribution_id);
        summary.added_in.insert(reference.contribution_id);
        added.push_back(std::move(reference));
        ++summary.added;
    }

    detail::task_progress(control, "scan-candidates", reconciled, analyzer.candidates.size());
    // Collision blockers may share a source; withdrawal must still visit every
    // scoped record rather than just the representative in the physical index.
    std::ranges::sort(scoped_records);
    std::vector<StableId> withdrawn;
    for (const auto& [source, index] : scoped_records) {
        detail::task_checkpoint(control);
        if (matched.contains(index)) continue;
        const auto& reference = draft.references[index];
        if (!scanned.contains(reference.contribution_id) || !analyzer.in_range(reference.source.value)) continue;
        if (reference.state == ReferenceState::Rejected) continue;
        if (reference.state == ReferenceState::Accepted && !has_target(reference) && reference.provenance.starts_with(source_id + ":")) {
            withdrawn.push_back(reference.id);
            summary.changed.insert(reference.contribution_id);
            continue;
        }
        ++summary.unproposed;
        analyzer.note("the saved reference " + reference.id + " at " + hex(source)
                      + " is one the analyzer does not propose");
    }
    const std::unordered_set<std::string_view> removed(withdrawn.begin(), withdrawn.end());
    for (auto& table : draft.extra_tables) {
        if (!table.path.starts_with("evidence/")) continue;
        std::erase_if(table.rows, [&](const auto& row) {
            detail::task_checkpoint(control);
            return row.size() == 6 && row[1] == "scan" && removed.contains(row[2]);
        });
    }
    for (auto& table : draft.extra_tables) {
        const auto column = table.path.starts_with("evidence/") ? 2u
            : table.path.starts_with("aliases/") ? 1u : static_cast<unsigned>(table.header.size());
        for (auto& row : table.rows) {
            detail::task_checkpoint(control);
            if (column < row.size() && removed.contains(row[column])) row[column].clear();
        }
    }
    std::erase_if(draft.diagnostics, [&](const auto& diagnostic) { return removed.contains(diagnostic.entity_id); });
    std::erase_if(draft.references, [&](const auto& reference) {
        detail::task_checkpoint(control);
        return removed.contains(reference.id);
    });
    summary.withdrawn = removed.size();
    detail::task_progress(control, "scan-withdrawals", summary.withdrawn, withdrawn.size());
    if (proposed_absolute) draft.symbols.push_back(std::move(*proposed_absolute));
    draft.references.insert(draft.references.end(), added.begin(), added.end());
    if (source_row) draft.extra_tables[*sources_table].rows[*source_row][3] = std::to_string(records);
    detail::task_checkpoint(control);
    return summary;
}

} // namespace diffzilla
