#include "native_coverage.hpp"
#include "compiler_fill.hpp"
#include "symbol_lead.hpp"
#include "code_analysis.hpp"
#include "code_metadata.hpp"
#include "diffzilla/pe_imports.hpp"
#include "diffzilla/pe_resources.hpp"
#include "text_format.hpp"

#include <algorithm>
#include <bit>
#include <map>
#include <set>
#include <tuple>

namespace diffzilla
{
NativeFill classify_native_fill(const PeImage& image, const ImageSection& section,
                                std::uint64_t start, std::uint64_t end, std::string_view toolchain)
{
    const auto stored = std::min(section.raw_size, section.virtual_size);
    if (start >= end || start < section.rva || end > std::uint64_t{section.rva} + stored ||
        end - start >= (std::uint64_t{1} << std::countr_zero(end)))
        return NativeFill::None;

    auto bytes = image.bytes().subspan(section.raw_offset + start - section.rva, end - start);
    if (bytes.front() == std::byte{0} && (section.characteristics & 0x80) == 0)
        return std::ranges::all_of(bytes, [](auto b) { return b == std::byte{0}; }) ? NativeFill::Zero : NativeFill::None;
    // Code and trap fill come from code alignment. Data sections only pad with zeros.
    if ((section.characteristics & 0x20000020u) == 0)
        return NativeFill::None;
    if (detail::compiler_fill(bytes, start, toolchain_profile(toolchain), true)) return NativeFill::CodeAlignment;
    if (bytes.front() == std::byte{0xcc})
        return std::ranges::all_of(bytes, [](auto b) { return b == std::byte{0xcc}; }) ? NativeFill::Trap : NativeFill::None;

    using namespace std::literals;
    static constexpr std::array forms{"\x90"sv, "\x8b\xff"sv, "\x8b\xc0"sv, "\x8d\x49\x00"sv,
                                     "\x8d\x64\x24\x00"sv, "\x8d\x9b\x00\x00\x00\x00"sv,
                                     "\x8d\xa4\x24\x00\x00\x00\x00"sv};
    while (!bytes.empty()) {
        const auto form = std::ranges::find_if(forms, [&](std::string_view candidate) {
            const auto pattern = std::as_bytes(std::span(candidate));
            return bytes.size() >= pattern.size() && std::ranges::equal(bytes.first(pattern.size()), pattern);
        });
        if (form == forms.end())
            return NativeFill::None;
        bytes = bytes.subspan(form->size());
    }
    return NativeFill::CodeAlignment;
}

namespace
{
using Class = NativeCoverageClass;
using Grades = std::array<unsigned, 2>;
constexpr Grades ungraded{2, 2};
struct NativeSpan {
    std::uint64_t start, end;
    Class kind;
    StableId id;
    const ProjectSymbol* symbol = nullptr;
    bool view = false;
    bool record = false;
    Grades grades = ungraded;
};

void add_claim(std::vector<NativeSpan>& claims, std::uint64_t start, std::uint64_t size, Class kind,
               std::string_view id, const ProjectSymbol* symbol = nullptr, bool record = false)
{
    if (size) claims.push_back({start, start + size, kind, std::string(id), symbol, symbol != nullptr, record});
}

void add_import_claims(std::vector<NativeSpan>& claims, const PeImage& image)
{
    const auto imports = inspect_pe_imports(image);
    const auto add = [&](std::uint64_t rva, std::uint64_t size) { add_claim(claims, rva, size, Class::Import, "PE imports", nullptr, true); };
    for (const auto* table : {&imports.normal(), &imports.delay()}) {
        if (table->state != PeImportState::Complete)
            continue;
        const auto descriptor_size = table->kind == PeImportKind::Normal ? 20u : 32u;
        if (table->terminator_rva)
            add(*table->terminator_rva, descriptor_size);
        for (const auto& descriptor : table->descriptors) {
            add(descriptor.rva, descriptor_size);
            add(descriptor.name_rva, descriptor.library.size() + 1);
            add(descriptor.lookup_terminator_rva, 4);
            add(descriptor.iat_terminator_rva, 4);
            if (descriptor.module_rva)
                add(descriptor.module_rva, 4);
            for (const auto rva : {descriptor.bound_iat_rva, descriptor.unload_iat_rva})
                if (rva)
                    for (std::size_t i = 0; i <= descriptor.symbols.size(); ++i) add(rva + 4 * i, 4);
            for (const auto& symbol : descriptor.symbols) {
                add(symbol.lookup_entry_rva, 4);
                add(symbol.iat_rva, 4);
                if (symbol.hint_name_rva)
                    add(*symbol.hint_name_rva, symbol.name.size() + 3);
            }
        }
    }
    const auto& iat = imports.declared_iat();
    if (iat.state == PeImportState::Complete)
        add_claim(claims, iat.directory.rva, iat.directory.size, Class::Import, "PE IAT");
    const auto& bound = imports.bound();
    if (bound.state == PeImportState::Complete) {
        if (bound.terminator_rva)
            add(*bound.terminator_rva, 8);
        for (const auto& descriptor : bound.descriptors) {
            add(descriptor.rva, 8);
            add(descriptor.name_rva, descriptor.library.size() + 1);
            for (const auto& forwarder : descriptor.forwarders) {
                add(forwarder.rva, 8);
                add(forwarder.name_rva, forwarder.library.size() + 1);
            }
        }
    }
}

void add_resource_claims(std::vector<NativeSpan>& claims, const PeImage& image)
{
    const auto resources = inspect_pe_resources(image);
    if (resources.state() != PeResourceState::Complete)
        return;
    const std::uint64_t root = resources.directory().rva;
    const auto add = [&](std::uint64_t start, std::uint64_t size) {
        add_claim(claims, start, size, Class::Resource, "PE resources", nullptr, true);
    };
    for (const auto& directory : resources.directories()) {
        add(root + directory.offset, 16);
        for (std::size_t i = 0; i < directory.entries.size(); ++i) {
            const auto& entry = directory.entries[i];
            add(root + directory.offset + 16 + 8 * i, 8);
            if (entry.name.named)
                add(root + (entry.raw_name & 0x7fffffffu), 2 + 2 * entry.name.text.size());
        }
    }
    for (const auto& record : resources.data_entries()) {
        add(root + record.offset, 16);
        if (record.payload_state == PeResourceState::Complete)
            add(record.data_rva, record.size);
    }
}

struct SymbolSpan {
    std::uint64_t start, end;
    const ProjectSymbol* symbol;
};

void add_mapping_claims(std::vector<NativeSpan>& claims, std::vector<SymbolSpan>& symbols,
                        const Project& project, const PeImage& image, const NativeTaskControl* control = nullptr)
{
    std::map<std::string_view, const Contribution*> owners;
    std::map<std::string_view, ModuleOrigin> origins;
    for (const auto& owner : project.contributions)
        owners.emplace(owner.id, &owner);
    for (const auto& module : project.modules)
        origins.emplace(module.id, module.origin);

    std::shared_ptr<const detail::CodeMetadataIndex> metadata;
    for (const auto& symbol : project.symbols) {
        detail::task_checkpoint(control);
        if (!symbol.rva)
            continue;
        const auto start = symbol.extent_start().value;
        auto end = symbol.extent_end();
        const auto owner = owners.find(symbol.contribution_id);
        auto kind = Class::Symbol;
        if (owner != owners.end()) {
            const auto module = origins.find(owner->second->module_id);
            if (module != origins.end()) {
                if (module->second == ModuleOrigin::ImportLibrary)
                    kind = Class::Import;
                if (module->second == ModuleOrigin::Resources)
                    kind = Class::Resource;
            }
        }
        // A function's lead is only its jump tables. Without a size, its code is still to be found.
        const bool sized = symbol.size.value_or(0) != 0;
        if (symbol.lead && !sized)
            add_claim(claims, start, symbol.lead, owner == owners.end() ? Class::Unmapped : kind, symbol.id, &symbol);
        if (sized) {
            // An unassigned symbol can grade bytes accounted for by a decoded record.
            add_claim(claims, start, end - start, owner == owners.end() ? Class::Unmapped : kind, symbol.id, &symbol);
        } else if (owner != owners.end() && owner->second->kind == SectionKind::Code &&
                   symbol.kind == SymbolKind::Function) {
            // Reachable instructions give unsized functions a native extent without
            // claiming the remainder of their contribution or unreviewed tables.
            if (!metadata)
                metadata = detail::prepare_function_metadata(std::make_shared<detail::CodeMetadataIndex>(
                    project, control, detail::CodeMetadataFunctions::Omit), control);
            detail::validate_discovery_request(project, image, *symbol.rva, {});
            const auto discovered = detail::analyze_function_prepared(project, image, *symbol.rva, {}, control, metadata);
            if (discovered.existing_owner == owner->second->id)
                for (const auto& span : discovered.executable) {
                    add_claim(claims, span.start.value, span.end - span.start.value, kind, symbol.id, &symbol);
                    end = std::max(end, span.end);
                }
        }
        symbols.push_back({start, end, &symbol});
    }

    for (const auto& storage : function_switch_storage(project, &image, {}, control)) {
        const auto symbol = std::ranges::find(project.symbols, storage.function_id, &ProjectSymbol::id);
        for (const auto& range : storage.ranges)
            add_claim(claims, range.start.value, range.size, range.kind == FunctionStorageRangeKind::Executable
                ? Class::Symbol : Class::SwitchStorage, storage.evidence_id,
                symbol == project.symbols.end() ? nullptr : &*symbol);
    }
}

struct Event {
    std::uint64_t at;
    bool begin;
    Class kind;
    const Contribution* owner;
    bool bss;
    const NativeSpan* view;
};

NativeSectionCoverage partition(const ImageSection& section, const Project& project, const PeImage& image,
                                const std::vector<NativeSpan>& claims, const std::vector<SymbolSpan>& symbols)
{
    NativeSectionCoverage result{section.name, section.rva, section.virtual_size};
    const auto start = std::uint64_t{section.rva}, end = start + section.virtual_size;
    std::vector<Event> events;
    const auto add = [&](std::uint64_t first, std::uint64_t last, Class kind,
                         const Contribution* owner = nullptr, bool bss = false, const NativeSpan* view = nullptr) {
        first = std::max(start, first);
        last = std::min(end, last);
        if (first < last) {
            events.push_back({first, true, kind, owner, bss, view});
            events.push_back({last, false, kind, owner, bss, view});
        }
    };
    for (const auto& claim : claims)
        add(claim.start, claim.end, claim.kind, nullptr, false, claim.view ? &claim : nullptr);
    for (const auto& owner : project.contributions)
        add(owner.rva.value, owner.rva.value + owner.size, Class::Unmapped, &owner, owner.kind == SectionKind::Bss);
    for (const auto& logical : project.sections)
        if (logical.name == ".bss" || logical.name == ".comm")
            add(logical.start.value, logical.end, Class::Unmapped, nullptr, true);

    add(start, end, Class::Unmapped);
    std::ranges::sort(events, {}, &Event::at);
    std::array<std::size_t, static_cast<std::size_t>(Class::Count)> active{};
    constexpr std::array precedence{Class::SwitchStorage, Class::Resource, Class::Import, Class::Symbol,
        Class::UnidentifiedInitialized, Class::UnidentifiedZeroBss, Class::Unmapped};
    std::array<std::array<std::size_t, 3>, 2> grade_counts{};
    const auto owner_order = [](const Contribution* a, const Contribution* b) {
        return std::tie(a->size, a->id) < std::tie(b->size, b->id);
    };
    std::set<const Contribution*, decltype(owner_order)> owners(owner_order);
    const Contribution* left_owner = nullptr;
    bool explained = false, gap_bss = false;
    std::size_t bss = 0, gap_index = 0;

    const auto finish_gap = [&](std::uint64_t at, const Contribution* right_owner, bool has_right) {
        if (gap_index == result.gaps.size())
            return;
        const auto first = result.gaps[gap_index].start;
        const auto fill = explained || has_right ? classify_native_fill(image, section, first, at, project.toolchain) : NativeFill::None;
        if (fill == NativeFill::None || (fill == NativeFill::Zero && gap_bss)) {
            result.bytes[static_cast<std::size_t>(Class::Unmapped)] += at - first;
            for (auto& axis : result.grades[static_cast<std::size_t>(Class::Unmapped)]) axis[2] += at - first;
        } else {
            const auto placement = left_owner && right_owner
                ? (left_owner->module_id == right_owner->module_id ? NativeFillPlacement::InsideContribution
                                                                  : NativeFillPlacement::BetweenModules)
                : NativeFillPlacement::Other;
            result.fill[static_cast<std::size_t>(fill) - 1][static_cast<std::size_t>(placement)] += at - first;
            result.gaps.resize(gap_index);
        }
        gap_index = result.gaps.size();
        gap_bss = false;
    };

    for (std::size_t i = 0; i < events.size();) {
        const auto at = events[i].at;
        while (i < events.size() && events[i].at == at) {
            const auto& event = events[i++];
            if (event.view) for (std::size_t axis = 0; axis < grade_counts.size(); ++axis) {
                auto& count = grade_counts[axis][event.view->grades[axis]];
                if (event.begin) ++count;
                else --count;
            }
            if (event.begin) {
                ++active[static_cast<std::size_t>(event.kind)];
                bss += event.bss;
                if (event.owner)
                    owners.insert(event.owner);
            } else {
                --active[static_cast<std::size_t>(event.kind)];
                bss -= event.bss;
                if (event.owner)
                    owners.erase(event.owner);
            }
        }
        const auto* owner = owners.empty() ? nullptr : *owners.begin();
        if (i == events.size()) {
            finish_gap(at, nullptr, false);
            break;
        }
        const auto next = events[i].at;
        const auto kind = *std::ranges::find_if(precedence, [&](Class c) { return active[static_cast<std::size_t>(c)]; });
        if (kind == Class::Unmapped) {
            gap_bss |= bss != 0;
            if (result.gaps.size() > gap_index && result.gaps.back().contribution == owner)
                result.gaps.back().end = next;
            else
                result.gaps.push_back({at, next, owner, nullptr, nullptr});
        } else {
            finish_gap(at, owner, true);
            result.bytes[static_cast<std::size_t>(kind)] += next - at;
            for (std::size_t axis = 0; axis < grade_counts.size(); ++axis) {
                const auto& counts = grade_counts[axis];
                const auto grade = counts[2] || (counts[0] != 0) == (counts[1] != 0) ? 2 : counts[0] ? 0 : 1;
                result.grades[static_cast<std::size_t>(kind)][axis][grade] += next - at;
            }
            left_owner = owner;
            explained = true;
        }
    }

    std::vector<const SymbolSpan*> before, after;
    for (const auto& symbol : symbols)
        if (symbol.start >= start && symbol.start < end) {
            before.push_back(&symbol);
            after.push_back(&symbol);
        }
    std::ranges::sort(before, [](const auto* a, const auto* b) {
        return std::tie(a->end, a->start, a->symbol->id) < std::tie(b->end, b->start, b->symbol->id);
    });
    std::ranges::sort(after, [](const auto* a, const auto* b) {
        return std::tie(a->start, a->symbol->id) < std::tie(b->start, b->symbol->id);
    });
    for (auto& gap : result.gaps) {
        const auto prev = std::ranges::upper_bound(before, gap.start, {}, [](const auto* s) { return s->end; });
        const auto next = std::ranges::lower_bound(after, gap.end, {}, [](const auto* s) { return s->start; });
        if (prev != before.begin())
            gap.before = (*std::prev(prev))->symbol;
        if (next != after.end())
            gap.after = (*next)->symbol;
    }
    return result;
}
} // namespace

std::string claim_split_hint(std::string_view claim, std::string_view symbol, std::uint64_t start, std::uint64_t end, bool sized)
{
    const auto alternative = std::string(" Or change the claim instead: op = \"claim\", id = \"") + std::string(claim)
        + "\" with a start and end that leave out the symbol, or with remove = true.";
    if (!sized)
        return " To give these bytes to the symbol, set its size, then split the claim in the same batch with "
               "op = \"split-claim\"." + alternative;
    return " To give these bytes to the symbol, split the claim in the same batch: op = \"split-claim\", id = \""
        + std::string(claim) + "\", ranges = [{ start = " + detail::hex(start) + ", end = " + detail::hex(end)
        + ", symbol = \"" + std::string(symbol) + "\" }]." + alternative;
}

std::vector<detail::PeWitnessRecord> detail::pe_witness_records(const PeImage& image)
{
    std::vector<NativeSpan> spans;
    add_import_claims(spans, image);
    add_resource_claims(spans, image);
    std::vector<PeWitnessRecord> records;
    for (const auto& span : spans)
        if (span.record) records.push_back({span.start, span.end, span.kind == Class::Import ? "import" : "resource"});
    return records;
}

namespace {
void validate_claim_spans(const Project& project, const PeImage& image, const std::vector<Claim>& claims,
                          const std::set<StableId>& sections, const NativeTaskControl* control)
{
    if (sections.empty()) return;
    if (image.sha256() != project.image.sha256 || image.image_base() != project.image.image_base ||
        image.image_size() != project.image.image_size)
        throw ValidationError("Claims require the project's original image");
    std::vector<NativeSpan> spans;
    std::vector<SymbolSpan> symbols;
    add_import_claims(spans, image);
    add_resource_claims(spans, image);
    add_mapping_claims(spans, symbols, project, image, control);
    std::ranges::sort(spans, {}, &NativeSpan::start);
    std::vector<std::uint64_t> ends;
    ends.reserve(spans.size());
    for (const auto& span : spans) ends.push_back(std::max(span.end, ends.empty() ? 0 : ends.back()));
    for (const auto& claim : claims) {
        detail::task_checkpoint(control);
        if (!sections.contains(claim.section)) continue;
        const auto first = claim.start.value;
        const auto section = std::ranges::find_if(image.sections(), [&](const auto& s) {
            return first >= s.rva && first < claim.end && claim.end <= std::uint64_t{s.rva} + s.virtual_size;
        });
        if (section == image.sections().end())
            throw ValidationError(claim.id + ": Claim must fit in one loaded PE section");
        const auto backed_end = std::min(claim.end, std::uint64_t{section->rva} + section->raw_size);
        bool nonzero = false;
        if (backed_end > first) {
            const auto bytes = image.bytes().subspan(section->raw_offset + first - section->rva, backed_end - first);
            nonzero = std::ranges::any_of(bytes, [](auto byte) { return byte != std::byte{}; });
        }
        if (claim.content == ClaimContent::NonzeroInitialized ? (!nonzero || backed_end != claim.end) : nonzero)
            throw ValidationError(claim.id + ": Original image bytes disagree with " + std::string(claim_content_name(claim.content)));
        const auto overlap = std::ranges::upper_bound(ends, first);
        if (overlap != ends.end()) {
            const auto& span = spans[overlap - ends.begin()];
            if (span.start >= claim.end) continue;
            const auto at = std::max<std::uint64_t>(first, span.start), end = std::min(claim.end, span.end);
            auto message = claim.id + ": Claim overlaps " + span.id + " at RVA [" + detail::hex(at) + ", " +
                           detail::hex(end) + ")";
            if (span.symbol && span.id == span.symbol->id)
                message += claim_split_hint(claim.id, span.id, at, end, span.symbol->size.value_or(0) != 0);
            throw ValidationError(message);
        }
    }
}

template<class Row, class Fields, class Mark>
void mark_changed(const std::vector<Row>& before, const std::vector<Row>& after, Fields fields, Mark mark)
{
    std::map<std::string_view, const Row*> old;
    for (const auto& row : before) old.emplace(row.id, &row);
    for (const auto& row : after) {
        const auto found = old.find(row.id);
        if (found == old.end()) { mark(row); continue; }
        if (fields(row) != fields(*found->second)) { mark(row); mark(*found->second); }
        old.erase(found);
    }
    for (const auto& [id, row] : old) { (void)id; mark(*row); }
}
} // namespace

void detail::validate_claim_image(const Project& project, const PeImage& image, const NativeTaskControl* control)
{
    const auto claims = project_claims(project);
    std::set<StableId> sections;
    for (const auto& claim : claims) sections.insert(claim.section);
    validate_claim_spans(project, image, claims, sections, control);
}

void detail::validate_claim_edit(const Project& before, const Project& after, const PeImage* image,
                                 const NativeTaskControl* control)
{
    if (image) {
        for (const auto& symbol : after.symbols) {
            task_checkpoint(control);
            if (symbol.lead) validate_symbol_lead_image(symbol, *image);
        }
    }
    const auto claims = project_claims(after);
    if (claims.empty()) return;
    const auto old = project_claims(before);
    std::set<StableId> live, affected;
    for (const auto& claim : claims) live.insert(claim.section);
    const auto mark = [&](const StableId& id) { if (live.contains(id)) affected.insert(id); };
    mark_changed(old, claims, [](const Claim& c) { return std::tie(c.section, c.start, c.end, c.content); },
        [&](const Claim& c) { mark(c.section); });
    mark_changed(before.sections, after.sections, [](const LogicalSection& s) { return std::tie(s.start, s.end); },
        [&](const LogicalSection& s) { mark(s.id); });

    if (affected != live) {
        std::multimap<std::string_view, const Contribution*> owners;
        for (const auto& c : before.contributions) owners.emplace(c.id, &c);
        for (const auto& c : after.contributions) owners.emplace(c.id, &c);
        const auto mark_owner = [&](std::string_view id) {
            const auto [first, last] = owners.equal_range(id);
            for (auto it = first; it != last; ++it) mark(it->second->section_id);
        };
        mark_changed(before.contributions, after.contributions,
            [](const Contribution& c) { return std::tie(c.section_id, c.module_id, c.rva, c.size, c.kind); },
            [&](const Contribution& c) { mark(c.section_id); });
        mark_changed(before.symbols, after.symbols,
            [](const ProjectSymbol& s) { return std::tie(s.contribution_id, s.rva, s.size, s.kind, s.lead); },
            [&](const ProjectSymbol& s) { mark_owner(s.contribution_id); });
        mark_changed(before.references, after.references,
            [](const ProjectReference& r) { return std::tie(r.contribution_id, r.source, r.kind, r.target_id,
                r.state, r.addend, r.observed_target, r.observed_absolute_value); },
            [&](const ProjectReference& r) { mark_owner(r.contribution_id); });
        mark_changed(before.modules, after.modules, [](const Module& m) { return m.origin; },
            [&](const Module& m) {
                for (const auto& [id, c] : owners) { (void)id; if (c->module_id == m.id) mark(c->section_id); }
            });
        const auto proof_rows = [](const Project& p) {
            std::map<StableId, std::vector<std::string>> rows;
            for (const auto& table : p.extra_tables)
                if (metadata_kind(table.path) == MetadataKind::Evidence)
                    for (const auto& row : table.rows)
                        if (row.size() == 6 && row[1].starts_with("function-owned-")) rows.emplace(row[0], row);
            return rows;
        };
        const auto old_proofs = proof_rows(before), new_proofs = proof_rows(after);
        const auto mark_proofs = [&](const auto& changed, const auto& other, const Project& project) {
            for (const auto& [id, row] : changed) {
                const auto match = other.find(id);
                if (match != other.end() && match->second == row) continue;
                const auto symbol = std::ranges::find(project.symbols, row[2], &ProjectSymbol::id);
                if (symbol != project.symbols.end()) mark_owner(symbol->contribution_id);
            }
        };
        mark_proofs(old_proofs, new_proofs, before);
        mark_proofs(new_proofs, old_proofs, after);
    }
    if (affected.empty()) return;
    if (!image) throw OriginalRequired("An edit affecting claims requires the verified original image");
    validate_claim_spans(after, *image, claims, affected, control);
}

std::vector<NativeSectionCoverage> native_coverage(const Project& project, const PeImage& image, std::string_view section)
{
    if (image.sha256() != project.image.sha256 || image.image_base() != project.image.image_base ||
        image.image_size() != project.image.image_size)
        throw ValidationError("Coverage requires the project's original image");
    if (!section.empty() && std::ranges::none_of(image.sections(), [&](const auto& s) {
            return s.virtual_size && s.name == section;
        }))
        throw ValidationError("No loaded section called " + std::string(section));

    std::vector<NativeSpan> spans;
    std::vector<SymbolSpan> symbols;
    add_mapping_claims(spans, symbols, project, image);
    add_import_claims(spans, image);
    add_resource_claims(spans, image);
    const auto claims = project_claims(project);
    for (const auto& claim : claims)
        spans.push_back({claim.start.value, claim.end, claim.content == ClaimContent::ZeroBss
            ? Class::UnidentifiedZeroBss : Class::UnidentifiedInitialized, claim.id, nullptr, true});

    std::map<StableId, Grades, std::less<>> views;
    std::multimap<std::uint64_t, std::pair<Grade, WitnessHint>> hints;
    const auto grades = project_grades(project);
    if (!grades.empty()) {
        std::map<std::string_view, const Claim*> claim_views;
        for (const auto& claim : claims) claim_views.emplace(claim.id, &claim);
        std::map<std::string_view, const SymbolSpan*> symbol_views;
        for (const auto& symbol : symbols) symbol_views.emplace(symbol.symbol->id, &symbol);
        const auto witnesses = detail::pe_witness_records(image);
        for (const auto& grade : grades) {
            bool applicable = false;
            std::uint64_t start = 0;
            if (grade.subject_kind == GradeSubject::Claim) {
                const auto found = claim_views.find(grade.subject);
                if (found == claim_views.end()) continue;
                const auto& claim = *found->second;
                start = claim.start.value;
                applicable = grade.axis == GradeAxis::Identity ? current_identity(grade, claim)
                    : grade.start == start && grade.end == claim.end;
            } else {
                const auto found = symbol_views.find(grade.subject);
                if (found == symbol_views.end()) continue;
                const auto& view = *found->second;
                start = view.start;
                if (grade.axis == GradeAxis::Identity) {
                    auto owner = symbol_annotation_owner(project, *view.symbol);
                    if (grade.asserted_owner.starts_with("unit:")) {
                        const auto unit = std::ranges::find(project.comparison_units, grade.asserted_owner.substr(5), &ComparisonUnit::id);
                        if (unit != project.comparison_units.end() && owner == "module:" + unit->module_id &&
                            comparison_unit_owns_layout(project, *unit)) owner = grade.asserted_owner;
                    }
                    applicable = current_identity(grade, *view.symbol, owner);
                } else applicable = grade.start == start && grade.end == view.end;
            }
            auto& pair = views.try_emplace(grade.subject, ungraded).first->second;
            if (applicable) pair[static_cast<unsigned>(grade.axis)] = static_cast<unsigned>(grade.value);
            const auto hint = detail::grade_witness_hint(project, grade, &image, &witnesses);
            if (hint != WitnessHint::None) hints.emplace(start, std::pair{grade, hint});
        }
        for (auto& span : spans) {
            const auto& id = span.symbol ? span.symbol->id : span.id;
            if (const auto found = views.find(id); found != views.end()) span.grades = found->second;
            if (span.symbol && span.grades[1] != ungraded[1]) {
                const auto view = symbol_views.find(id);
                if (view == symbol_views.end() || span.start < view->second->start || span.end > view->second->end)
                    span.grades[1] = ungraded[1];
            }
        }
    }
    std::vector<NativeSectionCoverage> result;
    for (const auto& current : image.sections()) {
        if (!current.virtual_size || (!section.empty() && current.name != section)) continue;
        auto value = partition(current, project, image, spans, symbols);
        const auto end = hints.lower_bound(std::uint64_t{current.rva} + current.virtual_size);
        for (auto it = hints.lower_bound(current.rva); it != end; ++it) value.hints.push_back(it->second);
        result.push_back(std::move(value));
    }
    return result;
}
} // namespace diffzilla
