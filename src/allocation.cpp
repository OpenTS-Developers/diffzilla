#include "text_format.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/seed.hpp"
#include "operations_execution.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla {
namespace {

[[noreturn]] void refuse(std::string_view operation, const std::string& message)
{
    throw ValidationError("Cannot " + std::string(operation) + ": " + message);
}

using detail::hex;

std::string extent(const Contribution& contribution)
{
    return hex(contribution.rva.value) + ".." + hex(std::uint64_t{contribution.rva.value} + contribution.size);
}

// A merge must not turn ordinary storage into COMMON or lose the COMMON state. Filler without a symbol can join the
// COMMON allocation before it.
void check_common_merge(std::string_view operation, const Contribution& head, const Contribution& next, bool next_has_symbols)
{
    if (head.common == next.common || (head.common && !next_has_symbols)) return;
    refuse(operation, "allocation " + (head.common ? head.id : next.id) + " is COMMON and " + (head.common ? next.id : head.id)
           + " is not. Set common to the same value on both first");
}

Contribution* find_contribution(Project& project, std::string_view id)
{
    const auto found = std::ranges::find(project.contributions, id, &Contribution::id);
    return found == project.contributions.end() ? nullptr : &*found;
}

const Contribution& require_contribution(const Project& project, std::string_view operation, std::string_view id)
{
    const auto found = std::ranges::find(project.contributions, id, &Contribution::id);
    if (found == project.contributions.end()) refuse(operation, "no allocation has the identity " + std::string(id));
    return *found;
}

std::unordered_set<std::string_view> known_ids(const Project& project)
{
    std::unordered_set<std::string_view> ids{project.id, project.image.id};
    for (const auto& record : project.sections) ids.insert(record.id);
    for (const auto& record : project.modules) ids.insert(record.id);
    for (const auto& record : project.contributions) ids.insert(record.id);
    for (const auto& record : project.symbols) ids.insert(record.id);
    for (const auto& record : project.references) ids.insert(record.id);
    for (const auto& record : project.types) ids.insert(record.id);
    for (const auto& record : project.fold_groups) ids.insert(record.id);
    for (const auto& record : project.fold_members) ids.insert(record.id);
    for (const auto& record : project.comparison_units) ids.insert(record.id);
    for (const auto& record : project.fold_emissions) ids.insert(record.id);
    for (const auto& record : project.fold_choices) ids.insert(record.id);

    for (const auto& table : project.extra_tables) {
        for (const auto& row : table.rows) if (!row.empty()) ids.insert(row[0]);
    }
    return ids;
}

void require_unused(const Project& project, std::string_view operation, const StableId& id)
{
    if (id.empty()) refuse(operation, "a supplied identity cannot be empty");
    if (known_ids(project).contains(id)) refuse(operation, "the identity " + id + " is already in use");
}

void erase_contribution_record(Project& project, std::string_view id)
{
    release_record(project, id);
    std::erase_if(project.contributions, [&](const Contribution& record) { return record.id == id; });
}

template<class Sections>
const LogicalSection& containing_section(const Sections& sections, std::string_view operation,
                                         const StableId& requested, Rva start, std::uint64_t end)
{
    if (!requested.empty()) {
        const auto found = std::ranges::find(sections, requested, &LogicalSection::id);
        if (found == sections.end()) refuse(operation, "no logical section has the identity " + requested);
        return *found;
    }
    const LogicalSection* result = nullptr;
    std::size_t matches = 0;
    for (const auto& section : sections) {
        if (section.start.value <= start.value && end <= section.end) { ++matches; result = &section; }
    }
    if (matches != 1) {
        refuse(operation, "exactly one logical section must contain " + hex(start.value) + ".." + hex(end)
               + ", but " + std::to_string(matches) + " do. Choose one by name");
    }
    return *result;
}

// Stable-ID lookup over contiguous vectors or retained revision rows.
template<class Rows> const std::ranges::range_value_t<Rows>* find_row(const Rows& rows, std::string_view id)
{
    if constexpr (requires { rows.has_id_index(); }) if (rows.has_id_index()) return rows.find_id(id);
    for (const auto& row : rows) if (row.id == id) return &row;
    return nullptr;
}

template<class Types, class Contributions>
void check_symbol_record(const Types& types, const Contributions& contributions, std::string_view operation,
                         const ProjectSymbol& record)
{
    if (record.name.empty() || record.name.find_first_of("\r\n", 0, 2) != std::string::npos
        || record.name.find('\0') != std::string::npos) {
        refuse(operation, "a symbol needs a name without line breaks");
    }
    if (!record.type_id.empty() && !find_row(types, record.type_id)) {
        refuse(operation, "no type has the identity " + record.type_id);
    }
    if (record.absolute_value && !record.contribution_id.empty()) {
        // An absolute symbol has no bytes to place in an allocation; its defining module is a field of its own.
        const auto* allocation = find_row(contributions, record.contribution_id);
        refuse(operation, "an absolute symbol has no image storage, so it cannot be in allocation " + record.contribution_id
               + ". To set the module that defines it, use module = \""
               + (allocation ? allocation->module_id : std::string("MODULE_ID")) + "\" instead of contribution");
    }
    if (!record.absolute_module_id.empty() && !record.absolute_value)
        refuse(operation, "only an absolute symbol takes a module; any other symbol is in the module of its allocation");
    if (record.absolute_value && (record.rva || !record.contribution_id.empty() || record.size
        || record.binding != SymbolBinding::External || record.kind != SymbolKind::Data))
        refuse(operation, "absolute symbol must be an external data symbol without image storage");
    if (record.contribution_id.empty()) return;
    const auto* found = find_row(contributions, record.contribution_id);
    if (!found) refuse(operation, "no allocation has the identity " + record.contribution_id);
    const auto& owner = *found;
    if (!record.rva) refuse(operation, "a symbol declaring " + owner.id + " needs an address");
    if (record.extent_start().value < owner.rva.value
        || (record.lead ? record.extent_end() : record.rva->value) > std::uint64_t{owner.rva.value} + owner.size) {
        refuse(operation, (record.lead ? "the symbol lead range " + hex(record.extent_start().value) + ".." + hex(record.extent_end())
                                       : hex(record.rva->value)) + " is outside " + extent(owner));
    }
}

// Accepted references a local binding would strand outside the symbol's module.
template<class Contributions, class References>
std::size_t stranded_references(const Contributions& contributions, const References& references, const ProjectSymbol& record)
{
    if (record.binding != SymbolBinding::Local) return 0;
    StableId module;
    if (!record.contribution_id.empty()) {
        if (const auto* owner = find_row(contributions, record.contribution_id)) module = owner->module_id;
    }
    std::size_t count = 0, outside = 0;
    std::unordered_set<std::string_view> users;
    for (const auto& reference : references) {
        if (reference.target_id != record.id || reference.state != ReferenceState::Accepted) continue;
        const auto* source = find_row(contributions, reference.contribution_id);
        ++count;
        if (source) users.insert(source->module_id);
        if (!source || source->module_id != module) ++outside;
    }
    // As check_project: no module has the static yet, and the one that refers to it can be its module.
    if (module.empty()) return users.size() > 1 ? count : 0;
    return outside;
}

void check_symbol_record(const Project& project, std::string_view operation, const ProjectSymbol& record)
{
    check_symbol_record(project.types, project.contributions, operation, record);
    if (!record.absolute_module_id.empty() && !find_row(project.modules, record.absolute_module_id))
        refuse(operation, "no module has the identity " + record.absolute_module_id);
}

std::size_t stranded_references(const Project& project, const ProjectSymbol& record)
{
    return stranded_references(project.contributions, project.references, record);
}

} // namespace

StableId fresh_id(const Project& project, std::string_view kind, std::string_view key)
{
    const auto ids = known_ids(project);
    auto candidate = derived_id(project.image.sha256, kind, key);
    for (unsigned attempt = 2; ids.contains(candidate); ++attempt) {
        candidate = derived_id(project.image.sha256, kind, std::string(key) + "#" + std::to_string(attempt));
    }
    return candidate;
}

void release_record(Project& project, std::string_view id)
{
    std::erase_if(project.diagnostics, [&](const Diagnostic& diagnostic) {
        return diagnostic.entity_id == id || diagnostic.module_id == id;
    });
    for (auto& table : project.extra_tables) {
        const std::size_t column = table.path.starts_with("evidence/") ? 2
            : table.path.starts_with("aliases/") ? 1 : table.header.size();
        for (auto& row : table.rows) if (column < row.size() && row[column] == id) row[column].clear();
    }
}

StableId create_contribution(Project& project, Contribution record)
{
    constexpr std::string_view operation = "create an allocation";
    if (std::ranges::find(project.modules, record.module_id, &Module::id) == project.modules.end()) {
        refuse(operation, "no module has the identity " + record.module_id);
    }
    if (std::ranges::find(project.sections, record.section_id, &LogicalSection::id) == project.sections.end()) {
        refuse(operation, "no logical section has the identity " + record.section_id);
    }
    if (record.size == 0) refuse(operation, "an allocation must cover at least one byte");
    if (record.id.empty()) {
        record.id = fresh_id(project, "contribution", record.section_id + ":" + hex(record.rva.value));
    } else {
        require_unused(project, operation, record.id);
    }
    const auto id = record.id;
    project.contributions.push_back(std::move(record));
    return id;
}

void update_contribution(Project& project, const Contribution& replacement)
{
    constexpr std::string_view operation = "change an allocation";
    (void)require_contribution(project, operation, replacement.id);
    if (std::ranges::find(project.modules, replacement.module_id, &Module::id) == project.modules.end()) {
        refuse(operation, "no module has the identity " + replacement.module_id);
    }
    if (std::ranges::find(project.sections, replacement.section_id, &LogicalSection::id) == project.sections.end()) {
        refuse(operation, "no logical section has the identity " + replacement.section_id);
    }
    if (replacement.size == 0) refuse(operation, "an allocation must cover at least one byte");
    const auto start = replacement.rva.value;
    const auto end = std::uint64_t{start} + replacement.size;
    for (const auto& symbol : project.symbols) {
        if (symbol.contribution_id != replacement.id) continue;
        if (!symbol.rva || symbol.extent_start().value < start || (symbol.lead ? symbol.extent_end() : symbol.rva->value) > end) {
            refuse(operation, "symbol " + symbol.id + " would fall outside " + hex(start) + ".." + hex(end));
        }
    }
    for (const auto& reference : project.references) {
        if (reference.contribution_id != replacement.id) continue;
        if (reference.source.value < start || std::uint64_t{reference.source.value} + 4 > end) {
            refuse(operation, "reference field " + reference.id + " would fall outside "
                   + hex(start) + ".." + hex(end));
        }
    }
    *find_contribution(project, replacement.id) = replacement;
}

StableId split_contribution(Project& project, const SplitRequest& request)
{
    constexpr std::string_view operation = "split an allocation";
    const auto head = require_contribution(project, operation, request.contribution_id);
    const auto end = std::uint64_t{head.rva.value} + head.size;
    if (request.at.value <= head.rva.value || request.at.value >= end) {
        refuse(operation, hex(request.at.value) + " is not inside " + extent(head));
    }
    for (const auto& reference : project.references) {
        if (reference.contribution_id != head.id) continue;
        if (reference.source.value < request.at.value
            && std::uint64_t{reference.source.value} + 4 > request.at.value) {
            refuse(operation, "reference field " + reference.id + " at " + hex(reference.source.value)
                   + " straddles " + hex(request.at.value));
        }
    }
    if (!request.tail_id.empty()) require_unused(project, operation, request.tail_id);
    const auto& section = containing_section(project.sections, operation, request.section_id, request.at, end);

    Contribution tail = head;
    tail.id = request.tail_id.empty()
        ? fresh_id(project, "contribution", head.id + ":" + hex(request.at.value)) : request.tail_id;
    tail.section_id = section.id;
    tail.rva = request.at;
    tail.size = end - request.at.value;
    tail.alignment.reset();
    tail.provenance.clear();
    for (const auto& symbol : project.symbols) {
        if (symbol.contribution_id == head.id && symbol.rva && symbol.lead
            && symbol.extent_start().value < request.at.value && request.at.value < symbol.extent_end())
            refuse(operation, "Cut crosses the range of " + symbol.id);
    }
    find_contribution(project, head.id)->size = std::uint64_t{request.at.value} - head.rva.value;
    for (auto& symbol : project.symbols) {
        if (symbol.contribution_id == head.id && symbol.rva && symbol.extent_start().value >= request.at.value) {
            symbol.contribution_id = tail.id;
        }
    }
    for (auto& reference : project.references) {
        if (reference.contribution_id == head.id && reference.source.value >= request.at.value) {
            reference.contribution_id = tail.id;
        }
    }
    const auto id = tail.id;
    project.contributions.push_back(std::move(tail));
    return id;
}

void merge_contributions(Project& project, std::string_view id, std::string_view next_id)
{
    constexpr std::string_view operation = "merge allocations";
    if (id == next_id) refuse(operation, "an allocation cannot be merged with itself");
    const auto head = require_contribution(project, operation, id);
    const auto next = require_contribution(project, operation, next_id);
    if (std::uint64_t{head.rva.value} + head.size != next.rva.value) {
        refuse(operation, extent(next) + " does not start where " + extent(head) + " ends");
    }
    if (head.module_id != next.module_id) refuse(operation, "the allocations belong to different modules");
    if (head.section_id != next.section_id) refuse(operation, "the allocations belong to different logical sections");
    if (head.kind != next.kind) refuse(operation, "the allocations have different storage kinds");
    check_common_merge(operation, head, next, std::ranges::any_of(project.symbols, [&](const auto& s) { return s.contribution_id == next.id; }));
    const auto offset = std::int64_t{next.rva.value} - head.rva.value;
    const auto anchor = anchor_id(next.id);
    for (auto& symbol : project.symbols) if (symbol.contribution_id == next.id) symbol.contribution_id = head.id;
    for (auto& reference : project.references) {
        if (reference.contribution_id == next.id) reference.contribution_id = head.id;
        if (reference.target_id == anchor) {
            reference.target_id = anchor_id(head.id);
            reference.addend += offset;
        }
    }
    find_contribution(project, head.id)->size = head.size + next.size;
    erase_contribution_record(project, next.id);
}

void remove_contribution(Project& project, std::string_view id)
{
    constexpr std::string_view operation = "remove an allocation";
    (void)require_contribution(project, operation, id);
    const auto symbols = std::ranges::count(project.symbols, id, &ProjectSymbol::contribution_id);
    if (symbols) {
        refuse(operation, std::to_string(symbols) + " symbols still declare " + std::string(id)
               + "; move or remove them first");
    }
    const auto anchor = anchor_id(id);
    std::size_t owned = 0, bound = 0;
    for (const auto& reference : project.references) {
        if (reference.contribution_id == id) ++owned;
        if (reference.target_id == anchor) ++bound;
    }
    if (owned || bound) {
        refuse(operation, std::to_string(owned) + " references are owned by " + std::string(id) + " and "
               + std::to_string(bound) + " are bound to its anchor; move or rebind them first");
    }
    erase_contribution_record(project, id);
}

StableId create_symbol(Project& project, ProjectSymbol record)
{
    constexpr std::string_view operation = "create a symbol";
    check_symbol_record(project, operation, record);
    if (record.id.empty()) {
        const auto key = record.rva ? record.name + ":" + hex(record.rva->value) : record.name;
        record.id = fresh_id(project, "symbol", key);
    } else {
        require_unused(project, operation, record.id);
    }
    if (record.absolute_value) { project.schema_version = std::max(3u, project.schema_version); project.required_features["absolute-references"] = 1; }
    const auto id = record.id;
    project.symbols.push_back(std::move(record));
    return id;
}

void update_symbol(Project& project, const ProjectSymbol& replacement)
{
    constexpr std::string_view operation = "change a symbol";
    const auto found = std::ranges::find(project.symbols, replacement.id, &ProjectSymbol::id);
    if (found == project.symbols.end()) {
        refuse(operation, "no symbol has the identity " + replacement.id);
    }
    check_symbol_record(project, operation, replacement);
    const auto stranded = stranded_references(project, replacement);
    if (stranded > stranded_references(project, *found)) {
        refuse(operation, std::to_string(stranded) + " accepted references outside its module target "
               + replacement.id + ". Rebind them or leave the symbol external");
    }
    if (replacement.absolute_value) { project.schema_version = std::max(3u, project.schema_version); project.required_features["absolute-references"] = 1; }
    *found = replacement;
}

detail::SplitPlan detail::prepare_split(const ProjectReadView& model, const SplitRequest& request, const AllocationRowIndex* rows)
{
    constexpr std::string_view operation = "split an allocation";
    const auto* found = find_row(model.contributions(), request.contribution_id);
    if (!found) refuse(operation, "no allocation has the identity " + request.contribution_id);
    SplitPlan plan;
    plan.head = *found;
    auto& head = plan.head;
    const auto end = std::uint64_t{head.rva.value} + head.size;
    if (request.at.value <= head.rva.value || request.at.value >= end) {
        refuse(operation, hex(request.at.value) + " is not inside " + extent(head));
    }
    // split_contribution refuses the first straddling field in table order.
    const auto references = model.references();
    const auto visit = [&](const ProjectReference& reference) {
        if (reference.contribution_id != head.id) return;
        if (reference.source.value < request.at.value && std::uint64_t{reference.source.value} + 4 > request.at.value) {
            refuse(operation, "reference field " + reference.id + " at " + hex(reference.source.value)
                   + " straddles " + hex(request.at.value));
        }
        if (reference.source.value >= request.at.value) plan.references.push_back(&reference);
    };
    if (rows) for (const auto position : rows->owned(head.id)) visit(references[position]);
    else for (const auto& reference : references) visit(reference);
    if (!request.tail_id.empty() && identity_in_use(model, request.tail_id))
        refuse(operation, "the identity " + request.tail_id + " is already in use");
    const auto& section = containing_section(model.sections(), operation, request.section_id, request.at, end);
    auto& tail = plan.tail;
    tail = head;
    if (request.tail_id.empty()) {
        const auto key = head.id + ":" + hex(request.at.value);
        auto candidate = derived_id(model.image().sha256, "contribution", key);
        for (unsigned attempt = 2; identity_in_use(model, candidate); ++attempt)
            candidate = derived_id(model.image().sha256, "contribution", key + "#" + std::to_string(attempt));
        tail.id = std::move(candidate);
    } else tail.id = request.tail_id;
    tail.section_id = section.id;
    tail.rva = request.at;
    tail.size = end - request.at.value;
    tail.alignment.reset();
    tail.provenance.clear();
    head.size = std::uint64_t{request.at.value} - head.rva.value;
    for (const auto& symbol : model.symbols())
        if (symbol.contribution_id == head.id && symbol.rva && symbol.extent_start().value >= request.at.value) plan.symbols.push_back(&symbol);
    return plan;
}

Contribution detail::prepare_created_contribution(const ProjectReadView& model, Contribution record)
{
    constexpr std::string_view operation = "create an allocation";
    if (!find_row(model.modules(), record.module_id)) refuse(operation, "no module has the identity " + record.module_id);
    if (!find_row(model.sections(), record.section_id)) refuse(operation, "no logical section has the identity " + record.section_id);
    if (record.size == 0) refuse(operation, "an allocation must cover at least one byte");
    if (record.id.empty()) {
        const auto key = record.section_id + ":" + hex(record.rva.value);
        auto candidate = derived_id(model.image().sha256, "contribution", key);
        for (unsigned attempt = 2; identity_in_use(model, candidate); ++attempt)
            candidate = derived_id(model.image().sha256, "contribution", key + "#" + std::to_string(attempt));
        record.id = std::move(candidate);
    } else if (identity_in_use(model, record.id)) {
        refuse(operation, "the identity " + record.id + " is already in use");
    }
    return record;
}

void detail::check_contribution_update(const ProjectReadView& model, const Contribution& replacement)
{
    constexpr std::string_view operation = "change an allocation";
    if (!find_row(model.contributions(), replacement.id)) refuse(operation, "no allocation has the identity " + replacement.id);
    if (!find_row(model.modules(), replacement.module_id)) refuse(operation, "no module has the identity " + replacement.module_id);
    if (!find_row(model.sections(), replacement.section_id))
        refuse(operation, "no logical section has the identity " + replacement.section_id);
    if (replacement.size == 0) refuse(operation, "an allocation must cover at least one byte");
    const auto start = replacement.rva.value;
    const auto end = std::uint64_t{start} + replacement.size;
    for (const auto& symbol : model.symbols()) {
        if (symbol.contribution_id != replacement.id) continue;
        if (!symbol.rva || symbol.extent_start().value < start || (symbol.lead ? symbol.extent_end() : symbol.rva->value) > end)
            refuse(operation, "symbol " + symbol.id + " would fall outside " + hex(start) + ".." + hex(end));
    }
    for (const auto& reference : model.references()) {
        if (reference.contribution_id != replacement.id) continue;
        if (reference.source.value < start || std::uint64_t{reference.source.value} + 4 > end)
            refuse(operation, "reference field " + reference.id + " would fall outside " + hex(start) + ".." + hex(end));
    }
}

void detail::check_allocation_rows(const ProjectReadView& before, std::span<const Contribution> written,
                                   const std::vector<StableId>& deliberate)
{
    // check_allocation_changes for a group that adds or replaces the written
    // allocations and leaves sections and every other allocation unchanged.
    constexpr std::string_view operation = "apply these allocation changes";
    const auto contributions = before.contributions();
    const auto sections = before.sections();
    const auto crosses = [&](const Contribution& contribution) {
        const auto* section = find_row(sections, contribution.section_id);
        return !section || contribution.rva.value < section->start.value
            || std::uint64_t{contribution.rva.value} + contribution.size > section->end;
    };
    const auto intersect = [](const Contribution& a, const Contribution& b) {
        return a.size && b.size && a.rva.value < std::uint64_t{b.rva.value} + b.size && b.rva.value < std::uint64_t{a.rva.value} + a.size;
    };
    const auto allowed = [&](std::string_view id) { return std::ranges::find(deliberate, id) != deliberate.end(); };
    const auto current = [&](std::string_view id) -> const Contribution* {
        for (const auto& record : written) if (record.id == id) return &record;
        return find_row(contributions, id);
    };
    std::set<StableId> crossings;
    for (const auto& record : written) {
        if (!crosses(record)) continue;
        const auto* old = find_row(contributions, record.id);
        if (!old || !crosses(*old)) crossings.insert(record.id);
    }
    for (const auto& id : crossings) {
        if (allowed(id)) continue;
        refuse(operation, "allocation " + id + " at " + extent(*current(id))
               + " would cross its logical section. Mark the crossing as intended to apply the change");
    }
    // Earlier versions of the written rows, found once each.
    std::vector<const Contribution*> earlier;
    for (const auto& record : written) earlier.push_back(find_row(contributions, record.id));
    const auto written_index = [&](std::string_view id) -> std::size_t {
        for (std::size_t w = 0; w < written.size(); ++w) if (written[w].id == id) return w;
        return written.size();
    };
    std::set<std::pair<StableId, StableId>> pairs;
    for (std::size_t r = 0; r < written.size(); ++r) {
        const auto& record = written[r];
        // A pair is new unless both rows existed and already intersected.
        const auto add = [&](const Contribution& now, const Contribution* before_partner) {
            if (now.id == record.id || !intersect(now, record)) return;
            auto pair = std::pair{now.id, record.id};
            if (pair.second < pair.first) std::swap(pair.first, pair.second);
            if (earlier[r] && before_partner && intersect(*earlier[r], *before_partner)) return;
            pairs.insert(std::move(pair));
        };
        for (const auto& partner : contributions) {
            const auto w = written_index(partner.id);
            add(w < written.size() ? written[w] : partner, &partner);
        }
        for (std::size_t w = 0; w < written.size(); ++w) if (!earlier[w]) add(written[w], nullptr);
    }
    for (const auto& [first, second] : pairs) {
        if (allowed(first) || allowed(second)) continue;
        refuse(operation, "allocation " + first + " at " + extent(*current(first))
               + " would overlap " + second + ". Mark the overlap as intended to apply the change");
    }
}

std::optional<detail::MergePlan> detail::prepare_merge(const ProjectReadView& model, std::string_view id, std::string_view next_id,
                                                      const AllocationRowIndex* rows)
{
    constexpr std::string_view operation = "merge allocations";
    if (id == next_id) refuse(operation, "an allocation cannot be merged with itself");
    const auto* head_row = find_row(model.contributions(), id);
    if (!head_row) refuse(operation, "no allocation has the identity " + std::string(id));
    const auto* next_row = find_row(model.contributions(), next_id);
    if (!next_row) refuse(operation, "no allocation has the identity " + std::string(next_id));
    const auto& head = *head_row;
    const auto& next = *next_row;
    if (std::uint64_t{head.rva.value} + head.size != next.rva.value) {
        refuse(operation, extent(next) + " does not start where " + extent(head) + " ends");
    }
    if (head.module_id != next.module_id) refuse(operation, "the allocations belong to different modules");
    if (head.section_id != next.section_id) refuse(operation, "the allocations belong to different logical sections");
    if (head.kind != next.kind) refuse(operation, "the allocations have different storage kinds");
    if (head.common != next.common)
        check_common_merge(operation, head, next, std::ranges::any_of(model.symbols(), [&](const auto& s) { return s.contribution_id == next.id; }));
    // release_record would also change diagnostics or auxiliary rows naming the erased allocation.
    for (const auto& diagnostic : model.diagnostics())
        if (diagnostic.entity_id == next.id || diagnostic.module_id == next.id) return std::nullopt;
    for (const auto& table : model.extra_tables()) {
        const std::size_t column = table.path.starts_with("evidence/") ? 2
            : table.path.starts_with("aliases/") ? 1 : table.header.size();
        for (const auto& row : table.rows) if (column < row.size() && row[column] == next.id) return std::nullopt;
    }
    MergePlan plan;
    plan.head = head;
    plan.head.size = head.size + next.size;
    plan.next = &next;
    const auto anchor = anchor_id(next.id);
    for (const auto& symbol : model.symbols()) if (symbol.contribution_id == next.id) plan.symbols.push_back(&symbol);
    const auto references = model.references();
    if (rows) {
        // Owned and anchored positions, merged into table order.
        std::vector<std::size_t> positions(rows->owned(next.id));
        const auto& anchored = rows->anchored(next.id);
        positions.insert(positions.end(), anchored.begin(), anchored.end());
        std::ranges::sort(positions);
        positions.erase(std::unique(positions.begin(), positions.end()), positions.end());
        for (const auto position : positions) {
            const auto& reference = references[position];
            if (reference.contribution_id == next.id || reference.target_id == anchor) plan.references.push_back(&reference);
        }
    } else for (const auto& reference : references)
        if (reference.contribution_id == next.id || reference.target_id == anchor) plan.references.push_back(&reference);
    return plan;
}

void detail::check_split_conflicts(const ProjectReadView& model, const SplitPlan& plan)
{
    // check_allocation_changes for a split: the head only shrinks inside its
    // old extent, so only the new tail can newly cross a section or overlap.
    constexpr std::string_view operation = "apply these allocation changes";
    const auto& tail = plan.tail;
    const auto* section = find_row(model.sections(), tail.section_id);
    if (!section || tail.rva.value < section->start.value || std::uint64_t{tail.rva.value} + tail.size > section->end)
        refuse(operation, "allocation " + tail.id + " at " + extent(tail)
               + " would cross its logical section. Mark the crossing as intended to apply the change");
    const auto tail_end = std::uint64_t{tail.rva.value} + tail.size;
    const Contribution* first_partner = nullptr;
    std::pair<std::string_view, std::string_view> first;
    for (const auto& contribution : model.contributions()) {
        if (contribution.id == plan.head.id || !contribution.size || !tail.size) continue;
        if (!(contribution.rva.value < tail_end && tail.rva.value < std::uint64_t{contribution.rva.value} + contribution.size)) continue;
        auto pair = std::pair<std::string_view, std::string_view>{contribution.id, tail.id};
        if (pair.second < pair.first) std::swap(pair.first, pair.second);
        if (!first_partner || pair < first) { first = pair; first_partner = &contribution; }
    }
    if (!first_partner) return;
    const auto& owner = first.first == tail.id ? tail : *first_partner;
    refuse(operation, "allocation " + std::string(first.first) + " at " + extent(owner)
           + " would overlap " + std::string(first.second) + ". Mark the overlap as intended to apply the change");
}

bool detail::check_symbol_removal(const ProjectReadView& model, std::string_view id, const ReferenceTargetCounts* targets)
{
    constexpr std::string_view operation = "remove a symbol";
    if (!find_row(model.symbols(), id)) refuse(operation, "no symbol has the identity " + std::string(id));
    std::size_t bound = 0;
    if (targets) {
        if (const auto found = targets->find(id); found != targets->end()) bound = found->second;
    } else for (const auto& reference : model.references()) bound += reference.target_id == id;
    if (bound) refuse(operation, std::to_string(bound) + " references are bound to " + std::string(id) + "; rebind them first");
    // release_record's targets: diagnostics and auxiliary identity columns.
    for (const auto& diagnostic : model.diagnostics())
        if (diagnostic.entity_id == id || diagnostic.module_id == id) return false;
    for (const auto& table : model.extra_tables()) {
        const std::size_t column = table.path.starts_with("evidence/") ? 2
            : table.path.starts_with("aliases/") ? 1 : table.header.size();
        for (const auto& row : table.rows) if (column < row.size() && row[column] == id) return false;
    }
    return true;
}

ProjectSymbol detail::prepare_created_symbol(const ProjectReadView& model, ProjectSymbol record)
{
    constexpr std::string_view operation = "create a symbol";
    check_symbol_record(model.types(), model.contributions(), operation, record);
    if (record.id.empty()) {
        const auto key = record.rva ? record.name + ":" + hex(record.rva->value) : record.name;
        auto candidate = derived_id(model.image().sha256, "symbol", key);
        for (unsigned attempt = 2; identity_in_use(model, candidate); ++attempt)
            candidate = derived_id(model.image().sha256, "symbol", key + "#" + std::to_string(attempt));
        record.id = std::move(candidate);
    } else if (identity_in_use(model, record.id)) {
        refuse(operation, "the identity " + record.id + " is already in use");
    }
    return record;
}

void detail::check_symbol_update(const ProjectReadView& model, const ProjectSymbol& current, const ProjectSymbol& replacement)
{
    constexpr std::string_view operation = "change a symbol";
    const auto contributions = model.contributions();
    const auto references = model.references();
    check_symbol_record(model.types(), contributions, operation, replacement);
    const auto stranded = stranded_references(contributions, references, replacement);
    if (stranded > stranded_references(contributions, references, current)) {
        refuse(operation, std::to_string(stranded) + " accepted references outside its module target "
               + replacement.id + ". Rebind them or leave the symbol external");
    }
}

void remove_symbol(Project& project, std::string_view id)
{
    constexpr std::string_view operation = "remove a symbol";
    if (std::ranges::find(project.symbols, id, &ProjectSymbol::id) == project.symbols.end()) {
        refuse(operation, "no symbol has the identity " + std::string(id));
    }
    const auto bound = std::ranges::count(project.references, id, &ProjectReference::target_id);
    if (bound) {
        refuse(operation, std::to_string(bound) + " references are bound to " + std::string(id) + "; rebind them first");
    }
    release_record(project, id);
    std::erase_if(project.symbols, [&](const ProjectSymbol& symbol) { return symbol.id == id; });
}

void remove_module(Project& project, std::string_view id)
{
    constexpr std::string_view operation = "remove a module";
    if (std::ranges::find(project.modules, id, &Module::id) == project.modules.end()) {
        refuse(operation, "no module has the identity " + std::string(id));
    }
    const auto owned = std::ranges::count(project.contributions, id, &Contribution::module_id);
    if (owned) {
        refuse(operation, std::to_string(owned) + " allocations still belong to " + std::string(id)
               + "; move or remove them first");
    }
    std::vector<std::string_view> ranges;
    for (const auto& table : project.extra_tables) {
        if (!table.path.starts_with("ranges/")) continue;
        for (const auto& row : table.rows) if (row.size() > 1 && row[1] == id) ranges.push_back(row[0]);
    }
    if (!ranges.empty()) {
        // A historical range claims no bytes; it only refers to the module, so say which rows and how to clear them.
        constexpr std::size_t shown = 5;
        std::string list;
        for (std::size_t index = 0; index < std::min(shown, ranges.size()); ++index)
            list += (index ? ", " : "") + std::string(ranges[index]);
        if (ranges.size() > shown) list += " and " + std::to_string(ranges.size() - shown) + " more";
        const bool one = ranges.size() == 1;
        refuse(operation, std::to_string(ranges.size()) + (one ? " historical mapping range still refers to "
                                                               : " historical mapping ranges still refer to ")
               + std::string(id) + ": " + list + ". " + (one ? "It claims" : "They claim")
               + " no bytes. Remove " + (one ? "it" : "them") + " or give " + (one ? "it" : "them")
               + " to another module first: in an edit request, op = \"range\" with remove = true or"
                 " module = \"MODULE_ID\"; in the service, op = \"metadata\" with family = \"ranges\"");
    }
    release_record(project, id);
    std::erase_if(project.modules, [&](const Module& module) { return module.id == id; });
}

StableId split_section(Project& project, const SectionSplitRequest& request)
{
    constexpr std::string_view operation = "split a logical section";
    const auto found = std::ranges::find(project.sections, request.section_id, &LogicalSection::id);
    if (found == project.sections.end()) {
        refuse(operation, "no logical section has the identity " + request.section_id);
    }
    const auto parent = *found;
    if (request.at.value <= parent.start.value || request.at.value >= parent.end) {
        refuse(operation, hex(request.at.value) + " is not inside " + hex(parent.start.value) + ".." + hex(parent.end));
    }
    if (!request.tail_id.empty()) require_unused(project, operation, request.tail_id);
    LogicalSection tail;
    tail.id = request.tail_id.empty()
        ? fresh_id(project, "section-tail", parent.id + ":" + hex(request.at.value)) : request.tail_id;
    tail.name = request.name.empty() ? parent.name : request.name;
    tail.start = request.at;
    tail.end = parent.end;
    std::ranges::find(project.sections, parent.id, &LogicalSection::id)->end = request.at.value;
    for (auto& contribution : project.contributions) {
        if (contribution.section_id == parent.id && contribution.rva.value >= request.at.value) {
            contribution.section_id = tail.id;
        }
    }
    const auto id = tail.id;
    project.sections.push_back(std::move(tail));
    std::ranges::sort(project.sections, {}, [](const LogicalSection& section) { return section.start.value; });
    return id;
}

AllocationConflicts allocation_conflicts(const Project& project)
{
    AllocationConflicts result;
    std::map<std::string_view, const LogicalSection*> sections;
    for (const auto& section : project.sections) sections.emplace(section.id, &section);
    std::vector<const Contribution*> ordered;
    for (const auto& contribution : project.contributions) {
        const auto section = sections.find(contribution.section_id);
        const auto end = std::uint64_t{contribution.rva.value} + contribution.size;
        if (section == sections.end() || contribution.rva.value < section->second->start.value
            || end > section->second->end) result.crossings.insert(contribution.id);
        if (contribution.size) ordered.push_back(&contribution);
    }
    std::ranges::sort(ordered, {}, [](const Contribution* value) {
        return std::pair{value->rva.value, std::string_view(value->id)};
    });
    for (std::size_t index = 0; index < ordered.size(); ++index) {
        const auto end = std::uint64_t{ordered[index]->rva.value} + ordered[index]->size;
        for (auto next = index + 1; next < ordered.size() && ordered[next]->rva.value < end; ++next) {
            auto pair = std::pair{ordered[index]->id, ordered[next]->id};
            if (pair.second < pair.first) std::swap(pair.first, pair.second);
            result.overlaps.insert(std::move(pair));
        }
    }
    return result;
}

void check_allocation_conflicts(const AllocationConflicts& before, const Project& after,
                                const std::vector<StableId>& deliberate)
{
    constexpr std::string_view operation = "apply these allocation changes";
    const auto found = allocation_conflicts(after);
    const auto allowed = [&](std::string_view id) {
        return std::ranges::find(deliberate, id) != deliberate.end();
    };
    for (const auto& id : found.crossings) {
        if (before.crossings.contains(id) || allowed(id)) continue;
        const auto& contribution = require_contribution(after, operation, id);
        refuse(operation, "allocation " + id + " at " + extent(contribution)
               + " would cross its logical section. Mark the crossing as intended to apply the change");
    }
    for (const auto& [first, second] : found.overlaps) {
        if (before.overlaps.contains({first, second}) || allowed(first) || allowed(second)) continue;
        refuse(operation, "allocation " + first + " at " + extent(require_contribution(after, operation, first))
               + " would overlap " + second + ". Mark the overlap as intended to apply the change");
    }
}

std::vector<AllocationGap> allocation_gaps(const Project& project)
{
    std::map<std::string_view, std::vector<const Contribution*>> owned;
    for (const auto& section : project.sections) owned.emplace(section.id, std::vector<const Contribution*>{});
    for (const auto& contribution : project.contributions) {
        if (!contribution.size) continue;
        const auto found = owned.find(contribution.section_id);
        if (found != owned.end()) found->second.push_back(&contribution);
    }
    std::vector<AllocationGap> result;
    for (const auto& section : project.sections) {
        auto& contributions = owned.at(section.id);
        std::ranges::sort(contributions, {}, [](const Contribution* value) {
            return std::pair{value->rva.value, std::string_view(value->id)};
        });
        auto covered = std::uint64_t{section.start.value};
        for (const auto* contribution : contributions) {
            if (contribution->rva.value > covered) {
                result.push_back({section.id, Rva{static_cast<std::uint32_t>(covered)},
                                  contribution->rva.value, false, {}, {}});
            }
            covered = std::max(covered, std::uint64_t{contribution->rva.value} + contribution->size);
        }
        if (covered < section.end) {
            result.push_back({section.id, Rva{static_cast<std::uint32_t>(covered)}, section.end, false, {}, {}});
        }
    }
    std::vector<const Contribution*> ordered;
    for (const auto& contribution : project.contributions) if (contribution.size) ordered.push_back(&contribution);
    std::ranges::sort(ordered, {}, [](const Contribution* value) {
        return std::pair{value->rva.value, std::string_view(value->id)};
    });
    for (std::size_t index = 0; index < ordered.size(); ++index) {
        const auto* left = ordered[index];
        const auto end = std::uint64_t{left->rva.value} + left->size;
        for (auto next = index + 1; next < ordered.size() && ordered[next]->rva.value < end; ++next) {
            const auto* right = ordered[next];
            result.push_back({left->section_id, right->rva,
                              std::min(end, std::uint64_t{right->rva.value} + right->size), true,
                              left->id, right->id});
        }
    }
    return result;
}

void check_allocation_changes(const Project& before, const Project& after, const std::vector<StableId>& deliberate)
{
    constexpr std::string_view operation = "apply these allocation changes";
    const bool same_sections = std::ranges::equal(before.sections, after.sections, [](const auto& a, const auto& b) {
        return a.id == b.id && a.start == b.start && a.end == b.end;
    });
    if (!same_sections) return check_allocation_conflicts(allocation_conflicts(before), after, deliberate);
    std::unordered_map<std::string_view, const Contribution*> old;
    old.reserve(before.contributions.size());
    for (const auto& contribution : before.contributions) old.emplace(contribution.id, &contribution);
    std::vector<const Contribution*> changed;
    for (const auto& contribution : after.contributions) {
        const auto found = old.find(contribution.id);
        if (found == old.end() || found->second->rva != contribution.rva || found->second->size != contribution.size
            || found->second->section_id != contribution.section_id) changed.push_back(&contribution);
    }
    if (changed.empty()) return;
    std::unordered_map<std::string_view, const LogicalSection*> sections;
    for (const auto& section : after.sections) sections.emplace(section.id, &section);
    const auto crosses = [&](const Contribution& contribution) {
        const auto section = sections.find(contribution.section_id);
        return section == sections.end() || contribution.rva.value < section->second->start.value
            || std::uint64_t{contribution.rva.value} + contribution.size > section->second->end;
    };
    const auto end_of = [](const Contribution& contribution) { return std::uint64_t{contribution.rva.value} + contribution.size; };
    const auto intersect = [&](const Contribution& a, const Contribution& b) {
        return a.size && b.size && a.rva.value < end_of(b) && b.rva.value < end_of(a);
    };
    const auto allowed = [&](std::string_view id) { return std::ranges::find(deliberate, id) != deliberate.end(); };
    // The complete check's order: crossings by identity, then overlapping pairs.
    std::set<StableId> crossings;
    for (const auto* contribution : changed) {
        if (!crosses(*contribution)) continue;
        const auto found = old.find(contribution->id);
        if (found == old.end() || !crosses(*found->second)) crossings.insert(contribution->id);
    }
    for (const auto& id : crossings) {
        if (allowed(id)) continue;
        const auto& contribution = require_contribution(after, operation, id);
        refuse(operation, "allocation " + id + " at " + extent(contribution)
               + " would cross its logical section. Mark the crossing as intended to apply the change");
    }
    std::vector<const Contribution*> ordered;
    for (const auto& contribution : after.contributions) if (contribution.size) ordered.push_back(&contribution);
    std::ranges::sort(ordered, {}, [](const Contribution* value) { return std::pair{value->rva.value, std::string_view(value->id)}; });
    const std::unordered_set<const Contribution*> moved(changed.begin(), changed.end());
    // One sweep in start order. Earlier allocations still active overlap the
    // next one; an unchanged allocation pairs only with active changed ones,
    // so unchanged pairs are never enumerated.
    std::multimap<std::uint64_t, const Contribution*> active, active_changed;
    std::set<std::pair<StableId, StableId>> pairs;
    const auto add = [&](const Contribution& a, const Contribution& b) {
        auto pair = std::pair{a.id, b.id};
        if (pair.second < pair.first) std::swap(pair.first, pair.second);
        const auto x = old.find(pair.first), y = old.find(pair.second);
        if (x != old.end() && y != old.end() && intersect(*x->second, *y->second)) return;
        pairs.insert(std::move(pair));
    };
    for (const auto* contribution : ordered) {
        const auto start = std::uint64_t{contribution->rva.value};
        active.erase(active.begin(), active.upper_bound(start));
        active_changed.erase(active_changed.begin(), active_changed.upper_bound(start));
        const bool is_changed = moved.contains(contribution);
        for (const auto& [end, partner] : is_changed ? active : active_changed) add(*partner, *contribution);
        active.emplace(end_of(*contribution), contribution);
        if (is_changed) active_changed.emplace(end_of(*contribution), contribution);
    }
    for (const auto& [first, second] : pairs) {
        if (allowed(first) || allowed(second)) continue;
        refuse(operation, "allocation " + first + " at " + extent(require_contribution(after, operation, first))
               + " would overlap " + second + ". Mark the overlap as intended to apply the change");
    }
}

AllocationGapPage allocation_gap_page(const Project& project, const AllocationGapFilter& filter,
                                      std::uint64_t offset, std::size_t limit)
{
    AllocationGapPage page;
    const auto take = [&](const auto& make) {
        if (page.total >= offset && page.entries.size() < limit) page.entries.push_back(make());
        ++page.total;
    };
    const auto wanted = [&](std::string_view section) { return filter.section_id.empty() || filter.section_id == section; };
    if (filter.conflict != true) {
        std::map<std::string_view, std::vector<const Contribution*>> owned;
        for (const auto& section : project.sections) if (wanted(section.id)) owned.emplace(section.id, std::vector<const Contribution*>{});
        for (const auto& contribution : project.contributions) {
            if (!contribution.size) continue;
            const auto found = owned.find(contribution.section_id);
            if (found != owned.end()) found->second.push_back(&contribution);
        }
        for (const auto& section : project.sections) {
            if (!wanted(section.id)) continue;
            auto& contributions = owned.at(section.id);
            std::ranges::sort(contributions, {}, [](const Contribution* value) {
                return std::pair{value->rva.value, std::string_view(value->id)};
            });
            auto covered = std::uint64_t{section.start.value};
            for (const auto* contribution : contributions) {
                if (contribution->rva.value > covered) take([&] {
                    return AllocationGap{section.id, Rva{static_cast<std::uint32_t>(covered)}, contribution->rva.value, false, {}, {}};
                });
                covered = std::max(covered, std::uint64_t{contribution->rva.value} + contribution->size);
            }
            if (covered < section.end) take([&] {
                return AllocationGap{section.id, Rva{static_cast<std::uint32_t>(covered)}, section.end, false, {}, {}};
            });
        }
    }
    if (filter.conflict == false) return page;
    std::vector<const Contribution*> ordered;
    for (const auto& contribution : project.contributions) if (contribution.size) ordered.push_back(&contribution);
    std::ranges::sort(ordered, {}, [](const Contribution* value) {
        return std::pair{value->rva.value, std::string_view(value->id)};
    });
    for (std::size_t index = 0; index < ordered.size(); ++index) {
        const auto* left = ordered[index];
        if (!wanted(left->section_id)) continue;
        const auto end = std::uint64_t{left->rva.value} + left->size;
        // Later allocations starting before this end overlap it: count them without enumeration.
        const auto last = static_cast<std::size_t>(std::lower_bound(ordered.begin() + static_cast<std::ptrdiff_t>(index + 1),
            ordered.end(), end, [](const Contribution* value, std::uint64_t limit_end) {
                return std::uint64_t{value->rva.value} < limit_end; }) - ordered.begin());
        const auto count = last - index - 1;
        if (page.entries.size() == limit || page.total + count <= offset) { page.total += count; continue; }
        for (auto next = index + 1; next < last; ++next) {
            const auto* right = ordered[next];
            take([&] {
                return AllocationGap{left->section_id, right->rva, std::min(end, std::uint64_t{right->rva.value} + right->size),
                                     true, left->id, right->id};
            });
        }
    }
    return page;
}

} // namespace diffzilla
