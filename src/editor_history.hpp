#pragma once
// Value-based editor history shared by every editor storage. Groups record
// before/after records, so contiguous and table-backed drafts replay the same
// changes. Moved unchanged from edit.cpp.
#include "diffzilla/edit.hpp"
#include "diffzilla/task.hpp"
#include "editor_execution.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <optional>
#include <span>
#include <tuple>
#include <type_traits>
#include <utility>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla::detail::editor_history {

// same() decides which records a history step stores, so it must compare every field. An edit to a field it leaves out
// is dropped as a no-op, or stays after Undo when another part of the step changed, such as a derived feature.
inline bool same(const ProjectImage& a, const ProjectImage& b)
{
    return std::tie(a.id, a.name, a.sha256, a.image_base, a.image_size)
        == std::tie(b.id, b.name, b.sha256, b.image_base, b.image_size);
}

inline bool same(const LogicalSection& a, const LogicalSection& b)
{
    return std::tie(a.id, a.name, a.start, a.end) == std::tie(b.id, b.name, b.start, b.end);
}

inline bool same(const Module& a, const Module& b)
{
    return std::tie(a.id, a.name, a.object_path, a.file, a.origin) == std::tie(b.id, b.name, b.object_path, b.file, b.origin);
}

inline bool same(const Contribution& a, const Contribution& b)
{
    return std::tie(a.id, a.module_id, a.section_id, a.rva, a.size, a.kind, a.alignment, a.comdat, a.provenance, a.common)
        == std::tie(b.id, b.module_id, b.section_id, b.rva, b.size, b.kind, b.alignment, b.comdat, b.provenance, b.common);
}

inline bool same(const ProjectSymbol& a, const ProjectSymbol& b)
{
    return std::tie(a.id, a.name, a.display_name, a.contribution_id, a.rva, a.binding, a.kind,
                    a.size, a.type_id, a.catalog_id, a.provenance, a.absolute_value, a.lead, a.absolute_module_id)
        == std::tie(b.id, b.name, b.display_name, b.contribution_id, b.rva, b.binding, b.kind,
                    b.size, b.type_id, b.catalog_id, b.provenance, b.absolute_value, b.lead, b.absolute_module_id);
}

inline bool same(const ProjectReference& a, const ProjectReference& b)
{
    return std::tie(a.id, a.contribution_id, a.source, a.kind, a.target_id, a.addend,
                    a.observed_target, a.state, a.provenance, a.file, a.line, a.observed_absolute_value,
                    a.alias_id)
        == std::tie(b.id, b.contribution_id, b.source, b.kind, b.target_id, b.addend,
                    b.observed_target, b.state, b.provenance, b.file, b.line, b.observed_absolute_value,
                    b.alias_id);
}

inline bool same(const OpaqueType& a, const OpaqueType& b)
{
    return std::tie(a.id, a.name, a.size, a.alignment, a.bundle)
        == std::tie(b.id, b.name, b.size, b.alignment, b.bundle);
}

inline bool same(const Diagnostic& a, const Diagnostic& b)
{
    return std::tie(a.severity, a.code, a.entity_id, a.module_id, a.message)
        == std::tie(b.severity, b.code, b.entity_id, b.module_id, b.message);
}

inline bool same(const CsvDocument& a, const CsvDocument& b)
{
    return std::tie(a.path, a.header, a.rows) == std::tie(b.path, b.header, b.rows);
}

inline bool same(const FoldGroup& a, const FoldGroup& b) { return a == b; }
inline bool same(const FoldMember& a, const FoldMember& b) { return a == b; }
inline bool same(const ComparisonUnit& a, const ComparisonUnit& b) { return a == b; }
inline bool same(const FoldEmission& a, const FoldEmission& b) { return a == b; }
inline bool same(const FoldReferenceChoice& a, const FoldReferenceChoice& b) { return a == b; }

template<class T> const std::string& key(const T& record)
{
    if constexpr (std::is_same_v<T, CsvDocument>) return record.path;
    else return record.id;
}

template<class T> struct RecordChange {
    std::string id;
    std::optional<T> before;
    std::optional<T> after;
};

constexpr auto absent_position = std::numeric_limits<std::size_t>::max();

// Changed records already own their IDs. Index them rather than duplicating IDs
// or borrowing strings: mark_saved copies history before refreshing locations.
struct RecordPosition {
    std::size_t record;
    std::size_t before;
    std::size_t after;
};
struct RecordMove {
    std::string id;
    std::size_t before;
    std::size_t after;
};
struct OrderChange {
    std::vector<RecordPosition> changed;
    std::vector<RecordMove> moved;
};

template<class T> struct RecordChanges {
    std::vector<RecordChange<T>> records;
    std::optional<OrderChange> order;
    bool empty() const { return records.empty() && !order; }
};

// The complete keyed comparison of one window; positions are offset into the
// enclosing tables.
template<class T> RecordChanges<T> difference_window(std::span<const T> before, std::span<const T> after, std::size_t offset)
{
    RecordChanges<T> result;
    const bool order_changed = !std::ranges::equal(before, after,
        [](const T& a, const T& b) { return key(a) == key(b); });
    std::map<std::string_view, std::pair<const T*, const T*>> indexed;
    for (const auto& record : before) {
        auto& value = indexed[key(record)];
        if (value.first) throw ValidationError("duplicate editor record key: " + key(record));
        value.first = &record;
    }
    bool common_ordered = true;
    std::size_t previous = 0;
    bool have_previous = false;
    for (const auto& record : after) {
        auto& value = indexed[key(record)];
        if (value.second) throw ValidationError("duplicate editor record key: " + key(record));
        value.second = &record;
        if (value.first) {
            const auto position = static_cast<std::size_t>(value.first - before.data());
            if (have_previous && position < previous) common_ordered = false;
            previous = position;
            have_previous = true;
        }
    }
    // Preserve a longest increasing subsequence of common records as anchors.
    // Inserts/deletes with otherwise stable order need none of this workspace.
    std::vector<bool> stable;
    if (order_changed && !common_ordered) {
        std::vector<std::size_t> positions;
        for (const auto& record : after) {
            const auto* old = indexed.at(key(record)).first;
            if (old) positions.push_back(static_cast<std::size_t>(old - before.data()));
        }
        std::vector<std::size_t> tails, parents(positions.size(), absent_position);
        for (std::size_t i = 0; i < positions.size(); ++i) {
            const auto at = std::lower_bound(tails.begin(), tails.end(), positions[i],
                [&](std::size_t index, std::size_t position) { return positions[index] < position; });
            const auto length = static_cast<std::size_t>(at - tails.begin());
            if (length) parents[i] = tails[length - 1];
            if (at == tails.end()) tails.push_back(i);
            else *at = i;
        }
        stable.resize(before.size(), false);
        for (auto i = tails.back(); i != absent_position; i = parents[i]) stable[positions[i]] = true;
    }
    if (order_changed) result.order.emplace();
    for (const auto& [id, pair] : indexed) {
        const auto [old_record, new_record] = pair;
        const bool changed = !old_record || !new_record || !same(*old_record, *new_record);
        const auto record_index = result.records.size();
        if (changed) {
            RecordChange<T> change{std::string(id), {}, {}};
            if (old_record) change.before = *old_record;
            if (new_record) change.after = *new_record;
            result.records.push_back(std::move(change));
        }
        if (!order_changed) continue;
        const auto old_position = old_record ? static_cast<std::size_t>(old_record - before.data()) : absent_position;
        const auto new_position = new_record ? static_cast<std::size_t>(new_record - after.data()) : absent_position;
        if (old_record && new_record && (common_ordered || stable[old_position])) continue;
        const auto shift = [offset](std::size_t position) { return position == absent_position ? position : position + offset; };
        // A moved record can have the same absolute position in both versions;
        // it still needs pinning when the surrounding anchors change.
        if (changed) result.order->changed.push_back({record_index, shift(old_position), shift(new_position)});
        else result.order->moved.push_back({std::string(id), shift(old_position), shift(new_position)});
    }
    return result;
}

// Records outside the differing window keep their keys and positions: they are
// compared in place, and only the window needs keyed matching. Every common
// prefix/suffix record lies on the window's longest increasing subsequence, so
// order anchors equal those of a whole-table comparison. Results stay sorted by key.
template<class T> RecordChanges<T> difference(const std::vector<T>& before, const std::vector<T>& after)
{
    // Auxiliary documents are few and their path keys are not globally validated.
    if constexpr (std::is_same_v<T, CsvDocument>) return difference_window<T>(before, after, 0);
    else {
        const auto old_size = before.size(), new_size = after.size();
        std::size_t prefix = 0;
        while (prefix < old_size && prefix < new_size && key(before[prefix]) == key(after[prefix])) ++prefix;
        std::size_t suffix = 0;
        while (suffix < old_size - prefix && suffix < new_size - prefix
               && key(before[old_size - 1 - suffix]) == key(after[new_size - 1 - suffix])) ++suffix;
        auto result = prefix == old_size && prefix == new_size ? RecordChanges<T>{}
            : difference_window<T>(std::span<const T>(before).subspan(prefix, old_size - prefix - suffix),
                                   std::span<const T>(after).subspan(prefix, new_size - prefix - suffix), prefix);
        std::vector<RecordChange<T>> outside;
        const auto compare = [&](std::size_t old_position, std::size_t new_position) {
            const auto& old_record = before[old_position];
            const auto& new_record = after[new_position];
            if (!same(old_record, new_record)) outside.push_back({key(old_record), old_record, new_record});
        };
        for (std::size_t i = 0; i < prefix; ++i) compare(i, i);
        for (std::size_t i = 0; i < suffix; ++i) compare(old_size - 1 - i, new_size - 1 - i);
        if (outside.empty()) return result;
        // Merge by key; order entries refer to records by index.
        const auto window_records = result.records.size();
        for (auto& change : outside) result.records.push_back(std::move(change));
        std::vector<std::size_t> order(result.records.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::ranges::sort(order, [&](std::size_t a, std::size_t b) { return result.records[a].id < result.records[b].id; });
        std::vector<std::size_t> index(order.size());
        std::vector<RecordChange<T>> sorted;
        sorted.reserve(order.size());
        for (std::size_t i = 0; i < order.size(); ++i) { index[order[i]] = i; sorted.push_back(std::move(result.records[order[i]])); }
        result.records.swap(sorted);
        if (result.order) for (auto& position : result.order->changed) {
            if (position.record >= window_records) throw ValidationError("invalid editor difference window");
            position.record = index[position.record];
        }
        return result;
    }
}

// Update-only compiled operations cannot insert, erase, rename IDs or reorder
// records. Index only their affected identities; unchanged table records need no
// comparison/history allocation. Revision-owned lookup indexes are a later step.
template<class T> RecordChanges<T> difference_updates(const std::vector<T>& before,
    const std::vector<T>& after, const std::vector<StableId>& ids)
{
    RecordChanges<T> result;
    if (ids.empty()) return result;
    std::map<std::string_view, std::pair<const T*, const T*>> selected;
    for (const auto& id : ids) selected.try_emplace(id);
    for (const auto& record : before) {
        const auto found = selected.find(key(record));
        if (found != selected.end()) found->second.first = &record;
    }
    for (const auto& record : after) {
        const auto found = selected.find(key(record));
        if (found != selected.end()) found->second.second = &record;
    }
    for (const auto& [id, pair] : selected) {
        if (!pair.first || !pair.second) throw ValidationError("compiled editor update lost a record identity");
        if (!same(*pair.first, *pair.second))
            result.records.push_back({std::string(id), *pair.first, *pair.second});
    }
    return result;
}

template<class T> void restore(std::vector<T>& records, const RecordChanges<T>& changes, bool forward)
{
    if (changes.empty()) return;
    if (!changes.order) {
        // An unchanged key order admits no insertion or deletion: replace in place.
        std::map<std::string_view, const T*> replacements;
        for (const auto& change : changes.records) {
            const auto& replacement = forward ? change.after : change.before;
            if (!replacement || key(*replacement) != change.id || !replacements.emplace(change.id, &*replacement).second)
                throw ValidationError("invalid editor history");
        }
        std::size_t replaced = 0;
        for (auto& record : records) {
            const auto found = replacements.find(key(record));
            if (found == replacements.end()) continue;
            record = *found->second;
            ++replaced;
        }
        if (replaced != replacements.size()) throw ValidationError("invalid editor history");
        return;
    }
    std::map<std::string_view, const T*> indexed;
    for (const auto& record : records) indexed.emplace(key(record), &record);
    for (const auto& change : changes.records) {
        const auto& replacement = forward ? change.after : change.before;
        if (replacement) indexed[change.id] = &*replacement;
        else indexed.erase(change.id);
    }
    std::vector<T> restored;
    restored.reserve(indexed.size());
    if (changes.order) {
        std::vector<const T*> slots(indexed.size(), nullptr);
        const auto place = [&](std::string_view id, std::size_t position) {
            if (position == absent_position) return;
            const auto found = indexed.find(id);
            if (position >= slots.size() || slots[position] || found == indexed.end())
                throw ValidationError("invalid editor order history");
            slots[position] = found->second;
            indexed.erase(found);
        };
        for (const auto& position : changes.order->changed)
            place(changes.records.at(position.record).id, forward ? position.after : position.before);
        for (const auto& move : changes.order->moved)
            place(move.id, forward ? move.after : move.before);
        std::size_t next = 0;
        for (const auto& record : records) {
            const auto found = indexed.find(key(record));
            if (found == indexed.end()) continue;
            while (next < slots.size() && slots[next]) ++next;
            if (next == slots.size()) throw ValidationError("invalid editor order history");
            slots[next++] = found->second;
            indexed.erase(found);
        }
        if (!indexed.empty()) throw ValidationError("incomplete editor order history");
        for (const auto* record : slots) {
            if (!record) throw ValidationError("incomplete editor order history");
            restored.push_back(*record);
        }
    } else {
        for (const auto& record : records) restored.push_back(*indexed.at(key(record)));
    }
    records.swap(restored);
}


using RequiredFeaturesChange = std::pair<std::map<std::string, unsigned>, std::map<std::string, unsigned>>;

struct ChangeGroup {
    std::string description;
    std::uint64_t before_position = 0;
    std::uint64_t after_position = 0;
    std::optional<std::pair<std::string, std::string>> name;
    std::optional<std::pair<unsigned, unsigned>> schema_version;
    std::shared_ptr<const std::pair<std::string, std::string>> toolchain;
    std::shared_ptr<const std::pair<DiffConfiguration, DiffConfiguration>> diff_configuration;
    // MSVC map moves can allocate; keep immutable feature deltas nothrow movable.
    std::shared_ptr<const RequiredFeaturesChange> required_features;
    RecordChanges<FoldGroup> fold_groups;
    RecordChanges<FoldMember> fold_members;
    RecordChanges<ComparisonUnit> comparison_units;
    RecordChanges<FoldEmission> fold_emissions;
    RecordChanges<FoldReferenceChoice> fold_choices;

    RecordChanges<LogicalSection> sections;
    RecordChanges<Module> modules;
    RecordChanges<Contribution> contributions;
    RecordChanges<ProjectSymbol> symbols;
    RecordChanges<ProjectReference> references;
    RecordChanges<OpaqueType> types;
    RecordChanges<CsvDocument> extra_tables;
    std::optional<std::pair<std::vector<Diagnostic>, std::vector<Diagnostic>>> diagnostics;

    bool empty() const
    {
        return !name && !schema_version && !toolchain && !diff_configuration && !required_features && fold_groups.empty() && fold_members.empty() && comparison_units.empty() && fold_emissions.empty() && fold_choices.empty() && sections.empty() && modules.empty() && contributions.empty() && symbols.empty()
            && references.empty() && types.empty() && extra_tables.empty() && !diagnostics;
    }
};

// The same conservative capacity convention as project_model_bytes: inline
// strings are deliberately counted too. Fixed records are charged by their
// enclosing vectors, and maps include four pointer-sized node links.
struct HistoryBytes {
    std::uint64_t bytes = 0;
    const NativeTaskControl* control = nullptr;
    void add(std::uint64_t value) {
        if (value > UINT64_MAX - bytes) throw ValidationError("editor history accounting overflow");
        bytes += value;
    }
    void strings(std::initializer_list<const std::string*> values) {
        for (const auto* value : values) add(value->capacity() + 1);
    }
    template<class T> void vector(const std::vector<T>& values) {
        if (values.capacity() > UINT64_MAX / sizeof(T)) throw ValidationError("editor history accounting overflow");
        add(values.capacity() * sizeof(T));
    }
    void names(const std::vector<std::string>& values) {
        detail::task_checkpoint(control);
        vector(values); for (const auto& value : values) strings({&value});
    }
    template<class T> void record(const T& v) {
        if constexpr (std::is_same_v<T, LogicalSection>) strings({&v.id, &v.name});
        else if constexpr (std::is_same_v<T, Module>) strings({&v.id, &v.name, &v.object_path, &v.file});
        else if constexpr (std::is_same_v<T, Contribution>) strings({&v.id, &v.module_id, &v.section_id, &v.provenance});
        else if constexpr (std::is_same_v<T, ProjectSymbol>) {
            strings({&v.id, &v.name, &v.display_name, &v.contribution_id, &v.type_id, &v.catalog_id, &v.provenance});
            if (!v.absolute_module_id.empty()) strings({&v.absolute_module_id});
        }
        else if constexpr (std::is_same_v<T, ProjectReference>) {
            strings({&v.id, &v.contribution_id, &v.target_id, &v.provenance, &v.file});
            if (!v.alias_id.empty()) strings({&v.alias_id});
        }
        else if constexpr (std::is_same_v<T, OpaqueType>) strings({&v.id, &v.name, &v.bundle});
        else if constexpr (std::is_same_v<T, Diagnostic>) strings({&v.code, &v.entity_id, &v.module_id, &v.message});
        else if constexpr (std::is_same_v<T, CsvDocument>) {
            strings({&v.path}); names(v.header); vector(v.rows); for (const auto& row : v.rows) names(row);
        } else if constexpr (std::is_same_v<T, FoldGroup>)
            strings({&v.id, &v.body_symbol_id, &v.contribution_id, &v.evidence_id, &v.provenance, &v.verification_digest});
        else if constexpr (std::is_same_v<T, FoldMember>)
            strings({&v.id, &v.group_id, &v.declaration_key, &v.name, &v.scope, &v.evidence_id, &v.provenance});
        else if constexpr (std::is_same_v<T, ComparisonUnit>)
            strings({&v.id, &v.module_id, &v.name, &v.object_path, &v.translation_unit, &v.source_view, &v.provenance});
        else if constexpr (std::is_same_v<T, FoldEmission>) strings({&v.id, &v.member_id, &v.unit_id, &v.source_view, &v.provenance});
        else if constexpr (std::is_same_v<T, FoldReferenceChoice>)
            strings({&v.id, &v.reference_id, &v.unit_id, &v.source_id, &v.target_member_id, &v.evidence_id, &v.provenance});
    }
    template<class T> void changes(const RecordChanges<T>& values) {
        vector(values.records);
        for (const auto& value : values.records) {
            detail::task_checkpoint(control);
            strings({&value.id}); if (value.before) record(*value.before); if (value.after) record(*value.after);
        }
        if (values.order) {
            vector(values.order->changed); vector(values.order->moved);
            for (const auto& move : values.order->moved) {
                detail::task_checkpoint(control);
                strings({&move.id});
            }
        }
    }
    void groups(const std::vector<ChangeGroup>& values) {
        vector(values);
        for (const auto& v : values) {
            detail::task_checkpoint(control);
            strings({&v.description});
            if (v.name) strings({&v.name->first, &v.name->second});
            if (v.toolchain) { add(sizeof(*v.toolchain) + 2 * sizeof(void*)); strings({&v.toolchain->first, &v.toolchain->second}); }
            if (v.diff_configuration) {
                add(sizeof(*v.diff_configuration) + 2 * sizeof(void*));
                add(v.diff_configuration->first.retained_bytes()); add(v.diff_configuration->second.retained_bytes());
            }
            if (v.required_features) {
                add(sizeof(RequiredFeaturesChange) + 4 * sizeof(void*));
                for (const auto* map : {&v.required_features->first, &v.required_features->second})
                    for (const auto& [name, version] : *map) {
                        (void)version; add(sizeof(std::pair<const std::string, unsigned>) + 4 * sizeof(void*)); strings({&name});
                    }
            }
            changes(v.fold_groups); changes(v.fold_members); changes(v.comparison_units); changes(v.fold_emissions); changes(v.fold_choices);
            changes(v.sections); changes(v.modules); changes(v.contributions); changes(v.symbols); changes(v.references); changes(v.types);
            changes(v.extra_tables);
            if (v.diagnostics) for (const auto* rows : {&v.diagnostics->first, &v.diagnostics->second}) {
                vector(*rows); for (const auto& row : *rows) record(row);
            }
        }
    }
};

inline ChangeGroup difference(std::string description, const Project& before, const Project& after,
                       const detail::EditorChangeScope* scope)
{
    ChangeGroup group;
    group.description = std::move(description);
    if (before.name != after.name) group.name = std::pair{before.name, after.name};
    if (before.toolchain != after.toolchain)
        group.toolchain = std::make_shared<const std::pair<std::string, std::string>>(before.toolchain, after.toolchain);
    if (!(before.diff_configuration == after.diff_configuration))
        group.diff_configuration = std::make_shared<const std::pair<DiffConfiguration, DiffConfiguration>>(before.diff_configuration, after.diff_configuration);
    if (before.schema_version != after.schema_version) group.schema_version = std::pair{before.schema_version, after.schema_version};
    if (before.required_features != after.required_features)
        group.required_features = std::make_shared<const RequiredFeaturesChange>(before.required_features, after.required_features);
    group.fold_groups = difference(before.fold_groups, after.fold_groups);
    if (!scope) group.fold_members = difference(before.fold_members, after.fold_members);
    if (!scope) group.comparison_units = difference(before.comparison_units, after.comparison_units);
    if (!scope) group.fold_emissions = difference(before.fold_emissions, after.fold_emissions);
    if (!scope) group.fold_choices = difference(before.fold_choices, after.fold_choices);
    if (!scope) group.sections = difference(before.sections, after.sections);
    group.modules = scope ? difference_updates(before.modules, after.modules, scope->modules)
                          : difference(before.modules, after.modules);
    if (!scope) group.contributions = difference(before.contributions, after.contributions);
    group.symbols = scope ? difference_updates(before.symbols, after.symbols, scope->symbols)
                          : difference(before.symbols, after.symbols);
    if (!scope) group.references = difference(before.references, after.references);
    if (!scope) group.types = difference(before.types, after.types);
    if (!scope) group.extra_tables = difference(before.extra_tables, after.extra_tables);
    if (!scope && !std::ranges::equal(before.diagnostics, after.diagnostics,
                            [](const Diagnostic& a, const Diagnostic& b) { return same(a, b); })) {
        group.diagnostics = std::pair{before.diagnostics, after.diagnostics};
    }
    return group;
}

inline bool only_diff_configuration(const ChangeGroup& group)
{
    return group.diff_configuration && !group.name && !group.schema_version && !group.toolchain && !group.required_features
        && !group.diagnostics && group.sections.empty() && group.modules.empty() && group.contributions.empty()
        && group.symbols.empty() && group.references.empty() && group.types.empty() && group.extra_tables.empty()
        && group.fold_groups.empty() && group.fold_members.empty() && group.comparison_units.empty()
        && group.fold_emissions.empty() && group.fold_choices.empty();
}

inline void restore(Project& project, const ChangeGroup& group, bool forward)
{
    if (group.name) project.name = forward ? group.name->second : group.name->first;
    if (group.toolchain) project.toolchain = forward ? group.toolchain->second : group.toolchain->first;
    if (group.diff_configuration) project.diff_configuration = forward ? group.diff_configuration->second : group.diff_configuration->first;
    if (group.schema_version) project.schema_version = forward ? group.schema_version->second : group.schema_version->first;
    if (group.required_features) project.required_features = forward ? group.required_features->second : group.required_features->first;
    restore(project.fold_groups, group.fold_groups, forward);
    restore(project.fold_members, group.fold_members, forward);
    restore(project.comparison_units, group.comparison_units, forward);
    restore(project.fold_emissions, group.fold_emissions, forward);
    restore(project.fold_choices, group.fold_choices, forward);
    restore(project.sections, group.sections, forward);
    restore(project.modules, group.modules, forward);
    restore(project.contributions, group.contributions, forward);
    restore(project.symbols, group.symbols, forward);
    restore(project.references, group.references, forward);
    restore(project.types, group.types, forward);
    restore(project.extra_tables, group.extra_tables, forward);
    if (group.diagnostics) project.diagnostics = forward ? group.diagnostics->second : group.diagnostics->first;
}

inline void validate_edit(const Project& before, const Project& after, const NativeTaskControl* control = nullptr,
                   const detail::EditorChangeScope* scope = nullptr)
{
    if (before.id != after.id || !same(before.image, after.image))
        throw ValidationError("editor cannot change project or image identity");
    if (before.root != after.root || before.files != after.files || before.digest != after.digest || before.mapping_digest != after.mapping_digest)
        throw ValidationError("editor cannot change loaded snapshot bookkeeping");
    // Phases distinguish scoped proofs from fallbacks so neither path disappears
    // from work receipts.
    if (scope && detail::validate_scoped_update(before, after, *scope, control)) {
        detail::task_progress(control, "editor-scoped-validation", 1, 1);
        return;
    }
    if (scope) detail::task_progress(control, "editor-scoped-validation-fallback", 1, 1);
    // Preserve dangling IDs already read from disk, but never introduce one in an edit.
    std::unordered_map<std::string_view, std::string_view> previous;
    std::unordered_set<std::string_view> before_symbols, after_symbols, before_owners, after_owners;
    for (const auto& r : before.references) { detail::task_checkpoint(control); previous.emplace(r.id, r.target_id); }
    for (const auto& symbol : before.symbols) before_symbols.insert(symbol.id);
    for (const auto& symbol : after.symbols) after_symbols.insert(symbol.id);
    for (const auto& owner : before.contributions) before_owners.insert(owner.id);
    for (const auto& owner : after.contributions) after_owners.insert(owner.id);
    const auto exists = [](std::string_view id, const auto& symbols, const auto& owners) {
        return id.starts_with("anchor:") ? owners.contains(id.substr(7)) : symbols.contains(id);
    };
    for (const auto& r : after.references) {
        detail::task_checkpoint(control);
        if (r.target_id.empty() || exists(r.target_id, after_symbols, after_owners)) continue;
        const auto old = previous.find(r.id);
        if (old == previous.end() || old->second != r.target_id || exists(r.target_id, before_symbols, before_owners))
            throw ValidationError("'" + r.id + "': missing reference target ID");
    }
    detail::validate_structure(after, control);
}

// Replays of module/symbol replacement groups admit the same scoped proof as
// their typed application; validate_scoped_update rechecks every field itself.
inline std::optional<detail::EditorChangeScope> replay_scope(const ChangeGroup& group)
{
    if (group.name || group.schema_version || group.toolchain || group.diff_configuration || group.required_features || group.diagnostics
        || group.modules.order || group.symbols.order || group.references.order || !group.fold_groups.empty()
        || !group.fold_members.empty() || !group.comparison_units.empty() || !group.fold_emissions.empty()
        || !group.fold_choices.empty() || !group.sections.empty() || !group.contributions.empty()
        || !group.types.empty() || !group.extra_tables.empty()) return std::nullopt;
    detail::EditorChangeScope scope;
    scope.modules.reserve(group.modules.records.size());
    for (const auto& change : group.modules.records) scope.modules.push_back(change.id);
    scope.symbols.reserve(group.symbols.records.size());
    for (const auto& change : group.symbols.records) scope.symbols.push_back(change.id);
    scope.references.reserve(group.references.records.size());
    for (const auto& change : group.references.records) scope.references.push_back(change.id);
    return scope;
}

class ActiveEdit {
public:
    explicit ActiveEdit(bool& active) : active_(active)
    {
        if (active_) throw ValidationError("editor operation is already in progress");
        active_ = true;
    }
    ~ActiveEdit() { active_ = false; }
private:
    bool& active_;
};

// Keep the opaque snapshot alive through an aliasing owner. This reuses its
// immutable Project without exposing ProjectSnapshot's private representation.
inline std::shared_ptr<const Project> retain_snapshot(ProjectSnapshot snapshot)
{
    auto owner = std::make_shared<const ProjectSnapshot>(std::move(snapshot));
    const auto* project = &owner->project();
    return {std::move(owner), project};
}

struct SaveFence {
    std::uint64_t position;
    std::string before_digest;
    std::string after_digest;
};

// Saved references by ID, sorted for lookup. Allocation failure must throw:
// MSVC Debug default container constructors are noexcept but allocate, so a
// failure there terminates. The sized vector constructor may throw.
class ReferenceLocations {
public:
    explicit ReferenceLocations(const std::vector<ProjectReference>& saved) : references_(saved.size())
    {
        for (std::size_t index = 0; index < saved.size(); ++index) references_[index] = &saved[index];
        std::ranges::sort(references_, {}, &ProjectReference::id);
    }
    const ProjectReference* find(std::string_view id) const
    {
        const auto found = std::ranges::lower_bound(references_, id, {}, [](const auto* reference) { return std::string_view(reference->id); });
        return found != references_.end() && (*found)->id == id ? *found : nullptr;
    }
private:
    std::vector<const ProjectReference*> references_;
};

inline void refresh_location(ProjectReference& reference, const ReferenceLocations& locations)
{
    if (const auto* found = locations.find(reference.id)) {
        reference.file = found->file;
        reference.line = found->line;
    } else {
        reference.file.clear();
        reference.line = 0;
    }
}

inline void refresh_locations(std::vector<ChangeGroup>& groups, const ReferenceLocations& locations)
{
    for (auto& group : groups) {
        for (auto& change : group.references.records) {
            if (change.before) refresh_location(*change.before, locations);
            if (change.after) refresh_location(*change.after, locations);
        }
    }
}

static_assert(std::is_nothrow_swappable_v<std::shared_ptr<const Project>>);
static_assert(std::is_nothrow_constructible_v<std::shared_ptr<const Project>, std::shared_ptr<Project>&&>);
static_assert(std::is_nothrow_move_constructible_v<ChangeGroup>);
static_assert(std::is_nothrow_move_assignable_v<ProjectSnapshot>);
static_assert(std::is_nothrow_swappable_v<std::vector<ChangeGroup>>);

} // namespace diffzilla::detail::editor_history

namespace diffzilla::detail {
// A private ProjectEditor over an explicit validated draft of its base, so
// legacy editor-based APIs can run unchanged for another draft storage.
// The session is never published; close() takes its draft and groups.
struct EditorSession {
    std::shared_ptr<const Project> draft;
    std::vector<editor_history::ChangeGroup> groups;
};
struct EditorSessionAccess {
    static std::unique_ptr<ProjectEditor> open(ProjectSnapshot base, std::shared_ptr<const Project> draft);
    static EditorSession close(ProjectEditor& editor) noexcept;
};
} // namespace diffzilla::detail
