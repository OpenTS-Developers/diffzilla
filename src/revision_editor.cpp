#include "revision_editor.hpp"
#include "editor_history.hpp"
#include "operations_execution.hpp"
#include "project_read_access.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/toolchain_profile.hpp"

#include <atomic>
#include <future>
#include <unordered_map>

namespace diffzilla::detail {
namespace {
using namespace editor_history;
using Access = ProjectReadAccess;

const Project& flat(const ProjectReadView& view, std::optional<Project>& storage, RevisionEditorWork& work)
{
    if (const auto* project = view.contiguous_project()) return *project;
    ++work.materializations;
    return storage.emplace(view.materialize());
}

// The private candidate owns the header and changed families only. A sole
// owner releases its copies of unchanged families: no second full model stays.
ProjectReadView adopt_candidate(const ProjectReadView& current, std::shared_ptr<const Project> candidate,
                                std::span<const ChangeGroup> groups)
{
    const auto any = [&](const auto& changed) { return std::ranges::any_of(groups, changed); };
    // Candidates are created non-const by make_shared, so a sole owner may mutate.
    auto* releasable = candidate.use_count() == 1 ? const_cast<Project*>(candidate.get()) : nullptr;
    ProjectReadView next = current;
    Access::detach_contiguous(next);
    const auto family = [&]<class T>(std::vector<T> Project::* member, bool changed) {
        if (changed) Access::family<T>(next) = Access::owned_rows<T>(std::span<const T>((*candidate).*member), candidate, candidate.get());
        else if (releasable) std::vector<T>().swap(releasable->*member);
    };
    family(&Project::sections, any([](const ChangeGroup& g) { return !g.sections.empty(); }));
    family(&Project::modules, any([](const ChangeGroup& g) { return !g.modules.empty(); }));
    family(&Project::contributions, any([](const ChangeGroup& g) { return !g.contributions.empty(); }));
    family(&Project::symbols, any([](const ChangeGroup& g) { return !g.symbols.empty(); }));
    family(&Project::references, any([](const ChangeGroup& g) { return !g.references.empty(); }));
    family(&Project::types, any([](const ChangeGroup& g) { return !g.types.empty(); }));
    family(&Project::diagnostics, any([](const ChangeGroup& g) { return g.diagnostics.has_value(); }));
    family(&Project::extra_tables, any([](const ChangeGroup& g) { return !g.extra_tables.empty(); }));
    family(&Project::fold_groups, any([](const ChangeGroup& g) { return !g.fold_groups.empty(); }));
    family(&Project::fold_members, any([](const ChangeGroup& g) { return !g.fold_members.empty(); }));
    family(&Project::comparison_units, any([](const ChangeGroup& g) { return !g.comparison_units.empty(); }));
    family(&Project::fold_emissions, any([](const ChangeGroup& g) { return !g.fold_emissions.empty(); }));
    family(&Project::fold_choices, any([](const ChangeGroup& g) { return !g.fold_choices.empty(); }));
    if (any([](const ChangeGroup& g) { return g.name || g.schema_version || g.toolchain || g.diff_configuration || g.required_features; }))
        Access::set_header(next, candidate);
    return next;
}

std::shared_ptr<Project> copy_header(const ProjectReadView& view)
{
    auto header = std::make_shared<Project>();
    header->id = view.id(); header->name = view.name(); header->image = view.image();
    header->root = view.root(); header->files = view.files(); header->digest = view.digest();
    header->schema_version = view.schema_version(); header->required_features = view.required_features();
    header->toolchain = view.toolchain(); header->diff_configuration = view.diff_configuration(); header->mapping_digest = view.mapping_digest();
    return header;
}
ProjectReadView configuration_revision(const ProjectReadView& current, DiffConfiguration configuration)
{
    auto header = copy_header(current); header->diff_configuration = std::move(configuration);
    auto next = current;
    Access::detach_contiguous(next); Access::set_header(next, std::move(header));
    return next;
}

} // namespace

AllocationRowIndex allocation_row_index(const ProjectReadView& model, const NativeTaskControl* control)
{
    AllocationRowIndex index;
    std::size_t row = 0;
    for (const auto& reference : model.references()) {
        if ((row & 1023) == 0) task_checkpoint(control);
        if (!reference.contribution_id.empty()) index.owned_references[reference.contribution_id].push_back(row);
        if (reference.target_id.starts_with("anchor:")) index.anchored_references[reference.target_id.substr(7)].push_back(row);
        ++row;
    }
    for (const auto& symbol : model.symbols()) {
        task_checkpoint(control);
        if (!symbol.contribution_id.empty()) ++index.owned_symbols[symbol.contribution_id];
    }
    return index;
}

namespace {
// A stable-ID table for one family; contiguous rows are copied once.
template<class T> IndexedRecordTable<T> native_table(const ProjectRecords<T>& rows)
{
    if (const auto* table = Access::indexed_storage(rows)) return *table;
    const auto* data = Access::contiguous_data(rows);
    if (!data && !rows.empty()) throw ValidationError("revision editor cannot index this record family");
    return IndexedRecordTable<T>::seal(std::span<const T>(data, rows.size()));
}

// Tables of a base snapshot's contiguous families, sealed off the edit path.
// The job writes the tables; readers see them only after joining it.
struct BaseTables {
    std::optional<ProjectSnapshot> snapshot;
    const Project* base = nullptr;
    std::atomic<bool> stop{false};
    std::future<void> job;
    bool joined = false;
    std::optional<IndexedRecordTable<Contribution>> contributions;
    std::optional<IndexedRecordTable<ProjectSymbol>> symbols;
    std::optional<IndexedRecordTable<ProjectReference>> references;
    ~BaseTables()
    {
        stop = true;
        if (job.valid()) try { job.get(); } catch (...) {}
    }
    // Waits for a running preparation; nullptr when it was stopped or failed.
    const BaseTables* ready()
    {
        if (!joined) {
            joined = true;
            try { job.get(); }
            catch (...) { contributions.reset(); symbols.reset(); references.reset(); }
        }
        return this;
    }
};

// A base table when rows are still exactly the base snapshot's family.
template<class T> const IndexedRecordTable<T>* base_table(const ProjectRecords<T>& rows, const std::vector<T>& base,
                                                          const std::optional<IndexedRecordTable<T>>& table)
{
    return table && Access::contiguous_data(rows) == base.data() && rows.size() == base.size() ? &*table : nullptr;
}

// Native family replacements for one batch or replay.
struct NativeTables {
    const BaseTables* prepared = nullptr;
    std::optional<IndexedRecordTable<Module>> modules;
    std::optional<IndexedRecordTable<Contribution>> contributions;
    std::optional<IndexedRecordTable<ProjectSymbol>> symbols;
    std::optional<IndexedRecordTable<ProjectReference>> references;
    IndexedRecordTable<Module>& module_table(const ProjectReadView& view)
    {
        if (!modules) modules.emplace(native_table(view.modules()));
        return *modules;
    }
    IndexedRecordTable<Contribution>& contribution_table(const ProjectReadView& view)
    {
        if (!contributions) {
            const auto* table = prepared ? base_table(view.contributions(), prepared->base->contributions, prepared->contributions) : nullptr;
            contributions.emplace(table ? *table : native_table(view.contributions()));
        }
        return *contributions;
    }
    IndexedRecordTable<ProjectReference>& reference_table(const ProjectReadView& view)
    {
        if (!references) {
            const auto* table = prepared ? base_table(view.references(), prepared->base->references, prepared->references) : nullptr;
            references.emplace(table ? *table : native_table(view.references()));
        }
        return *references;
    }
    IndexedRecordTable<ProjectSymbol>& symbol_table(const ProjectReadView& view)
    {
        if (!symbols) {
            const auto* table = prepared ? base_table(view.symbols(), prepared->base->symbols, prepared->symbols) : nullptr;
            symbols.emplace(table ? *table : native_table(view.symbols()));
        }
        return *symbols;
    }
    ProjectReadView revise(const ProjectReadView& current)
    {
        ProjectReadView next = current;
        Access::detach_contiguous(next);
        if (modules) Access::family<Module>(next) =
            Access::indexed_rows<Module>(std::make_shared<const IndexedRecordTable<Module>>(std::move(*modules)));
        if (contributions) Access::family<Contribution>(next) =
            Access::indexed_rows<Contribution>(std::make_shared<const IndexedRecordTable<Contribution>>(std::move(*contributions)));
        if (symbols) Access::family<ProjectSymbol>(next) =
            Access::indexed_rows<ProjectSymbol>(std::make_shared<const IndexedRecordTable<ProjectSymbol>>(std::move(*symbols)));
        if (references) Access::family<ProjectReference>(next) =
            Access::indexed_rows<ProjectReference>(std::make_shared<const IndexedRecordTable<ProjectReference>>(std::move(*references)));
        return next;
    }
};

// Base-snapshot spans have no index; their selected identities are scanned.
template<class T> const T* find_record(const ProjectRecords<T>& rows, std::string_view id)
{
    if (rows.has_id_index()) return rows.find_id(id);
    for (const auto& row : rows) if (row.id == id) return &row;
    return nullptr;
}

// Changed records ordered by identity, matching difference_updates.
template<class T> RecordChanges<T> native_difference(const ProjectRecords<T>& before, const ProjectRecords<T>& after,
                                                     const std::vector<StableId>& ids)
{
    RecordChanges<T> result;
    std::map<std::string_view, std::pair<const T*, const T*>> selected;
    for (const auto& id : ids) selected.try_emplace(id, find_record(before, id), find_record(after, id));
    for (const auto& [id, pair] : selected) {
        if (!pair.first || !pair.second) throw ValidationError("compiled editor update lost a record identity");
        if (!same(*pair.first, *pair.second)) result.records.push_back({std::string(id), *pair.first, *pair.second});
    }
    return result;
}

// Groups that change only allocation, symbol and reference rows: replacements
// by ID, plus insertions/erasures positioned without moving any other row
// (creations, deletions, splits and their replays).
template<class T> bool row_changes(const RecordChanges<T>& changes)
{
    const auto& order = changes.order;
    std::size_t positioned = 0;
    for (const auto& change : changes.records) {
        if (!change.before && !change.after) return false;
        positioned += !change.before || !change.after;
    }
    if (!order) return positioned == 0;
    if (!order->moved.empty() || order->changed.size() != positioned) return false;
    std::vector<bool> seen(changes.records.size());
    for (const auto& position : order->changed) {
        if (position.record >= seen.size() || seen[position.record]) return false;
        seen[position.record] = true;
        const auto& change = changes.records[position.record];
        if (change.before && change.after) return false;
        if ((position.before == absent_position) != !change.before || (position.after == absent_position) != !change.after)
            return false;
    }
    return true;
}

bool row_group(const ChangeGroup& group)
{
    if (group.name || group.schema_version || group.toolchain || group.diff_configuration || group.required_features || group.diagnostics
        || !group.modules.empty() || !group.fold_groups.empty() || !group.fold_members.empty()
        || !group.comparison_units.empty() || !group.fold_emissions.empty() || !group.fold_choices.empty()
        || !group.sections.empty() || !group.types.empty() || !group.extra_tables.empty()) return false;
    if (group.contributions.empty() && group.symbols.empty() && group.references.empty()) return false;
    return row_changes(group.contributions) && row_changes(group.symbols) && row_changes(group.references);
}

// One family's group record for replacements (before and after) and rows
// inserted/erased at their positions, as difference() records them when no
// other row moves: records ordered by identity, order entries for the
// inserted/erased rows only.
template<class T> struct FamilyChange {
    std::vector<std::pair<T, T>> replaced;
    std::vector<std::pair<T, std::size_t>> inserted, erased;
    RecordChanges<T> record() &&
    {
        RecordChanges<T> result;
        std::vector<std::tuple<std::string, std::optional<T>, std::optional<T>, std::size_t, std::size_t>> rows;
        // Copy each identity first: tuple elements need not be built in order.
        for (auto& [before, after] : replaced) { auto id = after.id; rows.emplace_back(std::move(id), std::move(before), std::move(after), absent_position, absent_position); }
        for (auto& [after, position] : inserted) { auto id = after.id; rows.emplace_back(std::move(id), std::nullopt, std::move(after), absent_position, position); }
        for (auto& [before, position] : erased) { auto id = before.id; rows.emplace_back(std::move(id), std::move(before), std::nullopt, position, absent_position); }
        std::ranges::sort(rows, {}, [](const auto& row) { return std::string_view(std::get<0>(row)); });
        for (auto& [id, before, after, from, to] : rows) {
            const bool positioned = !before || !after;
            if (positioned) {
                if (!result.order) result.order.emplace();
                result.order->changed.push_back({result.records.size(), from, to});
            }
            result.records.push_back({std::move(id), std::move(before), std::move(after)});
        }
        return result;
    }
};

} // namespace

struct RevisionEditor::State {
    explicit State(ProjectSnapshot snapshot)
        : base(std::move(snapshot)), draft(ProjectReadView::retain(ProjectRevision(base))) {}
    ProjectSnapshot base;
    ProjectReadView draft;
    std::vector<ChangeGroup> undo;
    std::vector<ChangeGroup> redo;
    std::uint64_t position = 0;
    std::uint64_t next_position = 1;
    std::uint64_t clean_position = 0;
    std::unique_ptr<SaveFence> prepared;
    bool active = false;
    RevisionEditorWork work;
    // Evidence scans are reused while the auxiliary-table owner is unchanged.
    ProjectRecords<CsvDocument> proof_rows;
    bool proof_rows_free = false;
    // Base tables prepared in the background for the current base, if requested.
    std::unique_ptr<BaseTables> base_tables;
    const BaseTables* prepared_tables()
    {
        if (!base_tables) return nullptr;
        if (base_tables->base != &base.project()) { base_tables.reset(); return nullptr; }
        return base_tables->ready();
    }
    // Rows naming each allocation, for the references and symbols retained in
    // indexed_references/indexed_symbols. Adoption and replay advance it when
    // references are only replaced; any other change rebuilds it on next use.
    ProjectRecords<ProjectReference> indexed_references;
    ProjectRecords<ProjectSymbol> indexed_symbols;
    std::optional<AllocationRowIndex> row_index;

    const AllocationRowIndex& allocation_rows(const NativeTaskControl* control)
    {
        if (!row_index || !Access::same_retained_rows(draft.references(), indexed_references)
            || !Access::same_retained_rows(draft.symbols(), indexed_symbols)) {
            row_index.reset();
            auto index = allocation_row_index(draft, control);
            indexed_references = draft.references();
            indexed_symbols = draft.symbols();
            row_index.emplace(std::move(index));
        }
        return *row_index;
    }

    // Moves the index from the current draft to `next`, which applies `group`
    // in the given direction. Drops it when references were inserted or erased.
    void advance_rows(const ChangeGroup& group, bool forward, const ProjectReadView& next) noexcept
    {
        if (!row_index) return;
        try {
            if (!Access::same_retained_rows(draft.references(), indexed_references)
                || !Access::same_retained_rows(draft.symbols(), indexed_symbols)) { row_index.reset(); return; }
            const auto next_references = next.references();
            const auto* table = Access::indexed_storage(next_references);
            for (const auto& change : group.references.records)
                if (!change.before || !change.after) { row_index.reset(); return; }
            if (!group.references.empty() && !table) { row_index.reset(); return; }
            auto& index = *row_index;
            const auto move = [](auto& map, const std::string& from, const std::string& to, std::size_t row) {
                if (from == to) return;
                if (!from.empty()) {
                    auto& values = map[from];
                    const auto at = std::ranges::lower_bound(values, row);
                    if (at == values.end() || *at != row) throw std::logic_error("allocation row index drift");
                    values.erase(at);
                    if (values.empty()) map.erase(from);
                }
                if (!to.empty()) {
                    auto& values = map[to];
                    values.insert(std::ranges::lower_bound(values, row), row);
                }
            };
            const auto anchor = [](const std::string& target) {
                return target.starts_with("anchor:") ? target.substr(7) : std::string{};
            };
            for (const auto& change : group.references.records) {
                const auto& old_row = forward ? *change.before : *change.after;
                const auto& new_row = forward ? *change.after : *change.before;
                const auto row = table->position(change.id);
                move(index.owned_references, old_row.contribution_id, new_row.contribution_id, row);
                move(index.anchored_references, anchor(old_row.target_id), anchor(new_row.target_id), row);
            }
            for (const auto& change : group.symbols.records) {
                const auto& old_row = forward ? change.before : change.after;
                const auto& new_row = forward ? change.after : change.before;
                if (old_row && !old_row->contribution_id.empty() && --index.owned_symbols[old_row->contribution_id] == 0)
                    index.owned_symbols.erase(old_row->contribution_id);
                if (new_row && !new_row->contribution_id.empty()) ++index.owned_symbols[new_row->contribution_id];
            }
            indexed_references = next_references;
            indexed_symbols = next.symbols();
        } catch (...) {
            row_index.reset();
        }
    }

    // Reference counts by target, reused while the references owner is unchanged.
    ProjectRecords<ProjectReference> counted_rows;
    std::optional<ReferenceTargetCounts> target_counts;

    const ReferenceTargetCounts& reference_targets(const NativeTaskControl* control)
    {
        const auto rows = draft.references();
        if (!target_counts || !Access::same_retained_rows(rows, counted_rows)) {
            ReferenceTargetCounts counts;
            for (const auto& reference : rows) {
                task_checkpoint(control);
                if (!reference.target_id.empty()) ++counts[reference.target_id];
            }
            counted_rows = rows;
            target_counts.emplace(std::move(counts));
        }
        return *target_counts;
    }

    bool native_eligible(const NativeTaskControl* control)
    {
        if (std::ranges::any_of(draft.required_features(), [](const auto& f) {
                if (f.first == toolchain_feature) return !supported_toolchain_version(f.second);
                return !((f.first == "post-link-patches" || f.first == "create-module") && f.second == 1);
            })
            || !draft.fold_groups().empty() || !draft.fold_members().empty()
            || !draft.comparison_units().empty() || !draft.fold_emissions().empty() || !draft.fold_choices().empty())
            return false;
        const auto rows = draft.extra_tables();
        if (!Access::same_rows(rows, proof_rows)) {
            const bool free = proof_free(draft, control);
            proof_rows = rows;
            proof_rows_free = free;
        }
        return proof_rows_free;
    }

    void validate(const ProjectReadView& next, const EditorChangeScope& scope, const NativeTaskControl* control)
    {
        if (validate_name_update(draft, next, scope, control)
            || validate_scoped_update(draft, next, scope, control)) {
            task_progress(control, "editor-scoped-validation", 1, 1);
            return;
        }
        task_progress(control, "editor-scoped-validation-fallback", 1, 1);
        std::optional<Project> storage;
        validate_structure(flat(next, storage, work), control);
    }

    void adopt_apply(ChangeGroup group, ProjectReadView next, const NativeTaskControl* control)
    {
        if (next_position == std::numeric_limits<std::uint64_t>::max())
            throw ValidationError("editor history position limit reached");
        group.before_position = position;
        group.after_position = next_position;
        undo.reserve(undo.size() + 1);
        // All allocations and diff work precede this last cooperative adoption check.
        task_progress(control, "draft-adopting", 0, 1);
        advance_rows(group, true, next);
        undo.push_back(std::move(group));
        draft.swap(next);
        position = next_position++;
        redo.clear();
        prepared.reset();
    }

    // The unchanged legacy editor over one flat draft: zero copies while the
    // draft is still the contiguous base, otherwise one counted materialization.
    bool legacy(const std::function<void(ProjectEditor&)>& session_work)
    {
        auto flat_draft = Access::revision_project(draft);
        if (!flat_draft) {
            ++work.materializations;
            flat_draft = std::make_shared<const Project>(draft.materialize());
        }
        auto session = EditorSessionAccess::open(base, std::move(flat_draft));
        // Like ProjectEditor, groups adopted before a later failure stay adopted.
        std::exception_ptr failure;
        try { session_work(*session); }
        catch (...) { failure = std::current_exception(); }
        auto closed = EditorSessionAccess::close(*session);
        session.reset();
        if (closed.groups.empty()) {
            if (failure) std::rethrow_exception(failure);
            return false;
        }
        if (next_position > std::numeric_limits<std::uint64_t>::max() - closed.groups.size())
            throw ValidationError("editor history position limit reached");
        auto next = adopt_candidate(draft, std::move(closed.draft), closed.groups);
        undo.reserve(undo.size() + closed.groups.size());
        // The session already passed its own last adoption fence; nothing below throws.
        for (auto& group : closed.groups) {
            group.before_position = position;
            group.after_position = next_position;
            position = next_position++;
            undo.push_back(std::move(group));
        }
        draft.swap(next);
        redo.clear();
        prepared.reset();
        work.fallback_applies += closed.groups.size();
        if (failure) std::rethrow_exception(failure);
        return true;
    }

    // Native replay of a row group: replacements and erasures by ID, then
    // insertions in ascending final position; row-scoped validation.
    ProjectReadView replay_rows(const ChangeGroup& group, bool forward)
    {
        NativeTables tables{prepared_tables()};
        RowChangeScope scope;
        const auto family = [&]<class T>(const RecordChanges<T>& changes, auto table_of, std::vector<StableId>& ids) {
            if (changes.empty()) return;
            auto& table = table_of();
            std::vector<std::size_t> target(changes.records.size(), absent_position);
            if (changes.order) for (const auto& position : changes.order->changed)
                target[position.record] = forward ? position.after : position.before;
            std::vector<std::pair<std::size_t, const T*>> placed;
            for (std::size_t i = 0; i < changes.records.size(); ++i) {
                const auto& change = changes.records[i];
                const auto& value = forward ? change.after : change.before;
                const auto& other = forward ? change.before : change.after;
                ids.push_back(change.id);
                if (value && key(*value) != change.id) throw ValidationError("invalid editor history");
                if (value && other) {
                    if (!table.find(change.id)) throw ValidationError("invalid editor history");
                    table = table.replace(change.id, *value);
                } else if (value) placed.emplace_back(target[i], &*value);
                else {
                    if (!table.find(change.id)) throw ValidationError("invalid editor history");
                    table = table.erase(change.id);
                }
            }
            std::ranges::sort(placed, {}, [](const auto& value) { return value.first; });
            for (const auto& [position, record] : placed) {
                if (position > table.size() || table.find(record->id)) throw ValidationError("invalid editor order history");
                table = table.insert(position, *record);
            }
        };
        family(group.contributions, [&]() -> auto& { return tables.contribution_table(draft); }, scope.contributions);
        family(group.symbols, [&]() -> auto& { return tables.symbol_table(draft); }, scope.symbols);
        family(group.references, [&]() -> auto& { return tables.reference_table(draft); }, scope.references);
        auto next = tables.revise(draft);
        // Symbol-only groups leave references unchanged: their target counts apply.
        const auto* targets = group.references.empty() && group.contributions.empty() ? &reference_targets(nullptr) : nullptr;
        if (!validate_row_changes(draft, next, scope, nullptr, targets, &allocation_rows(nullptr))) {
            std::optional<Project> storage;
            validate_structure(flat(next, storage, work), nullptr);
        }
        ++work.native_replays;
        return next;
    }

    ProjectReadView replay(const ChangeGroup& group, bool forward)
    {
        if (only_diff_configuration(group)) {
            auto next = configuration_revision(draft, forward ? group.diff_configuration->second : group.diff_configuration->first);
            ++work.native_replays; return next;
        }
        const auto scope = replay_scope(group);
        if (!scope && row_group(group) && native_eligible(nullptr)) return replay_rows(group, forward);
        if (scope && (native_eligible(nullptr) || name_only_group(draft,group,nullptr))) {
            NativeTables tables{prepared_tables()};
            const auto replace = [&]<class T>(IndexedRecordTable<T>& table, const RecordChanges<T>& changes) {
                for (const auto& change : changes.records) {
                    const auto& value = forward ? change.after : change.before;
                    if (!value || key(*value) != change.id || !table.find(change.id))
                        throw ValidationError("invalid editor history");
                    table = table.replace(change.id, *value);
                }
            };
            if (!group.modules.empty()) replace(tables.module_table(draft), group.modules);
            if (!group.symbols.empty()) replace(tables.symbol_table(draft), group.symbols);
            if (!group.references.empty()) replace(tables.reference_table(draft), group.references);
            auto next = tables.revise(draft);
            validate(next, *scope, nullptr);
            ++work.native_replays;
            return next;
        }
        std::optional<Project> storage;
        const auto& before = flat(draft, storage, work);
        auto candidate = std::make_shared<Project>(before);
        restore(*candidate, group, forward);
        validate_edit(before, *candidate, nullptr, scope ? &*scope : nullptr);
        ++work.fallback_replays;
        return adopt_candidate(draft, std::move(candidate), std::span<const ChangeGroup>(&group, 1));
    }
};

RevisionEditor::RevisionEditor(ProjectSnapshot base) : state_(std::make_unique<State>(std::move(base))) {}
bool RevisionEditor::update_diff_configuration(std::string description, DiffConfiguration configuration,
    const NativeTaskControl* control)
{
    ActiveEdit active(state_->active);
    if (description.empty()) throw ValidationError("Invalid diff-settings change description");
    validate_metadata_text(description);
    task_checkpoint(control);
    if (state_->draft.diff_configuration() == configuration) return false;
    auto next = configuration_revision(state_->draft, configuration);
    ChangeGroup group; group.description = std::move(description);
    group.diff_configuration = std::make_shared<const std::pair<DiffConfiguration, DiffConfiguration>>(
        state_->draft.diff_configuration(), std::move(configuration));
    state_->adopt_apply(std::move(group), std::move(next), control);
    ++state_->work.native_applies;
    return true;
}

RevisionEditor::~RevisionEditor() = default;
const ProjectReadView& RevisionEditor::draft() const noexcept { return state_->draft; }
const ProjectSnapshot& RevisionEditor::base() const noexcept { return state_->base; }
bool RevisionEditor::can_undo() const noexcept { return !state_->undo.empty(); }
bool RevisionEditor::can_redo() const noexcept { return !state_->redo.empty(); }
bool RevisionEditor::is_dirty() const noexcept { return state_->position != state_->clean_position; }
RevisionEditorWork RevisionEditor::work() const noexcept { return state_->work; }
std::uint64_t RevisionEditor::history_bytes(const NativeTaskControl* control) const
{
    HistoryBytes charge; charge.control = control; charge.groups(state_->undo); charge.groups(state_->redo); return charge.bytes;
}
std::vector<std::string> RevisionEditor::undo_labels() const
{
    std::vector<std::string> labels;
    labels.reserve(state_->undo.size());
    for (const auto& group : state_->undo) labels.push_back(group.description);
    return labels;
}
std::vector<std::string> RevisionEditor::redo_labels() const
{
    std::vector<std::string> labels;
    labels.reserve(state_->redo.size());
    for (auto it = state_->redo.rbegin(); it != state_->redo.rend(); ++it) labels.push_back(it->description);
    return labels;
}

bool RevisionEditor::apply(std::string description, const std::function<void(Project&)>& edit, const NativeTaskControl* control, const PeImage* image)
{
    ActiveEdit active(state_->active);
    bool changed = false;
    state_->legacy([&](ProjectEditor& editor) { changed = editor.apply(std::move(description), edit, control, image); });
    return changed;
}

bool RevisionEditor::replace_references(std::string description, std::vector<ProjectReference> replacements,
                                        const NativeTaskControl* control, const PeImage* image)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    // An absolute observation can add a feature, which only the copying editor derives, and only full validation
    // checks an alias. A record that already has one is in a project with weak externals, which is not eligible.
    if (!state.native_eligible(control)
        || std::ranges::any_of(replacements, [](const auto& r) { return r.observed_absolute_value || !r.alias_id.empty(); })) {
        bool changed = false;
        state.legacy([&](ProjectEditor& editor) {
            changed = editor.apply(std::move(description), [&](Project& draft) {
                std::unordered_map<std::string_view, ProjectReference*> wanted;
                for (const auto& replacement : replacements) wanted.emplace(replacement.id, nullptr);
                for (auto& reference : draft.references)
                    if (const auto found = wanted.find(reference.id); found != wanted.end() && !found->second)
                        found->second = &reference;
                for (const auto& replacement : replacements) {
                    auto* found = wanted.at(replacement.id);
                    if (!found) throw ValidationError("replacement reference does not exist: " + replacement.id);
                    *found = replacement;
                }
            }, control, image);
        });
        return changed;
    }
    task_progress(control, "editor-copy", 0, 1);
    task_progress(control, "editor-copy", 1, 1);
    task_progress(control, "editor-callback", 0, 1);
    const auto& current = state.draft;
    NativeTables tables{state.prepared_tables()};
    EditorChangeScope scope;
    scope.references.reserve(replacements.size());
    for (auto& replacement : replacements) {
        task_checkpoint(control);
        auto& table = tables.reference_table(current);
        if (!table.find(replacement.id)) throw ValidationError("replacement reference does not exist: " + replacement.id);
        scope.references.push_back(replacement.id);
        table = table.replace(replacement.id, std::move(replacement));
    }
    task_progress(control, "editor-callback", 1, 1);
    task_progress(control, "editor-validation", 0, 1);
    auto next = tables.revise(current);
    state.validate(next, scope, control);
    task_progress(control, "editor-validation", 1, 1);
    task_progress(control, "editor-proof-invalidation", 0, 1);
    task_progress(control, "editor-proof-invalidation", 1, 1);
    task_progress(control, "editor-difference", 0, 1);
    ChangeGroup group;
    group.description = std::move(description);
    group.references = native_difference(current.references(), next.references(), scope.references);
    task_progress(control, "editor-difference", 1, 1);
    if (group.empty()) return false;
    state.adopt_apply(std::move(group), std::move(next), control);
    ++state.work.native_applies;
    return true;
}

bool RevisionEditor::legacy(const std::function<void(ProjectEditor&)>& work)
{
    ActiveEdit active(state_->active);
    return state_->legacy(work);
}

#ifdef DIFFZILLA_REVISION_EDITOR_PROBE
// Test-only object variant: production builds compile no observer.
void diffzilla_test_observe_typed_operations(std::span<const Operation>) noexcept;
#endif

OperationResult RevisionEditor::apply(std::span<const Operation> operations, std::string description,
                                      std::optional<std::string_view> base_digest, const PeImage* image,
                                      const NativeTaskControl* control)
{
#ifdef DIFFZILLA_REVISION_EDITOR_PROBE
    diffzilla_test_observe_typed_operations(operations);
#endif
    admit_typed_request(description, base_digest, state_->base.project().digest, operations, control);
    auto& state = *state_;
    // Eligibility only checks cancellation; it publishes no progress callbacks.
    const auto scope = typed_update_scope(operations);
    OperationResult result;
    if (!scope || state.draft.required_features().contains(annotation_feature) || (!state.native_eligible(control) && !name_only_batch(state.draft,operations,control))) {
        ActiveEdit active(state.active);
        state.legacy([&](ProjectEditor& editor) {
            result = apply_operations(editor, operations, std::move(description), base_digest, image, control);
        });
        return result;
    }
    ActiveEdit active(state.active);
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    // Progress callbacks can modify caller input: pin the native batch first.
    const std::vector<Operation> compiled(operations.begin(), operations.end());
    // No model copy: the phase is kept so progress consumers observe one sequence.
    task_progress(control, "editor-copy", 0, 1);
    task_progress(control, "editor-copy", 1, 1);
    task_progress(control, "editor-callback", 0, 1);
    const auto& current = state.draft;
    NativeTables tables{state.prepared_tables()};
    result.effects.reserve(compiled.size());
    // Unchanged contributions, sections, auxiliary tables and proof-free headers
    // leave allocation conflicts, the source budget and switch-storage adoption
    // exactly as the validated draft had them.
    for (const auto& operation : compiled) {
        task_checkpoint(control);
        if (const auto* module = std::get_if<ModuleOperation>(&operation.data())) {
            require_typed_update_id(module->id);
            auto& table = tables.module_table(current);
            const auto* found = table.find(module->id);
            if (!found) refuse_missing_typed_id(module->id);
            auto replacement = *found;
            patch_typed_update(replacement, module->patch);
            table = table.replace(module->id, std::move(replacement));
        } else {
            const auto& symbol = std::get<SymbolOperation>(operation.data());
            require_typed_update_id(symbol.id);
            auto& table = tables.symbol_table(current);
            const auto* found = table.find(symbol.id);
            if (!found) refuse_missing_typed_id(symbol.id);
            auto replacement = *found;
            patch_typed_update(replacement, symbol.patch);
            check_symbol_update(current, *found, replacement);
            table = table.replace(symbol.id, std::move(replacement));
        }
        result.effects.emplace_back();
    }
    task_progress(control, "editor-callback", 1, 1);
    task_progress(control, "editor-validation", 0, 1);
    auto next = tables.revise(current);
    state.validate(next, *scope, control);
    task_progress(control, "editor-validation", 1, 1);
    // Proof-free revisions have no fold groups to invalidate.
    task_progress(control, "editor-proof-invalidation", 0, 1);
    task_progress(control, "editor-proof-invalidation", 1, 1);
    task_progress(control, "editor-difference", 0, 1);
    ChangeGroup group;
    group.description = std::move(description);
    group.modules = native_difference(current.modules(), next.modules(), scope->modules);
    group.symbols = native_difference(current.symbols(), next.symbols(), scope->symbols);
    task_progress(control, "editor-difference", 1, 1);
    if (group.empty()) return result;
    state.adopt_apply(std::move(group), std::move(next), control);
    ++state.work.native_applies;
    result.changed = true;
    return result;
}

StableId RevisionEditor::create_symbol(std::string description, ProjectSymbol record, const NativeTaskControl* control, const PeImage* image)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    if (!state.native_eligible(control) || !record.provenance.empty() || record.absolute_value || record.lead) {
        StableId id;
        state.legacy([&](ProjectEditor& editor) {
            (void)editor.apply(std::move(description), [&](Project& draft) { id = diffzilla::create_symbol(draft, std::move(record)); }, control, image);
        });
        return id;
    }
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    task_progress(control, "editor-copy", 0, 1);
    task_progress(control, "editor-copy", 1, 1);
    task_progress(control, "editor-callback", 0, 1);
    const auto& current = state.draft;
    auto created = prepare_created_symbol(current, std::move(record));
    const auto position = current.symbols().size();
    NativeTables tables{state.prepared_tables()};
    auto& table = tables.symbol_table(current);
    table = table.insert(position, created);
    task_progress(control, "editor-callback", 1, 1);
    task_progress(control, "editor-validation", 0, 1);
    auto next = tables.revise(current);
    const StableId id = created.id;
    if (!validate_row_changes(current, next, {.symbols = {id}}, control)) {
        std::optional<Project> storage;
        validate_structure(flat(next, storage, state.work), control);
    }
    task_progress(control, "editor-validation", 1, 1);
    task_progress(control, "editor-proof-invalidation", 0, 1);
    task_progress(control, "editor-proof-invalidation", 1, 1);
    task_progress(control, "editor-difference", 0, 1);
    // The group difference() records for one appended row.
    ChangeGroup group;
    group.description = std::move(description);
    group.symbols.records.push_back({id, std::nullopt, std::move(created)});
    group.symbols.order.emplace();
    group.symbols.order->changed.push_back({0, absent_position, position});
    task_progress(control, "editor-difference", 1, 1);
    state.adopt_apply(std::move(group), std::move(next), control);
    ++state.work.native_applies;
    return id;
}

bool RevisionEditor::remove_symbol(std::string description, const StableId& id, const NativeTaskControl* control, const PeImage* image)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    const auto legacy = [&] {
        bool changed = false;
        state.legacy([&](ProjectEditor& editor) {
            changed = editor.apply(std::move(description), [&](Project& draft) { diffzilla::remove_symbol(draft, id); }, control, image);
        });
        return changed;
    };
    if (!state.native_eligible(control)) return legacy();
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    task_progress(control, "editor-copy", 0, 1);
    task_progress(control, "editor-copy", 1, 1);
    task_progress(control, "editor-callback", 0, 1);
    const auto& current = state.draft;
    // Releasing an identity named by diagnostics or auxiliary rows changes those families.
    const auto& targets = state.reference_targets(control);
    if (!check_symbol_removal(current, id, &targets)) return legacy();
    NativeTables tables{state.prepared_tables()};
    auto& table = tables.symbol_table(current);
    const auto position = table.position(id);
    auto removed = *table.find(id);
    table = table.erase(id);
    task_progress(control, "editor-callback", 1, 1);
    task_progress(control, "editor-validation", 0, 1);
    auto next = tables.revise(current);
    if (!validate_row_changes(current, next, {.symbols = {id}}, control, &targets)) {
        std::optional<Project> storage;
        validate_structure(flat(next, storage, state.work), control);
    }
    task_progress(control, "editor-validation", 1, 1);
    task_progress(control, "editor-proof-invalidation", 0, 1);
    task_progress(control, "editor-proof-invalidation", 1, 1);
    task_progress(control, "editor-difference", 0, 1);
    // The group difference() records for one erased row.
    ChangeGroup group;
    group.description = std::move(description);
    group.symbols.records.push_back({id, std::move(removed), std::nullopt});
    group.symbols.order.emplace();
    group.symbols.order->changed.push_back({0, position, absent_position});
    task_progress(control, "editor-difference", 1, 1);
    state.adopt_apply(std::move(group), std::move(next), control);
    ++state.work.native_applies;
    return true;
}

StableId RevisionEditor::split_contribution(std::string description, const SplitRequest& request,
                                            const NativeTaskControl* control, const PeImage* image)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    if (!state.native_eligible(control)) {
        StableId id;
        state.legacy([&](ProjectEditor& editor) {
            (void)editor.apply(std::move(description), [&](Project& draft) {
                Project before;
                before.sections = draft.sections;
                before.contributions = draft.contributions;
                id = diffzilla::split_contribution(draft, request);
                check_allocation_changes(before, draft);
            }, control, image);
        });
        return id;
    }
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    task_progress(control, "editor-copy", 0, 1);
    task_progress(control, "editor-copy", 1, 1);
    task_progress(control, "editor-callback", 0, 1);
    const auto& current = state.draft;
    auto plan = prepare_split(current, request, &state.allocation_rows(control));
    check_split_conflicts(current, plan);
    NativeTables tables{state.prepared_tables()};
    RowChangeScope scope;
    FamilyChange<Contribution> contributions;
    FamilyChange<ProjectSymbol> symbols;
    FamilyChange<ProjectReference> references;
    auto& contribution_rows = tables.contribution_table(current);
    const auto tail_position = contribution_rows.size();
    contributions.replaced.emplace_back(*contribution_rows.find(plan.head.id), plan.head);
    contribution_rows = contribution_rows.replace(plan.head.id, plan.head);
    contribution_rows = contribution_rows.insert(tail_position, plan.tail);
    contributions.inserted.emplace_back(plan.tail, tail_position);
    scope.contributions = {plan.head.id, plan.tail.id};
    if (!plan.symbols.empty()) {
        auto& table = tables.symbol_table(current);
        for (const auto* symbol : plan.symbols) {
            task_checkpoint(control);
            auto moved = *symbol;
            moved.contribution_id = plan.tail.id;
            symbols.replaced.emplace_back(*symbol, moved);
            scope.symbols.push_back(symbol->id);
            table = table.replace(symbol->id, std::move(moved));
        }
    }
    if (!plan.references.empty()) {
        auto& table = tables.reference_table(current);
        for (const auto* reference : plan.references) {
            task_checkpoint(control);
            auto moved = *reference;
            moved.contribution_id = plan.tail.id;
            references.replaced.emplace_back(*reference, moved);
            scope.references.push_back(reference->id);
            table = table.replace(reference->id, std::move(moved));
        }
    }
    task_progress(control, "editor-callback", 1, 1);
    task_progress(control, "editor-validation", 0, 1);
    auto next = tables.revise(current);
    if (!validate_row_changes(current, next, scope, control)) {
        std::optional<Project> storage;
        validate_structure(flat(next, storage, state.work), control);
    }
    task_progress(control, "editor-validation", 1, 1);
    task_progress(control, "editor-proof-invalidation", 0, 1);
    task_progress(control, "editor-proof-invalidation", 1, 1);
    task_progress(control, "editor-difference", 0, 1);
    ChangeGroup group;
    group.description = std::move(description);
    group.contributions = std::move(contributions).record();
    group.symbols = std::move(symbols).record();
    group.references = std::move(references).record();
    task_progress(control, "editor-difference", 1, 1);
    const auto id = plan.tail.id;
    state.adopt_apply(std::move(group), std::move(next), control);
    ++state.work.native_applies;
    return id;
}

StableId RevisionEditor::create_contribution(std::string description, Contribution record, bool deliberate,
                                             const NativeTaskControl* control, const PeImage* image)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    if (!state.native_eligible(control) || !record.provenance.empty()) {
        StableId id;
        state.legacy([&](ProjectEditor& editor) {
            (void)editor.apply(std::move(description), [&](Project& draft) {
                Project before;
                before.sections = draft.sections;
                before.contributions = draft.contributions;
                id = diffzilla::create_contribution(draft, std::move(record));
                check_allocation_changes(before, draft, deliberate ? std::vector<StableId>{id} : std::vector<StableId>{});
            }, control, image);
        });
        return id;
    }
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    task_progress(control, "editor-copy", 0, 1);
    task_progress(control, "editor-copy", 1, 1);
    task_progress(control, "editor-callback", 0, 1);
    const auto& current = state.draft;
    auto created = prepare_created_contribution(current, std::move(record));
    check_allocation_rows(current, std::span<const Contribution>(&created, 1),
                          deliberate ? std::vector<StableId>{created.id} : std::vector<StableId>{});
    NativeTables tables{state.prepared_tables()};
    auto& table = tables.contribution_table(current);
    const auto position = table.size();
    table = table.insert(position, created);
    task_progress(control, "editor-callback", 1, 1);
    task_progress(control, "editor-validation", 0, 1);
    auto next = tables.revise(current);
    const StableId id = created.id;
    if (!validate_row_changes(current, next, {.contributions = {id}}, control)) {
        std::optional<Project> storage;
        validate_structure(flat(next, storage, state.work), control);
    }
    task_progress(control, "editor-validation", 1, 1);
    task_progress(control, "editor-proof-invalidation", 0, 1);
    task_progress(control, "editor-proof-invalidation", 1, 1);
    task_progress(control, "editor-difference", 0, 1);
    FamilyChange<Contribution> contributions;
    contributions.inserted.emplace_back(std::move(created), position);
    ChangeGroup group;
    group.description = std::move(description);
    group.contributions = std::move(contributions).record();
    task_progress(control, "editor-difference", 1, 1);
    state.adopt_apply(std::move(group), std::move(next), control);
    ++state.work.native_applies;
    return id;
}

bool RevisionEditor::update_contribution(std::string description, Contribution replacement, bool deliberate,
                                         const NativeTaskControl* control, const PeImage* image)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    const auto* found = find_record(state.draft.contributions(), replacement.id);
    if (!state.native_eligible(control) || (found && found->provenance != replacement.provenance)) {
        bool changed = false;
        state.legacy([&](ProjectEditor& editor) {
            changed = editor.apply(std::move(description), [&](Project& draft) {
                Project before;
                before.sections = draft.sections;
                before.contributions = draft.contributions;
                diffzilla::update_contribution(draft, replacement);
                check_allocation_changes(before, draft, deliberate ? std::vector<StableId>{replacement.id} : std::vector<StableId>{});
            }, control, image);
        });
        return changed;
    }
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    task_progress(control, "editor-copy", 0, 1);
    task_progress(control, "editor-copy", 1, 1);
    task_progress(control, "editor-callback", 0, 1);
    const auto& current = state.draft;
    check_contribution_update(current, replacement);
    check_allocation_rows(current, std::span<const Contribution>(&replacement, 1),
                          deliberate ? std::vector<StableId>{replacement.id} : std::vector<StableId>{});
    task_progress(control, "editor-callback", 1, 1);
    if (same(*found, replacement)) return false;
    task_progress(control, "editor-validation", 0, 1);
    NativeTables tables{state.prepared_tables()};
    auto& table = tables.contribution_table(current);
    const auto previous = *table.find(replacement.id);
    table = table.replace(replacement.id, replacement);
    auto next = tables.revise(current);
    if (!validate_row_changes(current, next, {.contributions = {replacement.id}}, control)) {
        std::optional<Project> storage;
        validate_structure(flat(next, storage, state.work), control);
    }
    task_progress(control, "editor-validation", 1, 1);
    task_progress(control, "editor-proof-invalidation", 0, 1);
    task_progress(control, "editor-proof-invalidation", 1, 1);
    task_progress(control, "editor-difference", 0, 1);
    FamilyChange<Contribution> contributions;
    contributions.replaced.emplace_back(previous, std::move(replacement));
    ChangeGroup group;
    group.description = std::move(description);
    group.contributions = std::move(contributions).record();
    task_progress(control, "editor-difference", 1, 1);
    state.adopt_apply(std::move(group), std::move(next), control);
    ++state.work.native_applies;
    return true;
}

bool RevisionEditor::merge_contributions(std::string description, const StableId& id, const StableId& next_id,
                                         const NativeTaskControl* control, const PeImage* image)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    const auto legacy = [&] {
        bool changed = false;
        state.legacy([&](ProjectEditor& editor) {
            changed = editor.apply(std::move(description), [&](Project& draft) { diffzilla::merge_contributions(draft, id, next_id); }, control, image);
        });
        return changed;
    };
    if (!state.native_eligible(control)) return legacy();
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    task_progress(control, "editor-copy", 0, 1);
    task_progress(control, "editor-copy", 1, 1);
    task_progress(control, "editor-callback", 0, 1);
    const auto& current = state.draft;
    const auto& rows = state.allocation_rows(control);
    auto plan = prepare_merge(current, id, next_id, &rows);
    if (!plan) return legacy();
    NativeTables tables{state.prepared_tables()};
    RowChangeScope scope;
    FamilyChange<Contribution> contributions;
    FamilyChange<ProjectSymbol> symbols;
    FamilyChange<ProjectReference> references;
    auto& contribution_rows = tables.contribution_table(current);
    const auto next_position = contribution_rows.position(next_id);
    contributions.replaced.emplace_back(*contribution_rows.find(id), plan->head);
    contributions.erased.emplace_back(*plan->next, next_position);
    contribution_rows = contribution_rows.replace(id, plan->head);
    contribution_rows = contribution_rows.erase(next_id);
    scope.contributions = {id, next_id};
    const auto offset = std::int64_t{plan->next->rva.value} - plan->head.rva.value;
    const auto anchor = anchor_id(next_id);
    if (!plan->symbols.empty()) {
        auto& table = tables.symbol_table(current);
        for (const auto* symbol : plan->symbols) {
            task_checkpoint(control);
            auto moved = *symbol;
            moved.contribution_id = id;
            symbols.replaced.emplace_back(*symbol, moved);
            scope.symbols.push_back(symbol->id);
            table = table.replace(symbol->id, std::move(moved));
        }
    }
    if (!plan->references.empty()) {
        auto& table = tables.reference_table(current);
        for (const auto* reference : plan->references) {
            task_checkpoint(control);
            auto moved = *reference;
            if (moved.contribution_id == next_id) moved.contribution_id = id;
            if (moved.target_id == anchor) { moved.target_id = anchor_id(id); moved.addend += offset; }
            references.replaced.emplace_back(*reference, moved);
            scope.references.push_back(reference->id);
            table = table.replace(reference->id, std::move(moved));
        }
    }
    task_progress(control, "editor-callback", 1, 1);
    task_progress(control, "editor-validation", 0, 1);
    auto next = tables.revise(current);
    if (!validate_row_changes(current, next, scope, control, nullptr, &rows)) {
        std::optional<Project> storage;
        validate_structure(flat(next, storage, state.work), control);
    }
    task_progress(control, "editor-validation", 1, 1);
    task_progress(control, "editor-proof-invalidation", 0, 1);
    task_progress(control, "editor-proof-invalidation", 1, 1);
    task_progress(control, "editor-difference", 0, 1);
    ChangeGroup group;
    group.description = std::move(description);
    group.contributions = std::move(contributions).record();
    group.symbols = std::move(symbols).record();
    group.references = std::move(references).record();
    task_progress(control, "editor-difference", 1, 1);
    state.adopt_apply(std::move(group), std::move(next), control);
    ++state.work.native_applies;
    return true;
}

bool RevisionEditor::undo()
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    if (state.undo.empty()) return false;
    auto next = state.replay(state.undo.back(), false);
    state.advance_rows(state.undo.back(), false, next);
    state.redo.reserve(state.redo.size() + 1);
    const auto position = state.undo.back().before_position;
    state.redo.push_back(std::move(state.undo.back()));
    state.undo.pop_back();
    state.draft.swap(next);
    state.position = position;
    state.prepared.reset();
    return true;
}

bool RevisionEditor::redo()
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    if (state.redo.empty()) return false;
    auto next = state.replay(state.redo.back(), true);
    state.advance_rows(state.redo.back(), true, next);
    state.undo.reserve(state.undo.size() + 1);
    const auto position = state.redo.back().after_position;
    state.undo.push_back(std::move(state.redo.back()));
    state.redo.pop_back();
    state.draft.swap(next);
    state.position = position;
    state.prepared.reset();
    return true;
}

void RevisionEditor::prepare_base_tables()
{
    auto& state = *state_;
    if (state.base_tables && state.base_tables->base == &state.base.project()) return;
    auto tables = std::make_unique<BaseTables>();
    auto* target = tables.get();
    // The job reads its own retained copy of the immutable snapshot; dropping
    // the tables stops and joins it.
    target->snapshot.emplace(state.base);
    target->base = &target->snapshot->project();
    target->job = std::async(std::launch::async, [target] {
        const auto& project = *target->base;
        const auto seal = [&]<class T>(std::optional<IndexedRecordTable<T>>& table, const std::vector<T>& rows) {
            if (target->stop) throw std::runtime_error("base table preparation stopped");
            table.emplace(IndexedRecordTable<T>::seal(std::span<const T>(rows)));
        };
        seal(target->references, project.references);
        seal(target->contributions, project.contributions);
        seal(target->symbols, project.symbols);
    });
    state.base_tables = std::move(tables);
}

ProjectChanges RevisionEditor::prepare_save(std::string description)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    std::optional<Project> storage;
    auto changes = detail::prepare_project_changes(state.base, flat(state.draft, storage, state.work), std::move(description), true);
    auto fence = std::make_unique<SaveFence>(SaveFence{state.position, changes.before_digest(), changes.after_digest()});
    state.prepared.swap(fence);
    return changes;
}

void RevisionEditor::mark_saved(ProjectSnapshot snapshot)
{
    ActiveEdit active(state_->active);
    auto& state = *state_;
    const auto& saved = snapshot.project();
    const auto& origin = state.base.project();
    const auto* fence = state.prepared.get();
    if (!fence || fence->position != state.position || fence->before_digest != origin.digest
        || fence->after_digest != saved.digest || origin.root != saved.root
        || origin.id != saved.id || !same(origin.image, saved.image)
        || state.draft.diff_configuration().local_text() != saved.diff_configuration.local_text())
        throw ValidationError("saved snapshot does not match the editor's prepared save");

    const ReferenceLocations locations(saved.references);
    auto undo = state.undo;
    auto redo = state.redo;
    refresh_locations(undo, locations);
    refresh_locations(redo, locations);
    // A table-backed draft keeps its families and owners: Save changes only the
    // snapshot bookkeeping and the locations of references whose rows moved.
    std::optional<ProjectReadView> kept;
    if (!state.draft.contiguous_project()) {
        const auto rows = state.draft.references();
        std::vector<ProjectReference> moved;
        static const ProjectReference unsaved;
        for (const auto& reference : rows) {
            const auto* found = locations.find(reference.id);
            const auto& location = found ? *found : unsaved;
            if (location.file == reference.file && location.line == reference.line) continue;
            auto refreshed = reference;
            refreshed.file = location.file;
            refreshed.line = location.line;
            moved.push_back(std::move(refreshed));
        }
        const auto* table = Access::indexed_storage(rows);
        if (moved.empty() || table) {
            ProjectReadView next = state.draft;
            if (!moved.empty()) {
                auto updated = *table;
                for (auto& reference : moved) {
                    const auto id = reference.id;
                    updated = updated.replace(id, std::move(reference));
                }
                Access::family<ProjectReference>(next) =
                    Access::indexed_rows<ProjectReference>(std::make_shared<const IndexedRecordTable<ProjectReference>>(std::move(updated)));
            }
            auto header = copy_header(state.draft);
            header->root = saved.root; header->files = saved.files; header->digest = saved.digest;
            header->mapping_digest = saved.mapping_digest;
            Access::set_header(next, std::move(header));
            kept = std::move(next);
        }
    }
    ProjectReadView next;
    if (kept) next = std::move(*kept);
    else {
        std::shared_ptr<Project> candidate;
        if (const auto* project = state.draft.contiguous_project()) candidate = std::make_shared<Project>(*project);
        else { ++state.work.materializations; candidate = std::make_shared<Project>(state.draft.materialize()); }
        candidate->root = saved.root;
        candidate->files = saved.files;
        candidate->digest = saved.digest;
        candidate->mapping_digest = saved.mapping_digest;
        for (auto& reference : candidate->references) refresh_location(reference, locations);
        // Contiguous drafts are retained whole as one private candidate.
        next = ProjectReadView::retain(Access::revision(std::move(candidate)));
    }

    state.base = std::move(snapshot);
    state.draft.swap(next);
    state.undo.swap(undo);
    state.redo.swap(redo);
    state.clean_position = state.position;
    state.prepared.reset();
}

void RevisionEditor::reset(ProjectSnapshot base)
{
    if (state_->active) throw ValidationError("editor operation is already in progress");
    auto replacement = std::make_unique<State>(std::move(base));
    replacement->work = state_->work;
    state_.swap(replacement);
}

} // namespace diffzilla::detail
