#include "diff_project.hpp"
#include "data_view.hpp"
#include "switch_storage_v2.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::diff
{
namespace
{
thread_local std::uint64_t projection_rows = 0;
template <class T> const T* find(const ProjectRecords<T>& rows, std::string_view id)
{
    if (rows.has_id_index())
        return rows.find_id(id);
    const auto at = std::ranges::find(rows, id, &T::id);
    return at == rows.end() ? nullptr : &*at;
}
} // namespace
std::uint64_t definition_projection_rows() noexcept { return projection_rows; }
std::vector<ComparisonUnit> project_comparison_units(const ProjectReadView& public_model,
                                                     const NativeTaskControl* control)
{
    const auto model = public_model;
    if (!model.structurally_validated())
        throw ValidationError("Unit inventory requires a validated mapping");
    std::set<StableId> explicit_modules;
    std::vector<ComparisonUnit> out;
    for (const auto& unit : model.comparison_units()) {
        detail::task_checkpoint(control);
        explicit_modules.insert(unit.module_id);
        out.push_back(unit);
    }
    for (const auto& module : model.modules()) {
        detail::task_checkpoint(control);
        if (!explicit_modules.contains(module.id)) {
            out.push_back({module.id, module.id, module.name, module.object_path, {}, {}, {}});
        }
    }
    std::ranges::sort(out, {}, &ComparisonUnit::id);
    return out;
}
std::vector<StableId> project_definition_selectors(const ProjectReadView& model, const ComparisonUnit& unit,
                                                   const ProjectReplicaRoutes* routes, bool owns_layout,
                                                   const NativeTaskControl* control)
{
    // This runs once per unit, so it reads only this unit's symbols and the fold groups of their contributions.
    // The project's index knows which groups are active; a view without one works it out here.
    std::vector<StableId> out;
    const auto checkpoint = [&] { detail::task_checkpoint(control); };
    const auto append = [&](const StableId& id) { out.push_back(id); };
    const auto index = model.fixed_name_index();
    std::vector<std::pair<std::string_view, const FoldGroup*>> computed;
    if (!index) {
        std::set<StableId> active;
        for (const auto& emission : model.fold_emissions()) {
            checkpoint();
            if (emission.enabled)
                if (const auto* member = find(model.fold_members(), emission.member_id))
                    active.insert(member->group_id);
        }
        for (const auto& group : model.fold_groups()) {
            checkpoint();
            if (active.contains(group.id)) computed.emplace_back(group.contribution_id, &group);
        }
        std::ranges::stable_sort(computed, {}, [](const auto& row) { return row.first; });
    }
    const auto& active_groups = index ? index->active_fold_groups : computed;
    const auto replaced_by_fold = [&](const ProjectSymbol& symbol) {
        for (const auto& [unused, group] : rows_named(active_groups, symbol.contribution_id))
            if (symbol.rva->value >= group->start.value && symbol.rva->value < std::uint64_t(group->start.value) + group->size)
                return true;
        return false;
    };
    const auto select = [&](const ProjectSymbol& symbol) {
        checkpoint();
        bool replaced = replaced_by_fold(symbol);
        if (!replaced && routes)
            replaced = replica_symbol_hidden(*routes, model, unit.id, symbol.id);
        if (!replaced)
            append(symbol.id);
    };
    if (owns_layout) {
        if (index)
            for (const auto& [unused, symbol] : rows_named(index->symbols_by_module, unit.module_id)) select(*symbol);
        else
            for (const auto& symbol : model.symbols()) {
                checkpoint();
                const auto* owner = find(model.contributions(), symbol.contribution_id);
                if (symbol.rva && owner && owner->module_id == unit.module_id) select(symbol);
            }
    }
    if (owns_layout && routes)
        for (const auto& id : replica_moved_outputs(*routes, model, unit)) {
            checkpoint();
            append(id);
        }
    for (const auto& emission : model.fold_emissions()) {
        checkpoint();
        if (emission.enabled && emission.unit_id == unit.id)
            append(emission.id);
    }
    return out;
}
std::optional<StableId> project_definition_view_owner(const ProjectReadView& model, const PeImage& image,
                                                      const ProjectSymbol& symbol, const NativeTaskControl* control,
                                                      detail::FunctionStorageReads* storage)
{
    if (symbol.kind != SymbolKind::Data)
        return {};
    if (const auto view = detail::ordinary_data_view_layout(model, symbol.id, control); view && !view->is_owner)
        return view->owner_id;
    if(!storage) projection_rows+=model.symbols().size()+model.contributions().size();
    if (const auto view = storage ? storage->member(symbol.id, control)
                                  : detail::function_storage_member_layout(model, image, symbol.id, control))
        return view->function_id;
    if (!symbol.rva || symbol.contribution_id.empty())
        return {};
    const auto names = model.fixed_name_index();
    const auto* owner = find_by_id(names.get(), model.contributions(), symbol.contribution_id);
    if (!owner || owner->kind != SectionKind::Code)
        return {};
    const ProjectSymbol* host = nullptr;
    for (const auto& candidate : model.symbols()) {
        detail::task_checkpoint(control);
        if (candidate.kind != SymbolKind::Function || candidate.contribution_id != symbol.contribution_id ||
            !candidate.rva || !candidate.size || candidate.rva->value > symbol.rva->value ||
            std::uint64_t(symbol.rva->value) >= std::uint64_t(candidate.rva->value) + *candidate.size)
            continue;
        if (!host || candidate.rva->value > host->rva->value)
            host = &candidate;
    }
    return host ? std::optional{host->id} : std::nullopt;
}
} // namespace diffzilla::diff
