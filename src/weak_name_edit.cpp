#include "editor_execution.hpp"
#include "editor_history.hpp"

namespace diffzilla::detail
{
namespace
{
template <class T>
const T* find_record(const ProjectRecords<T>& rows, std::string_view id, const NativeTaskControl* control)
{
    if (rows.has_id_index())
        return rows.find_id(id);
    for (const auto& row : rows) {
        task_checkpoint(control);
        if (row.id == id)
            return &row;
    }
    return nullptr;
}
template <class T> bool unchanged_patch(const std::optional<T>& patch, const T& value)
{
    return !patch || *patch == value;
}
template <class T> bool unchanged_patch(const OptionalPatch<T>& patch, const std::optional<T>& value)
{
    if (std::holds_alternative<std::monostate>(patch))
        return true;
    if (const auto* next = std::get_if<T>(&patch))
        return value && *value == *next;
    return !value;
}
} // namespace

bool name_only_batch(const ProjectReadView& model, std::span<const Operation> operations,
                     const NativeTaskControl* control)
{
    if (!name_edit_context(model, control))
        return false;
    for (const auto& operation : operations) {
        task_checkpoint(control);
        const auto* update = std::get_if<SymbolOperation>(&operation.data());
        if (!update || update->mode != EditMode::Update)
            return false;
        const auto* current = find_record(model.symbols(), update->id, control);
        if (!current)
            return false;
        const auto& p = update->patch;
        if (p.lead || p.grow || p.absolute_module_id)
            return false;
        if (!unchanged_patch(p.contribution_id, current->contribution_id) || !unchanged_patch(p.rva, current->rva) ||
            !unchanged_patch(p.binding, current->binding) || !unchanged_patch(p.kind, current->kind) ||
            !unchanged_patch(p.size, current->size) || !unchanged_patch(p.type_id, current->type_id) ||
            !unchanged_patch(p.catalog_id, current->catalog_id) ||
            !unchanged_patch(p.provenance, current->provenance) ||
            !unchanged_patch(p.absolute_value, current->absolute_value))
            return false;
    }
    return true;
}
bool name_only_group(const ProjectReadView& model, const editor_history::ChangeGroup& group,
                     const NativeTaskControl* control)
{
    if (!group.modules.empty() || !group.references.empty() || group.symbols.empty() ||
        !name_edit_context(model, control))
        return false;
    for (const auto& change : group.symbols.records)
        if (!change.before || !change.after || change.before->id != change.id || change.after->id != change.id ||
            !same_symbol_except_names(*change.before, *change.after))
            return false;
    return true;
}

} // namespace diffzilla::detail
