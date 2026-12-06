#include "diff_replica_routes.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::diff
{
namespace
{
template<class T> const T* find(const ProjectRecords<T>& records, std::string_view id)
{
    if (records.has_id_index()) return records.find_id(id);
    const auto at = std::ranges::find(records, id, &T::id);
    return at == records.end() ? nullptr : &*at;
}
// Rows of a retained view keep no ID index; the project's fixed index finds them instead of a scan.
template<class T> const T* find(const ProjectReadView& model, const ProjectRecords<T>& records, std::string_view id)
{
    if constexpr (name_indexed_by_id<T>)
        if (!records.has_id_index())
            if (const auto index = model.fixed_name_index()) return find_by_id(index.get(), records, id);
    return find(records, id);
}
Storage storage(SectionKind kind)
{
    switch (kind) {
    case SectionKind::Code: return Storage::Code;
    case SectionKind::ReadOnlyData: return Storage::ReadOnlyData;
    case SectionKind::Data: return Storage::Data;
    case SectionKind::Bss: return Storage::Bss;
    }
    throw ValidationError("Invalid diff storage kind");
}
} // namespace


std::shared_ptr<const ProjectReplicaRoutes> project_replica_routes(const ProjectReadView& model, const PeImage& image,
                                                                   const NativeTaskControl* control)
{
    return project_replica_routes(model, image, ExportMode::Unfolded, control);
}

std::shared_ptr<const ProjectReplicaRoutes> project_replica_routes(const ProjectReadView& model, const PeImage& image,
                                                                   ExportMode mode, const NativeTaskControl* control)
{
    if (!model.required_features().contains("replicated-definitions")) return nullptr;
    try {
        // The source is local: the borrowed image never outlives this call.
        const auto source = prepare_replicated_source(
            model, std::shared_ptr<const PeImage>(std::shared_ptr<const PeImage>{}, &image), mode, {}, control);
        auto routes = std::make_shared<ProjectReplicaRoutes>();
        routes->model = model;
        routes->image_sha256 = source.summary().image_sha256;
        routes->rules = source.rules();
        routes->index_cuts();
        routes->summary = source.summary();
        routes->stale_notes = std::make_shared<const std::map<StableId, std::string, std::less<>>>(
            replica_stale_notes(*routes));
        for (const auto& [id, definition] : routes->rules.definitions) {
            (void)id;
            detail::task_checkpoint(control);
            const auto* owner = find(model, model.contributions(), definition.home_owner);
            if (!owner) throw ValidationError("Replica home owner disappeared: " + definition.home_owner);
            routes->home_storage.emplace(definition.home_owner, storage(owner->kind));
        }
        return routes;
    } catch (const ReplicatedDiffUnavailable&) {
        throw;
    } catch (const ValidationError& error) {
        throw ReplicatedDiffUnavailable(error.what());
    }
}

const detail::ReplicatedExportAlias* replica_alias(const ProjectReplicaRoutes& routes, std::string_view id)
{
    const auto at = routes.rules.aliases.find(id);
    return at == routes.rules.aliases.end() ? nullptr : &at->second;
}
const detail::ReplicatedExportDefinition* replica_definition(const ProjectReplicaRoutes& routes, std::string_view id)
{
    const auto at = routes.rules.definitions.find(id);
    return at == routes.rules.definitions.end() ? nullptr : &at->second;
}
// A placed alias has its own definition only as the representative output of a
// non-root name, in the home unit; every other alias coalesces into an output.
bool replica_alias_output(const detail::ReplicatedExportAlias& alias)
{
    return alias.output_symbol != alias.home_symbol && alias.representative == alias.symbol;
}
bool replica_alias_defined(const detail::ReplicatedExportAlias& alias, std::string_view unit)
{
    return alias.home_unit == unit && replica_alias_output(alias);
}
ReplicaTarget replica_target(const ProjectReplicaRoutes& routes, const detail::ReplicatedExportAlias* alias,
                             const detail::ReplicatedExportDefinition* definition)
{
    ReplicaTarget t;
    if (alias) {
        t = {alias->symbol, alias->group, alias->output_symbol, alias->home_unit, alias->home_owner, alias->name,
             Storage::Data, alias->home_start, true};
    } else {
        t = {definition->home_symbol, definition->group, definition->home_symbol, definition->home_unit,
             definition->home_owner, definition->name, Storage::Data, definition->home_start, false};
    }
    t.storage = routes.home_storage.at(t.home_owner);
    return t;
}

const ReplicatedObjectSummary& replica_summary(const ProjectReplicaRoutes& routes) { return routes.summary; }

std::vector<std::pair<StableId, ReplicaTarget>> replica_targets(const ProjectReplicaRoutes& routes)
{
    std::vector<std::pair<StableId, ReplicaTarget>> out;
    for (const auto& [id, definition] : routes.rules.definitions)
        out.emplace_back(id, replica_target(routes, nullptr, &definition));
    for (const auto& [id, alias] : routes.rules.aliases) out.emplace_back(id, replica_target(routes, &alias, nullptr));
    return out;
}

void apply_replica_target(Reference& field, const ReplicaTarget& target, std::string_view unit,
                          std::uint32_t image_base, const std::function<void(std::string_view)>& diagnose)
{
    const auto projected = std::int64_t(target.home_start.value) + field.addend;
    if (projected < 0 || projected > std::int64_t(UINT32_MAX) - std::int64_t(image_base)) {
        diagnose("Projected replica expression leaves PE32 coordinates");
        return;
    }
    field.target_name = target.name;
    field.native_target = target.output_symbol;
    field.mapped_own_static = false; // The policy's single definition is what the field names now.
    field.target_address = std::uint64_t(image_base) + target.home_start.value;
    field.target_storage = target.home_unit == unit ? std::optional{target.storage} : std::optional<Storage>{};
    field.local_target_offset.reset();
}

void apply_replica_weak_fallback(Reference& field, const ReplicaTarget& target, std::string_view unit)
{
    const bool defined = target.home_unit == unit;
    field.weak_target->fallback_location = defined ? Location::Defined : Location::Undefined;
    field.weak_target->fallback_storage = defined ? std::optional{target.storage} : std::optional<Storage>{};
}

std::vector<StableId> replica_moved_outputs(const ProjectReplicaRoutes& routes, const ProjectReadView& model,
                                            const ComparisonUnit& unit)
{
    std::vector<StableId> moved;
    for (const auto& [id, alias] : routes.rules.aliases) {
        if (!replica_alias_defined(alias, unit.id)) continue;
        const auto* symbol = find(model, model.symbols(), id);
        const auto* owner = symbol ? find(model, model.contributions(), symbol->contribution_id) : nullptr;
        if (!owner || owner->module_id != unit.module_id) moved.push_back(id);
    }
    return moved;
}

bool replica_weak_context(const ProjectReplicaRoutes& routes, std::string_view declaration, std::string_view target)
{
    return routes.rules.weak.contains(declaration) &&
           (routes.rules.definitions.contains(target) || routes.rules.aliases.contains(target));
}

void ProjectReplicaRoutes::index_cuts()
{
    cuts_by_unit.clear();
    for (std::size_t i = 0; i < rules.cuts.size(); ++i)
        cuts_by_unit[rules.cuts[i].unit].copies.push_back(i);
    for (std::size_t i = 0; i < rules.role_cuts.size(); ++i)
        if (rules.role_cuts[i].entity_kind == ReplicatedEntityKind::Symbol)
            cuts_by_unit[rules.role_cuts[i].unit].roles.push_back(i);
}

bool replica_symbol_hidden(const ProjectReplicaRoutes& routes, std::string_view unit, std::string_view symbol)
{
    if (const auto* alias = replica_alias(routes, symbol)) return !replica_alias_defined(*alias, unit);
    const auto at = routes.cuts_by_unit.find(unit);
    if (at == routes.cuts_by_unit.end()) return false;
    const auto* found = find(routes.model, routes.model.symbols(), symbol);
    const auto inside = [&](const auto& cut) {
        return found && found->rva && found->contribution_id == cut.owner && found->rva->value >= cut.start.value &&
               found->rva->value < std::uint64_t(cut.start.value) + cut.size;
    };
    for (const auto index : at->second.copies) {
        const auto& cut = routes.rules.cuts[index];
        if (cut.symbol == symbol || inside(cut)) return true;
    }
    // A cut can omit one symbol and any labels within its extent.
    for (const auto index : at->second.roles) {
        const auto& cut = routes.rules.role_cuts[index];
        if (cut.entity == symbol || inside(cut)) return true;
    }
    return false;
}

std::vector<ReplicaOmission> replica_omissions(const ProjectReplicaRoutes& routes, std::string_view unit)
{
    const auto& model = routes.model;
    std::map<std::string_view, const detail::ReplicatedExportDefinition*> groups;
    for (const auto& [id, definition] : routes.rules.definitions) {
        (void)id;
        groups.emplace(definition.group, &definition);
    }
    const auto unit_name = [&](std::string_view id) {
        const auto* module = find(model, model.modules(), id);
        return module ? module->name : std::string(id);
    };
    const auto describe = [&](ReplicaOmission& omission) {
        const auto found = groups.find(omission.group);
        if (found == groups.end()) {
            omission.reason = "Single policy";
            return;
        }
        omission.home_unit = found->second->home_unit;
        omission.linkage_name = found->second->name;
        omission.reason = replica_label(omission.linkage_name, unit_name(omission.home_unit), true);
    };
    const auto symbol_name = [&](std::string_view id, bool& code) {
        const auto* symbol = find(model, model.symbols(), id);
        code = symbol && symbol->kind == SymbolKind::Function;
        return symbol ? symbol->name : std::string(id);
    };
    std::vector<ReplicaOmission> out;
    for (const auto& cut : routes.rules.cuts) {
        if (!unit.empty() && cut.unit != unit) continue;
        ReplicaOmission o{cut.symbol, cut.unit, cut.owner, cut.group, false, false, "copy", cut.start, cut.size};
        o.name = symbol_name(cut.symbol, o.code);
        describe(o);
        out.push_back(std::move(o));
    }
    for (const auto& cut : routes.rules.role_cuts) {
        if (!unit.empty() && cut.unit != unit) continue;
        static constexpr std::string_view roles[] = {"initializer", "initializer-helper", "destructor", "destructor-helper",
                                                     "initializer-storage", "destructor-storage", "initializer-slot"};
        const auto kind = static_cast<std::size_t>(cut.kind);
        ReplicaOmission o{cut.entity, cut.unit, cut.owner, cut.group, cut.entity_kind == ReplicatedEntityKind::Reference,
                          false, kind < std::size(roles) ? roles[kind] : "role", cut.start, cut.size};
        if (o.reference) {
            const auto* field = find(model, model.references(), cut.entity);
            bool code = false;
            o.name = (field ? symbol_name(field->target_id, code) : std::string(cut.entity)) + " slot";
        } else
            o.name = symbol_name(cut.entity, o.code);
        describe(o);
        out.push_back(std::move(o));
    }
    std::ranges::sort(out, [](const auto& a, const auto& b) { return std::tie(a.start.value, a.entity) < std::tie(b.start.value, b.entity); });
    return out;
}

std::map<StableId, std::string, std::less<>> replica_kept_groups(const ProjectReplicaRoutes& routes, std::string_view unit,
                                                                 const Object& object)
{
    std::set<std::string_view> statics;
    for (const auto& symbol : object.symbols())
        if (!symbol.section_symbol && !symbol.marker() && symbol.location == Location::Defined && symbol.storage_class == 3)
            statics.insert(symbol.name);
    std::map<StableId, std::string, std::less<>> kept;
    if (statics.empty()) return kept;
    for (const auto& cut : routes.rules.cuts) {
        if (cut.unit != unit) continue;
        const auto definition = routes.rules.definitions.find(cut.symbol);
        if (definition != routes.rules.definitions.end() && definition->second.home_unit != unit &&
            statics.contains(definition->second.name))
            kept.emplace(definition->second.group, definition->second.name);
    }
    return kept;
}
ProjectReplicaRoutes replica_routes_without(const ProjectReplicaRoutes& routes,
                                            const std::map<StableId, std::string, std::less<>>& groups)
{
    auto out = routes;
    const auto dropped = [&](const auto& item) { return groups.contains(item.group); };
    std::erase_if(out.rules.definitions, [&](const auto& item) { return dropped(item.second); });
    std::erase_if(out.rules.aliases, [&](const auto& item) { return dropped(item.second); });
    std::erase_if(out.rules.weak, [&](const auto& item) { return dropped(item.second); });
    std::erase_if(out.rules.cuts, dropped);
    std::erase_if(out.rules.role_cuts, dropped);
    out.index_cuts();
    return out;
}
const detail::ReplicatedExportDefinition* replica_group_named(const ProjectReplicaRoutes& routes, std::string_view name)
{
    for (const auto& [id, definition] : routes.rules.definitions)
        if (definition.name == name && definition.home_symbol == id) return &definition;
    return nullptr;
}

std::map<StableId, std::string, std::less<>> replica_stale_notes(const ProjectReplicaRoutes& routes)
{
    std::map<StableId, std::string, std::less<>> notes;
    for (const auto& group : routes.summary.stale) {
        const auto note = "The replicated policy for " + group.linkage_name + " is stale: " + group.reason +
                          ". It is not applied, so this compares as recorded until the group is reviewed again";
        for (const auto& member : group.members) notes.emplace(member, note);
    }
    return notes;
}
} // namespace diffzilla::diff
