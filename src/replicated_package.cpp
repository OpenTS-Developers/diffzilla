#include "replicated_package.hpp"
#include "diff_replica_routes.hpp"
#include "diff_replicated_object.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/replicated.hpp"
#include "text_format.hpp"
#include <algorithm>
#include <set>
namespace diffzilla::detail
{
namespace
{
void need(bool value, std::string_view why)
{
    if (!value)
        throw ValidationError("Replica package: " + std::string(why));
}
std::string storage(SectionKind k)
{
    switch (k) {
    case SectionKind::Code:
        return "code";
    case SectionKind::ReadOnlyData:
        return "rodata";
    case SectionKind::Data:
        return "data";
    case SectionKind::Bss:
        return "bss";
    }
    throw ValidationError("Replica package: unknown storage kind");
}
std::string storage(diff::Storage k)
{
    switch (k) {
    case diff::Storage::Code:
        return "code";
    case diff::Storage::ReadOnlyData:
        return "rodata";
    case diff::Storage::Data:
        return "data";
    case diff::Storage::Bss:
        return "bss";
    default:
        break;
    }
    throw ValidationError("Replica package: unknown home storage");
}
std::string boolean(bool v) { return v ? "true" : "false"; }
} // namespace
const std::map<std::string, ReplicaPackageRow>& replica_package_headers()
{
    static const std::map<std::string, ReplicaPackageRow> headers{
        {"replicated-groups-v1",
         {"id", "review", "policy", "linkage", "home_copy", "home_symbol", "home_unit", "home_owner", "home_rva",
          "size", "storage", "data_digest", "lifecycle_digest", "comparison_digest", "provenance", "address_identity",
          "initialization", "destruction", "runtime_scope"}},
        {"replicated-copies-v1",
         {"id", "group", "symbol", "native_unit", "unit_kind", "module", "unit", "owner", "owner_rva", "owner_size",
          "section", "alignment", "rva", "size", "storage", "name", "binding", "provenance"}},
        {"replicated-targets-v1",
         {"symbol", "group", "kind", "name", "output_symbol", "home_unit", "home_owner", "storage", "home_rva"}},
        {"replicated-omissions-v1",
         {"unit", "entity", "group", "role", "reference", "code", "name", "owner", "section", "module", "rva", "size",
          "reason"}},
        {"replicated-hidden-v1", {"unit", "symbol", "original"}}};
    return headers;
}
ReplicaPackageTables replica_package_tables(const ProjectReadView& model, const diff::ProjectReplicaRoutes& routes,
                                            ExportMode mode, const std::vector<ReplicaPackageUnit>& exported,
                                            const NativeTaskControl* control)
{
    task_checkpoint(control);
    ReplicaPackageTables tables;
    for (const auto& [name, header] : replica_package_headers())
        tables.emplace(name, std::vector<ReplicaPackageRow>{});
    const auto append = [&](const std::string& name, ReplicaPackageRow row) {
        need(row.size() == replica_package_headers().at(name).size(), "metadata record width mismatch");
        for (const auto& cell : row)
            validate_metadata_text(cell);
        tables.at(name).push_back(std::move(row));
    };
    const auto& summary = routes.summary;
    std::map<std::string_view, const Contribution*> contributions;
    for (const auto& c : model.contributions())
        contributions.emplace(c.id, &c);
    const auto records = replicated_definitions(model, {}, control);
    std::map<StableId, const ReplicatedDefinition*> groups;
    std::map<StableId, const ReplicatedPolicyRecord*> reviews;
    std::map<std::string_view, const ReplicatedCopy*> copies;
    for (const auto& g : records.groups)
        groups.emplace(g.id, &g);
    for (const auto& r : records.reviews)
        reviews.emplace(r.id, &r);
    for (const auto& c : summary.copies) {
        task_checkpoint(control);
        need(copies.emplace(c.id, &c).second, "duplicate reviewed copy");
        const auto found = contributions.find(c.owner);
        need(found != contributions.end(), "copy owner disappeared");
        const auto& owner = *found->second;
        append("replicated-copies-v1",
               {c.id, c.group, c.symbol, c.unit, c.unit_kind == ReplicatedUnitKind::Module ? "module" : "unit",
                c.module, mode == ExportMode::Physical ? c.module : c.unit, c.owner, hex(owner.rva.value),
                hex(owner.size), owner.section_id, owner.alignment ? hex(*owner.alignment) : "", hex(c.start.value),
                c.size ? hex(*c.size) : "", storage(c.storage), c.raw_name,
                c.binding == SymbolBinding::External ? "external" : "local", c.provenance});
    }
    for (const auto& g : summary.groups) {
        task_checkpoint(control);
        const auto& original = *groups.at(g.group);
        const auto& reviewed = *reviews.at(g.review);
        const auto& home = *copies.at(original.home_copy);
        need(reviewed.group == g.group && reviewed.policy == g.policy && reviewed.data_digest == g.data_digest &&
                 reviewed.lifecycle_digest == g.lifecycle_digest && reviewed.comparison_digest == g.comparison_digest,
             "reviewed group identity changed");
        const auto& ack = reviewed.acknowledgements;
        append("replicated-groups-v1",
               {g.group, g.review, g.policy == ReplicatedPolicy::Single ? "single" : "per-unit", original.linkage_name,
                original.home_copy, home.symbol, mode == ExportMode::Physical ? home.module : home.unit, home.owner,
                hex(home.start.value), home.size ? hex(*home.size) : "", storage(home.storage), g.data_digest,
                g.lifecycle_digest, g.comparison_digest, reviewed.provenance, boolean(ack.address_identity),
                boolean(ack.initialization), boolean(ack.destruction), boolean(ack.runtime_scope)});
    }
    for (const auto& [symbol, t] : diff::replica_targets(routes)) {
        task_checkpoint(control);
        append("replicated-targets-v1", {symbol, t.group, t.alias ? "alias" : "copy", t.name, t.output_symbol,
                                         t.home_unit, t.home_owner, storage(t.storage), hex(t.home_start.value)});
    }
    for (const auto& unit : exported) {
        for (const auto& o : diff::replica_omissions(routes, model, unit.unit)) {
            task_checkpoint(control);
            const auto owner = contributions.find(o.owner);
            const auto* c = owner == contributions.end() ? nullptr : owner->second;
            append("replicated-omissions-v1",
                   {unit.unit, o.entity, o.group, std::string(o.role), boolean(o.reference), boolean(o.code), o.name,
                    o.owner, c ? c->section_id : "", c ? c->module_id : "", hex(o.start.value), hex(o.size),
                    o.reason});
        }
        for (const auto& [id, original] : unit.symbols) {
            task_checkpoint(control);
            if (diff::replica_symbol_hidden(routes, model, unit.unit, original))
                append("replicated-hidden-v1", {unit.unit, id, original});
        }
    }
    for (auto& [name, rows] : tables) {
        (void)name;
        task_checkpoint(control);
        std::ranges::sort(rows);
        need(std::ranges::adjacent_find(rows) == rows.end(), "duplicate policy record");
    }
    task_progress(control, "replicated-package-ready", 1, 1);
    return tables;
}
} // namespace diffzilla::detail
