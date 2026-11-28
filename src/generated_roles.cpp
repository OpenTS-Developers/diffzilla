#include "diffzilla/generated_roles.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include <array>
#include <set>

namespace diffzilla
{
namespace
{
constexpr std::array<std::string_view, 9> role_names{"string-literal", "float-literal", "initializer", "terminator",
                                                     "static-local",   "static-guard",  "eh-data",     "eh-funclet",
                                                     "label"};
[[noreturn]] void fail(std::string_view id, std::string_view problem)
{
    throw ValidationError("generated role " + std::string(id) + ": " + std::string(problem));
}
void need(bool yes, std::string_view id, std::string_view problem)
{
    if (!yes) fail(id, problem);
}
nlohmann::json detail_object(std::string_view text, std::string_view id)
{
    need(text.size() <= 4096, id, "detail exceeds 4096 bytes");
    std::set<std::string> keys;
    auto value = nlohmann::json::parse(
        text,
        [&](int depth, nlohmann::json::parse_event_t event, nlohmann::json& parsed) {
            if (event == nlohmann::json::parse_event_t::object_start) need(depth == 0, id, "nested detail is unsupported");
            if (event == nlohmann::json::parse_event_t::array_start) fail(id, "arrays in detail are unsupported");
            if (event == nlohmann::json::parse_event_t::key)
                need(keys.insert(parsed.get<std::string>()).second, id, "duplicate detail key");
            return true;
        },
        false);
    need(value.is_object() && value.size() == 3 && value.contains("version") && value.contains("role") &&
             value.contains("owner"),
         id, "detail has missing or unknown fields");
    need(value["version"].is_number_integer() && value["version"] == 1, id, "unsupported detail version");
    need(value["role"].is_string() && value["owner"].is_string(), id, "role and owner must be strings");
    return value;
}
template <class P> GeneratedRoles parse(const P& p, GeneratedRoleLimits requested, const NativeTaskControl* control)
{
    GeneratedRoles out;
    const GeneratedRoleLimits defaults;
    const GeneratedRoleLimits limits{std::min(requested.roles, defaults.roles),
                                     std::min(requested.visited_records, defaults.visited_records)};
    const auto visit = [&] {
        detail::task_checkpoint(control);
        if (out.visited_records >= limits.visited_records) throw ExportLimitError("Generated role visit budget exceeded");
        ++out.visited_records;
    };
    const auto feature = p.required_features.find("generated-symbol-roles");
    const bool enabled = p.schema_version >= 3 && feature != p.required_features.end() && feature->second == 1;
    need(feature == p.required_features.end() || enabled, p.id, "unsupported generated-symbol-roles feature");
    std::map<std::string_view, SymbolKind> kinds;
    if (enabled)
        for (const auto& symbol : p.symbols) {
            visit();
            kinds.emplace(symbol.id, symbol.kind);
        }
    std::set<std::string_view> ids;
    for (const auto& table : p.extra_tables) {
        visit();
        if (!table.path.starts_with("evidence/")) continue;
        for (const auto& row : table.rows) {
            visit();
            if (row.size() < 2 || !is_generated_role_evidence_kind(row[1])) continue;
            need(enabled, row[0], "requires schema 3 and generated-symbol-roles = 1");
            need(row.size() == 6 && table.header == metadata_schema(MetadataKind::Evidence).header, row[0],
                 "Invalid verification record in the mapping");
            need(row[1] == "generated-role-v1", row[0], "The generated-role record version is unsupported");
            need(!row[0].empty() && ids.insert(row[0]).second, row[0], "empty or duplicate stable ID");
            need(!row[3].empty() && !row[4].empty(), row[0], "record needs provenance");
            need(kinds.contains(row[2]), row[0], "entity must be an existing symbol");
            need(out.roles.size() < limits.roles, row[0], "role limit exceeded");
            const auto j = detail_object(row[5], row[0]);
            const auto role = parse_generated_role(j["role"].get<std::string>());
            need(role.has_value(), row[0], "unknown generated role");
            const auto owner = j["owner"].get<std::string>();
            switch (generated_role_owner(*role)) {
            case GeneratedOwner::None: need(owner.empty(), row[0], "this role has no owner"); break;
            case GeneratedOwner::Function:
                need(kinds.contains(owner) && kinds.at(owner) == SymbolKind::Function, row[0],
                     "owner must be an existing function symbol");
                break;
            case GeneratedOwner::Data:
                need(kinds.contains(owner) && kinds.at(owner) == SymbolKind::Data, row[0],
                     "owner must be an existing data symbol");
                break;
            }
            need(owner != row[2], row[0], "a symbol cannot own itself");
            const auto [at, added] = out.roles.emplace(row[2], GeneratedRoleRecord{row[0], row[2], owner, *role});
            need(added, row[0], "symbol already has a generated role");
        }
    }
    return out;
}
} // namespace

bool is_generated_role_evidence_kind(std::string_view name) noexcept
{
    return name.starts_with("generated-role-v");
}
std::string_view generated_role_name(GeneratedRole role) noexcept
{
    return role_names[static_cast<std::size_t>(role)];
}
std::optional<GeneratedRole> parse_generated_role(std::string_view name) noexcept
{
    for (std::size_t i = 0; i < role_names.size(); ++i)
        if (role_names[i] == name) return static_cast<GeneratedRole>(i);
    return std::nullopt;
}
GeneratedOwner generated_role_owner(GeneratedRole role) noexcept
{
    switch (role) {
    case GeneratedRole::StaticLocal:
    case GeneratedRole::StaticGuard:
    case GeneratedRole::EhData:
    case GeneratedRole::EhFunclet: return GeneratedOwner::Function;
    case GeneratedRole::Initializer:
    case GeneratedRole::Terminator: return GeneratedOwner::Data;
    default: return GeneratedOwner::None;
    }
}
GeneratedRoles generated_roles(const Project& p, GeneratedRoleLimits limits, const NativeTaskControl* control)
{
    return parse(p, limits, control);
}
GeneratedRoles generated_roles(const ProjectReadView& p, GeneratedRoleLimits limits, const NativeTaskControl* control)
{
    if (!p.valid() || !p.structurally_validated())
        throw ValidationError("Reading generated roles requires a structurally validated mapping");
    return parse(detail::ProjectReadFields(p), limits, control);
}
} // namespace diffzilla
