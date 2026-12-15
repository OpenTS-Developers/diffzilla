#include "diffzilla/replicated.hpp"
#include "review_work.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include "replicated_limits.hpp"
#include <algorithm>
#include <atomic>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla
{
bool is_replicated_evidence_kind(std::string_view name) noexcept
{
    return name.starts_with("replicated-definition-v") || name.starts_with("replicated-copy-v") ||
           name.starts_with("replicated-role-v") || is_replicated_review_evidence_kind(name);
}
bool is_replicated_review_evidence_kind(std::string_view name) noexcept
{
    return name.starts_with("replicated-policy-review-v") || name.starts_with("replicated-policy-pair-v") ||
           name.starts_with("replicated-policy-alias-v");
}
namespace
{
using Json = nlohmann::json;
using Ids = std::set<std::string_view>;
void need(bool yes, std::string_view id, std::string_view why)
{
    if (!yes)
        throw ValidationError("replicated mapping '" + std::string(id) + "': " + std::string(why));
}
struct Budget {
    ReplicatedDefinitions& out;
    ReplicatedLimits limits;
    const NativeTaskControl* control;
    void step()
    {
        detail::task_checkpoint(control);
        if (out.visited_records >= limits.visited_records)
            throw ExportLimitError("Replicated mapping work budget exceeded");
        ++out.visited_records;
    }
    void text(std::size_t n)
    {
        if (n > limits.retained_bytes / 2)
            throw ExportLimitError("Replicated mapping memory budget exceeded");
        charge(2 * n);
    }
    void charge(std::size_t n)
    {
        if (n > limits.retained_bytes || out.retained_bytes > limits.retained_bytes - n)
            throw ExportLimitError("Replicated mapping memory budget exceeded");
        out.retained_bytes += n;
    }
};
Json object(std::string_view text, std::string_view id, std::initializer_list<std::string_view> fields)
{
    need(text.size() <= 4096, id, "detail exceeds 4096 bytes");
    std::set<std::string> keys;
    auto value = Json::parse(
        text,
        [&](int depth, Json::parse_event_t event, Json& item) {
            if (event == Json::parse_event_t::object_start)
                need(depth == 0, id, "nested detail is unsupported");
            if (event == Json::parse_event_t::array_start)
                need(false, id, "arrays in detail are unsupported");
            if (event == Json::parse_event_t::key)
                need(keys.insert(item.get<std::string>()).second, id, "duplicate detail key");
            return true;
        },
        false);
    need(value.is_object() && value.size() == fields.size(), id, "missing or unknown detail field");
    for (auto field : fields)
        need(value.contains(std::string(field)), id, "missing or unknown detail field");
    need(value["version"].is_number_integer() && value["version"] == 1, id, "unsupported detail version");
    return value;
}
std::string text(const Json& value, std::string_view key, std::string_view id, bool empty = false)
{
    const auto& node = value.at(std::string(key));
    need(node.is_string(), id, "detail field requires a string");
    const auto& result = node.get_ref<const std::string&>();
    need((empty || !result.empty()) && result.size() <= 4096, id, "empty or oversized detail string");
    need(std::ranges::none_of(result, [](unsigned char c) { return c < 32 || c == 127; }), id,
         "control in detail string");
    validate_metadata_text(result);
    return result;
}
ReplicatedUnitKind unit_kind(const Json& j, std::string_view id)
{
    const auto value = text(j, "unit_kind", id);
    need(value == "module" || value == "unit", id, "unknown unit kind");
    return value == "module" ? ReplicatedUnitKind::Module : ReplicatedUnitKind::Unit;
}
template <class Range> auto select(const Range& rows, const Ids& requested, Budget& b)
{
    using T = std::ranges::range_value_t<Range>;
    std::map<std::string_view, const T*> result;
    if (requested.empty())
        return result;
    if constexpr (requires {
                      rows.has_id_index();
                      rows.find_id(std::string_view{});
                  }) {
        if (rows.has_id_index()) {
            for (auto id : requested) {
                b.step();
                if (const auto* row = rows.find_id(id)) {
                    b.charge(128);
                    result.emplace(row->id, row);
                }
            }
            return result;
        }
    }
    for (const auto& row : rows) {
        b.step();
        if (requested.contains(row.id)) {
            need(!result.contains(row.id), row.id, "duplicate mapping dependency");
            b.charge(128);
            result.emplace(row.id, &row);
        }
    }
    return result;
}
template <class Map> const auto& get(const Map& rows, std::string_view id, std::string_view owner)
{
    const auto at = rows.find(id);
    need(at != rows.end(), owner, "missing mapping dependency");
    return *at->second;
}
bool function_role(ReplicatedRoleKind role)
{
    return role == ReplicatedRoleKind::Initializer || role == ReplicatedRoleKind::InitializerHelper ||
           role == ReplicatedRoleKind::Destructor || role == ReplicatedRoleKind::DestructorHelper;
}
bool root_role(ReplicatedRoleKind role)
{
    return role == ReplicatedRoleKind::Initializer || role == ReplicatedRoleKind::Destructor;
}
bool initialization(ReplicatedRoleKind role)
{
    return role == ReplicatedRoleKind::Initializer || role == ReplicatedRoleKind::InitializerHelper ||
           role == ReplicatedRoleKind::InitializerStorage || role == ReplicatedRoleKind::InitializerSlot;
}
ReplicatedRoleKind role_kind(std::string_view name, std::string_view id)
{
    for (const auto& [key, value] : {std::pair{"initializer", ReplicatedRoleKind::Initializer},
                                     {"initializer-helper", ReplicatedRoleKind::InitializerHelper},
                                     {"destructor", ReplicatedRoleKind::Destructor},
                                     {"destructor-helper", ReplicatedRoleKind::DestructorHelper},
                                     {"initializer-storage", ReplicatedRoleKind::InitializerStorage},
                                     {"destructor-storage", ReplicatedRoleKind::DestructorStorage},
                                     {"initializer-slot", ReplicatedRoleKind::InitializerSlot}})
        if (name == key)
            return value;
    need(false, id, "unknown lifecycle role");
    return {};
}
std::atomic<std::size_t> byte_limit_for_testing{0};
// The limits a read works under: each request, scaled by the size of the mapping.
template <class P> ReplicatedLimits effective_limits(const P& p, const ReplicatedLimits& requested) noexcept
{
    const ReplicatedLimits defaults;
    const auto rows = detail::mapping_rows(p);
    ReplicatedLimits limits;
    limits.visited_records = detail::scaled_visit_limit(requested.visited_records, defaults.visited_records, rows);
    limits.retained_bytes = detail::scaled_byte_limit(requested.retained_bytes, defaults.retained_bytes, rows);
    if (const auto lower = byte_limit_for_testing.load(); lower && requested.retained_bytes == defaults.retained_bytes)
        limits.retained_bytes = lower;
    limits.groups = detail::scaled_record_limit(requested.groups, defaults.groups, rows);
    limits.copies = detail::scaled_record_limit(requested.copies, defaults.copies, rows);
    limits.roles = detail::scaled_record_limit(requested.roles, defaults.roles, rows);
    return limits;
}
// Every limit only grows as a read goes on, so a finished read passes under any limits its final counts fit.
bool within(const ReplicatedDefinitions& read, const ReplicatedLimits& limits) noexcept
{
    return read.visited_records <= limits.visited_records && read.retained_bytes <= limits.retained_bytes &&
           read.groups.size() <= limits.groups && read.reviews.size() <= limits.groups &&
           read.copies.size() <= limits.copies && read.roles.size() <= limits.roles &&
           read.correspondences.size() <= limits.roles && read.aliases.size() <= limits.roles;
}
void report_captured(const ReplicatedDefinitions& out, const NativeTaskControl* control)
{
    detail::task_progress(control, "replicated-mapping-captured",
                          out.groups.size() + out.copies.size() + out.roles.size());
}
struct Reuse {
    std::size_t depth = 0;
    std::optional<ProjectReadView> model;
    std::optional<ReplicatedDefinitions> records;
};
thread_local Reuse reuse;
template <class P> ReplicatedDefinitions parse(const P& p, ReplicatedLimits requested, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    ReplicatedDefinitions out;
    Budget b{out, effective_limits(p, requested), control};
    b.charge(sizeof(out));
    const auto feature = p.required_features.find("replicated-definitions");
    const bool enabled =
        p.schema_version >= 3 && feature != p.required_features.end() && feature->second == 1;
    need(feature == p.required_features.end() || enabled, p.id, "unsupported replicated-definitions feature");
    std::set<std::string_view> record_ids;
    for (const auto& table : p.extra_tables) {
        b.step();
        if (!table.path.starts_with("evidence/"))
            continue;
        for (const auto& row : table.rows) {
            b.step();
            if (row.size() < 2 || !is_replicated_evidence_kind(row[1]))
                continue;
            need(row.size() == 6 && enabled, row.empty() ? p.id : row[0],
                 "Replicated verification records require project schema 3 and feature version 1");
            need(!row[0].empty() && record_ids.insert(row[0]).second, row[0],
                 "empty or duplicate replicated record ID");
            need(!row[2].empty() && !row[3].empty() && !row[4].empty(), row[0], "record needs entity and provenance");
            // Reserve dependency-set and association-index nodes before collecting them.
            b.charge(2048);
            for (const auto& field : row) {
                need(field.size() <= 4096, row[0], "record field exceeds 4096 bytes");
                b.charge(2 * field.size() + 64);
            }
            if (row[1] == "replicated-definition-v1") {
                need(out.groups.size() < b.limits.groups, row[0], "group limit exceeded");
                const auto j = object(row[5], row[0], {"version", "linkage", "home", "policy", "verification_digest"});
                ReplicatedDefinition g;
                g.id = row[0];
                g.home_symbol = row[2];
                g.linkage_name = text(j, "linkage", g.id);
                g.home_copy = text(j, "home", g.id);
                g.verification_digest = text(j, "verification_digest", g.id, true);
                need(g.verification_digest.empty() ||
                         (g.verification_digest.size() == 64 && std::ranges::all_of(g.verification_digest,
                                                                                    [](unsigned char c) {
                                                                                        return (c >= '0' && c <= '9') ||
                                                                                               (c >= 'a' && c <= 'f');
                                                                                    })),
                     g.id, "verification digest must be empty or 64 lowercase hexadecimal digits");
                const auto policy = text(j, "policy", g.id);
                need(policy == "per-unit" || policy == "single", g.id, "unknown emission policy");
                g.policy = policy == "single" ? ReplicatedPolicy::Single : ReplicatedPolicy::PerUnit;
                g.provenance = row[3] + ":" + row[4];
                b.charge(2 * sizeof(g));
                out.groups.push_back(std::move(g));
            } else if (row[1] == "replicated-copy-v1") {
                need(out.copies.size() < b.limits.copies, row[0], "copy limit exceeded");
                const auto j = object(row[5], row[0], {"version", "group", "unit_kind", "unit"});
                ReplicatedCopy c;
                c.id = row[0];
                c.symbol = row[2];
                c.group = text(j, "group", c.id);
                c.unit_kind = unit_kind(j, c.id);
                c.unit = text(j, "unit", c.id);
                c.provenance = row[3] + ":" + row[4];
                b.charge(2 * sizeof(c));
                out.copies.push_back(std::move(c));
            } else if (row[1] == "replicated-policy-review-v1") {
                need(out.reviews.size() < b.limits.groups, row[0], "policy review limit exceeded");
                const auto j = object(row[5], row[0],
                                      {"version", "home", "policy", "linkage", "image_sha256", "data_digest",
                                       "lifecycle_digest", "comparison_digest", "address_identity", "initialization",
                                       "destruction", "runtime_scope", "nonhome_initializers", "nonhome_destructors",
                                       "nonhome_slots", "suppress_all_initializers"});
                ReplicatedPolicyRecord r;
                r.id = row[0];
                r.group = row[2];
                r.home_copy = text(j, "home", r.id);
                r.linkage_name = text(j, "linkage", r.id);
                const auto policy = text(j, "policy", r.id);
                need(policy == "per-unit" || policy == "single", r.id, "unknown reviewed policy");
                r.policy = policy == "single" ? ReplicatedPolicy::Single : ReplicatedPolicy::PerUnit;
                const auto digest = [&](std::string_view key) {
                    auto value = text(j, key, r.id);
                    need(value.size() == 64 && std::ranges::all_of(value,
                                                                   [](unsigned char c) {
                                                                       return (c >= '0' && c <= '9') ||
                                                                              (c >= 'a' && c <= 'f');
                                                                   }),
                         r.id, "invalid review digest");
                    return value;
                };
                const auto boolean = [&](std::string_view key) {
                    const auto& v = j.at(std::string(key));
                    need(v.is_boolean(), r.id, "acknowledgement requires a boolean");
                    return v.get<bool>();
                };
                const auto count = [&](std::string_view key) {
                    const auto& v = j.at(std::string(key));
                    need(v.is_number_integer() && v >= 0 && v <= 65536, r.id, "invalid reviewed consequence count");
                    return v.get<std::size_t>();
                };
                r.image_sha256 = digest("image_sha256");
                r.data_digest = digest("data_digest");
                r.lifecycle_digest = digest("lifecycle_digest");
                r.comparison_digest = digest("comparison_digest");
                r.acknowledgements = {boolean("address_identity"), boolean("initialization"), boolean("destruction"),
                                      boolean("runtime_scope")};
                r.nonhome_initializers = count("nonhome_initializers");
                r.nonhome_destructors = count("nonhome_destructors");
                r.nonhome_slots = count("nonhome_slots");
                r.suppress_all_initializers = boolean("suppress_all_initializers");
                r.provenance = row[3] + ":" + row[4];
                b.charge(2 * sizeof(r));
                out.reviews.push_back(std::move(r));
            } else if (row[1] == "replicated-policy-pair-v1") {
                need(out.correspondences.size() < b.limits.roles, row[0], "policy correspondence limit exceeded");
                const auto j = object(row[5], row[0], {"version", "home", "member", "copy"});
                ReplicatedCorrespondence r;
                r.id = row[0];
                r.review = row[2];
                r.home = text(j, "home", r.id);
                r.member = text(j, "member", r.id);
                r.copy = text(j, "copy", r.id);
                r.provenance = row[3] + ":" + row[4];
                need(r.home != r.member, r.id, "role cannot correspond to itself");
                b.charge(2 * sizeof(r));
                out.correspondences.push_back(std::move(r));
            } else if (row[1] == "replicated-policy-alias-v1") {
                need(out.aliases.size() < b.limits.roles, row[0], "alias placement limit exceeded");
                const auto j = object(row[5], row[0], {"version", "alias", "copy", "linkage"});
                ReplicatedAliasPlacement r;
                r.id = row[0];
                r.review = row[2];
                r.alias = text(j, "alias", r.id);
                r.copy = text(j, "copy", r.id);
                r.linkage = text(j, "linkage", r.id);
                r.provenance = row[3] + ":" + row[4];
                b.charge(2 * sizeof(r));
                out.aliases.push_back(std::move(r));
            } else {
                need(row[1] == "replicated-role-v1", row[0], "unsupported replicated record version");
                need(out.roles.size() < b.limits.roles, row[0], "role limit exceeded");
                const auto j =
                    object(row[5], row[0], {"version", "copy", "role", "entity_kind", "unit_kind", "unit", "parent"});
                ReplicatedRole r;
                r.id = row[0];
                r.entity = row[2];
                r.copy = text(j, "copy", r.id);
                r.unit_kind = unit_kind(j, r.id);
                r.unit = text(j, "unit", r.id);
                r.parent = text(j, "parent", r.id, true);
                r.role = role_kind(text(j, "role", r.id), r.id);
                const auto entity = text(j, "entity_kind", r.id);
                need(entity == "symbol" || entity == "emission" || entity == "reference", r.id,
                     "unknown role entity kind");
                r.entity_kind = entity == "symbol"     ? ReplicatedEntityKind::Symbol
                                : entity == "emission" ? ReplicatedEntityKind::Emission
                                                       : ReplicatedEntityKind::Reference;
                need((r.role == ReplicatedRoleKind::InitializerSlot) ==
                         (r.entity_kind == ReplicatedEntityKind::Reference),
                     r.id, "slot requires a reference; other roles require stored definitions");
                need(function_role(r.role) || r.entity_kind == ReplicatedEntityKind::Symbol ||
                         r.role == ReplicatedRoleKind::InitializerSlot,
                     r.id, "related storage requires a data symbol");
                need(root_role(r.role) == r.parent.empty(), r.id,
                     "roots have no parent; helpers, storage and slots require one");
                r.provenance = row[3] + ":" + row[4];
                b.charge(2 * sizeof(r));
                out.roles.push_back(std::move(r));
            }
        }
    }
    Ids symbol_ids, reference_ids, emission_ids, member_ids, fold_ids, contribution_ids, unit_ids, module_ids;
    std::map<std::string_view, const ReplicatedDefinition*> groups;
    std::map<std::string_view, const ReplicatedCopy*> copies;
    std::map<std::string_view, const ReplicatedRole*> roles;
    for (const auto& g : out.groups) {
        b.step();
        groups.emplace(g.id, &g);
        symbol_ids.insert(g.home_symbol);
    }
    for (const auto& c : out.copies) {
        b.step();
        copies.emplace(c.id, &c);
        (void)get(groups, c.group, c.id);
        symbol_ids.insert(c.symbol);
        (c.unit_kind == ReplicatedUnitKind::Unit ? unit_ids : module_ids).insert(c.unit);
    }
    for (const auto& r : out.roles) {
        b.step();
        roles.emplace(r.id, &r);
        (void)get(copies, r.copy, r.id);
        (r.unit_kind == ReplicatedUnitKind::Unit ? unit_ids : module_ids).insert(r.unit);
        (r.entity_kind == ReplicatedEntityKind::Symbol     ? symbol_ids
         : r.entity_kind == ReplicatedEntityKind::Emission ? emission_ids
                                                           : reference_ids)
            .insert(r.entity);
    }
    const auto refs = select(p.references, reference_ids, b);
    for (const auto& [id, r] : refs) {
        (void)id;
        b.step();
        contribution_ids.insert(r->contribution_id);
        if (r->target_id.starts_with("anchor:"))
            contribution_ids.insert(std::string_view(r->target_id).substr(7));
        else
            symbol_ids.insert(r->target_id);
    }
    const auto units = select(p.comparison_units, unit_ids, b);
    for (const auto& [id, u] : units) {
        (void)id;
        b.step();
        module_ids.insert(u->module_id);
    }
    const auto modules = select(p.modules, module_ids, b);
    const auto emissions = select(p.fold_emissions, emission_ids, b);
    for (const auto& [id, e] : emissions) {
        (void)id;
        b.step();
        member_ids.insert(e->member_id);
    }
    const auto members = select(p.fold_members, member_ids, b);
    for (const auto& [id, m] : members) {
        (void)id;
        b.step();
        fold_ids.insert(m->group_id);
    }
    const auto folds = select(p.fold_groups, fold_ids, b);
    for (const auto& [id, g] : folds) {
        (void)id;
        b.step();
        contribution_ids.insert(g->contribution_id);
    }
    const auto symbols = select(p.symbols, symbol_ids, b);
    for (const auto& [id, s] : symbols) {
        (void)id;
        b.step();
        if (!s->contribution_id.empty())
            contribution_ids.insert(s->contribution_id);
    }
    const auto contributions = select(p.contributions, contribution_ids, b);
    b.charge(256 * (symbol_ids.size() + reference_ids.size() + emission_ids.size() + member_ids.size() +
                    fold_ids.size() + contribution_ids.size() + unit_ids.size() + module_ids.size() + groups.size() +
                    copies.size() + roles.size()));
    Ids explicit_modules;
    if (!module_ids.empty())
        for (const auto& u : p.comparison_units) {
            b.step();
            if (module_ids.contains(u.module_id))
                explicit_modules.insert(u.module_id);
        }
    const auto module_for = [&](ReplicatedUnitKind kind, const StableId& unit, std::string_view id) -> const StableId& {
        if (kind == ReplicatedUnitKind::Unit)
            return get(modules, get(units, unit, id).module_id, id).id;
        need(!explicit_modules.contains(unit), id, "The module lists comparison objects. Select one by ID");
        return get(modules, unit, id).id;
    };
    const auto symbol_geometry = [&](const ProjectSymbol& s, std::string_view id,
                                     bool function) -> const Contribution& {
        need(!s.lead, id, "replicated participants cannot have a symbol lead");
        need(s.rva && !s.absolute_value && !s.contribution_id.empty(), id,
             "definition requires stored original image coordinates");
        need(s.kind == (function ? SymbolKind::Function : SymbolKind::Data), id,
             "role or copy has the wrong symbol kind");
        const auto& c = get(contributions, s.contribution_id, id);
        need(c.size && c.size <= std::uint64_t(UINT32_MAX) + 1 - c.rva.value, id,
             "definition owner exceeds original address domain");
        need(s.rva->value >= c.rva.value && std::uint64_t(s.rva->value) < std::uint64_t(c.rva.value) + c.size &&
                 (!s.size || (*s.size && *s.size <= std::uint64_t(c.rva.value) + c.size - s.rva->value)),
             id, "definition extent exceeds its original owner");
        if (function)
            need(c.kind == SectionKind::Code, id, "function role requires code storage");
        return c;
    };
    std::map<std::string_view, std::size_t> counts;
    std::set<std::tuple<std::string_view, ReplicatedUnitKind, std::string_view>> scopes;
    // A symbol is a copy in one group only (Model D, D7(e)).
    std::map<std::string_view, std::string_view> copy_groups;
    for (auto& c : out.copies) {
        b.step();
        const auto& s = get(symbols, c.symbol, c.id);
        const auto& owner = symbol_geometry(s, c.id, false);
        const auto& module = module_for(c.unit_kind, c.unit, c.id);
        b.text(module.size());
        b.text(owner.id.size());
        b.text(s.name.size());
        b.charge(192);
        c.module = module;
        need(owner.module_id == c.module, c.id, "copy unit does not own its module");
        need(scopes.emplace(c.group, c.unit_kind, c.unit).second, c.id, "more than one copy in the same group/unit");
        const auto [claimed, fresh] = copy_groups.emplace(c.symbol, c.group);
        need(fresh || claimed->second == c.group, c.id,
             "copy " + s.name + " is already in group " + get(groups, claimed->second, c.id).linkage_name);
        ++counts[c.group];
        c.owner = owner.id;
        c.raw_name = s.name;
        c.start = *s.rva;
        c.size = s.size;
        c.storage = owner.kind;
        c.binding = s.binding;
    }
    for (const auto& g : out.groups) {
        b.step();
        const auto& home = get(copies, g.home_copy, g.id);
        need(home.group == g.id && home.symbol == g.home_symbol, g.id, "home copy/group/entity disagree");
        need(counts[g.id] >= 2, g.id, "replicated group needs at least two unit copies");
    }
    std::set<std::tuple<std::string_view, ReplicatedRoleKind, ReplicatedEntityKind, std::string_view,
                        ReplicatedUnitKind, std::string_view, std::string_view>>
        associations;
    for (auto& r : out.roles) {
        b.step();
        const auto& module = module_for(r.unit_kind, r.unit, r.id);
        b.text(module.size());
        b.charge(192);
        r.module = module;
        need(associations.emplace(r.copy, r.role, r.entity_kind, r.entity, r.unit_kind, r.unit, r.parent).second, r.id,
             "duplicate role association");
        if (r.entity_kind == ReplicatedEntityKind::Symbol) {
            const auto& s = get(symbols, r.entity, r.id);
            const auto& c = symbol_geometry(s, r.id, function_role(r.role));
            need(c.module_id == r.module, r.id, "role unit does not own the stored definition's module");
            b.text(c.id.size());
            b.text(s.name.size());
            r.owner = c.id;
            r.raw_name = s.name;
            r.start = *s.rva;
            r.size = s.size;
        } else if (r.entity_kind == ReplicatedEntityKind::Emission) {
            const auto& e = get(emissions, r.entity, r.id);
            need(r.unit_kind == ReplicatedUnitKind::Unit && e.unit_id == r.unit, r.id,
                 "role emission belongs to another unit");
            const auto& m = get(members, e.member_id, r.id);
            const auto& g = get(folds, m.group_id, r.id);
            const auto& c = get(contributions, g.contribution_id, r.id);
            need(c.size && c.size <= std::uint64_t(UINT32_MAX) + 1 - c.rva.value &&
                     g.size <= std::uint64_t(UINT32_MAX) + 1 - g.start.value,
                 r.id, "emission owner or function exceeds original address domain");
            need(c.kind == SectionKind::Code && g.size && m.size == g.size && g.start.value >= c.rva.value &&
                     std::uint64_t(g.start.value) + g.size <= std::uint64_t(c.rva.value) + c.size,
                 r.id, "emission requires a complete stored function extent");
            b.text(g.contribution_id.size());
            b.text(m.name.size());
            r.owner = g.contribution_id;
            r.raw_name = m.name;
            r.start = g.start;
            r.size = m.size;
            r.enabled = e.enabled;
        } else {
            const auto& ref = get(refs, r.entity, r.id);
            const auto& c = get(contributions, ref.contribution_id, r.id);
            need(c.size && c.size <= std::uint64_t(UINT32_MAX) + 1 - c.rva.value, r.id,
                 "initializer slot owner exceeds original address domain");
            need(ref.state == ReferenceState::Accepted && ref.kind == RelocationKind::Dir32 &&
                     !ref.observed_absolute_value,
                 r.id, "initializer slot requires an accepted original-image DIR32 field");
            need(c.module_id == r.module && c.kind != SectionKind::Bss && ref.source.value >= c.rva.value &&
                     std::uint64_t(ref.source.value) + 4 <= std::uint64_t(c.rva.value) + c.size,
                 r.id, "initializer slot has invalid owner/geometry");
            b.text(c.id.size());
            b.text(ref.id.size());
            r.owner = c.id;
            r.raw_name = ref.id;
            r.start = ref.source;
            r.size = 4;
        }
        if (!r.parent.empty()) {
            const auto& parent = get(roles, r.parent, r.id);
            need(parent.copy == r.copy && function_role(parent.role) &&
                     initialization(parent.role) == initialization(r.role),
                 r.id, "role parent belongs to another copy or lifecycle");
            if (r.role == ReplicatedRoleKind::InitializerSlot)
                need(parent.role == ReplicatedRoleKind::Initializer, r.id,
                     "initializer slot requires an initializer root");
        }
    }
    std::map<std::string_view, unsigned> colors;
    for (const auto& r : out.roles) {
        b.step();
        std::vector<std::string_view> path;
        const ReplicatedRole* current = &r;
        while (current && !colors[current->id]) {
            b.step();
            b.charge(160);
            colors[current->id] = 1;
            path.push_back(current->id);
            current = current->parent.empty() ? nullptr : &get(roles, current->parent, current->id);
        }
        need(!current || colors[current->id] != 1, r.id, "cyclic lifecycle roles");
        for (auto id : path)
            colors[id] = 2;
    }
    for (const auto& r : out.roles)
        if (r.role == ReplicatedRoleKind::InitializerSlot) {
            b.step();
            const auto& ref = get(refs, r.entity, r.id);
            const auto& parent = get(roles, r.parent, r.id);
            std::optional<Rva> target;
            if (ref.target_id.starts_with("anchor:"))
                target = get(contributions, std::string_view(ref.target_id).substr(7), r.id).rva;
            else {
                const auto& s = get(symbols, ref.target_id, r.id);
                need(!s.absolute_value, r.id, "slot cannot target fixed ABS");
                target = s.rva;
            }
            need(target && ref.addend >= -std::int64_t(target->value) &&
                     ref.addend <= std::int64_t(UINT32_MAX) - target->value,
                 r.id, "The slot's destination cannot be resolved to a 32-bit address in the original");
            const auto destination = std::int64_t(target->value) + ref.addend;
            // Post-link declarations keep raw observations separate from
            // current parent intent. This metadata check grants no byte proof;
            // compiler-backed field replay is still required at image use.
            const auto compiler = p.required_features.find("post-link-patches");
            const bool pending = p.schema_version == 3 && compiler != p.required_features.end() && compiler->second == 1;
            need(destination == parent.start.value &&
                     (pending || !ref.observed_target || ref.observed_target->value == destination),
                 r.id, "slot and declared initializer destination disagree");
        }
    std::map<std::string_view, const ReplicatedPolicyRecord*> reviews;
    std::set<std::string_view> reviewed_groups;
    for (const auto& r : out.reviews) {
        b.step();
        b.charge(256);
        (void)get(groups, r.group, r.id);
        need(reviewed_groups.insert(r.group).second, r.id, "multiple policy reviews for one group");
        reviews.emplace(r.id, &r);
    }
    std::set<std::pair<std::string_view, std::string_view>> reviewed_members;
    std::set<std::tuple<std::string_view, std::string_view, std::string_view>> reviewed_homes;
    for (const auto& r : out.correspondences) {
        b.step();
        b.charge(320);
        (void)get(reviews, r.review, r.id);
        need(reviewed_members.emplace(r.review, r.member).second, r.id, "member role is paired more than once");
        need(reviewed_homes.emplace(r.review, r.copy, r.home).second, r.id,
             "home role is paired more than once in a copy");
        // Saved correspondences describe the reviewed revision. Deleted/moved
        // roles and copies make the review stale; never retarget them by name.
    }

    std::set<std::pair<std::string_view, std::string_view>> placed_aliases;
    for (const auto& r : out.aliases) {
        b.step();
        b.charge(256);
        (void)get(reviews, r.review, r.id);
        need(placed_aliases.emplace(r.review, r.alias).second, r.id, "alias is placed more than once");
        // Historical alias/copy IDs remain exact reviewed identities. Reload
        // retains stale decisions; fresh adoption rechecks their actual geometry.
    }
    report_captured(out, control);
    return out;
}
} // namespace
ReplicatedDefinitionsReuse::ReplicatedDefinitionsReuse() noexcept
{
    ++reuse.depth;
}
ReplicatedDefinitionsReuse::~ReplicatedDefinitionsReuse()
{
    if (--reuse.depth)
        return;
    reuse.model.reset();
    reuse.records.reset();
}
std::size_t detail::replicated_byte_limit(const ProjectReadView& p)
{
    return effective_limits(detail::ProjectReadFields(p), ReplicatedLimits{}).retained_bytes;
}
void detail::set_replicated_byte_limit_for_testing(std::optional<std::size_t> limit) noexcept
{
    byte_limit_for_testing = limit.value_or(0);
}
ReplicatedDefinitions replicated_definitions(const Project& p, ReplicatedLimits limits,
                                             const NativeTaskControl* control)
{
    return parse(p, limits, control);
}
ReplicatedDefinitions replicated_definitions(const ProjectReadView& p, ReplicatedLimits limits,
                                             const NativeTaskControl* control)
{
    if (!p.valid() || !p.structurally_validated())
        throw ValidationError("Reading the replicated mapping requires a validated mapping");
    const detail::ProjectReadFields fields(p);
    if (!reuse.depth)
        return parse(fields, limits, control);
    if (reuse.records && detail::ProjectReadAccess::same_source(p, *reuse.model) &&
        within(*reuse.records, effective_limits(fields, limits))) {
        detail::task_checkpoint(control);
        report_captured(*reuse.records, control);
        return *reuse.records;
    }
    auto out = parse(fields, limits, control);
    reuse.records.reset();
    reuse.model = p;
    reuse.records = out;
    return out;
}
} // namespace diffzilla
