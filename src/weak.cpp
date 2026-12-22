#include "diffzilla/weak.hpp"
#include "compiler_proof_bytes.hpp"
#include "export_bytes.hpp"
#include "weak_compiler_bytes.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include "review_work.hpp"
#include <algorithm>
#include <map>
#include <ranges>
#include <set>
#include <tuple>
namespace diffzilla
{
bool is_weak_evidence_kind(std::string_view name) noexcept
{
    return name.starts_with("weak-external-v") || name.starts_with("weak-reference-v");
}
namespace
{
using Json = nlohmann::json;
using Ids = std::set<std::string_view>;
[[noreturn]] void fail(std::string_view id, std::string_view problem)
{
    throw ValidationError("weak mapping " + std::string(id) + ": " + std::string(problem));
}
void need(bool yes, std::string_view id, std::string_view problem)
{
    if (!yes)
        fail(id, problem);
}
struct Budget {
    WeakExternalModel& out;
    WeakModelLimits limits;
    const NativeTaskControl* control;
    void visit()
    {
        detail::task_checkpoint(control);
        if (out.visited_records >= limits.visited_records)
            throw ExportLimitError("Weak mapping visit budget exceeded");
        ++out.visited_records;
    }
    void charge(std::size_t bytes)
    {
        if (bytes > limits.retained_bytes || out.retained_bytes > limits.retained_bytes - bytes)
            throw ExportLimitError("Weak mapping memory budget exceeded");
        out.retained_bytes += bytes;
    }
};
struct CompilerFields {
    const PeImage& image;
    const PostLinkPatchSet& bytes;
    void audit(const ProjectReference& reference, TargetValue target, std::string_view evidence, Budget& budget) const
    {
        budget.visit();
        PostLinkLimits limits;
        // The caller reserves this transient allowance separately from the
        // source and the existing conservative weak model/index accounting.
        limits.working_bytes = bytes.retained_bytes() + 65536;
        limits.read_bytes = 4;
        const auto checked = audit_post_link_reference(image, bytes, reference, target, limits, budget.control);
        need(checked.observations_match != false, evidence, "saved original field observation differs");
        need(checked.compiler_value.has_value(), evidence, "compiler field intersects unknown preimage");
        need(!checked.invalid_intent && checked.intent_matches == true, evidence,
             "compiler/current encoded field differs");
    }
};
Json object(std::string_view text, std::string_view id, std::initializer_list<std::string_view> fields, int version = 1)
{
    need(text.size() <= 4096, id, "detail exceeds 4096 bytes");
    std::set<std::string> keys;
    auto value = Json::parse(
        text,
        [&](int depth, Json::parse_event_t event, Json& parsed) {
            if (event == Json::parse_event_t::object_start)
                need(depth == 0, id, "nested detail is unsupported");
            if (event == Json::parse_event_t::array_start)
                fail(id, "arrays in detail are unsupported");
            if (event == Json::parse_event_t::key)
                need(keys.insert(parsed.get<std::string>()).second, id, "duplicate detail key");
            return true;
        },
        false);
    need(value.is_object() && value.size() == fields.size(), id, "detail has missing or unknown fields");
    for (auto field : fields)
        need(value.contains(std::string(field)), id, "detail has missing or unknown fields");
    need(value["version"].is_number_integer() && value["version"] == version, id, "unsupported detail version");
    return value;
}
std::string text(const Json& value, std::string_view key, std::string_view id, bool empty = false)
{
    const auto& node = value.at(std::string(key));
    need(node.is_string(), id, "detail string has the wrong type");
    const auto& s = node.get_ref<const std::string&>();
    need((empty || !s.empty()) && s.size() <= 4096, id, "detail string is empty or oversized");
    need(std::ranges::none_of(s, [](unsigned char c) { return c < 32 || c == 127; }), id,
         "detail string contains controls");
    validate_metadata_text(s);
    return s;
}
std::int64_t integer(const Json& value, std::string_view key, std::string_view id)
{
    const auto& node = value.at(std::string(key));
    need(node.is_number_integer(), id, "detail integer has the wrong type");
    if (node.is_number_unsigned()) {
        const auto v = node.get<std::uint64_t>();
        need(v <= INT32_MAX, id, "integer exceeds signed i386 range");
        return static_cast<std::int64_t>(v);
    }
    const auto v = node.get<std::int64_t>();
    need(v >= INT32_MIN && v <= INT32_MAX, id, "integer exceeds signed i386 range");
    return v;
}
template <class Range> auto select(const Range& rows, const Ids& requested, Budget& budget)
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
                budget.visit();
                if (auto* row = rows.find_id(id)) {
                    budget.charge(128);
                    result.emplace(row->id, row);
                }
            }
            return result;
        }
    }
    for (const auto& row : rows) {
        budget.visit();
        if (requested.contains(row.id)) {
            need(!result.contains(row.id), row.id, "duplicate mapping dependency");
            budget.charge(128);
            result.emplace(row.id, &row);
        }
    }
    return result;
}
template <class Map> const auto& get(const Map& map, std::string_view key, std::string_view owner)
{
    const auto at = map.find(key);
    need(at != map.end(), owner, "missing mapping dependency");
    return *at->second;
}
template <class P> WeakExternalModel parse(const P& p, WeakModelLimits requested, const NativeTaskControl* control,
                                           const CompilerFields* compiler = nullptr)
{
    detail::task_checkpoint(control);
    WeakExternalModel out;
    // Limits left at their defaults grow with the mapping's rows, so a large project is never refused for its size.
    const WeakModelLimits defaults;
    const auto rows = detail::mapping_rows(p);
    Budget budget{out,
                  {detail::scaled_record_limit(requested.declarations, defaults.declarations, rows),
                   detail::scaled_record_limit(requested.projections, defaults.projections, rows),
                   detail::scaled_visit_limit(requested.visited_records, defaults.visited_records, rows),
                   detail::scaled_byte_limit(requested.retained_bytes, defaults.retained_bytes, rows)},
                  control};
    budget.charge(sizeof(out));
    const auto post_link = p.required_features.find("post-link-patches");
    const bool pending = post_link != p.required_features.end();
    need(!pending || (p.schema_version == 3 && post_link->second == 1), p.id,
         "unsupported compiler metadata feature/schema");
    out.byte_basis = compiler ? WeakByteBasis::CompilerChecked
                              : pending ? WeakByteBasis::CompilerPending : WeakByteBasis::Original;
    const auto feature = p.required_features.find("weak-externals");
    const bool enabled =
        p.schema_version >= 3 && feature != p.required_features.end() && feature->second == 1;
    need(feature == p.required_features.end() || enabled, p.id, "unsupported weak-externals feature");
    std::set<std::string> seen;
    for (const auto& table : p.extra_tables) {
        budget.visit();
        if (!table.path.starts_with("evidence/"))
            continue;
        for (const auto& row : table.rows) {
            budget.visit();
            if (row.size() < 2 || !is_weak_evidence_kind(row[1]))
                continue;
            need(enabled, row[0], "requires schema 3 and weak-externals = 1");
            need(table.header == metadata_schema(MetadataKind::Evidence).header && row.size() == 6, row[0],
                 "Invalid verification record in the mapping");
            need(!row[0].empty() && seen.insert(row[0]).second, row[0], "empty or duplicate stable ID");
            budget.charge(1024 + 8 * (row[0].size() + row[2].size() + row[3].size() + row[4].size() + row[5].size()));
            if (row[1] == "weak-external-v1") {
                need(out.declarations.size() < budget.limits.declarations, row[0], "declaration limit exceeded");
                const auto j =
                    object(row[5], row[0], {"version", "unit_kind", "unit", "name", "fallback_kind", "search"});
                WeakExternalDeclaration d;
                d.id = row[0];
                d.fallback_id = row[2];
                d.unit_id = text(j, "unit", d.id);
                d.name = text(j, "name", d.id);
                const auto scope = text(j, "unit_kind", d.id);
                need(scope == "module" || scope == "unit", d.id, "unknown unit kind");
                d.unit_kind = scope == "module" ? WeakUnitKind::Module : WeakUnitKind::Unit;
                const auto target = text(j, "fallback_kind", d.id);
                need(target == "symbol" || target == "member", d.id, "unknown fallback kind");
                d.fallback_kind = target == "symbol" ? WeakFallbackKind::Symbol : WeakFallbackKind::Member;
                const auto mode = integer(j, "search", d.id);
                need(mode >= 1 && mode <= 3, d.id, "unsupported search characteristic");
                d.search = static_cast<std::uint32_t>(mode);
                d.provenance = row[3] + ":" + row[4];
                out.declarations.push_back(std::move(d));
            } else if (row[1] == "weak-reference-v2") {
                need(out.projections.size() + out.ordinary_overrides.size() < budget.limits.projections, row[0],
                     "projection/override limit exceeded");
                const auto j =
                    object(row[5], row[0], {"version", "expression", "unit_kind", "unit", "context", "source"}, 2);
                WeakOrdinaryOverride r;
                r.id = row[0];
                r.reference_id = row[2];
                need(text(j, "expression", r.id) == "ordinary", r.id, "unsupported expression kind in a not-weak decision");
                r.unit_id = text(j, "unit", r.id);
                const auto unit_kind = text(j, "unit_kind", r.id);
                need(unit_kind == "module" || unit_kind == "unit", r.id, "unknown unit kind");
                r.unit_kind = unit_kind == "module" ? WeakUnitKind::Module : WeakUnitKind::Unit;
                r.source_id = text(j, "source", r.id, true);
                const auto scope = text(j, "context", r.id);
                need(scope == "canonical" || scope == "member" || scope == "emission", r.id, "unknown source context");
                r.context = scope == "canonical" ? FoldSourceContext::Canonical
                            : scope == "member"  ? FoldSourceContext::Member
                                                 : FoldSourceContext::Emission;
                need((r.context == FoldSourceContext::Canonical) == r.source_id.empty(), r.id,
                     "source context identity mismatch");
                r.provenance = row[3] + ":" + row[4];
                out.ordinary_overrides.push_back(std::move(r));
            } else {
                need(row[1] == "weak-reference-v1", row[0], "unsupported weak record version");
                need(out.projections.size() + out.ordinary_overrides.size() < budget.limits.projections, row[0],
                     "projection limit exceeded");
                const auto j = object(row[5], row[0], {"version", "declaration", "context", "source", "addend"});
                WeakReferenceProjection r;
                r.id = row[0];
                r.reference_id = row[2];
                r.declaration_id = text(j, "declaration", r.id);
                r.source_id = text(j, "source", r.id, true);
                r.addend = integer(j, "addend", r.id);
                const auto scope = text(j, "context", r.id);
                need(scope == "canonical" || scope == "member" || scope == "emission", r.id, "unknown source context");
                r.context = scope == "canonical" ? FoldSourceContext::Canonical
                            : scope == "member"  ? FoldSourceContext::Member
                                                 : FoldSourceContext::Emission;
                need((r.context == FoldSourceContext::Canonical) == r.source_id.empty(), r.id,
                     "source context identity mismatch");
                r.provenance = row[3] + ":" + row[4];
                out.projections.push_back(std::move(r));
            }
        }
    }
    if (!compiler && out.declarations.empty() && out.projections.empty() && out.ordinary_overrides.empty())
        out.byte_basis = WeakByteBasis::Original;
    Ids symbol_ids, reference_ids, unit_ids, module_ids, member_ids, emission_ids, contribution_ids, group_ids;
    std::map<std::string_view, const WeakExternalDeclaration*> declarations;
    for (const auto& d : out.declarations) {
        declarations.emplace(d.id, &d);
        (d.unit_kind == WeakUnitKind::Module ? module_ids : unit_ids).insert(d.unit_id);
        (d.fallback_kind == WeakFallbackKind::Symbol ? symbol_ids : member_ids).insert(d.fallback_id);
    }
    for (const auto& r : out.projections) {
        reference_ids.insert(r.reference_id);
        if (r.context == FoldSourceContext::Emission)
            emission_ids.insert(r.source_id);
        if (r.context == FoldSourceContext::Member)
            member_ids.insert(r.source_id);
        (void)get(declarations, r.declaration_id, r.id);
    }
    for (const auto& r : out.ordinary_overrides) {
        reference_ids.insert(r.reference_id);
        (r.unit_kind == WeakUnitKind::Module ? module_ids : unit_ids).insert(r.unit_id);
        if (r.context == FoldSourceContext::Emission)
            emission_ids.insert(r.source_id);
        if (r.context == FoldSourceContext::Member)
            member_ids.insert(r.source_id);
    }
    const auto references = select(p.references, reference_ids, budget);
    for (const auto& [id, r] : references) {
        (void)id;
        contribution_ids.insert(r->contribution_id);
        if (r->target_id.starts_with("anchor:"))
            contribution_ids.insert(std::string_view(r->target_id).substr(7));
        else
            symbol_ids.insert(r->target_id);
    }
    const auto units = select(p.comparison_units, unit_ids, budget);
    for (const auto& [id, u] : units) {
        (void)id;
        module_ids.insert(u->module_id);
    }
    const auto modules = select(p.modules, module_ids, budget);
    const auto emissions = select(p.fold_emissions, emission_ids, budget);
    for (const auto& [id, e] : emissions) {
        (void)id;
        member_ids.insert(e->member_id);
    }
    const auto members = select(p.fold_members, member_ids, budget);
    for (const auto& [id, m] : members) {
        (void)id;
        group_ids.insert(m->group_id);
    }
    const auto groups = select(p.fold_groups, group_ids, budget);
    for (const auto& [id, g] : groups) {
        (void)id;
        contribution_ids.insert(g->contribution_id);
    }
    const auto contributions = select(p.contributions, contribution_ids, budget);
    const auto symbols = select(p.symbols, symbol_ids, budget);
    budget.charge(192 * (symbol_ids.size() + reference_ids.size() + unit_ids.size() + module_ids.size() +
                         member_ids.size() + emission_ids.size() + contribution_ids.size() + group_ids.size()));
    Ids explicit_modules, folded_symbols;
    if (std::ranges::any_of(out.declarations, [](const auto& d) { return d.unit_kind == WeakUnitKind::Module; }) ||
        std::ranges::any_of(out.ordinary_overrides, [](const auto& r) { return r.unit_kind == WeakUnitKind::Module; }))
        for (const auto& u : p.comparison_units) {
            budget.visit();
            if (module_ids.contains(u.module_id) && !explicit_modules.contains(u.module_id)) {
                budget.charge(96);
                explicit_modules.insert(u.module_id);
            }
        }
    if (std::ranges::any_of(out.declarations,
                            [](const auto& d) { return d.fallback_kind == WeakFallbackKind::Symbol; }))
        for (const auto& g : p.fold_groups) {
            budget.visit();
            if (symbol_ids.contains(g.body_symbol_id) && !folded_symbols.contains(g.body_symbol_id)) {
                budget.charge(96);
                folded_symbols.insert(g.body_symbol_id);
            }
        }
    std::set<std::tuple<WeakUnitKind, std::string_view, std::string_view>> names;
    for (auto& d : out.declarations) {
        if (d.unit_kind == WeakUnitKind::Module) {
            budget.charge(4 * d.unit_id.size());
            d.module_id = get(modules, d.unit_id, d.id).id;
            need(!explicit_modules.contains(d.module_id), d.id, "This module lists comparison objects. Select one of them");
        } else {
            const auto& module = get(units, d.unit_id, d.id).module_id;
            budget.charge(4 * module.size());
            d.module_id = module;
            (void)get(modules, d.module_id, d.id);
        }
        if (d.fallback_kind == WeakFallbackKind::Symbol) {
            const auto& s = get(symbols, d.fallback_id, d.id);
            need(s.rva && !s.absolute_value, d.id, "fallback needs original image coordinates");
            need(s.binding == SymbolBinding::External, d.id, "fallback must have external binding");
            need(!folded_symbols.contains(s.id), d.id, "folded fallback needs a member ID");
            budget.charge(4 * s.name.size());
            d.fallback_name = s.name;
            d.fallback_rva = *s.rva;
            d.kind = s.kind;
        } else {
            const auto& m = get(members, d.fallback_id, d.id);
            need(m.binding == SymbolBinding::External, d.id, "fallback member must have external binding");
            const auto& g = get(groups, m.group_id, d.id);
            budget.charge(4 * m.name.size());
            d.fallback_name = m.name;
            d.fallback_rva = g.start;
            d.kind = SymbolKind::Function;
        }
        need(names.emplace(d.unit_kind, d.unit_id, d.name).second, d.id, "duplicate weak name in one unit");
    }
    for (const auto& d : out.declarations)
        need(!names.contains({d.unit_kind, d.unit_id, d.fallback_name}), d.id,
             "fallback name collides with a weak declaration; implicit weak chains are unsupported");
    // A module that owns no contributions is a library member that only declares names, such as OLDNAMES.LIB's
    // open.obj: the link sees its declarations for every object.
    if (std::ranges::any_of(out.declarations, [](const auto& d) { return d.unit_kind == WeakUnitKind::Module; })) {
        Ids owners;
        for (const auto& c : p.contributions) {
            budget.visit();
            if (module_ids.contains(c.module_id) && !owners.contains(c.module_id)) {
                budget.charge(96);
                owners.insert(c.module_id);
            }
        }
        std::map<std::string_view, const WeakExternalDeclaration*> aliases;
        for (auto& d : out.declarations) {
            if (d.unit_kind != WeakUnitKind::Module || owners.contains(d.module_id)) continue;
            need(d.fallback_kind == WeakFallbackKind::Symbol, d.id,
                 "A library alias needs a symbol as its default, not a folded member");
            d.link_visible = true;
            budget.charge(96);
            const auto [at, added] = aliases.emplace(d.name, &d);
            need(added || at->second->fallback_id == d.fallback_id, d.id,
                 "The library alias " + d.name + " already has the default " + at->second->fallback_name + " in "
                     + at->second->id + "; one name can have one default");
        }
        for (const auto& [name, d] : aliases)
            need(!aliases.contains(d->fallback_name), d->id,
                 "The default " + d->fallback_name + " of the library alias " + std::string(name)
                     + " is itself a library alias; chains of aliases are not supported");
    }
    for (auto& r : out.ordinary_overrides) {
        budget.visit();
        if (r.unit_kind == WeakUnitKind::Module) {
            r.module_id = get(modules, r.unit_id, r.id).id;
            need(!explicit_modules.contains(r.module_id), r.id, "This module lists comparison objects. Select one of them");
        } else {
            r.module_id = get(units, r.unit_id, r.id).module_id;
            (void)get(modules, r.module_id, r.id);
        }
        budget.charge(4 * r.module_id.size());
    }
    std::set<std::tuple<std::string_view, WeakUnitKind, std::string_view, FoldSourceContext, std::string_view>> scopes;
    std::set<std::pair<std::string_view, std::string_view>> member_contexts, admitted_contexts;
    for (const auto& r : out.projections)
        if (r.context == FoldSourceContext::Member)
            member_contexts.emplace(get(declarations, r.declaration_id, r.id).unit_id, r.source_id);
    for (const auto& r : out.ordinary_overrides)
        if (r.context == FoldSourceContext::Member)
            member_contexts.emplace(r.unit_id, r.source_id);
    if (!member_contexts.empty())
        for (const auto& e : p.fold_emissions) {
            budget.visit();
            if (member_contexts.contains({e.unit_id, e.member_id}))
                admitted_contexts.emplace(e.unit_id, e.member_id);
        }
    for (const auto& r : out.projections) {
        budget.visit();
        const auto& d = get(declarations, r.declaration_id, r.id);
        const auto& ref = get(references, r.reference_id, r.id);
        need(ref.state == ReferenceState::Accepted, r.id, "projection needs an accepted mapped reference");
        need(!ref.observed_absolute_value, r.id, "fixed-value fields cannot acquire image weak projections");
        const auto& owner = get(contributions, ref.contribution_id, r.id);
        need(ref.source.value >= owner.rva.value &&
                 std::uint64_t(ref.source.value) + 4 <= std::uint64_t(owner.rva.value) + owner.size,
             r.id, "source field exceeds its mapped owner");
        std::uint32_t anchor = 0;
        if (ref.target_id.starts_with("anchor:"))
            anchor = get(contributions, std::string_view(ref.target_id).substr(7), r.id).rva.value;
        else {
            const auto& target = get(symbols, ref.target_id, r.id);
            need(target.rva && !target.absolute_value, r.id, "mapped target needs image coordinates");
            anchor = target.rva->value;
        }
        need(ref.addend >= -std::int64_t(anchor) && ref.addend <= std::int64_t(UINT32_MAX) - anchor, r.id,
             "mapped destination is outside i386 coordinates");
        const auto destination = std::int64_t(anchor) + ref.addend;
        const auto projected = std::int64_t(d.fallback_rva.value) + r.addend;
        need(destination >= 0 && destination <= UINT32_MAX && projected == destination, r.id,
             "projected addend changes original destination");
        if (compiler)
            compiler->audit(ref, TargetValue{Rva{anchor}}, r.id, budget);
        else if (!pending)
            need(!ref.observed_target || ref.observed_target->value == destination, r.id,
                 "original observation contradicts decision in the mapping");
        if (r.context == FoldSourceContext::Canonical)
            need(owner.module_id == d.module_id, r.id, "mapping source is outside the selected module");
        else {
            need(d.unit_kind == WeakUnitKind::Unit, r.id, "A copied source needs an object ID");
            std::string_view member = r.source_id;
            if (r.context == FoldSourceContext::Emission) {
                const auto& e = get(emissions, r.source_id, r.id);
                need(e.unit_id == d.unit_id, r.id, "source emission is in another unit");
                member = e.member_id;
            } else
                need(admitted_contexts.contains({d.unit_id, r.source_id}), r.id,
                     "source member has no occurrence in this unit");
            const auto& g = get(groups, get(members, member, r.id).group_id, r.id);
            need(owner.id == g.contribution_id && ref.source.value >= g.start.value &&
                     std::uint64_t(ref.source.value) + 4 <= std::uint64_t(g.start.value) + g.size,
                 r.id, "source context does not contain the mapped field");
        }
        need(scopes.emplace(r.reference_id, d.unit_kind, d.unit_id, r.context, r.source_id).second, r.id,
             "duplicate projection at the same scope");
    }
    for (const auto& r : out.ordinary_overrides) {
        budget.visit();
        const auto& ref = get(references, r.reference_id, r.id);
        need(ref.state == ReferenceState::Accepted, r.id, "a not-weak decision needs an accepted mapped reference");
        need(ref.kind == RelocationKind::Dir32 || ref.kind == RelocationKind::Rel32, r.id,
             "Unsupported field kind for a relocation marked not weak");
        const auto& owner = get(contributions, ref.contribution_id, r.id);
        need(ref.source.value >= owner.rva.value &&
                 std::uint64_t(ref.source.value) + 4 <= std::uint64_t(owner.rva.value) + owner.size,
             r.id, "source field exceeds its mapped owner");
        std::uint32_t anchor = 0;
        bool fixed = false;
        if (ref.target_id.starts_with("anchor:"))
            anchor = get(contributions, std::string_view(ref.target_id).substr(7), r.id).rva.value;
        else {
            const auto& target = get(symbols, ref.target_id, r.id);
            need(bool(target.rva) != bool(target.absolute_value), r.id, "mapped target needs one coordinate domain");
            fixed = target.absolute_value.has_value();
            anchor = fixed ? *target.absolute_value : target.rva->value;
        }
        need(ref.addend >= -std::int64_t(anchor) && ref.addend <= std::int64_t(UINT32_MAX) - anchor, r.id,
             "mapped destination is outside i386 coordinates");
        const auto destination = std::int64_t(anchor) + ref.addend;
        if (fixed) {
            need(!ref.observed_target, r.id, "A fixed-value relocation has an image address recorded");
            if (!compiler && !pending)
                need(!ref.observed_absolute_value || *ref.observed_absolute_value == destination, r.id,
                     "fixed-value observation contradicts decision in the mapping");
        } else {
            need(!ref.observed_absolute_value, r.id, "An image relocation has a fixed value recorded");
            if (!compiler && !pending)
                need(!ref.observed_target || ref.observed_target->value == destination, r.id,
                     "original observation contradicts decision in the mapping");
        }
        if (compiler)
            compiler->audit(ref, TargetValue{anchor, fixed}, r.id, budget);
        if (r.context == FoldSourceContext::Canonical)
            need(owner.module_id == r.module_id, r.id, "mapping source is outside the selected module");
        else {
            need(r.unit_kind == WeakUnitKind::Unit, r.id, "A copied source needs an object ID");
            std::string_view member = r.source_id;
            if (r.context == FoldSourceContext::Emission) {
                const auto& e = get(emissions, r.source_id, r.id);
                need(e.unit_id == r.unit_id, r.id, "source emission is in another unit");
                member = e.member_id;
            } else
                need(admitted_contexts.contains({r.unit_id, r.source_id}), r.id,
                     "source member has no occurrence in this unit");
            const auto& g = get(groups, get(members, member, r.id).group_id, r.id);
            need(owner.id == g.contribution_id && ref.source.value >= g.start.value &&
                     std::uint64_t(ref.source.value) + 4 <= std::uint64_t(g.start.value) + g.size,
                 r.id, "source context does not contain the mapped field");
        }
        need(scopes.emplace(r.reference_id, r.unit_kind, r.unit_id, r.context, r.source_id).second, r.id,
             "duplicate decision at the same scope");
    }
    // No caller callbacks occur until every borrowed input has been consumed.
    detail::task_progress(control, "weak-mapping-captured",
                          out.declarations.size() + out.projections.size() + out.ordinary_overrides.size());
    return out;
}
template <class P>
WeakExternalModel compiler_parse(const P& p, const PeImage& image,
    const std::shared_ptr<const PostLinkPatchSet>& supplied_bytes, WeakModelLimits limits,
    std::size_t working, const NativeTaskControl* requested)
{
    const auto bytes = supplied_bytes;
    NativeTaskControl quiet;
    if (requested) quiet.stop_token = requested->stop_token;
    detail::task_checkpoint(&quiet);
    const auto feature = p.required_features.find("post-link-patches");
    need(p.schema_version == 3 && feature != p.required_features.end() && feature->second == 1 && bool(bytes),
         p.id, "Checking the compiler condition requires the compiler bytes already read");
    need(image.sha256() == p.image.sha256 && image.image_base() == p.image.image_base &&
             image.image_size() == p.image.image_size && bytes->image_sha256() == image.sha256(),
         p.id, "compiler predicate image identity differs");
    constexpr std::size_t transient = 65536, provenance = 256, maximum = 512u * 1024 * 1024;
    if (working > maximum || working <= transient + provenance || bytes->retained_bytes() > working - transient - provenance
        || limits.retained_bytes < provenance)
        throw ExportLimitError("Weak compiler working-byte admission exhausted");
    limits.retained_bytes = std::min(limits.retained_bytes - provenance,
        working - transient - provenance - bytes->retained_bytes());
    const CompilerFields fields{image, *bytes};
    auto result = parse(p, limits, &quiet, &fields);
    result.original_image_sha256 = image.sha256();
    result.compiler_patch_set_sha256 = bytes->sha256();
    result.retained_bytes += provenance;
    return result;
}
template <class P>
void weak_context_policy(const P& p, const PostLinkPatchSet& bytes, const NativeTaskControl* control)
{
    bool changed = false;
    for (const auto& record : bytes.records()) {
        detail::task_checkpoint(control);
        changed |= !record.preimage_sha256 || *record.preimage_sha256 != record.observed_sha256;
    }
    if (!changed) return;
    for (const auto& table : p.extra_tables) if (table.path.starts_with("evidence/"))
        for (const auto& row : table.rows) {
            detail::task_checkpoint(control);
            if (row.size() >= 2 && detail::post_link_proof_evidence_kind(row[1]))
                throw ValidationError("post-link-proof-basis: compiler consumer requires replay of every proof family");
        }
}
template <class P, class H>
detail::WeakContextCapture context_parse(const P& p, const H& header, const PeImage& image, WeakModelLimits limits,
                               std::size_t working, const NativeTaskControl* requested)
{
    NativeTaskControl quiet;
    if (requested) quiet.stop_token = requested->stop_token;
    detail::task_checkpoint(&quiet);
    need(image.sha256() == header.image.sha256 && image.image_base() == header.image.image_base
        && image.image_size() == header.image.image_size, header.id, "weak context image identity differs");
    const auto admission = std::min(working, limits.retained_bytes);
    limits.retained_bytes = admission;
    if (!header.required_features.contains("post-link-patches")) return {parse(header, limits, &quiet), {}};
    const auto bytes = detail::capture_compiler_proof_bytes(p, image, &quiet, admission);
    need(bool(bytes), header.id, "The weak relocation review requires the compiler bytes");
    auto result = compiler_parse(header, image, bytes, limits, admission, &quiet);
    weak_context_policy(header, *bytes, &quiet);
    return {std::move(result), bytes};
}
// The rows were checked with the mapping, so only the name is read.
template <class P> std::string external_name(const P& p, std::string_view id)
{
    for (const auto& table : p.extra_tables) {
        if (!table.path.starts_with("evidence/")) continue;
        for (const auto& row : table.rows)
            if (row.size() == 6 && row[0] == id && row[1] == "weak-external-v1") {
                const auto detail = Json::parse(row[5], nullptr, false);
                const auto name = detail.is_object() ? detail.find("name") : detail.end();
                return name != detail.end() && name->is_string() ? name->template get<std::string>() : std::string{};
            }
    }
    return {};
}
} // namespace
WeakExternalModel weak_externals(const Project& p, WeakModelLimits limits, const NativeTaskControl* control)
{
    return parse(p, limits, control);
}
WeakExternalModel weak_externals(const ProjectReadView& p, WeakModelLimits limits, const NativeTaskControl* control)
{
    if (!p.valid() || !p.structurally_validated())
        throw ValidationError("Reading weak mappings requires a validated mapping");
    return parse(detail::ProjectReadFields(p), limits, control);
}
std::string weak_external_name(const Project& p, std::string_view id) { return external_name(p, id); }
std::string weak_external_name(const ProjectReadView& p, std::string_view id)
{
    return external_name(detail::ProjectReadFields(p), id);
}
namespace detail {
WeakContextCapture capture_weak_context(const Project& p, const PeImage& image,
    WeakModelLimits limits, std::size_t working, const NativeTaskControl* control)
{
    return context_parse(p, p, image, limits, working, control);
}
WeakContextCapture capture_weak_context(const ProjectReadView& supplied, const PeImage& image,
    WeakModelLimits limits, std::size_t working, const NativeTaskControl* control)
{
    const auto model = supplied;
    if (!model.structurally_validated()) throw ValidationError("Weak context requires a validated mapping");
    return context_parse(model, ProjectReadFields(model), image, limits, working, control);
}
WeakExternalModel weak_externals_for_context(const Project& p, const PeImage& image,
    WeakModelLimits limits, std::size_t working, const NativeTaskControl* control)
{
    return capture_weak_context(p, image, limits, working, control).model;
}
WeakExternalModel weak_externals_for_context(const ProjectReadView& p, const PeImage& image,
    WeakModelLimits limits, std::size_t working, const NativeTaskControl* control)
{
    return capture_weak_context(p, image, limits, working, control).model;
}
WeakExternalModel weak_externals_with_bytes(const Project& p, const PeImage& image,
    const std::shared_ptr<const PostLinkPatchSet>& bytes, WeakModelLimits limits,
    std::size_t working, const NativeTaskControl* control)
{
    return compiler_parse(p, image, bytes, limits, working, control);
}
WeakExternalModel weak_externals_with_bytes(const ProjectReadView& supplied, const PeImage& image,
    const std::shared_ptr<const PostLinkPatchSet>& bytes, WeakModelLimits limits,
    std::size_t working, const NativeTaskControl* control)
{
    const auto model = supplied;
    if (!model.valid() || !model.structurally_validated())
        throw ValidationError("Weak compiler predicate requires a validated mapping");
    return compiler_parse(ProjectReadFields(model), image, bytes, limits, working, control);
}
} // namespace detail
} // namespace diffzilla
