#include "replicated_group_review.hpp"
#include "diff_replicated_lifecycle.hpp"
#include "diff_replicated_review.hpp"
#include "diffzilla/model.hpp"

#include <algorithm>
#include <map>
#include <set>

namespace diffzilla::diff
{
namespace
{
std::string hex(std::uint32_t value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out = "0x";
    bool started = false;
    for (int shift = 28; shift >= 0; shift -= 4) {
        const auto digit = (value >> shift) & 0xfu;
        if (digit || started || shift == 0) {
            out += digits[digit];
            started = true;
        }
    }
    return out;
}
std::string_view yes(bool value) { return value ? "yes" : "no"; }
bool recorded(const ReplicatedDefinitions& records, std::string_view group)
{
    return std::ranges::any_of(records.reviews, [&](const auto& r) { return r.group == group; });
}
} // namespace

std::string_view replicated_role_name(ReplicatedRoleKind kind) noexcept
{
    switch (kind) {
    case ReplicatedRoleKind::Initializer:
        return "initializer";
    case ReplicatedRoleKind::InitializerHelper:
        return "initializer helper";
    case ReplicatedRoleKind::Destructor:
        return "destructor";
    case ReplicatedRoleKind::DestructorHelper:
        return "destructor helper";
    case ReplicatedRoleKind::InitializerStorage:
        return "initializer storage";
    case ReplicatedRoleKind::DestructorStorage:
        return "destructor storage";
    case ReplicatedRoleKind::InitializerSlot:
        return "initializer slot";
    }
    return "role";
}

std::vector<ReplicatedGroupRow> replicated_group_rows(const ReplicatedDefinitions& records)
{
    std::map<std::string_view, std::size_t> at;
    std::vector<ReplicatedGroupRow> rows;
    rows.reserve(records.groups.size());
    for (const auto& g : records.groups) {
        at.emplace(g.id, rows.size());
        rows.push_back({g.id, g.linkage_name, 0, 0, g.policy, recorded(records, g.id)});
    }
    std::map<std::string_view, std::size_t> copy_group;
    for (const auto& c : records.copies)
        if (const auto found = at.find(c.group); found != at.end()) {
            ++rows[found->second].copies;
            copy_group.emplace(c.id, found->second);
        }
    for (const auto& r : records.roles)
        if (const auto found = copy_group.find(r.copy); found != copy_group.end())
            ++rows[found->second].roles;
    return rows;
}

const ReplicatedDefinition& replicated_group(const ReplicatedDefinitions& records, std::string_view id)
{
    const auto found =
        std::ranges::find_if(records.groups, [&](const auto& g) { return g.id == id || g.linkage_name == id; });
    if (found == records.groups.end())
        throw ValidationError("no replicated group with ID or linkage name " + std::string(id));
    return *found;
}

ReplicatedPolicyRequest replicated_group_pairs(const ReplicatedDefinitions& records, const ReplicatedDefinition& group)
{
    ReplicatedPolicyRequest request;
    request.policy = group.policy;
    const auto kind_of = [&](const StableId& id) {
        const auto r = std::ranges::find(records.roles, id, &ReplicatedRole::id);
        return r == records.roles.end() ? std::optional<ReplicatedRoleKind>{} : std::optional{r->role};
    };
    std::map<std::pair<ReplicatedRoleKind, std::optional<ReplicatedRoleKind>>, std::vector<const ReplicatedRole*>> home;
    for (const auto& r : records.roles)
        if (r.copy == group.home_copy)
            home[{r.role, r.parent.empty() ? std::nullopt : kind_of(r.parent)}].push_back(&r);
    std::set<StableId> members;
    for (const auto& c : records.copies)
        if (c.group == group.id && c.id != group.home_copy)
            members.insert(c.id);
    for (const auto& r : records.roles) {
        if (!members.contains(r.copy))
            continue;
        const auto at = home.find({r.role, r.parent.empty() ? std::nullopt : kind_of(r.parent)});
        if (at != home.end() && at->second.size() == 1)
            request.pairs.push_back({at->second.front()->id, r.id});
    }
    return request;
}

ReplicatedPolicyReview review_replicated_group(const ProjectReadView& model, std::shared_ptr<const PeImage> image,
                                               const ReplicatedDefinitions& records, const ReplicatedDefinition& group,
                                               const NativeTaskControl* control)
{
    auto data = review_replicated_data(model, image, group.id, {}, control);
    auto lifecycle = review_replicated_lifecycle(model, image, data, {}, control);
    return review_replicated_policy(model, std::move(image), std::move(data), std::move(lifecycle),
                                    replicated_group_pairs(records, group), {}, control);
}

std::vector<std::string> replicated_preview_lines(const ProjectReadView& model, const ReplicatedPolicyReview& review)
{
    std::vector<std::string> out;
    const auto& data = review.data_summary();
    const auto& lifecycle = review.lifecycle_summary();
    const auto& home_copy = data.group.home_copy;
    std::map<std::string_view, std::string_view> module_names;
    for (const auto& m : model.modules())
        module_names.emplace(m.id, m.name);
    std::map<std::string_view, const Contribution*> owners;
    for (const auto& c : model.contributions())
        owners.emplace(c.id, &c);
    std::map<std::string_view, const ProjectSymbol*> symbols;
    std::map<std::string_view, std::vector<const ProjectSymbol*>> functions; // by contribution
    for (const auto& s : model.symbols()) {
        symbols.emplace(s.id, &s);
        if (s.kind == SymbolKind::Function && s.rva && s.size)
            functions[s.contribution_id].push_back(&s);
    }
    const auto module_of = [&](std::string_view module) {
        const auto at = module_names.find(module);
        return std::string(at == module_names.end() ? module : at->second);
    };
    const auto owner_module = [&](std::string_view contribution) {
        const auto at = owners.find(contribution);
        return at == owners.end() ? std::string("?") : module_of(at->second->module_id);
    };
    const auto name_of = [&](std::string_view symbol) {
        const auto at = symbols.find(symbol);
        return std::string(at == symbols.end() ? symbol : std::string_view(at->second->name));
    };
    std::set<std::string> seen;
    const auto add = [&](std::string line) {
        if (seen.insert(line).second)
            out.push_back("  " + std::move(line));
    };
    std::string home_module = "?";
    for (const auto& copy : data.copies)
        if (copy.original.id == home_copy)
            home_module = module_of(copy.original.module);
    // The other copies and their roles leave the comparison: the home stands for them.
    for (const auto& copy : data.copies)
        if (copy.original.id != home_copy)
            add((copy.original.raw_name.empty() ? name_of(copy.original.symbol) : copy.original.raw_name) + " in " +
                module_of(copy.original.module) + ": omitted, the home in " + home_module + " is used in its place");
    std::map<std::string_view, const ReplicatedLifecycleRoleFact*> roles;
    for (const auto& r : lifecycle.roles)
        roles.emplace(r.original.id, &r);
    std::set<std::string_view> slot_owners, omitted_slots;
    for (const auto& r : lifecycle.roles) {
        const auto& role = r.original;
        if (role.copy == home_copy || !role.enabled)
            continue;
        if (role.role == ReplicatedRoleKind::InitializerSlot) {
            std::string initializer = "?";
            if (const auto parent = roles.find(role.parent); parent != roles.end())
                initializer = name_of(parent->second->original.entity);
            add(initializer + " slot in " + module_of(role.module) + ": omitted with its initializer");
            omitted_slots.insert(role.entity);
        } else if (role.role == ReplicatedRoleKind::Initializer || role.role == ReplicatedRoleKind::Destructor)
            add(name_of(role.entity) + " in " + module_of(role.module) + ": omitted, its " +
                std::string(replicated_role_name(role.role)) + " runs in " + home_module + " only");
    }
    // The functions that read a copy: they compare against the home after adoption.
    for (const auto& field : data.fields) {
        if (field.target_copies.empty() || field.consumer == ReplicatedConsumerKind::Self)
            continue;
        const auto at = functions.find(field.original.contribution_id);
        if (at == functions.end())
            continue;
        for (const auto* f : at->second)
            if (field.original.source.value >= f->rva->value &&
                std::uint64_t(field.original.source.value) < std::uint64_t(f->rva->value) + *f->size)
                add(f->name + " in " + owner_module(field.original.contribution_id) + ": reads " +
                    (field.target_name.empty() ? field.original.target_id : field.target_name) +
                    ", which compares as the home after adoption");
    }
    // The slots left beside an omitted one pair again by order without it.
    for (const auto& ref : model.references())
        if (omitted_slots.contains(ref.id))
            slot_owners.insert(ref.contribution_id);
    for (const auto& ref : model.references())
        if (slot_owners.contains(ref.contribution_id) && !omitted_slots.contains(ref.id))
            add(name_of(ref.target_id) + " in " + owner_module(ref.contribution_id) +
                " and its slot: its slot moves up in the order once the omitted slots are left out, so it may pair with another rebuilt initializer");
    if (!out.empty())
        out.insert(out.begin(), "Rows adopting can move in the unit reports (" + std::to_string(out.size()) + "):");
    return out;
}

ReplicatedPolicyAcknowledgements replicated_acknowledgements_needed(const ReplicatedPolicyReview& review)
{
    const auto& s = review.summary();
    if (s.policy == ReplicatedPolicy::PerUnit)
        return {};
    return {true, s.declared_nonhome_initializers > 0, s.declared_nonhome_destructors > 0, true};
}

std::vector<std::string> replicated_review_lines(const ProjectReadView& model, const ReplicatedPolicyReview& review,
                                                 const ReplicatedDefinitions& records,
                                                 const ReplicatedDefinition& group, std::size_t shown)
{
    std::vector<std::string> out;
    const auto& data = review.data_summary();
    const auto& lifecycle = review.lifecycle_summary();
    const auto& policy = review.summary();
    std::size_t copies = 0;
    for (const auto& c : records.copies)
        copies += c.group == group.id;
    const auto home = std::ranges::find(records.copies, group.home_copy, &ReplicatedCopy::id);
    // The home by its module's name, as the omitted rows give it, and its address.
    std::string home_text = "?";
    if (home != records.copies.end()) {
        home_text = home->module;
        for (const auto& m : model.modules())
            if (m.id == home->module) home_text = m.name;
        home_text += " at " + hex(home->start.value);
    }
    out.push_back("Group " + group.id + " " + group.linkage_name + ": " + std::to_string(copies) + " copies, home " + home_text);
    out.push_back("Data: payload equivalent " + std::string(yes(data.payload_equivalent)) +
                  ", original fields consistent " + std::string(yes(data.original_fields_consistent)) +
                  ", consumers with relocations that are not weak can use the home " + std::string(yes(data.ordinary_consumers_routable)) + ", " +
                  std::to_string(data.fields.size()) + " fields");
    out.push_back("Lifecycle: home has an initializer " + std::string(yes(lifecycle.home_has_initializer)) +
                  ", other copies have initializers " + std::string(yes(lifecycle.nonhome_has_initializer)) +
                  ", declared relationships observed " + std::string(yes(lifecycle.declared_relationships_observed)) +
                  ", known consumers closed " + std::string(yes(lifecycle.known_consumer_closed)) +
                  ", copies written only by their initializers " + std::string(yes(lifecycle.copies_constant)) +
                  ", copies without an initializer read by one " + std::string(yes(lifecycle.constants_read)) +
                  ", parts in their copies' modules " + std::string(yes(lifecycle.parts_in_place)) + ", " +
                  std::to_string(lifecycle.nodes.size()) + " nodes, " + std::to_string(lifecycle.edges.size()) +
                  " edges");
    out.push_back("Policy " + std::string(policy.policy == ReplicatedPolicy::Single ? "single" : "per-unit") + ": " +
                  std::to_string(policy.comparisons.size()) + " role comparisons, all declared roles paired " +
                  std::string(yes(policy.all_declared_roles_paired)) + ", comparisons complete " +
                  std::string(yes(policy.comparisons_complete)) + ", corresponding roles equal " +
                  std::string(yes(policy.corresponding_roles_equal)) + ", " +
                  std::to_string(policy.unpaired_roles.size()) + " roles unpaired");
    out.push_back("Adopting leaves out " + std::to_string(policy.declared_nonhome_initializers) + " initializers, " +
                  std::to_string(policy.declared_nonhome_slots) + " slots and " +
                  std::to_string(policy.declared_nonhome_destructors) + " destructors of the other copies");
    // Why consumers are not routable: each field that reads or holds a copy, by what kind of consumer it is.
    std::map<std::string_view, std::size_t> consumers;
    std::vector<const ReplicatedDataField*> unroutable;
    for (const auto& f : data.fields) {
        const auto kind = f.consumer == ReplicatedConsumerKind::Direct       ? "direct"
                          : f.consumer == ReplicatedConsumerKind::Self       ? "inside a copy"
                          : f.consumer == ReplicatedConsumerKind::Interior   ? "into a copy"
                          : f.consumer == ReplicatedConsumerKind::Alias      ? "through another name"
                          : f.consumer == ReplicatedConsumerKind::Numeric    ? "numeric"
                          : f.consumer == ReplicatedConsumerKind::Unresolved ? "unresolved"
                          : f.consumer == ReplicatedConsumerKind::Contextual ? "contextual"
                                                                             : "inconsistent";
        ++consumers[kind];
        const bool routable = f.consistent && f.consumer != ReplicatedConsumerKind::Unresolved &&
                              f.consumer != ReplicatedConsumerKind::Contextual &&
                              f.consumer != ReplicatedConsumerKind::Alias &&
                              !(f.consumer == ReplicatedConsumerKind::Numeric && !f.target_copies.empty());
        if (!routable)
            unroutable.push_back(&f);
    }
    std::string fields = "Fields:";
    for (const auto& [kind, count] : consumers)
        fields += " " + std::to_string(count) + " " + std::string(kind);
    out.push_back(fields);
    for (std::size_t i = 0; i < unroutable.size() && i < shown; ++i) {
        const auto& f = *unroutable[i];
        out.push_back("  not routable: " + f.original.id + " at " + hex(f.original.source.value) + " refers to " +
                      (f.target_name.empty() ? f.original.target_id : f.target_name) +
                      (f.consistent ? "" : ", inconsistent"));
    }
    if (unroutable.size() > shown)
        out.push_back("  ...");
    std::size_t differing = 0;
    for (const auto& c : policy.comparisons)
        differing += !c.corresponding.equivalent;
    const auto role_fact = [&](std::string_view id) -> const ReplicatedLifecycleRoleFact* {
        const auto at = std::ranges::find(lifecycle.roles, id, [](const auto& r) { return r.original.id; });
        return at == lifecycle.roles.end() ? nullptr : &*at;
    };
    const auto role_text = [&](const ReplicatedLifecycleRoleFact* role, std::string_view id) {
        if (!role)
            return std::string(id);
        std::string module = role->original.module;
        for (const auto& m : model.modules())
            if (m.id == role->original.module)
                module = m.name;
        return (role->original.raw_name.empty() ? role->original.entity : role->original.raw_name) + " in " + module;
    };
    const auto offset_text = [](std::uint32_t offset) {
        static constexpr char digits[] = "0123456789abcdef";
        std::string s;
        for (; offset || s.size() < 2; offset >>= 4)
            s.insert(s.begin(), digits[offset & 0xfu]);
        return "+0x" + s;
    };
    if (differing) {
        out.push_back(std::to_string(differing) + " role comparisons differ:");
        std::size_t listed = 0;
        for (const auto& c : policy.comparisons) {
            if (c.corresponding.equivalent)
                continue;
            if (listed++ == shown) {
                out.push_back("  ...");
                break;
            }
            // Each role by its entity's name and module, and its length when the two differ.
            const auto* member = role_fact(c.pair.member);
            const auto* home_role = role_fact(c.pair.home);
            auto line = "  " + std::string(replicated_role_name(c.kind)) + " " + role_text(member, c.pair.member) +
                        " against " + role_text(home_role, c.pair.home) + ": " +
                        std::to_string(c.corresponding.strict_percent) + "%";
            if (member && home_role && member->original.size && home_role->original.size &&
                *member->original.size != *home_role->original.size)
                line += ", length " + std::to_string(*member->original.size) + " against " +
                        std::to_string(*home_role->original.size) + " bytes";
            if (!c.corresponding.diagnostics.empty())
                line += " (" + c.corresponding.diagnostics.front() + ")";
            out.push_back(line);
            // Its differing rows, each at its offset in the member (or in the home where the member has none): the
            // member on the left, the home on the right.
            const auto text = [](const std::optional<Line>& l) {
                std::string s;
                if (!l)
                    return std::string("(none)");
                for (const auto& token : l->tokens)
                    s += token.text;
                return s;
            };
            for (const auto& row : c.corresponding.rows)
                if (row.change != Change::Equal) {
                    const auto& at = row.target ? row.target : row.base;
                    // The relocated field that differs, by its own offset: the model names a field, not its opcode.
                    std::optional<std::uint32_t> field;
                    if (at)
                        for (const auto& token : at->tokens)
                            if (token.field && (!field || token.differs)) {
                                field = token.field;
                                if (token.differs)
                                    break;
                            }
                    // Otherwise the decoded field of that instruction, from the lifecycle's edges.
                    const auto* side = row.target ? member : home_role;
                    if (at && !field && side)
                        for (const auto& edge : lifecycle.edges)
                            if (edge.instruction &&
                                edge.instruction->value == std::uint64_t(side->original.start.value) + at->offset &&
                                edge.source.value > edge.instruction->value) {
                                field = edge.source.value - side->original.start.value;
                                break;
                            }
                    auto shown_row = "    " + std::string(row.target ? "" : "home ") +
                                     (at ? offset_text(at->offset) +
                                               (field && *field != at->offset ? " (field " + offset_text(*field) + ")"
                                                                              : std::string()) +
                                               ": "
                                         : std::string()) +
                                     text(row.target) + "  |  " + text(row.base);
                    for (const auto& cause : row.causes)
                        shown_row += "  [" + cause + "]";
                    out.push_back(shown_row);
                }
        }
    }
    std::vector<const Diagnostic*> diagnostics;
    for (const auto* list : {&data.diagnostics, &lifecycle.diagnostics})
        for (const auto& d : *list)
            diagnostics.push_back(&d);
    if (!diagnostics.empty()) {
        out.push_back(std::to_string(diagnostics.size()) + " review diagnostics:");
        for (std::size_t i = 0; i < diagnostics.size() && i < shown; ++i)
            out.push_back("  " + std::string(diagnostics[i]->severity == Severity::Error ? "error" : "warning") +
                          " [" + diagnostics[i]->code + "] " + diagnostics[i]->entity_id + ": " +
                          diagnostics[i]->message);
        if (diagnostics.size() > shown)
            out.push_back("  ...");
    }
    return out;
}

std::optional<ReplicatedMembership> replicated_membership(const ReplicatedDefinitions& records,
                                                          std::string_view symbol)
{
    if (symbol.empty())
        return std::nullopt;
    const ReplicatedCopy* copy = nullptr;
    std::optional<ReplicatedRoleKind> role;
    for (const auto& c : records.copies)
        if (c.symbol == symbol) {
            copy = &c;
            break;
        }
    if (!copy)
        for (const auto& r : records.roles)
            if (r.entity_kind == ReplicatedEntityKind::Symbol && r.entity == symbol) {
                const auto c = std::ranges::find(records.copies, r.copy, &ReplicatedCopy::id);
                if (c == records.copies.end())
                    continue;
                copy = &*c;
                role = r.role;
                break;
            }
    if (!copy)
        return std::nullopt;
    const auto group = std::ranges::find(records.groups, copy->group, &ReplicatedDefinition::id);
    if (group == records.groups.end())
        return std::nullopt;
    ReplicatedMembership out{group->id, group->linkage_name, 0, group->home_copy == copy->id,
                             recorded(records, group->id), role};
    for (const auto& c : records.copies)
        out.copies += c.group == group->id;
    return out;
}
} // namespace diffzilla::diff
