#include "diff_replicated_adoption.hpp"
#include "diff_replicated_facts.hpp"
#include "diff_weak_edit.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include "replicated_group_review.hpp"
#include "revision_editor.hpp"
#include "switch_storage_budget.hpp"
#include "switch_storage_v2.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::diff
{
struct ReplicatedPolicyAdoptionData : WeakEditPlan {
    ProjectReadView before;
    std::shared_ptr<const PeImage> image;
    ReplicatedPolicyAdoptionSummary summary;
};
namespace
{
using Json = nlohmann::json;
void need(bool valid, std::string_view why)
{
    if (!valid)
        throw ValidationError("Replicated policy adoption: " + std::string(why));
}
bool image_matches(const ProjectReadView& model, const PeImage& image)
{
    return model.image().sha256 == image.sha256() && model.image().image_base == image.image_base() &&
           model.image().image_size == image.image_size();
}
const std::vector<std::string>* metadata_row(const Project& p, MetadataKind kind, std::string_view id)
{
    const auto& header = metadata_schema(kind).header;
    const std::vector<std::string>* found = nullptr;
    for (const auto& table : p.extra_tables)
        if (table.header == header)
            for (const auto& row : table.rows)
                if (row[0] == id) {
                    need(!found, "duplicate metadata identity");
                    found = &row;
                }
    return found;
}
bool source_used(const Project& p, std::string_view source, const std::set<StableId>& removed,
                 const NativeTaskControl* control)
{
    const auto uses = [&](std::string_view value) {
        const auto colon = value.rfind(':');
        return colon != value.npos && value.substr(0, colon) == source;
    };
    const auto records = [&](const auto& values) {
        for (const auto& value : values) {
            detail::task_checkpoint(control);
            if (uses(value.provenance))
                return true;
        }
        return false;
    };
    if (records(p.symbols) || records(p.references) || records(p.contributions) || records(p.fold_groups) ||
        records(p.fold_members) || records(p.fold_emissions) || records(p.fold_choices) || records(p.comparison_units))
        return true;
    for (const auto& table : p.extra_tables)
        for (const auto& row : table.rows) {
            detail::task_checkpoint(control);
            if (removed.contains(row[0]))
                continue;
            if ((table.path.starts_with("evidence/") || table.path.starts_with("aliases/")) && row[3] == source)
                return true;
            if (table.path.starts_with("ranges/") && row[6] == source)
                return true;
        }
    return false;
}
std::set<StableId> identities(const Project& p, const NativeTaskControl* control)
{
    std::set<StableId> result{p.id, p.image.id};
    const auto add = [&](const auto& values) {
        for (const auto& value : values) {
            detail::task_checkpoint(control);
            result.insert(value.id);
        }
    };
    add(p.sections);
    add(p.modules);
    add(p.contributions);
    add(p.symbols);
    add(p.references);
    add(p.types);
    add(p.fold_groups);
    add(p.fold_members);
    add(p.fold_emissions);
    add(p.fold_choices);
    add(p.comparison_units);
    for (const auto& table : p.extra_tables)
        for (const auto& row : table.rows) {
            detail::task_checkpoint(control);
            result.insert(row[0]);
        }
    return result;
}
StableId fresh_id(const Project& p, std::set<StableId>& ids, std::string_view family, const std::string& key)
{
    for (unsigned attempt = 0; attempt < 256; ++attempt) {
        auto id = fold_record_id(p, family, key + ":" + std::to_string(attempt));
        if (ids.insert(id).second)
            return id;
    }
    throw ValidationError("Replicated policy adoption: exhausted identity collision budget");
}
std::vector<ReplicatedCorrespondence> pairs(const ReplicatedPolicyReview& review)
{
    std::vector<ReplicatedCorrespondence> result;
    for (const auto& item : review.summary().comparisons)
        result.push_back({{}, {}, item.pair.home, item.pair.member, item.copy, {}});
    std::ranges::sort(result, [](const auto& a, const auto& b) {
        return std::tie(a.home, a.member, a.copy) < std::tie(b.home, b.member, b.copy);
    });
    return result;
}
Json choice(const ReplicatedPolicyRecord& r, std::span<const ReplicatedCorrespondence> correspondences,
            std::span<const ReplicatedAliasChoice> aliases = {})
{
    Json result = {{"version", 1},
                   {"group", r.group},
                   {"home", r.home_copy},
                   {"policy", r.policy == ReplicatedPolicy::Single ? "single" : "per-unit"},
                   {"linkage", r.linkage_name},
                   {"image_sha256", r.image_sha256},
                   {"data_digest", r.data_digest},
                   {"lifecycle_digest", r.lifecycle_digest},
                   {"comparison_digest", r.comparison_digest},
                   {"address_identity", r.acknowledgements.address_identity},
                   {"initialization", r.acknowledgements.initialization},
                   {"destruction", r.acknowledgements.destruction},
                   {"runtime_scope", r.acknowledgements.runtime_scope},
                   {"nonhome_initializers", r.nonhome_initializers},
                   {"nonhome_destructors", r.nonhome_destructors},
                   {"nonhome_slots", r.nonhome_slots},
                   {"suppress_all_initializers", r.suppress_all_initializers},
                   {"pairs", Json::array()}};
    for (const auto& pair : correspondences)
        result["pairs"].push_back({pair.home, pair.member, pair.copy});
    if (!aliases.empty()) {
        result["aliases"] = Json::array();
        for (const auto& a : aliases)
            result["aliases"].push_back({a.alias, a.copy, a.linkage});
    }
    return result;
}
// New records store generation 2; generation 1 is only written by a test of older records.
ReplicatedPolicyRecord record(const ReplicatedPolicyReview& review, ReplicatedPolicyAcknowledgements ack,
                              int generation = 2)
{
    const auto& s = review.summary();
    ReplicatedPolicyRecord r;
    r.group = s.group;
    r.home_copy = review.data_summary().group.home_copy;
    r.policy = s.policy;
    r.linkage_name = review.data_summary().group.linkage_name;
    r.image_sha256 = s.image_sha256;
    auto digests = replicated_review_digests(review, generation);
    r.data_digest = std::move(digests.data);
    r.lifecycle_digest = std::move(digests.lifecycle);
    r.comparison_digest = std::move(digests.comparison);
    r.acknowledgements = ack;
    r.nonhome_initializers = s.declared_nonhome_initializers;
    r.nonhome_destructors = s.declared_nonhome_destructors;
    r.nonhome_slots = s.declared_nonhome_slots;
    r.suppress_all_initializers = s.suppresses_all_declared_initializers;
    return r;
}
Json descriptor(const ReplicatedPolicyRecord& r)
{
    auto j = choice(r, {});
    j.erase("pairs");
    j.erase("group");
    j["data_digest"] = r.data_digest;
    j["lifecycle_digest"] = r.lifecycle_digest;
    j["comparison_digest"] = r.comparison_digest;
    return j;
}

std::vector<ReplicatedAliasChoice> saved_aliases(const ReplicatedDefinitions& records, std::string_view review)
{
    std::vector<ReplicatedAliasChoice> result;
    for (const auto& a : records.aliases)
        if (a.review == review)
            result.push_back({a.alias, a.copy, a.linkage});
    std::ranges::sort(result, [](const auto& a, const auto& b) {
        return std::tie(a.alias, a.copy, a.linkage) < std::tie(b.alias, b.copy, b.linkage);
    });
    return result;
}
std::vector<ReplicatedAliasDisposition> alias_dispositions(const ReplicatedPolicyReview& review,
                                                           std::vector<ReplicatedAliasChoice>& choices,
                                                           const PeImage& image, const NativeTaskControl* control)
{
    need(choices.size() <= 4096, "alias choice limit exceeded");
    std::ranges::sort(choices, [](const auto& a, const auto& b) {
        return std::tie(a.alias, a.copy, a.linkage) < std::tie(b.alias, b.copy, b.linkage);
    });
    const auto& data = review.data_summary();
    if (review.summary().policy == ReplicatedPolicy::PerUnit) {
        need(choices.empty(), "Under the per-unit policy, aliases use the mapping. Remove the home placements");
        return {};
    }
    need(data.aliases.size() == choices.size(), "Choose a home placement for every overlapping alias");
    const auto home = std::ranges::find(data.copies, data.group.home_copy, [](const auto& c) { return c.original.id; });
    need(home != data.copies.end() && home->size, "alias home extent is unavailable");
    std::set<StableId> ids;
    std::map<std::string_view, std::size_t> names;
    std::vector<ReplicatedAliasDisposition> result;
    for (const auto& a : choices) {
        detail::task_checkpoint(control);
        need(!a.alias.empty() && a.alias.size() <= 4096 && !a.copy.empty() && a.copy.size() <= 4096,
             "Supply an alias ID and a copy ID, each at most 4,096 bytes");
        need(ids.insert(a.alias).second, "duplicate alias placement");
        need(!a.linkage.empty() && a.linkage.size() <= 4096 &&
                 std::ranges::none_of(a.linkage, [](unsigned char c) { return c < 32 || c == 127; }),
             "Supply a raw linkage name of at most 4,096 bytes without control characters");
        validate_metadata_text(a.linkage);
        const auto alias = std::ranges::find(data.aliases, a.alias, [](const auto& v) { return v.symbol.id; });
        need(alias != data.aliases.end(), "alias is absent from the reviewed original extent");
        need(alias->copies.size() == 1 && alias->copies.front() == a.copy,
             "alias copy is absent or physically ambiguous");
        const auto copy = std::ranges::find(data.copies, a.copy, [](const auto& c) { return c.original.id; });
        need(copy != data.copies.end() && copy->size, "alias copy extent is unavailable");
        const auto& symbol = alias->symbol;
        need(symbol.kind == SymbolKind::Data && symbol.rva && symbol.size && *symbol.size > 0 &&
                 symbol.contribution_id == copy->original.owner && !symbol.absolute_value,
             "The alias needs a confirmed data size and must belong to the copy's allocation");
        const auto start = std::uint64_t(symbol.rva->value);
        const auto copy_start = std::uint64_t(copy->original.start.value);
        need(start >= copy_start && start - copy_start <= *copy->size &&
                 *symbol.size <= *copy->size - (start - copy_start) && start - copy_start <= *home->size &&
                 *symbol.size <= *home->size - (start - copy_start),
             "alias crosses the reviewed copy or home extent");
        const auto projected = std::uint64_t(home->original.start.value) + start - copy_start;
        need(projected <= UINT32_MAX && *symbol.size <= std::uint64_t(UINT32_MAX) + 1 - projected,
             "alias home geometry overflows");
        need(!a.linkage.starts_with("??_C@"), "A pooled-string alias needs matching string bytes");
        if (a.linkage.starts_with("__real@")) {
            const auto literal = parse_real_literal_name(a.linkage);
            need(literal.status == RealNameStatus::Value && literal.width == *symbol.size &&
                     home->original.storage != SectionKind::Bss && copy->original.storage != SectionKind::Bss,
                 "compiler value alias disagrees with its storage extent");
            const auto bytes = image.read(*symbol.rva, literal.width);
            const auto home_bytes = image.read(Rva{static_cast<std::uint32_t>(projected)}, literal.width);
            need(std::equal(literal.bytes().begin(), literal.bytes().end(), bytes.begin()) &&
                     std::equal(literal.bytes().begin(), literal.bytes().end(), home_bytes.begin()),
                 "compiler value alias disagrees with original bytes");
            for (const auto& field : data.fields) {
                detail::task_checkpoint(control);
                const auto at = std::uint64_t(field.original.source.value);
                const auto overlaps = [&](std::uint64_t begin) { return at < begin + *symbol.size && at + 4 > begin; };
                need(!field.symbolic || (!overlaps(start) && !overlaps(projected)),
                     "compiler value alias storage contains a symbolic field");
            }
        }
        if (a.linkage == data.group.linkage_name)
            need(projected == home->original.start.value && *symbol.size == *home->size,
                 "alias output linkage conflicts with the data home extent");
        else {
            auto [at, added] = names.emplace(a.linkage, result.size());
            if (!added) {
                const auto& previous = result[at->second];
                need(previous.home_start.value == projected && previous.size == *symbol.size,
                     "same alias name requires equal home offset and extent");
                const bool here = a.copy == data.group.home_copy;
                const bool there = previous.choice.copy == data.group.home_copy;
                if ((here && !there) || (here == there && a.alias < previous.choice.alias))
                    at->second = result.size();
            }
        }
        result.push_back({a, home->original.symbol, symbol.name, *symbol.rva,
                          Rva{static_cast<std::uint32_t>(projected)}, *symbol.size, symbol.binding, a.alias});
    }
    for (auto& a : result)
        a.representative = a.choice.linkage == data.group.linkage_name
                               ? home->original.symbol
                               : result[names.at(a.choice.linkage)].choice.alias;
    need(result.size() == data.aliases.size(), "Choose a home placement for every overlapping alias");
    return result;
}

void admit(const ReplicatedPolicyReview& review, ReplicatedPolicyAcknowledgements ack,
           std::span<const ReplicatedAliasDisposition> aliases = {},
           std::span<const ReplicatedWeakDataReference> weak = {})
{
    const auto& s = review.summary();
    if (s.policy == ReplicatedPolicy::PerUnit)
        return;
    need(!s.unrouted_compiler_data_uses,"Record a relocation for the compiler's data use or leave its definition in place");
    need(s.original_runtime_checked && s.original_role_omissions_compatible,
         "For uses in the original, leave the definitions in place or review more of the original");
    need(!s.original_nonhome_data_uses,"Review how each use of a non-home copy in the original reaches its data");
    need(ack.address_identity && ack.runtime_scope, "acknowledge changed data identity and incomplete runtime scope");
    need(!s.declared_nonhome_initializers || ack.initialization, "acknowledge suppressed initialization");
    need(!s.declared_nonhome_destructors || ack.destruction, "acknowledge suppressed destruction");
    need(s.payload_equivalent && review.data_summary().original_fields_consistent,
         "original payload/geometry or field decisions disagree");
    for (const auto& field : review.data_summary().fields) {
        need(field.consistent, "relevant original field needs repair");
        if (field.consumer == ReplicatedConsumerKind::Numeric)
            continue;
        need(field.consumer != ReplicatedConsumerKind::Unresolved &&
                 (field.consumer != ReplicatedConsumerKind::Contextual ||
                  std::ranges::any_of(weak, [&](const auto& r) { return r.reference == field.original.id; })),
             "reference needs contextual routing review");
        if (field.consumer == ReplicatedConsumerKind::Alias) {
            need(std::ranges::any_of(
                     review.data_summary().copies,
                     [&](const auto& copy) { return field.original.target_id == copy.original.symbol; }) ||
                     std::ranges::any_of(aliases,
                                         [&](const auto& a) { return field.original.target_id == a.choice.alias; }),
                 "anchor or alias needs a route supported by the review");
        }
    }
    const auto& life = review.lifecycle_summary();
    need(life.roles.empty() || (life.declared_relationships_observed && s.known_consumer_closed),
         "For known initializer and destructor dependencies, leave the definitions in place or review the relationships");
    need(life.copies_constant, "a copy written outside its initializer is not a constant");
    need(life.constants_read, "a copy without an initializer must be read by a group initializer");
    need(life.parts_in_place, "each member's initializer, destructor and slot must lie in its copy's module, with a slot reaching each initializer");
    for (const auto& comparison : s.comparisons)
        need(comparison.corresponding.complete && comparison.corresponding.extent_confirmed &&
                 comparison.corresponding.equivalent,
             "selected role comparison is incomplete or differs");
    std::set<ReplicatedRoleKind> home_kinds;
    for (const auto& r : life.roles)
        if (r.original.copy == review.data_summary().group.home_copy)
            home_kinds.insert(r.original.role);
    for (const auto& id : s.unpaired_roles) {
        const auto at = std::ranges::find(life.roles, id, [](const auto& r) { return r.original.id; });
        need(at != life.roles.end(), "unpaired role disappeared");
        need(!home_kinds.contains(at->original.role),
             "Choose a counterpart for each matching role in the home copy");
    }
    // No declared home lifecycle is not proof that runtime initialization is
    // absent. Its suppressed declared entries stay part of the acknowledgement.
}
bool same_record(const ReplicatedPolicyRecord& r, const ReplicatedPolicyRecord& expected,
                 const ReplicatedPolicyReview& reviewed)
{
    return r.home_copy == expected.home_copy && r.linkage_name == expected.linkage_name &&
           r.policy == expected.policy && reviewed.data_summary().group.policy == r.policy &&
           r.image_sha256 == expected.image_sha256 && r.data_digest == expected.data_digest &&
           r.lifecycle_digest == expected.lifecycle_digest && r.comparison_digest == expected.comparison_digest &&
           r.nonhome_initializers == expected.nonhome_initializers &&
           r.nonhome_destructors == expected.nonhome_destructors && r.nonhome_slots == expected.nonhome_slots &&
           r.suppress_all_initializers == expected.suppress_all_initializers;
}
// The generation whose three digests all match the record, trying generation 2 first; 0 when neither does. A record
// never mixes generations.
int record_generation(const ReplicatedPolicyRecord& r, const ReplicatedPolicyReview& reviewed)
{
    for (const int generation : {2, 1})
        if (same_record(r, record(reviewed, r.acknowledgements, generation), reviewed))
            return generation;
    return 0;
}
std::optional<StableId> matching(const ProjectReadView& model, const ReplicatedDefinitions& records,
                                 const ReplicatedPolicyReview& reviewed, ReplicatedPolicyAcknowledgements* ack,
                                 const NativeTaskControl* control, int* matched = nullptr)
{
    const auto existing = std::ranges::find(records.reviews, reviewed.summary().group, &ReplicatedPolicyRecord::group);
    if (existing == records.reviews.end())
        return {};
    const auto& r = *existing;
    const auto generation = record_generation(r, reviewed);
    if (!generation)
        return {};
    auto desired = pairs(reviewed);
    std::vector<ReplicatedCorrespondence> saved;
    for (const auto& pair : records.correspondences) {
        detail::task_checkpoint(control);
        if (pair.review == r.id)
            saved.push_back(pair);
    }
    std::ranges::sort(saved, [](const auto& a, const auto& b) {
        return std::tie(a.home, a.member, a.copy) < std::tie(b.home, b.member, b.copy);
    });
    if (saved.size() != desired.size())
        return {};
    for (std::size_t n = 0; n < saved.size(); ++n)
        if (saved[n].home != desired[n].home || saved[n].member != desired[n].member ||
            saved[n].copy != desired[n].copy || saved[n].provenance != r.provenance)
            return {};
    const auto colon = r.provenance.rfind(':');
    if (colon == r.provenance.npos || r.provenance.substr(colon + 1) != "1")
        return {};
    const auto source = r.provenance.substr(0, colon);
    const auto aliases = saved_aliases(records, r.id);
    if (aliases.size() > 4096)
        return {};
    for (const auto& a : records.aliases) {
        detail::task_checkpoint(control);
        if (a.review == r.id && a.provenance != r.provenance)
            return {};
    }
    const auto hash = sha256(choice(r, saved, aliases).dump());
    bool found = false;
    for (const auto& table : model.extra_tables())
        if (table.path == "sources.csv")
            for (const auto& row : table.rows) {
                detail::task_checkpoint(control);
                if (row[0] == source)
                    found = row[2] == hash && row[3] == "1";
            }
    if (!found)
        return {};
    if (ack)
        *ack = r.acknowledgements;
    if (matched)
        *matched = generation;
    return r.id;
}
std::string source_of(std::string_view provenance) { return std::string(provenance.substr(0, provenance.rfind(':'))); }
// The edits that store `next` in place of the record `r`: a new sealing source, the record's detail and every row
// sealed by the old source moved to the new one, and the old source removed once nothing else uses it.
std::vector<Operation> reseal(const Project& project, std::set<StableId>& ids, std::set<StableId>& moved,
                              const ReplicatedDefinitions& records, const ReplicatedPolicyRecord& r,
                              ReplicatedPolicyRecord next, const NativeTaskControl* control)
{
    std::vector<ReplicatedCorrespondence> saved;
    for (const auto& pair : records.correspondences)
        if (pair.review == r.id)
            saved.push_back(pair);
    std::ranges::sort(saved, [](const auto& a, const auto& b) {
        return std::tie(a.home, a.member, a.copy) < std::tie(b.home, b.member, b.copy);
    });
    const auto aliases = saved_aliases(records, r.id);
    const auto hash = sha256(choice(next, saved, aliases).dump());
    const auto source = fresh_id(project, ids, "replicated-policy-choices", hash);
    next.provenance = source + ":1";
    std::vector<Operation> out;
    out.emplace_back(MetadataOperation{
        MetadataKind::Source,
        source,
        EditMode::Add,
        {{"label", "Reviewed replicated-policy choices"}, {"sha256", hash}, {"records", "1"}}});
    out.emplace_back(MetadataOperation{MetadataKind::Evidence, r.id, EditMode::Update,
                                       {{"source", source}, {"record", "1"}, {"detail", descriptor(next).dump()}}});
    moved.insert(r.id);
    for (const auto& pair : saved) {
        moved.insert(pair.id);
        out.emplace_back(
            MetadataOperation{MetadataKind::Evidence, pair.id, EditMode::Update, {{"source", source}, {"record", "1"}}});
    }
    for (const auto& a : records.aliases)
        if (a.review == r.id) {
            moved.insert(a.id);
            out.emplace_back(
                MetadataOperation{MetadataKind::Evidence, a.id, EditMode::Update, {{"source", source}, {"record", "1"}}});
        }
    (void)control;
    return out;
}
std::filesystem::path project_root(const ProjectReadView& model)
{
    try {
        return model.root();
    } catch (const std::exception&) {
        return {};
    }
}
std::optional<std::vector<ReplicatedReviewFact>> saved_facts(const ProjectReadView& model, std::string_view digest)
{
    return load_replicated_review_facts(project_root(model), digest);
}
constexpr std::string_view comparison_refusal = "selected role comparison is incomplete or differs";
// The other groups a review's roles read through its lifecycle edges, by ID.
std::vector<StableId> groups_read(const ReplicatedDefinitions& records, const ReplicatedPolicyReview& review)
{
    std::map<std::string_view, std::string_view> group_of_symbol;
    for (const auto& copy : records.copies)
        if (copy.group != review.summary().group)
            group_of_symbol.emplace(copy.symbol, copy.group);
    std::set<StableId> read;
    for (const auto& edge : review.lifecycle_summary().edges)
        if (edge.original)
            if (const auto at = group_of_symbol.find(edge.original->target_id); at != group_of_symbol.end())
                read.emplace(at->second);
    return {read.begin(), read.end()};
}
// Whether a group's single policy applies to the roles that read its copies, as the policy review decides it (its
// other-group step): the policy is recorded as single and the group's data still matches the record.
bool single_policy_applies(const ProjectReadView& model, const std::shared_ptr<const PeImage>& image,
                           const ReplicatedDefinitions& records, std::string_view group,
                           const NativeTaskControl* control)
{
    const auto r = std::ranges::find(records.reviews, group, &ReplicatedPolicyRecord::group);
    if (r == records.reviews.end() || r->policy != ReplicatedPolicy::Single ||
        std::ranges::find(records.groups, group, &ReplicatedDefinition::id) == records.groups.end())
        return false;
    try {
        const auto data = review_replicated_data(model, image, StableId(group), {}, control);
        const auto& s = data.summary();
        return s.payload_equivalent && (s.dependency_digest == r->data_digest || s.dependency_digest_v1 == r->data_digest);
    } catch (const ExportLimitError&) {
        throw;
    } catch (const ValidationError&) {
        return false;
    }
}
std::string linkage_of(const ReplicatedDefinitions& records, std::string_view group)
{
    const auto at = std::ranges::find(records.groups, group, &ReplicatedDefinition::id);
    return at == records.groups.end() ? std::string(group) : at->linkage_name;
}
// The groups a review reads whose single policy does not apply, by linkage name.
std::vector<std::string> waiting_for(const ProjectReadView& model, const std::shared_ptr<const PeImage>& image,
                                     const ReplicatedDefinitions& records, const ReplicatedPolicyReview& review,
                                     const NativeTaskControl* control)
{
    std::vector<std::string> out;
    for (const auto& group : groups_read(records, review))
        if (!single_policy_applies(model, image, records, group, control))
            out.push_back(linkage_of(records, group));
    return out;
}
std::string listed(const std::vector<std::string>& names)
{
    std::string out;
    for (std::size_t n = 0; n < names.size(); ++n)
        out += (n == 0 ? "" : n + 1 == names.size() ? " and " : ", ") + names[n];
    return out;
}
// "group A" or "groups A and B".
std::string group_words(const std::vector<std::string>& names)
{
    return (names.size() == 1 ? "group " : "groups ") + listed(names);
}
} // namespace
ReplicatedReviewDigests replicated_review_digests(const ReplicatedPolicyReview& review, int generation)
{
    if (generation == 1)
        return {review.data_summary().dependency_digest_v1, review.lifecycle_summary().dependency_digest_v1,
                review.summary().dependency_digest_v1};
    need(generation == 2, "unknown fingerprint generation");
    return {review.data_summary().dependency_digest, review.lifecycle_summary().dependency_digest,
            review.summary().dependency_digest};
}
const ReplicatedPolicyAdoptionSummary& ReplicatedPolicyAdoption::summary() const noexcept { return data_->summary; }
bool stored_replicated_policy_current(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                      const ReplicatedPolicyReview& reviewed, const NativeTaskControl* control,
                                      ReplicatedWeakDataSummary* weak_summary, ReplicatedWeakDataLimits weak_limits)
{
    return stored_replicated_policy_generation(std::move(model), std::move(image), reviewed, control, weak_summary,
                                               weak_limits) != 0;
}
int stored_replicated_policy_generation(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                        const ReplicatedPolicyReview& reviewed, const NativeTaskControl* control,
                                        ReplicatedWeakDataSummary* weak_summary, ReplicatedWeakDataLimits weak_limits)
{
    detail::task_checkpoint(control);
    if (!image || !reviewed.is_current(model, *image))
        return 0;
    const auto records = replicated_definitions(model, {}, control);
    ReplicatedPolicyAcknowledgements ack;
    int generation = 0;
    const auto current = matching(model, records, reviewed, &ack, control, &generation);
    if (!current)
        return 0;
    ReplicatedWeakDataSummary weak;
    try {
        auto choices = saved_aliases(records, *current);
        const auto aliases = alias_dispositions(reviewed, choices, *image, control);
        weak = review_replicated_weak_data(model, image, reviewed, aliases, weak_limits, control);
        admit(reviewed, ack, aliases, weak.references);
    } catch (const ValidationError&) {
        return 0;
    }
    detail::task_checkpoint(control);
    if (!reviewed.is_current(model, *image) || !image_matches(model, *image))
        return 0;
    if (weak_summary)
        *weak_summary = std::move(weak);
    return generation;
}
std::string replicated_policy_stale_reason(const ProjectReadView& model, const ReplicatedPolicyReview& reviewed,
                                          const ReplicatedDefinitions& records,
                                          std::map<std::string, std::string, std::less<>>* fact_reads,
                                          bool code_scan_changed)
{
    const auto existing = std::ranges::find(records.reviews, reviewed.summary().group, &ReplicatedPolicyRecord::group);
    if (existing == records.reviews.end())
        return "it has no recorded review";
    const auto& r = *existing;
    // Explain against the generation the record was written with: the one more of its digests still match.
    const auto matches = [&](int generation) {
        const auto d = replicated_review_digests(reviewed, generation);
        return int(r.data_digest == d.data) + int(r.lifecycle_digest == d.lifecycle) +
               int(r.comparison_digest == d.comparison);
    };
    const auto expected = record(reviewed, r.acknowledgements, matches(1) > matches(2) ? 1 : 2);
    if (r.home_copy != expected.home_copy)
        return "the home changed since review";
    if (r.policy != expected.policy || reviewed.data_summary().group.policy != r.policy)
        return "the policy kind changed since review";
    if (r.image_sha256 != expected.image_sha256)
        return "the original image changed since review";
    // The kinds of fact that changed, when this machine kept the facts the review saw.
    const auto changed = [&](std::initializer_list<std::string_view> wanted) {
        std::vector<std::string> kinds;
        const auto saved = saved_facts(model, r.comparison_digest);
        if (fact_reads) fact_reads->insert_or_assign(r.comparison_digest, replicated_review_facts_digest(saved));
        if (saved) {
            for (auto& kind : replicated_fact_kinds_changed(*saved, replicated_review_facts(model, reviewed)))
                if (std::ranges::find(wanted, std::string_view(kind)) != wanted.end())
                    kinds.push_back(std::move(kind));
            if (kinds.empty())
                kinds.emplace_back();
        }
        return kinds;
    };
    const auto words = [](const std::vector<std::string>& kinds) {
        std::string out;
        for (std::size_t n = 0; n < kinds.size(); ++n)
            out += (n == 0 ? "" : n + 1 == kinds.size() ? " and " : ", ") + kinds[n];
        return out;
    };
    if (r.data_digest != expected.data_digest) {
        const auto kinds = changed({"members", "places", "sizes", "bytes", "allocations", "alignments", "allocation fields",
                                "symbol fields", "references"});
        if (kinds.empty())
            return "its copies changed since review (members, places, sizes or bytes)";
        if (kinds.front().empty())
            return "the records its review read changed since review, but no member, place, size, byte, allocation, "
                   "alignment, allocation field, symbol field or reference differs";
        return "its copies changed since review: " + words(kinds) + " differ";
    }
    if (code_scan_changed || r.lifecycle_digest != expected.lifecycle_digest || r.nonhome_initializers != expected.nonhome_initializers ||
        r.nonhome_destructors != expected.nonhome_destructors || r.nonhome_slots != expected.nonhome_slots ||
        r.suppress_all_initializers != expected.suppress_all_initializers) {
        const auto kinds = changed({"roles", "references"});
        if (kinds.empty() || kinds.front().empty())
            return "its initializers, slots or destructors changed since review";
        return "its initializers, slots or destructors changed since review: " + words(kinds) + " differ";
    }
    if (r.comparison_digest != expected.comparison_digest) {
        // The groups its roles read: a change to one of them (withdrawn, or no longer current) is the usual cause.
        std::map<std::string_view, std::string_view> group_of_symbol;
        for (const auto& copy : records.copies)
            if (copy.group != reviewed.summary().group)
                group_of_symbol.emplace(copy.symbol, copy.group);
        std::set<std::string> read;
        for (const auto& edge : reviewed.lifecycle_summary().edges)
            if (edge.original)
                if (const auto at = group_of_symbol.find(edge.original->target_id); at != group_of_symbol.end())
                    for (const auto& g : records.groups)
                        if (g.id == at->second)
                            read.insert(g.linkage_name);
        std::string groups;
        for (const auto& name : read)
            groups += (groups.empty() ? "" : ", ") + name;
        (void)model;
        return "what its initializers compare changed since review" +
               (groups.empty() ? std::string() : "; they read group " + groups);
    }
    return "its recorded correspondences, acknowledgements or aliases no longer match the review";
}
std::vector<std::string> replicated_policy_stale_details(const ProjectReadView& model,
                                                         const ReplicatedPolicyReview& reviewed,
                                                         const ReplicatedDefinitions& records, std::size_t limit)
{
    const auto existing = std::ranges::find(records.reviews, reviewed.summary().group, &ReplicatedPolicyRecord::group);
    if (existing == records.reviews.end())
        return {};
    const auto saved = saved_facts(model, existing->comparison_digest);
    if (!saved)
        return {"The values this policy was reviewed with are not saved on this machine, so only the kind of change "
                "is known"};
    auto lines = replicated_fact_changes(*saved, replicated_review_facts(model, reviewed), limit);
    if (lines.empty())
        lines.emplace_back("No member, place, size, byte, allocation, alignment, allocation field, symbol field, role or "
                           "reference differs from the saved review");
    return lines;
}
void remember_replicated_review_facts(const ProjectReadView& model, const ReplicatedPolicyReview& reviewed)
{
    const auto root = project_root(model);
    if (root.empty())
        return;
    try {
        const auto records = replicated_definitions(model);
        if (!matching(model, records, reviewed, nullptr, nullptr))
            return;
        const auto r = std::ranges::find(records.reviews, reviewed.summary().group, &ReplicatedPolicyRecord::group);
        if (!load_replicated_review_facts(root, r->comparison_digest))
            save_replicated_review_facts(root, r->comparison_digest, replicated_review_facts(model, reviewed));
    } catch (const ValidationError&) {
    }
}
std::optional<ReplicatedPolicyReview> review_recorded_replicated_policy(const ProjectReadView& model,
                                                                        std::shared_ptr<const PeImage> image,
                                                                        const ReplicatedDefinitions& records,
                                                                        std::string_view group, std::string* unfit,
                                                                        const NativeTaskControl* control)
{
    const auto saved = std::ranges::find(records.reviews, group, &ReplicatedPolicyRecord::group);
    need(saved != records.reviews.end(), "group " + std::string(group) + " has no recorded policy");
    const auto definition = std::ranges::find(records.groups, group, &ReplicatedDefinition::id);
    ReplicatedPolicyRequest request;
    request.policy = saved->policy;
    for (const auto& pair : records.correspondences)
        if (pair.review == saved->id)
            request.pairs.push_back({pair.home, pair.member});
    const auto data = review_replicated_data(model, image, StableId(group), {}, control);
    const auto life = review_replicated_lifecycle(model, image, data, {}, control);
    try {
        return review_replicated_policy(model, std::move(image), data, life, std::move(request), {}, control);
    } catch (const ExportLimitError&) {
        throw;
    } catch (const ValidationError& e) {
        if (unfit)
            *unfit = definition != records.groups.end() && saved->home_copy != definition->home_copy
                         ? "the home changed since review"
                         : "its recorded pairs no longer fit the group (" + std::string(e.what()) + ")";
        return std::nullopt;
    }
}
std::vector<Operation> replicated_policy_reseal(const ProjectReadView& model, const ReplicatedPolicyReview& reviewed,
                                                int generation, const NativeTaskControl* control)
{
    const auto records = replicated_definitions(model, {}, control);
    need(matching(model, records, reviewed, nullptr, control).has_value(),
         "the recorded policy does not match this review");
    const auto r = std::ranges::find(records.reviews, reviewed.summary().group, &ReplicatedPolicyRecord::group);
    auto owned = detail::ProjectReadAccess::revision_project(model);
    if (!owned)
        owned = std::make_shared<const Project>(model.materialize());
    auto ids = identities(*owned, control);
    std::set<StableId> moved;
    auto next = record(reviewed, r->acknowledgements, generation);
    next.id = r->id;
    auto operations = reseal(*owned, ids, moved, records, *r, std::move(next), control);
    const auto old = source_of(r->provenance);
    if (!old.empty() && !source_used(*owned, old, moved, control))
        operations.emplace_back(MetadataOperation{MetadataKind::Source, old, EditMode::Remove, {}});
    return operations;
}
ReplicatedPolicyRefresh plan_replicated_policy_refresh(const ProjectReadView& model,
                                                       std::shared_ptr<const PeImage> image,
                                                       std::optional<std::string_view> only,
                                                       const NativeTaskControl* control)
{
    need(image && image_matches(model, *image), "the image is not the project's original");
    const auto records = replicated_definitions(model, {}, control);
    ReplicatedPolicyRefresh out;
    auto owned = detail::ProjectReadAccess::revision_project(model);
    if (!owned)
        owned = std::make_shared<const Project>(model.materialize());
    auto ids = identities(*owned, control);
    std::set<StableId> moved, sources;
    for (const auto& r : records.reviews) {
        detail::task_checkpoint(control);
        if (only && r.group != *only)
            continue;
        const auto definition = std::ranges::find(records.groups, r.group, &ReplicatedDefinition::id);
        ReplicatedPolicyRefreshGroup row{r.group, definition == records.groups.end() ? r.group : definition->linkage_name,
                                         0, {}};
        std::string unfit;
        const auto reviewed = review_recorded_replicated_policy(model, image, records, r.group, &unfit, control);
        if (reviewed)
            row.generation = stored_replicated_policy_generation(model, image, *reviewed, control);
        if (!row.generation)
            row.reason = reviewed ? replicated_policy_stale_reason(model, *reviewed, records) : unfit;
        if (row.generation == 1) {
            auto next = record(*reviewed, r.acknowledgements, 2);
            next.id = r.id;
            row.comparison_digest = next.comparison_digest;
            row.facts = replicated_review_facts(model, *reviewed);
            auto operations = reseal(*owned, ids, moved, records, r, std::move(next), control);
            out.operations.insert(out.operations.end(), std::make_move_iterator(operations.begin()),
                                  std::make_move_iterator(operations.end()));
            sources.insert(source_of(r.provenance));
        }
        out.refreshed += row.generation == 1;
        out.current += row.generation == 2;
        out.stale += row.generation == 0;
        out.groups.push_back(std::move(row));
    }
    if (only)
        need(!out.groups.empty(), "group " + std::string(*only) + " has no recorded policy to refresh");
    for (const auto& source : sources)
        if (!source.empty() && !source_used(*owned, source, moved, control))
            out.operations.emplace_back(MetadataOperation{MetadataKind::Source, source, EditMode::Remove, {}});
    return out;
}
bool apply_replicated_policy_refresh(detail::RevisionEditor& editor, const ReplicatedPolicyRefresh& refresh,
                                     std::shared_ptr<const PeImage> image, const NativeTaskControl* control)
{
    if (refresh.operations.empty())
        return false;
    need(image && image_matches(editor.draft(), *image), "the image is not the project's original");
    // Which groups are applied, before and after: a refresh changes fingerprints only, so the same groups stay
    // current and no row in a report moves.
    const auto applied = [&] {
        const auto model = editor.draft();
        const auto records = replicated_definitions(model, {}, control);
        std::map<StableId, int> out;
        for (const auto& r : records.reviews) {
            const auto reviewed = review_recorded_replicated_policy(model, image, records, r.group, nullptr, control);
            out.emplace(r.group, reviewed ? stored_replicated_policy_generation(model, image, *reviewed, control) : 0);
        }
        return out;
    };
    const auto before = applied();
    editor.apply(refresh.operations, "Refresh replicated review fingerprints");
    const auto after = applied();
    bool same = before.size() == after.size();
    for (const auto& [group, generation] : before) {
        const auto at = after.find(group);
        const auto planned = std::ranges::find(refresh.groups, group, &ReplicatedPolicyRefreshGroup::group);
        const bool refreshed = planned != refresh.groups.end() && planned->generation == 1;
        same = same && at != after.end() && (generation != 0) == (at->second != 0) && (!refreshed || at->second == 2);
    }
    if (!same) {
        editor.undo();
        throw ValidationError("Refreshing the replicated review fingerprints would change which policies apply; "
                              "nothing was changed");
    }
    return true;
}
ReplicatedPolicyAdoption prepare_replicated_policy_adoption(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                                            ReplicatedPolicyReview reviewed,
                                                            ReplicatedPolicyAcknowledgements ack,
                                                            const NativeTaskControl* control)
{
    return prepare_replicated_policy_adoption_with_aliases(std::move(model), std::move(image), std::move(reviewed), ack,
                                                           {}, control);
}
ReplicatedPolicyAdoption prepare_replicated_policy_adoption_with_aliases(
    ProjectReadView model, std::shared_ptr<const PeImage> image, ReplicatedPolicyReview reviewed,
    ReplicatedPolicyAcknowledgements ack, std::vector<ReplicatedAliasChoice> aliases, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(image && reviewed.is_current(model, *image), "reviewed original revision/image is stale");
    const auto dispositions = alias_dispositions(reviewed, aliases, *image, control);
    auto weak = review_replicated_weak_data(model, image, reviewed, dispositions, {}, control);
    try {
        admit(reviewed, ack, dispositions, weak.references);
    } catch (const ValidationError& e) {
        // Roles that read another group compare unequal until that group's single policy applies: say which.
        const std::string what = e.what();
        if (what.find(comparison_refusal) == what.npos)
            throw;
        const auto waiting = waiting_for(model, image, replicated_definitions(model, {}, control), reviewed, control);
        if (waiting.empty())
            throw;
        throw ValidationError(what + "; it reads " + group_words(waiting) + ", which " +
                              (waiting.size() == 1 ? "has" : "have") + " no current single policy: adopt " +
                              group_words(waiting) + " first");
    }
    NativeTaskControl quiet;
    if (control)
        quiet.stop_token = control->stop_token;
    auto data = std::make_shared<ReplicatedPolicyAdoptionData>();
    data->before = model;
    data->image = image;
    auto& s = data->summary;
    s.group = reviewed.summary().group;
    s.policy = reviewed.summary().policy;
    s.acknowledgements = ack;
    s.aliases = dispositions;
    s.weak = std::move(weak);
    s.image_sha256 = image->sha256();
    auto correspondences = pairs(reviewed);
    s.correspondences = correspondences.size();
    const auto records = replicated_definitions(model, {}, &quiet);
    ReplicatedPolicyAcknowledgements previous_ack;
    int generation = 0;
    if (auto id = matching(model, records, reviewed, &previous_ack, &quiet, &generation);
        id && previous_ack == ack && saved_aliases(records, *id) == aliases) {
        // The same choices: nothing is written, and a generation 1 record stays as it is until a refresh.
        s.review = *id;
        auto digests = replicated_review_digests(reviewed, generation);
        s.data_digest = std::move(digests.data);
        s.lifecycle_digest = std::move(digests.lifecycle);
        s.comparison_digest = std::move(digests.comparison);
        const auto old = std::ranges::find(records.reviews, *id, &ReplicatedPolicyRecord::id);
        s.source = old->provenance.substr(0, old->provenance.rfind(':'));
        detail::task_progress(control, "replicated-policy-adoption-ready", 1, 1);
        return ReplicatedPolicyAdoption(std::move(data));
    }
    Project before = model.materialize();
    s.project_bytes = project_model_bytes(before);
    Project after = before;
    const auto old = std::ranges::find(records.reviews, s.group, &ReplicatedPolicyRecord::group);
    s.review = old == records.reviews.end() ? fold_record_id(after, "replicated-policy-review", s.group) : old->id;
    std::vector<Operation> edits;
    std::set<StableId> removed, sources;
    if (old != records.reviews.end()) {
        removed.insert(old->id);
        sources.insert(old->provenance.substr(0, old->provenance.rfind(':')));
        for (const auto& pair : records.correspondences)
            if (pair.review == old->id) {
                removed.insert(pair.id);
                sources.insert(pair.provenance.substr(0, pair.provenance.rfind(':')));
                edits.emplace_back(MetadataOperation{MetadataKind::Evidence, pair.id, EditMode::Remove, {}});
            }
        for (const auto& a : records.aliases)
            if (a.review == old->id) {
                removed.insert(a.id);
                sources.insert(a.provenance.substr(0, a.provenance.rfind(':')));
                edits.emplace_back(MetadataOperation{MetadataKind::Evidence, a.id, EditMode::Remove, {}});
            }
        edits.emplace_back(MetadataOperation{MetadataKind::Evidence, old->id, EditMode::Remove, {}});
        for (const auto& source : sources)
            if (!source_used(after, source, removed, &quiet))
                edits.emplace_back(MetadataOperation{MetadataKind::Source, source, EditMode::Remove, {}});
    }
    const auto* group = metadata_row(after, MetadataKind::Evidence, s.group);
    need(group && (*group)[1] == "replicated-definition-v1", "group record disappeared");
    auto group_detail = Json::parse((*group)[5]);
    group_detail["policy"] = s.policy == ReplicatedPolicy::Single ? "single" : "per-unit";
    group_detail["verification_digest"] = "";
    edits.emplace_back(
        MetadataOperation{MetadataKind::Evidence, s.group, EditMode::Update, {{"detail", group_detail.dump()}}});
    detail::SwitchProofBudget budget;
    budget.control = &quiet;
    {
        detail::ScopedSwitchProofBudget scope(budget);
        const auto proof_before = capture_weak_edit_before(before, *image, budget);
        execute_weak_edit(after, data->operations, std::move(edits), *image, &quiet);
        // Private preview only: the features the adopted records imply, as the editor derives them.
        derive_format_state(after);
        refresh_weak_edit_proofs(before, after, *image, *data, budget, proof_before);
    }
    invalidate_fold_verification(after);
    detail::validate_structure(after, &quiet);
    const auto candidate =
        ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(after)));
    const auto observed = review_replicated_data(candidate, image, s.group, {}, &quiet);
    const auto lifecycle = review_replicated_lifecycle(candidate, image, observed, {}, &quiet);
    ReplicatedPolicyRequest request;
    request.policy = s.policy;
    for (const auto& pair : correspondences)
        request.pairs.push_back({pair.home, pair.member});
    const auto proposed =
        review_replicated_policy(candidate, image, observed, lifecycle, std::move(request), {}, &quiet);
    const auto proposed_aliases = alias_dispositions(proposed, aliases, *image, &quiet);
    s.weak = review_replicated_weak_data(candidate, image, proposed, proposed_aliases, {}, &quiet);
    admit(proposed, ack, proposed_aliases, s.weak.references);
    auto next = record(proposed, ack);
    const auto choice_hash = sha256(choice(next, correspondences, aliases).dump());
    auto ids = identities(after, &quiet);
    if (old == records.reviews.end())
        s.review = fresh_id(after, ids, "replicated-policy-review", s.group);
    else
        need(ids.insert(s.review).second, "review identity conflicts with another current record");
    next.id = s.review;
    s.source = fresh_id(after, ids, "replicated-policy-choices", choice_hash);
    next.provenance = s.source + ":1";
    std::vector<Operation> seals;
    seals.emplace_back(MetadataOperation{
        MetadataKind::Source,
        s.source,
        EditMode::Add,
        {{"label", "Reviewed replicated-policy choices"}, {"sha256", choice_hash}, {"records", "1"}}});
    seals.emplace_back(MetadataOperation{MetadataKind::Evidence,
                                         s.review,
                                         EditMode::Add,
                                         {{"kind", "replicated-policy-review-v1"},
                                          {"entity", s.group},
                                          {"source", s.source},
                                          {"record", "1"},
                                          {"detail", descriptor(next).dump()}}});
    for (auto& pair : correspondences) {
        const auto previous = std::ranges::find_if(records.correspondences, [&](const auto& value) {
            return value.review == s.review && value.home == pair.home && value.member == pair.member &&
                   value.copy == pair.copy;
        });
        if (previous != records.correspondences.end()) {
            pair.id = previous->id;
            need(ids.insert(pair.id).second, "correspondence identity conflicts with another record");
        } else
            pair.id = fresh_id(after, ids, "replicated-policy-pair",
                               Json::array({s.review, pair.home, pair.member, pair.copy}).dump());
        pair.review = s.review;
        pair.provenance = s.source + ":1";
        seals.emplace_back(MetadataOperation{
            MetadataKind::Evidence,
            pair.id,
            EditMode::Add,
            {{"kind", "replicated-policy-pair-v1"},
             {"entity", s.review},
             {"source", s.source},
             {"record", "1"},
             {"detail",
              Json{{"version", 1}, {"home", pair.home}, {"member", pair.member}, {"copy", pair.copy}}.dump()}}});
    }
    for (const auto& a : aliases) {
        const auto previous = std::ranges::find_if(
            records.aliases, [&](const auto& value) { return value.review == s.review && value.alias == a.alias; });
        StableId id;
        if (previous != records.aliases.end()) {
            id = previous->id;
            need(ids.insert(id).second, "alias identity conflicts with another record");
        } else
            id = fresh_id(after, ids, "replicated-policy-alias", Json::array({s.review, a.alias}).dump());
        seals.emplace_back(MetadataOperation{
            MetadataKind::Evidence,
            id,
            EditMode::Add,
            {{"kind", "replicated-policy-alias-v1"},
             {"entity", s.review},
             {"source", s.source},
             {"record", "1"},
             {"detail", Json{{"version", 1}, {"alias", a.alias}, {"copy", a.copy}, {"linkage", a.linkage}}.dump()}}});
    }
    {
        detail::ScopedSwitchProofBudget scope(budget);
        execute_weak_edit(after, data->operations, std::move(seals), *image, &quiet);
    }
    detail::validate_structure(after, &quiet);
    s.data_digest = next.data_digest;
    s.lifecycle_digest = next.lifecycle_digest;
    s.comparison_digest = next.comparison_digest;
    s.changed = true;
    detail::task_progress(control, "replicated-policy-adoption-ready", 1, 1);
    return ReplicatedPolicyAdoption(std::move(data));
}
std::vector<Operation> replicated_policy_withdrawal(const ProjectReadView& model, std::string_view group,
                                                    const NativeTaskControl* control)
{
    const auto records = replicated_definitions(model, {}, control);
    std::vector<Operation> operations;
    std::set<StableId> removed, sources;
    const auto source_of = [](std::string_view provenance) {
        return StableId(provenance.substr(0, provenance.rfind(':')));
    };
    for (const auto& review : records.reviews) {
        if (review.group != group)
            continue;
        for (const auto& a : records.aliases)
            need(a.review != review.id, "the recorded policy placed alias " + a.alias +
                                            "; withdrawing a policy with alias placements is not supported");
        removed.insert(review.id);
        sources.insert(source_of(review.provenance));
        operations.emplace_back(MetadataOperation{MetadataKind::Evidence, review.id, EditMode::Remove,
                                                  {{"kind", "replicated-policy-review-v1"}}});
        for (const auto& pair : records.correspondences)
            if (pair.review == review.id) {
                removed.insert(pair.id);
                sources.insert(source_of(pair.provenance));
                operations.emplace_back(MetadataOperation{MetadataKind::Evidence, pair.id, EditMode::Remove,
                                                          {{"kind", "replicated-policy-pair-v1"}}});
            }
    }
    need(!removed.empty(), "group " + std::string(group) + " has no recorded policy to withdraw");
    auto owned = detail::ProjectReadAccess::revision_project(model);
    if (!owned)
        owned = std::make_shared<const Project>(model.materialize());
    for (const auto& source : sources)
        if (!source.empty() && !source_used(*owned, source, removed, control))
            operations.emplace_back(MetadataOperation{MetadataKind::Source, source, EditMode::Remove, {}});
    return operations;
}
bool apply_replicated_policy_adoption(detail::RevisionEditor& editor, const ReplicatedPolicyAdoption& adoption,
                                      std::shared_ptr<const PeImage> image, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto data = adoption.data_;
    need(detail::ProjectReadAccess::same_source(editor.draft(), data->before),
         "reviewed revision is stale; prepare again");
    need(image && image_matches(editor.draft(), *image) && image->sha256() == data->image->sha256(),
         "original image changed");
    if (!data->summary.changed)
        return false;
    return apply_weak_edit_plan(editor, *data, std::move(image), "Adopt reviewed replicated-definition policy",
                                control);
}
struct ReplicatedReadoptionData {
    ProjectReadView before;
    std::shared_ptr<const PeImage> image;
    std::vector<ReplicatedReadoptionGroup> groups;
    std::vector<ReplicatedPolicyAdoption> adoptions; // In the order they were planned, each on the one before.
    std::vector<std::pair<std::string, std::vector<ReplicatedReviewFact>>> facts; // By comparison digest.
    std::size_t stale = 0, passes = 0;
};
struct ReplicatedReadoptionAccess {
    static const ReplicatedPolicyAdoptionData& data(const ReplicatedPolicyAdoption& a) { return *a.data_; }
};
namespace
{
// The project after an adoption, as the editor would leave it: its edits, then the derived features and checks.
ProjectReadView adopted_view(const ProjectReadView& model, const ReplicatedPolicyAdoption& adoption,
                             const PeImage& image, const NativeTaskControl* control)
{
    auto after = model.materialize();
    {
        detail::SwitchProofBudget budget;
        budget.control = control;
        detail::ScopedSwitchProofBudget scope(budget);
        execute_weak_edit_plan(after, ReplicatedReadoptionAccess::data(adoption), &image, control);
    }
    derive_format_state(after);
    invalidate_fold_verification(after);
    detail::validate_structure(after, control);
    return ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(after))));
}
// A recorded group reviewed again as a single adoption reviews it: each member role paired with the home role of
// its kind, under the recorded policy.
ReplicatedPolicyReview readoption_review(const ProjectReadView& model, const std::shared_ptr<const PeImage>& image,
                                         const ReplicatedDefinitions& records, const ReplicatedDefinition& group,
                                         const ReplicatedPolicyRecord& record, const NativeTaskControl* control)
{
    auto request = replicated_group_pairs(records, group);
    request.policy = record.policy;
    auto data = review_replicated_data(model, image, group.id, {}, control);
    auto life = review_replicated_lifecycle(model, image, data, {}, control);
    return review_replicated_policy(model, image, std::move(data), std::move(life), std::move(request), {}, control);
}
std::string without_prefix(std::string text)
{
    constexpr std::string_view prefix = "Replicated policy adoption: ";
    if (text.starts_with(prefix))
        text.erase(0, prefix.size());
    return text;
}
} // namespace
const std::vector<ReplicatedReadoptionGroup>& ReplicatedReadoption::groups() const noexcept { return data_->groups; }
std::size_t ReplicatedReadoption::adopted() const noexcept { return data_->adoptions.size(); }
std::size_t ReplicatedReadoption::current_again() const noexcept
{
    return static_cast<std::size_t>(std::ranges::count_if(data_->groups, [](const ReplicatedReadoptionGroup& row) {
        return row.state == ReplicatedReadoptionState::Current && row.pass != 0;
    }));
}
std::size_t ReplicatedReadoption::stale() const noexcept { return data_->stale; }
std::size_t ReplicatedReadoption::passes() const noexcept { return data_->passes; }
std::vector<Operation> ReplicatedReadoption::operations() const
{
    std::vector<Operation> out;
    for (const auto& a : data_->adoptions) {
        const auto& ops = ReplicatedReadoptionAccess::data(a).operations;
        out.insert(out.end(), ops.begin(), ops.end());
    }
    return out;
}
ReplicatedReadoption plan_replicated_policy_readoption(const ProjectReadView& model,
                                                       std::shared_ptr<const PeImage> image,
                                                       const NativeTaskControl* control)
{
    need(image && image_matches(model, *image), "the image is not the project's original");
    auto data = std::make_shared<ReplicatedReadoptionData>();
    data->before = model;
    data->image = image;
    auto view = model;
    auto records = replicated_definitions(view, {}, control);
    std::vector<std::size_t> pending;
    for (const auto& g : records.groups) {
        detail::task_checkpoint(control);
        ReplicatedReadoptionGroup row;
        row.group = g.id;
        row.linkage_name = g.linkage_name;
        if (std::ranges::find(records.reviews, g.id, &ReplicatedPolicyRecord::group) == records.reviews.end()) {
            row.state = ReplicatedReadoptionState::Unrecorded;
            data->groups.push_back(std::move(row));
            continue;
        }
        std::string unfit;
        const auto recorded = review_recorded_replicated_policy(view, image, records, g.id, &unfit, control);
        if (recorded)
            row.generation = stored_replicated_policy_generation(view, image, *recorded, control);
        if (row.generation) {
            row.state = ReplicatedReadoptionState::Current;
        } else {
            row.stale_reason = recorded ? replicated_policy_stale_reason(view, *recorded, records) : unfit;
            row.state = ReplicatedReadoptionState::Failing;
            pending.push_back(data->groups.size());
        }
        data->groups.push_back(std::move(row));
    }
    data->stale = pending.size();
    // Each pass reviews every group still stale on the project with the adoptions so far, until one adopts nothing.
    // A group is adopted after the groups it reads, so no order or cycle check is needed.
    std::set<StableId> adopted;
    std::map<std::size_t, ReplicatedPolicyReview> last;
    for (std::size_t pass = 1; !pending.empty(); ++pass) {
        bool any = false;
        std::vector<std::size_t> left;
        for (const auto index : pending) {
            detail::task_checkpoint(control);
            auto& row = data->groups[index];
            row.reason.clear();
            const auto definition = std::ranges::find(records.groups, row.group, &ReplicatedDefinition::id);
            const auto record = std::ranges::find(records.reviews, row.group, &ReplicatedPolicyRecord::group);
            if (definition == records.groups.end() || record == records.reviews.end()) {
                row.reason = "the group or its record disappeared";
                left.push_back(index);
                continue;
            }
            if (record->home_copy != definition->home_copy) {
                row.reason = "the home changed since review; review the group and adopt it on its own";
                left.push_back(index);
                continue;
            }
            try {
                auto review = readoption_review(view, image, records, *definition, *record, control);
                last.insert_or_assign(index, review);
                const auto adoption = prepare_replicated_policy_adoption_with_aliases(
                    view, image, review, record->acknowledgements, saved_aliases(records, record->id), control);
                for (const auto& read : groups_read(records, review))
                    if (adopted.contains(read))
                        row.after.push_back(linkage_of(records, read));
                if (!adoption.summary().changed) {
                    // Its record matches again now that the groups it reads are adopted: nothing to write.
                    row.state = ReplicatedReadoptionState::Current;
                    row.pass = pass;
                    any = true;
                    continue;
                }
                row.moved = replicated_preview_lines(view, review);
                data->facts.emplace_back(adoption.summary().comparison_digest, replicated_review_facts(view, review));
                view = adopted_view(view, adoption, *image, control);
                records = replicated_definitions(view, {}, control);
                data->adoptions.push_back(adoption);
                adopted.insert(row.group);
                row.state = ReplicatedReadoptionState::Adopted;
                row.pass = pass;
                any = true;
            } catch (const ExportLimitError&) {
                throw;
            } catch (const ValidationError& e) {
                row.after.clear();
                row.reason = without_prefix(e.what());
                left.push_back(index);
            }
        }
        if (any)
            data->passes = pass;
        pending = std::move(left);
        if (!any)
            break;
    }
    // A group left stale waits when its roles compare unequal while a group they read has no current single policy.
    for (const auto index : pending) {
        auto& row = data->groups[index];
        const auto review = last.find(index);
        if (review == last.end() || row.reason.find(comparison_refusal) == row.reason.npos)
            continue;
        row.waiting = waiting_for(view, image, records, review->second, control);
        if (!row.waiting.empty())
            row.state = ReplicatedReadoptionState::Waiting;
    }
    return ReplicatedReadoption(std::move(data));
}
bool apply_replicated_policy_readoption(detail::RevisionEditor& editor, const ReplicatedReadoption& plan,
                                        std::shared_ptr<const PeImage> image, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto& data = *plan.data_;
    if (data.adoptions.empty())
        return false;
    need(detail::ProjectReadAccess::same_source(editor.draft(), data.before),
         "the re-adoption was planned on another revision; preview it again");
    need(image && image_matches(editor.draft(), *image) && image->sha256() == data.image->sha256(),
         "original image changed");
    std::vector<const WeakEditPlan*> plans;
    for (const auto& a : data.adoptions)
        plans.push_back(&ReplicatedReadoptionAccess::data(a));
    const auto label = "Re-adopt " + std::to_string(plans.size()) + " replicated polic" +
                       (plans.size() == 1 ? "y" : "ies");
    if (!apply_weak_edit_plans(editor, plans, image, label, control))
        return false;
    // The result is what the plan showed: each group it adopted, or found current again, is current now.
    const auto model = editor.draft();
    const auto records = replicated_definitions(model, {}, control);
    bool same = true;
    for (const auto& row : data.groups) {
        if (!row.pass)
            continue;
        const auto reviewed = review_recorded_replicated_policy(model, image, records, row.group, nullptr, control);
        same = same && reviewed && stored_replicated_policy_generation(model, image, *reviewed, control) != 0;
    }
    if (!same) {
        editor.undo();
        throw ValidationError("Re-adopting would not leave each re-adopted policy current; nothing was changed");
    }
    return true;
}
bool replicated_readoption_planned_on(const ReplicatedReadoption& plan, const ProjectReadView& model)
{
    return detail::ProjectReadAccess::same_source(model, plan.data_->before);
}
void save_replicated_readoption_facts(const std::filesystem::path& root, const ReplicatedReadoption& plan)
{
    for (const auto& [digest, facts] : plan.data_->facts)
        save_replicated_review_facts(root, digest, facts);
}
std::vector<std::string> replicated_readoption_lines(const ReplicatedReadoption& plan, bool done)
{
    std::vector<std::string> out;
    std::size_t left = 0;
    for (const auto& row : plan.groups()) {
        auto line = row.group + " " + row.linkage_name + ": ";
        const auto stale = "stale (" + row.stale_reason + "); ";
        switch (row.state) {
        case ReplicatedReadoptionState::Current:
            if (!row.pass)
                line += row.generation == 1 ? "current, with first-generation fingerprints that a refresh rewrites"
                                            : "current";
            else if (row.after.empty())
                line += stale + "current again; nothing to write";
            else
                line += stale + "current again once " + group_words(row.after) + (row.after.size() == 1 ? " is" : " are") +
                        " re-adopted; nothing to write";
            break;
        case ReplicatedReadoptionState::Unrecorded:
            line += "no policy recorded; review it and adopt it on its own";
            break;
        case ReplicatedReadoptionState::Adopted:
            line += stale + (done ? "re-adopted" : "would be re-adopted") + " in pass " + std::to_string(row.pass) +
                    (row.after.empty() ? std::string() : ", after " + group_words(row.after));
            break;
        case ReplicatedReadoptionState::Waiting:
            ++left;
            line += stale + "waiting for " + group_words(row.waiting) + ", which " +
                    (row.waiting.size() == 1 ? "has" : "have") + " no current single policy; left stale";
            break;
        case ReplicatedReadoptionState::Failing:
            ++left;
            line += stale + "its review is refused: " + row.reason + "; left stale";
            break;
        }
        out.push_back(std::move(line));
        // The count, and the first rows: a group can move thousands, and the review of the group lists them all.
        constexpr std::size_t shown = 20;
        for (std::size_t n = 0; n < row.moved.size() && n <= shown; ++n)
            out.push_back("  " + row.moved[n]);
        if (row.moved.size() > shown + 1)
            out.push_back("    ... and " + std::to_string(row.moved.size() - shown - 1) +
                          " more, listed in the review of this group");
    }
    // Each stale group is re-adopted, current again with nothing to write, or left stale.
    const auto again = plan.current_again();
    const auto policies = [](std::size_t n) { return std::string(n == 1 ? " stale recorded policy" : " stale recorded policies"); };
    const auto current = again ? "; " + std::to_string(again) + " current again with nothing to write" : std::string();
    if (!plan.stale())
        out.emplace_back("No recorded policy is stale");
    else if (!plan.adopted() && !again)
        out.push_back("No stale recorded policy passes its review again; " + std::to_string(left) + " left stale");
    else if (!plan.adopted())
        out.push_back("Nothing to re-adopt: " + std::to_string(again) + " of " + std::to_string(plan.stale()) +
                      policies(plan.stale()) + (again == 1 ? " is" : " are") +
                      " current again with nothing to write; " + std::to_string(left) + " left stale");
    else
        out.push_back(std::string(done ? "Re-adopts " : "Would re-adopt ") + std::to_string(plan.adopted()) + " of " +
                      std::to_string(plan.stale()) + policies(plan.stale()) + " in " + std::to_string(plan.passes()) +
                      (plan.passes() == 1 ? " pass" : " passes") + current + "; " + std::to_string(left) +
                      " left stale");
    return out;
}
} // namespace diffzilla::diff
