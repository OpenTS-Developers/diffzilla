#include "diff_replicated_adoption.hpp"
#include "diff_weak_edit.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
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
ReplicatedPolicyRecord record(const ReplicatedPolicyReview& review, ReplicatedPolicyAcknowledgements ack)
{
    const auto& s = review.summary();
    ReplicatedPolicyRecord r;
    r.group = s.group;
    r.home_copy = review.data_summary().group.home_copy;
    r.policy = s.policy;
    r.linkage_name = review.data_summary().group.linkage_name;
    r.image_sha256 = s.image_sha256;
    r.data_digest = review.data_summary().dependency_digest;
    r.lifecycle_digest = review.lifecycle_summary().dependency_digest;
    r.comparison_digest = s.dependency_digest;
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
                 "anchor or alias needs explicit routing support");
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
std::optional<StableId> matching(const ProjectReadView& model, const ReplicatedDefinitions& records,
                                 const ReplicatedPolicyReview& reviewed, ReplicatedPolicyAcknowledgements* ack,
                                 const NativeTaskControl* control)
{
    const auto existing = std::ranges::find(records.reviews, reviewed.summary().group, &ReplicatedPolicyRecord::group);
    if (existing == records.reviews.end())
        return {};
    const auto expected = record(reviewed, existing->acknowledgements);
    const auto& r = *existing;
    if (r.home_copy != expected.home_copy || r.linkage_name != expected.linkage_name || r.policy != expected.policy ||
        reviewed.data_summary().group.policy != r.policy || r.image_sha256 != expected.image_sha256 ||
        r.data_digest != expected.data_digest || r.lifecycle_digest != expected.lifecycle_digest ||
        r.comparison_digest != expected.comparison_digest || r.nonhome_initializers != expected.nonhome_initializers ||
        r.nonhome_destructors != expected.nonhome_destructors || r.nonhome_slots != expected.nonhome_slots ||
        r.suppress_all_initializers != expected.suppress_all_initializers)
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
    return r.id;
}
} // namespace
const ReplicatedPolicyAdoptionSummary& ReplicatedPolicyAdoption::summary() const noexcept { return data_->summary; }
bool stored_replicated_policy_current(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                      const ReplicatedPolicyReview& reviewed, const NativeTaskControl* control,
                                      ReplicatedWeakDataSummary* weak_summary, ReplicatedWeakDataLimits weak_limits)
{
    detail::task_checkpoint(control);
    if (!image || !reviewed.is_current(model, *image))
        return false;
    const auto records = replicated_definitions(model, {}, control);
    ReplicatedPolicyAcknowledgements ack;
    const auto current = matching(model, records, reviewed, &ack, control);
    if (!current)
        return false;
    ReplicatedWeakDataSummary weak;
    try {
        auto choices = saved_aliases(records, *current);
        const auto aliases = alias_dispositions(reviewed, choices, *image, control);
        weak = review_replicated_weak_data(model, image, reviewed, aliases, weak_limits, control);
        admit(reviewed, ack, aliases, weak.references);
    } catch (const ValidationError&) {
        return false;
    }
    detail::task_checkpoint(control);
    if (!reviewed.is_current(model, *image) || !image_matches(model, *image))
        return false;
    if (weak_summary)
        *weak_summary = std::move(weak);
    return true;
}
std::string replicated_policy_stale_reason(const ProjectReadView& model, const ReplicatedPolicyReview& reviewed,
                                          const ReplicatedDefinitions& records)
{
    const auto existing = std::ranges::find(records.reviews, reviewed.summary().group, &ReplicatedPolicyRecord::group);
    if (existing == records.reviews.end())
        return "it has no recorded review";
    const auto expected = record(reviewed, existing->acknowledgements);
    const auto& r = *existing;
    if (r.home_copy != expected.home_copy)
        return "the home changed since review";
    if (r.policy != expected.policy || reviewed.data_summary().group.policy != r.policy)
        return "the policy kind changed since review";
    if (r.image_sha256 != expected.image_sha256)
        return "the original image changed since review";
    if (r.data_digest != expected.data_digest)
        return "its copies changed since review (members, places, sizes or bytes)";
    if (r.lifecycle_digest != expected.lifecycle_digest || r.nonhome_initializers != expected.nonhome_initializers ||
        r.nonhome_destructors != expected.nonhome_destructors || r.nonhome_slots != expected.nonhome_slots ||
        r.suppress_all_initializers != expected.suppress_all_initializers)
        return "its initializers, slots or destructors changed since review";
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
    admit(reviewed, ack, dispositions, weak.references);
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
    if (auto id = matching(model, records, reviewed, &previous_ack, &quiet);
        id && previous_ack == ack && saved_aliases(records, *id) == aliases) {
        s.review = *id;
        s.data_digest = reviewed.data_summary().dependency_digest;
        s.lifecycle_digest = reviewed.lifecycle_summary().dependency_digest;
        s.comparison_digest = reviewed.summary().dependency_digest;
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
} // namespace diffzilla::diff
