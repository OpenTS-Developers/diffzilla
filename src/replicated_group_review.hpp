#pragma once
#include "diff_replicated_policy.hpp"
#include "diffzilla/replicated.hpp"
#include <optional>
#include <string>
#include <vector>
namespace diffzilla::diff
{
// One recorded group as a list row: what the CLI's group list and the window's group table show.
struct ReplicatedGroupRow {
    StableId id;
    std::string linkage_name;
    std::size_t copies = 0, roles = 0;
    ReplicatedPolicy policy = ReplicatedPolicy::PerUnit;
    bool recorded = false;
};
std::vector<ReplicatedGroupRow> replicated_group_rows(const ReplicatedDefinitions&);
// The group with this ID or linkage name; refuses an unknown one.
const ReplicatedDefinition& replicated_group(const ReplicatedDefinitions&, std::string_view id_or_linkage);
// Each member role paired with the home role of the same kind under the same parent kind.
ReplicatedPolicyRequest replicated_group_pairs(const ReplicatedDefinitions&, const ReplicatedDefinition&);
// The data, lifecycle and policy review of one group, as adoption needs it.
ReplicatedPolicyReview review_replicated_group(const ProjectReadView&, std::shared_ptr<const PeImage>,
                                               const ReplicatedDefinitions&, const ReplicatedDefinition&,
                                               const NativeTaskControl* = nullptr);
// The review as lines of text, with at most `shown` items in each list of problems.
std::vector<std::string> replicated_review_lines(const ProjectReadView&, const ReplicatedPolicyReview&,
                                                 const ReplicatedDefinitions&, const ReplicatedDefinition&, std::size_t shown);
// What adopting this review's policy moves in the unit reports, one row per line with its name and module: the
// other copies and their initializers, slots and destructors (omitted), the functions that read a copy (they
// compare against the home), and the module's other initializers, whose slots move up in the order once the
// omitted slots are left out and so may pair with another rebuilt initializer.
std::vector<std::string> replicated_preview_lines(const ProjectReadView&, const ReplicatedPolicyReview&);
// The acknowledgements adopting this review needs; a per-unit policy needs none.
ReplicatedPolicyAcknowledgements replicated_acknowledgements_needed(const ReplicatedPolicyReview&);
std::string_view replicated_role_name(ReplicatedRoleKind) noexcept;
// The group a symbol belongs to, as a copy or as one of a copy's roles.
struct ReplicatedMembership {
    StableId group;
    std::string linkage_name;
    std::size_t copies = 0;
    bool home = false, recorded = false;
    std::optional<ReplicatedRoleKind> role;
};
std::optional<ReplicatedMembership> replicated_membership(const ReplicatedDefinitions&, std::string_view symbol);
} // namespace diffzilla::diff
