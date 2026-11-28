#pragma once

#include "diff_name_proposals.hpp"

namespace diffzilla::diff { class Archive; }

namespace diffzilla::gui
{
using NameReviewMembers = std::optional<std::vector<std::pair<std::string, std::string>>>;
NameReviewMembers name_review_members(const diff::Archive &);
// The saved-result check shared by Apply names and the pair picker. This only
// reads previously saved comparison evidence and compiler file stamps.
void check_comparison_renames(diff::NameProposalPlan &, const ProjectReadView &, const PeImage &,
    const std::filesystem::path &object_path, std::string_view selected_unit, std::string_view member_identity,
    const NameReviewMembers &,
    bool check_names, std::vector<diff::NameProposal::ObjectStamp>, const NativeTaskControl &);
}
