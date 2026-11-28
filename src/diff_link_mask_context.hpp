#pragma once
#include "diff_link_project.hpp"
#include <map>
#include <set>
namespace diffzilla::diff
{
struct LinkedMaskContextData {
    std::string original_hash, linked_hash;
    StableId unit;
    ProjectReadView model;
    DiffConfiguration configuration;
    std::vector<MaskAnchor> target, base;
    std::map<StableId, MaskResolutionState> target_failures, base_failures;
    std::map<StableId, std::string> paired_names;
    std::set<StableId> conflicting_selections;
    std::size_t retained = 0;
};
struct LinkedMaskContextAccess {
    static std::shared_ptr<const LinkedMaskContextData> retain(const LinkedMaskContext& context)
    {
        return context.data_;
    }
};
} // namespace diffzilla::diff
