#pragma once
#include "diffzilla/project_read.hpp"
#include "project_read_access.hpp"
#include "diffzilla/replicated.hpp"
#include <limits>
#include <unordered_map>

namespace diffzilla::detail {
// Index reviewed decisions once; each proposed rename uses one lookup.
class NameRenameDecisions {
public:
    explicit NameRenameDecisions(const Project& project) : NameRenameDecisions(ProjectReadAccess::borrow(project)) {}
    // A rename that removes the saved pairs of skip_target in skip_unit in the same step is not refused for them.
    explicit NameRenameDecisions(const ProjectReadView& project, std::string_view skip_unit = {},
                                 std::string_view skip_target = {}) {
        std::unordered_map<StableId,std::string> objects;
        for(const auto& module:project.modules()) objects.emplace(module.id,module.object_path);
        for(const auto& unit:project.comparison_units()) objects[unit.id]=unit.object_path;
        std::unordered_map<StableId,std::string> names;
        for(const auto& symbol:project.symbols())names.emplace(symbol.id,symbol.name);
        for(const auto& pair:project.diff_configuration().pairs()) {
            if(!skip_target.empty() && pair.unit==skip_unit && pair.target==skip_target) continue;
            auto object=pair.unit;
            if(const auto at=objects.find(pair.unit);at!=objects.end()) object=at->second;
            else if(object.starts_with("object:")) object.erase(0,7);
            else object="the unavailable object";
            auto& targets=proposed_pairs_[pair.base_symbol];
            if(targets.size()<2 && (targets.empty() || targets.front().target!=pair.target))
                targets.push_back({pair.target,names.contains(pair.target)?names.at(pair.target):std::string("the unavailable original symbol"),object});
            pairs_[pair.target].try_emplace(pair.base_symbol,std::move(object));
        }
        std::unordered_map<StableId,StableId> owners;
        for(const auto& contribution:project.contributions())owners.emplace(contribution.id,contribution.module_id);
        for(const auto& symbol:project.symbols())if(const auto owner=owners.find(symbol.contribution_id);owner!=owners.end())
            if(const auto object=objects.find(owner->second);object!=objects.end())objects_by_symbol_.emplace(symbol.id,object->second);
        const auto unlimited=std::numeric_limits<std::size_t>::max();
        const ReplicatedLimits limits{unlimited,unlimited,unlimited,unlimited,unlimited};
        const auto replicated=project.contiguous_project()?replicated_definitions(*project.contiguous_project(),limits):replicated_definitions(project,limits);
        std::unordered_map<StableId,std::string> groups;
        for(const auto& group:replicated.groups) {
            groups.emplace(group.id,group.linkage_name);
            if(!group.home_symbol.empty()) groups_by_symbol_[group.home_symbol]=group.linkage_name;
        }
        for(const auto& copy:replicated.copies) if(const auto group=groups.find(copy.group);group!=groups.end())
            groups_by_symbol_[copy.symbol]=group->second;
    }
    std::string refusal(std::string_view target, std::string_view current, std::string_view proposed, std::string_view object = {}) const {
        if(current==proposed) return {};
        auto where=object.empty()?std::string("the mapping"):std::string(object);
        if(object.empty())if(const auto at=objects_by_symbol_.find(std::string(target));at!=objects_by_symbol_.end())where=at->second;
        if(const auto group=groups_by_symbol_.find(std::string(target));group!=groups_by_symbol_.end())
            return std::string(current)+" in "+where+" belongs to replicated group "+group->second+". Open Mapping > Review replicated group before renaming this symbol.";
        if(const auto proposed_pair=proposed_pairs_.find(std::string(proposed));proposed_pair!=proposed_pairs_.end())
            for(const auto& pair:proposed_pair->second)if(pair.target!=target)
                return std::string(proposed)+" in "+pair.object+" already has a reviewed pair with "+pair.name+". Open Pair with for that rebuilt symbol and review its original target before applying this name.";
        const auto symbol=pairs_.find(std::string(target));
        if(symbol==pairs_.end()) return {};
        const auto pair=symbol->second.find(std::string(current));
        if(pair==symbol->second.end()) return {};
        return std::string(current)+" has a reviewed pair with "+std::string(current)+" in "+pair->second+". Open Pair with for that symbol and review the pair before applying "+std::string(proposed)+".";
    }
private:
    struct ReviewedTarget {StableId target;std::string name,object;};
    std::unordered_map<std::string,std::vector<ReviewedTarget>> proposed_pairs_;
    std::unordered_map<StableId,std::unordered_map<std::string,std::string>> pairs_;
    std::unordered_map<StableId,std::string> groups_by_symbol_, objects_by_symbol_;
};
}
