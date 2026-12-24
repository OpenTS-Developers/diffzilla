#pragma once
#include "diffzilla/names_list.hpp"
#include "same_object_path.hpp"
#include <algorithm>
#include <set>

namespace diffzilla::detail {
// Why no static `name` can be where the relocations of `modules` lead, or nothing. A static that two modules refer to
// can't be exported. With one, it has to be the module of the object that has the static.
std::string static_refusal(std::string_view name, const std::set<std::string_view>& modules, const auto& mapped_modules,
                           const std::vector<NamesListObjectStamp>& objects)
{
    if (modules.size() > 1) return "relocations of " + std::to_string(modules.size()) + " modules lead to " + std::string(name) + ", so it can't be a static";
    if (modules.empty() || objects.empty()) return {};
    const auto module = std::ranges::find(mapped_modules, *modules.begin(), &Module::id);
    if (module == std::ranges::end(mapped_modules) || module->object_path.empty()
        || std::ranges::any_of(objects, [&](const auto& object) { return same_object_path(module->object_path, object.path); })) return {};
    return "a relocation of module " + module->name + " leads to " + std::string(name) + ", and " + objects.front().path + ", which has the static, is not its object";
}
} // namespace diffzilla::detail
