#pragma once
#include "create_module.hpp"

namespace diffzilla::diff
{
// A static of the mapping without a module, and the definitions in your objects that can be it.
struct SharedStatic {
    StableId symbol;
    std::vector<std::pair<std::size_t, std::size_t>> definitions; // Object and symbol.
};
struct SharedStaticSources {
    const ProjectReadView& model;
    const PeImage& image;
    const Listing& listing;
    const detail::NamedSymbolIndex& index;
    const CompareOptions& options;
    // In the order of the capture's objects. Null for an object that this run did not compare.
    std::vector<const Object*> objects;
    std::function<OtherStatic(std::size_t)> other_static;
};
// A static that several objects have belongs to the object whose identical functions and data lead to it, if nothing of another
// object leads there. Such a static gets its place, size and fields in the capture, and `used_by` for the plan.
void capture_create_module_statics(CreateModuleCapture&, std::span<const SharedStatic>,
                                   const SharedStaticSources&, const NativeTaskControl*);
} // namespace diffzilla::diff
