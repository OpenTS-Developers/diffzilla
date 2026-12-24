#pragma once
#include "constant_ranges.hpp"
#include "create_module.hpp"

namespace diffzilla::diff
{
// What Create module offers for the constants without a name of one object, in a project with a Watcom compiler. The other
// objects of the comparison and the rest of the mapping only show which bytes are not the object's.
class CreateModuleConstants
{
public:
    // Both have to outlive this. `module_of` gives an object's module, or nothing for an object without one.
    CreateModuleConstants(const ProjectReadView& model, const PeImage& image, const CreateModuleCapture& capture,
                          const std::function<StableId(const CreateModuleInput&)>& module_of, const NativeTaskControl* control);
    std::vector<ConstantRange> find(const CreateModuleInput& input, const Object& object, const NativeTaskControl* control) const;

private:
    struct Use {
        std::uint32_t rva = 0;
        const std::string* owner = nullptr; // A module's ID, or an object's key.
        std::string shown;
    };
    struct Taken {
        std::uint64_t begin = 0, end = 0;
        const std::string* owner = nullptr;
        ConstantObstacle obstacle;
    };
    const std::string& owner_of(const CreateModuleInput& input) const { return owners_.at(input.key); }

    const PeImage& image_;
    std::unordered_map<std::string, std::string> owners_; // By object key.
    std::set<std::string> module_ids_;
    std::unordered_map<std::string_view, const ProjectSymbol*> names_, ids_; // A name of several symbols has no symbol here.
    std::vector<Use> uses_;    // References to an address without a name, by address.
    std::vector<Taken> taken_; // By start.
    std::map<std::uint32_t, const ProjectSymbol*> open_names_; // Variables without a size.
    std::set<std::pair<std::uint64_t, const std::string*>> starts_; // Where something begins, with the owner if it is constants.
    std::vector<std::uint64_t> reach_; // The furthest end of the entries of taken_ up to this one.
};
} // namespace diffzilla::diff
