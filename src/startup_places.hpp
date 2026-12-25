#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

// Watcom's static initializers: one function per object, with the same name in all of them. The linker puts a pointer to
// each into a list that the startup code runs.
namespace diffzilla::diff
{
// What an object says about its static initializer, without the object itself.
struct StartupCode {
    struct Field {
        std::uint32_t offset = 0;
        std::int64_t addend = 0;
        bool relative = false, defined = false; // Defined: this object has the target.
        bool own = false;                        // Defined by a name that no two objects of one program can define.
        bool external = false;
        std::string name;                        // Empty if the target is only a place in a section.
        std::vector<std::string> others;         // Other names of the object for the same place.
        std::optional<std::int64_t> inside;      // The target's offset, if it is a part of the initializer.
        std::optional<std::pair<std::size_t, std::uint32_t>> section_at; // Where this object has the target: the section and the place in it.
    };
    std::size_t symbol = 0;
    std::vector<std::byte> bytes;
    std::vector<bool> linked;
    std::vector<Field> fields;
    // The external functions behind it in its segment, and how far away they are.
    std::vector<std::pair<std::string, std::uint32_t>> behind;
};
// Nothing if the object has no static initializer in a startup list.
std::shared_ptr<const StartupCode> startup_code(const Object&, const ToolchainProfile&, const NativeTaskControl* = nullptr);

struct StartupObject {
    std::shared_ptr<const StartupCode> code;
    const Object* object = nullptr;
};
struct StartupPlace {
    std::size_t object = 0, symbol = 0; // In the StartupObject span, and in the object's symbols.
    std::uint32_t rva = 0;
    // The code is the original's, and something shows that it is not the initializer of another object.
    bool proven = false;
    std::string shown; // What shows it, or why it is not proven.
    std::uint32_t size = 0; // Of the object's code, which the original has there if the place is proven.
};
// Where the original has the static initializers of these objects. An address is given to one object only. An object of the
// original can be missing here, or be from another version, so equal code alone proves nothing.
std::vector<StartupPlace> startup_places(const ProjectReadView&, const PeImage&, std::span<const StartupObject>,
                                         const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
