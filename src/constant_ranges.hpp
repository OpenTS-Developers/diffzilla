#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/image.hpp"
#include <functional>
#include <span>
#include <string>
#include <vector>

// Where the original has the constants of your object that no name shows, such as Watcom's strings.
//
// Watcom puts them in a segment of the object, and WLINK places such a segment whole: its bytes stay together and in order,
// and it never merges the strings of two modules. So two references that agree on the distance show where the segment is,
// and everything between two such places belongs to the module. Behind the last place and in front of the first one, equal
// bytes alone don't show that: the next module can start with the same text.
namespace diffzilla::diff
{
// The original has this byte of your section at `rva`.
struct ConstantPlace {
    std::uint32_t section = 0, offset = 0, rva = 0;
    bool identical = false; // What shows it is a function or variable that is identical.
    bool compare = false;   // A pointer in data shows it, so nobody compared the constant yet.
    friend bool operator==(const ConstantPlace&, const ConstantPlace&) = default;
};
// A pointer inside a range, and where it leads in the original.
struct ConstantField {
    std::uint32_t source = 0, leads_to = 0;
    std::size_t target = 0; // The symbol of your object, which can stand for a whole section.
    std::int64_t addend = 0;
    StableId symbol; // Of the mapping, if the target has a name. Not set by find_constant_ranges.
};
enum class ConstantBasis {
    References, // Code of the module leads to it, or to places on both sides of it.
    Contents,   // Only the bytes are the same.
    Position,   // It is between two such places, but the bytes differ.
};
struct ConstantRange {
    std::uint32_t section = 0, offset = 0, end = 0; // In your object.
    std::uint32_t rva = 0;
    std::uint64_t size = 0; // In the original.
    ConstantBasis basis = ConstantBasis::References;
    std::string code, reason; // Empty for a range that is ticked by default.
    bool selectable = true;
    bool proved = false; // The module's own code is sure about it, whatever else `reason` says.
    std::vector<ConstantField> fields;
};
// Something in the original that a range can't include or needs a look because of.
struct ConstantObstacle {
    std::uint64_t begin = 0, end = 0;
    std::string code, reason;
    bool own = false;        // The module has these bytes already: they are left out without a word.
    bool selectable = false; // The user can still decide for the range.
};
struct ConstantSurroundings {
    // Where the mapping has the target of a pointer: a symbol of your object by its index. Empty if the mapping has none.
    std::function<std::optional<std::uint32_t>(std::size_t symbol)> place_of;
    // Whether code of this module leads into these bytes of the original.
    std::function<bool(std::uint64_t begin, std::uint64_t end)> referenced;
    std::function<std::vector<ConstantObstacle>(std::uint64_t begin, std::uint64_t end)> obstacles;
};
// Ranges in the order of your sections and their offsets. They never overlap.
std::vector<ConstantRange> find_constant_ranges(const Object&, const PeImage&, std::vector<ConstantPlace>, const ConstantSurroundings&,
                                                const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
