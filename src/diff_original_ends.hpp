#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/task.hpp"
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla::detail {
class NamedSymbolIndex;
struct TableLeads;
}
namespace diffzilla::diff {
// Whether a function of the original ends where your object's function is as long. The length is only the question. The
// answer comes from the original's code and the mapping's function starts.
struct OriginalEndQuestion {
    std::uint32_t begin = 0, entry = 0; // Different when jump tables are in front of the entry.
    std::uint64_t end = 0;
};
// A function of your objects that the original has at this address with every byte and reference the same.
struct SameFunction {
    std::uint32_t entry = 0, size = 0;
};
enum class OriginalEnd {
    NotAsked, // The compiler puts something behind the code of a function, or its fill is unknown.
    Proven,
    // What comes behind the function:
    UnnamedBytes,  // Something that is not fill, and has no name, comes before the next function.
    JumpTables,    // The next function has jump tables that the mapping doesn't have as its lead.
    NextTables,    // The next function's recorded lead isn't proven to be its jump tables.
    NextOther,     // The next thing in the mapping is no function.
    FillUsed,      // Something jumps, calls or points into the fill.
    // Nothing shows that the next name is a function, so it could be a part of this one:
    NextUnused,    // Nothing looks like a call or a pointer to it.
    NextUnclear,   // Something does, in code that the analysis doesn't get to.
    NoRelocations, // The original has no base relocations, so nothing says which bytes are pointers.
    OwnJump,       // The function itself jumps there, or to an address that it computes, and nothing calls the next one.
    // What is in the function:
    NameInside,    // The mapping has another function there.
    StartInside,   // Something calls or points into it, so another function can start there.
    InsideUnclear, // The same, but only bytes that no code analysis gets to look like it.
    OwnTables,     // The function's own recorded lead isn't proven to be its jump tables.
    CodeUnread,    // The analysis can't follow the code at a place.
    CodeEndsBefore, // All code that is reached ends before the asked place.
    CodeGoesOn,     // The code goes on behind it.
};
// The report value of a reason. Empty for the first two.
std::string_view original_end_reason(OriginalEnd) noexcept;
struct OriginalEndAnswer {
    OriginalEnd end = OriginalEnd::NotAsked;
    std::uint32_t fill = 0;           // Proven: the bytes of fill up to the next function.
    std::uint32_t rva = 0, bytes = 0; // The place that the reason is about, and how many bytes for UnnamedBytes and JumpTables.
    // The next function. Without a name if only the original's code shows it, and 0 at the end of a section.
    std::uint32_t next_rva = 0;
    std::string next_name;
};
// One answer for each question. All are NotAsked for a compiler whose fill and jump tables the profile doesn't describe:
// Microsoft's compilers put tables and exception handlers behind the code of a function, and call some of those handlers.
std::vector<OriginalEndAnswer> original_ends(const ProjectReadView&, const PeImage&, const detail::TableLeads&,
                                             const detail::NamedSymbolIndex&, std::span<const OriginalEndQuestion>,
                                             std::span<const SameFunction> = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
