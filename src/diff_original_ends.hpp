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
// answer comes from the original's code and the mapping's function starts, never from your objects.
struct OriginalEndQuestion {
    std::uint32_t begin = 0, entry = 0; // Different when jump tables are in front of the entry.
    std::uint64_t end = 0;
};
enum class OriginalEnd {
    Unproven,     // With nothing to add to the mapping that would help.
    Proven,
    UnnamedBytes, // Something that is not fill, and has no name, comes before the next function.
    JumpTables,   // The next function has jump tables that the mapping doesn't have as its lead.
    // No call or pointer to the next function was found, so it could be a part of this one:
    NextUnused,    // and nothing looks like one.
    NextUnclear,   // but something looks like one, in code that the analysis doesn't get to.
    NoRelocations, // and the original has no base relocations, so nothing says which bytes are pointers.
};
// The report value of a reason that a user can do something about. Empty for the other two.
std::string_view original_end_reason(OriginalEnd) noexcept;
struct OriginalEndAnswer {
    OriginalEnd end = OriginalEnd::Unproven;
    std::uint32_t fill = 0;             // Proven: the bytes of fill up to the next function.
    std::uint32_t rva = 0, bytes = 0;   // UnnamedBytes and JumpTables: where they are. NextUnclear: the place, without `bytes`.
    std::uint32_t next_rva = 0;
    std::string next_name;
};
// One answer for each question. All are Unproven for a compiler whose fill and jump tables the profile doesn't describe:
// Microsoft's compilers put tables and exception handlers behind the code of a function, and call some of those handlers.
std::vector<OriginalEndAnswer> original_ends(const ProjectReadView&, const PeImage&, const detail::TableLeads&,
                                             const detail::NamedSymbolIndex&, std::span<const OriginalEndQuestion>,
                                             const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
