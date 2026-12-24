#pragma once
#include "diffzilla/discovery.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace diffzilla::detail {
struct TableLeads;
// The places in data where the original's startup code finds the functions to run before and after the program: Watcom's XI
// and YI records, each a type, a priority and the address of a function. No symbol marks them, so this looks for records
// that follow each other. `fields` are the original's addresses with a base relocation. The result is the functions.
std::vector<std::uint32_t> startup_functions(const PeImage&, std::span<const std::uint32_t> fields);
// The lists of records that these come from. Other tables can look the same.
struct StartupList {
    std::uint32_t begin = 0, end = 0;
    std::vector<std::uint32_t> functions;
};
std::vector<StartupList> startup_lists(const PeImage&, std::span<const std::uint32_t> fields);

// The code that the original's own instructions lead to from places where certainly an instruction starts. Unlike the
// analysis of one function, this needs no names. It knows less: code that only an unread pointer leads to is missing. But
// what it has are instructions of the program, so bytes that look like a jump can be told from a jump.
class ReachedCode {
public:
    struct Transfer {
        std::uint32_t target = 0, source = 0;
        friend auto operator<=>(const Transfer&, const Transfer&) = default;
    };
    ReachedCode(const PeImage&, const TableLeads&, std::span<const std::uint32_t> roots, const NativeTaskControl* = nullptr);
    // The instruction that a byte belongs to, unless reached code disagrees about it.
    std::optional<DiscoverySpan> instruction_at(std::uint32_t rva) const;
    std::span<const Transfer> calls() const noexcept { return calls_; }  // By target.
    std::span<const Transfer> jumps() const noexcept { return jumps_; }  // By target. Slots of jump tables count.

private:
    struct Block { // One executable section: the length of the instruction at each byte, or 0.
        std::uint32_t rva = 0;
        std::vector<std::uint8_t> lengths;
    };
    std::vector<Block> blocks_;
    std::vector<Transfer> calls_, jumps_;
};
} // namespace diffzilla::detail
