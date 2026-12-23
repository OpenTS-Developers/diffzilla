#pragma once
#include "diffzilla/image.hpp"
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla::diff {
// Where each paired definition ends against what comes next in the original.
// A size alone gives a range, so fitting confirms it only with more evidence,
// and what doesn't fit is reported rather than changed.
enum class LayoutFit { NotProved, Fits, Overlap, Hole };
std::string_view layout_fit_name(LayoutFit) noexcept;
// A mapped thing something can run into. Labels and jump tables inside code are not listed.
struct LayoutStart {
    std::uint32_t rva = 0;
    std::string_view id, name;
};
struct LayoutRow {
    std::uint32_t rva = 0, size = 0, base_size = 0;
    bool code = false, bss = false;
    // Neither side guesses this size, and the compiler or linker states it on one of them.
    bool confirmed = false, stated = false;
    std::string_view symbol_id;
    // Where the rebuilt object put this definition, for the next one in the same section.
    std::string_view input;
    std::optional<std::size_t> section;
    std::uint32_t value = 0;
    std::optional<std::uint32_t> alignment;
    bool owned_name = true;
    // A row paired by links: it places the row before it, but the check gives it no outcome of its own.
    bool neighbour_only = false;
};
struct LayoutOutcome {
    LayoutFit fit = LayoutFit::NotProved;
    // Bytes up to the next start that are fill, when the size fits.
    std::uint32_t fill = 0;
    // The extent of an overlap or hole.
    std::uint32_t amount = 0;
    std::optional<std::uint32_t> next_rva, alignment;
    // The gap the rebuilt object leaves before that same next symbol, when they share a section.
    std::optional<std::uint32_t> expected_gap;
    std::string next_name;
    // The size is settled: it fits and has the evidence its kind needs.
    bool settles = false;
};
// Starts must be sorted by address. `interior` says that a start is part of the
// definition around it, such as a declared data view, so it isn't an overlap.
std::vector<LayoutOutcome> image_layout_check(const PeImage&, std::span<const LayoutRow>, std::span<const LayoutStart>,
                                              const std::function<bool(const LayoutStart&)>& interior,
                                              std::string_view toolchain = {});
} // namespace diffzilla::diff
