#pragma once

#include "diffzilla/image.hpp"
#include "diffzilla/annotations.hpp"
#include <array>
#include <string>
#include <string_view>

namespace diffzilla
{
enum class NativeFill { None, CodeAlignment, Trap, Zero };
NativeFill classify_native_fill(const PeImage&, const ImageSection&, std::uint64_t start, std::uint64_t end,
                                std::string_view toolchain = {});

struct NativeCoverageGap {
    std::uint64_t start, end;
    const Contribution* contribution;
    const ProjectSymbol* before;
    const ProjectSymbol* after;
};
enum class NativeCoverageClass { Symbol, Import, Resource, SwitchStorage, UnidentifiedInitialized, UnidentifiedZeroBss, Unmapped, Count };
enum class NativeFillPlacement { InsideContribution, BetweenModules, Other, Count };
struct NativeSectionCoverage {
    std::string name;
    std::uint32_t rva, size;
    std::array<std::uint64_t, static_cast<std::size_t>(NativeCoverageClass::Count)> bytes{};
    // Rows are code alignment, trap and zero. Columns are the fill placements.
    std::array<std::array<std::uint64_t, static_cast<std::size_t>(NativeFillPlacement::Count)>, 3> fill{};
    // Identity and extent, then attested, inferred and ungraded bytes.
    std::array<std::array<std::array<std::uint64_t, 3>, 2>, static_cast<std::size_t>(NativeCoverageClass::Count)> grades{};
    std::vector<std::pair<Grade, WitnessHint>> hints;
    std::vector<NativeCoverageGap> gaps;
};

// Added to a refusal where claim overlaps symbol at RVA [start, end): the split-claim range that gives those bytes to
// the symbol, which is the symbol's extent clipped to the claim, and the other choice, changing the claim. A symbol
// without a size gets no range: a split needs the symbol's extent.
std::string claim_split_hint(std::string_view claim, std::string_view symbol, std::uint64_t start, std::uint64_t end, bool sized);

// Gap metadata borrows records from the project.
std::vector<NativeSectionCoverage> native_coverage(const Project&, const PeImage&, std::string_view section = {});
} // namespace diffzilla
