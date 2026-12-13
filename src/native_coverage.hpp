#pragma once

#include "diffzilla/image.hpp"
#include "diffzilla/annotations.hpp"
#include <array>

namespace diffzilla
{
enum class NativeFill { None, CodeAlignment, Trap, Zero };
NativeFill classify_native_fill(const PeImage&, const ImageSection&, std::uint64_t start, std::uint64_t end);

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

// Added to a refusal where a claim overlaps a symbol: split-claim gives part of a claim to a symbol.
inline constexpr std::string_view claim_split_hint =
    " To give these bytes to the symbol, split the claim with split-claim in the same batch.";

// Gap metadata borrows records from the project.
std::vector<NativeSectionCoverage> native_coverage(const Project&, const PeImage&, std::string_view section = {});
} // namespace diffzilla
