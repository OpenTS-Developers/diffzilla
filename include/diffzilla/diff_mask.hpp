#pragma once

#include "diffzilla/model.hpp"

namespace diffzilla
{
enum class DiffMaskLocation { File, Rva, Symbol };
enum class DiffMaskSide { Target, Base, Both };
enum class DiffMaskKind { Timestamp, Debug, HeaderSlack, CompilerJunk, Unsolved, PostLinkPatch };

struct DiffMaskPolicy {
    bool enabled = true;
    std::uint64_t confirmation_bytes = 4096;
    bool operator==(const DiffMaskPolicy&) const = default;
};
struct DiffMask {
    StableId id;
    std::string image_sha256;
    StableId unit, symbol;
    DiffMaskLocation location = DiffMaskLocation::Symbol;
    std::uint64_t offset = 0, size = 0;
    DiffMaskSide side = DiffMaskSide::Target;
    DiffMaskKind kind = DiffMaskKind::Unsolved;
    std::string note;
    StableId patch;
    bool confirmed_large = false;
    bool operator==(const DiffMask&) const = default;
};
std::string_view diff_mask_location_name(DiffMaskLocation) noexcept;
std::string_view diff_mask_side_name(DiffMaskSide) noexcept;
std::string_view diff_mask_kind_name(DiffMaskKind) noexcept;
void validate_diff_mask_policy(const DiffMaskPolicy&);
void validate_diff_mask(const DiffMask&, const DiffMaskPolicy& = {});
} // namespace diffzilla
