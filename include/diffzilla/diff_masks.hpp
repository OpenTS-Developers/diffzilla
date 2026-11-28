#pragma once

#include "diffzilla/diff_mask.hpp"
#include "diffzilla/task.hpp"
#include <array>

namespace diffzilla::diff
{
// Coordinates are relative to an opaque backing domain. Distinct COFF sections
// must use distinct spaces; their section offsets are never image RVAs.
struct MaskAnchor {
    StableId id;
    std::string space;
    std::uint64_t start = 0;
    std::optional<std::uint64_t> size;
    bool operator==(const MaskAnchor&) const = default;
};
struct MaskScope {
    std::string original_image_sha256;
    StableId unit;
    DiffMaskSide side = DiffMaskSide::Target;
    std::string space;
    std::uint64_t begin = 0, size = 0, initialized_size = 0;
    std::optional<std::uint64_t> file_offset, rva;
    std::vector<MaskAnchor> anchors;
    DiffMaskPolicy policy;
};
enum class MaskResolutionState {
    Applied,
    Disabled,
    OtherImage,
    OtherSide,
    OtherUnit,
    CoordinateUnavailable,
    MissingAnchor,
    OtherStorage,
    AmbiguousAnchor,
    OutsideAnchor,
    OutsideScope,
    MissingBacking,
    AddressOverflow,
    MissingPatch,
    MissingInput
};
std::string_view mask_resolution_state_name(MaskResolutionState) noexcept;
struct MaskSpan {
    std::uint64_t offset = 0, size = 0;
    bool operator==(const MaskSpan&) const = default;
};
struct ResolvedMask {
    DiffMask decision;
    MaskSpan span;
};
struct MaskFinding {
    StableId id;
    MaskResolutionState state = MaskResolutionState::OutsideScope;
    std::uint64_t applied_bytes = 0;
    bool clipped = false, anchor_extent_known = false;
};
struct MaskResolution {
    std::vector<ResolvedMask> applied;
    std::vector<MaskFinding> findings;
    std::vector<MaskSpan> spans; // sorted, disjoint union within this selection
    std::uint64_t masked_bytes = 0;
    // Union per kind. Different kinds may overlap; these are not a partition.
    std::array<std::uint64_t, 6> bytes_by_kind{};
};
// Resolves locations only. Does not change bytes, scores, or symbol extents.
// Copies all public input before progress callbacks and never invents BSS
// bytes.
MaskResolution resolve_masks(std::span<const DiffMask>, const MaskScope&, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
