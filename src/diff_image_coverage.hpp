#pragma once
#include "diffzilla/diff_report.hpp"
#include "diffzilla/image.hpp"
#include <cstdint>
namespace diffzilla::diff
{
inline constexpr std::uint32_t image_coverage_version = 1;
// Omitted bytes belong to a replicated member an adopted Single policy leaves out: owned, by design not rebuilt.
enum class ImageCoverageState { Unmapped, Mapped, Excluded, Matching, Differing, Omitted };
std::string_view image_coverage_state_name(ImageCoverageState, bool effective) noexcept;
struct ImageCoverageSample {
    ReportRange range;
    // A matching classification requires complete, confirmed, placement-correct
    // strict evidence from the caller. It does not create logical exact credit.
    bool unmasked_matching = false, effective_matching = false;
    // Absolute original-image RVAs, already projected through actual comparison
    // alignment. Every exclusion must be a subset of this captured scope.
    std::vector<ReportRange> exclusions;
    // An omitted member's bytes: compared with nothing, by design. A comparison over the same bytes outranks it.
    bool omitted = false;
};
struct ImageCoverageRange {
    ReportRange range;
    ImageCoverageState state = ImageCoverageState::Unmapped;
    bool operator==(const ImageCoverageRange&) const = default;
};
struct ImageCoveragePartition {
    std::vector<ImageCoverageRange> ranges;
    std::array<std::uint64_t, 6> bytes{};
};
struct ImageCoverageResult {
    ImageCoveragePartition unmasked, effective;
};
// Coverage holds a few ranges per compared symbol, so it grows with the image; a caller may set lower limits.
struct ImageCoverageLimits {
    std::size_t samples = SIZE_MAX, ranges = SIZE_MAX, retained_bytes = SIZE_MAX;
};
// All geometry is sealed before callbacks. One sweep partitions the union of
// physical sections; overlapping sections and aliases never duplicate bytes.
// Unmasked required comparisons outrank exclusions, and differences outrank
// matches. Headers/gaps outside the supplied section union are not fabricated.
// The section bytes a mapping could own. Padding past a section's loaded size and alignment fill before an
// owned start are the file's own: nobody's to map, so they don't count as unmapped.
std::vector<ReportRange> image_coverage_sections(const PeImage& image, std::vector<ReportRange> owned, std::string_view toolchain = {});
ImageCoverageResult image_coverage(std::span<const ReportRange> sections, std::span<const ReportRange> mapped,
                                   std::span<const ImageCoverageSample>, ImageCoverageLimits = {},
                                   const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
