#pragma once
#include <cstdint>
#include "diffzilla/image.hpp"
#include "diffzilla/diff_masks.hpp"
#include "diffzilla/diff_mask_rules.hpp"
#include <memory>
#include <optional>
#include <span>
namespace diffzilla::diff
{
// The images and what is kept of them grow with the project, so by default only memory bounds them.
// A PE image has at most 65535 sections; the section limit guards against a damaged header.
struct LinkedLimits {
    std::size_t input_bytes = SIZE_MAX;
    std::size_t retained_bytes = SIZE_MAX;
    std::size_t metadata_bytes = SIZE_MAX;
    std::size_t sections = 4096, mask_work = 2000000;
};
void validate_linked_limits(const LinkedLimits&);
// A location is the independently observed symbol start, never a COFF section
// offset. Applied here means a known anchor; actual initialized file backing
// and the requested range are checked by compare_linked_images.
struct LinkedSymbolMaskLocation {
    StableId id;
    DiffMaskSide side = DiffMaskSide::Target;
    MaskResolutionState state = MaskResolutionState::MissingAnchor;
    std::optional<std::uint32_t> rva;
    std::optional<std::uint64_t> extent;
};
struct LinkedSymbolMasksData;
class LinkedSymbolMasks
{
  public:
    LinkedSymbolMasks(const LinkedSymbolMasks&) = default;
    LinkedSymbolMasks& operator=(const LinkedSymbolMasks&) = default;
    const std::string& target_sha256() const noexcept;
    const std::string& base_sha256() const noexcept;
    const std::string& source_identity() const noexcept;
    std::span<const DiffMask> decisions() const noexcept;
    const DiffMask* decision(std::string_view) const noexcept;
    const LinkedSymbolMaskLocation* location(std::string_view, DiffMaskSide) const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit LinkedSymbolMasks(std::shared_ptr<const LinkedSymbolMasksData> data) : data_(std::move(data)) {}
    std::shared_ptr<const LinkedSymbolMasksData> data_;
    friend LinkedSymbolMasks capture_linked_symbol_masks(const PeImage&, const PeImage&, std::span<const DiffMask>,
                                                         std::span<const LinkedSymbolMaskLocation>, std::string_view,
                                                         const DiffMaskPolicy&, std::size_t, const NativeTaskControl*);
};
// Seals observations before callbacks. Does not validate mapping or linker
// intent, execute builds, change bytes, or turn a mask into source proof.
LinkedSymbolMasks capture_linked_symbol_masks(const PeImage&, const PeImage&, std::span<const DiffMask>,
                                              std::span<const LinkedSymbolMaskLocation>,
                                              std::string_view source_identity, const DiffMaskPolicy& = {},
                                              std::size_t retained_limit = 64 * 1024 * 1024,
                                              const NativeTaskControl* = nullptr);
struct LinkedOptions {
    LinkedLimits limits;
    std::size_t row_limit = 4096;
    DiffMaskPolicy mask_policy;
    DiffMaskRules rules;
    std::optional<bool> masks_enabled;
    std::vector<DiffMask> masks;
    std::optional<LinkedSymbolMasks> symbol_masks;
};
enum class LinkedChange { Bytes, TargetOnly, BaseOnly, Layout };
std::string_view linked_change_name(LinkedChange) noexcept;
struct LinkedDifference {
    std::uint64_t offset = 0, size = 0;
    LinkedChange change = LinkedChange::Bytes;
    bool operator==(const LinkedDifference&) const = default;
};
struct LinkedMeasure {
    std::uint64_t total_bytes = 0, compared_bytes = 0, equal_bytes = 0, different_bytes = 0;
    std::uint64_t target_only_bytes = 0, base_only_bytes = 0, excluded_bytes = 0;
    // Representation geometry, never initialized-byte matching credit.
    std::uint64_t reserved_equal_bytes = 0, layout_different_bytes = 0;
    bool geometry_equal = true;
    std::optional<bool> identical;
    std::optional<double> percent;
    std::optional<std::uint64_t> first_difference;
    std::uint64_t difference_ranges = 0;
    std::vector<LinkedDifference> ranges;
};
enum class PeRuleState { Disabled, NotPresent, Applied, Malformed, MissingBacking, Conflict, ConfirmationRequired };
std::string_view pe_rule_state_name(PeRuleState) noexcept;
struct PeRuleFinding {
    DiffMaskRule rule = DiffMaskRule::CoffTimestamp;
    PeRuleState state = PeRuleState::Disabled;
    std::uint64_t detected_bytes = 0, applied_bytes = 0, records = 0;
    std::string diagnostic;
    // Proposed ranges. Applied only when state is Applied; never clipped.
    std::vector<MaskSpan> file_spans;
};
struct LinkedMaskCoverage {
    std::vector<MaskSpan> file_spans;
    std::vector<MaskFinding> findings;
    std::uint64_t masked_bytes = 0;
    std::array<std::uint64_t, 6> bytes_by_kind{}; // Listed masks only; kinds may overlap.
    std::array<PeRuleFinding, diff_mask_rule_count> rules;
};
enum class LinkedHeaderRecord { Other, Relocation, Overlay };
struct LinkedHeaderDifference {
    std::string field;
    std::size_t width = 0;
    std::optional<std::uint64_t> target, base, target_offset, base_offset;
    LinkedHeaderRecord record = LinkedHeaderRecord::Other;
};
// Independent per-side section scopes. Names/order do not pair sections:
// each measure compares this section's max(raw, virtual) span at the same RVA
// against the other complete image projection. Rows overlap across sides and
// are not additive. Reserved geometry never earns initialized-byte credit.
struct LinkedSectionLayout {
    DiffMaskSide side = DiffMaskSide::Target;
    std::size_t section_index = 0;
    ImageSection section;
    LinkedMeasure raw_same_rva;
};
// Lossless ASCII presentation for the PE reader's at-most-eight name bytes.
std::string escaped_section_name(std::string_view);
struct LinkedImageReport {
    std::string target_sha256, base_sha256;
    std::uint64_t target_file_size = 0, base_file_size = 0;
    std::uint32_t target_image_size = 0, base_image_size = 0;
    LinkedMeasure raw_file, raw_image, masked_file;
    LinkedMaskCoverage target_masks, base_masks;
    bool masks_enabled = true;
    std::optional<std::string> symbol_mask_source_identity;
    DiffMaskPolicy configured_mask_policy;
    DiffMaskRules configured_rules;
    std::vector<DiffMask> decisions;
    std::uint64_t header_fields = 0, header_differences = 0;
    std::vector<LinkedHeaderDifference> headers;
    // Decoded Rich, DOS stub, debug, base relocation and overlay records,
    // paired by field name. A record without a file offset is absent there.
    std::uint64_t record_fields = 0, record_differences = 0;
    std::vector<LinkedHeaderDifference> records;
    std::size_t target_section_count = 0, base_section_count = 0;
    // Presentation capped by row_limit; index order, target then base per index.
    // Per-section measures retain counts and first divergence, not detail ranges.
    std::vector<LinkedSectionLayout> section_layout;
    std::size_t row_limit = 0;
};
// Owns copies before progress callbacks. Raw image means the existing PE
// reader's file-backed RVA projection plus reserved geometry, not runtime
// loader equivalence. No MAP/object inference, build execution or byte edits.
struct LinkedHeaderComparison {
    std::uint64_t fields = 0, differences = 0;
    std::vector<LinkedHeaderDifference> rows; // At most the row limit.
};
// The DOS, COFF, optional and section header fields of two files the image reader may refuse, each
// read at its fixed offset. Nothing when either file is too short for the headers it names.
std::optional<LinkedHeaderComparison> compare_raw_headers(std::span<const std::byte> target, std::span<const std::byte> base,
                                                          std::size_t row_limit);
LinkedImageReport compare_linked_images(const PeImage&, const PeImage&, const LinkedOptions& = {},
                                        const NativeTaskControl* = nullptr);
PeImage load_linked_image(const std::filesystem::path&, const LinkedLimits& = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
