#pragma once
#include "diffzilla/resource_output.hpp"
#include <array>
namespace diffzilla
{
struct ResourceHeaderDefaults {
    std::uint32_t data_version = 0, version = 0, characteristics = 0;
    std::uint16_t memory_flags = 0;
    bool operator==(const ResourceHeaderDefaults&) const = default;
};
// Directory-relative entry offsets, in type/name/language route order.
using ResourceRoute = std::array<std::uint32_t, 3>;
enum class ResourceExtractionOrder { LookupTree, DeclaredRva, Explicit };
struct ResourceHeaderOverride {
    ResourceRoute route{};
    ResourceHeaderDefaults headers;
};
struct ResourceExtractionSelection {
    ResourceExtractionOrder order = ResourceExtractionOrder::LookupTree;
    std::vector<ResourceRoute> paths; // Only for Explicit; an empty selection is allowed.
    std::string image_sha256{};       // Required for Explicit or overrides; optional otherwise.
    // Exact selected routes only. Overrides require the source image pin even
    // with automatic order; duplicate or unselected routes refuse extraction.
    std::vector<ResourceHeaderOverride> header_overrides{};
};
struct ResourceExtractionLimits {
    std::size_t image_bytes = 128 * 1024 * 1024, payload_bytes = 128 * 1024 * 1024;
    std::size_t working_bytes = 256 * 1024 * 1024;
    std::size_t records = 65536, name_units = 4096, sections = 4096, work = 8000000;
};
struct ResourceExtractionSource {
    ResourceRoute route{};
    std::size_t data_index = 0;
    std::uint32_t rva = 0, size = 0, codepage = 0, reserved = 0;
    bool ambiguous_path = false;
    bool header_override = false;
    std::string key, payload_sha256;
};
struct ResourceExtractionData;
class ResourceExtraction
{
  public:
    ResourceExtraction(const ResourceExtraction&) = default;
    ResourceExtraction& operator=(const ResourceExtraction&) = default;
    const PeResourceLayout& source_layout() const noexcept;
    const ResourceHeaderDefaults& header_defaults() const noexcept;
    ResourceExtractionOrder order() const noexcept;
    std::span<const ResourceOutputRecord> records() const noexcept;
    std::span<const ResourceExtractionSource> sources() const noexcept;
    bool has_empty_or_tied_starts() const noexcept;
    // Conservative capture peak, including held layout metadata; excludes the
    // caller's executable storage and opaque observer allocations.
    std::size_t retained_bytes() const noexcept;

  private:
    explicit ResourceExtraction(std::shared_ptr<const ResourceExtractionData> data) : data_(std::move(data)) {}
    std::shared_ptr<const ResourceExtractionData> data_;
    friend ResourceExtraction extract_pe_resources(const PeImage&, const PeResourceLayout&,
                                                   const ResourceHeaderDefaults&, const ResourceExtractionSelection&,
                                                   const ResourceExtractionLimits&, const NativeTaskControl*);
};
void validate_resource_extraction_limits(const ResourceExtractionLimits&);
// Extract fully backed, RES-representable type/name/language payload paths.
// Defaults and order are explicit authored choices, never recovered RC intent.
// Automatic orders refuse ambiguous paths; Explicit selects exact route offsets
// and retains ambiguity in provenance. A route may be selected only once.
// Immutable graph metadata and PE-only fields remain available in the result.
// All selected bytes are owned before progress callbacks; no whole-image copy,
// artifact IO, zero synthesis, mapping edit or original-order/link proof.
ResourceExtraction extract_pe_resources(const PeImage&, const PeResourceLayout&, const ResourceHeaderDefaults&,
                                        const ResourceExtractionSelection&, const ResourceExtractionLimits& = {},
                                        const NativeTaskControl* = nullptr);
} // namespace diffzilla
