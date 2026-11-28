#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"
#include <memory>
namespace diffzilla
{
enum class PeResourceState { NotPresent, Complete, Malformed, MissingBacking, Limited };
std::string_view pe_resource_state_name(PeResourceState) noexcept;
struct PeResourceLimits {
    std::size_t input_bytes = 128 * 1024 * 1024, retained_bytes = 32 * 1024 * 1024;
    std::size_t sections = 4096, directories = 4096, entries = 65536, data_entries = 65536;
    std::size_t name_units = 4096, depth = 64, work = 4000000, payload_bytes = 128 * 1024 * 1024;
};
void validate_pe_resource_limits(const PeResourceLimits&);
struct PeResourceName {
    bool named = false;
    std::uint32_t id = 0;
    // Exact length-prefixed UTF-16 code units. No NUL scanning or normalization.
    std::u16string text;
    bool operator==(const PeResourceName&) const = default;
};
struct PeResourceEntry {
    std::uint32_t offset = 0, raw_name = 0, raw_target = 0;
    PeResourceName name;
    bool subdirectory = false, duplicate_key = false;
    std::size_t target = 0; // Index in directories() or data_entries().
};
struct PeResourceDirectory {
    std::uint32_t offset = 0, characteristics = 0, timestamp = 0;
    std::uint16_t major = 0, minor = 0, named_count = 0, id_count = 0;
    bool aligned = true, entries_sorted = true;
    std::size_t duplicate_keys = 0;
    std::vector<PeResourceEntry> entries;
};
struct PeResourceData {
    std::uint32_t offset = 0, data_rva = 0, size = 0, codepage = 0, reserved = 0;
    bool aligned = true;
    PeResourceState payload_state = PeResourceState::Complete;
    std::optional<std::uint64_t> initialized_bytes, reserved_bytes, unmapped_bytes;
    std::optional<std::string> payload_sha256;
    std::string problem;
};
struct PeResourceStatistics {
    std::uint64_t directories = 0, entries = 0, data_entries = 0;
    std::uint64_t directory_alias_references = 0, data_alias_references = 0, duplicate_entry_keys = 0;
    std::uint64_t data_entry_payload_bytes = 0, distinct_payload_rva_bytes = 0;
    std::uint64_t initialized_payload_bytes = 0, reserved_payload_bytes = 0, unmapped_payload_bytes = 0;
    std::uint64_t exact_payload_aliases = 0, overlapping_payloads = 0, payload_metadata_overlaps = 0;
    std::uint64_t complete_payloads = 0, unknown_payloads = 0, invalid_payloads = 0, hashed_bytes = 0,
                  payload_work_bytes = 0;
    bool metadata_storage_overlaps = false, alignment_valid = true, entry_order_valid = true;
};
struct PeResourceLayoutData;
class PeResourceLayout
{
  public:
    PeResourceLayout(const PeResourceLayout&) = default;
    PeResourceLayout& operator=(const PeResourceLayout&) = default;
    const std::string& sha256() const noexcept;
    std::uint32_t image_size() const noexcept;
    DataDirectory directory() const noexcept;
    PeResourceState state() const noexcept;
    const std::string& problem() const noexcept;
    std::optional<std::uint32_t> problem_rva() const noexcept;
    std::span<const PeResourceDirectory> directories() const noexcept;
    std::span<const PeResourceData> data_entries() const noexcept;
    const std::optional<PeResourceStatistics>& statistics() const noexcept;
    const PeResourceLimits& limits() const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit PeResourceLayout(std::shared_ptr<const PeResourceLayoutData> data) : data_(std::move(data)) {}
    std::shared_ptr<const PeResourceLayoutData> data_;
    friend PeResourceLayout inspect_pe_resources(const PeImage&, const PeResourceLimits&, const NativeTaskControl*);
};
// Seals needed image evidence, limits and observer before callbacks. No-resource
// inputs need only header/identity fields. Structural refusal is atomic;
// unavailable payloads retain declared geometry but never synthesized bytes.
// No resource API, DLL loading, payload interpretation, mask or mapping edit.
PeResourceLayout inspect_pe_resources(const PeImage&, const PeResourceLimits& = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla
