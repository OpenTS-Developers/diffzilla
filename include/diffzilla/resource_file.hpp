#pragma once
#include "diffzilla/pe_resources.hpp"
namespace diffzilla
{
struct ResourceFileLimits {
    std::size_t input_bytes = 128 * 1024 * 1024, retained_bytes = 256 * 1024 * 1024;
    std::size_t records = 65536, name_units = 4096, work = 4000000;
};
void validate_resource_file_limits(const ResourceFileLimits&);
struct ResourceFileRecord {
    std::uint32_t offset = 0, header_size = 0, payload_offset = 0, size = 0;
    PeResourceName type, name;
    std::uint32_t data_version = 0, version = 0, characteristics = 0;
    std::uint16_t memory_flags = 0, language = 0;
    std::uint32_t header_extension_offset = 0, header_extension_size = 0;
    bool name_padding_zero = true, data_padding_zero = true, duplicate_key = false;
    // Same framed type/name/language identity as the PE resource comparison.
    std::string key, payload_sha256;
};
struct ResourceFileStatistics {
    std::uint64_t records = 0, payload_bytes = 0, header_bytes = 32;
    std::uint64_t alignment_padding_bytes = 0, nonzero_padding_bytes = 0, header_extension_bytes = 0;
    std::uint64_t duplicate_keys = 0, duplicate_records = 0;
};
struct ResourceFileData;
class ResourceFile
{
  public:
    ResourceFile(const ResourceFile&) = default;
    ResourceFile& operator=(const ResourceFile&) = default;
    const std::string& sha256() const noexcept;
    std::span<const std::byte> raw_bytes() const noexcept;
    std::span<const ResourceFileRecord> records() const noexcept;
    const ResourceFileStatistics& statistics() const noexcept;
    std::span<const std::byte> payload(std::size_t record) const;
    std::span<const std::byte> header_extension(std::size_t record) const;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit ResourceFile(std::shared_ptr<const ResourceFileData> data) : data_(std::move(data)) {}
    std::shared_ptr<const ResourceFileData> data_;
    friend ResourceFile parse_resource_file(std::span<const std::byte>, const ResourceFileLimits&,
                                            const NativeTaskControl*);
};
// Ordinary Win32 RES files with their canonical 32-byte format marker. Preserves
// physical record order, raw bytes, names, flags and unknown header extensions.
// No name folding, padding removal, duplicate selection, payload execution or IO.
// Input, limits and observer are sealed before callbacks. Malformed/limited
// parsing publishes no partial file; allocation/cancellation/observer errors propagate.
ResourceFile parse_resource_file(std::span<const std::byte>, const ResourceFileLimits& = {},
                                 const NativeTaskControl* = nullptr);
ResourceFile load_resource_file(const std::filesystem::path&, const ResourceFileLimits& = {},
                                const NativeTaskControl* = nullptr);
} // namespace diffzilla
