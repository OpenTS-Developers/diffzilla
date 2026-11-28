#pragma once
#include "diffzilla/diff.hpp"

namespace diffzilla::diff
{
enum class ArchiveMemberKind { CoffObject, ShortImport, LinkerIndex, LongNames, Unsupported };
struct ShortImport {
    std::string symbol, dll, import_name;
    std::uint16_t machine = 0, ordinal_or_hint = 0;
    std::uint8_t type = 0, name_type = 0;
    bool by_ordinal() const noexcept { return name_type == 0; }
};
struct ArchiveMember {
    std::string name, identity, sha256;
    std::uint64_t header_offset = 0, data_offset = 0, size = 0;
    ArchiveMemberKind kind = ArchiveMemberKind::Unsupported;
    std::optional<ShortImport> import;
};
struct ArchiveLimits {
    std::size_t input_bytes = 256 * 1024 * 1024, retained_bytes = 512 * 1024 * 1024;
    std::size_t members = 100000, name_bytes = 1024 * 1024;
};
struct ArchivePage {
    std::string archive_sha256;
    std::vector<std::size_t> members;
    std::size_t total = 0, offset = 0;
};
struct ArchiveData;
class Archive
{
  public:
    Archive(const Archive&) = default;
    Archive& operator=(const Archive&) = default;
    std::span<const ArchiveMember> members() const noexcept;
    const std::string& sha256() const noexcept;
    std::size_t retained_bytes() const noexcept;
    // An index selects the captured member, never a filename on disk. Names
    // can repeat and can contain paths. No member is extracted or executed.
    // The returned span borrows this retained archive.
    std::span<const std::byte> bytes(std::size_t index) const;
    Object object(std::size_t index, Limits = {}, const NativeTaskControl* = nullptr) const;
    // Exact case-sensitive name (optionally name:NAME), or id:IDENTITY from
    // this captured archive. Duplicate names require an identity. No path IO.
    std::size_t select(std::string_view selector, const NativeTaskControl* = nullptr) const;
    // Raw case-sensitive substring filter. Candidates are not parsed objects.
    // Pages own their indexes; retain this archive to inspect their contents.
    ArchivePage catalog(std::string_view query = {}, std::size_t offset = 0, std::size_t limit = 256,
                        bool include_non_objects = false, const NativeTaskControl* = nullptr) const;

  private:
    explicit Archive(std::shared_ptr<const ArchiveData> data) : data_(std::move(data)) {}
    std::shared_ptr<const ArchiveData> data_;
    friend Archive parse_archive(std::span<const std::byte>, ArchiveLimits, const NativeTaskControl*);
};
// Ordinary COFF/ar archives only. Thin archives never follow external files.
// Linker indexes are captured as opaque metadata, not trusted symbol indexes.
Archive parse_archive(std::span<const std::byte>, ArchiveLimits = {}, const NativeTaskControl* = nullptr);
Archive load_archive(const std::filesystem::path&, ArchiveLimits = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
