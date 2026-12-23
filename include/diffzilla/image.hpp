#pragma once

#include "diffzilla/model.hpp"

#include <filesystem>

namespace diffzilla {

// Sizes as the Windows loader uses them, which for Watcom's linker differ from the header fields: a VirtualSize of 0
// is read as SizeOfRawData, and an uninitialized section with a size but no PointerToRawData stores no bytes.
struct ImageSection {
    std::string name;
    std::uint32_t rva = 0;
    std::uint32_t virtual_size = 0;
    std::uint32_t raw_offset = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t characteristics = 0;
};

// The bytes loading maps for this section. Raw bytes past the virtual size only pad the file to its alignment.
constexpr std::uint32_t loaded_section_size(const ImageSection& section) noexcept
{
    return section.virtual_size;
}

struct DataDirectory {
    std::uint32_t rva = 0;
    std::uint32_t size = 0;
    bool operator==(const DataDirectory&) const = default;
};

struct ImageRange {
    Rva start;
    std::uint64_t end = 0;
    bool operator==(const ImageRange&) const = default;
};

struct ImportEntry {
    std::string library;
    std::string name;
    std::optional<std::uint16_t> ordinal;
    std::uint16_t hint = 0;
    Rva slot;
};

enum class ImageDirectory : unsigned { Export = 0, Import = 1, BaseRelocation = 5, ImportAddressTable = 12 };

class PeImage {
public:
    PeImage(const PeImage&) = default;
    PeImage(PeImage&&) noexcept = default;
    PeImage& operator=(PeImage other) noexcept;

    std::span<const std::byte> bytes() const noexcept { return bytes_; }
    const std::string& sha256() const noexcept { return sha256_; }
    std::uint32_t image_base() const noexcept { return image_base_; }
    std::uint32_t image_size() const noexcept { return image_size_; }
    std::uint32_t header_size() const noexcept { return header_size_; }
    Rva entry_point() const noexcept { return entry_point_; }
    std::span<const ImageSection> sections() const noexcept { return sections_; }
    // Declared location only; an absent or undeclared directory is {0, 0}.
    DataDirectory directory(ImageDirectory index) const noexcept;

    std::vector<std::byte> read(Rva start, std::uint64_t size) const;
    // A range must fit entirely within one file-backed header or section mapping.
    std::optional<std::uint32_t> file_offset(Rva start, std::uint64_t size = 1) const;

private:
    PeImage() = default;
    friend PeImage parse_pe(std::vector<std::byte> bytes);

    std::vector<std::byte> bytes_;
    std::string sha256_;
    std::uint32_t image_base_ = 0;
    std::uint32_t image_size_ = 0;
    std::uint32_t header_size_ = 0;
    Rva entry_point_;
    std::vector<DataDirectory> directories_;
    std::vector<ImageSection> sections_;
};

PeImage parse_pe(std::vector<std::byte> bytes);
PeImage load_pe(const std::filesystem::path& path);
// Mapping view: distinct physical slots with known, nonconflicting identities.
// Structured observations and shared-capture overloads are in pe_imports.hpp.
std::vector<ImportEntry> read_imports(const PeImage& image);
// The declared import address table, or the extent of the loader's own thunk arrays.
std::optional<ImageRange> import_address_table(const PeImage& image);
std::string sha256(std::span<const std::byte> bytes);
std::string sha256(std::string_view text);
std::vector<std::byte> read_binary(const std::filesystem::path& path);

// Unowned bytes before an owned, 16-aligned start: too few to fill a step, and all fill or reserved.
bool image_alignment_fill(const PeImage& image, std::uint64_t start, std::uint64_t end, std::string_view toolchain = {});

// Where loading takes the bytes of [begin, end) from, by the section header. A section's first SizeOfRawData bytes
// come from the file; the rest of its loaded size is zero-filled, which is where MSVC puts .bss merged into .data.
// Stored bytes are not proof of initialized data: SizeOfRawData is rounded up to the file alignment, so the first
// uninitialized variables can sit in stored zeros.
enum class SectionFill {
    Stored,     // wholly inside the section's stored bytes
    ZeroFilled, // wholly past them: uninitialized in the original
    Both,       // starts in the stored bytes and ends past them
    Outside,    // not inside one loaded section
};
SectionFill section_fill(const PeImage& image, std::uint64_t begin, std::uint64_t end);

} // namespace diffzilla
