#include "base_relocations.hpp"

#include <algorithm>

namespace diffzilla::detail
{
namespace
{
std::uint32_t word(std::span<const std::byte> bytes, std::size_t at, unsigned width = 4)
{
    std::uint32_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= std::to_integer<std::uint32_t>(bytes[at + i]) << (8 * i);
    return value;
}
} // namespace

bool has_base_relocations(const PeImage& image)
{
    const auto bytes = image.bytes();
    const auto pe = word(bytes, 0x3c);
    const auto stripped = (word(bytes, pe + 22, 2) & 0x0001) != 0;
    return !stripped && image.directory(ImageDirectory::BaseRelocation).size != 0;
}

std::vector<std::uint32_t> highlow_fields(const PeImage& image)
{
    const auto directory = image.directory(ImageDirectory::BaseRelocation);
    const auto bytes = image.read(Rva{directory.rva}, directory.size);
    std::vector<std::uint32_t> out;
    for (std::size_t at = 0; at < bytes.size();) {
        if (bytes.size() - at < 8) throw ValidationError("Truncated PE base relocation block");
        const auto page = word(bytes, at);
        const auto size = word(bytes, at + 4);
        if (page % 4096 || size < 8 || size % 4 || size > bytes.size() - at)
            throw ValidationError("Invalid PE base relocation block");
        for (std::size_t offset = at + 8; offset < at + size; offset += 2) {
            const auto entry = word(bytes, offset, 2);
            if (entry >> 12 == 4) {
                offset += 2;
                if (offset >= at + size) throw ValidationError("Truncated PE HIGHADJ relocation");
            } else if (entry >> 12 == 3) {
                const auto field = std::uint64_t{page} + (entry & 4095);
                if (field + 4 > image.image_size()) throw ValidationError("Invalid or repeated PE HIGHLOW relocation");
                out.push_back(static_cast<std::uint32_t>(field));
            }
        }
        at += size;
    }
    std::ranges::sort(out);
    if (std::ranges::adjacent_find(out) != out.end()) throw ValidationError("Invalid or repeated PE HIGHLOW relocation");
    return out;
}

std::vector<std::uint32_t> recorded_addresses(const PeImage& image)
{
    return has_base_relocations(image) ? highlow_fields(image) : std::vector<std::uint32_t>{};
}
} // namespace diffzilla::detail
