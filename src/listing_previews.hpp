#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <string>
#include <vector>
namespace diffzilla
{
struct NativeTaskControl;
// What the file's own tables say a stretch of bytes is, read from the bytes.
struct ListingPreview {
    std::uint64_t start = 0, end = 0;
    std::string text;
    // Long payloads read as ordinary rows, with the text on the first.
    bool chunked = false;
    // The address this slot holds. The listing names it when it shows the row, so a rename reads at once.
    std::optional<std::uint32_t> pointer;
};
// A section holding the CRT's C or C++ initializer pointers, or a marker around them.
bool crt_initializer_section(std::string_view name) noexcept;
// Sorted, with no overlaps: the PE headers, import, resource and base relocation tables, then the
// CRT initializer tables in the given sections. Merging leaves those inside another section, so only
// the mapping's section names can find them. Everything else reads the image only.
std::vector<ListingPreview> image_previews(const PeImage&, const NativeTaskControl* = nullptr, std::span<const LogicalSection> crt_sections = {});
// The text in these bytes, quoted, when that's all they are. Empty when they aren't text.
std::string text_preview(std::span<const std::byte>);
} // namespace diffzilla
