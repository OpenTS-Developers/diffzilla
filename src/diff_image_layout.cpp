#include "diff_image_layout.hpp"
#include "compiler_fill.hpp"
#include "x86_decoder.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <unordered_map>

namespace diffzilla::diff {
namespace {
const ImageSection* section_of(const PeImage& image, std::uint32_t rva)
{
    for (const auto& section : image.sections())
        if (rva >= section.rva && rva - section.rva < std::max(section.virtual_size, section.raw_size)) return &section;
    return nullptr;
}
// The byte at an address. Past the section's file data it reads as zero, as it does when loaded.
std::byte byte_at(const PeImage& image, const ImageSection& section, std::uint32_t rva)
{
    const auto offset = std::uint64_t(rva - section.rva);
    if (offset >= section.raw_size || section.raw_offset + offset >= image.bytes().size()) return std::byte{0};
    return image.bytes()[static_cast<std::size_t>(section.raw_offset + offset)];
}
// `ret 0x10` and `jmp rel32` end in a byte that looks like fill. Walking from the top shows whether the
// last byte is part of a real instruction. A walk that runs past the end was never in step, and proves nothing.
bool ends_in_an_instruction(const PeImage& image, const ImageSection& section, std::uint32_t rva, std::uint32_t size)
{
    const auto offset = std::uint64_t(rva - section.rva);
    if (offset + size > section.raw_size || section.raw_offset + offset + size > image.bytes().size()) return false;
    const auto* bytes = image.bytes().data() + static_cast<std::size_t>(section.raw_offset + offset);
    auto decoder = detail::code_decoder();
    for (std::uint32_t at = 0; at < size;) {
        ZydisDecodedInstruction instruction;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, bytes + at, size - at, &instruction))) return false;
        if (at + instruction.length == size)
            return !std::all_of(bytes + at, bytes + size, detail::fill_byte);
        at += instruction.length;
    }
    return false;
}
} // namespace

std::string_view layout_fit_name(LayoutFit fit) noexcept
{
    switch (fit) {
    case LayoutFit::Fits: return "fits";
    case LayoutFit::Overlap: return "overlap";
    case LayoutFit::Hole: return "hole";
    case LayoutFit::NotProved: break;
    }
    return "not-proved";
}

std::vector<LayoutOutcome> image_layout_check(const PeImage& image, std::span<const LayoutRow> rows, std::span<const LayoutStart> starts,
                                              const std::function<bool(const LayoutStart&)>& interior, std::string_view toolchain)
{
    std::unordered_map<std::string_view, const LayoutRow*> by_symbol, owned_by_symbol;
    // A checked row comes before a link row with the same symbol.
    for (const bool neighbour_only : {false, true})
        for (const auto& row : rows)
            if (!row.symbol_id.empty() && row.neighbour_only == neighbour_only) {
                by_symbol.try_emplace(row.symbol_id, &row);
                if (row.owned_name) owned_by_symbol.try_emplace(row.symbol_id, &row);
            }
    std::vector<LayoutOutcome> out(rows.size());
    for (std::size_t index = 0; index < rows.size(); ++index) {
        const auto& row = rows[index];
        auto& result = out[index];
        if (row.neighbour_only) continue;
        const auto* section = section_of(image, row.rva);
        if (!section || !row.size) continue;
        // A rebuilt object that states a data size is more exact than a mapped extent, which may run on into fill.
        const auto size = !row.code && row.stated && row.base_size ? row.base_size : row.size;
        const auto end = std::uint64_t(row.rva) + size;
        const auto section_end = std::uint64_t(section->rva) + std::max(section->virtual_size, section->raw_size);
        // A guessed size always reaches what comes next, so only a known one can run into anything or leave a hole.
        const bool known = row.confirmed || (row.stated && (!row.code || row.size == row.base_size));
        auto next = std::ranges::upper_bound(starts, row.rva, {}, &LayoutStart::rva);
        while (next != starts.end() && next->rva < end && interior(*next)) ++next;
        if (next != starts.end() && next->rva < end) {
            if (known) {
                result.fit = LayoutFit::Overlap;
                result.amount = static_cast<std::uint32_t>(end - next->rva);
                result.next_rva = next->rva;
                result.next_name = next->name;
            }
            continue;
        }
        const bool to_section_end = next == starts.end() || next->rva >= section_end;
        const auto boundary = to_section_end ? section_end : std::uint64_t(next->rva);
        if (end > boundary) continue;
        const auto gap = static_cast<std::uint32_t>(boundary - end);
        if (!to_section_end) {
            result.next_rva = next->rva;
            result.next_name = next->name;
        }
        bool all_fill = true;
        if (!row.bss)
            for (std::uint32_t n = 0; n < gap && all_fill; ++n) {
                const auto value = byte_at(image, *section, static_cast<std::uint32_t>(end) + n);
                all_fill = row.code ? detail::fill_byte(value) : value == std::byte{0};
            }
        if (!all_fill && row.code && gap <= 32) {
            std::vector<std::byte> bytes(gap);
            for (std::uint32_t n = 0; n < gap; ++n) bytes[n] = byte_at(image, *section, static_cast<std::uint32_t>(end) + n);
            all_fill = detail::compiler_fill(bytes, end, toolchain_profile(toolchain), true);
        }
        // Owned names retain the neighbour rows available before unowned comparisons were added.
        const auto& neighbours = row.owned_name ? owned_by_symbol : by_symbol;
        const LayoutRow* following = nullptr;
        if (!to_section_end)
            if (const auto found = neighbours.find(next->id); found != neighbours.end()) following = found->second;
        bool fits = false;
        if (following && following->section && row.section && following->input == row.input && following->section == row.section) {
            // In one rebuilt section, the compiler's own gap between these two is the layout.
            const auto expected = std::int64_t(following->value) - (std::int64_t(row.value) + size);
            fits = expected == std::int64_t(gap);
            if (!fits && known && std::int64_t(gap) > expected && expected >= 0 && row.size == row.base_size) {
                result.fit = LayoutFit::Hole;
                result.amount = gap;
                result.expected_gap = static_cast<std::uint32_t>(expected);
                continue;
            }
        } else if (to_section_end) {
            // Nothing follows in this section, so nothing sets where it should end.
            fits = true;
        } else {
            // Section alignment only applies between contributions, and it's the next one's that places it.
            const auto alignment = following && following->alignment ? following->alignment : row.alignment;
            if (!alignment || !*alignment) continue;
            result.alignment = alignment;
            if (known && gap >= *alignment) {
                result.fit = LayoutFit::Hole;
                result.amount = gap;
                continue;
            }
            fits = boundary % *alignment == 0 && gap < *alignment;
        }
        if (!fits || !all_fill) continue;
        result.fit = LayoutFit::Fits;
        result.fill = gap;
        if (row.bss)
            result.settles = row.stated;
        else if (row.code) {
            // Any size down to the last real byte fits, so that byte and the other side's size have to agree.
            const auto last = byte_at(image, *section, static_cast<std::uint32_t>(end - 1));
            result.settles = row.size == row.base_size &&
                             (!detail::fill_byte(last) || ends_in_an_instruction(image, *section, row.rva, size));
        } else
            result.settles = row.stated;
    }
    return out;
}
} // namespace diffzilla::diff
