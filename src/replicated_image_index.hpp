#pragma once
#include "diffzilla/image.hpp"
#include <algorithm>
#include <optional>
namespace diffzilla::diff::review_detail
{
// Geometry from one already parsed, immutable image. Owns every lookup fact;
// it neither reads image bytes nor supplies mapping/policy authority.
// Budget::step/charge must refuse before exceeding the caller's shared limits.
class ReplicatedImageIndex
{
    struct Range {
        std::uint64_t start, end, raw_end;
        std::uint32_t raw_offset, flags;
    };
    std::vector<Range> ranges_;
    std::uint64_t image_size_ = 0, file_size_ = 0;
    template <class Budget> const Range* containing(Rva start, std::uint64_t size, Budget& budget) const
    {
        budget.step();
        if (start.value >= image_size_ || size > image_size_ - start.value)
            return nullptr;
        std::size_t low = 0, high = ranges_.size();
        while (low < high) {
            budget.step();
            const auto middle = low + (high - low) / 2;
            if (ranges_[middle].start <= start.value)
                low = middle + 1;
            else
                high = middle;
        }
        if (!low)
            return nullptr;
        const auto& range = ranges_[low - 1];
        if (start.value >= range.end || size > range.end - start.value)
            return nullptr;
        return &range;
    }

  public:
    template <class Budget>
    ReplicatedImageIndex(const PeImage& image, Budget& budget)
        : image_size_(image.image_size()), file_size_(image.bytes().size())
    {
        const auto capacity = image.sections().size() + 1;
        budget.charge(capacity * 2 * sizeof(Range));
        ranges_.reserve(capacity);
        budget.step();
        ranges_.push_back({0, image.header_size(), image.header_size(), 0, 0});
        for (const auto& section : image.sections()) {
            budget.step();
            const auto extent = std::max(section.raw_size, section.virtual_size);
            if (extent)
                ranges_.push_back({section.rva, std::uint64_t(section.rva) + extent,
                                   std::uint64_t(section.rva) + section.raw_size, section.raw_offset,
                                   section.characteristics});
        }
        std::size_t levels = 0;
        for (auto n = ranges_.size(); n > 1; n >>= 1)
            ++levels;
        budget.step(ranges_.size() * levels);
        std::ranges::sort(ranges_, {}, &Range::start);
    }
    template <class Budget>
    std::optional<std::uint32_t> file_offset(Rva start, std::uint64_t size, Budget& budget) const
    {
        const auto* range = containing(start, size, budget);
        if (!range || start.value >= range->raw_end || size > range->raw_end - start.value)
            return {};
        const auto offset = std::uint64_t(range->raw_offset) + start.value - range->start;
        if (offset > UINT32_MAX || offset > file_size_ || size > file_size_ - offset)
            return {};
        return static_cast<std::uint32_t>(offset);
    }
    template <class Budget> bool zero_fill(Rva start, std::uint64_t size, Budget& budget) const
    {
        const auto* range = containing(start, size, budget);
        return range && start.value >= range->raw_end;
    }
    template <class Budget> bool executable(Rva start, std::uint64_t size, Budget& budget) const
    {
        const auto* range = containing(start, size, budget);
        return range && (range->flags & 0x20000020u) != 0;
    }
    struct FileBytes {
        std::uint32_t offset = 0, size = 0;
    };
    // A span inside one mapped range: the file bytes under its start, none when it lies wholly in virtual zero-fill.
    template <class Budget> std::optional<FileBytes> mapped(Rva start, std::uint64_t size, Budget& budget) const
    {
        const auto* range = containing(start, size, budget);
        if (!range)
            return {};
        if (start.value >= range->raw_end)
            return FileBytes{};
        const auto length = std::min<std::uint64_t>(size, range->raw_end - start.value);
        const auto offset = std::uint64_t(range->raw_offset) + start.value - range->start;
        if (offset > UINT32_MAX || offset > file_size_ || length > file_size_ - offset)
            return {};
        return FileBytes{static_cast<std::uint32_t>(offset), static_cast<std::uint32_t>(length)};
    }
};
// A BSS span's loaded bytes are zero: virtual zero-fill, or file bytes that are all zero, as where a linker pads the
// raw data of the section that BSS follows to the file alignment.
template <class Budget>
bool loads_zero(const ReplicatedImageIndex& index, const PeImage& image, Rva start, std::uint64_t size, Budget& budget)
{
    const auto file = index.mapped(start, size, budget);
    if (!file)
        return false;
    budget.step(file->size);
    const auto bytes = image.bytes().subspan(file->offset, file->size);
    return std::ranges::all_of(bytes, [](std::byte b) { return b == std::byte{}; });
}
} // namespace diffzilla::diff::review_detail
