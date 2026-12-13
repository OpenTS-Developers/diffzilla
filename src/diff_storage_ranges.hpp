#pragma once
#include "diffzilla/diff.hpp"
#include <algorithm>
#include <iterator>

namespace diffzilla::diff::storage_detail
{
// An original function's jump and selector tables, read from its own bytes: its fields hold real addresses, so
// nothing else is needed. No value when the bytes don't account for themselves that way.
std::optional<std::vector<StorageRange>> inline_storage_from_bytes(const SymbolInput&, const NativeTaskControl*);
// How far an original function's switch selector tables are proved to run. Over a window that ends at the next
// symbol, each byte table counts only when every path to its load bounds the index to the table, every byte in it
// selects a slot of its jump table, and every slot is an instruction. `end` is the largest proved end, or 0. The
// notes say what was proved, or why not, for a table whose bytes could run past `trimmed`.
struct SelectorEnd {
    std::uint64_t end = 0;
    std::vector<std::string> notes;
};
SelectorEnd proven_selector_end(const SymbolInput& window, std::uint64_t trimmed, const NativeTaskControl*);
// Keep any recovered inline tables on the target so reports can partition the same bytes they scored.
Result compare_with_target_layout(SymbolInput& target, const SymbolInput& base, CompareOptions, const NativeTaskControl*);
inline auto storage_after(const std::vector<StorageRange>& ranges, std::uint32_t offset)
{
    return std::upper_bound(ranges.begin(), ranges.end(), offset,
                            [](auto at, const auto& range) { return at < range.offset; });
}
inline const StorageRange* storage_at(const std::vector<StorageRange>& ranges, std::uint32_t offset)
{
    const auto next = storage_after(ranges, offset);
    if (next == ranges.begin())
        return nullptr;
    const auto& range = *std::prev(next);
    return std::uint64_t(offset) < std::uint64_t(range.offset) + range.size ? &range : nullptr;
}
inline std::vector<StorageRange> validated_storage_ranges(const SymbolInput& input, const NativeTaskControl* control)
{
    auto ranges = input.storage_ranges;
    std::ranges::sort(ranges, {}, &StorageRange::offset);
    std::uint64_t previous_end = 0;
    for (const auto& range : ranges) {
        detail::task_checkpoint(control);
        if (!range.size || range.offset < previous_end || range.offset > input.size ||
            range.size > input.size - range.offset ||
            (range.kind != StorageRangeKind::Data && range.kind != StorageRangeKind::Padding))
            throw ValidationError("Invalid or overlapping declared diff storage range");
        previous_end = std::uint64_t(range.offset) + range.size;
    }
    if (!ranges.empty())
        for (const auto& field : input.references) {
            detail::task_checkpoint(control);
            if (field.state == ReferenceState::Rejected)
                continue;
            if (field.width != 4 || field.offset > input.size || field.width > input.size - field.offset)
                throw ValidationError("Unsupported or out-of-range diff reference field");
            const auto end = std::uint64_t(field.offset) + field.width;
            if (const auto* range = storage_at(ranges, field.offset)) {
                if (range->kind == StorageRangeKind::Padding || end > std::uint64_t(range->offset) + range->size)
                    throw ValidationError("Diff reference crosses a storage boundary or occupies padding");
            } else if (const auto next = storage_after(ranges, field.offset);
                       next != ranges.end() && end > next->offset)
                throw ValidationError("Diff reference crosses a declared storage boundary");
        }
    return ranges;
}
} // namespace diffzilla::diff::storage_detail
