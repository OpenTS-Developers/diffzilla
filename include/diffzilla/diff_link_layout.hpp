#pragma once
#include <cstdint>
#include "diffzilla/diff.hpp"
namespace diffzilla::diff
{
// Observed PE coordinates and declared extents, never COFF section offsets.
// Location/extent availability is independent from payload and score availability.
struct LinkedLayoutLocation {
    std::optional<std::uint32_t> rva;
    std::optional<std::uint64_t> size;
    ExtentSource extent_source = ExtentSource::Unknown;
};
struct LinkedLayoutSample {
    LinkedLayoutLocation target, base;
    // The caller establishes correspondence. This kernel does not pair names,
    // resolve link selection or promote an ambiguous/colliding mapping pair.
    bool paired = false;
};
struct LinkedLayoutRow {
    LinkedLayoutSample observed;
    std::optional<std::int64_t> rva_delta, declared_size_delta;
    // Only established extents can establish equal/unequal sizes.
    std::optional<bool> size_equal;
    // Dense zero-based start groups within this report's paired inventory.
    std::optional<std::size_t> target_start_group, base_start_group;
    // Inverted means at least one other paired definition has strictly reversed
    // relative RVA starts. One-side ties are separate; aliases are not merged.
    std::optional<bool> order_inverted, start_ties_changed;
};
// One row per linked symbol and a sort of them: all grow with the project, so by default only memory bounds them.
struct LinkedLayoutLimits {
    std::size_t samples = SIZE_MAX;
    std::size_t retained_bytes = SIZE_MAX;
    std::size_t work = SIZE_MAX;
};
struct LinkedLayoutReport {
    std::vector<LinkedLayoutRow> rows; // Input order, including unavailable rows.
    std::size_t compared_order_rows = 0, inverted_rows = 0, ties_changed_rows = 0;
};
// Seals numeric samples and observer/stop state before progress callbacks.
// Deltas are base minus target. Ordering covers only known paired starts in this
// inventory, not full-program order, RC order or linker input order. No scores,
// inferred extents, input IO, mapping edits or byte equivalence are supplied.
LinkedLayoutReport compare_linked_layout(std::span<const LinkedLayoutSample>, LinkedLayoutLimits = {},
                                         const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
