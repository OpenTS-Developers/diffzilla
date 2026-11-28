#pragma once
#include "diffzilla/project_read.hpp"
#include "indexed_record_table.hpp"
#include "project_read_access.hpp"

#include <tuple>

#include <optional>
#include <vector>

namespace diffzilla::detail {

// Rows erased from one revision's family and inserted into the next, by
// position, when every common row keeps its relative order.
struct RowEdits {
    std::vector<std::size_t> erased;   // positions in the earlier rows
    std::vector<std::size_t> inserted; // positions in the later rows
    bool empty() const noexcept { return erased.empty() && inserted.empty(); }
    // Later position of each earlier row, or no_row when it was erased.
    static constexpr std::size_t no_row = static_cast<std::size_t>(-1);
    std::vector<std::size_t> remap(std::size_t before_size) const
    {
        std::vector<std::size_t> result(before_size, no_row);
        std::size_t e = 0, i = 0, next = 0;
        for (std::size_t old = 0; old < before_size; ++old) {
            if (e < erased.size() && erased[e] == old) { ++e; continue; }
            while (i < inserted.size() && inserted[i] == next) { ++i; ++next; }
            result[old] = next++;
        }
        return result;
    }
};

// One merge walk over both families. Common rows must satisfy same(before,
// after). Fails on reordering, on more than limit edits, or when a mismatch
// needs an identity lookup in a family without a stable-ID index.
template<class T, class Same>
std::optional<RowEdits> row_edits(const ProjectRecords<T>& before, const ProjectRecords<T>& after, Same same,
                                  std::size_t limit)
{
    RowEdits edits;
    const auto within = [&] { return edits.erased.size() + edits.inserted.size() <= limit; };
    const auto n = before.size(), m = after.size();
    if ((n > m ? n - m : m - n) > limit) return std::nullopt;
    auto a = before.begin();
    auto b = after.begin();
    std::size_t i = 0, j = 0;
    while (i < n && j < m) {
        const auto& x = *a;
        const auto& y = *b;
        if (x.id == y.id) {
            if (!same(x, y)) return std::nullopt;
            ++a; ++b; ++i; ++j;
            continue;
        }
        if (!after.has_id_index()) return std::nullopt;
        if (!after.find_id(x.id)) { edits.erased.push_back(i); ++a; ++i; }
        else {
            // x survives later, so y must be new; otherwise rows moved.
            if (!before.has_id_index() || before.find_id(y.id)) return std::nullopt;
            edits.inserted.push_back(j); ++b; ++j;
        }
        if (!within()) return std::nullopt;
    }
    for (; i < n; ++i) edits.erased.push_back(i);
    for (; j < m; ++j) edits.inserted.push_back(j);
    if (!within()) return std::nullopt;
    return edits;
}

// Rows at equal positions of two equal-length versions of a family whose
// storage differs, via native tables' shared subtrees when both are tables.
// Falls back to pairing every row; visit(position, before, after).
template<class T, class Visit>
void zip_changed_rows(const ProjectRecords<T>& before, const ProjectRecords<T>& after, Visit visit)
{
    const auto* a = ProjectReadAccess::indexed_storage(before);
    const auto* b = ProjectReadAccess::indexed_storage(after);
    if (a && b) {
        std::vector<std::tuple<std::size_t, const T*, const T*>> pairs;
        if (RecordTableAccess::zip_changed(a->records(), b->records(),
                [&](std::size_t position, const T& x, const T& y) { pairs.emplace_back(position, &x, &y); })) {
            for (const auto& [position, x, y] : pairs) visit(position, *x, *y);
            return;
        }
    }
    auto x = before.begin();
    std::size_t position = 0;
    for (const auto& y : after) {
        const auto& previous = *x++;
        if (&previous != &y) visit(position, previous, y);
        ++position;
    }
}

} // namespace diffzilla::detail
