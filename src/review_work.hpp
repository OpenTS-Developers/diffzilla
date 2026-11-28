#pragma once
#include "diffzilla/project_read.hpp"
#include <algorithm>
#include <cstddef>

namespace diffzilla::detail
{
// One review reads the project's rows a few times over, so the work it may do grows with them.
// A fixed number would refuse a large project on its first pass.
inline std::size_t review_work_limit(const ProjectReadView& model) noexcept
{
    const std::size_t rows = model.symbols().size() + model.references().size() + model.contributions().size() +
                             model.fold_groups().size() + model.fold_members().size() + model.fold_emissions().size();
    return 4000000 + 16 * rows;
}

// The rows a mapping read visits: record families and every auxiliary table row. P is a Project or ProjectReadFields.
template <class P> std::size_t mapping_rows(const P& p) noexcept
{
    std::size_t rows = p.symbols.size() + p.references.size() + p.contributions.size() + p.modules.size() +
                       p.comparison_units.size() + p.fold_groups.size() + p.fold_members.size() +
                       p.fold_emissions.size();
    for (const auto& table : p.extra_tables)
        rows += table.rows.size();
    return rows;
}

// A limit left at its default grows by 16 visits a row; a caller's lower limit stays as it was.
inline std::size_t scaled_visit_limit(std::size_t requested, std::size_t base, std::size_t rows) noexcept
{
    const auto ceiling = base + 16 * rows;
    return requested == base ? ceiling : std::min(requested, ceiling);
}

// A review that digests the mapping's geometry keeps text for each row it reads, so the bytes it may keep grow
// with the rows too: a limit left at its default grows by 256 bytes a row; a caller's lower limit stays.
inline std::size_t scaled_byte_limit(std::size_t requested, std::size_t base, std::size_t rows) noexcept
{
    const auto ceiling = base + 256 * rows;
    return requested == base ? ceiling : std::min(requested, ceiling);
}

// A count of mapping records left at its default may reach the mapping's row count, since each record is a row.
inline std::size_t scaled_record_limit(std::size_t requested, std::size_t base, std::size_t rows) noexcept
{
    return requested == base ? std::max(base, rows) : std::min(requested, std::max(base, rows));
}
} // namespace diffzilla::detail
