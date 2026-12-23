#pragma once
#include "diffzilla/task.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace diffzilla::detail
{
// Watcom puts the jump tables of a function directly in front of it. No name marks them, so without this proof they
// would read as the end of the function before.

// Four bytes of code that hold an address: a fixup in an object, a base relocation in an image.
struct CodeAddress {
    std::uint32_t offset = 0;
    bool relative = false;
    std::optional<std::uint32_t> target; // Where it leads in the same code. None: somewhere else.
};
// One piece of code. Every offset counts from its first byte.
struct LeadCode {
    std::span<const std::byte> bytes;
    std::span<const CodeAddress> addresses;  // By offset.
    std::span<const std::uint32_t> names;     // Where any symbol starts, ascending and unique.
    std::span<const std::uint32_t> functions; // Where a function starts, ascending; twice for two functions.
    bool comdat = false;
};
// The tables of one function: [entry - size, entry). Each table runs to the next one, and the last one to the entry or to
// the fill in front of it.
struct TableLead {
    std::uint32_t entry = 0, size = 0;
    std::vector<std::uint32_t> tables; // Ascending.
    std::uint32_t fill = 0;            // How much of `size` is the fill.
    std::uint32_t start() const noexcept { return entry - size; }
};
// A jump through a table that is not proven to belong to one function.
struct UnprovenTable {
    std::uint32_t jump = 0, table = 0;
    std::string reason;
};
struct TableLeads {
    std::vector<TableLead> leads; // By entry.
    std::vector<UnprovenTable> unproven;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> unproven_places; // Each jump and table of `unproven`, and its index.
    std::vector<std::uint32_t> fields; // An original's addresses with a base relocation, ascending.
    std::size_t steps = 0; // The work that the proof took.

    bool empty() const noexcept { return leads.empty() && unproven.empty(); }
    const TableLead* at(std::uint32_t entry) const noexcept;
    const TableLead* covering(std::int64_t offset) const noexcept;
    // Where the bytes of the function or other symbol at `value` start: its first table, or `value`.
    std::uint32_t start_of(std::uint32_t value) const noexcept
    {
        const auto* lead = at(value);
        return lead ? lead->start() : value;
    }
    // The table that starts in [begin, end), or whose jump does. Each makes the end of that range uncertain.
    const UnprovenTable* unproven_in(std::uint64_t begin, std::uint64_t end) const noexcept;
    void index_unproven(); // For unproven_in, when `unproven` is complete.
};
// Finds every `jmp cs:[register*4+table]` and `jmp cs:[register+table]`, and proves which function has the table. A table
// between the code of one function, as builds without optimization have, needs no lead and is in neither list.
TableLeads prove_table_leads(const LeadCode&, const NativeTaskControl* = nullptr);
} // namespace diffzilla::detail
