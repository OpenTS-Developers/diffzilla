#pragma once
#include "x86_decoder.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace diffzilla::detail
{
struct CodeStep {
    std::uint32_t start = 0;
    ZydisDecodedInstruction decoded{};
    std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
};
// A `switch` that looks for its value with `repne scas`. Watcom puts the list of values in front of the jump table, last
// value first, and the table has one slot more than the list, for a value that isn't in it:
//   mov ecx, slots
//   mov edi, list
//   repne scasb                    repne scasd
//   jmp cs:[ecx*4+table]           jmp cs:[edi+(slots-2)*4]
// A search for dwords leaves the address of the next value in edi, and its jump has no address of the table.
struct ValueSearch {
    std::uint32_t first = 0;             // The first of its instructions. Nothing else may lead behind it.
    std::uint32_t list = 0, table = 0;   // The values are [list, table).
    std::uint32_t slots = 0;
    std::uint32_t list_field = 0;        // Where the code has the address of the list.
    std::string problem;                 // Why the values are not certain. Then the places and `slots` are not set.
};
// What the code shows about a 32-bit field.
struct SearchField {
    bool number = false;                 // It is no address of anything, here or elsewhere.
    std::optional<std::uint32_t> target; // The place in this code that it leads to.
};
// The search that gives `jump` its index, or nothing if none does. `before` gives the instruction that runs on into the one
// at an address, unless something else leads there. `field_at` gets where a field is and its value.
std::optional<ValueSearch> value_search(const CodeStep& jump, const std::function<std::optional<CodeStep>(std::uint32_t)>& before,
                                        const std::function<SearchField(std::uint32_t, std::uint32_t)>& field_at);
} // namespace diffzilla::detail
