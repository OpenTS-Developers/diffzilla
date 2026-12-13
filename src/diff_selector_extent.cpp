#include "diff_storage_ranges.hpp"
#include "switch_value_ranges.hpp"

#include <Zydis/Zydis.h>
#include <array>
#include <charconv>
#include <map>
#include <set>

namespace diffzilla::diff {
namespace {
struct Refused { std::string reason; };
[[noreturn]] void refuse(std::string reason) { throw Refused{std::move(reason)}; }
std::string offset_text(std::uint64_t value)
{
    std::array<char, 24> text{};
    const auto parsed = std::to_chars(text.data(), text.data() + text.size(), value, 16);
    return "+0x" + std::string(text.data(), parsed.ptr);
}
struct Fact {
    ZydisDecodedInstruction instruction{};
    std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
};
struct Lookup { std::uint32_t table = 0, jump = 0; };
// A two-level switch in an original function: the code reached from the entry, read from the original's own
// bytes, with each jump table and each byte table that selects a slot in one.
struct Switches {
    std::span<const std::byte> bytes;
    std::uint64_t address = 0;
    std::uint32_t limit = 0;
    const NativeTaskControl* control = nullptr;
    std::vector<std::uint8_t> roles = std::vector<std::uint8_t>(limit); // 1 code, 2 jump table
    std::map<std::uint32_t, Fact> instructions;
    detail::SwitchEdges edges;
    std::map<std::uint32_t, std::uint32_t> tables;     // jump table: its bytes
    std::map<std::uint32_t, std::uint32_t> dispatches; // indexed jump: its jump table
    std::map<std::uint32_t, Lookup> lookups;           // byte load: its byte table and the jump after it
    std::vector<std::uint32_t> pending;
    std::size_t work = 0;
    ZydisDecoder decoder{};

    void step(std::size_t count = 1)
    {
        detail::task_checkpoint(control);
        work += count;
        if (work > 1000000) refuse("the function is too large to check");
    }
    std::optional<std::uint32_t> inside(std::uint64_t value) const
    {
        if (value < address || value - address >= limit) return {};
        return static_cast<std::uint32_t>(value - address);
    }
    std::uint32_t dword(std::uint32_t at) const
    {
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
        return value;
    }
    void mark(std::uint32_t at, std::uint32_t count, std::uint8_t role)
    {
        for (std::uint32_t n = 0; n < count; ++n) {
            auto& old = roles[at + n];
            if (old && old != role) refuse("two readings of the bytes at " + offset_text(at + n));
            old = role;
        }
    }
    std::uint32_t jump_table(std::uint32_t at)
    {
        if (const auto found = tables.find(at); found != tables.end()) return found->second / 4;
        // Nothing marks where one table ends when another follows it, so the second start divides the run.
        if (const auto next = tables.upper_bound(at); next != tables.begin()) {
            const auto owner = std::prev(next);
            if (at - owner->first < owner->second) {
                if ((at - owner->first) % 4) refuse("jump tables overlap at " + offset_text(at));
                const auto rest = owner->second - (at - owner->first);
                owner->second = at - owner->first;
                tables.emplace(at, rest);
                return rest / 4;
            }
        }
        auto cursor = at;
        while (limit - cursor >= 4 && !roles[cursor] && (cursor == at || !tables.contains(cursor))) {
            step();
            if (!inside(dword(cursor))) break;
            cursor += 4;
        }
        if (cursor == at) refuse("the jump table at " + offset_text(at) + " has no slot inside the function");
        for (const auto& [other, size] : tables)
            if (cursor > other && other + size > at) refuse("jump tables overlap at " + offset_text(at));
        mark(at, cursor - at, 2);
        tables.emplace(at, cursor - at);
        return (cursor - at) / 4;
    }
    void dispatch(std::uint32_t at, const Fact& f, std::vector<detail::SwitchEdge>& out)
    {
        const auto* m = detail::switch_memory_operand(f);
        const auto table = m && m->size == 32 && m->mem.base == ZYDIS_REGISTER_NONE && m->mem.index != ZYDIS_REGISTER_NONE
            && m->mem.index != ZYDIS_REGISTER_ESP && m->mem.scale == 4 && f.instruction.raw.disp.size == 32
            && !(f.instruction.attributes & ZYDIS_ATTRIB_HAS_SEGMENT)
            ? inside(static_cast<std::uint32_t>(m->mem.disp.value)) : std::nullopt;
        if (!table) refuse("the indirect jump at " + offset_text(at) + " is not a switch dispatch");
        const auto slots = jump_table(*table);
        dispatches.emplace(at, *table);
        for (std::uint32_t slot = 0; slot < slots; ++slot) {
            const auto target = *inside(dword(*table + 4 * slot));
            out.push_back({target, true});
            pending.push_back(target);
        }
    }
    // A byte load from a table in the function, right before the indexed jump it picks a slot for.
    void lookup(std::uint32_t at, std::uint32_t next, const Fact& f)
    {
        const auto& ops = f.operands;
        if (f.instruction.operand_count_visible != 2 || ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER
            || ops[1].type != ZYDIS_OPERAND_TYPE_MEMORY || ops[1].size != 8 || f.instruction.raw.disp.size != 32 || next >= limit)
            return;
        const auto table = inside(static_cast<std::uint32_t>(ops[1].mem.disp.value));
        if (!table) return;
        Fact jump;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data() + next, limit - next, &jump.instruction, jump.operands.data()))
            || jump.instruction.meta.category != ZYDIS_CATEGORY_UNCOND_BR || jump.operands[0].type != ZYDIS_OPERAND_TYPE_MEMORY
            || jump.instruction.raw.disp.size != 32
            || jump.operands[0].mem.index != ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32, ops[0].reg.value))
            return;
        lookups.emplace(at, Lookup{*table, next});
    }
    void decode(std::uint32_t at)
    {
        while (true) {
            step();
            if (instructions.contains(at)) return;
            Fact f;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data() + at, limit - at, &f.instruction, f.operands.data()))
                || !f.instruction.length || f.instruction.address_width != 32)
                refuse("the bytes at " + offset_text(at) + " do not read as code");
            mark(at, f.instruction.length, 1);
            const auto next = at + f.instruction.length;
            auto& out = edges[at];
            const auto& fact = instructions.emplace(at, f).first->second;
            lookup(at, next, fact);
            const auto category = f.instruction.meta.category;
            const bool jump = category == ZYDIS_CATEGORY_UNCOND_BR, conditional = category == ZYDIS_CATEGORY_COND_BR,
                       call = category == ZYDIS_CATEGORY_CALL;
            if (category == ZYDIS_CATEGORY_SYSCALL || category == ZYDIS_CATEGORY_SYSRET
                || (category == ZYDIS_CATEGORY_INTERRUPT && f.instruction.mnemonic != ZYDIS_MNEMONIC_INT3))
                refuse("the instruction at " + offset_text(at) + " is not supported");
            bool relative = false;
            if (jump || conditional || call)
                for (unsigned i = 0; i < f.instruction.operand_count_visible; ++i) {
                    if (f.operands[i].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || !f.operands[i].imm.is_relative) continue;
                    relative = true;
                    ZyanU64 value = 0;
                    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&f.instruction, &f.operands[i], address + at, &value)))
                        refuse("the branch at " + offset_text(at) + " has no target");
                    const auto target = inside(value);
                    // A branch out of the function ends the path here. A call that enters it somewhere other than its
                    // start would reach that code with values nothing tracks.
                    if (!target) continue;
                    if (call) {
                        if (*target) refuse("the call at " + offset_text(at) + " enters the function at " + offset_text(*target));
                        continue;
                    }
                    out.push_back({*target, true});
                    pending.push_back(*target);
                }
            if (jump && !relative) dispatch(at, fact, out);
            if (jump || category == ZYDIS_CATEGORY_RET || f.instruction.mnemonic == ZYDIS_MNEMONIC_UD2
                || f.instruction.mnemonic == ZYDIS_MNEMONIC_HLT || f.instruction.mnemonic == ZYDIS_MNEMONIC_INT3)
                return;
            if (next >= limit) refuse("the code at " + offset_text(at) + " runs on past the inferred end at " + offset_text(limit));
            out.push_back({next, false});
            at = next;
        }
    }
    void run()
    {
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
        pending.push_back(0);
        while (!pending.empty()) {
            const auto at = pending.back();
            pending.pop_back();
            decode(at);
        }
    }
    std::uint32_t slots(const Lookup& lookup) const
    {
        const auto dispatch = dispatches.find(lookup.jump);
        return dispatch == dispatches.end() ? 256 : tables.at(dispatch->second) / 4;
    }
    // Where the table would end if every byte below the slot count were a selector, as the byte reading takes it.
    std::uint32_t widest_end(const Lookup& lookup) const
    {
        const auto count = slots(lookup);
        auto cursor = lookup.table;
        while (cursor < limit && !roles[cursor] && std::to_integer<std::uint32_t>(bytes[cursor]) < count) ++cursor;
        return cursor;
    }
};
struct Cost {
    Switches& switches;
    void step(std::size_t count = 1) { switches.step(count); }
    void memory(std::size_t) {}
    void progress(std::string_view) {}
    [[noreturn]] void limit(std::string_view) { refuse("the function is too large to check"); }
};
// Only a function with an indexed jump `jmp [reg*4+table]` can have a selector table.
bool has_indexed_jump(std::span<const std::byte> bytes)
{
    for (std::size_t at = 0; at + 2 < bytes.size(); ++at) {
        if (bytes[at] != std::byte{0xff} || bytes[at + 1] != std::byte{0x24}) continue;
        const auto sib = std::to_integer<unsigned>(bytes[at + 2]);
        if ((sib & 0xc7) == 0x85 && (sib & 0x38) != 0x20) return true;
    }
    return false;
}
} // namespace

storage_detail::SelectorEnd storage_detail::proven_selector_end(const SymbolInput& input, std::uint64_t trimmed,
                                                                const NativeTaskControl* control)
{
    SelectorEnd result;
    if (!input.address || input.storage != Storage::Code || input.bytes.size() < input.size || !input.size
        || input.size > 65536 || trimmed >= input.size)
        return result;
    const auto bytes = std::span<const std::byte>(input.bytes).first(static_cast<std::size_t>(input.size));
    if (!has_indexed_jump(bytes)) return result;
    Switches switches{bytes, input.address, static_cast<std::uint32_t>(input.size), control};
    // Only a table the fill trim could have cut gets a note: one whose bytes could run past the trimmed end.
    const auto cut = [&](const Lookup& lookup) { return switches.widest_end(lookup) > trimmed; };
    std::map<std::uint32_t, std::string> refused; // byte table: why its end is not proved
    std::map<std::uint32_t, std::uint32_t> proved;  // byte table: its proved end
    try {
        switches.run();
        std::set<std::uint32_t> jumps;
        std::map<std::uint32_t, std::span<const std::byte>> tables;
        for (const auto& [at, lookup] : switches.lookups) {
            jumps.insert(lookup.jump);
            tables.emplace(at, bytes.subspan(lookup.table));
        }
        if (tables.empty()) return result;
        Cost cost{switches};
        const auto states = detail::propagate_switch_values(switches.instructions, switches.edges, 0, jumps, tables, cost);
        for (const auto& [at, lookup] : switches.lookups) {
            const auto why = [&]() -> std::string {
                const auto& f = switches.instructions.at(at);
                const auto* m = detail::switch_memory_operand(f);
                const auto& destination = f.operands[0];
                const bool form = f.instruction.mnemonic == ZYDIS_MNEMONIC_MOVZX ? destination.size == 32
                    : f.instruction.mnemonic == ZYDIS_MNEMONIC_MOV && destination.size == 8 && ZydisRegisterGetId(destination.reg.value) < 4;
                if (!form || !m || detail::switch_index_register(*m) < 0
                    || (m->mem.base != ZYDIS_REGISTER_NONE && m->mem.index != ZYDIS_REGISTER_NONE)
                    || (m->mem.index != ZYDIS_REGISTER_NONE && m->mem.scale != 1) || (f.instruction.attributes & ZYDIS_ATTRIB_HAS_SEGMENT))
                    return "the load at " + offset_text(at) + " is not a plain byte lookup";
                if (!states.contains(at)) return "its load at " + offset_text(at) + " is never reached";
                const auto& state = states.at(at);
                const auto domain = state.values[static_cast<std::size_t>(detail::switch_index_register(*m))];
                if (domain.high >= 65536) return "index range not bounded on every path";
                if (domain.low) return "index range does not start at 0 on every path";
                const auto end = std::uint64_t(lookup.table) + domain.high + 1;
                if (end > switches.limit)
                    return "table would run past the next symbol or contribution end at " + offset_text(switches.limit);
                if (f.instruction.mnemonic == ZYDIS_MNEMONIC_MOV
                    && state.values[static_cast<std::size_t>(detail::switch_register(destination.reg.value))].high > 255)
                    return "the high bits of the selector register are not proved zero";
                const auto count = switches.slots(lookup);
                for (auto offset = lookup.table; offset < end; ++offset) {
                    if (switches.roles[offset]) return "table would overlap code or a jump table at " + offset_text(offset);
                    if (std::to_integer<std::uint32_t>(bytes[offset]) >= count)
                        return "the selector at " + offset_text(offset) + " is past the jump table's " + std::to_string(count) + " slots";
                }
                const auto dispatch = switches.dispatches.find(lookup.jump);
                if (dispatch == switches.dispatches.end() || !states.contains(lookup.jump))
                    return "its jump at " + offset_text(lookup.jump) + " is never reached";
                const auto* jump = detail::switch_memory_operand(switches.instructions.at(lookup.jump));
                if (states.at(lookup.jump).values[static_cast<std::size_t>(detail::switch_register(jump->mem.index))].high >= count)
                    return "the jump at " + offset_text(lookup.jump) + " is not bounded by its " + std::to_string(count) + " slots";
                for (std::uint32_t slot = 0; slot < count; ++slot)
                    if (!switches.instructions.contains(*switches.inside(switches.dword(dispatch->second + 4 * slot))))
                        return "a jump table slot at " + offset_text(dispatch->second + 4 * slot) + " does not point at an instruction";
                proved.emplace(lookup.table, static_cast<std::uint32_t>(end));
                return {};
            }();
            if (!why.empty()) refused.emplace(lookup.table, why);
        }
        // Two byte tables can't share bytes.
        for (auto first = proved.begin(); first != proved.end(); ++first) {
            const auto second = std::next(first);
            if (second != proved.end() && first->second > second->first) {
                refused.emplace(first->first, "table would overlap the selector table at " + offset_text(second->first));
                refused.emplace(second->first, "table would overlap the selector table at " + offset_text(first->first));
            }
        }
        for (const auto& [table, why] : refused) { (void)why; proved.erase(table); }
    } catch (const Refused& failure) {
        proved.clear();
        for (const auto& [at, lookup] : switches.lookups) { (void)at; refused.emplace(lookup.table, failure.reason); }
    }
    for (const auto& [table, end] : proved) {
        result.end = std::max<std::uint64_t>(result.end, end);
        if (end > trimmed)
            result.notes.push_back("Switch selector table at " + offset_text(table) + " ends at " + offset_text(end)
                                   + ", proved by its bounds check");
    }
    for (const auto& [at, lookup] : switches.lookups) {
        (void)at;
        const auto found = refused.find(lookup.table);
        if (found == refused.end() || !cut(lookup)) continue;
        result.notes.push_back("Switch selector table at " + offset_text(lookup.table) + " not proved: " + found->second
                               + "; its end is not widened");
        refused.erase(found);
    }
    return result;
}
} // namespace diffzilla::diff
