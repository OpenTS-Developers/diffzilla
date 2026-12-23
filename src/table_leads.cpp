#include "table_leads.hpp"
#include "x86_decoder.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <map>
#include <set>

namespace diffzilla::detail
{
namespace
{
struct Site {
    std::uint32_t jump = 0, table = 0;
};
const CodeAddress* address_at(const LeadCode& code, std::uint64_t offset)
{
    const auto at = std::ranges::lower_bound(code.addresses, offset, {}, &CodeAddress::offset);
    return at != code.addresses.end() && at->offset == offset ? &*at : nullptr;
}
// An address field that can be a slot: it leads to code here.
const CodeAddress* slot_at(const LeadCode& code, std::uint64_t offset)
{
    const auto* field = address_at(code, offset);
    return field && !field->relative && field->target ? field : nullptr;
}
bool named(const LeadCode& code, std::uint32_t offset) { return std::ranges::binary_search(code.names, offset); }

// `2E FF /4` with a 32-bit displacement that is an address here. The walk decides whether code reaches it.
std::vector<Site> table_jumps(const LeadCode& code)
{
    std::vector<Site> sites;
    const auto byte = [&](std::uint32_t at) { return std::to_integer<unsigned>(code.bytes[at]); };
    for (const auto& field : code.addresses) {
        const auto at = field.offset;
        if (field.relative || !field.target) continue;
        if (at >= 4 && byte(at - 4) == 0x2e && byte(at - 3) == 0xff && byte(at - 2) == 0x24 && (byte(at - 1) & 7) == 5)
            sites.push_back({at - 4, *field.target}); // [register*scale+table]
        else if (at >= 3 && byte(at - 3) == 0x2e && byte(at - 2) == 0xff && (byte(at - 1) & 0xf8) == 0xa0 && byte(at - 1) != 0xa4)
            sites.push_back({at - 3, *field.target}); // [register+table]
    }
    return sites;
}

// Follows the code of one function from its entry: direct jumps, also into other functions, and the slots of its tables.
class Walk
{
public:
    Walk(const LeadCode& code, std::uint32_t entry, const std::set<std::uint32_t>& known, const NativeTaskControl* control)
        : code_(code), entry_(entry), known_(known), control_(control), decoder_(code_decoder())
    {
    }

    // The tables in front of the entry, or none with the reason in `problem`.
    std::set<std::uint32_t> run(std::string& problem)
    {
        lead_to(entry_);
        while (!pending_.empty() && problem_.empty()) {
            const auto at = pending_.back();
            pending_.pop_back();
            follow(at);
        }
        if (problem_.empty() && !tables_.empty()) check();
        problem = problem_;
        return problem_.empty() ? tables_ : std::set<std::uint32_t>{};
    }

private:
    struct Instruction {
        ZydisDecodedInstruction decoded{};
        std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
    };
    void fail(std::string reason)
    {
        if (problem_.empty()) problem_ = std::move(reason);
    }
    void lead_to(std::uint32_t at)
    {
        destinations_.insert(at);
        pending_.push_back(at);
    }
    bool decode(std::uint32_t at, Instruction& out) const
    {
        return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder_, code_.bytes.data() + at, code_.bytes.size() - at, &out.decoded,
                                                   out.operands.data()));
    }
    // Whether [begin, end) shares bytes with an instruction the walk has read.
    bool decoded_in(std::uint32_t begin, std::uint32_t end) const
    {
        const auto next = heads_.lower_bound(begin);
        return (next != heads_.end() && next->first < end)
            || (next != heads_.begin() && std::prev(next)->first + std::prev(next)->second > begin);
    }
    // An address or a name inside an instruction, other than one of its operands, says that this is not code.
    bool reads_as_code(std::uint32_t at, const ZydisDecodedInstruction& ins) const
    {
        const auto end = at + ins.length;
        const auto name = std::ranges::upper_bound(code_.names, at);
        if (name != code_.names.end() && *name < end) return false;
        for (auto field = std::ranges::lower_bound(code_.addresses, at, {}, &CodeAddress::offset);
             field != code_.addresses.end() && field->offset < end; ++field) {
            const auto within = field->offset - at;
            const bool operand = (ins.raw.disp.size == 32 && ins.raw.disp.offset == within)
                || std::ranges::any_of(ins.raw.imm, [&](const auto& imm) { return imm.size == 32 && imm.offset == within; });
            if (!operand) return false;
        }
        return true;
    }
    void follow(std::uint32_t at)
    {
        // A call that never returns can be the last instruction, and then what follows is not code. So only a place
        // that a jump, a slot or the entry leads to has to read as code.
        for (bool certain = true;; certain = destinations_.contains(at)) {
            task_checkpoint(control_);
            if (++steps_ > step_limit) return fail("the function is too large to follow");
            if (heads_.contains(at)) return;
            Instruction ins;
            if (at >= code_.bytes.size() || !decode(at, ins) || !reads_as_code(at, ins.decoded)
                || decoded_in(at, at + ins.decoded.length)) {
                if (certain) fail("a jump or slot of the function does not lead to an instruction");
                return;
            }
            heads_.emplace(at, ins.decoded.length);
            const auto next = at + ins.decoded.length;
            const auto category = ins.decoded.meta.category;
            if (ins.decoded.mnemonic == ZYDIS_MNEMONIC_SCASB || ins.decoded.mnemonic == ZYDIS_MNEMONIC_SCASW
                || ins.decoded.mnemonic == ZYDIS_MNEMONIC_SCASD)
                searches_ |= (ins.decoded.attributes & ZYDIS_ATTRIB_HAS_REPNE) != 0;
            const bool jump = category == ZYDIS_CATEGORY_UNCOND_BR;
            if (jump || category == ZYDIS_CATEGORY_COND_BR) {
                const auto& operand = ins.operands[0];
                if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operand.imm.is_relative) direct(at, ins, operand);
                else if (jump && operand.type == ZYDIS_OPERAND_TYPE_MEMORY) indirect(at, ins, operand.mem);
            }
            if (jump || category == ZYDIS_CATEGORY_RET || ins.decoded.mnemonic == ZYDIS_MNEMONIC_INT3
                || ins.decoded.mnemonic == ZYDIS_MNEMONIC_HLT || ins.decoded.mnemonic == ZYDIS_MNEMONIC_UD2)
                return;
            at = next;
        }
    }
    void direct(std::uint32_t at, const Instruction& ins, const ZydisDecodedOperand& operand)
    {
        if (const auto* field = address_at(code_, std::uint64_t{at} + ins.decoded.raw.imm[0].offset);
            field && ins.decoded.raw.imm[0].size == 32) {
            if (field->target) lead_to(*field->target);
            return;
        }
        ZyanU64 target = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins.decoded, &operand, at, &target)) && target < code_.bytes.size())
            lead_to(static_cast<std::uint32_t>(target));
    }
    void indirect(std::uint32_t at, const Instruction& ins, const ZydisDecodedOperandMem& memory)
    {
        const bool scaled = memory.base == ZYDIS_REGISTER_NONE && memory.index != ZYDIS_REGISTER_NONE && memory.scale == 4;
        // Already multiplied by 4: anything else would load parts of two addresses, and every 4 bytes of the table are one.
        const bool plain = memory.base != ZYDIS_REGISTER_NONE && memory.index == ZYDIS_REGISTER_NONE;
        if (memory.segment != ZYDIS_REGISTER_CS || ins.decoded.raw.disp.size != 32 || !(scaled || plain)) return;
        const auto* field = slot_at(code_, std::uint64_t{at} + ins.decoded.raw.disp.offset);
        if (!field) return;
        const auto table = *field->target;
        std::vector<std::uint32_t> slots;
        auto end = table;
        for (; end != entry_ && (end == table || !named(code_, end)); end += 4) {
            const auto* slot = slot_at(code_, end);
            if (!slot) break;
            slots.push_back(*slot->target);
        }
        if (end != entry_ || table >= entry_ || slots.empty()) {
            // The table of a function that this one shares the jump with. Its slots are code of both.
            if (known_.contains(table)) for (const auto slot : slots) lead_to(slot);
            return;
        }
        tables_.insert(table);
        for (const auto slot : slots) lead_to(slot);
    }
    void check()
    {
        const auto first = *tables_.begin();
        if (named(code_, first)) return fail("a symbol is on the table");
        if (decoded_in(first, entry_)) return fail("code runs through the table");
        // `repne scas` over values in front of the table finds the slot. The slots alone would pass, and the values
        // would become the end of the function before.
        if (searches_) for (const auto& [head, length] : heads_)
            for (auto field = std::ranges::lower_bound(code_.addresses, head, {}, &CodeAddress::offset);
                 field != code_.addresses.end() && field->offset < head + length; ++field)
                if (!field->relative && field->target && *field->target < first && !heads_.contains(*field->target)) {
                    const auto name = std::ranges::lower_bound(code_.names, *field->target);
                    if (name != code_.names.end() && *name == entry_)
                        return fail("the function also searches values in front of the table, and such a value table is not supported");
                }
    }
    static constexpr std::size_t step_limit = 1000000;
    const LeadCode& code_;
    const std::uint32_t entry_;
    const std::set<std::uint32_t>& known_;
    const NativeTaskControl* control_;
    ZydisDecoder decoder_;
    std::map<std::uint32_t, std::uint32_t> heads_; // Each instruction and its length.
    std::set<std::uint32_t> destinations_, tables_;
    std::vector<std::uint32_t> pending_;
    bool searches_ = false;
    std::size_t steps_ = 0;
    std::string problem_;
};
} // namespace

const TableLead* TableLeads::at(std::uint32_t entry) const noexcept
{
    const auto found = std::ranges::lower_bound(leads, entry, {}, &TableLead::entry);
    return found != leads.end() && found->entry == entry ? &*found : nullptr;
}
const TableLead* TableLeads::covering(std::int64_t offset) const noexcept
{
    const auto found = std::ranges::upper_bound(leads, offset, {}, [](const TableLead& lead) { return std::int64_t{lead.entry}; });
    return found != leads.end() && offset >= found->start() ? &*found : nullptr;
}
const UnprovenTable* TableLeads::unproven_in(std::uint64_t begin, std::uint64_t end) const noexcept
{
    const auto inside = [&](std::uint32_t at) { return at >= begin && at < end; };
    const auto found = std::ranges::find_if(unproven, [&](const auto& value) { return inside(value.jump) || inside(value.table); });
    return found == unproven.end() ? nullptr : &*found;
}

TableLeads prove_table_leads(const LeadCode& code, const NativeTaskControl* control)
{
    TableLeads result;
    const auto sites = table_jumps(code);
    if (sites.empty()) return result;
    if (code.comdat) {
        for (const auto& site : sites) result.unproven.push_back({site.jump, site.table, "a jump table in a COMDAT is not supported"});
        return result;
    }
    // A table can only belong to the function at the first name after it.
    std::map<std::uint32_t, std::string> candidates;
    const auto owner_of = [&](std::uint32_t table) -> std::optional<std::uint32_t> {
        const auto name = std::ranges::upper_bound(code.names, table);
        if (name == code.names.end() || !std::ranges::binary_search(code.functions, *name)) return {};
        return *name;
    };
    for (const auto& site : sites)
        if (const auto owner = owner_of(site.table)) candidates.try_emplace(*owner);
    std::set<std::uint32_t> known;
    // A function can reach its own table through the slots of another one, so go on while that proves more.
    for (bool more = true; more;) {
        more = false;
        for (auto& [entry, problem] : candidates) {
            if (result.at(entry)) continue;
            const auto same = std::ranges::equal_range(code.functions, entry);
            if (same.size() > 1) {
                problem = "several functions start where the table ends";
                continue;
            }
            const auto tables = Walk(code, entry, known, control).run(problem);
            if (tables.empty()) continue;
            known.insert(tables.begin(), tables.end());
            TableLead lead{entry, entry - *tables.begin(), {tables.begin(), tables.end()}};
            const auto place = std::ranges::upper_bound(result.leads, entry, {}, &TableLead::entry);
            result.leads.insert(place, std::move(lead));
            more = true;
        }
    }
    for (const auto& site : sites) {
        if (known.contains(site.table)) continue;
        const auto owner = owner_of(site.table);
        std::string reason = owner ? candidates.at(*owner) : "no function starts after the table";
        if (reason.empty()) reason = "its slots do not run up to the function that uses it";
        result.unproven.push_back({site.jump, site.table, std::move(reason)});
    }
    return result;
}
} // namespace diffzilla::detail
