#include "table_leads.hpp"
#include "compiler_fill.hpp"
#include "value_search.hpp"
#include "x86_decoder.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <map>
#include <ranges>
#include <set>

namespace diffzilla::detail
{
namespace
{
constexpr std::uint32_t entry_alignment = 16;
const CodeAddress* address_at(const LeadCode& code, std::uint64_t offset)
{
    const auto at = std::ranges::lower_bound(code.addresses, offset, {}, &CodeAddress::offset);
    return at != code.addresses.end() && at->offset == offset ? &*at : nullptr;
}
// An address field that leads to a place here.
const CodeAddress* local_at(const LeadCode& code, std::uint64_t offset)
{
    const auto* field = address_at(code, offset);
    return field && !field->relative && field->target ? field : nullptr;
}
// An address field that can be a slot. In a package each function has its own section, and cases of two functions can
// share their end, so a slot can lead into another section.
const CodeAddress* slot_at(const LeadCode& code, std::uint64_t offset)
{
    const auto* field = address_at(code, offset);
    return field && !field->relative && (field->target || field->other_code) ? field : nullptr;
}
bool named(const LeadCode& code, std::uint32_t offset) { return std::ranges::binary_search(code.names, offset); }

// `2E FF /4` with a 32-bit displacement that is an address here. The walk decides whether code reaches it.
std::vector<TableJump> table_jumps(const LeadCode& code)
{
    std::vector<TableJump> sites;
    const auto byte = [&](std::uint32_t at) { return std::to_integer<unsigned>(code.bytes[at]); };
    for (const auto& field : code.addresses) {
        const auto at = field.offset;
        if (field.relative || !field.target) continue;
        if (at >= 4 && byte(at - 4) == 0x2e && byte(at - 3) == 0xff && byte(at - 2) == 0x24 && (byte(at - 1) & 7) == 5)
            sites.push_back({at - 4, *field.target}); // [register*scale+table]
        else if (at >= 3 && byte(at - 3) == 0x2e && byte(at - 2) == 0xff && (byte(at - 1) & 0xf8) == 0xa0 && byte(at - 1) != 0xa4)
            sites.push_back({at - 3, *field.target}); // [register+table]
    }
    const auto searches = dword_search_jumps(code.bytes, [&](std::uint32_t at) {
        const auto* field = local_at(code, at);
        return field ? field->target : std::nullopt;
    });
    sites.insert(sites.end(), searches.begin(), searches.end());
    return sites;
}

// Whether [begin, entry) is the fill that aligns an entry to 16, as builds for the 486 have it after a table.
bool entry_fill(const LeadCode& code, std::uint32_t begin, std::uint32_t entry)
{
    static const auto profile = toolchain_profile("watcom10.6"); // 10.5 has the same fill.
    if (begin >= entry || entry - begin >= entry_alignment || (entry - begin) % 4 || entry % entry_alignment) return false;
    const auto field = std::ranges::lower_bound(code.addresses, begin, {}, &CodeAddress::offset);
    if (field != code.addresses.end() && field->offset < entry) return false;
    return compiler_fill(code.bytes.subspan(begin, entry - begin), begin, profile, false);
}

// Follows the code of one function from its entry: direct jumps, also into other functions, and the slots of its tables.
class Walk
{
public:
    // The slots of the `known` tables are followed too, wherever these are.
    Walk(const LeadCode& code, std::uint32_t entry, const std::set<std::uint32_t>& known, std::size_t& steps, const NativeTaskControl* control)
        : code_(code), entry_(entry), known_(known), steps_(steps), control_(control), decoder_(code_decoder())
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
        if (problem_.empty()) join();
        if (problem_.empty() && !tables_.empty()) check();
        problem = problem_;
        return problem_.empty() ? tables_ : std::set<std::uint32_t>{};
    }
    // After run(): what is in front of the entry.
    TableLead lead() const
    {
        TableLead result{entry_, entry_ - start_, {tables_.begin(), tables_.end()}, fill_};
        for (const auto table : tables_)
            if (const auto& piece = pieces_.at(table); piece.begin < table) result.lists.push_back({piece.begin, table});
        return result;
    }
    // After run(): the tables that the code reads and that are in front of the entry, but don't reach it. The rest of the
    // lead can be tables that only the slots of these lead to.
    std::set<std::uint32_t> unreached() const
    {
        std::set<std::uint32_t> result;
        const auto name = std::ranges::lower_bound(code_.names, entry_);
        const auto before = name == code_.names.begin() ? 0 : *std::prev(name);
        for (const auto& [table, piece] : pieces_)
            if (table < entry_ && piece.begin > before && !known_.contains(table) && !tables_.contains(table)) result.insert(table);
        return result;
    }
    const std::map<std::uint32_t, std::string>& uncertain_searches() const { return uncertain_; } // By jump.
    // After run(): the tables between the code of this function. Code comes directly after such a table, and all of its
    // slots lead into the function, which ends at the next name. Each says whether it has a list of values.
    std::map<std::uint32_t, bool> inner() const
    {
        std::map<std::uint32_t, bool> result;
        if (!problem_.empty()) return result;
        const auto next = std::ranges::upper_bound(code_.names, entry_);
        const auto limit = next == code_.names.end() ? static_cast<std::uint32_t>(code_.bytes.size()) : *next;
        for (const auto& [table, piece] : pieces_)
            if (piece.begin > entry_ && piece.problem.empty() && piece.end < limit && heads_.contains(piece.end)
                && !decoded_in(piece.begin, piece.end) && !entered(piece)) {
                bool own = true;
                for (auto at = table; at < piece.end && own; at += 4) {
                    const auto slot = slot_at(code_, at)->target;
                    own = slot && *slot >= entry_ && *slot < limit;
                }
                if (own) result.emplace(table, piece.begin < table);
            }
        return result;
    }

private:
    // One table with the list of values in front of it, if its jump depends on a search.
    struct Piece {
        std::uint32_t begin = 0, end = 0;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> searches; // The first and the last instruction of each.
        std::string problem;
    };
    void fail(std::string reason)
    {
        if (problem_.empty()) problem_ = std::move(reason);
    }
    void lead_to(std::uint32_t at)
    {
        if (destinations_.insert(at).second) pending_.push_back(at);
    }
    bool step()
    {
        task_checkpoint(control_);
        if (++steps_ <= step_limit(code_)) return true;
        fail("the code next to it is too large to follow");
        return false;
    }
    bool decode(std::uint32_t at, CodeStep& out) const
    {
        out.start = at;
        return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder_, code_.bytes.data() + at, code_.bytes.size() - at, &out.decoded,
                                                   out.operands.data()));
    }
    // The instruction that runs on into the one at `at`, if only that one leads there.
    std::optional<CodeStep> before(std::uint32_t at) const
    {
        const auto next = heads_.lower_bound(at);
        CodeStep result;
        if (destinations_.contains(at) || named(code_, at) || next == heads_.begin() || std::prev(next)->first + std::prev(next)->second != at
            || !decode(std::prev(next)->first, result))
            return {};
        return result;
    }
    // Whether something leads behind the first instruction of a search that the table depends on.
    bool entered(const Piece& piece) const
    {
        return std::ranges::any_of(piece.searches, [&](const auto& search) {
            const auto next = destinations_.upper_bound(search.first);
            return next != destinations_.end() && *next <= search.second;
        });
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
            if (!step()) return;
            if (heads_.contains(at)) return;
            CodeStep ins;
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
                searches_ = true;
            backwards_ |= ins.decoded.mnemonic == ZYDIS_MNEMONIC_STD;
            const bool jump = category == ZYDIS_CATEGORY_UNCOND_BR;
            if (jump || category == ZYDIS_CATEGORY_COND_BR) {
                const auto& operand = ins.operands[0];
                if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operand.imm.is_relative) direct(at, ins, operand);
                else if (jump && operand.type == ZYDIS_OPERAND_TYPE_MEMORY) indirect(ins, operand.mem);
            }
            if (jump || category == ZYDIS_CATEGORY_RET || ins.decoded.mnemonic == ZYDIS_MNEMONIC_INT3
                || ins.decoded.mnemonic == ZYDIS_MNEMONIC_HLT || ins.decoded.mnemonic == ZYDIS_MNEMONIC_UD2)
                return;
            at = next;
        }
    }
    void direct(std::uint32_t at, const CodeStep& ins, const ZydisDecodedOperand& operand)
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
    void indirect(const CodeStep& ins, const ZydisDecodedOperandMem& memory)
    {
        const bool scaled = memory.base == ZYDIS_REGISTER_NONE && memory.index != ZYDIS_REGISTER_NONE && memory.scale == 4;
        // Already multiplied by 4: anything else would load parts of two addresses, and every 4 bytes of the table are one.
        const bool plain = memory.base != ZYDIS_REGISTER_NONE && memory.index == ZYDIS_REGISTER_NONE;
        if (memory.segment != ZYDIS_REGISTER_CS || !(scaled || plain)) return;
        const auto target = [&](std::uint32_t at) {
            const auto* field = local_at(code_, at);
            return field ? field->target : std::nullopt;
        };
        const auto search = value_search(ins, [&](std::uint32_t at) { return before(at); },
                                         [&](std::uint32_t at, std::uint32_t) { return SearchField{!address_at(code_, at), target(at)}; });
        const bool proven = search && search->problem.empty();
        if (search && !proven) uncertain_.emplace(ins.start, search->problem);
        const auto found = proven ? std::optional(search->table)
            : ins.decoded.raw.disp.size == 32 ? target(ins.start + ins.decoded.raw.disp.offset) : std::nullopt;
        if (!found) return;
        const auto table = *found;
        if (!read_.insert(table).second) {
            // Another jump through the same table: if it searches too, it has to search the same values.
            const auto read = pieces_.find(table);
            if (read == pieces_.end() || !search || !read->second.problem.empty()) return;
            auto& piece = read->second;
            if (proven && piece.begin == search->list && (piece.end - table) / 4 == search->slots) {
                piece.searches.emplace_back(search->first, ins.start);
                return;
            }
            piece.problem = proven ? "two jumps through it do not search the same list of values" : search->problem;
            uncertain_.emplace(ins.start, piece.problem);
            return;
        }
        std::vector<std::uint32_t> slots; // Those that lead to code here.
        std::uint32_t count = 0;
        auto end = table;
        for (; end != entry_ && (end == table || !named(code_, end)) && !(proven && count == search->slots); end += 4) {
            const auto* slot = slot_at(code_, end);
            if (!slot) break;
            if (!step()) return;
            ++count;
            if (slot->target) slots.push_back(*slot->target);
        }
        if (!count) return;
        Piece piece{table, end, {}, search ? search->problem : std::string{}};
        if (proven) {
            piece.begin = search->list;
            piece.searches.emplace_back(search->first, ins.start);
            piece.problem = list_problem(*search, count);
            if (!piece.problem.empty()) uncertain_.emplace(ins.start, piece.problem);
        }
        pieces_.emplace(table, std::move(piece));
        // In front of another function, the slots are code of this one only if the two share the jump.
        if (table > entry_ || known_.contains(table) || end == entry_ || entry_fill(code_, end, entry_))
            for (const auto slot : slots) lead_to(slot);
    }
    std::string list_problem(const ValueSearch& search, std::size_t slots) const
    {
        if (slots != search.slots) return "the table is shorter than its list of values";
        const auto name = std::ranges::upper_bound(code_.names, search.list);
        if (name != code_.names.end() && *name <= search.table) return "a symbol is in its list of values";
        const auto field = std::ranges::lower_bound(code_.addresses, search.list > 3 ? search.list - 3 : 0, {}, &CodeAddress::offset);
        if (field != code_.addresses.end() && field->offset < search.table) return "an address is in its list of values";
        return {};
    }
    // The lead: the tables that run up to the entry, and in front of them those that run up to one of these.
    void join()
    {
        std::set<std::uint32_t> starts;
        for (bool more = true; more;) {
            more = false;
            // The last table comes first, so that a chain takes one pass.
            for (const auto& [table, piece] : std::views::reverse(pieces_)) {
                if (table >= entry_ || tables_.contains(table)) continue;
                const bool last = piece.end == entry_ || entry_fill(code_, piece.end, entry_);
                if (!last && !starts.contains(piece.end)) continue;
                if (!piece.problem.empty()) return fail(piece.problem);
                if (last) fill_ = entry_ - piece.end;
                tables_.insert(table);
                starts.insert(piece.begin);
                more = true;
            }
        }
        if (!starts.empty()) start_ = *starts.begin();
    }
    void check()
    {
        if (std::ranges::any_of(tables_, [&](std::uint32_t table) { return entered(pieces_.at(table)); }))
            return fail("another jump leads into the search of its list of values");
        if (backwards_ && std::ranges::any_of(tables_, [&](std::uint32_t table) { return pieces_.at(table).begin < table; }))
            return fail("the function can search its list of values backwards");
        const auto first = start_;
        if (named(code_, first)) return fail("a symbol is on the table");
        if (decoded_in(first, entry_)) return fail("code runs through the table");
        // `repne scas` over values in front of the tables finds a slot. The slots alone would pass, and the values
        // would become the end of the function before.
        if (searches_) for (const auto& [head, length] : heads_)
            for (auto field = std::ranges::lower_bound(code_.addresses, head, {}, &CodeAddress::offset);
                 field != code_.addresses.end() && field->offset < head + length; ++field)
                if (!field->relative && field->target && *field->target < first && !heads_.contains(*field->target)) {
                    const auto name = std::ranges::lower_bound(code_.names, *field->target);
                    if (name != code_.names.end() && *name == entry_)
                        return fail("the function also searches something in front of the table, and that is not proven to be its list of values");
                }
    }
    // For all functions of one piece of code together. Functions can share code, so reading each once is not enough.
    static std::size_t step_limit(const LeadCode& code) { return 1000000 + 4 * code.bytes.size(); }
    const LeadCode& code_;
    const std::uint32_t entry_;
    const std::set<std::uint32_t>& known_;
    std::size_t& steps_;
    const NativeTaskControl* control_;
    ZydisDecoder decoder_;
    std::map<std::uint32_t, std::uint32_t> heads_; // Each instruction and its length.
    std::set<std::uint32_t> destinations_, tables_, read_;
    std::map<std::uint32_t, Piece> pieces_; // By table.
    std::map<std::uint32_t, std::string> uncertain_;
    std::uint32_t start_ = entry_, fill_ = 0;
    std::vector<std::uint32_t> pending_;
    bool searches_ = false, backwards_ = false;
    std::string problem_;
};
} // namespace

std::vector<std::uint32_t> TableLead::slots() const
{
    std::vector<std::uint32_t> result;
    auto list = lists.begin();
    for (auto at = start(); at < entry - fill;) {
        if (list != lists.end() && list->begin == at) {
            at = list++->end;
            continue;
        }
        result.push_back(at);
        at += 4;
    }
    return result;
}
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
    const auto found = std::ranges::lower_bound(unproven_places, begin, {}, [](const auto& place) { return std::uint64_t{place.first}; });
    return found == unproven_places.end() || found->first >= end ? nullptr : &unproven[found->second];
}
void TableLeads::index_unproven()
{
    unproven_places.clear();
    for (std::uint32_t n = 0; n < unproven.size(); ++n) {
        unproven_places.emplace_back(unproven[n].jump, n);
        unproven_places.emplace_back(unproven[n].table, n);
    }
    std::ranges::sort(unproven_places);
}

std::vector<TableJump> dword_search_jumps(std::span<const std::byte> bytes, const std::function<std::optional<std::uint32_t>(std::uint32_t)>& address)
{
    constexpr std::uint32_t reach = 64;    // From the search back to the `mov` with the address of the list.
    constexpr std::uint32_t distance = 16; // From the jump back to the search.
    std::vector<TableJump> result;
    const auto byte = [&](std::size_t at) { return std::to_integer<unsigned>(bytes[at]); };
    for (std::uint32_t jump = 1; std::uint64_t{jump} + 4 <= bytes.size(); ++jump) {
        if (byte(jump) != 0x2e || byte(jump + 1) != 0xff) continue;
        const auto form = byte(jump + 2);
        const auto length = form == 0x67 ? 4u : form == 0xa7 ? 7u : 0u;
        if (!length || std::uint64_t{jump} + length > bytes.size()) continue;
        std::uint32_t displacement = 0;
        for (unsigned n = 3; n < length; ++n) displacement |= byte(jump + n) << (8 * (n - 3));
        if (length == 7 && address(jump + 3)) continue; // This one has the address of its table.
        auto scan = jump - 1;
        const auto first = jump > distance ? jump - distance : 0;
        while (scan > first && byte(scan) != 0xaf) --scan;
        if (byte(scan) != 0xaf) continue;
        const auto after = scan + 1;
        const bool search = scan && byte(scan - 1) == 0xf2 && (after == jump || (after + 1 == jump && byte(after) == 0x07)); // Over `pop es`.
        auto table = std::uint64_t{jump};
        for (auto field = scan; field-- > 1 && field + reach > scan && table == jump;)
            if (byte(field - 1) == 0xbf)
                if (const auto list = address(field); list && std::uint64_t{*list} + displacement + 4 < bytes.size())
                    table = std::uint64_t{*list} + displacement + 4;
        if (search || table != jump) result.push_back({jump, static_cast<std::uint32_t>(table)});
    }
    return result;
}

TableLeads prove_table_leads(const LeadCode& code, const NativeTaskControl* control)
{
    TableLeads result;
    const auto sites = table_jumps(code);
    if (sites.empty()) return result;
    // A table can only belong to the function at the first name after it.
    std::map<std::uint32_t, std::string> candidates;
    const auto owner_of = [&](std::uint32_t table) -> std::optional<std::uint32_t> {
        const auto name = std::ranges::upper_bound(code.names, table);
        if (name == code.names.end() || !std::ranges::binary_search(code.functions, *name)) return {};
        return *name;
    };
    // No sample has a table in front of a function in the COMDAT of that function, so only a table between its code counts there.
    if (!code.comdat)
        for (const auto& site : sites)
            if (const auto owner = owner_of(site.table)) candidates.try_emplace(*owner);
    std::set<std::uint32_t> known;
    std::map<std::uint32_t, std::string> uncertain; // Jumps whose search for a value is not certain.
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
            Walk walk(code, entry, known, result.steps, control);
            auto tables = walk.run(problem);
            auto lead = walk.lead();
            uncertain.insert(walk.uncertain_searches().begin(), walk.uncertain_searches().end());
            // With a list of values between two tables, the first doesn't run up to the entry. The code that jumps through
            // the second can be a case of the first. So try with the slots of the first, which then has to be in the lead.
            auto tried = known;
            for (auto unreached = problem.empty() ? walk.unreached() : std::set<std::uint32_t>{}; !unreached.empty();) {
                tried.insert(unreached.begin(), unreached.end());
                Walk again(code, entry, tried, result.steps, control);
                std::string failed;
                const auto all = again.run(failed);
                unreached = failed.empty() ? again.unreached() : std::set<std::uint32_t>{};
                if (!failed.empty() || !unreached.empty()) continue;
                if (std::ranges::all_of(tried, [&](std::uint32_t table) { return known.contains(table) || all.contains(table); })) {
                    tables = all;
                    lead = again.lead();
                }
            }
            if (tables.empty()) continue;
            known.insert(tables.begin(), tables.end());
            const auto place = std::ranges::upper_bound(result.leads, entry, {}, &TableLead::entry);
            result.leads.insert(place, std::move(lead));
            more = true;
        }
    }
    // A function with a table between its code: the jump and the table come after the same name.
    struct Inner {
        std::map<std::uint32_t, bool> tables;
        std::string problem;
    };
    std::map<std::uint32_t, Inner> around;
    const auto start_of = [&](std::uint32_t at) { return *std::prev(std::ranges::upper_bound(code.names, at)); };
    for (const auto& site : sites) {
        if (known.contains(site.table)) continue;
        if (!code.names.empty() && code.names.front() <= std::min(site.jump, site.table) && start_of(site.jump) == start_of(site.table)) {
            const auto start = start_of(site.jump);
            const auto [at, added] = around.try_emplace(start);
            auto& [tables, problem] = at->second;
            if (added && std::ranges::equal_range(code.functions, start).size() == 1) {
                Walk walk(code, start, known, result.steps, control);
                walk.run(problem);
                tables = walk.inner();
                uncertain.insert(walk.uncertain_searches().begin(), walk.uncertain_searches().end());
            }
            if (const auto own = tables.find(site.table); own != tables.end()) {
                if (own->second)
                    result.unproven.push_back({site.jump, site.table, "it has a list of values and is between the code of its function. Such a "
                                               "list is supported only in front of a function"});
                continue;
            }
            if (const auto search = uncertain.find(site.jump); search != uncertain.end()) {
                result.unproven.push_back({site.jump, site.table, search->second});
                continue;
            }
            if (problem.empty()) problem = "it comes after the code of its function. Only tables in front of a function, or between its code, are supported";
            result.unproven.push_back({site.jump, site.table, problem});
            continue;
        }
        if (code.comdat) {
            result.unproven.push_back({site.jump, site.table, "a jump table in front of a function is not supported in a COMDAT"});
            continue;
        }
        const auto owner = owner_of(site.table);
        std::string reason = owner ? candidates.at(*owner) : "no function starts after the table";
        if (const auto search = uncertain.find(site.jump); search != uncertain.end()) reason = search->second;
        if (reason.empty()) reason = "its slots do not run up to the function that uses it";
        result.unproven.push_back({site.jump, site.table, std::move(reason)});
    }
    result.index_unproven();
    return result;
}
} // namespace diffzilla::detail
