#include "diff_original_ends.hpp"
#include "code_analysis.hpp"
#include "compiler_fill.hpp"
#include "named_index.hpp"
#include "reached_code.hpp"
#include "table_leads.hpp"
#include "x86_decoder.hpp"
#include <algorithm>
#include <array>
#include <map>
#include <set>

namespace diffzilla::diff {
namespace {
constexpr std::uint32_t executable = 0x20000000;
// A `jmp` or `jcc` with an 8-bit distance reaches this far.
constexpr std::uint64_t short_reach = 130;
// A shorter function can be the same as the end of another one by chance. With fill in front of it, something starts there
// in any case, and a few bytes are enough.
constexpr std::uint32_t least_same = 16, least_same_after_fill = 4;

struct Start {
    std::uint32_t begin = 0, entry = 0;
    const ProjectSymbol* symbol = nullptr; // None: only the original's code shows the function.
};
// The bytes between a function and the next one, [end, next.begin), and what refers to them or to the next one.
struct Gap {
    std::uint32_t begin = 0, entry = 0; // Of the function.
    std::uint64_t end = 0;
    Start next;
    std::size_t question = 0;
    bool last = false;                          // Nothing comes behind it in the section.
    std::optional<std::uint32_t> fill_pointer;  // Something that points into the gap.
    std::vector<std::uint32_t> calls, pointers; // Where something may call or point to `next`.
    std::vector<std::uint32_t> inner_pointers;  // Where something has, or may have, an address inside the function.
    std::vector<std::uint32_t> inner_calls;     // Where something may call into the function.
    std::vector<std::uint32_t> gap_jumps;       // Where something may jump or call into the gap.
};
// What the code of one function does.
struct Flow {
    std::shared_ptr<const FunctionProposal> code;
    bool computed = false;       // It has a jump whose targets are unknown.
    bool jumps_next = false;     // It jumps to the next function or into it, or behind it to a place where no function starts.
    bool goes_on = false;        // It jumps to code behind the next function's start that the next function doesn't reach.
    std::uint64_t next_end = 0;  // The function start behind the next function.
    std::vector<std::pair<std::uint32_t, std::uint64_t>> behind; // Where else its code can be, up to a name.
    bool runs_into_next = false; // The next function starts at the asked end, and this one runs into it.
    std::uint64_t last = 0;      // Where the last instruction ends that it reaches.
    bool runs_on = false;        // The last instruction runs on to something else.
    std::optional<std::uint32_t> unread;
};
unsigned little16(std::span<const std::byte> bytes) { return std::to_integer<unsigned>(bytes[0]) | std::to_integer<unsigned>(bytes[1]) << 8; }
std::uint32_t little32(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (n * 8);
    return value;
}
void sort_unique(std::vector<std::uint32_t>& values)
{
    std::ranges::sort(values);
    values.erase(std::unique(values.begin(), values.end()), values.end());
}

class Ends {
public:
    Ends(const ProjectReadView& model, const PeImage& image, const detail::TableLeads& tables,
         const detail::NamedSymbolIndex& index, std::span<const SameFunction> same, const NativeTaskControl* control)
        : model_(model), image_(image), tables_(tables), index_(index), control_(control), profile_(toolchain_profile(model.toolchain())),
          startup_(detail::startup_lists(image, tables.fields)), reached_(image, tables, roots(model, same), control)
    {
        for (const auto& symbol : model.symbols()) {
            detail::task_checkpoint(control);
            if (!symbol.rva) continue;
            starts_.push_back({symbol.extent_start().value, symbol.rva->value, &symbol});
            if (symbol.kind == SymbolKind::Function) entries_.push_back(symbol.rva->value);
        }
        // A function comes before data at the same address.
        std::ranges::sort(starts_, {}, [](const Start& s) {
            return std::tuple(s.begin, s.symbol->kind != SymbolKind::Function, std::string_view(s.symbol->id));
        });
        sort_unique(entries_);
        referred_.resize(entries_.size());
        refer(image.entry_point().value);
        for (const auto& function : same) {
            if (function.size >= least_same) same_.push_back(function.entry);
            if (function.size >= least_same_after_fill) short_same_.push_back(function.entry);
        }
        sort_unique(same_);
        sort_unique(short_same_);
        for (const auto field : tables.fields)
            if (image.file_offset(Rva{field}, 4))
                if (const auto value = little32(image.read(Rva{field}, 4), 0); value >= image.image_base())
                    pointed_.emplace_back(static_cast<std::uint32_t>(value - image.image_base()), field);
        std::ranges::sort(pointed_);
        for (const auto& [target, field] : pointed_) refer(target);
        for (const auto& owned : model.contributions())
            if (owned.kind == SectionKind::Code) modules_.push_back({owned.rva.value, std::uint64_t{owned.rva.value} + owned.size, owned.module_id});
        std::ranges::sort(modules_, {}, &Extent::begin);
        find_far_jumps();
    }

    std::vector<OriginalEndAnswer> answer(std::span<const OriginalEndQuestion> questions)
    {
        std::vector<OriginalEndAnswer> out(questions.size());
        std::vector<Gap> gaps;
        for (std::size_t n = 0; n < questions.size(); ++n) {
            detail::task_checkpoint(control_);
            if (auto gap = filled_gap(questions[n], out[n])) {
                gap->question = n;
                gaps.push_back(std::move(*gap));
            }
        }
        if (gaps.empty()) return out;
        std::ranges::stable_sort(gaps, {}, &Gap::end);
        find_uses(gaps);
        for (auto& gap : gaps) {
            detail::task_checkpoint(control_);
            judge(gap, out[gap.question]);
        }
        return out;
    }

private:
    using Transfer = detail::ReachedCode::Transfer;
    const ProjectReadView& model_;
    const PeImage& image_;
    const detail::TableLeads& tables_;
    const detail::NamedSymbolIndex& index_;
    const NativeTaskControl* control_;
    ToolchainProfile profile_;
    std::vector<detail::StartupList> startup_;
    std::vector<std::uint32_t> same_, short_same_;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pointed_; // Each address with a base relocation: its target and its place.
    detail::ReachedCode reached_;
    ZydisDecoder decoder_ = detail::code_decoder();
    std::vector<Start> starts_;
    std::vector<std::uint32_t> entries_;
    std::vector<bool> referred_; // Whether something in the original leads to each entry.
    std::vector<Transfer> far_jumps_; // What looks like a 32-bit jump, at every byte of the code. Each real one is there.
    struct Extent { std::uint32_t begin = 0; std::uint64_t end = 0; std::string_view module; };
    std::vector<Extent> modules_; // The code that modules own.

    // Where an instruction certainly starts: the program's entry, the functions that the startup code runs, functions of
    // your objects that the original has unchanged, and names that a relocated address of the original leads to.
    std::vector<std::uint32_t> roots(const ProjectReadView& model, std::span<const SameFunction> same) const
    {
        std::vector<std::uint32_t> out;
        for (const auto& list : startup_) out.insert(out.end(), list.functions.begin(), list.functions.end());
        out.push_back(image_.entry_point().value);
        for (const auto& function : same)
            if (function.size >= least_same) out.push_back(function.entry);
        std::vector<std::uint32_t> pointed;
        for (const auto field : tables_.fields)
            if (image_.file_offset(Rva{field}, 4))
                if (const auto value = little32(image_.read(Rva{field}, 4), 0); value >= image_.image_base())
                    pointed.push_back(static_cast<std::uint32_t>(value - image_.image_base()));
        sort_unique(pointed);
        for (const auto& symbol : model.symbols())
            if (symbol.rva && symbol.kind == SymbolKind::Function && std::ranges::binary_search(pointed, symbol.rva->value))
                out.push_back(symbol.rva->value);
        return out;
    }
    void refer(std::uint64_t target)
    {
        const auto at = std::ranges::lower_bound(entries_, target);
        if (at != entries_.end() && *at == target) referred_[static_cast<std::size_t>(at - entries_.begin())] = true;
    }
    // The first function in [low, high) that the startup code runs. A list that the code in [from, to) refers to, also from one record in front, can be a
    // jump table of that code.
    std::optional<std::uint32_t> startup_function(std::uint32_t from, std::uint64_t to, std::uint64_t low, std::uint64_t high) const
    {
        std::optional<std::uint32_t> found;
        for (const auto& list : startup_) {
            const auto own = std::ranges::any_of(std::ranges::lower_bound(pointed_, list.begin - 6, {}, &std::pair<std::uint32_t, std::uint32_t>::first),
                                                 std::ranges::upper_bound(pointed_, list.end, {}, &std::pair<std::uint32_t, std::uint32_t>::first),
                                                 [&](const auto& pointer) { return pointer.second >= from && pointer.second < to; });
            if (own) continue;
            for (const auto function : list.functions)
                if (function >= low && function < high && (!found || function < *found)) found = function;
        }
        return found;
    }
    const ImageSection* section_of(std::uint64_t rva) const
    {
        for (const auto& section : image_.sections())
            if (rva >= section.rva && rva - section.rva < std::max(section.virtual_size, section.raw_size)) return &section;
        return nullptr;
    }
    bool in_code(std::uint32_t rva) const
    {
        const auto* section = section_of(rva);
        return !section || section->characteristics & executable;
    }
    bool relocated(std::uint64_t field) const { return std::ranges::binary_search(tables_.fields, field); }
    bool fill(std::uint64_t begin, std::uint64_t end) const
    {
        // The linker puts one zero in front of a module that starts at an even address. No instruction is a single zero. In
        // one module, the zero is data that belongs to the code.
        if (end == begin + 1 && end % 2 == 0 && image_.read(Rva{static_cast<std::uint32_t>(begin)}, 1)[0] == std::byte{})
            return !one_module(begin - 1, end);
        return begin == end || detail::compiler_fill(image_.read(Rva{static_cast<std::uint32_t>(begin)}, end - begin), begin, profile_, true);
    }
    bool one_module(std::uint64_t first, std::uint64_t second) const
    {
        const auto at = [&](std::uint64_t rva) -> std::string_view {
            const auto after = std::ranges::upper_bound(modules_, rva, {}, [](const Extent& e) { return std::uint64_t{e.begin}; });
            return after != modules_.begin() && rva < std::prev(after)->end ? std::prev(after)->module : std::string_view{};
        };
        const auto module = at(first);
        return !module.empty() && module == at(second);
    }
    // Whether these bytes are what Turbo Assembler aligns with: xchg ebx,ebx and a nop for an odd rest. A nop alone is a
    // compiler's fill too, which is no part of a function.
    bool assembler_fill(std::uint64_t begin, std::uint64_t end) const
    {
        if (end <= begin + 1 || end % 16 || end - begin >= 32) return false;
        const auto bytes = image_.read(Rva{static_cast<std::uint32_t>(begin)}, end - begin);
        for (std::size_t at = 0; at + 1 < bytes.size(); at += 2)
            if (bytes[at] != std::byte{0x87} || bytes[at + 1] != std::byte{0xdb}) return false;
        return bytes.size() % 2 == 0 || bytes.back() == std::byte{0x90};
    }

    void find_far_jumps()
    {
        for (const auto& section : image_.sections()) {
            if (!(section.characteristics & executable) || section.raw_offset >= image_.bytes().size()) continue;
            const auto bytes = image_.bytes().subspan(section.raw_offset, std::min<std::size_t>(section.raw_size, image_.bytes().size() - section.raw_offset));
            for (std::size_t at = 0; at + 5 <= bytes.size(); ++at) {
                if (at % 65536 == 0) detail::task_checkpoint(control_);
                const auto op = std::to_integer<unsigned>(bytes[at]);
                const bool two = op == 0x0f && (std::to_integer<unsigned>(bytes[at + 1]) & 0xf0) == 0x80;
                if ((op != 0xe8 && op != 0xe9 && !two) || at + 5 + two > bytes.size()) continue;
                const auto source = section.rva + static_cast<std::uint32_t>(at);
                const auto target = static_cast<std::uint32_t>(source + 5u + two + little32(bytes, at + 1 + two));
                refer(target);
                if (op != 0xe8 && target >= section.rva && target - section.rva < bytes.size()) far_jumps_.push_back({target, source});
            }
        }
        std::ranges::sort(far_jumps_);
    }
    static auto to(std::span<const Transfer> transfers, std::uint32_t target)
    {
        return std::ranges::equal_range(transfers, target, {}, &Transfer::target);
    }
    // Whether something jumps to a place, or bytes that nothing explains look like it. Functions share code, so such a
    // place can be in the middle of one. `code` is what the place reads as. The caller has found that it is code, so this
    // assumes that it reads right from there: bytes in the middle of one of its instructions are no jump. If the place is
    // in the middle of an instruction itself, that can be wrong.
    bool jumped_to(std::uint32_t target, const FunctionProposal* code = nullptr) const
    {
        if (!to(reached_.jumps(), target).empty()) return true;
        if (std::ranges::any_of(to(far_jumps_, target), [&](const Transfer& jump) { return !no_transfer(jump.source); })) return true;
        const auto* section = section_of(target);
        if (!section) return true;
        // Jumps with an 8-bit distance: 70-7f, e0-e3 and eb.
        const auto low = std::max<std::uint64_t>(section->rva, target > short_reach ? target - short_reach : 0);
        const auto high = std::min<std::uint64_t>(std::uint64_t{section->rva} + section->raw_size, target + short_reach);
        const auto bytes = image_.read(Rva{static_cast<std::uint32_t>(low)}, high - low);
        for (std::size_t at = 0; at + 2 <= bytes.size(); ++at) {
            const auto op = std::to_integer<unsigned>(bytes[at]);
            if ((op & 0xf0) != 0x70 && (op & 0xfc) != 0xe0 && op != 0xeb) continue;
            const auto source = static_cast<std::uint32_t>(low + at);
            if (source + 2 + std::int64_t{std::to_integer<std::int8_t>(bytes[at + 1])} != target) continue;
            if (code && std::ranges::any_of(code->executable, [&](const DiscoverySpan& span) { return source > span.start.value && source < span.end; })) continue;
            const auto found = instruction_at(source);
            if (!found || found->start.value == source) return true;
        }
        return false;
    }
    // The instruction at a place, with its operands.
    struct Decoded {
        ZydisDecodedInstruction ins;
        std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands;
    };
    std::optional<Decoded> decode(const DiscoverySpan& span) const
    {
        Decoded out;
        const auto bytes = image_.read(span.start, span.end - span.start.value);
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder_, bytes.data(), bytes.size(), &out.ins, out.operands.data()))) return {};
        return out;
    }
    // Whether the instruction that has an address reads or writes what is there. `lea`, `push` and `mov` with the address
    // as a number say nothing.
    bool reads_data(std::uint32_t field) const
    {
        const auto span = instruction_at(field);
        const auto code = span ? decode(*span) : std::nullopt;
        if (!code || code->ins.raw.disp.size != 32 || span->start.value + code->ins.raw.disp.offset != field) return false;
        return std::ranges::any_of(std::span(code->operands).first(code->ins.operand_count_visible), [](const ZydisDecodedOperand& operand) {
            return operand.type == ZYDIS_OPERAND_TYPE_MEMORY && operand.mem.type != ZYDIS_MEMOP_TYPE_AGEN;
        });
    }
    // Whether the bytes at a place that only a pointer leads to are a function, and not data between the code: a text, a
    // table of numbers or of addresses.
    bool looks_like_a_function(std::uint32_t entry, std::uint64_t end) const
    {
        const auto bytes = image_.read(Rva{entry}, end - entry);
        std::size_t text = 0;
        while (text < bytes.size() && ((bytes[text] >= std::byte{0x20} && bytes[text] < std::byte{0x7f}) || (bytes[text] >= std::byte{9} && bytes[text] <= std::byte{13}))) ++text;
        if (text >= 8 || (text < bytes.size() && bytes[text] == std::byte{})) return false;
        const auto code = index_.discover(image_, Rva{entry}, control_);
        if (code->limited || code->executable.empty()) return false;
        if (!std::ranges::all_of(code->tables, &DiscoveryTable::confirmed)) return false;
        if (std::ranges::any_of(code->exits, [&](const DiscoveryExit& exit) { return !readable(*code, exit); })) return false;
        // It has to end before the next name. Data can read as code up to there.
        if (std::ranges::any_of(code->edges, [&](const DiscoveryEdge& edge) { return edge.kind == DiscoveryEdgeKind::Fallthrough && edge.target.value >= end; })) return false;
        std::uint64_t last = entry;
        for (const auto& span : code->executable) {
            last = std::max(last, span.end);
            // `add [eax],al` is two zeros. A base relocation is always behind the first byte of an instruction.
            if (span.end - span.start.value == 2 && little16(image_.read(span.start, 2)) == 0) return false;
            for (auto field = std::ranges::lower_bound(tables_.fields, span.start.value >= 3 ? span.start.value - 3 : 0); field != tables_.fields.end() && *field < span.end; ++field)
                if (*field <= span.start.value || *field + std::uint64_t{4} > span.end) return false;
        }
        for (auto at = std::ranges::lower_bound(pointed_, entry, {}, &std::pair<std::uint32_t, std::uint32_t>::first); at != pointed_.end() && at->first < last; ++at)
            if (in_code(at->second) && reads_data(at->second)
                && std::ranges::none_of(code->tables, [&](const DiscoveryTable& table) { return at->first >= table.span.start.value && at->first < table.span.end; }))
                return false;
        return true;
    }

    // The first function in [begin, end) that the original itself shows, though it has no name: code outside
    // [from, begin) calls it, the startup code runs it, or data or an instruction elsewhere points to it.
    std::optional<Start> unnamed_start(std::uint32_t from, std::uint64_t begin, std::uint64_t end) const
    {
        auto found = startup_function(from, begin, begin, end);
        const auto calls = reached_.calls();
        for (auto at = std::ranges::lower_bound(calls, begin, {}, &detail::ReachedCode::Transfer::target); at != calls.end() && at->target < std::min<std::uint64_t>(end, found.value_or(~0u)); ++at)
            if (at->source < from || at->source >= begin) {
                found = at->target;
                break;
            }
        for (auto at = std::ranges::lower_bound(pointed_, begin, {}, &std::pair<std::uint32_t, std::uint32_t>::first); at != pointed_.end() && at->first < std::min<std::uint64_t>(end, found.value_or(~0u)); ++at)
            if ((at->second < from || at->second >= begin) && (!in_code(at->second) || in_instruction(at->second))
                && looks_like_a_function(at->first, end) && !jumped_to(at->first, index_.discover(image_, Rva{at->first}, control_).get())) {
                found = at->first;
                break;
            }
        if (!found) return {};
        Start start{*found, *found};
        if (!fill(begin, start.begin)) {
            // Its jump tables are in front of it.
            while (start.begin >= begin + 4 && relocated(start.begin - 4)) start.begin -= 4;
        }
        return start;
    }

    // The gap after the function, if the next thing that the mapping has is a function and only fill is in front of it.
    std::optional<Gap> filled_gap(const OriginalEndQuestion& asked, OriginalEndAnswer& result) const
    {
        const auto fail = [&](OriginalEnd reason, std::uint64_t rva, std::uint32_t bytes = 0) {
            result.end = reason;
            result.rva = static_cast<std::uint32_t>(rva);
            result.bytes = bytes;
            return std::optional<Gap>{};
        };
        for (auto at = std::ranges::upper_bound(entries_, asked.begin); at != entries_.end() && *at < asked.end; ++at)
            if (*at != asked.entry) return fail(OriginalEnd::NameInside, *at);
        const auto* section = section_of(asked.entry);
        if (!section || !(section->characteristics & executable)) return fail(OriginalEnd::CodeUnread, asked.entry);
        const auto stop = std::uint64_t{section->rva} + section->raw_size;
        if (asked.end > stop || !image_.file_offset(Rva{asked.entry}, asked.end - asked.entry)) return fail(OriginalEnd::CodeUnread, asked.entry);
        // The tables of a function can start inside the range that is asked about.
        const auto next = std::ranges::lower_bound(starts_, asked.end, {}, [](const Start& s) { return std::uint64_t{s.begin}; });
        const auto next_entry = std::ranges::lower_bound(entries_, asked.end);
        if (next_entry != entries_.end() && *next_entry < stop && (next == starts_.end() || next->begin > *next_entry)) return fail(OriginalEnd::NextTables, *next_entry);
        // Without a proof of its own tables, the code that they lead to can be missing.
        if (const auto* own = tables_.at(asked.entry); asked.begin != asked.entry && (!own || own->start() != asked.begin)) return fail(OriginalEnd::OwnTables, asked.begin);
        const bool last = next == starts_.end() || next->begin >= stop;
        const auto limit = last ? stop : std::uint64_t{next->begin};
        Gap gap{asked.begin, asked.entry, asked.end, last ? Start{static_cast<std::uint32_t>(stop), static_cast<std::uint32_t>(stop)} : *next};
        gap.last = last;
        if (!last) {
            result.next_rva = next->entry;
            result.next_name = next->symbol->name;
        }
        const auto rest = image_.read(Rva{static_cast<std::uint32_t>(asked.end)}, limit - asked.end);
        const bool zeros = last && std::ranges::all_of(std::span(rest).subspan(detail::compiler_fill_size(rest, asked.end, profile_, true)), [](std::byte b) { return b == std::byte{}; });
        if (!zeros && (last || !fill(asked.end, limit))) {
            if (const auto start = unnamed_start(asked.begin, asked.end, limit); start && fill(asked.end, start->begin)) {
                gap.next = *start;
                gap.last = false;
                result.next_rva = start->entry;
                result.next_name.clear();
                return gap;
            }
        } else {
            if (last) return gap;
            if (next->symbol->kind != SymbolKind::Function) return fail(OriginalEnd::NextOther, next->entry);
            // A recorded lead that the original's code doesn't prove says nothing about where the tables start.
            const auto* lead = tables_.at(next->entry);
            if (next->symbol->lead && (!lead || lead->size != next->symbol->lead)) return fail(OriginalEnd::NextTables, next->entry);
            return gap;
        }
        if (!last && next->symbol->kind == SymbolKind::Function && !next->symbol->lead)
            if (const auto* lead = tables_.at(next->entry); lead && lead->start() >= asked.end && fill(asked.end, lead->start()))
                return fail(OriginalEnd::JumpTables, lead->start(), lead->size);
        auto place = asked.end + detail::compiler_fill_size(rest, asked.end, profile_, true);
        // The tables of a function without a name. The function starts behind them.
        while (place + 4 < limit && relocated(place)) place += 4;
        return fail(OriginalEnd::UnnamedBytes, place, static_cast<std::uint32_t>(limit - place));
    }

    // One pass over the original. A 32-bit jump or call is looked for at every byte, so this finds each one that is there,
    // and can find some that are not.
    void find_uses(std::vector<Gap>& gaps)
    {
        // Each gets the gap that the target is in, that is in front of the target, or whose function has the target in it.
        const auto visit = [&](std::uint64_t target, const auto& in_gap, const auto& at_next, const auto& inside) {
            const auto after = std::ranges::upper_bound(gaps, target, {}, &Gap::end);
            for (auto gap = after; gap != gaps.end() && gap->entry < target; ++gap) inside(*gap);
            // Several names can be at one address, so several questions can have one end.
            for (auto gap = after; gap != gaps.begin();) {
                --gap;
                if (target > gap->next.entry) break;
                if (target < gap->next.begin) in_gap(*gap);
                else if (target == gap->next.entry) at_next(*gap);
            }
        };
        const auto nothing = [](Gap&) {};
        const auto base = std::uint64_t(image_.image_base());
        for (const auto& section : image_.sections()) {
            const auto size = std::min<std::uint64_t>(section.raw_size, image_.bytes().size() - std::min<std::uint64_t>(section.raw_offset, image_.bytes().size()));
            const auto bytes = image_.bytes().subspan(size ? static_cast<std::size_t>(section.raw_offset) : 0, static_cast<std::size_t>(size));
            const bool code = section.characteristics & executable;
            for (std::size_t at = 0; at + 4 <= bytes.size(); ++at) {
                if (at % 65536 == 0) detail::task_checkpoint(control_);
                const auto source = section.rva + static_cast<std::uint32_t>(at);
                // Without base relocations any four bytes can be an address.
                if (tables_.fields.empty())
                    if (const auto value = little32(bytes, at); value >= base)
                        visit(value - base, [&](Gap& gap) { gap.fill_pointer = source; }, nothing, [&](Gap& gap) { gap.inner_pointers.push_back(source); });
                if (!code) continue;
                const auto op = std::to_integer<unsigned>(bytes[at]);
                const bool two = op == 0x0f && (std::to_integer<unsigned>(bytes[at + 1]) & 0xf0) == 0x80;
                if ((op != 0xe8 && op != 0xe9 && !two) || at + 5 + two > bytes.size()) continue;
                const auto target = static_cast<std::uint32_t>(source + 5u + two + little32(bytes, at + 1 + two));
                // Another function starts where a call leads to, also when it has no name.
                const auto in_gap = [&](Gap& gap) { gap.gap_jumps.push_back(source); };
                if (op == 0xe8) visit(target, in_gap, [&](Gap& gap) { gap.calls.push_back(source); }, [&](Gap& gap) { gap.inner_calls.push_back(source); });
                else visit(target, in_gap, nothing, nothing);
            }
        }
        for (const auto field : tables_.fields) {
            if (!image_.file_offset(Rva{field}, 4)) continue;
            const auto value = little32(image_.read(Rva{field}, 4), 0);
            if (value < base) continue;
            visit(value - base, [&](Gap& gap) { gap.fill_pointer = field; }, [&](Gap& gap) { gap.pointers.push_back(field); },
                  [&](Gap& gap) { gap.inner_pointers.push_back(field); });
        }
    }

    void judge(const Gap& gap, OriginalEndAnswer& result) const
    {
        const auto fail = [&](OriginalEnd reason, std::uint32_t rva = 0) {
            result.end = reason;
            result.rva = rva;
        };
        const auto flow = flow_of(gap);
        if (flow.unread) return fail(OriginalEnd::CodeUnread, *flow.unread);
        if (flow.runs_on) return fail(OriginalEnd::CodeGoesOn, static_cast<std::uint32_t>(gap.end));
        // An assembler aligns the next function with fill that is a part of this one.
        const bool aligned = gap.end == gap.next.begin && assembler_fill(flow.last, gap.end);
        if (flow.last < gap.end && !aligned) return fail(OriginalEnd::CodeEndsBefore, static_cast<std::uint32_t>(flow.last));
        if (flow.last > gap.end) return fail(OriginalEnd::CodeGoesOn, static_cast<std::uint32_t>(gap.end));
        if (gap.fill_pointer) return fail(OriginalEnd::FillUsed, *gap.fill_pointer);
        for (const auto source : gap.gap_jumps)
            if (!no_transfer(source)) return fail(OriginalEnd::FillUsed, source);
        if (const auto source = short_jump_into(gap)) return fail(OriginalEnd::FillUsed, *source);
        for (const auto field : gap.inner_pointers) {
            const auto target = little32(image_.read(Rva{field}, 4), 0) - image_.image_base();
            if (own_slot(flow, field) || foreign_slot(field) || no_address(field) || own_label(gap, flow, field, target)) continue;
            return fail(OriginalEnd::StartInside, target);
        }
        for (const auto source : gap.inner_calls) {
            if (no_transfer(source)) continue;
            const auto target = source + 5 + little32(image_.read(Rva{source + 1}, 4), 0);
            // A function can call a part of its own code that it also runs into or jumps to.
            if (source >= gap.entry && source < gap.end && plainly_reached(flow, target)) continue;
            return certain(source) ? fail(OriginalEnd::StartInside, target) : fail(OriginalEnd::InsideUnclear, source);
        }
        const bool called = startup_function(gap.begin, gap.end, gap.next.entry, std::uint64_t{gap.next.entry} + 1) || next_is_called(gap, flow);
        if (flow.goes_on) return fail(OriginalEnd::OwnJump, gap.next.entry);
        // What this function jumps to can be a part of it, also when it has a name, is the same as a function of yours, or
        // has its address in a table. A jump to a computed address can lead anywhere.
        if (!gap.last && !called && (flow.computed || flow.jumps_next)) return fail(OriginalEnd::OwnJump, gap.next.entry);
        if (gap.last || called || !gap.next.symbol || same_function(gap) || next_is_pointed_to(gap, flow)) {
            result.end = OriginalEnd::Proven;
            result.fill = static_cast<std::uint32_t>(gap.next.begin - gap.end);
        } else if (const auto place = unclear_use(gap, flow)) fail(OriginalEnd::NextUnclear, *place);
        else fail(tables_.fields.empty() ? OriginalEnd::NoRelocations : OriginalEnd::NextUnused);
    }

    // The function that a place is in: the last one that starts before it.
    std::shared_ptr<const FunctionProposal> function_at(std::uint32_t rva) const
    {
        const auto after = std::ranges::upper_bound(entries_, rva);
        return after == entries_.begin() ? nullptr : index_.discover(image_, Rva{*std::prev(after)}, control_);
    }

    // The instruction that a place is in, if reached code has one there. A wrong name can start between the bytes of an
    // instruction, and everything read from there is wrong. So the original itself has to lead to the function's start.
    std::optional<DiscoverySpan> instruction_at(std::uint32_t rva) const
    {
        if (const auto found = reached_.instruction_at(rva)) return found;
        const auto after = std::ranges::upper_bound(entries_, rva);
        if (after == entries_.begin() || !referred_[static_cast<std::size_t>(after - entries_.begin() - 1)]) return {};
        const auto user = function_at(rva);
        const auto next = std::ranges::upper_bound(user->executable, rva, {}, [](const DiscoverySpan& span) { return span.start.value; });
        if (next == user->executable.begin() || std::prev(next)->end <= rva) return {};
        return *std::prev(next);
    }
    bool certain(std::uint32_t source) const
    {
        const auto found = instruction_at(source);
        return found && found->start.value == source;
    }

    // Whether an address in code is a part of an instruction. A slot of a jump table isn't.
    bool in_instruction(std::uint32_t field) const
    {
        const auto found = instruction_at(field);
        return found && field > found->start.value && field + std::uint64_t{4} <= found->end;
    }

    // Whether what looks like a 32-bit jump or call isn't one: it starts behind the first byte of an instruction, or an
    // address with a base relocation is in it. A distance never has one.
    bool no_transfer(std::uint32_t source) const
    {
        const auto size = std::to_integer<unsigned>(image_.read(Rva{source}, 1)[0]) == 0x0f ? 6u : 5u;
        const auto field = std::ranges::lower_bound(tables_.fields, source >= 3 ? source - 3 : 0);
        if (field != tables_.fields.end() && *field < source + size) return true;
        const auto found = instruction_at(source);
        return found && source > found->start.value;
    }

    // Whether the next function is the same as one of yours, so that it starts where the mapping says.
    bool same_function(const Gap& gap) const
    {
        const auto entry = gap.next.entry;
        if (std::ranges::binary_search(same_, entry)) return true;
        // Nothing but a jump could make code behind the fill a part of this function.
        return gap.end < gap.next.begin && std::ranges::binary_search(short_same_, entry) && !jumped_to(entry);
    }

    // Whether a slot belongs to the jump tables of any function. Watcom functions share code, so those can lead into others.
    bool foreign_slot(std::uint32_t field) const
    {
        const auto* lead = tables_.covering(field);
        return lead && std::ranges::binary_search(lead->slots(), field);
    }

    // Whether a slot belongs to the function's own jump tables. Those lead to its own code.
    static bool own_slot(const Flow& flow, std::uint32_t field)
    {
        return std::ranges::any_of(flow.code->tables, [&](const DiscoveryTable& table) {
            return table.confirmed && field >= table.span.start.value && field + std::uint64_t{4} <= table.span.end;
        });
    }

    // Whether the function's code gets to a place by itself, without a call and without taking its address.
    static bool plainly_reached(const Flow& flow, std::uint32_t target)
    {
        return std::ranges::any_of(flow.code->edges, [&](const DiscoveryEdge& edge) { return edge.kind != DiscoveryEdgeKind::Call && edge.target.value == target; });
    }

    static bool executes(const FunctionProposal& code, std::uint32_t rva)
    {
        return std::ranges::binary_search(code.executable, rva, {}, [](const DiscoverySpan& span) { return span.start.value; });
    }

    // Whether a place behind the next function is in one without a name: a call from elsewhere leads to its start, and its
    // code gets to the place.
    bool in_unnamed_function(const Gap& gap, const Flow& flow, std::uint32_t target) const
    {
        const auto calls = reached_.calls();
        for (auto at = std::ranges::upper_bound(calls, target, {}, &detail::ReachedCode::Transfer::target); at != calls.begin();) {
            if ((--at)->target <= gap.next.entry) return false;
            if (at->source < gap.begin || at->source >= flow.next_end) return executes(*index_.discover(image_, Rva{at->target}, control_), target);
        }
        return false;
    }

    // Where code of the function can start behind a name in front of a place that it jumps to. The code of a function that
    // starts at the name is no part of it, if neither of them gets into the other.
    std::uint32_t behind_function(const Flow& flow, std::uint32_t name, std::uint32_t target) const
    {
        if (executes(*flow.code, name)) return name;
        const auto code = index_.discover(image_, Rva{name}, control_);
        if (executes(*code, target)) return name;
        std::uint64_t end = name;
        for (const auto& span : code->executable) // In order of their addresses.
            if (span.start.value <= end && span.end > end) end = span.end;
        return end > target ? name : static_cast<std::uint32_t>(end);
    }

    // Looks at the places at or behind the next function's start that the function jumps to.
    void look_behind(const Gap& gap, Flow& flow) const
    {
        const auto after = std::ranges::upper_bound(entries_, gap.next.entry);
        flow.next_end = after == entries_.end() ? ~std::uint64_t{0} : *after;
        for (const auto& edge : flow.code->edges) {
            const auto target = edge.target.value;
            if ((edge.kind != DiscoveryEdgeKind::Branch && edge.kind != DiscoveryEdgeKind::Table) || target < gap.next.entry) continue;
            // The names behind the next one can be in this function too. Only a function's start is no part of it.
            const auto name = std::ranges::upper_bound(entries_, target);
            if (target < flow.next_end) flow.jumps_next = true;
            else if (*std::prev(name) != target) {
                flow.jumps_next = true;
                flow.behind.emplace_back(behind_function(flow, *std::prev(name), target), name == entries_.end() ? ~std::uint64_t{0} : *name);
            }
            // Watcom functions share code. But if the function there doesn't reach it, it can only belong to this one.
            if (target > gap.next.entry && target < flow.next_end && !executes(*index_.discover(image_, Rva{gap.next.entry}, control_), target)
                && !in_unnamed_function(gap, flow, target)) flow.goes_on = true;
        }
    }

    // Whether the function uses the address of a place in its own code: it gets there by itself too, or jumps to addresses.
    bool own_label(const Gap& gap, const Flow& flow, std::uint32_t field, std::uint32_t target) const
    {
        if (field < gap.begin || field >= gap.end || !in_code(field)) return false;
        const auto at = std::ranges::upper_bound(flow.code->executable, field, {}, [](const DiscoverySpan& span) { return span.start.value; });
        if (at == flow.code->executable.begin() || std::prev(at)->end < field + std::uint64_t{4}) return false;
        return flow.computed || plainly_reached(flow, target);
    }

    // Whether four bytes of code can't be an address, for an original without base relocations. An address in an
    // instruction is at its end, or has only an immediate of 1, 2 or 4 bytes behind it.
    bool no_address(std::uint32_t field) const
    {
        if (!tables_.fields.empty()) return false;
        const auto found = instruction_at(field);
        if (!found) return false;
        const auto end = field + std::uint64_t{4};
        return end > found->end || found->end - end == 3 || found->end - end > 4;
    }

    // Follows the function's code from its entry, and from the places in it whose addresses it uses if it jumps to one.
    Flow flow_of(const Gap& gap) const
    {
        Flow flow;
        flow.code = index_.discover(image_, Rva{gap.entry}, control_);
        const auto jumps = [&] {
            return std::ranges::any_of(flow.code->exits, [&](const DiscoveryExit& exit) {
                return exit.kind == DiscoveryExitKind::Return ? pushed_return(*flow.code, exit.source.value)
                                                              : exit.kind == DiscoveryExitKind::Indirect && !comes_back(*flow.code, exit);
            });
        };
        flow.computed = jumps();
        std::set<std::uint32_t> labels;
        for (bool more = flow.computed; more;) {
            more = false;
            for (auto field = std::ranges::lower_bound(tables_.fields, gap.entry); field != tables_.fields.end() && *field < gap.end; ++field) {
                const auto target = std::uint64_t{little32(image_.read(Rva{*field}, 4), 0)} - image_.image_base();
                if (target <= gap.entry || target >= gap.end || !own_label(gap, flow, *field, static_cast<std::uint32_t>(target))) continue;
                more = labels.insert(static_cast<std::uint32_t>(target)).second || more;
            }
            if (!more) break;
            std::vector<Rva> roots{Rva{gap.entry}};
            for (const auto label : labels) roots.push_back(Rva{label});
            detail::CodeAnalysis analysis(index_.model(), image_, Rva{gap.entry}, detail::WalkPolicy::Function, {}, std::move(roots), index_.metadata(), control_);
            while (!analysis.advance(256, control_)) {}
            flow.code = std::make_shared<const FunctionProposal>(analysis.result());
        }
        const auto& found = *flow.code;
        for (const auto& span : found.executable) flow.last = std::max(flow.last, span.end);
        if (found.limited || found.executable.empty()) flow.unread = gap.entry;
        for (const auto& table : found.tables)
            if (!table.confirmed && !flow.unread) flow.unread = table.dispatch.value;
        for (const auto& edge : found.edges)
            // A Watcom function can run into the next one. It ends where that one starts.
            if (edge.kind == DiscoveryEdgeKind::Fallthrough && edge.target.value >= gap.end) {
                if (edge.target.value == gap.end && gap.next.entry == gap.end && !gap.last) flow.runs_into_next = true;
                else flow.runs_on = true;
            }
        for (const auto& exit : found.exits)
            if (!readable(found, exit) && !flow.unread) flow.unread = exit.source.value;
        if (!gap.last) look_behind(gap, flow);
        return flow;
    }
    // Whether a `ret` goes to an address that the instruction in front of it pushed: a register, a value from memory or an
    // address of the original.
    bool pushed_return(const FunctionProposal& code, std::uint32_t source) const
    {
        const auto pushed = [&](std::uint32_t before) {
            const auto next = std::ranges::lower_bound(code.executable, before, {}, [](const DiscoverySpan& span) { return span.start.value; });
            if (next == code.executable.begin() || std::prev(next)->end != before) return false;
            const auto& span = *std::prev(next);
            const auto push = decode(span);
            if (!push || push->ins.mnemonic != ZYDIS_MNEMONIC_PUSH) return false;
            if (push->operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return true;
            if (!tables_.fields.empty()) {
                const auto field = std::ranges::upper_bound(tables_.fields, span.start.value);
                return field != tables_.fields.end() && *field < span.end;
            }
            const auto value = push->operands[0].imm.value.u & 0xffffffff;
            return value >= image_.image_base() && section_of(value - image_.image_base()) && in_code(static_cast<std::uint32_t>(value - image_.image_base()));
        };
        return pushed(source) || std::ranges::any_of(code.edges, [&](const DiscoveryEdge& edge) {
            return edge.kind == DiscoveryEdgeKind::Branch && edge.target.value == source && pushed(edge.source.value);
        });
    }
    // Whether nothing about a place where the code leaves the function is unknown, apart from where a computed jump leads.
    static bool readable(const FunctionProposal& code, const DiscoveryExit& exit)
    {
        switch (exit.kind) {
        case DiscoveryExitKind::Return:
        case DiscoveryExitKind::Trap:
        case DiscoveryExitKind::KnownFunction:
        case DiscoveryExitKind::SharedCode:
        // A call through a pointer comes back. A jump through one makes the flow `computed`.
        case DiscoveryExitKind::Indirect: return true;
        // Watcom functions share code, so a jump can lead into the middle of another function.
        case DiscoveryExitKind::Detached:
            return std::ranges::any_of(code.edges, [&](const DiscoveryEdge& edge) {
                return edge.kind == DiscoveryEdgeKind::Branch && edge.source == exit.source && (!exit.target || edge.target == *exit.target);
            });
        default: return false;
        }
    }
    static bool comes_back(const FunctionProposal& code, const DiscoveryExit& exit)
    {
        return std::ranges::any_of(code.edges, [&](const DiscoveryEdge& edge) { return edge.kind == DiscoveryEdgeKind::Fallthrough && edge.source == exit.source; });
    }

    // The search for 32-bit jumps doesn't see short ones. Those can only come from the functions around the gap.
    std::optional<std::uint32_t> short_jump_into(const Gap& gap) const
    {
        if (gap.end == gap.next.begin) return {};
        const auto jumps = reached_.jumps();
        if (const auto at = std::ranges::lower_bound(jumps, gap.end, {}, &detail::ReachedCode::Transfer::target); at != jumps.end() && at->target < gap.next.begin) return at->source;
        const auto low = gap.end > short_reach ? gap.end - short_reach : 0;
        auto at = std::ranges::upper_bound(entries_, low);
        if (at != entries_.begin()) --at;
        for (; at != entries_.end() && *at < gap.next.entry + short_reach; ++at)
            for (const auto& edge : index_.discover(image_, Rva{*at}, control_)->edges)
                if (edge.kind != DiscoveryEdgeKind::Fallthrough && edge.target.value >= gap.end && edge.target.value < gap.next.begin) return edge.source.value;
        return {};
    }

    // If a function runs or jumps into the next one, or jumps to a computed address, the next one can be a part of it. Then
    // calls and pointers from either of them say nothing.
    static bool from_outside(const Gap& gap, const Flow& flow, std::uint32_t source)
    {
        if (!flow.computed && !flow.jumps_next && !plainly_reached(flow, gap.next.entry)) return true;
        return source < gap.begin || (source >= gap.end && source >= flow.next_end
            && std::ranges::none_of(flow.behind, [&](const auto& part) { return source >= part.first && source < part.second; }));
    }
    // A function can also use the address of a part of itself in ways that the code analysis can't follow.
    static bool points_from_outside(const Gap& gap, const Flow& flow, std::uint32_t field)
    {
        return (field < gap.begin || field >= gap.end) && from_outside(gap, flow, field);
    }

    // A name alone doesn't say that a function starts there: it can be on a part of the function before it that only
    // other functions jump to. A call from code that some function reaches does.
    bool next_is_called(const Gap& gap, const Flow& flow) const
    {
        const auto counts = [&](std::uint32_t source) { return from_outside(gap, flow, source); };
        for (const auto& call : to(reached_.calls(), gap.next.entry))
            if (counts(call.source)) return true;
        for (const auto source : gap.calls)
            if (counts(source))
                if (const auto caller = function_at(source))
                    for (const auto& edge : caller->edges)
                        if (edge.kind == DiscoveryEdgeKind::Call && edge.source.value == source && edge.target.value == gap.next.entry) return true;
        return false;
    }
    // So does a pointer outside jump tables.
    bool next_is_pointed_to(const Gap& gap, const Flow& flow) const
    {
        for (const auto field : gap.pointers)
            if (points_from_outside(gap, flow, field) && (!in_code(field) || (in_instruction(field) && !reads_data(field)))) return true;
        return false;
    }

    // The first place that may call or point to the next function, but where the code analysis doesn't get to.
    std::optional<std::uint32_t> unclear_use(const Gap& gap, const Flow& flow) const
    {
        for (const auto source : gap.calls)
            if (from_outside(gap, flow, source) && !no_transfer(source)) return source;
        for (const auto field : gap.pointers) {
            if (!points_from_outside(gap, flow, field)) continue;
            const auto user = function_at(field);
            const bool slot = tables_.covering(field) || (user && std::ranges::any_of(user->tables, [&](const DiscoveryTable& table) {
                return field >= table.span.start.value && field < table.span.end;
            }));
            if (!slot) return field;
        }
        return {};
    }
};
} // namespace

std::string_view original_end_reason(OriginalEnd end) noexcept
{
    switch (end) {
    case OriginalEnd::UnnamedBytes: return "unnamed-bytes";
    case OriginalEnd::JumpTables: return "jump-tables";
    case OriginalEnd::NextTables: return "next-tables";
    case OriginalEnd::NextOther: return "next-other";
    case OriginalEnd::FillUsed: return "fill-used";
    case OriginalEnd::NextUnused: return "next-unused";
    case OriginalEnd::NextUnclear: return "next-unclear";
    case OriginalEnd::NoRelocations: return "no-relocations";
    case OriginalEnd::OwnJump: return "own-jump";
    case OriginalEnd::NameInside: return "name-inside";
    case OriginalEnd::StartInside: return "start-inside";
    case OriginalEnd::InsideUnclear: return "inside-unclear";
    case OriginalEnd::OwnTables: return "own-tables";
    case OriginalEnd::CodeUnread: return "code-unread";
    case OriginalEnd::CodeEndsBefore: return "code-ends-before";
    case OriginalEnd::CodeGoesOn: return "code-goes-on";
    case OriginalEnd::NotAsked:
    case OriginalEnd::Proven: break;
    }
    return {};
}

std::vector<OriginalEndAnswer> original_ends(const ProjectReadView& model, const PeImage& image, const detail::TableLeads& tables,
                                             const detail::NamedSymbolIndex& index, std::span<const OriginalEndQuestion> questions,
                                             std::span<const SameFunction> same, const NativeTaskControl* control)
{
    const auto profile = toolchain_profile(model.toolchain());
    if (questions.empty() || !profile.function_fill.alignment || profile.jump_tables != JumpTables::BeforeFunction)
        return std::vector<OriginalEndAnswer>(questions.size());
    return Ends(model, image, tables, index, same, control).answer(questions);
}
} // namespace diffzilla::diff
