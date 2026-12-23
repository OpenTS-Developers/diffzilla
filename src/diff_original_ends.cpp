#include "diff_original_ends.hpp"
#include "compiler_fill.hpp"
#include "named_index.hpp"
#include "table_leads.hpp"
#include <algorithm>
#include <map>

namespace diffzilla::diff {
namespace {
constexpr std::uint32_t executable = 0x20000000;
// A `jmp` or `jcc` with an 8-bit distance reaches this far.
constexpr std::uint64_t short_reach = 130;
// Finding that a call is real takes an analysis of the function it is in, so only so many are tried.
constexpr std::size_t uses_tried = 64;

struct Start {
    std::uint32_t begin = 0, entry = 0;
    const ProjectSymbol* symbol = nullptr;
};
// The bytes between a function and the next one, [end, next.begin), and what refers to them or to the next one.
struct Gap {
    std::uint32_t entry = 0; // Of the function.
    std::uint64_t end = 0;
    Start next;
    std::size_t question = 0;
    bool refused = false; // Something refers to the gap, or calls or points into the function.
    std::vector<std::uint32_t> calls, pointers; // Where something may call or point to `next`.
    std::vector<std::uint32_t> inner_pointers;  // Where code has, or may have, an address inside the function.
    std::vector<std::uint32_t> unwanted;        // Where something may jump into the gap, or call into the function.
};
std::uint32_t little32(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (n * 8);
    return value;
}

class Ends {
public:
    Ends(const ProjectReadView& model, const PeImage& image, const detail::TableLeads& tables,
         const detail::NamedSymbolIndex& index, const NativeTaskControl* control)
        : image_(image), tables_(tables), index_(index), control_(control), profile_(toolchain_profile(model.toolchain()))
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
        std::ranges::sort(entries_);
        entries_.erase(std::unique(entries_.begin(), entries_.end()), entries_.end());
        referred_.resize(entries_.size());
        refer(image.entry_point().value);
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
            auto& result = out[gap.question];
            if (gap.refused || !code_ends_here(questions[gap.question]) || short_jump_into(gap)
                || !std::ranges::all_of(gap.inner_pointers, [&](std::uint32_t field) { return own_slot(gap, field) || no_address(field); })
                || !std::ranges::all_of(gap.unwanted, [&](std::uint32_t source) { return inside_instruction(source); })) continue;
            if (next_is_a_function(gap)) {
                result.end = OriginalEnd::Proven;
                result.fill = static_cast<std::uint32_t>(gap.next.begin - gap.end);
            } else if (const auto place = unclear_use(gap)) {
                result.end = OriginalEnd::NextUnclear;
                result.rva = *place;
            } else result.end = tables_.fields.empty() ? OriginalEnd::NoRelocations : OriginalEnd::NextUnused;
        }
        return out;
    }

private:
    const PeImage& image_;
    const detail::TableLeads& tables_;
    const detail::NamedSymbolIndex& index_;
    const NativeTaskControl* control_;
    ToolchainProfile profile_;
    std::vector<Start> starts_;
    std::vector<std::uint32_t> entries_;
    std::vector<bool> referred_; // Whether something in the original leads to each entry.

    void refer(std::uint64_t target)
    {
        const auto at = std::ranges::lower_bound(entries_, target);
        if (at != entries_.end() && *at == target) referred_[static_cast<std::size_t>(at - entries_.begin())] = true;
    }
    const ImageSection* section_of(std::uint64_t rva) const
    {
        for (const auto& section : image_.sections())
            if (rva >= section.rva && rva - section.rva < std::max(section.virtual_size, section.raw_size)) return &section;
        return nullptr;
    }
    bool fill(std::uint64_t begin, std::uint64_t end) const
    {
        return begin == end || detail::compiler_fill(image_.read(Rva{static_cast<std::uint32_t>(begin)}, end - begin), begin, profile_, true);
    }

    // The gap after the function, if the next thing that the mapping has is a function and only fill is in front of it.
    std::optional<Gap> filled_gap(const OriginalEndQuestion& asked, OriginalEndAnswer& result) const
    {
        const auto inside = std::ranges::upper_bound(entries_, asked.begin);
        for (auto at = inside; at != entries_.end() && *at < asked.end; ++at)
            if (*at != asked.entry) return {};
        const auto next = std::ranges::lower_bound(starts_, asked.end, {}, [](const Start& s) { return std::uint64_t{s.begin}; });
        // The tables of a function can start inside the range that is asked about.
        if (next == starts_.end() || next->symbol->kind != SymbolKind::Function
            || *std::ranges::lower_bound(entries_, asked.end) != next->entry) return {};
        const auto* section = section_of(asked.entry);
        if (!section || !(section->characteristics & executable)
            || !image_.file_offset(Rva{static_cast<std::uint32_t>(asked.end)}, std::max<std::uint64_t>(next->entry - asked.end, 1)))
            return {};
        result.next_rva = next->entry;
        result.next_name = next->symbol->name;
        // Without a proof of its own tables, the code that they lead to can be missing.
        if (const auto* own = tables_.at(asked.entry); asked.begin != asked.entry && (!own || own->start() != asked.begin)) return {};
        const auto* lead = tables_.at(next->entry);
        // A recorded lead that the original's code doesn't prove says nothing about where the tables start.
        if (next->symbol->lead && (!lead || lead->size != next->symbol->lead)) return {};
        if (fill(asked.end, next->begin)) return Gap{asked.entry, asked.end, *next};
        if (lead && !next->symbol->lead && lead->start() >= asked.end && fill(asked.end, lead->start())) {
            result.end = OriginalEnd::JumpTables;
            result.rva = lead->start();
            result.bytes = lead->size;
            return {};
        }
        const auto rest = image_.read(Rva{static_cast<std::uint32_t>(asked.end)}, next->begin - asked.end);
        const auto filled = detail::compiler_fill_size(rest, asked.end, profile_, true);
        result.end = OriginalEnd::UnnamedBytes;
        result.rva = static_cast<std::uint32_t>(asked.end + filled);
        result.bytes = static_cast<std::uint32_t>(rest.size() - filled);
        return {};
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
        const auto refuse = [](Gap& gap) { gap.refused = true; };
        const auto base = std::uint64_t(image_.image_base());
        for (const auto& section : image_.sections()) {
            const auto size = std::min<std::uint64_t>(section.raw_size, image_.bytes().size() - std::min<std::uint64_t>(section.raw_offset, image_.bytes().size()));
            const auto bytes = image_.bytes().subspan(size ? static_cast<std::size_t>(section.raw_offset) : 0, static_cast<std::size_t>(size));
            const bool code = section.characteristics & executable;
            for (std::size_t at = 0; at + 4 <= bytes.size(); ++at) {
                if (at % 65536 == 0) detail::task_checkpoint(control_);
                // Without base relocations any four bytes can be an address.
                if (tables_.fields.empty())
                    if (const auto value = little32(bytes, at); value >= base) {
                        if (code) visit(value - base, refuse, nothing, [&](Gap& gap) { gap.inner_pointers.push_back(section.rva + static_cast<std::uint32_t>(at)); });
                        else visit(value - base, refuse, nothing, refuse);
                    }
                if (!code) continue;
                const auto op = std::to_integer<unsigned>(bytes[at]);
                const bool two = op == 0x0f && (std::to_integer<unsigned>(bytes[at + 1]) & 0xf0) == 0x80;
                if ((op != 0xe8 && op != 0xe9 && !two) || at + 5 + two > bytes.size()) continue;
                const auto source = section.rva + static_cast<std::uint32_t>(at);
                const auto target = static_cast<std::uint32_t>(source + 5u + two + little32(bytes, at + 1 + two));
                refer(target);
                // Another function starts where a call leads to, also when it has no name.
                const auto doubt = [&](Gap& gap) { gap.unwanted.push_back(source); };
                if (op == 0xe8) visit(target, doubt, [&](Gap& gap) { gap.calls.push_back(source); }, doubt);
                else visit(target, doubt, nothing, nothing);
            }
        }
        for (const auto field : tables_.fields) {
            if (!image_.file_offset(Rva{field}, 4)) continue;
            const auto value = little32(image_.read(Rva{field}, 4), 0);
            if (value < base) continue;
            const auto* section = section_of(field);
            const bool code = !section || section->characteristics & executable;
            refer(value - base);
            visit(value - base, refuse, [&](Gap& gap) { gap.pointers.push_back(field); }, [&](Gap& gap) {
                if (code) gap.inner_pointers.push_back(field);
                else gap.refused = true;
            });
        }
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
        const auto after = std::ranges::upper_bound(entries_, rva);
        if (after == entries_.begin() || !referred_[static_cast<std::size_t>(after - entries_.begin() - 1)]) return {};
        const auto user = function_at(rva);
        const auto next = std::ranges::upper_bound(user->executable, rva, {}, [](const DiscoverySpan& span) { return span.start.value; });
        if (next == user->executable.begin() || std::prev(next)->end <= rva) return {};
        return *std::prev(next);
    }

    // Whether an address in code is a part of an instruction. A slot of a jump table isn't.
    bool in_instruction(std::uint32_t field) const
    {
        const auto found = instruction_at(field);
        return found && field > found->start.value && field + std::uint64_t{4} <= found->end;
    }

    // Whether a place is behind the first byte of an instruction, so that what looks like a jump or a call there is none.
    bool inside_instruction(std::uint32_t rva) const
    {
        const auto found = instruction_at(rva);
        return found && rva > found->start.value;
    }

    // Whether a slot belongs to the function's own jump tables. Those lead to its own code.
    bool own_slot(const Gap& gap, std::uint32_t field) const
    {
        return std::ranges::any_of(index_.discover(image_, Rva{gap.entry}, control_)->tables, [&](const DiscoveryTable& table) {
            return field >= table.span.start.value && field + std::uint64_t{4} <= table.span.end;
        });
    }

    // Whether four bytes of code can't be an address, for an original without base relocations. An address in an
    // instruction is at its end, or has only an immediate of 1, 2 or 4 bytes behind it.
    bool no_address(std::uint32_t field) const
    {
        const auto found = instruction_at(field);
        if (!found) return false;
        const auto end = field + std::uint64_t{4};
        return end > found->end || found->end - end == 3 || found->end - end > 4;
    }

    // Every path from the entry stops before `end`, and the last instruction that a path reaches ends there.
    bool code_ends_here(const OriginalEndQuestion& asked) const
    {
        const auto found = index_.discover(image_, Rva{asked.entry}, control_);
        if (found->limited || found->executable.empty() || !std::ranges::all_of(found->tables, &DiscoveryTable::confirmed)) return false;
        std::uint64_t last = 0;
        for (const auto& span : found->executable) last = std::max(last, span.end);
        if (last != asked.end) return false;
        if (std::ranges::any_of(found->edges, [&](const DiscoveryEdge& edge) {
                return edge.kind == DiscoveryEdgeKind::Fallthrough && edge.target.value >= asked.end;
            })) return false;
        const auto edge_of = [&](const DiscoveryExit& exit, DiscoveryEdgeKind kind) {
            return std::ranges::any_of(found->edges, [&](const DiscoveryEdge& edge) {
                return edge.kind == kind && edge.source == exit.source && (!exit.target || edge.target == *exit.target);
            });
        };
        return std::ranges::all_of(found->exits, [&](const DiscoveryExit& exit) {
            switch (exit.kind) {
            case DiscoveryExitKind::Return:
            case DiscoveryExitKind::Trap:
            case DiscoveryExitKind::KnownFunction:
            case DiscoveryExitKind::SharedCode: return true;
            // Watcom functions share code, so a jump can lead into the middle of another function.
            case DiscoveryExitKind::Detached: return edge_of(exit, DiscoveryEdgeKind::Branch);
            // A call through a pointer comes back. A jump through one doesn't.
            case DiscoveryExitKind::Indirect: return edge_of(exit, DiscoveryEdgeKind::Fallthrough);
            default: return false;
            }
        });
    }

    // The search for 32-bit jumps doesn't see short ones. Those can only come from the functions around the gap.
    bool short_jump_into(const Gap& gap) const
    {
        if (gap.end == gap.next.begin) return false;
        const auto low = gap.end > short_reach ? gap.end - short_reach : 0;
        auto at = std::ranges::upper_bound(entries_, low);
        if (at != entries_.begin()) --at;
        for (; at != entries_.end() && *at < gap.next.entry + short_reach; ++at)
            for (const auto& edge : index_.discover(image_, Rva{*at}, control_)->edges)
                if (edge.kind != DiscoveryEdgeKind::Fallthrough && edge.target.value >= gap.end && edge.target.value < gap.next.begin) return true;
        return false;
    }

    // A name alone doesn't say that a function starts there: it can be on a part of the function before it that only
    // other functions jump to. A call from code that some function reaches does, and so does a pointer outside jump tables.
    bool next_is_a_function(const Gap& gap) const
    {
        for (std::size_t n = 0; n < std::min(gap.calls.size(), uses_tried); ++n)
            if (const auto caller = function_at(gap.calls[n]))
                for (const auto& edge : caller->edges)
                    if (edge.kind == DiscoveryEdgeKind::Call && edge.target.value == gap.next.entry) return true;
        for (std::size_t n = 0; n < std::min(gap.pointers.size(), uses_tried); ++n) {
            const auto field = gap.pointers[n];
            const auto* section = section_of(field);
            if (section && !(section->characteristics & executable)) return true;
            if (in_instruction(field)) return true;
        }
        return false;
    }

    // The first place that may call or point to the next function, but where the code analysis doesn't get to.
    std::optional<std::uint32_t> unclear_use(const Gap& gap) const
    {
        for (const auto source : gap.calls)
            if (!inside_instruction(source)) return source;
        for (const auto field : gap.pointers) {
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
    case OriginalEnd::NextUnused: return "next-unused";
    case OriginalEnd::NextUnclear: return "next-unclear";
    case OriginalEnd::NoRelocations: return "no-relocations";
    case OriginalEnd::Unproven:
    case OriginalEnd::Proven: break;
    }
    return {};
}

std::vector<OriginalEndAnswer> original_ends(const ProjectReadView& model, const PeImage& image, const detail::TableLeads& tables,
                                             const detail::NamedSymbolIndex& index, std::span<const OriginalEndQuestion> questions,
                                             const NativeTaskControl* control)
{
    const auto profile = toolchain_profile(model.toolchain());
    if (questions.empty() || !profile.function_fill.alignment || profile.jump_tables != JumpTables::BeforeFunction)
        return std::vector<OriginalEndAnswer>(questions.size());
    return Ends(model, image, tables, index, control).answer(questions);
}
} // namespace diffzilla::diff
