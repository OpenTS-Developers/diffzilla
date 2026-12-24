#include "reached_code.hpp"
#include "table_leads.hpp"
#include "x86_decoder.hpp"
#include <algorithm>
#include <array>

namespace diffzilla::detail {
namespace {
constexpr std::uint32_t executable = 0x20000000;
constexpr std::uint8_t disputed = 0x80; // Set in the length of an instruction that other reached code overlaps.
constexpr std::uint32_t longest = 15;

std::uint32_t little32(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (n * 8);
    return value;
}
std::span<const std::byte> stored(const PeImage& image, const ImageSection& section)
{
    const auto file = image.bytes();
    if (section.raw_offset >= file.size()) return {};
    return file.subspan(section.raw_offset, std::min<std::size_t>(section.raw_size, file.size() - section.raw_offset));
}
bool in_code(const PeImage& image, std::uint64_t rva)
{
    return std::ranges::any_of(image.sections(), [&](const ImageSection& s) {
        return s.characteristics & executable && rva >= s.rva && rva - s.rva < s.raw_size;
    });
}
} // namespace

std::vector<std::uint32_t> startup_functions(const PeImage& image, std::span<const std::uint32_t> fields)
{
    std::vector<std::uint32_t> found;
    for (const auto& list : startup_lists(image, fields)) found.insert(found.end(), list.functions.begin(), list.functions.end());
    std::ranges::sort(found);
    found.erase(std::unique(found.begin(), found.end()), found.end());
    return found;
}

std::vector<StartupList> startup_lists(const PeImage& image, std::span<const std::uint32_t> fields)
{
    // Type 0 is a near function, 1 a far one, and 2 marks a record that has run. Priorities go up to 255.
    constexpr std::uint32_t size = 6, address = 2;
    constexpr std::size_t least = 3;
    std::vector<StartupList> found;
    for (const auto& section : image.sections()) {
        if (section.characteristics & executable) continue;
        const auto bytes = stored(image, section);
        const auto function = [&](std::uint32_t field) -> std::optional<std::uint32_t> {
            const auto at = std::uint64_t{field} - section.rva;
            if (field < section.rva + address || at + 4 > bytes.size() || std::to_integer<unsigned>(bytes[at - address]) != 0) return {};
            const auto value = little32(bytes, at);
            if (value < image.image_base() || !in_code(image, value - image.image_base())) return {};
            return value - image.image_base();
        };
        StartupList run;
        std::uint32_t last = 0;
        const auto finish = [&] {
            run.end = last + 4;
            if (run.functions.size() >= least) found.push_back(run);
            run.functions.clear();
        };
        for (auto at = std::ranges::lower_bound(fields, section.rva); at != fields.end() && *at - section.rva < bytes.size(); ++at) {
            const auto target = function(*at);
            if (!run.functions.empty() && (*at - last != size || !target)) finish();
            if (target) {
                if (run.functions.empty()) run.begin = *at - address;
                run.functions.push_back(*target);
                last = *at;
            }
        }
        finish();
    }
    return found;
}

ReachedCode::ReachedCode(const PeImage& image, const TableLeads& tables, std::span<const std::uint32_t> roots,
                         const NativeTaskControl* control)
{
    std::vector<std::span<const std::byte>> bytes;
    for (const auto& section : image.sections())
        if (section.characteristics & executable) {
            bytes.push_back(stored(image, section));
            blocks_.push_back({section.rva, std::vector<std::uint8_t>(bytes.back().size())});
        }
    const auto decoder = code_decoder();
    const auto base = std::uint64_t{image.image_base()};
    const auto& fields = tables.fields;
    std::vector<std::uint32_t> pending(roots.begin(), roots.end());

    struct Step {
        std::uint32_t at = 0;
        std::uint8_t length = 0;
        bool call = false;
        std::optional<std::uint32_t> target; // Of a direct jump or call.
        std::optional<std::uint32_t> table;  // Of a jump through a table.
    };
    std::vector<Step> run;
    for (std::size_t done = 0; !pending.empty(); ++done) {
        if (done % 256 == 0) task_checkpoint(control);
        const auto start = pending.back();
        pending.pop_back();
        const auto block = std::ranges::find_if(blocks_, [&](const Block& b) { return start >= b.rva && start - b.rva < b.lengths.size(); });
        if (block == blocks_.end()) continue;
        const auto code = bytes[static_cast<std::size_t>(block - blocks_.begin())];
        auto& lengths = block->lengths;
        run.clear();
        bool good = false;
        for (std::size_t at = start - block->rva; at < code.size();) {
            if (lengths[at]) {
                good = true;
                break;
            }
            // Inside or over an instruction that is there already: one of the two is wrong.
            bool clash = false;
            const auto dispute = [&](std::size_t other) {
                lengths[other] |= disputed;
                clash = true;
            };
            for (std::size_t back = 1; back < longest && back <= at; ++back)
                if ((lengths[at - back] & ~disputed) > static_cast<int>(back)) dispute(at - back);
            ZydisDecodedInstruction ins;
            std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code.data() + at, std::min<std::size_t>(longest, code.size() - at), &ins, operands.data()))) break;
            for (std::size_t next = 1; next < ins.length && at + next < lengths.size(); ++next)
                if (lengths[at + next]) dispute(at + next);
            if (clash) break;
            const auto rva = block->rva + static_cast<std::uint32_t>(at);
            // A base relocation is only in a 32-bit address or number of an instruction.
            bool relocated = true;
            for (auto field = std::ranges::lower_bound(fields, rva >= 3 ? rva - 3 : 0); field != fields.end() && *field < rva + ins.length; ++field) {
                const auto place = std::int64_t{*field} - rva;
                const bool number = std::ranges::any_of(ins.raw.imm, [&](const auto& imm) { return imm.size == 32 && imm.offset == place && !imm.is_relative; });
                relocated = relocated && (number || (ins.raw.disp.size == 32 && ins.raw.disp.offset == place));
            }
            if (!relocated) break;
            Step step{rva, ins.length};
            const auto category = ins.meta.category;
            step.call = category == ZYDIS_CATEGORY_CALL;
            const bool jump = category == ZYDIS_CATEGORY_UNCOND_BR || category == ZYDIS_CATEGORY_COND_BR;
            if (step.call || jump)
                for (unsigned n = 0; n < ins.operand_count_visible; ++n) {
                    ZyanU64 to = 0;
                    if (operands[n].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operands[n].imm.is_relative) {
                        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &operands[n], base + rva, &to)) && to >= base) step.target = static_cast<std::uint32_t>(to - base);
                    } else if (jump && operands[n].type == ZYDIS_OPERAND_TYPE_MEMORY && ins.raw.disp.size == 32
                               && std::ranges::binary_search(fields, rva + ins.raw.disp.offset)) {
                        const auto table = static_cast<std::uint32_t>(ins.raw.disp.value);
                        if (table >= base) step.table = static_cast<std::uint32_t>(table - base);
                    }
                }
            run.push_back(step);
            const bool stops = category == ZYDIS_CATEGORY_RET || category == ZYDIS_CATEGORY_UNCOND_BR || ins.mnemonic == ZYDIS_MNEMONIC_INT3
                || ins.mnemonic == ZYDIS_MNEMONIC_HLT || ins.mnemonic == ZYDIS_MNEMONIC_UD2 || ins.mnemonic == ZYDIS_MNEMONIC_IRETD;
            if (stops) {
                good = true;
                break;
            }
            at += ins.length;
        }
        // Bytes that can't be code mean that a call before them doesn't return, or that no instruction starts at `start`.
        if (!good) {
            while (!run.empty() && !run.back().call) run.pop_back();
        }
        for (const auto& step : run) {
            lengths[step.at - block->rva] = step.length;
            if (step.target) {
                (step.call ? calls_ : jumps_).push_back({*step.target, step.at});
                pending.push_back(*step.target);
            }
            if (!step.table) continue;
            // Each slot has a relocation, and the code behind the table doesn't start with one.
            for (auto slot = *step.table; std::ranges::binary_search(fields, slot) && image.file_offset(Rva{slot}, 4); slot += 4) {
                const auto value = little32(image.read(Rva{slot}, 4), 0);
                if (value < base || !in_code(image, value - base)) break;
                jumps_.push_back({static_cast<std::uint32_t>(value - base), step.at});
                pending.push_back(static_cast<std::uint32_t>(value - base));
            }
        }
    }
    for (auto* transfers : {&calls_, &jumps_}) {
        std::ranges::sort(*transfers);
        transfers->erase(std::unique(transfers->begin(), transfers->end()), transfers->end());
    }
}

std::optional<DiscoverySpan> ReachedCode::instruction_at(std::uint32_t rva) const
{
    const auto block = std::ranges::find_if(blocks_, [&](const Block& b) { return rva >= b.rva && rva - b.rva < b.lengths.size(); });
    if (block == blocks_.end()) return {};
    const std::size_t at = rva - block->rva;
    for (std::size_t back = 0; back < longest && back <= at; ++back)
        if (const auto length = block->lengths[at - back]) {
            if (length & disputed || length <= back) return {};
            return DiscoverySpan{Rva{static_cast<std::uint32_t>(rva - back)}, rva - back + std::uint64_t{length}};
        }
    return {};
}
} // namespace diffzilla::detail
