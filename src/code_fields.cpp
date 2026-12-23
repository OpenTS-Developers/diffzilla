#include "code_fields.hpp"
#include "absolute_reference.hpp"
#include "code_analysis.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "text_format.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <iterator>

namespace diffzilla::detail {
namespace {

struct Proposer {
    const CodeFieldRequest& request;
    const ReferenceBinder& binder;
    std::uint32_t image_base = 0;
    std::uint32_t image_size = 0;
    // Watcom functions share code: a branch can lead into the middle of another function.
    bool shared_code = false;
    CodeFieldResult result;

    std::optional<std::uint32_t> as_rva(std::uint64_t va) const
    {
        if (va < image_base || va - image_base >= image_size) return {};
        return static_cast<std::uint32_t>(va - image_base);
    }

    // Keeps notes up to the request's room and only counts the rest.
    bool room() const { return result.notes.size() < request.note_room; }
    void note(std::string text)
    {
        if (room()) result.notes.push_back(std::move(text));
        else ++result.notes_omitted;
    }

    void propose(RelocationKind kind, std::uint64_t source, std::uint32_t observed, std::string detail, bool absolute = false)
    {
        if (source < request.fields_begin || source + 4 > request.fields_end) return;
        result.fields.push_back({static_cast<std::uint32_t>(source), kind, observed, absolute, std::move(detail)});
    }

    // A call to any named function start, or a jump to the start of a named
    // function other than the one containing it, transfers between functions.
    // Unnamed internal destinations stay internal, except in another function
    // where functions share code.
    bool enters_function(std::uint32_t source, std::uint32_t target, bool call) const
    {
        const auto& starts = request.starts;
        if (!std::ranges::binary_search(starts, target))
            return shared_code && std::ranges::upper_bound(starts, source) != std::ranges::upper_bound(starts, target);
        if (call) return true;
        const auto after = std::ranges::upper_bound(starts, source);
        return after == starts.begin() || *std::prev(after) != target;
    }

    void inspect(std::uint32_t address, const ZydisDecodedInstruction& instruction, const ZydisDecodedOperand* operands)
    {
        const auto va = std::uint64_t{image_base} + address;
        bool memory_done = false;
        unsigned immediate = 0;
        for (std::uint8_t index = 0; index < instruction.operand_count_visible; ++index) {
            const auto& operand = operands[index];
            if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                const auto slot = immediate++;
                if (slot >= 2) continue;
                const auto& field = instruction.raw.imm[slot];
                if (operand.imm.is_relative) {
                    ZyanU64 absolute = 0;
                    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &operand, va, &absolute))) continue;
                    const auto target = as_rva(absolute);
                    if (!target) continue;
                    if (*target >= request.begin && *target < request.end) {
                        // An internal branch needs no relocation in one section, but a
                        // rebuilt function-level object references the entered function.
                        const auto entered = enters_function(address, *target,
                                                             instruction.meta.category == ZYDIS_CATEGORY_CALL);
                        if (!entered) continue;
                        if (field.size != 32) {
                            if (!room()) { ++result.notes_omitted; continue; }
                            note("the branch at " + hex(address) + " enters the mapped function at "
                                 + hex(*target) + " through an 8-bit field, which no relocation can express");
                            continue;
                        }
                        propose(RelocationKind::Rel32, std::uint64_t{address} + field.offset, *target,
                                "relative branch at " + hex(address) + " enters the mapped function at "
                                    + hex(*target) + " in the same allocation");
                        continue;
                    }
                    if (field.size != 32) {
                        if (!room()) { ++result.notes_omitted; continue; }
                        note("the branch at " + hex(address) + " leaves " + std::string(request.label)
                             + " through an 8-bit field, which no relocation can express");
                        continue;
                    }
                    propose(RelocationKind::Rel32, std::uint64_t{address} + field.offset, *target,
                            "relative branch at " + hex(address));
                } else if (field.size == 32) {
                    const auto value = static_cast<std::uint32_t>(operand.imm.value.u & 0xffffffffu);
                    const auto target = as_rva(value);
                    if (!target) continue;
                    if (!binder.bind(Rva{*target})) { ++result.unmapped; continue; }
                    propose(RelocationKind::Dir32, std::uint64_t{address} + field.offset, *target,
                            "immediate operand of the instruction at " + hex(address));
                }
            } else if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY && !memory_done) {
                if (!request.seh.empty() && seh_fs_zero(instruction, operand)) {
                    propose(RelocationKind::Dir32, std::uint64_t{address} + instruction.raw.disp.offset, 0,
                            "confirmed " + std::string(request.seh) + " SEH __except_list at fs:[0], instruction "
                                + hex(address), true);
                    continue;
                }
                if (operand.mem.segment == ZYDIS_REGISTER_FS || operand.mem.segment == ZYDIS_REGISTER_GS) continue;
                if (instruction.raw.disp.size != 32) continue;
                const auto value = static_cast<std::uint32_t>(
                    static_cast<std::uint64_t>(instruction.raw.disp.value) & 0xffffffffu);
                const auto target = as_rva(value);
                if (!target) continue;
                memory_done = true;
                propose(RelocationKind::Dir32, std::uint64_t{address} + instruction.raw.disp.offset, *target,
                        "memory operand of the instruction at " + hex(address));
            }
        }
    }
};

} // namespace

CodeFieldResult propose_code_fields(const ProjectReadView& model, const PeImage& image,
                                    const CodeFieldRequest& request, const ReferenceBinder& binder,
                                    std::shared_ptr<const CodeMetadataIndex> metadata,
                                    const NativeTaskControl* control)
{
    Proposer proposer{request, binder, model.image().image_base, model.image().image_size,
                      toolchain_profile(model.toolchain()).jump_tables == JumpTables::BeforeFunction, {}};
    std::vector<Rva> roots{Rva{request.begin}};
    roots.insert(roots.end(), request.roots.begin(), request.roots.end());
    // Roots, reads and traversal stay inside the requested span.
    CodeAnalysis analysis(model, image, Rva{request.begin}, WalkPolicy::Coverage, {}, std::move(roots),
                          std::move(metadata), control, {}, DiscoverySpan{Rva{request.begin}, request.end});
    while (!analysis.advance(256, control))
        task_progress(control, "scan-instructions", request.instructions_before + analysis.instructions().size());
    auto& result = proposer.result;
    if (analysis.result().limited) { result.limited = true; return std::move(result); }
    for (const auto& [address, fact] : analysis.instructions()) {
        task_checkpoint(control);
        ++result.instructions;
        proposer.inspect(address, fact.instruction, fact.operands.data());
    }
    for (const auto& table : analysis.result().tables) {
        for (std::size_t i = 0; i < table.destinations.size(); ++i) {
            task_checkpoint(control);
            proposer.propose(RelocationKind::Dir32, std::uint64_t{table.span.start.value} + i * 4,
                             table.destinations[i].value,
                             "jump table entry for the jump at " + hex(table.dispatch.value)
                                 + (table.confirmed ? " (confirmed unsigned guard)" : " (provisional coverage limited to the owner)"));
        }
    }
    const auto label = std::string(request.label);
    for (const auto& message : analysis.result().diagnostics) proposer.note(label + ": " + message);
    for (const auto& exit : analysis.result().exits)
        if (exit.kind == DiscoveryExitKind::Invalid || exit.kind == DiscoveryExitKind::Conflict)
            proposer.note("decoding " + label + " stopped at " + hex(exit.source.value)
                          + ": invalid or truncated encoding, or conflicting instruction streams");
    return std::move(result);
}

} // namespace diffzilla::detail
