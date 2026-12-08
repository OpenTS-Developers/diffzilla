#pragma once
#include "diff_replicated_lifecycle.hpp"
#include <Zydis/Zydis.h>

namespace diffzilla::diff
{
struct ReplicaDecodedAddress {
    std::optional<TargetValue> destination;
    ReplicatedLifecycleEdgeKind kind;
    std::uint8_t offset, width;
    bool relative, certain, indexed = false, writes = false;
};

inline std::optional<ReplicaDecodedAddress> replica_decoded_address(
    const ZydisDecodedInstruction& ins, const ZydisDecodedOperand& operand, std::uint32_t at,
    const PeImage& image)
{
    using Kind = ReplicatedLifecycleEdgeKind;
    if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operand.imm.is_relative) {
        ZyanU64 address{};
        std::optional<TargetValue> destination;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &operand, at, &address)) && address <= UINT32_MAX)
            destination = Rva{static_cast<std::uint32_t>(address)};
        const bool call = ins.meta.category == ZYDIS_CATEGORY_CALL;
        const bool branch = ins.meta.category == ZYDIS_CATEGORY_COND_BR ||
                            ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR;
        return ReplicaDecodedAddress{destination, call ? Kind::Call : Kind::Branch, ins.raw.imm[0].offset,
                                     static_cast<std::uint8_t>(ins.raw.imm[0].size / 8), true, call || branch};
    }

    const bool memory = operand.type == ZYDIS_OPERAND_TYPE_MEMORY && ins.raw.disp.size == 32 &&
        operand.mem.base == ZYDIS_REGISTER_NONE && operand.mem.segment != ZYDIS_REGISTER_FS &&
        operand.mem.segment != ZYDIS_REGISTER_GS;
    const bool immediate = operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ins.raw.imm[0].size == 32;
    if (!memory && !immediate) return {};
    const auto raw = static_cast<std::uint32_t>(memory ? operand.mem.disp.value : operand.imm.value.u);
    if (raw < image.image_base() || std::uint64_t(raw) >= std::uint64_t(image.image_base()) + image.image_size())
        return {};
    return ReplicaDecodedAddress{Rva{raw - image.image_base()}, memory ? Kind::Memory : Kind::Immediate,
        memory ? ins.raw.disp.offset : ins.raw.imm[0].offset, 4, false, memory,
        memory && operand.mem.index != ZYDIS_REGISTER_NONE,
        memory && (operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0};
}
} // namespace diffzilla::diff
