#pragma once
#include <Zydis/Zydis.h>
namespace diffzilla::detail {
// The VC5/VC6 source-generated corpus establishes direct MOV forms only.
inline bool seh_fs_zero(const ZydisDecodedInstruction& instruction, const ZydisDecodedOperand& operand)
{
    return instruction.mnemonic == ZYDIS_MNEMONIC_MOV
        && instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_LEGACY && instruction.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT
        && (instruction.opcode == 0xa1 || instruction.opcode == 0xa3 || instruction.opcode == 0x8b || instruction.opcode == 0x89)
        && operand.type == ZYDIS_OPERAND_TYPE_MEMORY
        && operand.size == 32 && instruction.address_width == 32
        && operand.mem.segment == ZYDIS_REGISTER_FS && operand.mem.base == ZYDIS_REGISTER_NONE
        && operand.mem.index == ZYDIS_REGISTER_NONE && instruction.raw.disp.size == 32
        && operand.mem.disp.value == 0 && instruction.raw.prefix_count == 1
        && instruction.raw.prefixes[0].value == 0x64
        && !(instruction.attributes & (ZYDIS_ATTRIB_HAS_LOCK | ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPNE));
}
}
