#include "value_search.hpp"

namespace diffzilla::detail
{
namespace
{
bool scan_string(const CodeStep& step)
{
    return step.decoded.mnemonic == ZYDIS_MNEMONIC_SCASB || step.decoded.mnemonic == ZYDIS_MNEMONIC_SCASW
        || step.decoded.mnemonic == ZYDIS_MNEMONIC_SCASD;
}
bool writes(const CodeStep& step, ZydisRegister wanted)
{
    if (step.decoded.meta.category == ZYDIS_CATEGORY_STRINGOP) return true; // Its operands don't list all that it changes.
    for (unsigned n = 0; n < step.decoded.operand_count; ++n) {
        const auto& operand = step.operands[n];
        if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER && (operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
            && ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32, operand.reg.value) == wanted)
            return true;
    }
    return false;
}
// The number in `mov register, number`, and where its field is.
struct Number {
    std::uint32_t value = 0, field = 0;
};
std::optional<Number> loaded_number(const CodeStep& step)
{
    if (step.decoded.mnemonic != ZYDIS_MNEMONIC_MOV || step.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE
        || step.decoded.raw.imm[0].size != 32)
        return {};
    return Number{static_cast<std::uint32_t>(step.operands[1].imm.value.u), step.start + step.decoded.raw.imm[0].offset};
}
} // namespace

std::optional<ValueSearch> value_search(const CodeStep& jump, const std::function<std::optional<CodeStep>(std::uint32_t)>& before,
                                        const std::function<std::optional<std::uint32_t>(std::uint32_t, std::uint32_t)>& address)
{
    constexpr unsigned instruction_limit = 32;
    const auto& memory = jump.operands[0].mem;
    const bool counted = memory.base == ZYDIS_REGISTER_NONE && memory.index == ZYDIS_REGISTER_ECX && memory.scale == 4;
    const bool pointed = memory.base == ZYDIS_REGISTER_EDI && memory.index == ZYDIS_REGISTER_NONE;
    if (jump.decoded.meta.category != ZYDIS_CATEGORY_UNCOND_BR || jump.operands[0].type != ZYDIS_OPERAND_TYPE_MEMORY
        || memory.segment != ZYDIS_REGISTER_CS || !(counted || pointed))
        return {};
    ValueSearch result{jump.start};
    unsigned width = 0;
    std::optional<Number> count, list;
    auto at = jump.start;
    for (unsigned n = 0; n < instruction_limit && !(count && list); ++n) {
        const auto step = before(at);
        if (!step) break;
        at = step->start;
        const auto category = step->decoded.meta.category;
        if (category == ZYDIS_CATEGORY_CALL || category == ZYDIS_CATEGORY_RET || category == ZYDIS_CATEGORY_UNCOND_BR) break;
        if (!width) {
            if (!writes(*step, counted ? ZYDIS_REGISTER_ECX : ZYDIS_REGISTER_EDI)) continue;
            if (!scan_string(*step) || !(step->decoded.attributes & ZYDIS_ATTRIB_HAS_REPNE)) return {};
            width = step->decoded.mnemonic == ZYDIS_MNEMONIC_SCASB ? 1 : step->decoded.mnemonic == ZYDIS_MNEMONIC_SCASW ? 2 : 4;
            continue;
        }
        bool other = false;
        for (auto [known, wanted] : {std::pair{&count, ZYDIS_REGISTER_ECX}, std::pair{&list, ZYDIS_REGISTER_EDI}})
            if (!*known && writes(*step, wanted)) {
                *known = loaded_number(*step);
                other = other || !*known;
            }
        if (other) break;
        result.first = at;
    }
    if (!width) return {};
    const auto fail = [&](std::string why) {
        result.problem = std::move(why);
        return result;
    };
    if (!count || !list || address(count->field, count->value)) return fail("the code does not show where its list of values is and how long it is");
    const auto start = address(list->field, list->value);
    if (!start) return fail("its list of values is not in this code");
    const auto field = jump.start + jump.decoded.raw.disp.offset;
    const auto displacement = static_cast<std::uint32_t>(jump.decoded.raw.disp.value);
    const auto end = *start + (std::uint64_t{count->value} - 1) * width;
    const auto to = jump.decoded.raw.disp.size == 32 ? address(field, displacement) : std::nullopt;
    if (count->value < 2 || end > UINT32_MAX
        || (counted ? !to || *to != end : to || width != 4 || displacement != (std::uint64_t{count->value} - 2) * 4))
        return fail("the length of its list of values does not lead to the jump table");
    result.list = *start;
    result.table = static_cast<std::uint32_t>(end);
    result.slots = count->value;
    result.list_field = list->field;
    return result;
}
} // namespace diffzilla::detail
