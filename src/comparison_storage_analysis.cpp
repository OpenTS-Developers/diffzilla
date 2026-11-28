#include "switch_storage_analysis.hpp"
#include <algorithm>

namespace diffzilla::detail {
namespace {
void need(bool value,std::string_view message) {
    if(!value)throw ValidationError("function-owned-comparison-storage-v1: "+std::string(message));
}
const ZydisDecodedOperand* memory(const InstructionFact& f) {
    for(unsigned i=0;i<f.instruction.operand_count_visible;++i)
        if(f.operands[i].type==ZYDIS_OPERAND_TYPE_MEMORY)return &f.operands[i];
    return nullptr;
}
bool index(const ZydisDecodedOperand& m,unsigned width,unsigned scale) {
    const auto r=m.mem.index==ZYDIS_REGISTER_NONE?m.mem.base:m.mem.index;
    return m.size==width && ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32,r)==32 && r!=ZYDIS_REGISTER_ESP
        && (m.mem.segment==ZYDIS_REGISTER_DS || (m.mem.segment==ZYDIS_REGISTER_SS && m.mem.base==ZYDIS_REGISTER_EBP))
        && ((m.mem.base==ZYDIS_REGISTER_NONE && m.mem.index!=ZYDIS_REGISTER_NONE && m.mem.scale==scale)
            || (scale==1 && m.mem.index==ZYDIS_REGISTER_NONE && m.mem.base!=ZYDIS_REGISTER_NONE));
}
}

bool comparison_padding(std::span<const std::byte> bytes) {
    // No encoding here starts another, so the first that fits is the only reading.
    static constexpr std::array<std::string_view,8> fill{
        std::string_view("\x90",1),
        std::string_view("\x8b\xff",2),
        std::string_view("\x8b\xc0",2),
        std::string_view("\x2e\x8b\xc0",3),
        std::string_view("\x8d\x49\x00",3),         // lea ecx,[ecx+0]
        std::string_view("\x8d\x64\x24\x00",4),     // lea esp,[esp+0]
        std::string_view("\x8d\x9b\x00\x00\x00\x00",6), // lea ebx,[ebx+0]
        std::string_view("\x8d\xa4\x24\x00\x00\x00\x00",7), // lea esp,[esp+0]
    };
    for(std::size_t pos=0;pos<bytes.size();) {
        const auto rest=std::string_view(reinterpret_cast<const char*>(bytes.data())+pos,bytes.size()-pos);
        const auto found=std::ranges::find_if(fill,[&](std::string_view encoding){return rest.starts_with(encoding);});
        if(found==fill.end())return false;
        pos+=found->size();
    }
    return true;
}

SwitchAnalysisResult prove_comparison_storage_code(const PeImage& image,const FunctionSwitchStorage& storage,
    const std::vector<SwitchDispatch>& dispatches,const std::vector<SwitchLookup>& lookups,SwitchProofBudget& budget,
    const PostLinkPatchSet* compiler) {
    SwitchAnalysisResult result;
    ZydisDecoder decoder{};
    ZydisDecoderInit(&decoder,ZYDIS_MACHINE_MODE_LEGACY_32,ZYDIS_STACK_WIDTH_32);
    for(const auto& span:storage.ranges)if(span.kind==FunctionStorageRangeKind::Executable) {
        auto bytes=read_storage_proof_bytes(image,compiler,span.start,span.size,budget);
        for(std::size_t pos=0;pos<bytes.size();) {
            budget.step();
            if(result.instructions.size()>=16384)throw SwitchProofLimit("comparison storage instruction limit exhausted");
            budget.memory(sizeof(InstructionFact)+128);InstructionFact f;
            f.start=Rva{span.start.value+static_cast<std::uint32_t>(pos)};
            need(ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,bytes.data()+pos,bytes.size()-pos,&f.instruction,f.operands.data()))
                && f.instruction.length && pos+f.instruction.length<=bytes.size(),"unproved executable boundary");
            need(f.instruction.address_width==32 && !(f.instruction.attributes&ZYDIS_ATTRIB_HAS_LOCK),"unsupported addressing/effects");
            for(unsigned i=0;i<f.instruction.operand_count;++i) {
                const auto& op=f.operands[i];if(op.type!=ZYDIS_OPERAND_TYPE_REGISTER || !(op.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
                const auto r=op.reg.value;
                need(r!=ZYDIS_REGISTER_CS && r!=ZYDIS_REGISTER_DS && r!=ZYDIS_REGISTER_ES && r!=ZYDIS_REGISTER_SS
                    && r!=ZYDIS_REGISTER_FS && r!=ZYDIS_REGISTER_GS,"unsupported segment selector write");
            }
            result.heads.insert(f.start.value);result.instructions.emplace(f.start.value,f);pos+=f.instruction.length;
        }
    }
    need(result.heads.contains(storage.start.value),"owner entry is not a code head");
    auto operand=[&](Rva field)->const InstructionFact* {
        budget.step();auto next=result.instructions.upper_bound(field.value);
        if(next==result.instructions.begin())return nullptr;
        const auto& f=std::prev(next)->second;
        return f.instruction.raw.disp.size==32 && f.start.value+f.instruction.raw.disp.offset==field.value?&f:nullptr;
    };
    std::set<std::uint32_t> jumps;
    for(const auto& d:dispatches) {
        const auto* f=operand(d.field);const auto* m=f?memory(*f):nullptr;
        need(f && f->instruction.mnemonic==ZYDIS_MNEMONIC_JMP && m && index(*m,32,4)
            && !(f->instruction.attributes&ZYDIS_ATTRIB_HAS_SEGMENT),"dispatch is not an absolute indexed DWORD jump");
        // The literal base is preserved by the canonical field. Physical first slot
        // may differ; no assertion about values reaching the index is made here.
        need(jumps.insert(f->start.value).second,"duplicate physical dispatch operand");
        for(auto target:d.destinations)need(result.heads.contains(target.value),"pointer destination is not a code head");
    }
    std::set<std::uint32_t> loads;
    for(const auto& l:lookups) {
        const auto* f=operand(l.field);const auto* m=f?memory(*f):nullptr;
        need(f && (f->instruction.mnemonic==ZYDIS_MNEMONIC_MOVZX || f->instruction.mnemonic==ZYDIS_MNEMONIC_MOV)
            && m && index(*m,8,1) && !(f->instruction.attributes&ZYDIS_ATTRIB_HAS_SEGMENT)
            && f->instruction.operand_count_visible==2 && f->operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER
            && f->operands[1].type==ZYDIS_OPERAND_TYPE_MEMORY
            && ((f->instruction.mnemonic==ZYDIS_MNEMONIC_MOVZX && f->operands[0].size==32)
                || (f->instruction.mnemonic==ZYDIS_MNEMONIC_MOV && f->operands[0].size==8
                    && ZydisRegisterGetId(f->operands[0].reg.value)<4)),"selector is not an unsigned byte load");
        need(loads.insert(f->start.value).second,"duplicate physical selector field");
        need(static_cast<std::uint32_t>(m->mem.disp.value)==std::uint64_t(image.image_base())+l.start.value,"selector literal address differs");
    }
    std::set<std::uint32_t> calls;
    for(const auto& [at,f]:result.instructions) {
        budget.step();const auto category=f.instruction.meta.category;
        need(category!=ZYDIS_CATEGORY_INTERRUPT && category!=ZYDIS_CATEGORY_SYSCALL && category!=ZYDIS_CATEGORY_SYSRET
            && f.instruction.meta.isa_set!=ZYDIS_ISA_SET_RTM,"unsupported system/control effects");
        bool relative=false;
        for(unsigned i=0;i<f.instruction.operand_count_visible;++i) {
            const auto& op=f.operands[i];if(op.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || !op.imm.is_relative)continue;
            relative=true;need(f.instruction.operand_width!=16,"unsupported 16-bit control");
            ZyanU64 target=0;
            need(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&f.instruction,&op,std::uint64_t(image.image_base())+at,&target))
                && target>=image.image_base() && target<=UINT32_MAX,"unproved direct target arithmetic");
            const auto rva=target-image.image_base();
            if(category==ZYDIS_CATEGORY_CALL)
                need(rva<storage.start.value || rva>=storage.storage_end,"call into owner envelope");
            else need(result.heads.contains(static_cast<std::uint32_t>(rva)),"direct branch into storage/non-head/outside owner");
        }
        if(category==ZYDIS_CATEGORY_UNCOND_BR || category==ZYDIS_CATEGORY_COND_BR)
            need(relative || jumps.contains(at),"unreviewed indirect jump sibling");
        if(category==ZYDIS_CATEGORY_CALL && !relative) {
            need(f.instruction.mnemonic==ZYDIS_MNEMONIC_CALL && f.instruction.operand_width==32
                && f.instruction.operand_count_visible==1
                && (f.operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER || f.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY)
                && f.operands[0].size==32,"unsupported indirect call encoding");
            calls.insert(at);
        }
        if(category!=ZYDIS_CATEGORY_RET && category!=ZYDIS_CATEGORY_UNCOND_BR)
            need(result.heads.contains(at+f.instruction.length),"fallthrough enters storage/padding/outside owner");
    }
    std::set<std::uint32_t> declared;for(auto at:storage.unresolved_calls)declared.insert(at.value);
    need(calls==declared,"unproved indirect call site set is incomplete or foreign");
    return result;
}
} // namespace diffzilla::detail
