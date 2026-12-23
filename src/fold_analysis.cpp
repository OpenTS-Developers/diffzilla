#include "diffzilla/project.hpp"
#include "diffzilla/fold.hpp"
#include "project_read_access.hpp"
#include "fold_bytes.hpp"
#include "compiler_fill.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "x86_decoder.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <deque>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::detail {
namespace {
template<class P> std::vector<Diagnostic> span_diagnostics(const P& p,const PeImage& image,const FoldGroup& supplied,const NativeTaskControl* control,const PostLinkPatchSet* compiler=nullptr) {
    const auto g=supplied; const auto image_base=image.image_base(), image_size=image.image_size();
    NativeTaskControl silent; if(control)silent.stop_token=control->stop_token;
    std::vector<Diagnostic> out;
    auto error=[&](std::string_view code,std::string_view entity,std::string_view message) {
        if(out.size()<fold_diagnostic_limit-1)
            out.push_back({Severity::Error,std::string(code),std::string(fold_diagnostic_id(entity)),{},std::string(message)});
        else if(out.size()<fold_diagnostic_limit)
            out.push_back({Severity::Error,"fold-diagnostic-limit",std::string(fold_diagnostic_id(g.id)),{},"Reached the diagnostic limit before verification finished"});
    };
    if(!image.file_offset(g.start,g.size)) { error("fold-backing",g.id,"Fold body is not completely file backed"); return out; }
    std::vector<std::byte> bytes;
    try { bytes=compiler?read_pre_link(image,*compiler,PostLinkLocation::Rva,g.start.value,g.size,{},&silent).bytes:image.read(g.start,g.size); }
    catch(const ValidationError& exception) {
        if(!compiler)throw;
        error("fold-compiler-backing",g.id,exception.what());return out;
    }
    const auto end=std::uint64_t(g.start.value)+g.size;
    struct Field { StableId id; RelocationKind kind; bool absolute=false; };
    std::map<std::uint32_t,Field> fields;
    std::size_t field_bytes=0;
    std::map<std::string_view,const ProjectSymbol*> symbol_index;
    std::map<std::string_view,const Contribution*> allocation_index;
    std::set<std::uint32_t> function_entries;
    for(const auto& s:p.symbols) { symbol_index.emplace(s.id,&s); if(s.kind==SymbolKind::Function && s.rva) function_entries.insert(s.rva->value); }
    for(const auto& c:p.contributions) allocation_index.emplace(c.id,&c);
    for(const auto& r:p.references) {
        task_checkpoint(control);
        if(std::uint64_t(r.source.value)+4<=g.start.value || r.source.value>=end) continue;
        if(r.state==ReferenceState::Rejected) continue;
        if(r.source.value<g.start.value || std::uint64_t(r.source.value)+4>end) {
            error("fold-crossing-field",r.id,"Original field crosses the fold extent"); continue;
        }
        if(r.state!=ReferenceState::Accepted || r.contribution_id!=g.contribution_id) {
            error("fold-unresolved-field",r.id,"Unresolved or unowned field in the copied body"); continue;
        }
        if(fields.size()>=16384 || r.id.size()+sizeof(Field)>8*1024*1024-field_bytes)
            throw ExportLimitError("Fold field snapshot admission exhausted");
        const auto [field,inserted]=fields.emplace(r.source.value,Field{r.id,r.kind});
        if(!inserted) {error("fold-overlapping-fields",r.id,"Duplicate original field");continue;}
        field_bytes+=r.id.size()+sizeof(Field);
        std::optional<TargetValue> anchor;
        if(r.target_id.starts_with("anchor:")) {
            auto c=allocation_index.find(std::string_view(r.target_id).substr(7));
            if(c!=allocation_index.end()) anchor=c->second->rva;
        } else if(auto s=symbol_index.find(r.target_id);s!=symbol_index.end()) {
            if (s->second->absolute_value) anchor = TargetValue{*s->second->absolute_value,true};
            else if (s->second->rva) anchor = TargetValue{*s->second->rva};
        }
        if(!anchor) { error("fold-target-unknown",r.id,"The original relocation target has no confirmed image address"); continue; }
        field->second.absolute=anchor->absolute;
        if(compiler) {
            const auto audit=audit_post_link_reference(image,*compiler,r,anchor,{},&silent);
            if(audit.observations_match==false)
                error("fold-raw-observation",r.id,"Saved observation disagrees with the original field");
            if(audit.invalid_intent || !audit.compiler_value || !audit.expected_value || audit.intent_matches!=true)
                error("fold-compiler-arithmetic",r.id,"Compiler bytes and saved destination disagree");
        } else {
            std::uint32_t raw=0;
            for(unsigned i=0;i<4;++i) raw|=std::uint32_t(std::to_integer<unsigned char>(bytes[r.source.value-g.start.value+i]))<<(8*i);
            const auto actual=r.kind==RelocationKind::Dir32 ? std::int64_t(raw)-(anchor->absolute ? 0 : image_base)
                : std::int64_t(r.source.value)+4+static_cast<std::int32_t>(raw);
            const auto intended=std::int64_t(anchor->value)+r.addend;
            if(actual<0 || actual>UINT32_MAX || actual!=intended || (r.observed_target && r.observed_target->value!=actual)
                || (r.observed_absolute_value && *r.observed_absolute_value != raw))
                error("fold-original-arithmetic",r.id,"Original bytes, observation and saved destination disagree");
        }
        if(auto s=symbol_index.find(r.target_id);s!=symbol_index.end() &&
            (s->second->name.starts_with("__unwind") || s->second->name.starts_with("__catch") || s->second->name.starts_with("except_data_")))
            error("fold-eh-dependency",r.id,"EH package coverage is not supported for unfolded copies");
    }
    if(out.size()>=fold_diagnostic_limit)return out;
    symbol_index.clear(); allocation_index.clear(); // No borrowed row pointers cross progress callbacks.
    auto decoder = detail::code_decoder();
    std::deque<std::uint32_t> queue{g.start.value};
    std::set<std::uint32_t> visited,decoded_fields;
    std::vector<bool> occupied(static_cast<std::size_t>(g.size));
    std::size_t instructions=0;
    auto required=[&](std::uint32_t field,RelocationKind kind) {
        decoded_fields.insert(field);
        auto i=fields.find(field);
        if(i==fields.end() || i->second.kind!=kind) error("fold-missing-relocation",g.id,"Required original operand at RVA "+std::to_string(field)+" lacks an accepted compatible reference");
    };
    while(!queue.empty()) {
        if(out.size()>=fold_diagnostic_limit)break;
        task_progress(control,"fold-control-flow",instructions,16384);
        auto at=queue.front();queue.pop_front();
        if(!visited.insert(at).second) continue;
        if(at<g.start.value || at>=end) { error("fold-detached",g.id,"Reachable code is outside the reviewed body"); continue; }
        if(++instructions>16384) { error("fold-analysis-limit",g.id,"Instruction verification limit exceeded"); break; }
        const auto offset=at-g.start.value;
        ZydisDecodedInstruction ins{};
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
        if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,bytes.data()+offset,bytes.size()-offset,&ins,operands))) {
            error("fold-decode",g.id,"Invalid instruction in reviewed span"); continue;
        }
        bool overlap=false;
        for(unsigned i=0;i<ins.length;++i) { overlap|=occupied[offset+i]; occupied[offset+i]=true; }
        if(overlap) { error("fold-overlapping-instructions",g.id,"Branch enters the middle of an instruction"); continue; }
        if(ins.mnemonic==ZYDIS_MNEMONIC_FNSTENV || ins.mnemonic==ZYDIS_MNEMONIC_FNSAVE
            || ins.mnemonic==ZYDIS_MNEMONIC_FXSAVE || ins.mnemonic==ZYDIS_MNEMONIC_FXSAVE64)
            error("fold-environment-dependency",g.id,"Saved processor environment can expose the original instruction address");
        const auto next=std::uint64_t(at)+ins.length;
        const bool call=ins.meta.category==ZYDIS_CATEGORY_CALL;
        const bool uncond=ins.meta.category==ZYDIS_CATEGORY_UNCOND_BR;
        const bool cond=ins.meta.category==ZYDIS_CATEGORY_COND_BR;
        bool relative=false;
        for(unsigned j=0;j<ins.operand_count_visible;++j) {
            const auto& op=operands[j];
            if(op.type==ZYDIS_OPERAND_TYPE_MEMORY && (op.mem.segment==ZYDIS_REGISTER_FS || op.mem.segment==ZYDIS_REGISTER_GS)) {
                const auto field = fields.find(at+ins.raw.disp.offset);
                if (op.size != 32 || ins.raw.disp.size != 32 || op.mem.base != ZYDIS_REGISTER_NONE || op.mem.index != ZYDIS_REGISTER_NONE
                    || field == fields.end() || field->second.kind != RelocationKind::Dir32 || !field->second.absolute)
                    error("fold-segment-dependency",g.id,"EH/TLS segment operands require an accepted fixed DIR32 reference");
            }
            if(op.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
                relative=true;
                if(!call && !uncond && !cond) error("fold-relative-encoding",g.id,"Unsupported address-dependent relative instruction");
                ZyanU64 target{};
                if(!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins,&op,at,&target)) || target>UINT32_MAX) {
                    error("fold-relative-overflow",g.id,"Relative operand does not resolve within i386 coordinates"); continue;
                }
                const auto width=ins.raw.imm[0].size;
                const auto field=at+ins.raw.imm[0].offset;
                const bool internal=target>=g.start.value && target<end;
                if(width!=8 && width!=32) error("fold-relative-encoding",g.id,"Only direct REL8 and REL32 control flow is supported");
                if(!internal || call) {
                    if(width!=32) error("fold-short-external-branch",g.id,"A short jump outside the copied body cannot be copied using standard COFF relocations");
                    else required(field,RelocationKind::Rel32);
                } else if(fields.contains(field)) required(field,RelocationKind::Rel32);
                if(call && internal && target!=g.start.value) error("fold-internal-subroutine",g.id,"Internal subroutine/EH/call-pop dependencies are unsupported");
                if(uncond || cond) {
                    if(internal) queue.push_back(static_cast<std::uint32_t>(target));
                    else if(uncond) {
                        if(!function_entries.contains(static_cast<std::uint32_t>(target))) error("fold-shared-tail",g.id,"No function has been identified for the external tail");
                    } else error("fold-detached",g.id,"Conditional exit leaves the copied body");
                }
            } else if(op.type==ZYDIS_OPERAND_TYPE_MEMORY && op.mem.disp.has_displacement && ins.raw.disp.size==32) {
                const auto value=static_cast<std::uint32_t>(op.mem.disp.value);
                const auto accepted = fields.find(at+ins.raw.disp.offset);
                if((accepted != fields.end() && accepted->second.absolute)
                    || (op.mem.segment != ZYDIS_REGISTER_FS && op.mem.segment != ZYDIS_REGISTER_GS
                        && value>=image_base && std::uint64_t(value)<std::uint64_t(image_base)+image_size))
                    required(at+ins.raw.disp.offset,RelocationKind::Dir32);
            } else if(op.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !op.imm.is_relative && ins.raw.imm[0].size==32) {
                const auto value=static_cast<std::uint32_t>(op.imm.value.u);
                if(value>=image_base && std::uint64_t(value)<std::uint64_t(image_base)+image_size)
                    required(at+ins.raw.imm[0].offset,RelocationKind::Dir32);
            }
        }
        if((uncond || cond) && !relative) error("fold-indirect-transfer",g.id,"Indirect dispatch/table/shared-tail dependency is unsupported");
        if(ins.meta.category==ZYDIS_CATEGORY_RET || uncond) continue;
        if(next>=end) error("fold-truncated",g.id,"Reachable fallthrough crosses the reviewed end");
        else queue.push_back(static_cast<std::uint32_t>(next));
    }
    const auto profile=toolchain_profile(p.toolchain);
    for(std::size_t i=0;i<occupied.size();) {
        if(occupied[i]) {++i;continue;}
        auto last=i;
        while(last<occupied.size() && !occupied[last])++last;
        const auto gap=std::span<const std::byte>(bytes).subspan(i,last-i);
        const bool filled=profile.function_fill.alignment ? compiler_fill(gap,std::uint64_t{g.start.value}+i,profile,true)
            : std::ranges::all_of(gap,[](std::byte b){return b==std::byte{0x90} || b==std::byte{0xcc};});
        if(!filled) {error("fold-inline-or-detached",g.id,"Extent contains unproved unreachable code or inline data");break;}
        i=last;
    }
    for(const auto& [field,r]:fields) {
        if(out.size()>=fold_diagnostic_limit)break;
        if(!decoded_fields.contains(field))error("fold-unhandled-field",r.id,"Accepted field is not a supported decoded address operand");
    }
    std::ranges::sort(out,{},[](const auto& d){return std::tuple{d.code,d.entity_id,d.message};});
    out.erase(std::unique(out.begin(),out.end(),[](const auto& a,const auto& b){return a.code==b.code && a.entity_id==b.entity_id && a.message==b.message;}),out.end());
    task_checkpoint(control);
    return out;
}
}
std::vector<Diagnostic> fold_span_with_bytes(const Project& p,const PeImage& image,const FoldGroup& group,
    const std::shared_ptr<const PostLinkPatchSet>& compiler,const NativeTaskControl* control) {
    return span_diagnostics(p,image,group,control,compiler.get());
}
std::vector<Diagnostic> fold_span_with_bytes(const ProjectReadView& model,const PeImage& image,const FoldGroup& group,
    const std::shared_ptr<const PostLinkPatchSet>& compiler,const NativeTaskControl* control) {
    if(!model.structurally_validated())throw ValidationError("Fold span requires a validated mapping");
    return span_diagnostics(ProjectReadFields(model),image,group,control,compiler.get());
}
} // namespace diffzilla::detail
