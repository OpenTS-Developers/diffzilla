#include "diff_incomplete_cause.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diff_object_data.hpp"
#include "diff_storage_ranges.hpp"
#include "x86_decoder.hpp"

#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <iterator>
#include <map>
#include <set>

namespace diffzilla::diff {
namespace {
struct Undetermined {};
void need(bool value) { if (!value) throw Undetermined{}; }
struct Layout {
    std::uint32_t size = 0;
    std::vector<StorageRange> ranges;
};
// This labels an already bounded, unreachable gap. It never ends discovery.
bool filler(std::span<const std::byte> bytes)
{
    auto decoder = detail::code_decoder();
    for (std::size_t at=0;at<bytes.size();) {
        if (bytes[at]==std::byte{0xcc}) { ++at; continue; }
        ZydisDecodedInstruction ins; std::array<ZydisDecodedOperand,ZYDIS_MAX_OPERAND_COUNT> ops{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,bytes.data()+at,bytes.size()-at,&ins,ops.data()))
            || !ins.length || (ins.attributes&ZYDIS_ATTRIB_HAS_LOCK)) return false;
        bool empty=ins.mnemonic==ZYDIS_MNEMONIC_NOP;
        if ((ins.mnemonic==ZYDIS_MNEMONIC_MOV || ins.mnemonic==ZYDIS_MNEMONIC_XCHG) && ins.operand_count_visible==2
            && ops[0].type==ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type==ZYDIS_OPERAND_TYPE_REGISTER
            && ops[0].reg.value==ops[1].reg.value && ops[0].size==32 && ops[1].size==32) empty=true;
        // Compilers pad with lea ecx,[ecx+0] where three bytes are left to fill.
        if (ins.mnemonic==ZYDIS_MNEMONIC_LEA && ins.operand_width==32 && ops[0].type==ZYDIS_OPERAND_TYPE_REGISTER
            && ops[1].type==ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.base==ops[0].reg.value && ops[1].mem.index==ZYDIS_REGISTER_NONE
            && (!ops[1].mem.disp.has_displacement || !ops[1].mem.disp.value)) empty=true;
        if (!empty) return false;
        at+=ins.length;
    }
    return true;
}
// Watcom multiplies the case by 4 first and reads the table through CS: jmp cs:[eax+table].
bool plain_table_jump(const ZydisDecodedOperandMem& memory)
{
    return memory.segment==ZYDIS_REGISTER_CS && memory.base!=ZYDIS_REGISTER_NONE && memory.index==ZYDIS_REGISTER_NONE;
}
struct Analysis {
    const Object& object;
    const Symbol& symbol;
    const Section& section;
    const NativeTaskControl* control;
    std::span<const std::byte> bytes;
    std::uint32_t start,limit,end,declared_end;
    std::map<std::uint32_t,const Relocation*> fields;
    std::map<std::uint32_t,std::uint32_t> tables;
    std::map<std::uint32_t,std::uint32_t> selectors;
    std::set<std::uint32_t> heads;
    std::span<const IncomingAddress> incoming;
    std::vector<std::uint8_t> roles;
    std::vector<std::uint32_t> pending;
    std::size_t work=0;
    bool saw_table=false,whole_comdat=false;

    void step() {
        detail::task_checkpoint(control);
        need(++work<=1000000);
        if ((work&1023)==1) detail::task_progress(control,"COFF storage analysis",work);
    }
    std::optional<std::uint32_t> destination(const Relocation& field) const {
        if(!field.raw_type)return {};
        const auto& target=object.symbols()[field.target];
        if (target.location!=Location::Defined || target.section!=symbol.section) return {};
        const auto value=std::int64_t(target.value)+field.addend;
        if (value<0 || value>=section.size) return {};
        return static_cast<std::uint32_t>(value);
    }
    const Relocation* field_at(std::uint32_t offset) const {
        const auto at=fields.find(offset);return at==fields.end()?nullptr:at->second;
    }
    void queue(std::uint32_t at) { need(at>=start && at<limit);pending.push_back(at); }
    void mark(std::uint32_t at,std::uint32_t count,std::uint8_t role) {
        need(at>=start && count && at<limit && count<=limit-at);
        for(std::uint32_t n=0;n<count;++n) { step();auto& old=roles[at-start+n];need(!old || old==role);old=role; }
        end=std::max(end,at+count);
    }
    void pointer_table(std::uint32_t at) {
        saw_table=true;
        if(tables.contains(at))return;
        need(at>=start && at<limit);
        // Nothing marks where one table ends when another follows it, so a run
        // read from the first also covers the second. Its entries are already
        // checked and queued; the second start only divides the run.
        if(const auto next=tables.upper_bound(at);next!=tables.begin()) {
            const auto owner=std::prev(next);
            if(at-owner->first<owner->second) {
                need((at-owner->first)%4==0);
                const auto rest=owner->second-(at-owner->first);
                owner->second=at-owner->first;tables.emplace(at,rest);return;
            }
        }
        std::vector<std::uint32_t> targets;
        std::uint32_t cursor=at;
        while(cursor<limit && limit-cursor>=4 && (cursor==at || !tables.contains(cursor))) {
            step();const auto* field=field_at(cursor);
            if(!field)break;
            need(field->raw_type==6 && field->width==4);
            const auto target=destination(*field);
            need(target && *target>=start && *target<limit);
            need(targets.size()<8192);targets.push_back(*target);cursor+=4;
        }
        need(!targets.empty());
        for(const auto& [other,size]:tables)need(cursor<=other || other+size<=at);
        mark(at,cursor-at,2);tables.emplace(at,cursor-at);
        for(auto target:targets)queue(target);
    }
    // A two-level switch reads a byte from its selector table and jumps through the pointer table it picks.
    void selector_table(std::uint32_t next,const ZydisDecodedInstruction& ins,const ZydisDecodedOperand* ops,std::uint32_t disp,ZydisDecoder& decoder) {
        const auto& memory=ops[1];
        if(ins.operand_count_visible!=2 || ops[0].type!=ZYDIS_OPERAND_TYPE_REGISTER || memory.type!=ZYDIS_OPERAND_TYPE_MEMORY
            || memory.size!=8 || ins.raw.disp.size!=32 || next>=limit)return;
        const auto* field=field_at(disp);
        if(!field || field->raw_type!=6)return;
        const auto table=destination(*field);
        if(!table || *table<start || *table>=limit)return;
        ZydisDecodedInstruction jump;std::array<ZydisDecodedOperand,ZYDIS_MAX_OPERAND_COUNT> operands{};
        if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,bytes.data()+next,limit-next,&jump,operands.data()))
            || jump.meta.category!=ZYDIS_CATEGORY_UNCOND_BR || operands[0].type!=ZYDIS_OPERAND_TYPE_MEMORY || jump.raw.disp.size!=32
            || operands[0].mem.index!=ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,ops[0].reg.value))return;
        const auto* pointers=field_at(next+jump.raw.disp.offset);
        if(!pointers || pointers->raw_type!=6)return;
        const auto pointer=destination(*pointers);need(pointer.has_value());
        need(selectors.emplace(*table,*pointer).second || selectors.at(*table)==*pointer);
    }
    void decode(std::uint32_t at,ZydisDecoder& decoder) {
        while(at<limit) {
            step();if(heads.contains(at))return;
            need(!roles[at-start]);
            ZydisDecodedInstruction ins;std::array<ZydisDecodedOperand,ZYDIS_MAX_OPERAND_COUNT> ops{};
            need(ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,bytes.data()+at,limit-at,&ins,ops.data()))
                && ins.length && ins.address_width==32 && !(ins.attributes&ZYDIS_ATTRIB_HAS_LOCK));
            // Two readings of the same bytes means this isn't the code it looks like.
            for(std::uint32_t n=1;n<ins.length;++n)need(!roles[at-start+n]);
            need(heads.size()<16384);heads.insert(at);mark(at,ins.length,1);
            const auto next=at+ins.length;
            auto first=fields.lower_bound(at>3?at-3:0);
            for(;first!=fields.end() && first->first<next;++first) {
                const auto& field=*first->second;step();
                if(field.offset<at) { need(field.width && field.offset+field.width<=at);continue; }
                bool operand=ins.raw.disp.size==32 && at+ins.raw.disp.offset==field.offset && field.raw_type==6;
                for(const auto& imm:ins.raw.imm)if(imm.size==32 && at+imm.offset==field.offset)
                    operand|=(imm.is_relative && field.raw_type==20) || (!imm.is_relative && field.raw_type==6);
                need(operand && field.width==4 && field.offset+4<=next);
            }
            selector_table(next,ins,ops.data(),at+ins.raw.disp.offset,decoder);
            const auto category=ins.meta.category;
            const bool jump=category==ZYDIS_CATEGORY_UNCOND_BR,conditional=category==ZYDIS_CATEGORY_COND_BR;
            const bool call=category==ZYDIS_CATEGORY_CALL;
            bool relative=false;
            if(jump || conditional || call) for(unsigned i=0;i<ins.operand_count_visible;++i) {
                if(ops[i].type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || !ops[i].imm.is_relative)continue;
                relative=true;std::optional<std::uint32_t> target;
                const auto* relocation=ins.raw.imm[0].size==32?field_at(at+ins.raw.imm[0].offset):nullptr;
                if(relocation) { need(relocation->raw_type==20);target=destination(*relocation); }
                else {
                    ZyanU64 value=0;need(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins,&ops[i],at,&value)));
                    if(value>=start && value<limit)target=static_cast<std::uint32_t>(value);
                }
                if(target && *target>=start && *target<limit)queue(*target);
            }
            if(jump && !relative) {
                const ZydisDecodedOperand* memory=nullptr;
                for(unsigned i=0;i<ins.operand_count_visible;++i)if(ops[i].type==ZYDIS_OPERAND_TYPE_MEMORY)memory=&ops[i];
                const bool omf=!object.sections_in_file();
                need(memory && memory->size==32 && ins.raw.disp.size==32);
                const bool scaled=memory->mem.base==ZYDIS_REGISTER_NONE && memory->mem.index!=ZYDIS_REGISTER_NONE
                    && memory->mem.index!=ZYDIS_REGISTER_ESP && memory->mem.scale==4;
                need(omf && memory->mem.segment==ZYDIS_REGISTER_CS ? scaled || plain_table_jump(memory->mem)
                    : scaled && memory->mem.segment==ZYDIS_REGISTER_DS && !(ins.attributes&ZYDIS_ATTRIB_HAS_SEGMENT));
                const auto* relocation=field_at(at+ins.raw.disp.offset);
                need(relocation && relocation->raw_type==6);
                const auto table=destination(*relocation);need(table.has_value());pointer_table(*table);
            }
            if(jump || category==ZYDIS_CATEGORY_RET || ins.mnemonic==ZYDIS_MNEMONIC_UD2
                || ins.mnemonic==ZYDIS_MNEMONIC_HLT || ins.mnemonic==ZYDIS_MNEMONIC_INT3)return;
            need(next<limit);at=next;
        }
    }
    Layout run() {
        for(const auto& field:section.relocations) {
            step();if(!field.raw_type || field.offset>=limit || field.offset+std::max<unsigned>(field.width,1)<=start)continue;
            need(fields.emplace(field.offset,&field).second);
        }
        // Capture only this scope's immutable incoming-address summary.
        step();const auto all=object.incoming_addresses(*symbol.section);
        const auto incoming_begin=std::ranges::lower_bound(all,start,{},&IncomingAddress::offset);
        const auto incoming_end=std::ranges::lower_bound(all,limit,{},&IncomingAddress::offset);
        incoming=all.subspan(static_cast<std::size_t>(incoming_begin-all.begin()),static_cast<std::size_t>(incoming_end-incoming_begin));
        queue(start);auto decoder = detail::code_decoder();
        while(!pending.empty()) { const auto at=pending.back();pending.pop_back();decode(at,decoder); }
        need((saw_table && !tables.empty()) || whole_comdat);
        // Nothing marks a selector table's end, but each entry has to index the pointer table.
        for(const auto& [at,pointers]:selectors) {
            need(tables.contains(pointers) && !roles[at-start]);
            const auto entries=tables.at(pointers)/4;
            auto cursor=at;
            // A size that ends past the table's start also ends the table; one that stops short of it says nothing.
            const auto bound=at<declared_end?declared_end:limit;
            while(cursor<bound && !roles[cursor-start] && std::to_integer<std::uint32_t>(bytes[cursor])<entries)++cursor;
            need(cursor>at);mark(at,cursor-at,2);
        }
        for(const auto& address:incoming) {
            step();if(address.code_rel32)need(roles[address.offset-start]!=2 && roles[address.offset-start]!=3);
        }
        for(const auto& [at,size]:tables)for(std::uint32_t pos=at;pos<at+size;pos+=4) {
            step();const auto target=destination(*field_at(pos));need(target && heads.contains(*target));
        }
        // Account for the entire COFF-bounded scope. No unexplained tail is
        // discarded after the last recognized table, and filler never trims it.
        for(std::uint32_t at=start;at<end;) {
            step();if(roles[at-start]) { ++at;continue; }
            const auto first=at;while(at<end && !roles[at-start])++at;
            const bool fill=at-first<=15 && filler(bytes.subspan(first,at-first));
            // A statement after a switch's jump can leave code nothing reaches.
            // Only code can sit between two instructions; it still has to read as code.
            need(fill || (at<end && roles[at-start]==1));
            const auto address=std::ranges::lower_bound(incoming,first,{},&IncomingAddress::offset);
            need(address==incoming.end() || address->offset>=at);
            for(const auto& candidate:object.symbols()) {
                step();need(candidate.section!=symbol.section || candidate.section_symbol || candidate.marker() || candidate.value<first || candidate.value>=at);
            }
            if(!fill) {
                const auto known=tables.size()+selectors.size();
                queue(first);while(!pending.empty()) { const auto next=pending.back();pending.pop_back();decode(next,decoder); }
                need(tables.size()+selectors.size()==known);
                // What the run leaves behind is judged again as its own gap.
                at=first;continue;
            }
            for(const auto& field:section.relocations) { step();need(!field.raw_type || field.offset>=at || field.offset+std::max<unsigned>(field.width,1)<=first); }
            mark(first,at-first,3);
        }
        Layout layout;layout.size=end-start;
        for(std::uint32_t at=start;at<end;) {
            // Each table is its own range: a row's place in its range identifies it.
            const auto role=roles[at-start];const auto first=at;
            while(at<end && roles[at-start]==role && (at==first || role!=2 || (!tables.contains(at) && !selectors.contains(at))))++at;
            if(role!=1)layout.ranges.push_back({first-start,at-first,role==2?StorageRangeKind::Data:StorageRangeKind::Padding});
        }
        // An assembler's ALIGN between instructions decodes as code in the image
        // too. Only a gap before inline data is storage, or one side would have
        // rows the other lacks.
        if(!object.sections_in_file())for(std::size_t n=layout.ranges.size();n-->0;) {
            const auto& range=layout.ranges[n];
            const bool before_data=n+1<layout.ranges.size() && layout.ranges[n+1].kind==StorageRangeKind::Data
                && layout.ranges[n+1].offset==range.offset+range.size;
            if(range.kind==StorageRangeKind::Padding && !before_data)
                layout.ranges.erase(layout.ranges.begin()+static_cast<std::ptrdiff_t>(n));
        }
        return layout;
    }
};
}
namespace {
// The same reading as Analysis, for an original function: where a rebuilt object has relocations to say
// what a field is, here the field's value is the address. Any surprise means no evidence.
struct ImageTables {
    std::span<const std::byte> bytes;
    std::uint64_t address;
    std::uint32_t limit;
    const NativeTaskControl* control;
    std::vector<std::uint8_t> roles=std::vector<std::uint8_t>(limit);
    std::map<std::uint32_t,std::uint32_t> tables,selectors;
    std::set<std::uint32_t> heads;
    std::vector<std::uint32_t> pending;
    std::uint32_t end=0;
    std::size_t work=0;

    void step() { detail::task_checkpoint(control);need(++work<=1000000); }
    std::optional<std::uint32_t> inside(std::uint64_t value) const {
        if(value<address || value-address>=limit)return {};
        return static_cast<std::uint32_t>(value-address);
    }
    std::uint32_t dword(std::uint32_t at) const {
        std::uint32_t value=0;
        for(unsigned n=0;n<4;++n)value|=std::to_integer<std::uint32_t>(bytes[at+n])<<(8*n);
        return value;
    }
    void mark(std::uint32_t at,std::uint32_t count,std::uint8_t role) {
        need(count && at<limit && count<=limit-at);
        for(std::uint32_t n=0;n<count;++n) { step();auto& old=roles[at+n];need(!old || old==role);old=role; }
        end=std::max(end,at+count);
    }
    void pointer_table(std::uint32_t at) {
        if(tables.contains(at))return;
        if(const auto next=tables.upper_bound(at);next!=tables.begin()) {
            const auto owner=std::prev(next);
            if(at-owner->first<owner->second) {
                need((at-owner->first)%4==0);
                const auto rest=owner->second-(at-owner->first);
                owner->second=at-owner->first;tables.emplace(at,rest);return;
            }
        }
        std::vector<std::uint32_t> targets;
        auto cursor=at;
        while(limit-cursor>=4 && !roles[cursor] && (cursor==at || !tables.contains(cursor))) {
            step();const auto target=inside(dword(cursor));
            if(!target)break;
            need(targets.size()<8192);targets.push_back(*target);cursor+=4;
        }
        need(!targets.empty());
        for(const auto& [other,size]:tables)need(cursor<=other || other+size<=at);
        mark(at,cursor-at,2);tables.emplace(at,cursor-at);
        pending.insert(pending.end(),targets.begin(),targets.end());
    }
    void selector_table(std::uint32_t next,const ZydisDecodedInstruction& ins,const ZydisDecodedOperand* ops,ZydisDecoder& decoder) {
        const auto& memory=ops[1];
        if(ins.operand_count_visible!=2 || ops[0].type!=ZYDIS_OPERAND_TYPE_REGISTER || memory.type!=ZYDIS_OPERAND_TYPE_MEMORY
            || memory.size!=8 || ins.raw.disp.size!=32 || next>=limit)return;
        const auto table=inside(static_cast<std::uint32_t>(ins.raw.disp.value));
        if(!table)return;
        ZydisDecodedInstruction jump;std::array<ZydisDecodedOperand,ZYDIS_MAX_OPERAND_COUNT> operands{};
        if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,bytes.data()+next,limit-next,&jump,operands.data()))
            || jump.meta.category!=ZYDIS_CATEGORY_UNCOND_BR || operands[0].type!=ZYDIS_OPERAND_TYPE_MEMORY || jump.raw.disp.size!=32
            || operands[0].mem.index!=ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,ops[0].reg.value))return;
        const auto pointer=inside(static_cast<std::uint32_t>(jump.raw.disp.value));need(pointer.has_value());
        need(selectors.emplace(*table,*pointer).second || selectors.at(*table)==*pointer);
    }
    void decode(std::uint32_t at,ZydisDecoder& decoder) {
        while(at<limit) {
            step();if(heads.contains(at))return;
            need(!roles[at]);
            ZydisDecodedInstruction ins;std::array<ZydisDecodedOperand,ZYDIS_MAX_OPERAND_COUNT> ops{};
            need(ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,bytes.data()+at,limit-at,&ins,ops.data())) && ins.length && ins.address_width==32);
            for(std::uint32_t n=1;n<ins.length;++n)need(!roles[at+n]);
            need(heads.size()<16384);heads.insert(at);mark(at,ins.length,1);
            const auto next=at+ins.length;
            selector_table(next,ins,ops.data(),decoder);
            const auto category=ins.meta.category;
            const bool jump=category==ZYDIS_CATEGORY_UNCOND_BR,conditional=category==ZYDIS_CATEGORY_COND_BR,call=category==ZYDIS_CATEGORY_CALL;
            bool relative=false;
            if(jump || conditional || call) for(unsigned i=0;i<ins.operand_count_visible;++i) {
                if(ops[i].type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || !ops[i].imm.is_relative)continue;
                relative=true;
                ZyanU64 value=0;need(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins,&ops[i],at,&value)));
                if(value<limit)pending.push_back(static_cast<std::uint32_t>(value));
            }
            // Other indirect jumps leave the function, which ends this path and says nothing about tables.
            if(jump && !relative) for(unsigned i=0;i<ins.operand_count_visible;++i) {
                const auto& memory=ops[i];
                if(memory.type!=ZYDIS_OPERAND_TYPE_MEMORY || ins.raw.disp.size!=32)continue;
                if((memory.mem.base!=ZYDIS_REGISTER_NONE || memory.mem.index==ZYDIS_REGISTER_NONE || memory.mem.scale!=4)
                    && !plain_table_jump(memory.mem))continue;
                if(const auto table=inside(static_cast<std::uint32_t>(ins.raw.disp.value)))pointer_table(*table);
            }
            if(jump || category==ZYDIS_CATEGORY_RET || ins.mnemonic==ZYDIS_MNEMONIC_UD2
                || ins.mnemonic==ZYDIS_MNEMONIC_HLT || ins.mnemonic==ZYDIS_MNEMONIC_INT3)return;
            need(next<limit);at=next;
        }
    }
    void drain(ZydisDecoder& decoder) {
        while(!pending.empty()) { const auto at=pending.back();pending.pop_back();decode(at,decoder); }
    }
    std::vector<StorageRange> run() {
        auto decoder = detail::code_decoder();
        pending.push_back(0);drain(decoder);
        need(!tables.empty());
        for(const auto& [at,pointers]:selectors) {
            need(tables.contains(pointers) && !roles[at]);
            const auto entries=tables.at(pointers)/4;
            auto cursor=at;
            while(cursor<limit && !roles[cursor] && std::to_integer<std::uint32_t>(bytes[cursor])<entries)++cursor;
            need(cursor>at);mark(at,cursor-at,2);
        }
        for(std::uint32_t at=0;at<end;) {
            step();if(roles[at]) { ++at;continue; }
            const auto first=at;while(at<end && !roles[at])++at;
            const bool fill=at-first<=15 && filler(bytes.subspan(first,at-first));
            need(fill || (at<end && roles[at]==1));
            if(!fill) {
                // A statement after a switch's jump can leave code nothing reaches. It still has to read as code.
                const auto known=tables.size()+selectors.size();
                pending.push_back(first);drain(decoder);
                need(tables.size()+selectors.size()==known);
                at=first;continue;
            }
            mark(first,at-first,3);
        }
        std::vector<StorageRange> ranges;
        for(std::uint32_t at=0;at<end;) {
            const auto role=roles[at];const auto first=at;
            while(at<end && roles[at]==role && (at==first || role!=2 || (!tables.contains(at) && !selectors.contains(at))))++at;
            if(role!=1)ranges.push_back({first,at-first,role==2?StorageRangeKind::Data:StorageRangeKind::Padding});
        }
        return ranges;
    }
};
}
std::optional<std::vector<StorageRange>> storage_detail::inline_storage_from_bytes(const SymbolInput& input,const NativeTaskControl* control)
{
    if(!input.address || input.storage!=Storage::Code || input.bytes.size()<input.size || input.size>65536)return {};
    try {
        const auto size=static_cast<std::uint32_t>(input.size);
        return ImageTables{std::span<const std::byte>(input.bytes).first(size),input.address,size,control}.run();
    } catch(const Undetermined&) {
        return {};
    }
}
static SymbolInput read_rebuilt_layout(const Object& object,std::size_t index,const NativeTaskControl* control, std::uint32_t lead)
{
    auto input=read_symbol(object,index,control,{},lead);
    const auto& symbol=object.symbols()[index];
    if(!symbol.function() && symbol.section) {
        const auto& section=object.sections()[*symbol.section];const auto literal=parse_real_literal_name(symbol.name);
        if(!lead && literal.status==RealNameStatus::Value && input.storage!=Storage::Bss && input.storage!=Storage::Metadata
            && symbol.value<=section.size && literal.width<=section.size-symbol.value) {
            const auto bytes=object.bytes(section).subspan(symbol.value,literal.width);
            bool relocated=false;
            for(const auto& field:section.relocations) {
                detail::task_checkpoint(control);
                if(field.raw_type && field.offset<std::uint64_t(symbol.value)+literal.width
                    && std::uint64_t(field.offset)+std::max<unsigned>(field.width,1)>symbol.value){relocated=true;break;}
            }
            if(!relocated && std::equal(literal.bytes().begin(),literal.bytes().end(),bytes.begin())) {
                if(input.size<=literal.width) {
                    input=read_symbol(object,index,control,SymbolExtent{literal.width,ExtentSource::ValueName});
                    if(input.storage==Storage::Code)input.storage_ranges={{0,literal.width,StorageRangeKind::Data}};
                    input.annotations.push_back("Rebuilt scalar extent from its value name and exact stored bits");
                } else input.annotations.push_back("Value name validates "+std::to_string(literal.width)
                    +" scalar bytes; "+std::to_string(input.size-literal.width)+" additional inferred bytes are still visible and unconfirmed");
            } else if(relocated)input.diagnostics.push_back("Real literal overlaps a relocation field");
        } else if(literal.status==RealNameStatus::Ordinary && input.storage!=Storage::Code && input.storage!=Storage::Metadata
            && section.selection && section.selection!=5 && input.address==0 && input.size==section.size) {
            bool unique=true;
            for(const auto other:object.section_symbols(*symbol.section)) {
                detail::task_checkpoint(control);add_symbol_extent_work(1);
                if(other!=index && !object.symbols()[other].marker()){unique=false;break;}
            }
            if(unique) {
                input.extent_source=ExtentSource::CoffDataAllocation;
                input.annotations.push_back("Unique data COMDAT allocation in your object. Padding inside the allocation cannot be identified, so no bytes were removed here.");
            }
        }
        // P6: a /Z7 object's CodeView type sizes its own declaration (4.12).
        if(input.extent_source==ExtentSource::Inferred) {
            const auto& types=object.debug_types();
            if(const auto found=types.data.find(index);found!=types.data.end() && found->second.size && *found->second.size) {
                const auto size=*found->second.size;
                if(symbol.value<=section.size && size<=section.size-symbol.value) {
                    input=read_symbol(object,index,control,SymbolExtent{static_cast<std::uint32_t>(size),ExtentSource::DebugType},lead);
                    input.annotations.push_back("Rebuilt data extent from its CodeView type "+found->second.type_name
                        +" ("+std::to_string(size)+" bytes)");
                } else input.diagnostics.push_back("CodeView type size crosses the section boundary in your object");
            }
        }
        if (const auto found=object.debug_types().data.find(index); found!=object.debug_types().data.end())
            input.debug_type=found->second;
        return input;
    }
    if(!symbol.function() || !symbol.section || input.storage!=Storage::Code)return input;
    const auto& section=object.sections()[*symbol.section];
    const auto& leads=object.table_leads(*symbol.section);
    if(const auto* table=leads.unproven_in(input.address,input.address+input.size)) {
        input.diagnostics.push_back("The jump table at section offset "+std::to_string(table->table)
            +" is not proven to belong to one function, so the end of a function here is uncertain: "+table->reason);
        return input;
    }
    if(std::ranges::any_of(input.references,[](const auto& field){return field.target_name.starts_with(comdat_tables_prefix);})) {
        input.diagnostics.push_back("The jump tables of this function are in a COMDAT of their own, "+std::string(comdat_tables_prefix)+symbol.name
            +". Such tables are not supported yet, so nothing compares them");
        return input;
    }
    if(lead) {
        input.storage_ranges={{0,lead,StorageRangeKind::Data}};
        return input;
    }
    // The symbol is one of its section's functions, which come in value order.
    const auto functions=object.section_functions(*symbol.section);
    const auto value_of=[&](std::uint32_t i){return object.symbols()[i].value;};
    const auto same=std::ranges::equal_range(functions,symbol.value,{},value_of);
    detail::task_checkpoint(control);add_symbol_extent_work(1);
    auto limit=section.size;const bool other_function=functions.size()>1,other_entry=same.size()>1;
    if(same.end()!=functions.end())limit=std::min(limit,leads.start_of(value_of(*same.end())));
    // OMF records no sizes, so the next public is the only bound it has. The
    // analysis below still has to account for every byte up to that bound.
    if(other_entry || limit<=symbol.value || limit-symbol.value>65536 || (symbol.size && *symbol.size>limit-symbol.value)
        || (!symbol.size && object.sections_in_file() && !(section.selection && symbol.value==0)))return input;
    Analysis analysis{object,symbol,section,control,object.bytes(section),symbol.value,limit,limit,
        input.extent_source==ExtentSource::FunctionAuxiliary?static_cast<std::uint32_t>(std::min<std::uint64_t>(limit,symbol.value+input.size)):limit};
    analysis.whole_comdat=section.selection && symbol.value==0 && limit==section.size && !other_function;
    analysis.roles.resize(limit-symbol.value);
    try {
        const auto layout=analysis.run();
        auto compared_size=layout.size;auto source=ExtentSource::CoffControlFlow;
        const bool declared=!analysis.saw_table && input.extent_source==ExtentSource::FunctionAuxiliary;
        if(declared) {
            for(std::size_t at=static_cast<std::size_t>(input.size);at<layout.size;++at) {
                analysis.step();
                if(analysis.roles[at]==1) {
                    input.diagnostics.push_back("COFF control flow reaches outside the declared function auxiliary extent");
                    return input;
                }
            }
            compared_size=static_cast<std::uint32_t>(input.size);source=ExtentSource::FunctionAuxiliary;
        }
        auto rebuilt=read_symbol(object,index,control,SymbolExtent{compared_size,source});
        for(const auto& range:layout.ranges)if(range.kind==StorageRangeKind::Padding
            && std::uint64_t(range.offset)+range.size<=compared_size)
            rebuilt.unreachable_filler.push_back({range.offset,range.size});
        if(analysis.saw_table)rebuilt.storage_ranges=layout.ranges;
        else if(!rebuilt.unreachable_filler.empty()) {
            std::uint64_t filler_bytes=0;for(const auto& range:rebuilt.unreachable_filler)filler_bytes+=range.size;
            rebuilt.annotations.push_back("Unreachable filler within the allocation is still visible and byte-exact as code ("
                +std::to_string(rebuilt.unreachable_filler.size())+" spans, "+std::to_string(filler_bytes)+" bytes); no bytes were trimmed or masked");
        }
        if(compared_size<layout.size)rebuilt.annotations.push_back("Function auxiliary extent retained; "
            +std::to_string(layout.size-compared_size)+" filler bytes within the allocation lie outside the comparison");
        std::size_t normalized=0;
        for(auto& reference:rebuilt.references) {
            analysis.step();const auto* field=analysis.field_at(symbol.value+reference.offset);
            if(!field)continue;
            const auto& target=object.symbols()[field->target];
            if(symbol.name.empty() || (!target.section_symbol && (target.storage_class!=6
                || target.name.starts_with("__real@") || target.name.starts_with("??_C@"))))continue;
            const auto destination=analysis.destination(*field);
            if(!destination || *destination<symbol.value || *destination>=symbol.value+compared_size)continue;
            reference.target_name=symbol.name;reference.addend=*destination-symbol.value;++normalized;
        }
        if(normalized)rebuilt.annotations.push_back("COFF local labels and section anchors normalized to function-relative expressions ("
            +std::to_string(normalized)+" fields); the object file still has the raw records");
        rebuilt.annotations.push_back(analysis.saw_table
            ? "COFF-derived storage layout: reachable instructions and indexed table relocations; runtime index domains are still unproved"
            : declared?"COFF control flow checked the declared function auxiliary extent; the declared boundary is retained"
            : "COFF-derived code extent: unique function in a COMDAT allocation with known limits; all bytes accounted for as code and filler within those limits");
        input=std::move(rebuilt);
    } catch(const Undetermined&) {
        if(analysis.saw_table || (analysis.whole_comdat && input.extent_source==ExtentSource::Inferred))input.diagnostics.emplace_back(incomplete_text::storage_incomplete);
    }
    return input;
}
static bool code_function(const Object& object, std::size_t index)
{
    if(index>=object.symbols().size())return false;
    const auto& symbol=object.symbols()[index];
    return symbol.function() && symbol.section && symbol.location==Location::Defined
        && object.sections()[*symbol.section].storage==Storage::Code;
}
bool shared_comdat(const Object& object,std::size_t section)
{
    const auto sections=object.sections();
    const auto leader=sections[section].associated_section.value_or(section);
    if(leader>=sections.size()||(!(sections[leader].characteristics&0x1000)&&!sections[leader].selection)
        ||sections[leader].selection==1)return false; // No duplicates: every function of a /Gy object, inline or not.
    return std::ranges::any_of(object.section_symbols(leader),[&](auto at) {return object.symbols()[at].storage_class==2;});
}
static SymbolInput read_rebuilt_symbol_impl(const Object& object,std::size_t index,const NativeTaskControl* control, std::uint32_t lead = 0)
{
    if(code_function(object,index)) {
        const auto& symbol=object.symbols()[index];
        lead=symbol.value-object.table_leads(*symbol.section).start_of(symbol.value);
    }
    auto input=read_rebuilt_layout(object,index,control,lead);
    name_section_branches(object,index,input,control);
    if(const auto& symbol=object.symbols()[index];symbol.section)input.shared_copy=shared_comdat(object,*symbol.section);
    return input;
}
SymbolInput read_rebuilt_symbol(const Object& object,std::size_t index,const NativeTaskControl* control)
{
    auto input=read_rebuilt_symbol_impl(object,index,control);
    annotate_generated_symbol(input,{},control);
    return input;
}
bool verified_symbol_prefix(const Object& object, std::size_t index, std::uint32_t lead)
{
    if (!lead || index >= object.symbols().size()) return false;
    const auto& symbol = object.symbols()[index];
    if (symbol.location != Location::Defined || !symbol.section || symbol.function() || symbol.section_symbol
        || symbol.value != lead) return false;
    const auto& section = object.sections()[*symbol.section];
    if ((section.storage != Storage::Data && section.storage != Storage::ReadOnlyData)
        || !section.selection || section.selection == 5 || object.bytes(section).size() <= lead)
        return false;
    const auto definitions = object.section_symbols(*symbol.section);
    return std::ranges::all_of(definitions, [&](auto other) {
        const auto& candidate = object.symbols()[other];
        return other == index || candidate.marker() || candidate.section_symbol;
    });
}

SymbolInput read_paired_rebuilt_symbol(const Object& object, std::size_t index, const SymbolInput& target,
                                      const NativeTaskControl* control)
{
    // The jump tables in front of a function are what the object has, never what the original has.
    if (!target.lead || code_function(object,index)) return read_rebuilt_symbol(object,index,control);
    if (!verified_symbol_prefix(object,index,target.lead))
        throw ValidationError("Rebuilt definition is missing a verified symbol prefix");
    return read_rebuilt_symbol_impl(object,index,control,target.lead);
}
} // namespace diffzilla::diff
