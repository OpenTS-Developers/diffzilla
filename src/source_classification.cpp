#include "source_classification.hpp"
#include "format_constants.hpp"
#include "compiler_proof_bytes.hpp"
#include "sha256.hpp"
#include "diffzilla/pe_imports.hpp"
#include "project_read_access.hpp"
#include "switch_storage_v2.hpp"
#include "switch_storage_budget.hpp"
#include "code_analysis.hpp"
#include "json.hpp"
#include <algorithm>
#include <charconv>
#include <set>

namespace diffzilla::detail {
namespace {
using Json=nlohmann::json;
constexpr std::string_view family="reference-source-classification-v1";
void need(bool value,std::string_view message) {
    if(!value)throw ValidationError("reference-source-classification-v1: "+std::string(message));
}
void keys(const Json& j,std::initializer_list<std::string_view> fields) {
    need(j.is_object() && j.size()==fields.size(),"wrong closed descriptor fields");
    for(auto field:fields)need(j.contains(std::string(field)),"missing descriptor field");
}
std::uint64_t number(const Json& j) {
    need(j.is_string(),"coordinate must be an unsigned string");auto s=j.get<std::string>();std::string_view text=s;int base=10;
    if(text.starts_with("0x")){text.remove_prefix(2);base=16;}std::uint64_t value=0;
    auto result=std::from_chars(text.data(),text.data()+text.size(),value,base);
    need(!text.empty() && result.ec==std::errc{} && result.ptr==text.data()+text.size(),"invalid coordinate");return value;
}
std::string text(const Json& j) {need(j.is_string(),"text field must be a string");return j.get<std::string>();}
Json parse(std::string_view value,const NativeTaskControl* control) {
    need(value.size()<=4096,"descriptor exceeds record bound");std::vector<std::set<std::string>> seen;
    try{return Json::parse(value,[&](int depth,Json::parse_event_t event,Json& cell){
        task_checkpoint(control);need(depth<=8,"descriptor depth limit");
        if(event==Json::parse_event_t::object_start)seen.emplace_back();
        if(event==Json::parse_event_t::key)need(seen.back().insert(cell.get<std::string>()).second,"duplicate JSON key");
        if(event==Json::parse_event_t::object_end)seen.pop_back();return true;
    });}catch(const Json::exception&){throw ValidationError("reference-source-classification-v1: malformed descriptor JSON");}
}
std::vector<std::byte> hex_bytes(std::string_view value) {
    need(value.size()%2==0,"invalid byte string");std::vector<std::byte> bytes;
    for(std::size_t i=0;i<value.size();i+=2){unsigned n=0;auto p=std::from_chars(value.data()+i,value.data()+i+2,n,16);
        need(p.ec==std::errc{} && p.ptr==value.data()+i+2,"invalid byte string");bytes.push_back(std::byte{static_cast<unsigned char>(n)});}return bytes;
}
bool overlap(std::uint64_t at,std::uint64_t size,std::uint64_t start,std::uint64_t end) {return at<end && at+size>start;}
using SelectedIds = std::set<std::string_view, std::less<>>;
void select(SelectedIds& ids, std::string_view id, SwitchProofBudget& budget)
{
    need(id.size() <= 4096, "selected identity exceeds field bound");
    if (ids.contains(id))
        return;
    budget.memory(2 * (sizeof(std::string_view) + 128));
    ids.insert(id);
}
template<class Model> struct BasicIndex {
    const Model& p;
    SwitchProofBudget& budget;
    const PostLinkPatchSet* compiler = nullptr;
    std::string compiler_basis;
    std::map<std::string_view,const ProjectSymbol*> symbols;
    std::map<std::string_view,const Contribution*> contributions;
    std::map<std::string_view,const ProjectReference*> references;
    std::vector<const ProjectReference*> ordered;
    BasicIndex(const Model& project, SwitchProofBudget& ledger, const PostLinkPatchSet* bytes = nullptr)
        : p(project), budget(ledger), compiler(bytes)
    {
        if (compiler) {
            need(compiler->image_sha256() == p.image.sha256, "compiler source identity differs");
            budget.memory(compiler->retained_bytes());
        }
        auto count=p.symbols.size()+p.contributions.size()+p.references.size();
        budget.admit_model(count);budget.memory(count*160);
        budget.memory(128);
        {
            ScopedSwitchProofStaging framing(budget);
            std::size_t declarations = 0;
            for (const auto& table : p.extra_tables)
                if (table.path.starts_with("evidence/"))
                    for (const auto& row : table.rows) {
                        task_checkpoint(budget.control);
                        if (row.size() == 6 && row[1] == "post-link-patch-v1") {
                            need(declarations < 65536, "compiler declaration count bound");
                            ++declarations;
                        }
                    }
            budget.memory(2 * (declarations * sizeof(const std::vector<std::string>*) + 64));
            compiler_basis = compiler_proof_declaration_digest(project, ledger.control);
        }
        for(const auto& s:p.symbols)need(symbols.emplace(s.id,&s).second,"duplicate symbol identity");
        for(const auto& c:p.contributions)need(contributions.emplace(c.id,&c).second,"duplicate contribution identity");
        for(const auto& r:p.references){need(references.emplace(r.id,&r).second,"duplicate reference identity");ordered.push_back(&r);}
        std::ranges::sort(ordered,[](auto a,auto b){return std::tie(a->source.value,a->id)<std::tie(b->source.value,b->id);});
    }
    template<class T>const T& get(const std::map<std::string_view,const T*>& items,std::string_view id)const {
        auto found=items.find(id);need(found!=items.end(),"missing mapping dependency");return *found->second;
    }
    std::optional<TargetValue> anchor(const ProjectReference& r) const
    {
        if (r.target_id.starts_with("anchor:")) {
            const auto it = contributions.find(std::string_view(r.target_id).substr(7));
            if (it != contributions.end())
                return TargetValue{it->second->rva};
        } else {
            const auto it = symbols.find(r.target_id);
            if (it != symbols.end() && it->second->rva)
                return TargetValue{*it->second->rva};
        }
        return {};
    }
    std::vector<std::byte> selected(const PeImage& image, PostLinkLocation location, std::uint64_t at,
                                    std::uint64_t size, const NativeTaskControl* control) const
    {
        ScopedSwitchProofStaging transient(budget);
        budget.memory(0);
        const auto available = budget.staging_admission() - budget.staging;
        const auto allowance = std::min(available, std::size_t{32u * 1024 * 1024});
        if (allowance < 4096)
            throw ExportLimitError("Classification byte-read admission exhausted");
        budget.memory(allowance);
        PostLinkLimits limits;
        limits.working_bytes = compiler->retained_bytes() + allowance;
        limits.read_bytes = std::max(std::size_t{1}, static_cast<std::size_t>(size));
        NativeTaskControl quiet;
        if (control)
            quiet.stop_token = control->stop_token;
        return read_pre_link(image, *compiler, location, at, size, limits, &quiet).bytes;
    }
    std::vector<std::byte> read(const PeImage& image, Rva at, std::uint64_t size,
                                const NativeTaskControl* control) const
    {
        if (!compiler)
            return image.read(at, size);
        return selected(image, PostLinkLocation::Rva, at.value, size, control);
    }
    std::optional<std::int64_t> destination(const ProjectReference& r)const {
        std::optional<Rva> anchor;
        if(r.target_id.starts_with("anchor:")) {
            auto it=contributions.find(std::string_view(r.target_id).substr(7));if(it!=contributions.end())anchor=it->second->rva;
        } else {auto it=symbols.find(r.target_id);if(it!=symbols.end())anchor=it->second->rva;}
        if(!anchor)return {};return std::int64_t(anchor->value)+r.addend;
    }
};
using Index=BasicIndex<Project>;
struct Window {Rva start;std::uint64_t size;std::string digest;};
struct Claim {
    Json json;SourceClassification result;const ProjectReference* reference=nullptr;const Contribution* allocation=nullptr;
    Window caller,reader,comparator,converter;std::uint64_t rows=0,stride=0,row_index=0,offset=0;
    std::string token, row_digest, view_digest;
    SelectedIds refs, symbols, contributions;
};
Window window(const Json& j) {keys(j,{"rva","size","sha256"});auto at=number(j["rva"]),size=number(j["size"]);
    need(at<=UINT32_MAX && size && size<=256 && size<=UINT32_MAX-at,"invalid code window");return {Rva{static_cast<std::uint32_t>(at)},size,text(j["sha256"])};}
Claim claim(const auto& idx,std::string_view subject,std::string_view evidence,std::string_view value,SwitchProofBudget& budget) {
    budget.memory(4096u * 64 + 16384);
    Claim c;c.json=parse(value,budget.control);const auto& j=c.json;
    keys(j,{"contract","version","classification","image_sha256","reference","source","view","consumer","dependency_digest"});
    need(j["contract"]==std::string(family) && j["version"].is_number_integer() && j["version"]==1
        && j["classification"]=="nul-terminated-ascii-row-byte-span" && j["image_sha256"]==idx.p.image.sha256,"unsupported classification/image");
    const auto& r=idx.get(idx.references,subject);c.reference=&r;
    keys(j["reference"],{"id","contribution","source","kind","target","addend","observed_target","state","provenance"});
    const auto& saved=j["reference"];
    need(saved["id"]==r.id && saved["contribution"]==r.contribution_id && number(saved["source"])==r.source.value
        && saved["kind"]=="dir32" && r.kind==RelocationKind::Dir32 && saved["target"]==r.target_id
        && saved["state"]=="rejected" && r.state==ReferenceState::Rejected && saved["provenance"]==r.provenance,
        "historical reference tuple/state differs");
    auto addend=text(saved["addend"]);std::int64_t delta=0;
    try{std::size_t used=0;delta=std::stoll(addend,&used,0);need(used==addend.size(),"invalid saved addend");}
    catch(const std::exception&){need(false,"invalid saved addend");}
    need(delta==r.addend && r.observed_target && number(saved["observed_target"])==r.observed_target->value,"historical arithmetic/observation differs");
    const auto target=idx.destination(r);need(target && *target>=0 && *target<=UINT32_MAX && *target==r.observed_target->value,"invalid subject anchor/addend");
    keys(j["source"],{"rva","candidate_size","bytes","semantic_element_size"});
    need(number(j["source"]["rva"])==r.source.value && number(j["source"]["candidate_size"])==4
        && number(j["source"]["semantic_element_size"])==1 && hex_bytes(text(j["source"]["bytes"])).size()==4,"source width/geometry differs");
    keys(j["view"],{"symbol","rva","row_count","row_stride","view_sha256","row_index","row_rva","row_sha256","token","offset","extent_claim"});
    const auto& v=j["view"];auto id=text(v["symbol"]);const auto& s=idx.get(idx.symbols,id);
    const auto& allocation=idx.get(idx.contributions,r.contribution_id);c.allocation=&allocation;
    c.rows=number(v["row_count"]);c.stride=number(v["row_stride"]);c.row_index=number(v["row_index"]);c.offset=number(v["offset"]);
    auto start=number(v["rva"]);need(c.rows && c.rows<=127 && c.stride && c.stride<=64 && c.row_index<c.rows && c.offset+4<=c.stride,
        "Invalid byte range in the row");
    const auto bytes=c.rows*c.stride;need(start<=UINT32_MAX && bytes<=UINT32_MAX-start && s.kind==SymbolKind::Data && s.rva && !s.lead
        && s.rva->value==start && s.contribution_id==allocation.id && allocation.kind!=SectionKind::Code && allocation.kind!=SectionKind::Bss
        && start>=allocation.rva.value && start+bytes<=std::uint64_t(allocation.rva.value)+allocation.size,"foreign/unbacked source view");
    need(number(v["row_rva"])==start+c.row_index*c.stride && r.source.value==start+c.row_index*c.stride+c.offset
        && v["extent_claim"]=="accessed-view-only-not-native-object-capacity-or-backing","row/source relationship differs");
    const auto digest = text(j["dependency_digest"]);
    for (const auto field : {evidence, std::string_view(r.id), std::string_view(id), std::string_view(digest)}) {
        need(field.size() <= 4096, "classification output identity exceeds field bound");
        budget.memory(2 * (field.size() + sizeof(StableId) + 64));
    }
    c.result = {std::string(evidence), r.id, id, r.source, Rva{static_cast<std::uint32_t>(start)}, bytes, digest};
    c.token=text(v["token"]);c.row_digest=text(v["row_sha256"]);c.view_digest=text(v["view_sha256"]);
    keys(j["consumer"],{"base_reference","base_field","callsite","call_target","caller_window","reader_window","byte_comparator_window","scalar_converter_window"});
    const auto& consumer=j["consumer"];c.caller=window(consumer["caller_window"]);c.reader=window(consumer["reader_window"]);
    c.comparator=window(consumer["byte_comparator_window"]);c.converter=window(consumer["scalar_converter_window"]);
    need(c.caller.size==22 && c.reader.size==71 && c.comparator.size==140 && c.converter.size==252,"unsupported complete consumer grammar extent");
    std::vector<Window> windows={c.caller,c.reader,c.comparator,c.converter};
    for(std::size_t a=0;a<windows.size();++a)for(std::size_t b=a+1;b<windows.size();++b)
        need(!overlap(windows[a].start.value,windows[a].size,windows[b].start.value,std::uint64_t(windows[b].start.value)+windows[b].size),"consumer windows overlap");
    const auto& base=idx.get(idx.references,text(consumer["base_reference"]));
    need(base.state == ReferenceState::Accepted && base.kind == RelocationKind::Dir32 &&
             base.source.value == c.caller.start.value + 9 && number(consumer["base_field"]) == base.source.value &&
             base.target_id == s.id && base.addend == 0 &&
             idx.destination(base) == std::optional<std::int64_t>(start) &&
             (!idx.compiler_basis.empty() || !base.observed_target || base.observed_target->value == start),
         "base operand/identity differs");
    need(number(consumer["callsite"])==c.caller.start.value+14 && number(consumer["call_target"])==c.reader.start.value,"caller/reader identity differs");
    select(c.refs, r.id, budget);
    select(c.refs, base.id, budget);
    select(c.symbols, s.id, budget);
    select(c.contributions, allocation.id, budget);
    for(const auto& other:idx.p.references) {
        budget.step();const auto destination=idx.destination(other);
        if(overlap(other.source.value,4,r.source.value,std::uint64_t(r.source.value)+4))need(other.id==r.id,"competing/crossing source field");
        const bool incoming=(destination && *destination>=static_cast<std::int64_t>(start) && *destination<static_cast<std::int64_t>(start+bytes))
            || (other.observed_target && other.observed_target->value>=start && other.observed_target->value<start+bytes) || other.target_id==s.id;
        if(incoming)need(other.id==base.id,"unknown/contradictory source-view consumer");
        bool relevant=other.id==r.id || incoming || overlap(other.source.value,4,start,start+bytes);
        for(const auto& w:windows)relevant|=overlap(other.source.value,4,w.start.value,std::uint64_t(w.start.value)+w.size);
        if (relevant) {
            select(c.refs, other.id, budget);
            if (idx.symbols.contains(other.target_id))
                select(c.symbols, other.target_id, budget);
            select(c.contributions, other.contribution_id, budget);
        }
    }
    for(const auto& other:idx.p.contributions){budget.step();need(other.id==allocation.id
        || !overlap(other.rva.value,other.size,start,start+bytes),"foreign allocation overlaps source view");}
    for(const auto& other:idx.p.symbols){budget.step();if(!other.rva)continue;
        if(overlap(other.extent_start().value,other.size ? other.extent_size() : 1,start,start+bytes)) {
            need(other.id == s.id, "overlapping code/pointer/data identity in source view");
            select(c.symbols, other.id, budget);
        }
    }
    for(const auto& fold:idx.p.fold_groups)need(!overlap(fold.start.value,fold.size,start,start+bytes),"fold overlaps source view");
    if (idx.symbols.contains(r.target_id))
        select(c.symbols, r.target_id, budget);
    else if (r.target_id.starts_with("anchor:"))
        select(c.contributions, std::string_view(r.target_id).substr(7), budget);
    for (const auto& symbol_id : c.symbols) {
        const auto& symbol = idx.get(idx.symbols, symbol_id);
        if (!symbol.contribution_id.empty())
            select(c.contributions, symbol.contribution_id, budget);
    }
    return c;
}

// Address-independent x86 grammar: fixed register/stack/control structure,
// separately authenticated address fields and descriptor-valued caller constants.
constexpr std::string_view caller_pattern=
    "8d5424006a006a00680000000052e80000000083c410"
    ;
const std::vector<std::pair<unsigned,RelocationKind>> caller_fields={{9,RelocationKind::Dir32},{15,RelocationKind::Rel32}};
constexpr std::string_view reader_pattern=
    "518a4424105332db568b7424148844240b84c0762a578b7c2420558b6c24185655e80000000083c40885c07504885c24138a44242003f7fec33ad872"
    "e25d5f8a44240b5e5b59c3"
    ;
const std::vector<std::pair<unsigned,RelocationKind>> reader_fields={{34,RelocationKind::Rel32}};
constexpr std::string_view comparator_pattern=
    "558bec5756538b750c8b7d088d050000000083780800753bb0ff8bc00ac0742e8a06468a274738c474f22c413c1a1ac980e12002c1044186e02c413c"
    "1a1ac980e12002c1044138e074d21ac01cff0fbec0eb34b8ff00000033db8bc00ac074278a06468a1f4738d874f25053e8000000008bd883c404e800"
    "00000083c40438c374da1bc083d8ff5b5e5fc9c3"
    ;
const std::vector<std::pair<unsigned,RelocationKind>> comparator_fields={{14,RelocationKind::Dir32},{109,RelocationKind::Rel32},{119,RelocationKind::Rel32}};
constexpr std::string_view converter_pattern=
    "a10000000083ec0885c053751e8b44241083f8410f8cdd00000083f85a0f8fd400000083c0205b83c408c38b5c241081fb000100007d2c833d000000"
    "00017e0d6a0153e80000000083c408eb0ba1000000008a045883e00185c075078bc35b83c408c38b15000000008bc3c1f8088bc881e1ff000000f644"
    "4a0180741488442410885c2411c644241200b802000000eb0e885c2410c644241100b8010000006a008d4c24086a03518d54241c50a1000000005268"
    "0001000050e80000000083c41c85c075078bc35b83c408c383f801750e8b44240425ff0000005b83c408c38b4424058b4c240425ff00000081e1ff00"
    "0000c1e0080bc15b83c408c3"
    ;
const std::vector<std::pair<unsigned,RelocationKind>> converter_fields={{1,RelocationKind::Dir32},{57,RelocationKind::Dir32},{68,RelocationKind::Rel32},{78,RelocationKind::Dir32},{101,RelocationKind::Dir32},{174,RelocationKind::Dir32},{186,RelocationKind::Rel32}};
void arithmetic(const auto& idx, const ProjectReference& r, const PeImage& image, const NativeTaskControl* control)
{
    need(r.state==ReferenceState::Accepted,"consumer field is not accepted");auto target=idx.destination(r);
    need(target && *target >= 0 && *target <= UINT32_MAX, "undefined/overflowed consumer target");
    if (idx.compiler) {
        NativeTaskControl quiet;
        if (control)
            quiet.stop_token = control->stop_token;
        ScopedSwitchProofStaging transient(idx.budget);
        idx.budget.memory(0);
        const auto remaining = idx.budget.staging_admission() - idx.budget.staging;
        const auto allowance = std::min(remaining, std::size_t{32u * 1024 * 1024});
        if (allowance < 4096)
            throw ExportLimitError("Classification reference audit admission exhausted");
        idx.budget.memory(allowance);
        PostLinkLimits limits;
        limits.working_bytes = idx.compiler->retained_bytes() + allowance;
        limits.read_bytes = 4;
        const auto audit = audit_post_link_reference(image, *idx.compiler, r, idx.anchor(r), limits, &quiet);
        need(audit.observations_match != false, "saved original consumer observation differs");
        need(!audit.invalid_intent && audit.intent_matches == true, "compiler/current consumer arithmetic differs");
        return;
    }
    auto bytes = image.read(r.source, 4);
    std::uint32_t value = 0;
    for(unsigned i=0;i<4;++i)value|=std::to_integer<std::uint32_t>(bytes[i])<<(8*i);
    auto actual=r.kind==RelocationKind::Dir32?std::int64_t(value)-image.image_base()
        :std::int64_t(r.source.value)+4+static_cast<std::int32_t>(value);
    need(actual==*target && (!r.observed_target || r.observed_target->value==actual),"original/current/observed consumer arithmetic differs");
}
std::vector<const ProjectReference*> grammar(const auto& idx,const PeImage& image,const Window& w,std::string_view pattern,
    const std::vector<std::pair<unsigned,RelocationKind>>& fields,SwitchProofBudget& budget,bool caller=false) {
    auto bytes = idx.read(image, w.start, w.size, budget.control);
    need(sha256(bytes) == w.digest, "consumer image hash differs");
    auto expected=hex_bytes(pattern);need(expected.size()==bytes.size(),"wrong consumer grammar size");
    std::set<unsigned> masked;
    for(const auto& [offset,kind]:fields){(void)kind;for(unsigned i=0;i<4;++i)masked.insert(offset+i);}
    if(caller)for(unsigned at:{3u,5u,7u})masked.insert(at);
    for(unsigned at=0;at<bytes.size();++at)if(!masked.contains(at))need(bytes[at]==expected[at],"unsupported original consumer opcode/ABI grammar");
    // Complete Zydis decode authenticates every masked field as an instruction
    // operand; hashes and masked bytes alone are not evidence of a consumer.
    ZydisDecoder decoder{};ZydisDecoderInit(&decoder,ZYDIS_MACHINE_MODE_LEGACY_32,ZYDIS_STACK_WIDTH_32);
    std::map<unsigned,RelocationKind> operands;
    for(unsigned at=0;at<bytes.size();) {
        budget.step();ZydisDecodedInstruction ins{};std::array<ZydisDecodedOperand,ZYDIS_MAX_OPERAND_COUNT> ops{};
        need(ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,bytes.data()+at,bytes.size()-at,&ins,ops.data()))
            && ins.length && at+ins.length<=bytes.size(),"incomplete original consumer instructions");
        if(ins.raw.disp.size==32)operands.emplace(at+ins.raw.disp.offset,RelocationKind::Dir32);
        for(const auto& imm:ins.raw.imm)if(imm.size==32)operands.emplace(at+imm.offset,imm.is_relative?RelocationKind::Rel32:RelocationKind::Dir32);
        at+=ins.length;
    }
    std::vector<const ProjectReference*> result;
    for(const auto& [offset,kind]:fields) {
        need(operands.contains(offset) && operands.at(offset)==kind,"consumer field is not its original typed operand");
        const auto source=w.start.value+offset;const ProjectReference* match=nullptr;
        auto first=std::lower_bound(idx.ordered.begin(),idx.ordered.end(),source>3?source-3:0,
            [](auto ref,std::uint32_t value){return ref->source.value<value;});
        for(auto it=first;it!=idx.ordered.end() && (*it)->source.value<std::uint64_t(source)+4;++it) {
            budget.step();const auto& r=**it;
            need(!match && r.source.value==source && r.kind==kind,"duplicate/crossing/mistyped consumer field");match=&r;
        }
        need(match,"missing real consumer address/control field");
        const auto& contribution=idx.get(idx.contributions,match->contribution_id);
        need(contribution.kind==SectionKind::Code && w.start.value>=contribution.rva.value
            && std::uint64_t(w.start.value)+w.size<=std::uint64_t(contribution.rva.value)+contribution.size,"foreign consumer field allocation");
        arithmetic(idx, *match, image, budget.control);
        result.push_back(match);
    }
    return result;
}
void semantic(const auto& idx,Claim& c,const PeImage& image,SwitchProofBudget& budget) {
    need(image.sha256()==idx.p.image.sha256 && image.image_base()==idx.p.image.image_base && image.image_size()==idx.p.image.image_size,
        "original image identity differs");
    need(bool(idx.compiler) == !idx.compiler_basis.empty(), "classification compiler basis is missing or unexpected");
    ScopedSwitchProofStaging temporary(budget);
    budget.memory(64 * 1024);
    const std::uint64_t at=c.result.view.value,end=at+c.result.view_size;
    need(std::ranges::any_of(image.sections(),[&](const auto& s){return !(s.characteristics&0x20000000u)
        && at>=s.rva && end<=std::uint64_t(s.rva)+s.raw_size;}),"source view lacks original nonexecutable file backing");
    for(const auto& w:{c.caller,c.reader,c.comparator,c.converter})
        need(std::ranges::any_of(image.sections(),[&](const auto& s){return (s.characteristics&0x20000020u)==0x20000020u
            && w.start.value>=s.rva && std::uint64_t(w.start.value)+w.size<=std::uint64_t(s.rva)+s.raw_size;}),"consumer lacks original executable backing");
    std::optional<ImageRange> iat;
    const auto declared = image.directory(ImageDirectory::ImportAddressTable),
               imports = image.directory(ImageDirectory::Import);
    if ((declared.rva && declared.size) || (!imports.rva && !imports.size))
        iat = import_address_table(image);
    else {
        ScopedSwitchProofStaging inspecting(budget);
        budget.memory(0);
        PeImportLimits limits;
        limits.retained_bytes = std::min(
            limits.retained_bytes, budget.staging_admission() - budget.staging);
        if (limits.retained_bytes < 16384)
            throw ExportLimitError("Classification IAT inspection admission exhausted");
        budget.memory(limits.retained_bytes);
        NativeTaskControl quiet;
        if (budget.control)
            quiet.stop_token = budget.control->stop_token;
        const auto layout = inspect_pe_imports(image, limits, &quiet);
        iat = import_address_table(layout, &quiet);
    }
    if (iat)
        need(!overlap(iat->start.value, iat->end - iat->start.value, at, end), "IAT overlaps source view");
    auto view = idx.read(image, c.result.view, c.result.view_size, budget.control);
    need(sha256(view) == c.view_digest, "accessed view hash differs");
    for(std::uint64_t row=0;row<c.rows;++row) {
        budget.step();auto first=view.begin()+row*c.stride,last=first+c.stride;auto nul=std::find(first,last,std::byte{0});
        need(nul!=last && std::all_of(first,nul,[](auto b){auto n=std::to_integer<unsigned>(b);return n>=32 && n<=126;})
            && std::all_of(nul,last,[](auto b){return b==std::byte{0};}),"view is not complete NUL-terminated ASCII rows");
    }
    auto row = idx.read(image, Rva{static_cast<std::uint32_t>(at + c.row_index * c.stride)}, c.stride, budget.control);
    auto nul=std::find(row.begin(),row.end(),std::byte{0});std::string token;
    for(auto it=row.begin();it!=nul;++it)token+=std::to_integer<char>(*it);
    need(token==c.token && sha256(row)==c.row_digest && c.offset+4<=static_cast<std::uint64_t>(nul-row.begin())+1,
        "candidate is not wholly inside the declared token/NUL span");
    const auto candidate = idx.read(image, c.reference->source, 4, budget.control);
    need(candidate == hex_bytes(text(c.json["source"]["bytes"])),
         idx.compiler ? "candidate compiler bytes differ" : "candidate original bytes differ");
    const auto historical = idx.compiler ? image.read(c.reference->source, 4) : candidate;
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= std::to_integer<std::uint32_t>(historical[i]) << (8 * i);
    need(std::int64_t(value)-image.image_base()==idx.destination(*c.reference),"historical numeric observation/raw arithmetic differs");
    const auto caller=grammar(idx,image,c.caller,caller_pattern,caller_fields,budget,true);
    const auto reader=grammar(idx,image,c.reader,reader_pattern,reader_fields,budget);
    const auto comparator=grammar(idx,image,c.comparator,comparator_pattern,comparator_fields,budget);
    const auto converter=grammar(idx,image,c.converter,converter_pattern,converter_fields,budget);
    auto caller_bytes = idx.read(image, c.caller.start, c.caller.size, budget.control);
    need(std::to_integer<unsigned>(caller_bytes[5])==c.stride && std::to_integer<unsigned>(caller_bytes[7])==c.rows,
        "caller stride or count differs");
    need(idx.destination(*caller[0])==std::optional<std::int64_t>(c.result.view.value)
        && idx.destination(*caller[1])==std::optional<std::int64_t>(c.reader.start.value)
        && idx.destination(*reader[0])==std::optional<std::int64_t>(c.comparator.start.value)
        && idx.destination(*comparator[1])==std::optional<std::int64_t>(c.converter.start.value)
        && idx.destination(*comparator[2])==std::optional<std::int64_t>(c.converter.start.value),"consumer chain/call arithmetic differs");
    // Authenticate every byte of the chosen physical image. Unknown bytes cannot
    // establish absence of another address-bearing consumer. Three lookahead bytes
    // cover words straddling a bounded scan chunk.
    // The scan is linear and steps the budget per page, so the image's size is no reason to refuse.
    const auto raw=image.bytes();std::size_t hits=0;
    const auto allowed = image.file_offset(caller[0]->source, 4);
    const auto scan = [&](std::span<const std::byte> bytes, std::size_t file, std::size_t count) {
        for (std::size_t local = 0; local < count; ++local) {
            if ((file + local) % 4096 == 0)
                budget.step();
            std::uint32_t word = 0;
            for (unsigned i = 0; i < 4; ++i)
                word |= std::to_integer<std::uint32_t>(bytes[local + i]) << (8 * i);
            if ((word >= at && word < end) ||
                (word >= std::uint64_t(image.image_base()) + at && word < std::uint64_t(image.image_base()) + end)) {
                need(++hits <= 4096, "static address hit bound");
                need(allowed && *allowed == file + local && word == std::uint64_t(image.image_base()) + at,
                     idx.compiler ? "unknown/contradictory compiler source-view address consumer"
                                  : "unknown/contradictory original source-view address consumer");
            }
        }
    };
    if (!idx.compiler) {
        if (raw.size() >= 4)
            scan(raw, 0, raw.size() - 3);
    } else {
        constexpr std::size_t chunk = 65536;
        ScopedSwitchProofStaging scanning(budget);
        budget.memory(chunk + 3);
        NativeTaskControl quiet;
        if (budget.control)
            quiet.stop_token = budget.control->stop_token;
        for (std::size_t file = 0; file + 3 < raw.size();) {
            const auto count = std::min(chunk, raw.size() - file - 3);
            const auto bytes = idx.selected(image, PostLinkLocation::File, file, count + 3, &quiet);
            scan(bytes, file, count);
            file += count;
        }
    }
    need(hits == 1, idx.compiler ? "missing or ambiguous compiler source-view consumer"
                                 : "missing or ambiguous original source-view consumer");
}
std::string dependency(const auto& idx,const Claim& c,SwitchProofBudget& budget) {
    Sha256 bytes;
    const auto frame = [&](std::string_view s) {
        need(s.size() <= 4096, "dependency field bound");
        budget.memory((s.size() + 24) * 4);
        bytes.update(std::to_string(s.size()) + ":");
        bytes.update(s);
    };
    const auto n=[&](auto value){frame(std::to_string(value));};
    frame(stored_format::source_classification_dependencies);frame(idx.p.image.id);frame(idx.p.image.sha256);
    if (!idx.compiler_basis.empty()) {
        frame("reference-source-classification-compiler-byte-basis-v1");
        frame(idx.compiler_basis);
    }
    n(idx.p.image.image_base);
    n(idx.p.image.image_size);
    budget.memory(4096u * 64 + 16384);
    auto descriptor = c.json;
    descriptor["dependency_digest"] = "";
    frame(descriptor.dump());
    SelectedIds source_ids;
    const auto provenance = [&](std::string_view p) {
        auto split = p.rfind(':');
        if (split != p.npos)
            select(source_ids, p.substr(0, split), budget);
    };
    for(const auto& id:c.refs) {
        const auto& r=idx.get(idx.references,id);frame("reference");frame(r.id);frame(r.contribution_id);n(r.source.value);n(static_cast<unsigned>(r.kind));
        frame(r.target_id);n(r.addend);frame(r.observed_target?std::to_string(r.observed_target->value):"absent");n(static_cast<unsigned>(r.state));
        frame(r.provenance);provenance(r.provenance);
    }
    for(const auto& id:c.symbols) {
        const auto& s=idx.get(idx.symbols,id);frame("symbol");frame(s.id);frame(s.name);frame(s.display_name);frame(s.contribution_id);
        frame(s.rva?std::to_string(s.rva->value):"absent");n(static_cast<unsigned>(s.binding));n(static_cast<unsigned>(s.kind));
        frame(s.size?std::to_string(*s.size):"absent");frame(s.type_id);frame(s.catalog_id);frame(s.provenance);provenance(s.provenance);
        if(s.lead){frame("symbol-lead-v1");n(s.lead);}
    }
    for(const auto& id:c.contributions)if(!id.empty()) {
        const auto& a=idx.get(idx.contributions,id);frame("contribution");frame(a.id);frame(a.module_id);frame(a.section_id);n(a.rva.value);n(a.size);
        n(static_cast<unsigned>(a.kind));frame(a.alignment?std::to_string(*a.alignment):"absent");n(a.comdat);frame(a.provenance);provenance(a.provenance);
        for(const auto& section:idx.p.sections)if(section.id==a.section_id){frame(section.id);frame(section.name);n(section.start.value);n(section.end);}
        for(const auto& module:idx.p.modules)if(module.id==a.module_id){frame(module.id);frame(module.name);frame(module.object_path);}
    }
    using Row = std::vector<std::string>;
    std::vector<const Row*> evidence, aliases, sources;
    const auto append = [&](auto& rows, const Row& row) {
        budget.memory(2 * (sizeof(const Row*) + 16));
        rows.push_back(&row);
    };
    for(const auto& doc:idx.p.extra_tables)for(const auto& row:doc.rows) {
        budget.step();
        if (doc.path.starts_with("evidence/") && row.size() == 6 &&
            !row[1].starts_with("reference-source-classification-v") &&
            !row[1].starts_with("function-owned-switch-storage-v") &&
            !row[1].starts_with("function-owned-comparison-storage-v") &&
            (c.symbols.contains(row[2]) || c.refs.contains(row[2]))) {
            append(evidence, row);
            if (!row[3].empty())
                select(source_ids, row[3], budget);
        }
        if(doc.path.starts_with("aliases/") && row.size()==5 && c.symbols.contains(row[1])) {
            append(aliases, row);
            if (!row[3].empty())
                select(source_ids, row[3], budget);
        }
    }
    for(const auto& doc:idx.p.extra_tables)if(doc.path=="sources.csv")for(const auto& row:doc.rows)
                if (row.size() == 4 && source_ids.contains(row[0]))
                    append(sources, row);
    SelectedIds found;
    for (const auto* row : sources) {
        need(!found.contains((*row)[0]), "duplicate supporting source");
        select(found, (*row)[0], budget);
    }
    need(found==source_ids,"missing supporting source");
    for (auto* rows : {&evidence, &aliases, &sources}) {
        std::ranges::sort(*rows, [](const auto* a, const auto* b) { return *a < *b; });
        n(rows->size());
        for (const auto* row : *rows) {
            n(row->size());
            for (const auto& cell : *row)
                frame(cell);
        }
    }
    return bytes.finish();
}
} // namespace

std::string storage_proposal_contract(std::string_view value,const NativeTaskControl* control) {
    const auto j=parse(value,control);return j.contains("contract")?text(j["contract"]):"";
}
namespace {
std::vector<SourceClassification> read_classifications(const auto& p, const PeImage* image,
                                                       const NativeTaskControl* control,
                                                       std::set<StableId>* dependency_references, auto capture)
{
    if (dependency_references) need(dependency_references->empty(), "Recording mapping dependencies requires an empty output");
    std::vector<const std::vector<std::string>*> rows;
    for(const auto& doc:p.extra_tables)if(doc.path.starts_with("evidence/"))for(const auto& row:doc.rows)
                if (row.size() == 6 && row[1] == family)
                    rows.push_back(&row);
    if (rows.empty())
        return {};
    if (image)
        need(image->sha256() == p.image.sha256 && image->image_base() == p.image.image_base &&
                 image->image_size() == p.image.image_size,
             "original image identity differs");
    const auto compiler = image ? capture() : std::shared_ptr<const PostLinkPatchSet>{};
    SwitchProofBudget budget;
    budget.control = control;
    budget.staging_limit = ScopedSourceClassificationAdmission::current();
    BasicIndex idx(p, budget, compiler.get());
    std::vector<SourceClassification> results;
    SelectedIds subjects;
    SwitchProofBudget capture_local;
    auto* capture_retained = dependency_references ? &acquire_switch_proof_budget(capture_local, control) : nullptr;
    for(const auto* row:rows) {
        budget.owner_steps = 0;
        need(!subjects.contains((*row)[2]), "duplicate source classification");
        select(subjects, (*row)[2], budget);
        auto c=claim(idx,(*row)[2],(*row)[0],(*row)[5],budget);
        if(c.result.dependency_digest!=dependency(idx,c,budget))
            need(false,"stale source classification dependency digest: evidence "+(*row)[0]+", reference "+(*row)[2]
                +". To renew the proof in the same edit as the change it depends on, use inspect.switch_storage_reproof_preview.");
        // The digest matched: under reuse its inputs are those the proof was made on.
        if(image && !reuse_unchanged_storage_proofs())semantic(idx,c,*image,budget);
        if (dependency_references) {
            for (const auto& id : c.refs) {
                budget.step();
                if (!dependency_references->contains(idx.get(idx.references, id).id)) {
                    capture_retained->memory(sizeof(StableId) + id.size() + 128, true);
                    dependency_references->insert(StableId(id));
                }
            }
        }
        results.push_back(std::move(c.result));
    }
    return results;
}
}
thread_local std::size_t ScopedSourceClassificationAdmission::current_ = 128u * 1024 * 1024;
ScopedSourceClassificationAdmission::ScopedSourceClassificationAdmission(std::size_t limit) noexcept
    : previous_(current_)
{
    current_ = std::min(current_, limit);
}
ScopedSourceClassificationAdmission::~ScopedSourceClassificationAdmission() { current_ = previous_; }
std::size_t ScopedSourceClassificationAdmission::current() noexcept { return current_; }
std::vector<SourceClassification>
reference_source_classifications_with_bytes(const ProjectReadView& supplied, const PeImage& image,
                                            const std::shared_ptr<const PostLinkPatchSet>& bytes,
                                            const NativeTaskControl* control)
{
    const auto model = supplied;
    need(model.structurally_validated(), "classification verification requires a validated mapping");
    const auto compiler = bytes;
    validate_switch_storage_features(model, control);
    return read_classifications(ProjectReadFields(model), &image, control, nullptr, [&] { return compiler; });
}
std::vector<SourceClassification> reference_source_classifications(const Project& p,const PeImage* image,
    const NativeTaskControl* control,std::set<StableId>* dependency_references) {
    validate_switch_storage_features(p,control);
    return read_classifications(p, image, control, dependency_references,
                                [&] { return capture_compiler_proof_bytes(p, *image, control); });
}
std::vector<SourceClassification> reference_source_classifications(const ProjectReadView& p,const PeImage* image,
    const NativeTaskControl* control,std::set<StableId>* dependency_references) {
    validate_switch_storage_features(p,control);
    return read_classifications(ProjectReadFields(p), image, control, dependency_references,
                                [&] { return capture_compiler_proof_bytes(p, *image, control); });
}
std::string prepare_reference_source_classification_v1(const Project& p,const PeImage& image,std::string_view subject,
    std::string_view value,const NativeTaskControl* control) {
    SwitchProofBudget budget;
    budget.control = control;
    budget.staging_limit = ScopedSourceClassificationAdmission::current();
    validate_switch_storage_features(p, control);
    const auto compiler = capture_compiler_proof_bytes(p, image, control);
    Index idx(p, budget, compiler.get());
    auto c=claim(idx,subject,"preview",value,budget);need(c.result.dependency_digest.empty(),"preview requires empty dependency digest");
    semantic(idx,c,image,budget);c.json["dependency_digest"]=dependency(idx,c,budget);auto result=c.json.dump();
    auto row=write_csv({"id","kind","entity","source","record","detail"},{{std::string(36,'e'),std::string(family),std::string(subject),
        std::string(36,'s'),"1",result}});auto header=row.find('\n');need(header!=row.npos && row.size()-header-1<=4096,"classification CSV row limit");
    return result;
}

struct SourceClassificationReproofBefore {
    const Project* project = nullptr;
    const PeImage* image = nullptr;
    std::map<StableId, std::pair<StableId, std::string>> roots;
    std::set<StableId> references;
};
std::shared_ptr<const SourceClassificationReproofBefore> capture_source_classification_reproof_before(const Project& before,
    const PeImage& image, const NativeTaskControl* control) {
    // These are the existing full predicates, including original-image semantics;
    // a digest-only or partially completed validation never yields a capture.
    std::set<StableId> references;
    const auto verified = reference_source_classifications(before, &image, control, &references);
    SwitchProofBudget local; auto& retained_budget = acquire_switch_proof_budget(local, control);
    retained_budget.memory(256, true);
    auto proof = std::make_shared<SourceClassificationReproofBefore>(); proof->project = &before; proof->image = &image;
    proof->references = std::move(references);
    for (const auto& root : verified) {
        task_checkpoint(control);
        const auto value = std::pair{root.reference_id, root.dependency_digest};
        const auto found = proof->roots.find(root.evidence_id);
        if (found == proof->roots.end()) {
            retained_budget.memory(sizeof(std::pair<StableId, std::string>) + root.evidence_id.size()
                + value.first.size() + value.second.size() + 128, true);
            proof->roots.emplace(root.evidence_id, value);
        } else need(found->second == value, "completed BEFORE root identity/digest differs");
    }
    return proof;
}
SwitchReproofResult reprove_reference_source_classifications(const Project& before, const Project& post, const PeImage& image,
    const SourceClassificationReproofBefore& verified_before, std::span<const SwitchReproofRoot> selected, SwitchProofBudget& budget) {
    task_checkpoint(budget.control);
    need(verified_before.project == &before && verified_before.image == &image, "The input differs from the one verified before the edit");
    const auto rows = [&](const Project& p) {
        std::map<StableId, const std::vector<std::string>*> result;
        for (const auto& doc : p.extra_tables) if (doc.path.starts_with("evidence/")) for (const auto& row : doc.rows) {
            budget.step();
            if (row.size() == 6 && row[1] == family) {
                budget.memory(sizeof(std::pair<StableId, const std::vector<std::string>*>) + row[0].size() + 128);
                need(result.emplace(row[0], &row).second, "Duplicate record ID in the records to recheck");
            }
        }
        return result;
    };
    // BEFORE/POST roster scans are separate startup scopes; aggregate work
    // remains on the invocation ledger, with the existing per-scope ceiling.
    budget.owner_steps = 0;
    const auto old_rows = rows(before);
    budget.owner_steps = 0;
    const auto post_rows = rows(post);
    need(old_rows.size() == post_rows.size(), "The preceding operations changed the set of saved records to recheck");
    for (const auto& [id, row] : old_rows) {
        auto found = post_rows.find(id);
        need(found != post_rows.end() && *found->second == *row, "The preceding operations changed a saved record to recheck");
    }
    std::set<StableId> chosen, owners;
    for (const auto& root : selected) {
        budget.step();
        need(chosen.insert(root.evidence_id).second && owners.insert(root.owner_id).second, "duplicate reproof owner/Evidence selection");
        auto found = old_rows.find(root.evidence_id);
        need(found != old_rows.end() && (*found->second)[2] == root.owner_id, "reproof owner/Evidence selection mismatch");
        auto proposed = parse(root.detail, budget.control), old = parse((*found->second)[5], budget.control);
        need(proposed.is_object() && proposed.contains("dependency_digest") && proposed["dependency_digest"].is_string()
            && proposed["dependency_digest"].get<std::string>().empty(), "reproof requires empty dependency_digest placeholder");
        proposed.erase("dependency_digest"); old.erase("dependency_digest");
        need(proposed == old, "reproof cannot change stored descriptor");
    }
    need(old_rows.size() == verified_before.roots.size(), "completed BEFORE root roster differs");
    for (const auto& [id, row] : old_rows) {
        const auto found = verified_before.roots.find(id);
        need(found != verified_before.roots.end() && found->second.first == (*row)[2]
            && found->second.second == text(parse((*row)[5], budget.control)["dependency_digest"]), "completed BEFORE root differs");
    }
    if (old_rows.empty()) return {};
    budget.staging_limit = std::min(budget.staging_limit, ScopedSourceClassificationAdmission::current());
    validate_switch_storage_features(post, budget.control);
    const auto compiler = capture_compiler_proof_bytes(post, image, budget.control);
    Index idx(post, budget, compiler.get());
    // Rebinding/ownership edits may change closure, not observations or proof-dependency decisions.
    for (const auto& old : before.references) {
        budget.step(); const auto& r = idx.get(idx.references, old.id);
        need(r.source == old.source && r.kind == old.kind && r.observed_target == old.observed_target
            && r.provenance == old.provenance, "reproof cannot change stored source observations");
        if (verified_before.references.contains(old.id))
            need(r.state == old.state, "reproof cannot change stored dependency reference decision: " + old.id);
    }
    SwitchReproofResult result;
    for (const auto& [id, row] : post_rows) {
        budget.owner_steps = 0;
        auto c = claim(idx, (*row)[2], id, (*row)[5], budget);
        const auto digest = dependency(idx, c, budget);
        if (digest != verified_before.roots.at(id).second) {
            need(chosen.contains(id), "affected existing root was not selected for reproof");
            result.affected_evidence_ids.push_back(id);
        }
        if (!chosen.contains(id)) continue;
        semantic(idx, c, image, budget);
        auto retained = parse((*row)[5], budget.control), canonical = c.json;
        retained.erase("dependency_digest"); canonical.erase("dependency_digest");
        need(retained == canonical, "reproof normalization changed stored descriptor");
        c.json["dependency_digest"] = digest;
        auto ready = c.json.dump(); auto updated = *row; updated[5] = ready;
        auto csv = write_csv({"id", "kind", "entity", "source", "record", "detail"}, {updated});
        auto header = csv.find('\n'); need(header != csv.npos && csv.size() - header - 1 <= 4096, "reproof descriptor CSV row limit");
        budget.memory(sizeof(SwitchReproofRoot) + id.size() + (*row)[2].size() + ready.size(), true);
        result.updates.push_back({(*row)[2], id, std::move(ready)});
    }
    task_checkpoint(budget.control);
    return result;
}
} // namespace diffzilla::detail
