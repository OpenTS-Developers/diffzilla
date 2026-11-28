// Developer acceptance harness. Generated COFF is data, never an executable.
#include "diff_annotation_json.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/image.hpp"
#include "output_reads.hpp"
#include "process_runner.hpp"
#include "json.hpp"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iostream>
#include <limits>
#include <set>

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using Bytes = std::vector<std::byte>;
void need(bool ok, const std::string& message) { if (!ok) throw ValidationError(message); }
Bytes bytes(std::initializer_list<unsigned> values)
{
    Bytes result; for (auto value : values) result.push_back(std::byte(value)); return result;
}
enum class Definition { Data, Bss, External };
struct Side {
    Bytes code;
    std::string name = "Entry", target = "_Value";
    bool relocated = false;
    Definition definition = Definition::Data;
    std::int64_t addend = 0;
};
struct Case {
    std::string id;
    Side left, right;
    bool changed = true, address_policy = false;
};
std::vector<Case> cases()
{
    Side original{bytes({0x55,0x8b,0xec,0xb8,1,0,0,0,0x83,0xc0,3,0x33,0xd2,0xd1,0xe0,0x03,0xc2,0x5d,0xc3})};
    std::vector<Case> result{{"identical",original,original,false}};
    auto add = [&](std::string id, Side right) { result.push_back({std::move(id),original,std::move(right)}); };
    auto right=original;right.code[4]=std::byte{2};add("immediate",right);
    right=original;right.code[3]=std::byte{0xb9};add("register",right);
    right=original;right.code[9]=std::byte{0xe8};add("opcode",right);
    right=original;right.code.insert(right.code.begin()+8,std::byte{0x90});add("insertion",right);
    right=original;right.code.erase(right.code.begin()+11,right.code.begin()+13);add("deletion",right);
    Side repeated{bytes({0xb8,1,0,0,0,0xb8,2,0,0,0,0xb8,3,0,0,0,0xb8,4,0,0,0,0xc3})};
    right=repeated;right.code[6]=std::byte{3};right.code[11]=std::byte{2};result.push_back({"repeated-opcodes",repeated,right});
    Side branch{bytes({0x31,0xc0,0x74,2,0x40,0x40,0xc3})};
    right=branch;right.code[3]=std::byte{3};right.code.insert(right.code.begin()+4,std::byte{0x90});
    result.push_back({"shifted-branch",branch,right});
    auto anonymous=original;anonymous.name="?Check@?A0x1234abcd@@YAXXZ";
    right=anonymous;right.name="?Check@?A0xabcd9876@@YAXXZ";result.push_back({"anonymous-namespace",anonymous,right,false});
    Side pointer{bytes({0xa1,0,0,0,0,0x83,0xc0,1,0xc3})};pointer.relocated=true;
    result.push_back({"relocation-identical",pointer,pointer,false});
    right=pointer;right.addend=4;result.push_back({"relocation-addend",pointer,right});
    right=pointer;right.definition=Definition::Bss;result.push_back({"relocation-storage",pointer,right});
    right=pointer;right.definition=Definition::External;result.push_back({"relocation-external",pointer,right,false});
    right=pointer;right.target="_Other";result.push_back({"coff-address-policy",pointer,right,true,true});
    return result;
}
Bytes object_bytes(const Side& side)
{
    std::vector<Section> sections{{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{side.code}}};
    std::vector<Symbol> symbols{{"entry",side.name,SymbolBinding::External,SymbolKind::Function,
        DefinedSymbol{"code",0},side.code.size()}};
    std::vector<Relocation> relocations;
    if (side.relocated) {
        if (side.definition==Definition::External)
            symbols.push_back({"value",side.target,SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}});
        else {
            const bool bss=side.definition==Definition::Bss;
            Section section{"data",bss?".bss":".data",Rva{0x2000},4,bss?SectionKind::Bss:SectionKind::Data,
                InitializedData{Bytes(16,std::byte{0x2a})}};
            if (bss) section.storage=UninitializedData{16};
            sections.push_back(std::move(section));
            symbols.push_back({"value",side.target,SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"data",0},{}});
        }
        relocations.push_back({"field","code",1,RelocationKind::Dir32,"value",side.addend});
    }
    return emit_coff(ExportPlan(std::move(sections),std::move(symbols),std::move(relocations))).bytes;
}
const Json& member(const Json& record, const char* camel, const char* snake)
{
    if (record.contains(camel)) return record.at(camel);
    return record.at(snake);
}
std::uint64_t integer(const Json& value)
{
    if (value.is_string()) {
        const auto text=value.get<std::string>();std::size_t used=0;const auto result=std::stoull(text,&used);
        need(used==text.size(),"Invalid reference integer");return result;
    }
    return value.get<std::uint64_t>();
}
using Rows = std::set<std::string>;
std::string key(std::optional<std::uint64_t> left, std::optional<std::uint64_t> right, bool changed)
{
    return (left?std::to_string(*left):"-")+":"+(right?std::to_string(*right):"-")+":"+(changed?"changed":"equal");
}
Rows native_rows(const d::Result& result)
{
    Rows rows;for (const auto& row:result.rows) rows.insert(key(row.target?std::optional<std::uint64_t>{row.target->offset}:std::nullopt,
        row.base?std::optional<std::uint64_t>{row.base->offset}:std::nullopt,row.change!=d::Change::Equal));return rows;
}
const Json& symbol(const Json& object, std::string_view name)
{
    const Json* found=nullptr;
    for (const auto& item:object.at("symbols")) if (item.at("name").get_ref<const std::string&>()==name) {
        need(!found,"Ambiguous reference symbol");found=&item;
    }
    need(found!=nullptr,"Reference symbol missing: "+std::string(name));return *found;
}
Rows reference_rows(const Json& left, const Json& right)
{
    const auto& a=left.at("instructions");const auto& b=right.at("instructions");
    need(a.size()==b.size(),"Reference row arrays have different lengths");
    const auto start=[](const Json& s){return s.contains("address")?integer(s.at("address")):0;};
    const auto offset=[&](const Json& row,std::uint64_t base)->std::optional<std::uint64_t>{
        if(!row.contains("instruction"))return {};
        const auto at=start(row.at("instruction"));need(at>=base,"Reference row precedes its symbol");return at-base;
    };
    const auto differs=[](const Json& row){
        if(!row.contains("diffKind") && !row.contains("diff_kind"))return false;
        const auto& kind=member(row,"diffKind","diff_kind");return kind.is_string()?kind!="DIFF_NONE":kind!=0;
    };
    Rows rows;for(std::size_t i=0;i<a.size();++i)rows.insert(key(offset(a[i],start(left)),offset(b[i],start(right)),differs(a[i])||differs(b[i])));
    return rows;
}
double agreement(const Rows& a,const Rows& b)
{
    std::size_t common=0;for(const auto& row:a)common+=b.contains(row);
    const auto total=a.size()+b.size()-common;return total?double(common)/double(total):1;
}
void write(const fs::path& file,std::span<const std::byte> data)
{
    std::ofstream stream(file,std::ios::binary);stream.exceptions(std::ios::badbit|std::ios::failbit);
    stream.write(reinterpret_cast<const char*>(data.data()),static_cast<std::streamsize>(data.size()));stream.close();
}
constexpr double score_tolerance = 5.0, minimum_row_agreement = 0.8;
bool accepted(bool address_policy, bool changed, double native, double reference, double rows)
{
    if (!std::isfinite(reference) || reference<0 || reference>100) return false;
    if (address_policy) return reference==100 && native<100;
    return (reference<100)==changed && std::abs(reference-native)<=score_tolerance && rows>=minimum_row_agreement;
}
void gate_controls()
{
    need(!accepted(false,true,99.9,100,1),"Score tolerance hid a missed operand difference");
    need(!accepted(false,false,100,99.9,1),"Score tolerance admitted a spurious difference");
    need(!accepted(false,true,80,70,1),"Score tolerance was not enforced");
    need(!accepted(false,true,80,80,0.79),"Row agreement was not enforced");
    need(!accepted(false,false,100,std::numeric_limits<double>::quiet_NaN(),1),"Non-finite reference score was admitted");
    need(!accepted(true,true,98,99,1),"Address-policy exception admitted an unexpected result");
}
bool inferred_filler_tail(const d::SymbolInput& left,const d::SymbolInput& right,const d::Result& native,
    const Json& reference_left,const Json& reference_right,double reference_score)
{
    if(!native.complete || !native.rows_complete() || !native.extent_confirmed || native.strict_percent!=100
        || left.storage!=d::Storage::Code || right.storage!=d::Storage::Code
        || right.extent_source!=d::ExtentSource::CoffControlFlow || !left.storage_ranges.empty() || !right.storage_ranges.empty()
        || left.size!=right.size || left.bytes!=right.bytes || left.bytes.size()!=left.size)return false;
    const auto size=[](const Json& s){return s.contains("size")?integer(s.at("size")):0;};
    const auto cut=size(reference_right);
    if(size(reference_left)!=left.size || !cut || cut>=right.size)return false;
    std::uint64_t covered=cut;
    for(const auto& range:right.unreachable_filler) {
        if(range.offset>covered)break;
        covered=std::max(covered,std::uint64_t(range.offset)+range.size);
    }
    if(covered!=right.size)return false;
    for(const auto& row:native.rows)if(!row.target || !row.base || row.change!=d::Change::Equal
        || row.target->offset!=row.base->offset || row.target->length!=row.base->length)return false;
    const auto& a=reference_left.at("instructions");const auto& b=reference_right.at("instructions");
    if(a.size()!=b.size())return false;
    const auto address=[](const Json& s){return s.contains("address")?integer(s.at("address")):0;};
    const auto kind=[](const Json& row) {
        if(!row.contains("diffKind")&&!row.contains("diff_kind"))return 0;
        const auto& value=member(row,"diffKind","diff_kind");
        if(value.is_string()) {
            const auto text=value.get<std::string>();return text=="DIFF_NONE"?0:text=="DIFF_DELETE"?2:-1;
        }
        return value.get<int>();
    };
    std::uint64_t body=0,tail=cut;std::size_t prefix_count=0,deleted=0;
    for(std::size_t i=0;i<a.size();++i) {
        if(!a[i].contains("instruction"))return false;
        const auto& ins=a[i].at("instruction");const auto at=address(ins),start=address(reference_left);
        if(at<start)return false;const auto offset=at-start,length=integer(ins.at("size"));
        if(!length || offset>left.size || length>left.size-offset)return false;
        if(b[i].contains("instruction")) {
            const auto& other=b[i].at("instruction");const auto at_other=address(other),start_other=address(reference_right);
            if(at_other<start_other || at_other-start_other!=offset || integer(other.at("size"))!=length
                || kind(a[i])!=0 || kind(b[i])!=0 || offset!=body || offset+length>cut)return false;
            body+=length;++prefix_count;
        }else {
            if(offset!=tail || offset<cut || kind(a[i])!=2 || kind(b[i])!=2)return false;
            tail+=length;++deleted;
        }
    }
    if(body!=cut || tail!=right.size || !deleted)return false;
    const double predicted=100.0*double(prefix_count)/double(prefix_count+deleted);
    return std::isfinite(reference_score)&&std::abs(reference_score-predicted)<0.0001;
}
void filler_policy_controls()
{
    d::SymbolInput left;left.name="Entry";left.bytes=bytes({0xc3,0x90,0x90});left.size=3;
    left.extent_source=d::ExtentSource::FunctionAuxiliary;auto right=left;
    right.extent_source=d::ExtentSource::CoffControlFlow;right.unreachable_filler={{1,2}};
    const auto native=d::compare(left,right);
    const auto instruction=[](unsigned at){return Json{{"instruction",{{"address",std::to_string(at)},{"size",1}}}};};
    auto first=instruction(0),one=instruction(1),two=instruction(2);one["diff_kind"]="DIFF_DELETE";two["diff_kind"]="DIFF_DELETE";
    Json a{{"size","3"},{"instructions",Json::array({first,one,two})}};
    Json b{{"size","1"},{"instructions",Json::array({first,Json{{"diff_kind","DIFF_DELETE"}},Json{{"diff_kind","DIFF_DELETE"}}})}};
    need(inferred_filler_tail(left,right,native,a,b,33.333332),"Expected inferred filler-tail control was not classified");
    d::CompareOptions clipped_options;clipped_options.row_limit=1;const auto clipped=d::compare(left,right,clipped_options);
    need(clipped.complete&&!clipped.rows_complete(),"Row retention changed analysis completeness in reference control");
    need(!inferred_filler_tail(left,right,clipped,a,b,33.333332),"Incomplete native rows excused a reference difference");
    auto missing=right;missing.unreachable_filler.clear();
    need(!inferred_filler_tail(left,missing,native,a,b,33.333332),"Missing filler evidence excused a reference difference");
    auto partial=right;partial.unreachable_filler={{2,1}};
    need(!inferred_filler_tail(left,partial,native,a,b,33.333332),"Partly unaccounted tail was excused");
    auto changed=right;changed.bytes[2]=std::byte{0xcc};
    need(!inferred_filler_tail(left,changed,native,a,b,33.333332),"Changed filler bytes were excused");
    auto uncertain=right;uncertain.extent_source=d::ExtentSource::Inferred;
    need(!inferred_filler_tail(left,uncertain,native,a,b,33.333332),"Unconfirmed extent excused a reference difference");
    auto altered=a;altered["instructions"][0]["diff_kind"]="DIFF_ARG_MISMATCH";
    need(!inferred_filler_tail(left,right,native,altered,b,33.333332),"A body difference was excused as filler");
    need(!inferred_filler_tail(left,right,native,a,b,0),"Unexpected reference penalty was excused as filler");
}
Json filler_ranges(const d::SymbolInput& input)
{
    Json result=Json::array();for(const auto& range:input.unreachable_filler)result.push_back({{"offset",range.offset},{"size",range.size}});return result;
}
Json criteria(const d::Criteria& c)
{
    return {{"name",c.name},{"mapped_address",c.mapped_address},{"data_value",c.data_value},
        {"addend",c.addend},{"storage",c.storage},{"type",c.type},{"relax_externals",c.relax_externals}};
}
Json reference_identity(const fs::path& executable)
{
    need(detail::ordinary_process_file(executable),"Reference executable must be an absolute ordinary file");
    need(fs::file_size(executable)<=256*1024*1024,"Reference executable exceeds the 256 MiB harness limit");
    const auto hash=sha256(read_binary(executable));
    const auto version=detail::run_process({executable,{"--version"},4096,4096},{},std::chrono::steady_clock::now()+std::chrono::seconds(10));
    need(version.status==detail::ProcessStatus::Completed && version.stdout_text.ends_with(" 3.8.3\n"),"Harness requires objdiff 3.8.3");
    return {{"path",executable.generic_string()},{"sha256",hash},{"version",version.stdout_text}};
}
// Runs the reference with its fixed diff arguments and returns its JSON report.
std::string reference_report(const fs::path& executable,const fs::path& target,const fs::path& base)
{
    need(detail::ordinary_process_file(target)&&detail::ordinary_process_file(base),"Compared objects must be absolute ordinary files");
    const auto result=detail::run_process({executable,{"diff","-1",target,"-2",base,"-o","-","--format","json"},4*1024*1024,64*1024},
        {},std::chrono::steady_clock::now()+std::chrono::seconds(30));
    need(result.status==detail::ProcessStatus::Completed&&!result.stdout_text.empty(),
        "Reference comparison failed: "+result.message+" "+result.stderr_text);
    return result.stdout_text;
}
void save_report(const fs::path& directory,const Json& report)
{
    const auto text=report.dump(2)+"\n";write(directory/"report.json",std::as_bytes(std::span(text)));
}
Json run_files(const fs::path& executable,const fs::path& target,const fs::path& base,std::string_view name,
    bool changed,const fs::path& directory)
{
    gate_controls();filler_policy_controls();
    need(detail::ordinary_process_file(target)&&detail::ordinary_process_file(base),"Input objects must be absolute ordinary files");
    const auto identity=reference_identity(executable);
    need(fs::create_directory(directory),"Work directory must be new and have an existing parent");
    const auto a=d::load_coff(target),b=d::load_coff(base);
    const auto ai=d::find_definition(a,name),bi=d::find_definition(b,name);
    need(ai.has_value()&&bi.has_value(),"Named definition is missing in the supplied objects");
    const auto left=d::read_symbol(a,*ai),right=d::read_rebuilt_symbol(b,*bi);
    need(left.storage==d::Storage::Code&&right.storage==d::Storage::Code,"Reference row comparison requires two code definitions");
    const auto comparison=d::compare(left,right);
    need(comparison.rows_complete(),"Native row capture is limited; full reference rows are required");
    const auto external=reference_report(executable,target,base);
    need(d::load_coff(target).sha256()==a.sha256()&&d::load_coff(base).sha256()==b.sha256(),"Reference modified its inputs");
    need(sha256(read_binary(executable))==identity.at("sha256").get<std::string>(),"Reference executable changed during comparison");
    const auto parsed=Json::parse(external);
    const auto& l=symbol(parsed.at("left"),name);const auto& r=symbol(parsed.at("right"),name);
    const auto score=member(l,"matchPercent","match_percent").get<double>();
    const auto rows=agreement(native_rows(comparison),reference_rows(l,r));
    const bool comparable=accepted(false,changed,comparison.strict_percent,score,rows);
    const bool tail_policy=!changed&&inferred_filler_tail(left,right,comparison,l,r,score);
    const bool matched=comparison.complete&&comparison.extent_confirmed&&(comparison.strict_percent<100)==changed
        &&(comparable||tail_policy);
    Json report{{"schema_version",1},{"source","supplied-objects"},{"symbol",name},{"expected_changed",changed},
        {"reference",identity},{"reference_configuration","objdiff 3.8.3 defaults"},{"criteria",criteria(d::Criteria{})},
        {"target_path",target.generic_string()},{"base_path",base.generic_string()},
        {"target_sha256",a.sha256()},{"base_sha256",b.sha256()},{"native_percent",comparison.strict_percent},
        {"native_complete",comparison.complete},{"native_extent_confirmed",comparison.extent_confirmed},
        {"native_row_count",comparison.row_count},{"native_rows_complete",comparison.rows_complete()},
        {"native_diagnostics",comparison.diagnostics},{"native_annotations",d::annotations_json<Json>(comparison.annotations)},
        {"native_rows",native_rows(comparison)},{"reference_rows",reference_rows(l,r)},
        {"reference_percent",score},{"score_delta_points",std::abs(score-comparison.strict_percent)},
        {"score_tolerance_points",score_tolerance},{"minimum_row_jaccard",minimum_row_agreement},{"row_jaccard",rows},
        {"comparable_passed",comparable},{"policy_difference",tail_policy?"objdiff inferred trailing-filler extent":"none"},
        {"target_unreachable_filler",filler_ranges(left)},{"base_unreachable_filler",filler_ranges(right)},
        {"reference_executed",true},{"passed",matched},{"reference_output",parsed}};
    save_report(directory,report);return report;
}
Json run(const std::optional<fs::path>& executable,const fs::path& directory)
{
    gate_controls();filler_policy_controls();
    Json report{{"schema_version",1},{"score_tolerance_points",score_tolerance},{"minimum_row_jaccard",minimum_row_agreement},
        {"criteria",criteria(d::Criteria{})},
        {"reference_configuration","objdiff 3.8.3 defaults"},{"cases",Json::array()}};
    if(executable) {
        report["reference"]=reference_identity(*executable);
        need(fs::create_directory(directory),"Work directory must be new and have an existing parent");
    }
    bool passed=true;
    for(const auto& test:cases()) {
        const auto left_bytes=object_bytes(test.left),right_bytes=object_bytes(test.right);
        const auto a=d::parse_coff(left_bytes),b=d::parse_coff(right_bytes);
        const auto ai=d::find_definition(a,test.left.name),bi=d::find_definition(b,test.right.name);
        need(ai.has_value()&&bi.has_value(),"Generated function missing");
        if(test.left.name!=test.right.name)need(d::find_anonymous_definition(b,test.left.name)==bi,"Normalized pairing control failed");
        const auto comparison=d::compare(d::read_symbol(a,*ai),d::read_symbol(b,*bi));
        need(comparison.complete&&comparison.extent_confirmed&&comparison.rows_complete(),"Portable analysis or row capture is incomplete: "+test.id);
        need((comparison.strict_percent<100)==test.changed,"Portable control has wrong match verdict: "+test.id);
        Json result{{"id",test.id},{"target_sha256",a.sha256()},{"base_sha256",b.sha256()},
            {"native_percent",comparison.strict_percent},{"native_rows",native_rows(comparison)},
            {"native_row_count",comparison.row_count},{"native_rows_complete",comparison.rows_complete()},
            {"policy_difference",test.address_policy?"raw COFF offsets are not original addresses":"none"}};
        if(executable) {
            const auto root=directory/test.id;need(fs::create_directory(root),"Cannot create case directory");
            const auto target=root/"target.obj",base=root/"base.obj";write(target,left_bytes);write(base,right_bytes);
            const auto external=reference_report(*executable,target,base);
            // Rereads both objects to check that the reference left them alone.
            const auto reread=[](const fs::path& path) {
                detail::note_output_read(detail::OutputRead::Object,path);return sha256(read_binary(path));
            };
            need(reread(target)==a.sha256()&&reread(base)==b.sha256(),"Reference modified its inputs");
            const auto parsed=Json::parse(external);
            const auto& l=symbol(parsed.at("left"),test.left.name);const auto& r=symbol(parsed.at("right"),test.right.name);
            const auto score=member(l,"matchPercent","match_percent").get<double>();
            const auto delta=std::abs(score-comparison.strict_percent),rows=agreement(native_rows(comparison),reference_rows(l,r));
            const bool matched=accepted(test.address_policy,test.changed,comparison.strict_percent,score,rows);
            result.update({{"reference_percent",score},{"score_delta_points",delta},{"row_jaccard",rows},{"passed",matched},{"reference_output",parsed}});
            passed&=matched;
        }
        report["cases"].push_back(std::move(result));
    }
    report["reference_executed"]=executable.has_value();report["passed"]=passed;
    if(executable) {
        need(sha256(read_binary(*executable))==report.at("reference").at("sha256").get<std::string>(),"Reference executable changed during comparison");
        save_report(directory,report);
    }
    return report;
}
}
int main(int argc,char** argv)
{
    try {
        Json result;
        if(argc==2&&std::string_view(argv[1])=="--self-test")result=run({},{});
        else if(argc==5&&std::string_view(argv[1])=="--objdiff"&&std::string_view(argv[3])=="--work-dir")
            result=run(fs::path(argv[2]),fs::absolute(argv[4]));
        else if(argc==13&&std::string_view(argv[1])=="--objdiff"&&std::string_view(argv[3])=="--target"
            &&std::string_view(argv[5])=="--base"&&std::string_view(argv[7])=="--symbol"&&std::string_view(argv[9])=="--expect"
            &&std::string_view(argv[11])=="--work-dir") {
            need(std::string_view(argv[10])=="equal"||std::string_view(argv[10])=="different","Expected verdict must be equal or different");
            result=run_files(fs::path(argv[2]),fs::path(argv[4]),fs::path(argv[6]),argv[8],std::string_view(argv[10])=="different",fs::absolute(argv[12]));
        }
        else throw ValidationError("Use --self-test or --objdiff ABSOLUTE_EXE [--target ABSOLUTE_OBJ --base ABSOLUTE_OBJ --symbol NAME --expect equal|different] --work-dir NEW_DIRECTORY");
        std::cout<<result.dump(2)<<'\n';return result.at("passed").get<bool>()?0:1;
    }catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
