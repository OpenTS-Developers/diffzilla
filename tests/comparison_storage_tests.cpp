#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/export.hpp"
#include "switch_storage_v2.hpp"
#include "storage_compiler_fixture.hpp"
#include "source_classification.hpp"
#include "compiler_proof_bytes.hpp"
#include "diff_project_bytes.hpp"
#include "diff_project.hpp"
#include "diffzilla/diff_package.hpp"
#include "allocation_counter.hpp"
#include "project_read_access.hpp"
#include "revision_editor.hpp"
#include "diffzilla/task.hpp"
#include "synthetic_pe.hpp"
#include "json.hpp"
#include <algorithm>
#include <chrono>
#include <format>
#include <fstream>
#include <iostream>
#include "test_case.hpp"

using namespace diffzilla;
using Json=nlohmann::json;
namespace {
using ::diffzilla::test::require;
template<class F>void rejects(F f,std::string_view part={}) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    try{f();}catch(const ValidationError& e){require(part.empty() || std::string_view(e.what()).find(part)!=std::string_view::npos,e.what());return;}
    throw std::runtime_error("expected refusal: "+std::string(part));
}
struct Fixture {PeImage image;Project project;Json detail;};
struct SavedFixture {
    std::filesystem::path path;
    ProjectSnapshot snapshot;
    explicit SavedFixture(const Project& p):path(std::filesystem::temp_directory_path()
        /("diffzilla-comparison-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))),snapshot(save(p)){}
    ProjectSnapshot save(const Project& p){save_project_new(p,path);return load_project_snapshot(path);}
    ~SavedFixture(){std::error_code ignored;std::filesystem::remove_all(path,ignored);}
};
void retained_classification(Project p,const PeImage& image,std::string_view subject,const std::string& proof) {
    p.schema_version=3;p.required_features["reference-source-classification"]=1;
    const std::string path="evidence/idrange-00000000-100000000.csv";
    auto evidence=std::ranges::find(p.extra_tables,path,&CsvDocument::path);
    if(evidence==p.extra_tables.end()) {
        p.extra_tables.push_back({path,{"id","kind","entity","source","record","detail"},{}});
        evidence=std::prev(p.extra_tables.end());
    }
    evidence->rows.push_back({"classification","reference-source-classification-v1",std::string(subject),"source","1",proof});
    SavedFixture saved(p);
    const auto model=load_project_read_view(saved.path);
    detail::RevisionEditor editor(saved.snapshot);
    require(editor.update_diff_configuration("Set diff preference",parse_diff_configuration({
        {"diff.toml","schema_version=1\n[criteria]\nname=false\n"}})),"Missing settings revision");
    require(editor.undo() && editor.redo(),"Classification settings history failed");
    auto corrupt_bytes=std::vector<std::byte>(image.bytes().begin(),image.bytes().end());
    corrupt_bytes.back()^=std::byte{1};const auto wrong_image=parse_pe(std::move(corrupt_bytes));
    std::set<StableId> expected_dependencies;
    const auto expected=detail::reference_source_classifications(p,&image,nullptr,&expected_dependencies);
    require(expected.size()==1 && expected.front().reference_id==subject,"Missing native classification");
    for(const auto* view:{&model,&editor.draft()}) {
        std::set<StableId> dependencies;
        const auto actual=detail::reference_source_classifications(*view,&image,nullptr,&dependencies);
        require(actual.size()==expected.size() && dependencies==expected_dependencies,"Retained proof closure changed");
        const auto& a=actual.front();const auto& b=expected.front();
        require(a.evidence_id==b.evidence_id && a.reference_id==b.reference_id && a.view_symbol==b.view_symbol
            && a.source==b.source && a.view==b.view && a.view_size==b.view_size && a.dependency_digest==b.dependency_digest,
            "Retained classification differs from native proof");
        require(view->work_stats().legacy_materializations==0,"Classification flattened retained revision");
        rejects([&]{(void)detail::reference_source_classifications(*view,&wrong_image);},"original image identity differs");
        std::stop_source stop;stop.request_stop();NativeTaskControl control;control.stop_token=stop.get_token();
        bool cancelled=false;
        try{(void)detail::reference_source_classifications(*view,&image,&control);}catch(const TaskCancelled&){cancelled=true;}
        require(cancelled,"Retained classification ignored cancellation");
        dependencies.insert("not-an-allowlist");
        rejects([&]{(void)detail::reference_source_classifications(*view,&image,nullptr,&dependencies);},"empty output");
    }
    const auto compiler = detail::capture_compiler_proof_bytes(p, image);
    benchmark::begin_allocations();
    const auto provided = detail::reference_source_classifications_with_bytes(model, image, compiler);
    const auto traffic = benchmark::end_allocations();
    require(provided.size() == 1 && provided[0].dependency_digest == expected[0].dependency_digest,
            "Shared source changed classification");
    require(traffic.largest_request < 1024 * 1024, "Classification cloned an image/model or used an oversized read");
    {
        detail::ScopedSourceClassificationAdmission outer(0), nested(128u * 1024 * 1024);
        bool limited = false;
        try {
            (void)detail::reference_source_classifications_with_bytes(model, image, compiler);
        } catch (const ExportLimitError&) {
            limited = true;
        }
        require(limited, "Classification admission was bypassed or raised by a nested scope");
    }
    if (compiler) {
        rejects([&] { (void)detail::reference_source_classifications_with_bytes(model, image, {}); }, "compiler basis");
        diff::ProjectByteCache cache;
        const auto cached = cache.capture(model, image);
        require(cached && cache.work().classification_checks == 1, "Live classifier was not verified");
        benchmark::begin_allocations();
        const auto hit = cache.capture(model, image);
        const auto warm = benchmark::end_allocations();
        require(hit == cached && cache.work().classification_hits == 1 && warm.calls == 0,
                "Warm classification copied or rechecked inputs");
        auto changed = p;
        changed.name = "Changed project label";
        validate_structure(changed);
        auto delta = ProjectReadView::retain(
            detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(changed))));
        detail::ProjectReadAccess::detach_contiguous(delta);
        detail::ProjectReadAccess::family<CsvDocument>(delta) = model.extra_tables();
        require(cache.capture(delta, image) == cached && cache.work().captures == 1 &&
                    cache.work().classification_checks == 2,
                "Same metadata identity excused a changed full revision");
        std::stop_source stopped;
        stopped.request_stop();
        NativeTaskControl cancel;
        cancel.stop_token = stopped.get_token();
        bool cancelled = false;
        try {
            (void)cache.capture(delta, image, &cancel);
        } catch (const TaskCancelled&) {
            cancelled = true;
        }
        require(cancelled && !cache.patches(), "Cancelled classification exposed a ready view");
        require(cache.capture(delta, image) == cached && cache.work().classification_checks == 3,
                "Failure retained or poisoned a positive proof");
        rejects([&] { (void)cache.capture(delta, wrong_image); }, "verified original image");
        require(!cache.patches(), "Wrong original image exposed a cached source");
        require(cache.capture(delta, image) == cached && cache.work().classification_checks == 4,
                "Image mismatch retained a positive source proof");
        require(delta.work_stats().legacy_materializations == 0, "Classification cache flattened its revision");
    }
    require(editor.work().materializations==0,"Settings revision flattened classification input");
    for(auto& ref:p.references)ref.alias_id="library-alias";
    require(detail::reference_source_classifications(p,&image).front().dependency_digest==expected.front().dependency_digest,
        "A relocation's library alias made a classification stale");
    for(auto& ref:p.references)ref.alias_id.clear();
    for(auto& ref:p.references)if(ref.id==subject)ref.provenance="changed";
    rejects([&]{(void)detail::reference_source_classifications(p,&image);});
    require(detail::reference_source_classifications(model,&image).front().dependency_digest==expected.front().dependency_digest,
        "Retained classification borrowed mutable caller facts");
    rejects([&]{(void)detail::reference_source_classifications(detail::ProjectReadAccess::borrow(p),&image);},"Storage features require a validated mapping");
    rejects([&]{(void)detail::reference_source_classifications(ProjectReadView{},&image);},"Storage features require a validated mapping");
}
Fixture fixture(int displacement=0) {
    testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
    const unsigned char code[]={0xff,0xd3,0x8b,0x44,0x24,0x04,0xff,0x24,0x85,0,0,0,0,0xc3,0x8b,0xc0};
    for(std::size_t i=0;i<sizeof(code);++i)bytes.at(0x200+i)=std::byte{code[i]};
    testing::put32(bytes,0x209,static_cast<std::uint32_t>(0x401010+displacement));
    testing::put32(bytes,0x210,0x40100d);testing::put32(bytes,0x214,0x40100d);
    auto image=parse_pe(std::move(bytes));Project p;p.id="project";p.name="Comparison storage fixture";
    p.image={"image","original.exe",image.sha256(),image.image_base(),image.image_size()};
    p.sections={{"text",".text",Rva{0x1000},0x1200}};p.modules={{"module","Module","module.obj","modules/module.toml"}};
    p.contributions={{"allocation","module","text",Rva{0x1000},24,SectionKind::Code,1}};
    p.symbols={{"function","_switch",{},"allocation",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,14},
        {"table","native-table",{},"allocation",Rva{0x1010},SymbolBinding::Local,SymbolKind::Data,8}};
    p.references={{"dispatch","allocation",Rva{0x1009},RelocationKind::Dir32,"table",displacement,Rva{static_cast<std::uint32_t>(0x1010+displacement)}},
        {"entry0","allocation",Rva{0x1010},RelocationKind::Dir32,"function",13,Rva{0x100d}},
        {"entry1","allocation",Rva{0x1014},RelocationKind::Dir32,"function",13,Rva{0x100d}}};
    p.extra_tables={{"sources.csv",{"id","label","sha256","records"},{{"source","Reviewed physical fixture",sha256("fixture"),"1"}}}};
    Json d={{"contract","function-owned-comparison-storage-v1"},{"version",1},{"image_sha256",image.sha256()},
        {"owner_rva","0x1000"},{"owner_size","14"},{"executable_size","14"},{"storage_end","0x1018"},
        {"code",Json::array({{{"rva","0x1000"},{"size","14"}}})},
        {"tables",Json::array({{{"symbol","table"},{"rva","0x1010"},{"size","8"},{"dispatches",Json::array({"dispatch"})},{"selectors",Json::array()}}})},
        {"aliases",Json::array()},{"uncertainties",{{"index_domains","unproved"},{"indirect_calls",Json::array({"0x1000"})}}},{"dependency_digest",""}};
    return {std::move(image),std::move(p),std::move(d)};
}
Fixture selector_fixture(bool store=false) {
    auto f=fixture();testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
    const unsigned char code[]={0xff,0xd3,0x8b,0x44,0x24,0x04,0x8a,0x80,0x1e,0x10,0x40,0,
        0xff,0x24,0x85,0x16,0x10,0x40,0,0xc3,0x8b,0xc0};
    for(std::size_t i=0;i<sizeof(code);++i)bytes.at(0x200+i)=std::byte{code[i]};
    if(store)bytes.at(0x206)=std::byte{0x88};
    testing::put32(bytes,0x216,0x401013);testing::put32(bytes,0x21a,0x401013);
    bytes.at(0x21e)=std::byte{0};bytes.at(0x21f)=std::byte{1};bytes.at(0x220)=std::byte{0};
    f.image=parse_pe(std::move(bytes));f.project.image.sha256=f.image.sha256();f.detail["image_sha256"]=f.image.sha256();
    f.project.contributions[0].size=33;f.project.symbols[0].size=20;f.project.symbols[1].rva=Rva{0x1016};f.project.symbols[1].size=11;
    f.detail["owner_size"]="20";f.detail["executable_size"]="20";f.detail["storage_end"]="0x1021";f.detail["code"][0]["size"]="20";
    f.detail["tables"][0]["rva"]="0x1016";
    f.detail["tables"][0]["selectors"]=Json::array({{{"symbol","table"},{"rva","0x101e"},{"size","3"},{"lookups",Json::array({"lookup"})}}});
    f.project.references={{"dispatch","allocation",Rva{0x100f},RelocationKind::Dir32,"table",0,Rva{0x1016}},
        {"entry0","allocation",Rva{0x1016},RelocationKind::Dir32,"function",19,Rva{0x1013}},
        {"entry1","allocation",Rva{0x101a},RelocationKind::Dir32,"function",19,Rva{0x1013}},
        {"lookup","allocation",Rva{0x1008},RelocationKind::Dir32,"table",8,Rva{0x101e}}};
    return f;
}

void replace_image(Fixture& f,std::vector<std::byte> bytes) {
    f.image=parse_pe(std::move(bytes));f.project.image.sha256=f.image.sha256();f.detail["image_sha256"]=f.image.sha256();
}
Fixture callback_fixture(bool field=true,ReferenceState state=ReferenceState::Accepted) {
    auto f=fixture();testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
    const unsigned char code[]={0xff,0x15,0,0x20,0x40,0,0x8b,0x44,0x24,0x04,0xff,0x24,0x85,0x14,0x10,0x40,0,0xc3,0x8b,0xc0};
    for(std::size_t i=0;i<sizeof(code);++i)bytes.at(0x200+i)=std::byte{code[i]};
    testing::put32(bytes,0x214,0x401011);testing::put32(bytes,0x218,0x401011);replace_image(f,std::move(bytes));
    f.project.sections.push_back({"data",".data",Rva{0x2000},0x2200});
    f.project.contributions[0].size=28;f.project.contributions.push_back({"callbacks","module","data",Rva{0x2000},4,SectionKind::Data,4});
    f.project.symbols[0].size=18;f.project.symbols[1].rva=Rva{0x1014};
    f.project.symbols.push_back({"callback","_callback_cell",{},"callbacks",Rva{0x2000},SymbolBinding::External,SymbolKind::Data,4});
    f.project.references={{"dispatch","allocation",Rva{0x100d},RelocationKind::Dir32,"table",0,Rva{0x1014}},
        {"entry0","allocation",Rva{0x1014},RelocationKind::Dir32,"function",17,Rva{0x1011}},
        {"entry1","allocation",Rva{0x1018},RelocationKind::Dir32,"function",17,Rva{0x1011}}};
    if(field)f.project.references.push_back({"callback-address","allocation",Rva{0x1002},RelocationKind::Dir32,"callback",0,Rva{0x2000},state});
    f.detail["owner_size"]="18";f.detail["executable_size"]="18";f.detail["storage_end"]="0x101c";f.detail["code"][0]["size"]="18";
    f.detail["tables"][0]["rva"]="0x1014";return f;
}
Fixture cross_table_fixture(bool reverse=false) {
    auto f=fixture();testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
    const unsigned char code[]={0xff,0xd3,0x8b,0x44,0x24,0x04,0xff,0x24,0x85,0x18,0x10,0x40,0,
        0xff,0x24,0x85,0x20,0x10,0x40,0,0xc3,0x2e,0x8b,0xc0};
    for(std::size_t i=0;i<sizeof(code);++i)bytes.at(0x200+i)=std::byte{code[i]};
    for(std::size_t i=0;i<4;++i)testing::put32(bytes,0x218+i*4,0x401014);replace_image(f,std::move(bytes));
    f.project.contributions[0].size=40;f.project.symbols[0].size=21;f.project.symbols[1].rva=Rva{0x1018};
    f.project.symbols.push_back({"table2","second-table",{},"allocation",Rva{0x1020},SymbolBinding::Local,SymbolKind::Data,8});
    f.project.references={{"dispatch","allocation",Rva{0x1009},RelocationKind::Dir32,"table2",-8,Rva{0x1018}},
        {"dispatch2","allocation",Rva{0x1010},RelocationKind::Dir32,"table2",0,Rva{0x1020}}};
    for(unsigned i=0;i<4;++i)f.project.references.push_back({"entry"+std::to_string(i),"allocation",Rva{0x1018+4*i},
        RelocationKind::Dir32,"function",20,Rva{0x1014}});
    f.detail["owner_size"]="21";f.detail["executable_size"]="21";f.detail["storage_end"]="0x1028";f.detail["code"][0]["size"]="21";
    f.detail["tables"][0]["rva"]="0x1018";
    f.detail["tables"].push_back({{"symbol","table2"},{"rva","0x1020"},{"size","8"},{"dispatches",Json::array({"dispatch2"})},{"selectors",Json::array()}});
    if(reverse)std::reverse(f.detail["tables"].begin(),f.detail["tables"].end());return f;
}
Fixture duplicate_lookup_fixture() {
    auto f=selector_fixture();auto ref=f.project.references.back();ref.id="lookup2";f.project.references.push_back(ref);
    f.detail["tables"][0]["selectors"][0]["lookups"].push_back("lookup2");return f;
}
Fixture ebp_fixture() {
    auto f=selector_fixture();std::vector<std::byte> bytes(f.image.bytes().begin(),f.image.bytes().end());
    bytes.at(0x207)=std::byte{0x85};replace_image(f,std::move(bytes));return f;
}

std::string preview(Fixture& f){return prepare_function_comparison_storage_v1(f.project,f.image,"function",f.detail.dump());}
// A static function can own comparison storage; a declared export's proof still needs an external owner.
void local_owner() {
    auto f=fixture();f.project.symbols[0].binding=SymbolBinding::Local;
    require(!preview(f).empty(),"A static owner lost its comparison storage");
    auto strict=f.detail;strict["version"]=2;strict.erase("contract");strict.erase("uncertainties");
    rejects([&]{(void)prepare_function_switch_storage_v2(f.project,f.image,"function",strict.dump());},"external function");
}
std::vector<Operation> adoption(std::string text) {
    return {MetadataOperation{MetadataKind::Evidence,"proof",EditMode::Add,{{"kind","function-owned-comparison-storage-v1"},
        {"entity","function"},{"source","source"},{"record","1"},{"detail",std::move(text)}}}};
}
Project install(Fixture& f) {
    SavedFixture saved(f.project);ProjectEditor editor(saved.snapshot);auto ops=adoption(preview(f));
    (void)apply_operations(editor,ops,"Adopt comparison fixture",std::nullopt,&f.image);return editor.draft();
}
// An owner with more indirect CALL heads than builds before comparison-storage-calls allowed, as
// Coop_Score_Dialog_Proc has 81: CALL EBX repeated, then the fixture's dispatch and two-entry table.
// table_id_size lengthens the table's ID, which grows the record without more code.
Fixture many_calls_fixture(unsigned calls,std::size_t table_id_size=0) {
    testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
    const std::uint32_t code_size=2*calls+12,table=(code_size+3)&~3u,ret=2*calls+11;
    std::size_t at=0x200;
    for(unsigned i=0;i<calls;++i){bytes.at(at++)=std::byte{0xff};bytes.at(at++)=std::byte{0xd3};}
    for(const unsigned char value:{0x8b,0x44,0x24,0x04,0xff,0x24,0x85,0,0,0,0,0xc3})bytes.at(at++)=std::byte{value};
    if(table!=code_size){bytes.at(at++)=std::byte{0x8b};bytes.at(at++)=std::byte{0xc0};}
    testing::put32(bytes,0x200+2*calls+7,0x401000+table);
    testing::put32(bytes,0x200+table,0x401000+ret);testing::put32(bytes,0x200+table+4,0x401000+ret);
    auto f=fixture();replace_image(f,std::move(bytes));
    const std::string table_id=table_id_size?std::string(table_id_size,'t'):std::string("table");
    const auto hex=[](std::uint32_t value){return std::format("{:#x}",value);};
    f.project.contributions[0].size=table+8;f.project.symbols[0].size=code_size;
    f.project.symbols[1].id=table_id;f.project.symbols[1].rva=Rva{0x1000+table};
    f.project.references={{"dispatch","allocation",Rva{0x1000+2*calls+7},RelocationKind::Dir32,table_id,0,Rva{0x1000+table}},
        {"entry0","allocation",Rva{0x1000+table},RelocationKind::Dir32,"function",std::int64_t{ret},Rva{0x1000+ret}},
        {"entry1","allocation",Rva{0x1000+table+4},RelocationKind::Dir32,"function",std::int64_t{ret},Rva{0x1000+ret}}};
    f.detail["owner_size"]=std::to_string(code_size);f.detail["executable_size"]=std::to_string(code_size);
    f.detail["code"][0]["size"]=std::to_string(code_size);f.detail["storage_end"]=hex(0x1000+table+8);
    f.detail["tables"][0]["symbol"]=table_id;f.detail["tables"][0]["rva"]=hex(0x1000+table);
    auto& sites=f.detail["uncertainties"]["indirect_calls"];sites=Json::array();
    for(unsigned i=0;i<calls;++i)sites.push_back(hex(0x1000+2*i));
    return f;
}
std::string read_text(const std::filesystem::path& path) {
    std::ifstream stream(path,std::ios::binary);require(bool(stream),"cannot read private fixture input");
    return {std::istreambuf_iterator<char>(stream),std::istreambuf_iterator<char>()};
}
void storage_cache_controls(Project p,const PeImage& image) {
    require(bool(detail::capture_compiler_proof_bytes(p,image)),"Storage cache fixture lacks compiler bytes");
    validate_structure(p);
    const auto model=ProjectReadView::retain(
        detail::ProjectReadAccess::revision(std::make_shared<const Project>(p)));
    diff::ProjectByteCache cache;
    const auto captured=cache.capture(model,image);
    require(captured && cache.work().storage_checks==1,"Cache omitted whole-revision storage proof");
    benchmark::begin_allocations();
    const auto hit=cache.capture(model,image);
    const auto traffic=benchmark::end_allocations();
    require(hit==captured && cache.work().storage_hits==1 && traffic.calls==0,
        "Warm storage proof copied or rechecked inputs");
    p.name="Different project label";
    validate_structure(p);
    auto delta=ProjectReadView::retain(
        detail::ProjectReadAccess::revision(std::make_shared<const Project>(p)));
    detail::ProjectReadAccess::detach_contiguous(delta);
    detail::ProjectReadAccess::family<CsvDocument>(delta)=model.extra_tables();
    require(cache.capture(delta,image)==captured && cache.work().captures==1 && cache.work().storage_checks==2,
        "Unchanged compiler declarations excused a different full revision");
    std::stop_source stopped;stopped.request_stop();NativeTaskControl cancel;cancel.stop_token=stopped.get_token();
    bool cancelled=false;
    try{(void)cache.capture(delta,image,&cancel);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled && !cache.patches(),"Cancelled storage proof exposed a ready capture");
    require(cache.capture(delta,image)==captured && cache.work().storage_checks==3,
        "Cancelled storage proof retained positive validation");
    auto bytes=std::vector<std::byte>(image.bytes().begin(),image.bytes().end());bytes.back()^=std::byte{1};
    const auto wrong=parse_pe(std::move(bytes));
    rejects([&]{(void)cache.capture(delta,wrong);},"verified original image");
    require(!cache.patches(),"Wrong image exposed a ready storage capture");
    require(cache.capture(delta,image)==captured && cache.work().storage_checks==4,
        "Image failure retained positive storage validation");
    diff::ProjectByteCache small(70000);
    bool limited=false;
    try{(void)small.capture(model,image);}catch(const ExportLimitError&){limited=true;}
    catch(const ValidationError&){limited=true;}
    require(limited && !small.patches(),"Storage proof bypassed cache admission");
    require(model.work_stats().legacy_materializations==0 && delta.work_stats().legacy_materializations==0,
        "Live storage verification flattened the mapping");
}
void real_preview(const std::filesystem::path& native,const std::filesystem::path& image_path,
    const std::filesystem::path& request_path,const std::filesystem::path& output) {
    auto p=load_project(native);auto image=load_pe(image_path);const auto request=Json::parse(read_text(request_path));
    const auto n=[](const Json& j){return std::stoll(j.get<std::string>(),nullptr,0);};
    // These explicit fixture prerequisites affect an in-memory copy only. All
    // neighboring symbols, all-state references and supporting metadata remain.
    for(const auto& row:request["symbols"]) {
        auto found=std::ranges::find(p.symbols,row.at("id").get<std::string>(),&ProjectSymbol::id);
        if(found==p.symbols.end()) {
            ProjectSymbol t;t.id=row.at("id").get<std::string>();t.name=row.at("name").get<std::string>();
            t.contribution_id=row.at("contribution").get<std::string>();t.kind=SymbolKind::Data;t.binding=SymbolBinding::Local;
            t.rva=Rva{static_cast<std::uint32_t>(n(row.at("rva")))};t.size=static_cast<std::uint64_t>(n(row.at("size")));
            p.symbols.push_back(std::move(t));
        } else {
            if(row.contains("size"))found->size=static_cast<std::uint64_t>(n(row["size"]));
            if(row.contains("binding"))found->binding=row["binding"]=="local"?SymbolBinding::Local:SymbolBinding::External;
        }
    }
    for(const auto& row:request["references"]) {
        auto found=std::ranges::find(p.references,row.at("id").get<std::string>(),&ProjectReference::id);
        if(found==p.references.end()) {
            ProjectReference ref;ref.id=row.at("id").get<std::string>();ref.contribution_id=row.at("contribution").get<std::string>();
            ref.source=Rva{static_cast<std::uint32_t>(n(row.at("source")))};ref.kind=RelocationKind::Dir32;
            ref.target_id=row.at("target").get<std::string>();ref.addend=n(row.at("addend"));
            ref.observed_target=Rva{static_cast<std::uint32_t>(n(row.at("observed_target")))};p.references.push_back(std::move(ref));
        } else found->state=row.at("state")=="accepted"?ReferenceState::Accepted:ReferenceState::Rejected;
    }
    if(request.contains("source_classification")) {
        p.schema_version=3;p.required_features["reference-source-classification"]=1;
        p.extra_tables.push_back({"evidence/source-classification.csv",{"id","kind","entity","source","record","detail"},
            {{"fixture-source-classification","reference-source-classification-v1",request["source_classification"]["reference"]["id"].get<std::string>(),
                "fixture-classification-source","1",request["source_classification"].dump()}}});
        auto sources=std::ranges::find(p.extra_tables,std::string("sources.csv"),&CsvDocument::path);
        require(sources!=p.extra_tables.end(),"frozen fixture lacks Sources");
        sources->rows.push_back({"fixture-classification-source","Private reviewed source classification",sha256(request["source_classification"].dump()),"1"});
    }
    Json result={{"input_digest",p.digest},{"image_sha256",image.sha256()},{"ready",false},
        {"byte_basis",p.required_features.contains("post-link-patches")?"compiler-preimage-v1":"raw-image"},
        {"post_link_patch_set_sha256",nullptr}};
    try {
        {
        const auto compiler=detail::capture_compiler_proof_bytes(p,image);
        if(compiler)result["post_link_patch_set_sha256"]=compiler->sha256();
        detail::ScopedCompilerProofBytes source(p,image,compiler);
        result["detail"]=request.at("detail").contains("contract")
            ?prepare_function_comparison_storage_v1(p,image,request.at("owner_id").get<std::string>(),request.at("detail").dump())
            :prepare_function_switch_storage_v2(p,image,request.at("owner_id").get<std::string>(),request.at("detail").dump());
        }
        result["ready"]=true;
        if(request.contains("export_output")) {
            const auto root=std::filesystem::path(request.at("export_output").get<std::string>());
            require(std::filesystem::create_directory(root),"private export fixture root must be new");
            const bool comparison=request.at("detail").contains("contract");
            p.schema_version=3;p.required_features[comparison?"function-owned-comparison-storage":"function-owned-switch-storage"]=comparison?1:2;
            p.extra_tables.push_back({"evidence/real-body.csv",{"id","kind","entity","source","record","detail"},
                {{"fixture-body-proof",comparison?"function-owned-comparison-storage-v1":"function-owned-switch-storage-v2",
                    request.at("owner_id").get<std::string>(),"fixture-body-source","1",result.at("detail").get<std::string>()}}});
            auto sources=std::ranges::find(p.extra_tables,std::string("sources.csv"),&CsvDocument::path);
            require(sources!=p.extra_tables.end(),"frozen fixture lacks Sources");
            sources->rows.push_back({"fixture-body-source","Private reviewed body ownership",sha256(result.at("detail").get<std::string>()),"1"});
            save_project_new(p,root/"native");auto snapshot=load_project_snapshot(root/"native");
            const auto owner=std::ranges::find(p.symbols,request.at("owner_id").get<std::string>(),&ProjectSymbol::id);
            const auto c=std::ranges::find(p.contributions,owner->contribution_id,&Contribution::id);
            const auto summary=export_module(snapshot,image,c->module_id,root/"export");
            result["exported"]=summary.exported;result["blocked"]=summary.blocked;result["export_id"]=summary.export_id;
            if(request.value("check_retained",false)) {
                const auto model=load_project_read_view(root/"native");
                const auto layout=detail::function_storage_layout(model,image,request.at("owner_id").get<std::string>());
                require(layout && !layout->tables.empty(),"Missing retained exported storage owner");
                const auto member=detail::function_storage_member_layout(model,image,layout->tables.front().symbol_id);
                require(member && member->dependency_digest==layout->dependency_digest
                    && layout->dependency_digest==Json::parse(result.at("detail").get<std::string>()).at("dependency_digest").get<std::string>(),
                    "Retained exported owner/member proof differs");
                require(model.work_stats().legacy_materializations==0,"Retained exported storage proof materialized Project");
                if(p.required_features.contains("post-link-patches"))storage_cache_controls(p,image);
                result["retained_storage"]=true;
            }
        }
    }
    catch(const ValidationError& error){result["error"]=error.what();}
    std::ofstream stream(output,std::ios::binary);stream<<result.dump(2)<<std::endl;require(bool(stream),"cannot write private fixture result");
}

Json review_regressions() {
    const auto probe=[](Fixture f){try{(void)preview(f);return true;}catch(const ValidationError&){return false;}};
    return {{"R1_missing",probe(callback_fixture(false))},{"R1_rejected",probe(callback_fixture(true,ReferenceState::Rejected))},
        {"R1_positive",probe(callback_fixture())},{"R2_duplicate",probe(duplicate_lookup_fixture())},
        {"R3_forward",probe(cross_table_fixture())},{"R3_reverse",probe(cross_table_fixture(true))},{"R4_EBP",probe(ebp_fixture())}};
}

std::string manifest_text(const ProjectSnapshot& snapshot) {return snapshot.project().files.view().at("project.toml");}
bool has(std::string_view text,std::string_view part) {return text.find(part)!=std::string_view::npos;}
void write_manifest(const std::filesystem::path& root,const std::string& text) {
    std::ofstream stream(root/"project.toml",std::ios::binary|std::ios::trunc);stream<<text;require(bool(stream),"cannot write project.toml");
}
template<class F>void load_refuses(F f,std::string_view part) {
    try{f();}catch(const std::exception& e){require(std::string_view(e.what()).find(part)!=std::string_view::npos,e.what());return;}
    throw std::runtime_error("expected load refusal: "+std::string(part));
}
// More than 64 call sites, up to 256, previews, applies, checks, exports and verifies, and marks the
// project so builds that allow 64 refuse it by its manifest key instead of failing on the proof.
void many_calls() {
    {auto f=many_calls_fixture(64);auto p=install(f);
        require(!p.required_features.contains(comparison_calls_feature),"64 call sites marked the project");
        SavedFixture saved(p);require(!has(manifest_text(saved.snapshot),comparison_calls_marker),"64 call sites wrote the key");}
    auto f=many_calls_fixture(81);const auto ready=preview(f);
    require(Json::parse(ready)["uncertainties"]["indirect_calls"].size()==81,"Preview lost call sites");
    SavedFixture saved(f.project);
    require(!has(manifest_text(saved.snapshot),comparison_calls_marker),"A project without the relation wrote the key");
    ProjectEditor editor(saved.snapshot);
    (void)apply_operations(editor,adoption(ready),"Adopt 81 call sites",std::nullopt,&f.image);
    require(editor.draft().required_features.contains(comparison_calls_feature),"81 call sites did not mark the project");
    auto committed=commit_project_changes(saved.snapshot,prepare_project_changes(saved.snapshot,editor.draft(),"Adopt 81 call sites"));
    const auto marked=manifest_text(committed.snapshot);
    require(has(marked,std::string(comparison_calls_marker)+" = 1\n"),"81 call sites wrote no key");
    const auto loaded=load_project_snapshot(saved.path);
    const auto storage=function_switch_storage(loaded.project(),&f.image);
    require(storage.size()==1 && storage[0].unresolved_calls.size()==81,"Check lost call sites");
    const auto package=saved.path.parent_path()/(saved.path.filename().string()+"-export");
    struct Remove{std::filesystem::path path;~Remove(){std::error_code ignored;std::filesystem::remove_all(path,ignored);}} cleanup{package};
    const auto summary=export_module(loaded,f.image,"module",package);
    require(summary.exported==1 && summary.blocked==0,"81 call sites did not export");
    (void)diff::load_package(package);
    // A build that allows 64 knows no such key; this one refuses an unknown version key the same way.
    std::string newer=marked;newer.replace(newer.find(comparison_calls_marker),std::string_view(comparison_calls_marker).size(),"future_records_version");
    write_manifest(saved.path,newer);load_refuses([&]{(void)load_project_snapshot(saved.path);},"need a newer diffzilla");
    std::string version=marked;version.replace(version.find(std::string(comparison_calls_marker)+" = 1"),std::string(comparison_calls_marker).size()+4,std::string(comparison_calls_marker)+" = 2");
    write_manifest(saved.path,version);load_refuses([&]{(void)load_project_snapshot(saved.path);},"needs a newer diffzilla");
    std::string missing=marked;missing.erase(missing.find(comparison_calls_marker),std::string(comparison_calls_marker).size()+5);
    write_manifest(saved.path,missing);load_refuses([&]{(void)load_project_snapshot(saved.path);},"needs comparison_storage_calls_version = 1");
    write_manifest(saved.path,marked);
    const auto reloaded=load_project_snapshot(saved.path);
    ProjectEditor removal(reloaded);
    (void)apply_operations(removal,std::vector<Operation>{MetadataOperation{MetadataKind::Evidence,"proof",EditMode::Remove,{}}},"Remove 81 call sites",std::nullopt,&f.image);
    const auto removed=commit_project_changes(reloaded,prepare_project_changes(reloaded,removal.draft(),"Remove 81 call sites"));
    require(!has(manifest_text(removed.snapshot),comparison_calls_marker),"Removing the last relation kept the key");
    // 257 sites are over the limit; a record over 4,096 CSV bytes is refused by the row limit.
    {auto over=many_calls_fixture(81);auto& sites=over.detail["uncertainties"]["indirect_calls"];
        for(unsigned i=81;i<257;++i)sites.push_back(std::format("{:#x}",0x2000+i));
        rejects([&]{preview(over);},"Invalid indirect call sites");}
    {const auto base=many_calls_fixture(200,1).detail.dump().size();
        require(base<4096-64,"Row-limit fixture is already over the record limit");
        auto wide=many_calls_fixture(200,4096-64-base);
        rejects([&]{preview(wide);},"The encoded verification CSV row exceeds 4,096 bytes");}
}
void controls() {
    require(review_regressions()==Json({{"R1_missing",false},{"R1_positive",true},{"R1_rejected",false},{"R2_duplicate",false},
        {"R3_forward",true},{"R3_reverse",true},{"R4_EBP",true}}),"R1-R4 native regression outcomes differ");
    {auto f=selector_fixture();require(function_switch_storage(install(f),&f.image).size()==1,"byte selector positive refused");}
    {auto f=selector_fixture(true);rejects([&]{preview(f);},"byte load");}
    for(int offset:{0,-4,4,8}) {
        auto f=fixture(offset);auto p=install(f);auto storage=function_switch_storage(p,&f.image);
        require(storage.size()==1 && storage[0].comparison_only && storage[0].executable_size==14 && storage[0].storage_end==0x1018,
            "physical comparison proof lost separate code weight");
        require(p.references[0].addend==offset && p.required_features.at("function-owned-comparison-storage")==1,"literal anchor/feature changed");
        require(storage[0].unresolved_calls==std::vector<Rva>{Rva{0x1000}},"unproved call site omitted");
    }
    {auto f=fixture();rejects([&]{prepare_function_switch_storage_v2(f.project,f.image,"function",f.detail.dump());},"reinterpret");}
    {auto f=fixture();f.detail.erase("contract");f.detail.erase("uncertainties");f.detail["version"]=2;
        rejects([&]{prepare_function_switch_storage_v2(f.project,f.image,"function",f.detail.dump());},"padding");}
    {auto f=fixture(-8);rejects([&]{preview(f);},"literal base");}
    {auto f=fixture();f.project.references.pop_back();rejects([&]{preview(f);},"missing physical");}
    {auto f=fixture();f.project.references[1].state=ReferenceState::Rejected;rejects([&]{preview(f);},"accepted owner DIR32");}
    {auto f=fixture();f.project.references[1].source=Rva{0x100f};rejects([&]{preview(f);},"crossing");}
    {auto f=fixture();f.project.references[1].addend=12;rejects([&]{preview(f);},"arithmetic");}
    {auto f=fixture();f.project.references[0].source=Rva{0x1008};rejects([&]{preview(f);});}
    {auto f=fixture();f.project.symbols[1].binding=SymbolBinding::External;rejects([&]{preview(f);},"foreign");}
    {auto f=fixture();f.project.symbols.push_back({"neighbor","_neighbor",{},"allocation",Rva{0x1017},SymbolBinding::External,SymbolKind::Function,1});
        rejects([&]{preview(f);},"overlaps");}
    {auto f=fixture();f.detail["uncertainties"]["indirect_calls"]=Json::array();rejects([&]{preview(f);},"site set");}
    {auto f=fixture();f.detail["uncertainties"]["index_domains"]="proved";rejects([&]{preview(f);},"cannot certify");}
    {auto f=fixture();f.project.symbols[0].size=24;f.detail["owner_size"]="24";rejects([&]{preview(f);},"code-only");}
    {auto f=fixture();auto p=install(f);p.references[0].provenance="changed";rejects([&]{function_switch_storage(p);},"stale");}
    {auto f=fixture();auto p=install(f);for(auto& r:p.references)r.alias_id="library-alias";
        require(function_switch_storage(p,&f.image).size()==1,"A relocation's library alias made a stored proof stale");}
    {auto f=fixture();auto p=install(f);p.extra_tables.back().rows.front()[1]="function-owned-comparison-storage-v2";
        rejects([&]{function_switch_storage(p);},"unknown");}
    {auto f=fixture();SavedFixture saved(f.project);ProjectEditor editor(saved.snapshot);auto ops=adoption(preview(f));
        rejects([&]{apply_operations(editor,ops,"No image");},"verified image");
        require(editor.draft().schema_version==1 && editor.draft().required_features.empty(),"failed adoption mutated feature gate");
        (void)apply_operations(editor,ops,"Physical adoption",std::nullopt,&f.image);
        require(editor.undo() && editor.draft().schema_version==1,"comparison undo lost old schema");
        require(editor.redo() && editor.draft().schema_version==3,"comparison redo lost feature");}
}
}
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 5 && std::string_view(argv[1]) == "--source-package") {
                const auto image = load_pe(argv[3]);
                const auto model = load_project_read_view(argv[2]);
                const auto package = diff::load_package(argv[4]);
                const auto base = package.input(package.select("module", "view", true));
                Listing listing(model, &image);
                diff::ProjectByteCache cache;
                const auto live = diff::project_symbol_input(model, image, listing, "view", "module", nullptr, true, {}, {},
                                                             nullptr, nullptr, nullptr, &cache);
                const auto result = diff::compare(live, base);
                require(result.complete && result.extent_confirmed && result.strict_percent == 100,
                        "Live source-classified bytes did not match their hash-bound package");
                require(model.work_stats().legacy_materializations == 0, "Source package comparison flattened its model");
                std::cout << "Source package/live comparison passed\n";
                return 0;
            }
            if(argc==7 && std::string_view(argv[1])=="--source-preview") {
                auto p=load_project(argv[2]);auto image=load_pe(argv[3]);Json result={{"ready",false}};
                result["capture"] = {{"schema_version", 3}};
                if (const auto compiler = detail::capture_compiler_proof_bytes(p, image)) {
                    result["capture"]["post_link_patch_version"] = 1;
                    result["capture"]["post_link_patch_set_sha256"] = compiler->sha256();
                }
                try {result["detail"]=detail::prepare_reference_source_classification_v1(p,image,argv[4],read_text(argv[5]));
                    retained_classification(p,image,argv[4],result["detail"].get<std::string>());result["ready"]=true;}
                catch(const ValidationError& error){result["error"]=error.what();}
                std::ofstream out(argv[6]);out<<result.dump(2)<<std::endl;return 0;
            }
            if(argc==6 && std::string_view(argv[1])=="--real-preview") {real_preview(argv[2],argv[3],argv[4],argv[5]);return 0;}
            if(argc==2 && std::string_view(argv[1])=="--review-regressions"){std::cout<<review_regressions().dump()<<std::endl;return 0;}
            if(argc==4 && std::string_view(argv[1])=="--many-calls-fixture") {
                auto f=many_calls_fixture(static_cast<unsigned>(std::stoul(argv[3])));auto p=install(f);
                auto root=std::filesystem::path(argv[2]);std::filesystem::create_directories(root);
                save_project_new(p,root/"native");
                std::ofstream out(root/"original.exe",std::ios::binary);auto bytes=f.image.bytes();
                out.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());
                return out ? 0 : 1;
            }
            if(argc==3 && std::string_view(argv[1])=="--fixture") {
                auto f=fixture(-4);auto p=install(f);auto root=std::filesystem::path(argv[2]);std::filesystem::create_directories(root);
                save_project_new(p,root/"native");
                std::ofstream out(root/"original.exe",std::ios::binary);auto bytes=f.image.bytes();
                out.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());
                argc = 1; // then every case, as before
            }
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"storage_compiler_controls", [] { testing::storage_compiler_controls(selector_fixture(),[](auto& f){return preview(f);},true); }},
        {"local_owner", local_owner},
        {"controls", controls},
        {"many_calls", many_calls},
    });
}
