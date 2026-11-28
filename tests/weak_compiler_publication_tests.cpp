#include "storage_compiler_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diff_project.hpp"
#include "diff_ordinary_repair.hpp"
#include "diff_weak_repair.hpp"
#include "revision_editor.hpp"
#include "diffzilla/diff_package.hpp"
#include <fstream>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using J = nlohmann::json;
namespace {
using ::diffzilla::test::need;
struct Case {
    Project project;
    PeImage image;
    std::string unit = "unit", selector = "entry";
    bool ready = true;
};
void weak(Project& p, bool ordinary, std::int32_t addend = 4, bool copied = false, bool occurrence = false)
{
    p.schema_version = 3; p.required_features["weak-externals"] = 1;
    auto sources = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (sources == p.extra_tables.end()) {
        p.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header, {}});
        sources = std::prev(p.extra_tables.end());
    }
    sources->rows.push_back({"weak-source", "Synthetic weak compiler publication", sha256("weak publication"), "2"});
    J declaration{{"version",1},{"unit_kind",copied ? "unit" : "module"},{"unit",copied ? "unit-a" : "unit"},
        {"name",copied ? "_WeakCall" : "_WeakData"},{"fallback_kind",copied ? "member" : "symbol"},{"search",2}};
    J expression = ordinary
        ? J{{"version",2},{"expression","ordinary"},{"unit_kind","module"},{"unit","unit"},{"context","canonical"},{"source",""}}
        : J{{"version",1},{"declaration","declaration"},{"context",copied ? (occurrence ? "emission" : "member") : "canonical"},
            {"source",copied ? (occurrence ? "caller-a-copy" : "caller-a") : ""},{"addend",addend}};
    p.extra_tables.push_back({"evidence/weak-compiler-publication.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"declaration","weak-external-v1",copied ? "target-a" : "external","weak-source","1",declaration.dump()},
         {"expression",ordinary ? "weak-reference-v2" : "weak-reference-v1",copied ? "call" : "field","weak-source","2",expression.dump()}}});
}
void patch(Project& p, std::string id, std::uint32_t rva, std::optional<std::vector<std::byte>> bytes, std::uint64_t size = 4)
{
    p.schema_version = 3; p.required_features["post-link-patches"] = 1;
    auto sources = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    need(sources != p.extra_tables.end(), "Missing compiler source provenance");
    if (std::ranges::none_of(sources->rows, [](const auto& row) { return row[0] == "patch-source"; }))
        sources->rows.push_back({"patch-source", "Synthetic compiler capture", sha256("weak compiler capture"), "128"});
    const auto owner = id + "-patch";
    CsvDocument table{"evidence/compiler-"+id+".csv",metadata_schema(MetadataKind::Evidence).header,
        {{owner,"post-link-patch-v1",p.image.id,"patch-source","1",
          J{{"version",1},{"location","rva"},{"offset",rva},{"size",size},
            {"preimage_sha256",bytes ? J(sha256(*bytes)) : J(nullptr)},{"note","Synthetic weak compiler capture"}}.dump()}}};
    if (bytes) {
        std::string hex;
        for (auto value : *bytes) { const auto n=std::to_integer<unsigned>(value); hex+="0123456789abcdef"[n>>4];hex+="0123456789abcdef"[n&15]; }
        table.rows.push_back({id+"-bytes","post-link-preimage-v1",owner,"patch-source","2",J{{"version",1},{"offset",0},{"bytes",hex}}.dump()});
    }
    p.extra_tables.push_back(std::move(table));
}
Case scalar(bool relative = false, bool ordinary = false, bool fixed = false, bool literal = false)
{
    testing::SyntheticPe builder; builder.imports=false;builder.declare_table=false;
    auto bytes=builder.build();
    const auto original = fixed ? 4u : relative ? 0x1010u-0x1005u : 0x402000u;
    bytes[0x200]=relative ? std::byte{0xe8} : std::byte{0xa1};
    testing::put32(bytes,0x201,original);bytes[0x205]=std::byte{0xc3};
    if (literal) testing::put32(bytes,testing::SyntheticPe::at(0x2000),0x3fa00002);
    auto image=parse_pe(std::move(bytes));
    auto p=create_project(image,"Synthetic weak compiler publication","original.exe");
    const auto text=std::ranges::find_if(p.sections,[](const auto& s){return s.start.value==0x1000;});
    need(text!=p.sections.end(),"Missing text region");
    p.modules={{"unit","Unit","unit.obj","modules/unit.toml"}};
    p.contributions={{"code","unit",text->id,Rva{0x1000},6,SectionKind::Code,1}};
    p.symbols={{"entry","Entry",{},"code",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,6},
        {"external",literal ? "__real@3fa00000" : "_External",{},{},Rva{relative ? 0x1010u : 0x2000u},
         SymbolBinding::External,relative ? SymbolKind::Function : SymbolKind::Data}};
    const auto addend=literal || fixed ? 0 : 4;
    p.references={{"field","code",Rva{0x1001},relative ? RelocationKind::Rel32 : RelocationKind::Dir32,
        "external",addend,Rva{relative ? 0x1010u : 0x2000u}}};
    if (fixed) {
        p.schema_version=3;p.required_features["absolute-references"]=1;
        ProjectSymbol symbol;symbol.id="fixed";symbol.name="__except_list";symbol.binding=SymbolBinding::External;
        symbol.kind=SymbolKind::Data;symbol.absolute_value=0;p.symbols.push_back(std::move(symbol));
        auto& reference=p.references.front();reference.target_id="fixed";reference.observed_target.reset();reference.observed_absolute_value=4;
    }
    weak(p,ordinary,addend);
    patch(p,"field",0x1001,testing::storage_compiler_word(fixed ? 0 : relative ? original+addend : 0x402000u+addend));
    if (literal) {
        const auto data=std::ranges::find_if(p.sections,[](const auto& s){return s.start.value==0x2000;});
        need(data!=p.sections.end(),"Missing literal region");
        p.contributions.push_back({"constant","unit",data->id,Rva{0x2000},4,SectionKind::ReadOnlyData,4});
        p.symbols[1].contribution_id="constant";p.symbols[1].size=4;
        patch(p,"literal",0x2000,testing::storage_compiler_word(0x3fa00000));
    }
    return {std::move(p),std::move(image)};
}
Case copied(const fs::path& directory, bool occurrence)
{
    need(fs::create_directory(directory),"Need a new routed bootstrap");
    testing::DiffRoutingFixture seed(directory);
    auto p=seed.project;auto image=load_pe(seed.image_path);
    const auto at=std::ranges::find(p.references,std::string("call"),&ProjectReference::id);
    need(at!=p.references.end(),"Missing copied call");at->addend=4;
    weak(p,false,4,true,occurrence);
    patch(p,"call",at->source.value,testing::storage_compiler_word(0x1024u-0x1005u));
    testing::DiffRoutingFixture::reverify(p,image);
    return {std::move(p),std::move(image),"unit-a","emission:caller-a-copy"};
}
void compare(const ProjectSnapshot& snapshot, const PeImage& image, const d::Object& object,
             std::string_view unit, std::string_view selector)
{
    const auto model=ProjectReadView::retain(ProjectRevision(snapshot));Listing listing(model,&image);d::ProjectByteCache cache;
    auto native_selector=selector;
    if(native_selector.starts_with("emission:"))native_selector.remove_prefix(9);
    const auto target=d::project_symbol_input(model,image,listing,native_selector,{},nullptr,true,unit,{},nullptr,nullptr,nullptr,&cache);
    const auto index=d::find_definition(object,target.name);
    need(index.has_value(),"Missing exact rebuilt definition");
    const auto base=d::read_symbol(object,*index);
    const auto result=d::compare(target,base);
    if (!result.complete || result.strict_percent!=100) {
        for(const auto& text:target.diagnostics)std::cerr<<text<<'\n';
        for(const auto& text:result.diagnostics)std::cerr<<text<<'\n';
    }
    need(result.complete && result.strict_percent==100,"Live compiler weak input differs from its emitted object");
    need(model.work_stats().legacy_materializations==0,"Live weak compiler input flattened its mapping");
}
ExportSummary export_unit(const ProjectSnapshot& snapshot, const PeImage& image, const fs::path& path,
                          std::string unit)
{
    ExportOptions options;options.comparison_units={std::move(unit)};
    return export_project(snapshot,image,path,std::nullopt,nullptr,options);
}
void repairs(const fs::path& root, const ProjectSnapshot& snapshot, const std::shared_ptr<const PeImage>& image,
             const d::Object& object, std::string unit, std::string selector)
{
    const bool copied=unit=="unit-a";
    const std::string reference=copied ? "call" : "field", fallback=copied ? "target-a" : "external";
    const auto context=copied ? FoldSourceContext::Emission : FoldSourceContext::Canonical;
    const std::string source=copied ? "caller-a-copy" : "";
    save_project_new(snapshot.project(),root/"repair-native");
    detail::RevisionEditor editor(load_project_snapshot(root/"repair-native"));
    const auto check=[&] {
        const auto rows=editor.draft().references();
        const auto r=std::ranges::find(rows,reference,&ProjectReference::id);
        need(r!=rows.end() && r->addend==4 && r->observed_target==Rva{copied ? 0x1020u : 0x2000u},"Repair changed original observation or canonical intent");
    };
    const auto ordinary=d::prepare_ordinary_repair(editor.draft(),image,{unit,reference,context,source});
    need(ordinary.summary().original_word==(copied ? 0x1bu : 0x402000u) &&
         ordinary.summary().intended_value==(copied ? 0x1024u : 0x2004u),
        "Ordinary review mixed compiler intent and original word");
    need(d::apply_ordinary_repair(editor,ordinary,image) && editor.undo() && editor.redo(),"Compiler ordinary repair/history failed");
    check();
    auto saved=commit_project_changes(editor.base(),editor.prepare_save("Save compiler ordinary repair"));editor.mark_saved(saved.snapshot);
    save_project_new(saved.snapshot.project(),root/"ordinary-native");
    need(export_unit(load_project_snapshot(root/"ordinary-native"),*image,root/"ordinary-package",unit).exported==1,"Ordinary repaired package blocked");
    const auto base=d::find_definition(object,copied ? "_caller-a" : "Entry");need(base.has_value(),"Missing repair rebuilt symbol");
    const auto native_selector=selector.starts_with("emission:") ? selector.substr(9) : selector;
    const auto repair=d::prepare_weak_repair(editor.draft(),image,object,{native_selector,unit,reference,fallback,*base,1,context});
    need(d::apply_weak_repair(editor,repair,image,object) && editor.undo() && editor.redo(),"Compiler weak repair/history failed");
    check();
    saved=commit_project_changes(editor.base(),editor.prepare_save("Save compiler weak repair"));editor.mark_saved(saved.snapshot);
    save_project_new(saved.snapshot.project(),root/"restored-native");
    const auto restored=load_project_snapshot(root/"restored-native");
    need(export_unit(restored,*image,root/"restored-package",unit).exported==1,"Restored weak package blocked");
    compare(restored,*image,object,unit,selector);
}
J reference_facts(const Project& project)
{
    J facts=J::array();
    for(const auto& r:project.references)facts.push_back(J::array({r.id,r.contribution_id,r.source.value,
        static_cast<int>(r.kind),r.target_id,r.addend,r.observed_target ? J(r.observed_target->value) : J(nullptr),
        r.observed_absolute_value ? J(*r.observed_absolute_value) : J(nullptr),static_cast<int>(r.state),r.provenance,r.file,r.line}));
    return facts;
}
void run(const fs::path& root, std::string name, Case c)
{
    const auto directory=root/name;need(fs::create_directory(directory),"Need a new publication case");
    save_project_new(c.project,directory/"native");
    const auto snapshot=load_project_snapshot(directory/"native");
    const auto original=reference_facts(snapshot.project());
    const auto raw=c.image.read(Rva{0x1000},6);
    std::ofstream image(directory/"original.exe",std::ios::binary);image.exceptions(std::ios::badbit|std::ios::failbit);
    image.write(reinterpret_cast<const char*>(c.image.bytes().data()),static_cast<std::streamsize>(c.image.bytes().size()));image.close();
    const auto mapping=post_link_mapping(snapshot.project());
    const auto source=capture_post_link_patches(c.image,mapping.image_sha256(),mapping.patches());
    std::ofstream capture(directory/"capture.json",std::ios::binary);capture.exceptions(std::ios::badbit|std::ios::failbit);
    capture<<J{{"schema_version",3},{"post_link_patch_version",1},{"post_link_patch_set_sha256",source.sha256()}}.dump()<<'\n';capture.close();
    bool exported=false;
    try {const auto result=export_unit(snapshot,c.image,directory/"package",c.unit);exported=result.exported==1 && !result.blocked;}
    catch(const ValidationError&) {if(c.ready)throw;}
    need(exported==c.ready,"Actual compiler weak package readiness differs");
    const auto view=ProjectReadView::retain(ProjectRevision(snapshot));Listing listing(view,&c.image);
    if(c.ready) {
        const auto package=d::load_package(directory/"package");
        need(package.identity().weak_externals && package.identity().post_link_patches &&
            package.identity().post_link_patch_set_sha256==source.sha256(),"Missing weak compiler package identity");
        const auto object=package.object(c.unit);
        compare(snapshot,c.image,object,c.unit,c.selector);
        const auto saved=package.input(package.select(c.unit,c.selector,true));
        const auto index=d::find_definition(object,saved.name);need(index.has_value(),"Missing packaged definition");
        const auto result=d::compare(saved,d::read_symbol(object,*index));
        need(result.complete && result.strict_percent==100,"Compiler package input differs from its object");
        if(name=="literal") compare(snapshot,c.image,object,c.unit,"external");
        if(name=="dir32" || name=="copied-member")
            repairs(directory,snapshot,std::make_shared<const PeImage>(c.image),object,c.unit,c.selector);
    } else {
        bool refused=false;
        try {(void)d::project_symbol_input(view,c.image,listing,c.selector,{},nullptr,true,c.unit);}
        catch(const ValidationError&){refused=true;}
        need(refused,"Invalid compiler weak field acquired live authority");
        if(fs::exists(directory/"package")) {
            const auto package=d::load_package(directory/"package");
            need(std::ranges::none_of(package.units(),[](const auto& unit){return unit.status=="exported";}),"Refused source published an object");
        }
    }
    need(reference_facts(load_project_snapshot(directory/"native").project())==original && c.image.read(Rva{0x1000},6)==raw,"Comparison changed saved observations or original bytes");
    std::cout<<name<<": actual compiler weak publication checked\n";
}
}
// Every publication fixture: label, then how its case is built under root.
static std::vector<std::pair<std::string, std::function<void(const fs::path&)>>> publication_cases()
{
    std::vector<std::pair<std::string, std::function<void(const fs::path&)>>> cases{
        {"dir32", [](const fs::path& root) { run(root, "dir32", scalar()); }},
        {"rel32", [](const fs::path& root) { run(root, "rel32", scalar(true)); }},
        {"ordinary-dir32", [](const fs::path& root) { run(root, "ordinary-dir32", scalar(false, true)); }},
        {"ordinary-rel32", [](const fs::path& root) { run(root, "ordinary-rel32", scalar(true, true)); }},
        {"absolute-zero", [](const fs::path& root) { run(root, "absolute-zero", scalar(false, true, true)); }},
        {"literal", [](const fs::path& root) { run(root, "literal", scalar(false, false, false, true)); }},
        {"unknown-header", [](const fs::path& root) {
             auto header = scalar();
             patch(header.project, "header", 0, std::nullopt, 1);
             run(root, "unknown-header", std::move(header));
         }},
        {"copied-member", [](const fs::path& root) { run(root, "copied-member", copied(root / "member-bootstrap", false)); }},
        {"copied-emission", [](const fs::path& root) { run(root, "copied-emission", copied(root / "emission-bootstrap", true)); }},
    };
    for (const auto label : {"wrong-word", "stale-observation", "unknown-field"})
        cases.emplace_back(label, [label](const fs::path& root) {
            auto c = scalar();
            c.ready = false;
            if (std::string_view(label) == "stale-observation")
                c.project.references.front().observed_target = Rva{0x2004};
            else {
                std::erase_if(c.project.extra_tables, [](const auto& t) { return t.path == "evidence/compiler-field.csv"; });
                patch(c.project, "field", 0x1001,
                      std::string_view(label) == "unknown-field" ? std::optional<std::vector<std::byte>>{}
                                                                 : testing::storage_compiler_word(0x402005));
            }
            run(root, label, std::move(c));
        });
    for (const auto label : {"literal-wrong", "literal-unknown"})
        cases.emplace_back(label, [label](const fs::path& root) {
            auto c = scalar(false, false, false, true);
            c.ready = false;
            std::erase_if(c.project.extra_tables, [](const auto& t) { return t.path == "evidence/compiler-literal.csv"; });
            patch(c.project, "literal", 0x2000,
                  std::string_view(label) == "literal-unknown" ? std::optional<std::vector<std::byte>>{}
                                                               : testing::storage_compiler_word(0x3fa00001));
            run(root, label, std::move(c));
        });
    return cases;
}

int main(int argc, char** argv)
{
    // --emit-fixtures NEW_DIRECTORY: every fixture is written there, as before, and the directory is kept.
    if (argc == 3 && std::string_view(argv[1]) == "--emit-fixtures") {
        const fs::path root = argv[2];
        try {
            need(fs::create_directory(root), "Need a new publication fixture directory");
            for (const auto& [label, build] : publication_cases())
                build(root);
            return 0;
        } catch (const std::exception& error) {
            std::cerr << error.what() << "\nEvidence: " << root << '\n';
            return 1;
        }
    }
    for (auto& [label, build] : publication_cases()) {
        std::string name = label;
        std::replace(name.begin(), name.end(), '-', '_');
        ::diffzilla::test::add_case(name, [build] { ::diffzilla::test::TempDir root; build(root.path()); });
    }
    return ::diffzilla::test::run(argc, argv);
}
