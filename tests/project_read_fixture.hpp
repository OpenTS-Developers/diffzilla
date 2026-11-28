#pragma once
#include "query_fixture.hpp"
#include "diffzilla/project_read.hpp"
#include <tuple>

namespace diffzilla::testing {
inline void read_require(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
template<class F> void read_rejects(F action) {
    bool refused=false;try {action();} catch(const ValidationError&) {refused=true;}
    read_require(refused,"Expected invalid read capability refusal");
}
inline auto payload(const LogicalSection& r) { return std::tie(r.id,r.name,r.start,r.end); }
inline auto payload(const Module& r) { return std::tie(r.id,r.name,r.object_path,r.file); }
inline auto payload(const Contribution& r) { return std::tie(r.id,r.module_id,r.section_id,r.rva,r.size,r.kind,r.alignment,r.comdat,r.provenance); }
inline auto payload(const ProjectSymbol& r) { return std::tie(r.id,r.name,r.display_name,r.contribution_id,r.rva,r.binding,r.kind,r.size,r.type_id,r.catalog_id,r.provenance); }
inline auto payload(const ProjectReference& r) { return std::tie(r.id,r.contribution_id,r.source,r.kind,r.target_id,r.addend,r.observed_target,r.state,r.provenance,r.file,r.line); }
inline auto payload(const OpaqueType& r) { return std::tie(r.id,r.name,r.size,r.alignment,r.bundle); }
inline auto payload(const Diagnostic& r) { return std::tie(r.severity,r.code,r.entity_id,r.module_id,r.message); }
inline auto payload(const CsvDocument& r) { return std::tie(r.path,r.header,r.rows); }
template<class T> requires requires(const T& a,const T& b) { a==b; }
const T& payload(const T& row) { return row; }

template<class T> void check_rows(ProjectRecords<T> rows,const std::vector<T>& expected,bool native) {
    read_require(rows.size()==expected.size(),"Read view lost records");
    std::size_t position=0;
    for(const auto& row:rows) {
        read_require(payload(row)==payload(expected[position]),"Read view changed row payload or order");
        read_require(&row==&rows.at(position),"Iterator and positional access disagree on row identity");
        read_require(native ? &row!=&expected[position] : &row==&expected[position],"Read view uses the wrong storage owner");
        if constexpr(requires { row.id; }) {
            read_require(rows.has_id_index()==native,"Stable-ID capability changed");
            if(native) read_require(rows.find_id(row.id)==&row,"Native lookup does not return the current row");
        }
        ++position;
    }
    read_require(position==expected.size() && std::ranges::distance(rows)==static_cast<std::ptrdiff_t>(position),"Read iterator traversal changed size");
    if(!rows.empty()) read_require(&rows.front()==&rows[0] && &rows.back()==&rows[rows.size()-1],"Read boundaries changed");
    bool refused=false;try { (void)rows.at(rows.size()); } catch(const std::out_of_range&) { refused=true; }
    read_require(refused,"Out-of-range read was accepted");
}
inline void check_model(const ProjectReadView& model,const Project& p,bool native) {
    read_require(model.structurally_validated(),"Public read view lacks validation provenance");
    read_require(model.id()==p.id && model.name()==p.name && model.root()==p.root && model.digest()==p.digest &&
        model.schema_version()==p.schema_version && model.required_features()==p.required_features,"Read header changed");
    const auto& image=model.image();
    read_require(std::tie(image.id,image.name,image.sha256,image.image_base,image.image_size)==
        std::tie(p.image.id,p.image.name,p.image.sha256,p.image.image_base,p.image.image_size),"Read image header changed");
    read_require(model.files().size()==p.files.size(),"Read origin file count changed");
    for(const auto& [path,bytes]:p.files) read_require(model.files().at(path)==bytes,"Read origin bytes changed");
    check_rows(model.sections(),p.sections,native);check_rows(model.modules(),p.modules,native);
    check_rows(model.contributions(),p.contributions,native);check_rows(model.symbols(),p.symbols,native);
    check_rows(model.references(),p.references,native);check_rows(model.types(),p.types,native);
    check_rows(model.diagnostics(),p.diagnostics,native);check_rows(model.extra_tables(),p.extra_tables,native);
    check_rows(model.fold_groups(),p.fold_groups,native);check_rows(model.fold_members(),p.fold_members,native);
    check_rows(model.comparison_units(),p.comparison_units,native);check_rows(model.fold_emissions(),p.fold_emissions,native);
    check_rows(model.fold_choices(),p.fold_choices,native);
    read_require(!model.diagnostics().has_key_index(),"Diagnostics unexpectedly advertise a key index");
    read_rejects([&] { (void)model.diagnostics().find_id("absent"); });
    if(native) {
        const auto docs=model.extra_tables();read_require(docs.has_key_index() && !docs.has_id_index(),"Document path index confused with stable IDs");
        for(const auto& doc:docs) read_require(docs.find_key(doc.path)==&doc,"Document lookup lost nested payload");
        read_require(docs.find_key("absent")==nullptr && model.symbols().find_id("absent")==nullptr,"Missing key found a row");
        read_rejects([&] { (void)docs.find_id("sources.csv"); });
    }
}
inline Project folded_fixture() {
    auto p=testing::query_fixture();p.schema_version=2;
    for(auto& table:p.extra_tables) if(table.path=="evidence/a.csv")
        table.rows.push_back({"proof-fold","fold-correspondence","s-other","source-record","1","Documented declaration and caller identity"});
    p.fold_groups={{"group","s-other","other",Rva{0x1000},0x20,"proof-fold","source-record:1",{}}};
    p.fold_members={{"member","group","decl:Other","_Other",{},SymbolBinding::External,0x20,
        NameEvidence::Documented,DeclarationStatus::Reviewed,"proof-fold","source-record:1"}};
    p.comparison_units={{"unit","module-a","Source unit","a.obj","src/a.cpp",{},"source-record:1"}};
    p.fold_emissions={{"emission","member","unit",{},true,true,"source-record:1"}};
    p.references.push_back({"r-fold","source",Rva{0x2114},RelocationKind::Dir32,"s-other",0,Rva{0x1000}});
    p.fold_choices={{"choice","r-fold","unit",FoldSourceContext::Canonical,{},"member","proof-fold","source-record:1"}};
    validate_structure(p);return p;
}
}
