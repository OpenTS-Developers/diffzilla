#include "diffzilla/fold.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/metadata.hpp"
#include "project_read_access.hpp"
#include "fold_bytes.hpp"
#include "compiler_proof_bytes.hpp"
#include "sha256.hpp"
#include "format_constants.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "portable_path.hpp"
#include <algorithm>
#include <charconv>
#include <limits>
#include <set>
#include <tuple>

namespace diffzilla {
namespace {
using Row = std::vector<std::string>;
[[noreturn]] void fail(std::string_view id, std::string_view message) {
    throw ValidationError("fold '" + std::string(id) + "': " + std::string(message));
}
std::uint64_t number(std::string_view s) {
    int base = 10;
    if (s.starts_with("0x")) { s.remove_prefix(2); base = 16; }
    std::uint64_t n{};
    auto r = std::from_chars(s.data(), s.data()+s.size(), n, base);
    if (s.empty() || r.ec != std::errc{} || r.ptr != s.data()+s.size()) fail(s,"invalid quantity");
    return n;
}
bool boolean(std::string_view s) {
    if (s == "true") return true;
    if (s == "false") return false;
    fail(s,"invalid boolean");
}
template<class T> const T& find(const std::vector<T>& records, std::string_view id) {
    auto i = std::ranges::find(records,id,&T::id);
    if (i == records.end()) fail(id,"missing dependency");
    return *i;
}
template<class T> const T& find(const ProjectRecords<T>& records, std::string_view id) {
    if (records.has_id_index()) {
        if (const auto* record = records.find_id(id)) return *record;
        fail(id,"missing dependency");
    }
    auto i = std::ranges::find(records,id,&T::id);
    if (i == records.end()) fail(id,"missing dependency");
    return *i;
}
std::string binding(SymbolBinding b) {
    if (b == SymbolBinding::Local) return "local";
    if (b == SymbolBinding::External) return "external";
    fail("binding","unsupported binding");
}
std::string name_status(NameEvidence n) {
    switch(n) {
    case NameEvidence::Documented: return "documented";
    case NameEvidence::Inferred: return "inferred";
    case NameEvidence::CompilerGenerated: return "compiler_generated";
    case NameEvidence::Unknown: return "unknown";
    }
    fail("name evidence","invalid status");
}
std::string declaration(DeclarationStatus d) {
    switch(d) {
    case DeclarationStatus::Provisional: return "provisional";
    case DeclarationStatus::Reviewed: return "reviewed";
    case DeclarationStatus::Verified: return "verified";
    }
    fail("declaration","invalid status");
}
std::string context(FoldSourceContext c) {
    switch(c) {
    case FoldSourceContext::Canonical: return "canonical";
    case FoldSourceContext::Member: return "member";
    case FoldSourceContext::Emission: return "emission";
    }
    fail("context","invalid context");
}
bool digest(std::string_view d) {
    return d.size()==64 && std::ranges::all_of(d,[](char c) {
        return (c>='0' && c<='9') || (c>='a' && c<='f');
    });
}
}
namespace detail {
const std::map<std::string,Row>& fold_headers() {
    static const std::map<std::string,Row> value{
        {"fold-groups",{"id","body","contribution","start","size","evidence","provenance","verification_digest"}},
        {"fold-members",{"id","group","declaration_key","name","scope","binding","size","name_evidence","declaration","evidence","provenance"}},
        {"comparison-units",{"id","module","name","object_path","translation_unit","source_view","provenance"}},
        {"fold-emissions",{"id","member","unit","source_view","enabled","required","provenance"}},
        {"fold-choices",{"id","reference","unit","context","source","target_member","evidence","provenance"}}
    };
    return value;
}
std::map<std::string,std::vector<Row>> fold_rows(const Project& p) {
    std::map<std::string,std::vector<Row>> r;
    for(const auto& g:p.fold_groups) r["fold-groups"].push_back({g.id,g.body_symbol_id,g.contribution_id,std::to_string(g.start.value),std::to_string(g.size),g.evidence_id,g.provenance,g.verification_digest});
    for(const auto& m:p.fold_members) r["fold-members"].push_back({m.id,m.group_id,m.declaration_key,m.name,m.scope,binding(m.binding),std::to_string(m.size),name_status(m.name_evidence),declaration(m.declaration),m.evidence_id,m.provenance});
    for(const auto& u:p.comparison_units) r["comparison-units"].push_back({u.id,u.module_id,u.name,u.object_path,u.translation_unit,u.source_view,u.provenance});
    for(const auto& e:p.fold_emissions) r["fold-emissions"].push_back({e.id,e.member_id,e.unit_id,e.source_view,e.enabled?"true":"false",e.required?"true":"false",e.provenance});
    for(const auto& c:p.fold_choices) r["fold-choices"].push_back({c.id,c.reference_id,c.unit_id,context(c.context),c.source_id,c.target_member_id,c.evidence_id,c.provenance});
    return r;
}
void read_fold_row(Project& p,std::string_view family,const Row& r) {
    if(r.size()!=fold_headers().at(std::string(family)).size()) fail(family,"wrong column count");
    if(family=="fold-groups") {
        const auto start=number(r[3]); if(start>UINT32_MAX) fail(r[0],"start exceeds RVA");
        p.fold_groups.push_back({r[0],r[1],r[2],Rva{static_cast<std::uint32_t>(start)},number(r[4]),r[5],r[6],r[7]});
    } else if(family=="fold-members") {
        SymbolBinding b;
        if(r[5]=="local") b=SymbolBinding::Local; else if(r[5]=="external") b=SymbolBinding::External; else fail(r[0],"invalid binding");
        NameEvidence n;
        if(r[7]=="documented") n=NameEvidence::Documented; else if(r[7]=="inferred") n=NameEvidence::Inferred;
        else if(r[7]=="compiler_generated") n=NameEvidence::CompilerGenerated; else if(r[7]=="unknown") n=NameEvidence::Unknown; else fail(r[0],"invalid status for how the name was identified");
        DeclarationStatus d;
        if(r[8]=="provisional") d=DeclarationStatus::Provisional; else if(r[8]=="reviewed") d=DeclarationStatus::Reviewed;
        else if(r[8]=="verified") d=DeclarationStatus::Verified; else fail(r[0],"invalid declaration status");
        p.fold_members.push_back({r[0],r[1],r[2],r[3],r[4],b,number(r[6]),n,d,r[9],r[10]});
    } else if(family=="comparison-units") p.comparison_units.push_back({r[0],r[1],r[2],r[3],r[4],r[5],r[6]});
    else if(family=="fold-emissions") p.fold_emissions.push_back({r[0],r[1],r[2],r[3],boolean(r[4]),boolean(r[5]),r[6]});
    else if(family=="fold-choices") {
        FoldSourceContext c;
        if(r[3]=="canonical") c=FoldSourceContext::Canonical; else if(r[3]=="member") c=FoldSourceContext::Member;
        else if(r[3]=="emission") c=FoldSourceContext::Emission; else fail(r[0],"invalid source context");
        p.fold_choices.push_back({r[0],r[1],r[2],c,r[4],r[5],r[6],r[7]});
    } else fail(family,"unsupported family");
}
void validate_folds(const Project& p,const NativeTaskControl* control) {
    if(p.schema_version!=1 && p.schema_version!=2 && p.schema_version!=3) fail(p.id,"unsupported project schema");
    if(p.schema_version==1 && (!p.fold_groups.empty() || !p.fold_members.empty() || !p.comparison_units.empty() || !p.fold_emissions.empty() || !p.fold_choices.empty()))
        fail(p.id,"fold records require project schema 2");
    std::set<std::string> evidence;
    for(const auto& t:p.extra_tables) if(t.path.starts_with("evidence/")) for(const auto& r:t.rows) evidence.insert(r[0]);
    auto proof=[&](std::string_view id,std::string_view e,bool required) {
        if((required && e.empty()) || (!e.empty() && !evidence.contains(std::string(e)))) fail(id,"The record that verifies the correspondence is missing");
    };
    std::vector<const FoldGroup*> spans;
    std::set<std::string> bodies;
    for(const auto& g:p.fold_groups) {
        task_checkpoint(control);
        const auto& s=find(p.symbols,g.body_symbol_id); const auto& c=find(p.contributions,g.contribution_id);
        if(!s.rva || s.kind!=SymbolKind::Function || s.contribution_id!=c.id || s.rva->value!=g.start.value || c.kind!=SectionKind::Code)
            fail(g.id,"body must identify its original code allocation and entry");
        if(!bodies.insert(s.id).second) fail(g.id,"body already has a fold group");
        if(g.start.value<c.rva.value || std::uint64_t(g.start.value)+g.size>std::uint64_t(c.rva.value)+c.size) fail(g.id,"span exceeds physical allocation");
        if(!g.verification_digest.empty() && !digest(g.verification_digest)) fail(g.id,"invalid verification digest");
        proof(g.id,g.evidence_id,true);
        if(g.size) spans.push_back(&g);
    }
    std::ranges::sort(spans,{},[](const auto* g){return g->start.value;});
    for(std::size_t i=1;i<spans.size();++i) if(std::uint64_t(spans[i-1]->start.value)+spans[i-1]->size>spans[i]->start.value) fail(spans[i]->id,"overlapping fold groups");
    std::set<std::pair<std::string,std::string>> declarations;
    for(const auto& m:p.fold_members) {
        task_checkpoint(control); (void)find(p.fold_groups,m.group_id);
        validate_metadata_text(m.name); validate_metadata_text(m.declaration_key); validate_metadata_text(m.scope);
        if(m.name.empty() || m.declaration_key.empty()) fail(m.id,"declaration key and linkage are required");
        (void)binding(m.binding); (void)name_status(m.name_evidence); (void)declaration(m.declaration);
        if(m.binding==SymbolBinding::Local ? m.scope.empty() : !m.scope.empty()) fail(m.id,"local declarations require a TU scope; external declarations must not have one");
        if(!declarations.emplace(m.scope,m.declaration_key).second) fail(m.id,"duplicate logical declaration");
        proof(m.id,m.evidence_id,m.declaration!=DeclarationStatus::Provisional);
    }
    std::set<std::string,PortablePathLess> paths;
    for(const auto& u:p.comparison_units) {
        task_checkpoint(control); (void)find(p.modules,u.module_id);
        if(u.name.empty() || !portable_relative_path(u.object_path) || !paths.insert(u.object_path).second) fail(u.id,"invalid or duplicate comparison object path");
        if(!u.translation_unit.empty() && !portable_relative_path(u.translation_unit)) fail(u.id,"invalid TU identity");
    }
    std::set<std::pair<std::string,std::string>> instances;
    std::set<std::pair<std::string,std::string>> names;
    for(const auto& e:p.fold_emissions) {
        task_checkpoint(control);
        const auto& m=find(p.fold_members,e.member_id); const auto& u=find(p.comparison_units,e.unit_id);
        if(!instances.emplace(e.unit_id,e.member_id).second) fail(e.id,"redundant emission in one unit");
        if(!e.source_view.empty() && e.source_view!=u.source_view) fail(e.id,"source view differs from comparison unit");
        if(m.binding==SymbolBinding::Local && m.scope!=u.translation_unit) fail(e.id,"local member belongs to another TU");
        if(e.enabled && !names.emplace(e.unit_id,m.name).second) fail(e.id,"ambiguous linkage name in comparison unit");
    }
    std::set<std::tuple<std::string,std::string,FoldSourceContext,std::string>> choices;
    for(const auto& c:p.fold_choices) {
        task_checkpoint(control);
        const auto& r=find(p.references,c.reference_id); (void)find(p.comparison_units,c.unit_id);
        const auto& target=find(p.fold_members,c.target_member_id);
        const auto& target_group=find(p.fold_groups,target.group_id);
        auto original_anchor=project_symbol_rva(p,r.target_id);
        if(!original_anchor) fail(c.id,"original anchor is unknown");
        auto original_destination=std::int64_t(original_anchor->value)+r.addend;
        const auto inside=[&](std::int64_t address) { return address>=target_group.start.value && address<std::int64_t(target_group.start.value)+static_cast<std::int64_t>(target_group.size); };
        if(!inside(original_anchor->value) && !inside(original_destination))
            fail(c.id,"selected logical target does not describe the original destination");
        if(r.state!=ReferenceState::Accepted) fail(c.id,"logical choice needs an accepted mapped reference");
        (void)context(c.context);
        if(c.context==FoldSourceContext::Canonical) { if(!c.source_id.empty()) fail(c.id,"A mapping choice cannot have a member or emission context"); }
        else {
            StableId member;
            if(c.context==FoldSourceContext::Member) member=c.source_id;
            else { const auto& e=find(p.fold_emissions,c.source_id); if(e.unit_id!=c.unit_id) fail(c.id,"source emission is in another unit"); member=e.member_id; }
            const auto& g=find(p.fold_groups,find(p.fold_members,member).group_id);
            if(r.source.value<g.start.value || std::uint64_t(r.source.value)+4>std::uint64_t(g.start.value)+g.size) fail(c.id,"source context does not contain original field");
        }
        if(!choices.emplace(c.reference_id,c.unit_id,c.context,c.source_id).second) fail(c.id,"contradictory choices at the same scope");
        proof(c.id,c.evidence_id,true);
    }
}
} // namespace detail

StableId fold_record_id(const Project& p,std::string_view family,std::string_view key) {
    auto h=sha256(std::string(stored_format::fold_id_seed)+std::to_string(p.image.sha256.size())+":"+p.image.sha256
        +std::to_string(family.size())+":"+std::string(family)+std::to_string(key.size())+":"+std::string(key));
    return h.substr(0,8)+"-"+h.substr(8,4)+"-"+h.substr(12,4)+"-"+h.substr(16,4)+"-"+h.substr(20,12);
}
namespace {
template<class P> std::string dependency_digest(const P& p,std::string_view id,const NativeTaskControl* control=nullptr) {
    const auto& g=find(p.fold_groups,id);
    std::vector<Row> facts; std::size_t fact_bytes=0;
    constexpr std::size_t fact_budget=128*1024*1024;
    auto append=[&](Row row) {
        std::size_t bytes=2*sizeof(Row);
        for(const auto& cell:row) {
            if(cell.size()>fact_budget/2 || 2*(sizeof(std::string)+cell.size()+1)>fact_budget-bytes)
                throw ExportLimitError("Fold dependency memory admission exhausted");
            bytes+=2*(sizeof(std::string)+cell.size()+1);
        }
        if(bytes>fact_budget-fact_bytes)throw ExportLimitError("Fold dependency memory admission exhausted");
        fact_bytes+=bytes;facts.push_back(std::move(row));
    };
    append({"fold-proof-v1",p.image.id,p.image.sha256,std::to_string(p.image.image_base),std::to_string(p.image.image_size)});
    if(p.required_features.contains("post-link-patches"))
        append({"fold-compiler-byte-basis-v1",detail::compiler_proof_declaration_digest(p,control)});
    std::set<std::string_view> members,emissions,units;
    std::set<std::string> proofs{g.evidence_id},provenance{g.provenance};
    for(const auto& m:p.fold_members) if(m.group_id==id) { members.insert(m.id); proofs.insert(m.evidence_id); provenance.insert(m.provenance); }
    for(const auto& e:p.fold_emissions) if(members.contains(e.member_id)) { emissions.insert(e.id); units.insert(e.unit_id); provenance.insert(e.provenance); }
    for(const auto& c:p.fold_choices) if(members.contains(c.target_member_id) || members.contains(c.source_id) || emissions.contains(c.source_id)) units.insert(c.unit_id);
    append({g.id,g.body_symbol_id,g.contribution_id,std::to_string(g.start.value),std::to_string(g.size),g.evidence_id,g.provenance,""});
    for(const auto& m:p.fold_members)if(members.contains(m.id))
        append({m.id,m.group_id,m.declaration_key,m.name,m.scope,binding(m.binding),std::to_string(m.size),name_status(m.name_evidence),m.declaration==DeclarationStatus::Verified?"reviewed":declaration(m.declaration),m.evidence_id,m.provenance});
    for(const auto& e:p.fold_emissions)if(emissions.contains(e.id))
        append({e.id,e.member_id,e.unit_id,e.source_view,e.enabled?"true":"false",e.required?"true":"false",e.provenance});
    for(const auto& u:p.comparison_units)if(units.contains(u.id)) {
        append({u.id,u.module_id,u.name,u.object_path,u.translation_unit,u.source_view,u.provenance});provenance.insert(u.provenance);
    }
    std::map<std::string_view,const OpaqueType*> type_index;
    for(const auto& t:p.types) type_index.emplace(t.id,&t);
    std::map<std::string_view,const ProjectSymbol*> symbol_index;
    std::map<std::string_view,const Contribution*> allocation_index;
    for(const auto& s:p.symbols) symbol_index.emplace(s.id,&s);
    for(const auto& c:p.contributions) allocation_index.emplace(c.id,&c);
    const auto target_address=[&](std::string_view target)->std::optional<Rva> {
        if(target.starts_with("anchor:")) {
            auto i=allocation_index.find(target.substr(7));return i==allocation_index.end()?std::nullopt:std::optional<Rva>{i->second->rva};
        }
        auto i=symbol_index.find(target);return i==symbol_index.end()?std::nullopt:i->second->rva;
    };
    const auto& body=find(p.symbols,g.body_symbol_id); const auto& allocation=find(p.contributions,g.contribution_id);
    std::set<std::string_view> seen_symbols,seen_types;
    auto symbol=[&](const ProjectSymbol& s) {
        if(!seen_symbols.insert(s.id).second)return;
        append({"symbol",s.id,s.name,s.contribution_id,s.rva?std::to_string(s.rva->value):"",binding(s.binding),s.kind==SymbolKind::Function?"function":"data",s.size?std::to_string(*s.size):"",s.type_id,s.provenance});
        if (s.absolute_value) append({"absolute-symbol-v1",s.id,std::to_string(*s.absolute_value)});
        if (s.lead) append({"symbol-lead-v1",s.id,std::to_string(s.lead)});
        provenance.insert(s.provenance);
        if(!s.type_id.empty() && seen_types.insert(s.type_id).second) {
            const auto& t=*type_index.at(s.type_id);
            append({"type",t.id,"opaque",t.name,t.size?std::to_string(*t.size):"",
                t.alignment?std::to_string(*t.alignment):"",t.bundle.empty()?"types/opaque.toml":t.bundle});
        }
    };
    symbol(body);
    for(const auto& s:p.symbols) if(s.rva && s.extent_start().value<std::uint64_t(g.start.value)+g.size
        && (s.rva->value>=g.start.value || (s.size && *s.size>g.start.value-s.rva->value))) symbol(s);
    append({"allocation",allocation.id,allocation.module_id,allocation.section_id,std::to_string(allocation.rva.value),std::to_string(allocation.size),allocation.alignment?std::to_string(*allocation.alignment):"",allocation.comdat?"true":"false",allocation.provenance});
    provenance.insert(allocation.provenance);
    for(const auto& c:p.contributions) if(c.id!=allocation.id
        && c.rva.value<std::uint64_t(allocation.rva.value)+allocation.size
        && allocation.rva.value<std::uint64_t(c.rva.value)+c.size) {
        append({"allocation",c.id,c.module_id,c.section_id,std::to_string(c.rva.value),std::to_string(c.size),
            c.alignment?std::to_string(*c.alignment):"",c.comdat?"true":"false",c.provenance});
        provenance.insert(c.provenance);
    }
    for(const auto& r:p.references) {
        auto target=target_address(r.target_id);
        const auto destination=target?std::optional<std::int64_t>{std::int64_t(target->value)+r.addend}:std::nullopt;
        if((destination && *destination>=g.start.value && *destination<std::int64_t(g.start.value)+static_cast<std::int64_t>(g.size)) || (r.source.value>=g.start.value && r.source.value<std::uint64_t(g.start.value)+g.size) || (target && target->value>=g.start.value && target->value<std::uint64_t(g.start.value)+g.size)) {
            if (r.observed_absolute_value) append({"absolute-observation-v1",r.id,std::to_string(*r.observed_absolute_value)});
            append({"reference",r.id,r.contribution_id,std::to_string(r.source.value),r.kind==RelocationKind::Dir32?"dir32":"rel32",r.target_id,std::to_string(r.addend),r.observed_target?std::to_string(r.observed_target->value):"",std::to_string(static_cast<int>(r.state)),r.provenance});
            provenance.insert(r.provenance);
            if(!r.target_id.empty() && !r.target_id.starts_with("anchor:")) symbol(*symbol_index.at(r.target_id));
        }
    }
    for(const auto& c:p.fold_choices) if(members.contains(c.target_member_id) || members.contains(c.source_id) || emissions.contains(c.source_id)) {
        append({c.id,c.reference_id,c.unit_id,context(c.context),c.source_id,c.target_member_id,c.evidence_id,c.provenance});
        proofs.insert(c.evidence_id); provenance.insert(c.provenance);
        const auto& m=find(p.fold_members,c.target_member_id); const auto& t=find(p.fold_groups,m.group_id);
        append({"logical-target",m.id,m.group_id,m.name,binding(m.binding),m.scope,std::to_string(m.size),std::to_string(t.start.value),std::to_string(t.size)});
    }
    for(const auto& table:p.extra_tables) if(table.path.starts_with("evidence/")) for(const auto& r:table.rows) if(proofs.contains(r[0])) {
        append(r); provenance.insert(r[3]+":"+r[4]);
    }
    std::set<std::string> sources;
    for(const auto& v:provenance) if(auto colon=v.rfind(':');colon!=v.npos) sources.insert(v.substr(0,colon));
    for(const auto& table:p.extra_tables) if(table.path=="sources.csv") for(const auto& r:table.rows) if(sources.contains(r[0])) append(r);
    std::ranges::sort(facts); facts.erase(std::unique(facts.begin(),facts.end()),facts.end());
    // CSV framing preserves fields, ordering and boundaries without ambiguous concatenation.
    detail::Sha256 framed;
    for(const auto& row:facts) {
        detail::task_checkpoint(control);framed.update(std::to_string(row.size())+";");
        for(const auto& cell:row) { framed.update(std::to_string(cell.size())+":");framed.update(cell); }
    }
    return framed.finish();
}
}
std::string fold_dependency_digest(const Project& p,std::string_view id) {
    return dependency_digest(p,id);
}
std::string fold_dependency_digest(const ProjectReadView& model,std::string_view id,const NativeTaskControl* control) {
    detail::task_checkpoint(control);
    if(!model.structurally_validated()) fail(id,"dependency digest requires a validated mapping");
    auto result=dependency_digest(detail::ProjectReadFields(model),id,control);
    detail::task_checkpoint(control);
    return result;
}
namespace {
template<class P,class SpanDiagnostics> FoldVerification preview_verification(const P& p,const PeImage& image,
    std::string_view id,const NativeTaskControl* control,SpanDiagnostics span) {
    detail::task_checkpoint(control);
    if(image.sha256()!=p.image.sha256 || image.image_base()!=p.image.image_base || image.image_size()!=p.image.image_size) fail(id,"image mismatch");
    const auto g=find(p.fold_groups,id);
    FoldVerification v; v.group_id=g.id;
    const std::string module_id(detail::fold_diagnostic_id(find(p.contributions,g.contribution_id).module_id));
    auto error=[&](std::string_view code,std::string_view entity,std::string_view message) {
        if(v.diagnostics.size()<detail::fold_diagnostic_limit-1)
            v.diagnostics.push_back({Severity::Error,std::string(code),std::string(detail::fold_diagnostic_id(entity)),module_id,std::string(message)});
        else if(v.diagnostics.size()<detail::fold_diagnostic_limit)
            v.diagnostics.push_back({Severity::Error,"fold-diagnostic-limit",std::string(detail::fold_diagnostic_id(g.id)),module_id,"Reached the diagnostic limit before verification finished"});
    };
    const auto reviewed_evidence = [&](std::string_view evidence, bool group) {
        for (const auto& table : p.extra_tables) if (table.path.starts_with("evidence/"))
            for (const auto& row : table.rows) if (row[0] == evidence)
                return !row[5].empty() && (row[1] == "fold-correspondence" || (group && row[1] == "fold-extent"));
        return false;
    };
    const auto& allocation=find(p.contributions,g.contribution_id);
    for(const auto& other:p.contributions) if(other.id!=allocation.id
        && other.rva.value<std::uint64_t(allocation.rva.value)+allocation.size
        && allocation.rva.value<std::uint64_t(other.rva.value)+other.size)
        error("fold-allocation-overlap",other.id,"Canonical source allocation overlaps another physical allocation");
    for(const auto& symbol:p.symbols) if(symbol.id!=g.body_symbol_id && symbol.rva
        && symbol.extent_start().value<std::uint64_t(g.start.value)+g.size
        && (symbol.rva->value>=g.start.value || (symbol.size && *symbol.size>g.start.value-symbol.rva->value)))
        error("fold-symbol-dependency",symbol.id,"Another symbol intersects the copied body or its boundary");
    if (!reviewed_evidence(g.evidence_id, true))
        error("fold-review-required", g.id, "Group evidence must explicitly record a reviewed extent or correspondence");
    if(!g.size || g.size>64*1024) error("fold-extent",g.id,"Established contiguous extent must be positive and at most 64 KiB");
    std::size_t reviewed=0;
    for(const auto& m:p.fold_members) if(m.group_id==id && m.declaration!=DeclarationStatus::Provisional) {
        ++reviewed;
        if (!reviewed_evidence(m.evidence_id, false)) error("fold-correspondence",m.id,"Name/alias/weak-resolution evidence alone does not verify a declaration");
        if(m.size!=g.size || !m.size) error("fold-member-extent",m.id,"Member extent must independently establish the complete group body");
        if(m.name_evidence==NameEvidence::Unknown) error("fold-linkage-unknown",m.id,"Compiler linkage has not been established");
    }
    if(!reviewed) error("fold-correspondence",g.id,"No explicitly reviewed logical declaration");
    const auto& s=find(p.symbols,g.body_symbol_id);
    if(!s.size || *s.size!=g.size) error("fold-body-extent",s.id,"Canonical function extent must agree with the reviewed fold span");
    if(v.diagnostics.size()>=detail::fold_diagnostic_limit)return v;
    v.dependency_digest=dependency_digest(p,id,control);
    // Finish metadata reads before span progress callbacks. The span owns its
    // bytes, field identities and geometry, so observers cannot replace inputs.
    if(g.size && g.size<=64*1024) {
        auto diagnostics=span(g);
        for(auto& diagnostic:diagnostics) {
            if(v.diagnostics.size()>=detail::fold_diagnostic_limit-1) {
                error("fold-diagnostic-limit",g.id,"Reached the diagnostic limit before verification finished");break;
            }
            v.diagnostics.push_back(std::move(diagnostic));
        }
    }
    v.valid=v.diagnostics.empty(); detail::task_checkpoint(control); return v;
}
}
namespace {
template<class H> void check_fold_source(const H& header,const PeImage& image,const std::shared_ptr<const PostLinkPatchSet>& compiler)
{
    if(bool(compiler)!=header.required_features.contains("post-link-patches") || (compiler && compiler->image_sha256()!=image.sha256()))
        fail("byte basis","The recorded compiler bytes are from a different mapping or image");
}
}
FoldVerification detail::preview_fold_with_bytes(const Project& p,const PeImage& image,std::string_view id,
    const std::shared_ptr<const PostLinkPatchSet>& supplied,const NativeTaskControl* requested)
{
    NativeTaskControl task; if(requested)task=*requested;
    const auto* control=requested?&task:nullptr; const auto compiler=supplied;
    check_fold_source(p,image,compiler);
    auto result=preview_verification(p,image,id,control,[&](const FoldGroup& group) {
        return detail::fold_span_with_bytes(p,image,group,compiler,control);
    });
    if(compiler)result.compiler_patch_set_sha256=compiler->sha256();
    return result;
}
FoldVerification detail::preview_fold_with_bytes(const ProjectReadView& supplied,const PeImage& image,std::string_view id,
    const std::shared_ptr<const PostLinkPatchSet>& bytes,const NativeTaskControl* requested)
{
    const auto model=supplied; const auto compiler=bytes;
    if(!model.structurally_validated())fail(id,"verification requires a validated mapping");
    NativeTaskControl task; if(requested)task=*requested;
    const auto* control=requested?&task:nullptr;
    check_fold_source(detail::ProjectReadFields(model),image,compiler);
    auto result=preview_verification(detail::ProjectReadFields(model),image,id,control,[&](const FoldGroup& group) {
        return detail::fold_span_with_bytes(model,image,group,compiler,control);
    });
    if(compiler)result.compiler_patch_set_sha256=compiler->sha256();
    return result;
}
FoldVerification preview_fold_verification(const Project& p,const PeImage& image,std::string_view id,const NativeTaskControl* control) {
    detail::task_checkpoint(control); validate_structure(p);
    return detail::preview_fold_with_bytes(p,image,id,detail::capture_compiler_proof_bytes(p,image,control),control);
}
FoldVerification preview_fold_verification(const ProjectReadView& supplied,const PeImage& image,std::string_view id,const NativeTaskControl* control) {
    const auto model=supplied; detail::task_checkpoint(control);
    if(!model.structurally_validated()) fail(id,"verification requires a validated mapping");
    return detail::preview_fold_with_bytes(model,image,id,detail::capture_compiler_proof_bytes(model,image,control),control);
}
void verify_fold(Project& p,const PeImage& image,std::string_view requested_id,std::string_view expected,const NativeTaskControl* requested) {
    if(requested_id.size()>4096 || expected.size()!=64)fail("verification","stale verification dependency digest");
    const std::string id(requested_id), expected_digest(expected);
    NativeTaskControl task; if(requested)task=*requested;
    const auto* control=requested?&task:nullptr;
    auto v=preview_fold_verification(p,image,id,control);
    detail::task_progress(control,"fold-adoption-check",0,1);
    if(control && control->progress)validate_structure(p);
    if(v.dependency_digest!=expected_digest || dependency_digest(p,id,control)!=v.dependency_digest)
        fail(id,"stale verification dependency digest");
    if(!v.valid) fail(v.diagnostics.front().entity_id,v.diagnostics.front().code+": "+v.diagnostics.front().message);
    detail::task_checkpoint(control);
    auto& g=*std::ranges::find(p.fold_groups,id,&FoldGroup::id);
    g.verification_digest=v.dependency_digest;
    for(auto& m:p.fold_members) if(m.group_id==id && m.declaration==DeclarationStatus::Reviewed) m.declaration=DeclarationStatus::Verified;
}
void invalidate_fold_verification(Project& p) {
    for(auto& g:p.fold_groups) if(!g.verification_digest.empty()) {
        const bool revoked=std::ranges::any_of(p.fold_members,[&](const auto& m) {
            return m.group_id==g.id && m.declaration!=DeclarationStatus::Verified;
        });
        if(revoked || g.verification_digest!=fold_dependency_digest(p,g.id)) g.verification_digest.clear();
    }
}
} // namespace diffzilla
