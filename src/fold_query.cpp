#include "diffzilla/query.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <type_traits>

namespace diffzilla {
namespace {
bool text_match(std::string_view value,std::string_view text) {
    return std::search(value.begin(),value.end(),text.begin(),text.end(),[](char a,char b) {
        const auto lower=[](char c){return c>='A' && c<='Z'?char(c-'A'+'a'):c;};
        return lower(a)==lower(b);
    })!=value.end() || text.empty();
}
[[noreturn]] void bad(std::string message) { throw QueryError(QueryErrorCode::InvalidQuery,std::move(message)); }
template<class T> const T& record(const std::vector<T>& rows,std::string_view id) {
    auto r=std::ranges::find(rows,id,&T::id);
    if(r==rows.end()) throw QueryError(QueryErrorCode::NotFound,"Fold dependency not found: "+std::string(id));
    return *r;
}
}
CatalogPage<FoldRecord> query_fold_records(const Project& p,std::string_view family,const FoldQuery& q,PageRequest page) {
    if(!page.limit || page.limit>catalog_page_limit) bad("Fold page limit must be between 1 and 256");
    for(const auto* value:{&q.id,&q.group,&q.member,&q.unit,&q.reference,&q.text,&q.status}) validate_metadata_text(*value);
    if(!q.group.empty()) (void)record(p.fold_groups,q.group);
    if(!q.member.empty()) (void)record(p.fold_members,q.member);
    if(!q.unit.empty()) (void)record(p.comparison_units,q.unit);
    if(!q.reference.empty()) (void)record(p.references,q.reference);
    static const std::set<std::string_view> statuses{
        "verified","unverified","stale","provisional","reviewed","enabled","disabled","required","optional","canonical","member","emission"};
    if(!q.status.empty() && !statuses.contains(q.status)) bad("Unknown fold status");
    std::map<std::string_view,const FoldMember*> members;
    std::map<std::string_view,const FoldEmission*> emissions;
    std::map<std::string_view,const ProjectSymbol*> symbols;
    for(const auto& m:p.fold_members) members.emplace(m.id,&m);
    for(const auto& e:p.fold_emissions) emissions.emplace(e.id,&e);
    for(const auto& s:p.symbols) symbols.emplace(s.id,&s);
    std::set<std::string_view> unit_members,reference_groups;
    if(!q.unit.empty()) for(const auto& e:p.fold_emissions) if(e.unit_id==q.unit) unit_members.insert(e.member_id);
    if(!q.reference.empty()) {
        const auto& r=record(p.references,q.reference);
        auto anchor=r.target_id.empty()?std::optional<Rva>{}:project_symbol_rva(p,r.target_id);
        const auto destination=anchor?std::optional<std::int64_t>{std::int64_t(anchor->value)+r.addend}:std::nullopt;
        for(const auto& g:p.fold_groups) {
            const auto contains=[&](std::int64_t at){return at>=g.start.value && at<std::int64_t(g.start.value)+static_cast<std::int64_t>(g.size);};
            if(contains(r.source.value) || (destination && contains(*destination))) reference_groups.insert(g.id);
        }
    }
    const auto group_matches=[&](std::string_view id) {
        return (q.group.empty() || id==q.group)
            && (q.member.empty() || members.at(q.member)->group_id==id)
            && (q.reference.empty() || reference_groups.contains(id));
    };
    const auto identity_matches=[&](std::string_view id) {
        return (q.member.empty() || id==q.member) && group_matches(members.at(id)->group_id);
    };
    const auto member_matches=[&](std::string_view id) {
        return identity_matches(id) && (q.unit.empty() || unit_members.contains(id));
    };
    CatalogPage<FoldRecord> result;result.offset=page.offset;
    const auto collect=[&]<class T>(const std::vector<T>& rows,auto predicate) {
        std::vector<const T*> ordered;ordered.reserve(rows.size());
        for(const auto& r:rows) ordered.push_back(&r);
        std::ranges::sort(ordered,{},[](const auto* r){return r->id;});
        for(const auto* r:ordered) if((q.id.empty() || r->id==q.id) && predicate(*r)) {
            if(result.total>=page.offset && result.entries.size()<page.limit) result.entries.emplace_back(*r);
            ++result.total;
        }
    };
    if(family=="fold-group") collect(p.fold_groups,[&](const auto& g) {
        if(!group_matches(g.id)) return false;
        if(!q.unit.empty() && std::ranges::none_of(p.fold_members,[&](const auto& m){return m.group_id==g.id && unit_members.contains(m.id);})) return false;
        if(!q.status.empty()) {
            const auto status=g.verification_digest.empty()?"unverified":fold_dependency_digest(p,g.id)==g.verification_digest?"verified":"stale";
            if(q.status!=status) return false;
        }
        return text_match(g.id,q.text) || text_match(symbols.at(g.body_symbol_id)->name,q.text)
            || text_match(g.body_symbol_id,q.text) || text_match(g.provenance,q.text);
    });
    else if(family=="fold-member") collect(p.fold_members,[&](const auto& m) {
        const auto status=m.declaration==DeclarationStatus::Verified?"verified":m.declaration==DeclarationStatus::Reviewed?"reviewed":"provisional";
        return member_matches(m.id) && (q.status.empty() || q.status==status)
            && (text_match(m.id,q.text) || text_match(m.name,q.text) || text_match(m.declaration_key,q.text)
                || text_match(m.scope,q.text) || text_match(m.provenance,q.text));
    });
    else if(family=="comparison-unit") collect(p.comparison_units,[&](const auto& u) {
        if(!q.unit.empty() && u.id!=q.unit) return false;
        if(!q.status.empty()) return false;
        if((!q.group.empty() || !q.member.empty() || !q.reference.empty())
            && std::ranges::none_of(p.fold_emissions,[&](const auto& e){return e.unit_id==u.id && member_matches(e.member_id);})) return false;
        return text_match(u.id,q.text) || text_match(u.name,q.text) || text_match(u.object_path,q.text)
            || text_match(u.translation_unit,q.text) || text_match(u.source_view,q.text);
    });
    else if(family=="fold-emission") collect(p.fold_emissions,[&](const auto& e) {
        if(!member_matches(e.member_id) || (!q.unit.empty() && e.unit_id!=q.unit)) return false;
        if(!q.status.empty() && !((q.status=="enabled" && e.enabled) || (q.status=="disabled" && !e.enabled)
            || (q.status=="required" && e.required) || (q.status=="optional" && !e.required))) return false;
        return text_match(e.id,q.text) || text_match(members.at(e.member_id)->name,q.text)
            || text_match(e.unit_id,q.text) || text_match(e.source_view,q.text);
    });
    else if(family=="fold-choice") collect(p.fold_choices,[&](const auto& c) {
        if(!q.reference.empty() && c.reference_id!=q.reference) return false;
        if(!q.unit.empty() && c.unit_id!=q.unit) return false;
        const auto source_member=c.context==FoldSourceContext::Member?c.source_id:
            c.context==FoldSourceContext::Emission?emissions.at(c.source_id)->member_id:StableId{};
        if((!q.group.empty() || !q.member.empty()) && !identity_matches(c.target_member_id)
            && (source_member.empty() || !identity_matches(source_member))) return false;
        const auto status=c.context==FoldSourceContext::Canonical?"canonical":c.context==FoldSourceContext::Member?"member":"emission";
        return (q.status.empty() || q.status==status) && (text_match(c.id,q.text) || text_match(c.reference_id,q.text)
            || text_match(members.at(c.target_member_id)->name,q.text) || text_match(c.source_id,q.text));
    });
    else bad("Unknown fold catalog");
    if(page.offset>result.total) bad("Fold page offset exceeds its total");
    if(page.offset+result.entries.size()<result.total) result.next_offset=page.offset+result.entries.size();
    return result;
}
} // namespace diffzilla
