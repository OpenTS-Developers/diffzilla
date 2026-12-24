#include "data_view.hpp"
#include "weak_compiler_bytes.hpp"
#include "export_context.hpp"
#include "export_bytes.hpp"
#include "fold_bytes.hpp"
#include "compiler_proof_bytes.hpp"
#include "reference_intent.hpp"
#include "replicated_export_projection.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/fold.hpp"
#include "diffzilla/project_read.hpp"
#include "portable_path.hpp"
#include "format_constants.hpp"
#include <algorithm>
#include <limits>
#include <numeric>
#include <map>
#include <set>
#include <span>
#include <tuple>
namespace diffzilla {
namespace {
[[noreturn]] void refusal(std::string_view entity,std::string_view code,std::string_view message) {
    if (code == "export-limit") throw ExportLimitError("fold export-limit: " + std::string(message));
    throw ValidationError("fold export '"+std::string(entity)+"': "+std::string(code)+": "+std::string(message));
}
template<class T> const T& lookup(const std::map<std::string_view,const T*>& index,std::string_view id) {
    auto i=index.find(id);if(i==index.end()) refusal(id,"fold-dependency","No mapping record has this ID");return *i->second;
}
template<class T> auto index(const std::vector<T>& values) {
    std::map<std::string_view,const T*> r;for(const auto& v:values) r.emplace(v.id,&v);return r;
}
std::uint64_t sum(std::uint64_t a,std::uint64_t b) {
    if(b>UINT64_MAX-a) refusal("budget","export-limit","Accounting overflow");return a+b;
}
std::uint64_t times(std::uint64_t a,std::uint64_t b) {
    if(b && a>UINT64_MAX/b) refusal("budget","export-limit","Accounting overflow");return a*b;
}
void admission(const ExportOptions& o,std::uint64_t object,std::uint64_t stage) {
    if(!o.object_bytes || o.object_bytes>ExportOptions::object_ceiling || !o.staging_bytes || o.staging_bytes>ExportOptions::staging_ceiling
        || !o.package_files || o.package_files>ExportOptions::package_file_ceiling)
        refusal("budget","export-limit","Export ceilings may only be lowered");
    if(object>o.object_bytes || stage>o.staging_bytes) refusal("budget","export-limit","Expanded object/staging exceeds its byte limit");
}
bool selected(const std::vector<StableId>& ids,std::string_view id) {
    return ids.empty() || std::ranges::find(ids,id)!=ids.end();
}
void selectors(const std::vector<StableId>& ids) {
    if(ids.size()>256) refusal("selection","export-limit","Choose at most 256 entries");
    std::set<StableId> seen;
    for(const auto& id:ids) if(id.empty() || !seen.insert(id).second) refusal(id,"export-selection","Empty or repeated selector");
}
ComparisonUnit implicit(const Module& m) { return {m.id,m.id,m.name,m.object_path,{},{},{}}; }
}
namespace {
template<class Units> bool owns_layout(const Units& units,const Module& module,const ComparisonUnit& unit) {
    const auto count=std::ranges::count(units,unit.module_id,&ComparisonUnit::module_id);
    if(count<=1) return true;
    const auto canonical=std::ranges::find_if(units,[&](const auto& u) {
        return u.module_id==unit.module_id && u.object_path==module.object_path;
    });
    if(canonical==units.end())
        refusal(unit.id,"fold-unit-layout","When the module lists several comparison objects, one must use the module's object path");
    return unit.object_path==module.object_path;
}
template<class Units,class ModuleLookup> ComparisonUnit resolve_unit(const Units& records,std::string_view value,ModuleLookup module) {
    for(const auto& u:records) if(u.id==value) return u;
    const ComparisonUnit* named=nullptr;
    for(const auto& u:records) if(u.name==value) {
        if(named) refusal(value,"export-selection","Ambiguous comparison-unit name; use its ID");named=&u;
    }
    if(named) return *named;
    const auto& m=module(value);
    const ComparisonUnit* unit=nullptr;
    for(const auto& u:records) if(u.module_id==m.id) {
        if(unit) refusal(value,"export-selection","Module has several TUs; select a comparison unit");
        unit=&u;
    }
    return unit?*unit:implicit(m);
}
}
bool comparison_unit_owns_layout(const Project& p,const ComparisonUnit& unit) {
    return owns_layout(p.comparison_units,resolve_module(p,unit.module_id),unit);
}
bool comparison_unit_owns_layout(const ProjectReadView& p,const ComparisonUnit& unit) {
    return owns_layout(p.comparison_units(),resolve_module(p,unit.module_id),unit);
}
ComparisonUnit resolve_comparison_unit(const Project& p,std::string_view value) {
    return resolve_unit(p.comparison_units,value,[&](std::string_view id)->const Module& {return resolve_module(p,id);});
}
ComparisonUnit resolve_comparison_unit(const ProjectReadView& p,std::string_view value) {
    if(!p.structurally_validated()) refusal(value,"export-selection","Verify the mapping before selecting a comparison object");
    return resolve_unit(p.comparison_units(),value,[&](std::string_view id)->const Module& {return resolve_module(p,id);});
}
namespace {
std::vector<ComparisonUnit> select_units(const Project& p,std::string_view module,const ExportOptions& o,bool validated) {
    selectors(o.comparison_units);selectors(o.emissions);
    admission(o,0,times(project_model_bytes(p),2));
    if(o.mode!=ExportMode::Physical && o.mode!=ExportMode::Unfolded) refusal("mode","export-selection","Unsupported export mode");
    if(!validated)validate_structure(p);
    const auto module_id=module.empty()?StableId{}:resolve_module(p,module).id;
    std::vector<ComparisonUnit> units;
    if(!o.comparison_units.empty()) {
        for(const auto& id:o.comparison_units) {
            ComparisonUnit u;
            if(o.mode==ExportMode::Physical) {
                const auto explicit_unit=std::ranges::find(p.comparison_units,id,&ComparisonUnit::id);
                if(explicit_unit!=p.comparison_units.end()) u=implicit(resolve_module(p,explicit_unit->module_id));
                else {
                    try { u=implicit(resolve_module(p,id)); }
                    catch(const ValidationError&) { u=implicit(resolve_module(p,resolve_comparison_unit(p,id).module_id)); }
                }
            } else u=resolve_comparison_unit(p,id);
            if(!module_id.empty() && u.module_id!=module_id) refusal(id,"export-selection","Unit belongs to another requested module");
            units.push_back(std::move(u));
        }
    } else for(const auto& m:p.modules) {
        if(!module_id.empty() && m.id!=module_id) continue;
        bool found=false;
        if(o.mode==ExportMode::Unfolded) for(const auto& u:p.comparison_units) if(u.module_id==m.id) {units.push_back(u);found=true;}
        if(!found) units.push_back(implicit(m));
    }
    std::ranges::sort(units,{},&ComparisonUnit::id);
    std::set<StableId> ids;std::set<std::string,detail::PortablePathLess> paths;
    for(const auto& u:units) if(!ids.insert(u.id).second || !paths.insert(u.object_path).second)
        refusal(u.id,"export-selection","Resolved unit or object path is duplicated");
    for(const auto& id:o.emissions) {
        auto e=std::ranges::find(p.fold_emissions,id,&FoldEmission::id);
        if(e==p.fold_emissions.end() || !e->enabled || !ids.contains(e->unit_id))
            refusal(id,"export-selection","Requested emission is disabled, absent, or outside the selected units");
    }
    if(o.mode==ExportMode::Physical && !o.emissions.empty()) refusal("emissions","export-selection","Physical mode has no derived emissions");
    return units;
}} // namespace
std::vector<ComparisonUnit> select_comparison_units(const Project& p,std::string_view module,const ExportOptions& o) {
    return select_units(p,module,o,false);
}
std::vector<ComparisonUnit> detail::select_snapshot_comparison_units(const ProjectSnapshot& snapshot,std::string_view module,
                                                                  const ExportOptions& o) {
    return select_units(snapshot.project(),module,o,true);
}

namespace detail {
namespace {
void validate_replicated_projection(const ReplicatedExportProjection& projection, ExportContext& c,
                                      const NativeTaskControl* control)
{
    const auto& p = projection.project();
    const auto& rules = projection.rules();
    if (rules.image_sha256 != p.image.sha256 || rules.definitions.size() > 65536 || rules.cuts.size() > 65536 || rules.aliases.size() > 65536)
        refusal(p.id, "replicated-projection", "Projection identity or record ceilings disagree");
    for (const auto& [id, rule] : rules.definitions) {
        task_checkpoint(control);
        const auto& from = lookup(c.symbols, id);
        const auto& home = lookup(c.symbols, rule.home_symbol);
        if (!from.rva || from.kind != SymbolKind::Data || !home.rva || home.kind != SymbolKind::Data
            || home.contribution_id != rule.home_owner || *home.rva != rule.home_start
            || !home.size || *home.size != rule.size || rule.name.empty() || rule.name.find('\0') != rule.name.npos)
            refusal(id, "replicated-definition", "Reviewed data definition geometry disagrees");
        c.replicated_names = sum(c.replicated_names, rule.name.size() + rule.home_symbol.size() + 128);
        c.replicated_charge = sum(c.replicated_charge, times(8, sizeof(rule) + id.size() + rule.group.size()
            + rule.home_symbol.size() + rule.home_owner.size() + rule.home_unit.size() + rule.name.size() + 128));
        const auto text = rule.name.size() + rule.home_symbol.size() + rule.home_owner.size() + 256;
        c.symbol_text = std::max(c.symbol_text.value_or(0), std::uint64_t(text));
    }
    std::map<std::string_view, const ReplicatedExportAlias*> alias_outputs;
    for (const auto& [id, rule] : rules.aliases) {
        task_checkpoint(control);
        const auto& original = lookup(c.symbols, id);
        const auto& home = lookup(c.symbols, rule.home_symbol);
        const auto home_rule = rules.definitions.find(rule.home_symbol);
        const auto& source = lookup(c.symbols, rule.source_symbol);
        const auto source_rule = rules.definitions.find(rule.source_symbol);
        const bool root = home_rule != rules.definitions.end() && rule.representative == rule.home_symbol
            && rule.output_symbol == rule.home_symbol && home_rule->second.name == rule.name
            && home_rule->second.home_start == rule.home_start && home_rule->second.size == rule.size;
        const auto selected = rules.aliases.find(rule.representative);
        if (id != rule.symbol || rules.definitions.contains(id)
            || (!root && (c.symbols.contains(rule.output_symbol) || selected == rules.aliases.end()
                || rule.output_symbol != "replicated-alias:" + selected->second.placement
                || selected->second.group != rule.group || selected->second.name != rule.name
                || selected->second.home_symbol != rule.home_symbol || selected->second.home_owner != rule.home_owner
                || selected->second.home_unit != rule.home_unit || selected->second.home_start != rule.home_start
                || selected->second.size != rule.size))
            || rule.name.empty()
            || rule.name.find('\0') != rule.name.npos || !rule.size
            || !original.rva || *original.rva != rule.original_start || !original.size || *original.size != rule.size
            || original.kind != SymbolKind::Data || !home.rva || !home.size || home.kind != SymbolKind::Data
            || home.contribution_id != rule.home_owner || home_rule == rules.definitions.end()
            || home_rule->second.group != rule.group || home_rule->second.home_unit != rule.home_unit
            || !source.rva || !source.size || source.kind != SymbolKind::Data
            || source.contribution_id != original.contribution_id || source_rule == rules.definitions.end()
            || source_rule->second.group != rule.group || source_rule->second.home_symbol != rule.home_symbol
            || original.rva->value < source.rva->value
            || std::uint64_t(original.rva->value) - source.rva->value > *source.size
            || rule.size > *source.size - (std::uint64_t(original.rva->value) - source.rva->value)
            || std::int64_t(original.rva->value) - source.rva->value != std::int64_t(rule.home_start.value) - home.rva->value
            || rule.home_start.value < home.rva->value
            || std::uint64_t(rule.home_start.value) - home.rva->value > *home.size
            || rule.size > *home.size - (std::uint64_t(rule.home_start.value) - home.rva->value))
            refusal(id, "replicated-alias", "Reviewed alias identity or home geometry disagrees");
        auto [output, added] = alias_outputs.emplace(rule.output_symbol, &rule);
        if (!added) {
            const auto& previous = *output->second;
            if (previous.group != rule.group || previous.name != rule.name
                || previous.home_symbol != rule.home_symbol || previous.home_owner != rule.home_owner
                || previous.home_unit != rule.home_unit || previous.home_start != rule.home_start
                || previous.size != rule.size || previous.representative != rule.representative)
                refusal(id, "replicated-alias-coalescing", "One emitted alias has conflicting reviewed identities");
        }
        c.replicated_names = sum(c.replicated_names, rule.name.size() + rule.output_symbol.size() + 256);
        c.replicated_charge = sum(c.replicated_charge, times(16, sizeof(rule) + id.size() + rule.group.size()
            + rule.copy.size() + rule.placement.size() + rule.source_symbol.size() + rule.output_symbol.size() + rule.home_symbol.size()
            + rule.home_owner.size() + rule.home_unit.size() + rule.name.size() + rule.representative.size() + 256));
        c.symbol_text = std::max(c.symbol_text.value_or(0), std::uint64_t(
            rule.name.size() + rule.output_symbol.size() + std::max(rule.symbol.size(),rule.representative.size()) + 256));
    }
    std::map<std::string_view, std::vector<const ReplicatedExportCut*>> cuts;
    for (const auto& cut : rules.cuts) {
        task_checkpoint(control);
        const auto& symbol = lookup(c.symbols, cut.symbol);
        const auto& owner = lookup(c.contributions, cut.owner);
        const auto redirect = rules.definitions.find(cut.symbol);
        if (!symbol.rva || *symbol.rva != cut.start || !symbol.size || *symbol.size != cut.size || !cut.size
            || symbol.contribution_id != owner.id || symbol.kind != SymbolKind::Data
            || owner.kind == SectionKind::Code || owner.comdat || owner.common
            || cut.start.value < owner.rva.value || std::uint64_t(cut.start.value) + cut.size > std::uint64_t(owner.rva.value) + owner.size
            || redirect == rules.definitions.end() || redirect->second.home_symbol == cut.symbol)
            refusal(cut.copy, "replicated-cut", "Omitted data allocation geometry disagrees");
        c.replicated_charge = sum(c.replicated_charge, times(8, sizeof(cut) + cut.group.size() + cut.copy.size()
            + cut.symbol.size() + cut.owner.size() + cut.unit.size() + 128));
        cuts[cut.owner].push_back(&cut);
    }
    for (auto& [owner, spans] : cuts) {
        (void)owner;
        std::ranges::sort(spans, {}, [](const auto* cut) { return cut->start.value; });
        std::uint64_t end = 0;
        for (const auto* cut : spans) {
            task_checkpoint(control);
            if (cut->start.value < end)
                refusal(cut->copy, "replicated-cut-overlap", "Two reviewed omissions overlap");
            end = std::uint64_t(cut->start.value) + cut->size;
        }
    }
    const auto first = [&](std::string_view owner, std::uint32_t start) -> const ReplicatedExportCut* {
        const auto at = cuts.find(owner);
        if (at == cuts.end()) return nullptr;
        const auto& spans = at->second;
        const auto cut = std::ranges::upper_bound(spans, std::uint64_t(start), {},
            [](const auto* row) { return std::uint64_t(row->start.value) + row->size; });
        return cut == spans.end() ? nullptr : *cut;
    };
    for (const auto& r : p.references) {
        task_checkpoint(control);
        const auto* cut = first(r.contribution_id, r.source.value);
        if (cut && cut->start.value < std::uint64_t(r.source.value) + 4
            && (r.source.value < cut->start.value || std::uint64_t(r.source.value) + 4 > std::uint64_t(cut->start.value) + cut->size))
            refusal(r.id, "replicated-crossing-field", "A mapped field crosses an omitted data boundary");
    }
    for (const auto& s : p.symbols) {
        task_checkpoint(control);
        if (!s.rva) continue;
        const auto* cut = first(s.contribution_id, s.extent_start().value);
        if (cut && cut->start.value < std::uint64_t(s.rva->value) + s.size.value_or(1) && cut->symbol != s.id) {
            const auto alias = rules.aliases.find(s.id);
            if (alias == rules.aliases.end() || alias->second.group != cut->group
                || alias->second.copy != cut->copy || !s.size || s.extent_start().value < cut->start.value
                || std::uint64_t(s.rva->value) + *s.size > std::uint64_t(cut->start.value) + cut->size)
                refusal(s.id, "replicated-symbol-overlap", "A separate definition overlaps omitted data");
        }
    }
    for(const auto& [id, reviewed]:rules.weak) {
        task_checkpoint(control);
        const auto d=c.weak_declarations.find(id);
        if(d==c.weak_declarations.end() || reviewed.declaration!=id ||
           d->second->fallback_kind!=WeakFallbackKind::Symbol || d->second->kind!=SymbolKind::Data ||
           d->second->fallback_id!=reviewed.fallback || d->second->name!=reviewed.name ||
           d->second->fallback_name!=reviewed.fallback_name || d->second->search!=reviewed.search ||
           d->second->unit_kind!=reviewed.unit_kind || d->second->unit_id!=reviewed.unit)
            refusal(id,"replicated-weak-contract","The reviewed weak declaration differs from the saved decision");
        StableId output;std::string_view name,group;Rva home;
        if(const auto a=rules.aliases.find(reviewed.fallback);a!=rules.aliases.end()) {
            output=a->second.output_symbol;name=a->second.name;home=a->second.home_start;group=a->second.group;
        } else {
            const auto definition=rules.definitions.find(reviewed.fallback);
            if(definition==rules.definitions.end()) refusal(id,"replicated-weak-fallback","No reviewed data definition");
            output=definition->second.home_symbol;name=definition->second.name;home=definition->second.home_start;group=definition->second.group;
        }
        if(output!=reviewed.output_symbol || name!=reviewed.fallback_name || home!=reviewed.home_start || group!=reviewed.group)
            refusal(id,"replicated-weak-fallback","Placed fallback differs from the reviewed contract");
        c.replicated_charge=sum(c.replicated_charge,times(16,sizeof(reviewed)+id.size()+reviewed.group.size()+
            reviewed.fallback.size()+reviewed.output_symbol.size()+reviewed.unit.size()+reviewed.name.size()+
            reviewed.fallback_name.size()+256));
    }
    for(const auto& [id,d]:c.weak_declarations) {
        task_checkpoint(control);
        if(d->fallback_kind==WeakFallbackKind::Symbol &&
           (rules.definitions.contains(d->fallback_id) || rules.aliases.contains(d->fallback_id)) &&
           !rules.weak.contains(id))
            refusal(id,"replicated-weak-unreviewed","Affected declaration has no reviewed data fallback");
    }
    if (c.replicated_charge > 192ull * 1024 * 1024)
        refusal(p.id, "export-limit", "The replicated projection indexes exceed their memory limit");
}

ExportContext make_export_context_impl(const Project& p,const NativeTaskControl* control,
    const ReplicatedExportProjection* projection,const PeImage* compiler_image=nullptr,
    std::uint64_t staging=512ull*1024*1024) {
    std::uint64_t input_charge = 0;
    if (compiler_image) {
        input_charge = sum(compiler_image->bytes().size(), project_model_bytes(p));
        input_charge =
            sum(input_charge, times(192, p.symbols.size() + p.contributions.size() + p.references.size() +
                                             p.fold_members.size() + p.fold_emissions.size() + p.fold_choices.size() +
                                             p.fold_groups.size() + p.comparison_units.size() + p.types.size()));
        if (input_charge >= staging)
            refusal(p.id, "export-limit", "Export context input admission exhausted");
    }
    ScopedDataViewAdmission metadata_admission(compiler_image ? staging - input_charge : 128u * 1024 * 1024);
    if(p.required_features.contains("post-link-patches")) {
        if(!compiler_image)refusal(p.id,"post-link-export-unavailable","Reading the compiler bytes requires the pinned image");
        const auto limits=export_mapping_limits(p,*compiler_image,staging,0,control);
        validate_structure_with_post_link_limits(p,control,limits);
    } else validate_structure(p,control);
    ExportContext c;
    c.replicated=projection;
    if(p.required_features.contains("grouped-section-names"))
        c.grouped=std::make_shared<const GroupedSectionNames>(grouped_section_names(p,{},control));
    if(p.required_features.contains("weak-externals")) {
        auto weak = compiler_image ? diffzilla::detail::weak_externals_for_context(p, *compiler_image, {},
            static_cast<std::size_t>(std::min<std::uint64_t>(staging-input_charge,128u*1024*1024)),control)
            : weak_externals(p,{},control);
        c.weak_decisions=std::make_shared<const WeakDecisionIndex>(std::move(weak),control);
        c.weak=std::shared_ptr<const WeakExternalModel>(c.weak_decisions,&c.weak_decisions->model());
        c.weak_charge = sum(c.weak_decisions->retained_bytes(),sum(times(c.weak->declarations.size(),512),
            times(c.weak->projections.size()+c.weak->ordinary_overrides.size(),320)));
        if(c.weak_charge>192*1024*1024) refusal(p.id,"export-limit","The weak export indexes exceed their memory limit");
        for(const auto& d:c.weak->declarations) {
            task_checkpoint(control);
            c.weak_units[{d.unit_kind,d.unit_id}].push_back(&d);
            c.weak_declarations.emplace(d.id,&d);
            if(d.unit_kind==WeakUnitKind::Unit) c.explicit_weak_modules.insert(d.module_id);
        }
        if (std::ranges::any_of(c.weak->declarations, [](const auto& declaration) {
                return diff::parse_real_literal_name(declaration.fallback_name).status == diff::RealNameStatus::Value;
            })) {
            c.weak_charge = sum(c.weak_charge, sum(256, times(8, p.references.size())));
            if (c.weak_charge > 192ull * 1024 * 1024 ||
                (compiler_image && c.weak_charge > staging - input_charge))
                refusal(p.id, "export-limit", "The weak literal index exceeds its memory limit");
            auto fields = std::make_shared<std::vector<std::uint32_t>>();
            fields->reserve(p.references.size());
            for (const auto& reference : p.references) {
                task_checkpoint(control);
                if (reference.state == ReferenceState::Accepted) fields->push_back(reference.source.value);
            }
            std::size_t comparisons = 0;
            std::ranges::sort(*fields, [&](auto left, auto right) {
                if (!(++comparisons % 1024)) task_checkpoint(control);
                return left < right;
            });
            c.weak_literal_fields = std::move(fields);
        }
        for(const auto& ordinary:c.weak->ordinary_overrides) {
            task_checkpoint(control);
            c.ordinary_override_ids.emplace(ordinary.id,&ordinary);
            if(ordinary.unit_kind==WeakUnitKind::Unit)c.explicit_weak_modules.insert(ordinary.module_id);
        }
        for(const auto& weak_projection:c.weak->projections) {
            task_checkpoint(control);
            c.weak_projection_ids.emplace(weak_projection.id,&weak_projection);
            const auto& d=*c.weak_declarations.at(weak_projection.declaration_id);
            c.weak_projections.emplace(ExportContext::WeakProjectionKey{d.unit_kind,d.unit_id,weak_projection.reference_id,
                weak_projection.context,weak_projection.source_id},&weak_projection);
        }
    }
    if(c.weak && std::ranges::any_of(p.references,[](const auto& r) {return !r.alias_id.empty();}))
        for(const auto& d:c.weak->declarations) if(d.link_visible) {
            task_checkpoint(control);
            auto [at,added]=c.alias_records.emplace(d.name,d.id);
            if(!added && d.id<at->second) at->second=d.id;
        }
    c.contributions=index(p.contributions);c.symbols=index(p.symbols);c.sections=index(p.sections);
    c.groups=index(p.fold_groups);c.members=index(p.fold_members);
    const auto longest=[](std::optional<std::uint64_t>& longest,std::uint64_t value) {longest=std::max(longest.value_or(0),value);};
    for(const auto& contribution:p.contributions) c.module_contributions[contribution.module_id].push_back(&contribution);
    for(const auto& s:p.symbols) {
        task_checkpoint(control);
        if(!s.contribution_id.empty()) c.module_symbols[c.contributions.at(s.contribution_id)->module_id].push_back(&s);
        else if(s.absolute_value && !s.absolute_module_id.empty()) c.module_absolutes[s.absolute_module_id].push_back(&s);
        longest(c.symbol_text,s.id.size()+s.name.size()+s.display_name.size()+s.type_id.size()+s.catalog_id.size()+s.provenance.size()+s.contribution_id.size());
    }
    for(const auto& r:p.references) {
        task_checkpoint(control);
        c.references.emplace(r.id,&r);
        longest(c.reference_text,r.id.size()+r.target_id.size()+r.contribution_id.size()+r.provenance.size());
        if(r.state!=ReferenceState::Accepted) continue;
        c.module_sources[c.contributions.at(r.contribution_id)->module_id].push_back(&r);
        if(r.target_id.starts_with("anchor:"))
            c.module_anchor_targets[c.contributions.at(std::string_view(r.target_id).substr(7))->module_id].push_back(&r);
    }
    for(const auto& m:p.fold_members) longest(c.member_text,m.id.size()+m.group_id.size()+m.name.size()+m.declaration_key.size()+m.provenance.size());
    for(const auto& choice:p.fold_choices) c.reference_choices[choice.reference_id].push_back(&choice);
    if(projection) validate_replicated_projection(*projection,c,control);
    if(p.required_features.contains("post-link-patches")) {
        if(!compiler_image)refusal(p.id,"post-link-export-unavailable","Reading the compiler bytes requires the pinned image");
        c.post_link=capture_export_bytes(p,*compiler_image,staging,sum(c.weak_charge,c.replicated_charge),control);
        c.post_link_project=&p;c.post_link_charge=c.post_link->retained_bytes();
    }
    if (compiler_image) {
        const auto held = sum(input_charge, sum(c.weak_charge, c.replicated_charge));
        if (held >= staging)
            refusal(p.id, "export-limit", "Data-view context admission exhausted");
        c.data_proofs = capture_ordinary_data_view_proofs(p, *compiler_image, c.post_link,
                                                          static_cast<std::size_t>(staging - held), control);
        c.data_proof_charge = ordinary_data_view_proof_bytes(c.data_proofs);
    }
    return c;
}
} // namespace
ExportContext make_export_context(const Project& p,const NativeTaskControl* control) {
    return make_export_context_impl(p,control,nullptr);
}
ExportContext make_export_context(const Project& p,const PeImage& image,const ExportOptions& options,const NativeTaskControl* control) {
    return make_export_context_impl(p,control,nullptr,&image,options.staging_bytes);
}
ExportContext make_replicated_export_context(const ReplicatedExportProjection& source,const PeImage& image,
    std::uint64_t staging,const NativeTaskControl* control) {
    return make_export_context_impl(source.project(),control,&source,&image,staging);
}
namespace { thread_local std::size_t name_clash_work=0; }
std::size_t export_name_clash_work() noexcept { return name_clash_work; }
ExportNameClashes export_name_clashes(const Project& p,const ExportContext& context,const ExportOptions& o,
    std::span<const ComparisonUnit> selected,const NativeTaskControl* control) {
    ExportNameClashes result;
    if(o.mode!=ExportMode::Unfolded || context.module_absolutes.empty() || p.fold_emissions.empty()) return result;
    const auto visit=[&] {task_checkpoint(control);++name_clash_work;};
    // The object with a module's layout is its only comparison object, or the one with the module's object path.
    std::map<std::string_view,std::string_view> paths;
    for(const auto& m:p.modules) {visit();if(context.module_absolutes.contains(m.id)) paths.emplace(m.id,m.object_path);}
    std::map<std::string_view,std::size_t> objects;
    for(const auto& u:p.comparison_units) {visit();if(paths.contains(u.module_id)) ++objects[u.module_id];}
    std::map<std::string_view,const ComparisonUnit*> units;
    struct Definition { const ProjectSymbol* symbol; const ComparisonUnit* unit; };
    std::map<std::string_view,Definition> absolutes;
    for(const auto& u:selected) {
        visit();units.emplace(u.id,&u);
        const auto path=paths.find(u.module_id);
        if(path==paths.end()) continue;
        const auto count=objects.find(u.module_id);
        if(count!=objects.end() && count->second>1 && u.object_path!=path->second) continue;
        for(const auto* s:context.module_absolutes.at(u.module_id)) {
            visit();if(s->binding!=SymbolBinding::Local) absolutes.try_emplace(s->name,Definition{s,&u});
        }
    }
    if(absolutes.empty()) return result;
    const std::set<std::string_view> chosen(o.emissions.begin(),o.emissions.end());
    for(const auto& e:p.fold_emissions) {
        visit();
        if(!e.enabled || (!chosen.empty() && !chosen.contains(e.id))) continue;
        const auto unit=units.find(e.unit_id);const auto member=context.members.find(e.member_id);
        if(unit==units.end() || member==context.members.end() || member->second->binding==SymbolBinding::Local) continue;
        const auto absolute=absolutes.find(member->second->name);
        if(absolute==absolutes.end()) continue;
        auto [defined,copied]=fold_name_clash(*absolute->second.symbol,e,unit->second->module_id);
        result[absolute->second.unit->id].push_back(std::move(defined));
        result[unit->second->id].push_back(std::move(copied));
    }
    return result;
}
std::map<std::string,std::string,std::less<>> export_alias_definitions(const Project& p,const ExportContext& context,
    const ExportOptions& o,std::span<const ComparisonUnit> selected_units,const NativeTaskControl* control) {
    std::map<std::string,std::string,std::less<>> result;
    if(context.alias_records.empty()) return result;
    std::map<std::string_view,const ComparisonUnit*> units, layouts;
    for(const auto& u:selected_units) {
        task_checkpoint(control);units.emplace(u.id,&u);
        if(o.mode==ExportMode::Physical || comparison_unit_owns_layout(p,u)) layouts.emplace(u.module_id,&u);
    }
    const auto define=[&](const std::string& name,std::string_view what,std::string_view id,const ComparisonUnit& unit) {
        result.try_emplace(name,std::string(what)+" "+std::string(id)+" in "+unit.object_path);
    };
    // A copied function's own symbol is not in the object of its module: the emissions define its names.
    std::vector<const FoldGroup*> copied;
    if(o.mode==ExportMode::Unfolded) for(const auto& e:p.fold_emissions) {
        task_checkpoint(control);
        if(!e.enabled || !selected(o.emissions,e.id)) continue;
        const auto& m=lookup(context.members,e.member_id);copied.push_back(&lookup(context.groups,m.group_id));
        const auto unit=units.find(e.unit_id);
        if(unit!=units.end() && m.binding!=SymbolBinding::Local && context.alias_records.contains(m.name))
            define(m.name,"folded member",m.id,*unit->second);
    }
    for(const auto& s:p.symbols) {
        task_checkpoint(control);
        if(s.binding==SymbolBinding::Local || !context.alias_records.contains(s.name)) continue;
        const auto owner=context.contributions.find(s.contribution_id);
        const std::string_view module=owner!=context.contributions.end()?std::string_view(owner->second->module_id)
            :s.absolute_value?std::string_view(s.absolute_module_id):std::string_view{};
        const auto unit=layouts.find(module);
        if(module.empty() || unit==layouts.end()) continue;
        if(s.rva && std::ranges::any_of(copied,[&](const auto* g) {
            return s.rva->value>=g->start.value && s.rva->value<std::uint64_t(g->start.value)+g->size;})) continue;
        define(s.name,"symbol",s.id,*unit->second);
    }
    return result;
}
void add_name_clashes(std::vector<Diagnostic>& diagnostics,const ExportNameClashes& clashes,std::string_view unit) {
    const auto own=clashes.find(unit);
    if(own==clashes.end()) return;
    diagnostics.insert(diagnostics.end(),own->second.begin(),own->second.end());
    sort_diagnostics(diagnostics);
}
PreparedModuleExport prepare_replicated_unit_export(const ReplicatedExportProjection& source,std::string_view unit,
    const PeImage& image,const ExportOptions& options,const NativeTaskControl* control,const ExportContext& context) {
    if(source.rules().image_sha256!=image.sha256() || source.rules().mode!=options.mode || context.replicated!=&source)
        refusal(unit,"replicated-projection","Object mode/original image/indexes differ from the reviewed source");
    return prepare_unit_export(source.project(),unit,image,options,control,context);
}
} // namespace detail
PreparedModuleExport prepare_unit_export(const Project& p,std::string_view unit_id,const PeImage& image,
                                         const ExportOptions& o,const NativeTaskControl* control) {
    NativeTaskControl task;
    if (control)
        task = *control;
    NativeTaskControl quiet;
    quiet.stop_token = task.stop_token;
    auto prepared =
        detail::prepare_unit_export(p, unit_id, image, o, &quiet, detail::make_export_context(p, image, o, &quiet));
    detail::task_progress(control ? &task : nullptr, "unit-export-owned", 1, 1);
    detail::task_checkpoint(control ? &task : nullptr);
    return prepared;
}
PreparedModuleExport detail::prepare_unit_export(const Project& p,std::string_view unit_id,const PeImage& image,
                                                 const ExportOptions& o,const NativeTaskControl* control,const ExportContext& context) {
    NativeTaskControl quiet;
    if (control)
        quiet.stop_token = control->stop_token;
    control = &quiet;
    static const std::vector<const ProjectSymbol*> no_symbols;
    static const std::vector<const ProjectReference*> no_references;
    const auto in=[](const auto& lists,const auto& key,const auto& none)->decltype(none) {
        auto i=lists.find(key);return i==lists.end()?none:i->second;
    };
    if(bool(context.post_link)!=p.required_features.contains("post-link-patches") ||
       (context.post_link && context.post_link_project!=&p))
        refusal(p.id,"post-link-export-context","Compiler-byte context belongs to another mapping");
    if(image.sha256()!=p.image.sha256 || image.image_base()!=p.image.image_base || image.image_size()!=p.image.image_size)
        refusal(p.id,"image-identity","Pinned image does not match the project");
    // Reserve owners and pointer indexes before materializing any image bytes.
    std::uint64_t charge=sum(image.bytes().size(),project_model_bytes(p));
    charge = sum(charge, sum(context.data_proof_charge,
                             sum(context.post_link_charge, sum(context.weak_charge, context.replicated_charge))));
    charge=sum(charge,times(192,p.symbols.size()+p.contributions.size()+p.references.size()+p.fold_members.size()+p.fold_emissions.size()+p.fold_choices.size()+p.fold_groups.size()+p.comparison_units.size()+p.types.size()));
    admission(o,0,charge);
    ScopedCompilerProofBytes compiler_scope(p, image, context.post_link);
    auto data_proofs = context.data_proofs;
    if (!data_proofs) {
        const auto base = charge - context.post_link_charge;
        if (base >= o.staging_bytes)
            refusal(p.id, "export-limit", "The data view exceeded its verification limit");
        data_proofs = capture_ordinary_data_view_proofs(p, image, context.post_link,
                                                        static_cast<std::size_t>(o.staging_bytes - base), control);
        charge = sum(charge, ordinary_data_view_proof_bytes(data_proofs));
        admission(o, 0, charge);
    }
    ScopedOrdinaryDataViewProofs data_scope(p, image, data_proofs);
    const auto data_views = ordinary_data_view_records(data_proofs, p, image);
    const auto& contributions=context.contributions;const auto& symbols=context.symbols;const auto& logical_sections=context.sections;
    const auto& groups=context.groups;const auto& members=context.members;
    ComparisonUnit unit;
    auto explicit_unit=std::ranges::find(p.comparison_units,unit_id,&ComparisonUnit::id);
    if(explicit_unit!=p.comparison_units.end()) unit=*explicit_unit;
    else unit=implicit(resolve_module(p,unit_id));
    if(context.explicit_weak_modules.contains(unit.module_id)
        && (o.mode==ExportMode::Physical || explicit_unit==p.comparison_units.end()))
        refusal(unit.id,"weak-unit-scope","Use the ID of the unfolded comparison object for its weak declarations");
    const ExportContext::WeakScope weak_scope{explicit_unit==p.comparison_units.end()?WeakUnitKind::Module:WeakUnitKind::Unit,unit.id};
    static const std::vector<const WeakExternalDeclaration*> no_weak;
    const auto& unit_weak=in(context.weak_units,weak_scope,no_weak);
    const auto weak_decision=[&](const ProjectReference& r,const FoldEmission* source) {
        return context.weak_decisions
            ?context.weak_decisions->select(weak_scope.first,weak_scope.second,r.id,source)
            :WeakReferenceDecision{};
    };
    const bool owns_layout=o.mode==ExportMode::Physical || comparison_unit_owns_layout(p,unit);
    std::vector<FunctionSwitchStorage> switch_storage;
    auto diagnostics=owns_layout?check_validated_project(p,unit.module_id,&image,control,&switch_storage,{},false,context.post_link,true):std::vector<Diagnostic>{};
    // A unit without its module's layout can still have an emission whose name clashes.
    if(context.name_clashes) add_name_clashes(diagnostics,*context.name_clashes,unit.id);
    else add_name_clashes(diagnostics,export_name_clashes(p,context,o,std::span<const ComparisonUnit>(&unit,1),control),unit.id);
    // Weak fallbacks can be unused or foreign: validate their dependency geometry
    // even when no canonical reference would have brought them into the closure.
    std::vector<std::string_view> weak_roots;
    for(const auto* d:unit_weak) {
        task_checkpoint(control);
        weak_roots.push_back(d->fallback_kind==WeakFallbackKind::Symbol?std::string_view(d->fallback_id)
            :std::string_view(lookup(context.groups,lookup(context.members,d->fallback_id).group_id).body_symbol_id));
    }
    if(!weak_roots.empty()) {
        auto dependencies=check_validated_project(p,unit.module_id,&image,control,nullptr,weak_roots,true,context.post_link);
        diagnostics.insert(diagnostics.end(),dependencies.begin(),dependencies.end());
        sort_diagnostics(diagnostics);
    }
    // A reviewed logical binding can give a local physical body its actual TU definition.
    std::erase_if(diagnostics,[&](const auto& d) {
        if(d.code!="external-local-symbol") return false;
        if(context.replicated) {
            const auto reference=context.references.find(d.entity_id);
            if(reference!=context.references.end()
                && (context.replicated->rules().definitions.contains(reference->second->target_id)
                    || context.replicated->rules().aliases.contains(reference->second->target_id))) return true;
        }
        auto projection=context.weak_projections.lower_bound({weak_scope.first,weak_scope.second,d.entity_id,FoldSourceContext::Canonical,{}});
        if(projection!=context.weak_projections.end() && std::get<0>(projection->first)==weak_scope.first
            && std::get<1>(projection->first)==weak_scope.second && std::get<2>(projection->first)==d.entity_id) return true;
        if(o.mode!=ExportMode::Unfolded) return false;
        return std::ranges::any_of(p.fold_choices,[&](const auto& c) {return c.unit_id==unit.id && c.reference_id==d.entity_id && c.context==FoldSourceContext::Canonical;});
    });
    // Report the authoritative ownership failure before speculative coverage hazards.
    for(const auto& d:diagnostics) if(d.severity==Severity::Error && d.code=="function-owned-switch-storage")
        refusal(d.entity_id,d.code,d.message);
    for(const auto& d:diagnostics) if(d.severity==Severity::Error) refusal(d.entity_id,d.code,d.message);
    // Check every selected declaration, including unused and foreign fallbacks.
    // Names identify compiler literal values only after their chosen bits agree.
    for (const auto* declaration : unit_weak) {
        task_checkpoint(control);
        if (diff::parse_real_literal_name(declaration->name).status != diff::RealNameStatus::Ordinary)
            refusal(declaration->id, "weak-value-primary", "Value-named weak primary requires value information from the link context");
        const auto literal = diff::parse_real_literal_name(declaration->fallback_name);
        if (literal.status == diff::RealNameStatus::Ordinary) continue;
        if (literal.status != diff::RealNameStatus::Value)
            refusal(declaration->id, "weak-literal-name", "Unsupported compiler literal name requires value review");
        if (declaration->kind != SymbolKind::Data || declaration->fallback_kind != WeakFallbackKind::Symbol)
            refusal(declaration->id, "weak-literal-storage", "Compiler literal fallback must be initialized data");
        const auto& fallback = lookup(symbols, declaration->fallback_id);
        if (fallback.size && *fallback.size < literal.width)
            refusal(declaration->id, "weak-literal-extent", "The compiler literal exceeds the confirmed symbol size");
        const auto start = declaration->fallback_rva;
        const auto end = std::uint64_t(start.value) + literal.width;
        if (!fallback.contribution_id.empty()) {
            const auto& owner = lookup(contributions, fallback.contribution_id);
            if (owner.kind == SectionKind::Bss)
                refusal(declaration->id, "weak-literal-storage", "Compiler literal fallback needs initialized storage");
            if (start.value < owner.rva.value || end > std::uint64_t(owner.rva.value) + owner.size)
                refusal(declaration->id, "weak-literal-extent", "Compiler literal exceeds its declared owner");
        }
        if (!image.file_offset(start, literal.width))
            refusal(declaration->id, "weak-literal-backing", "Compiler literal fallback lacks initialized backing");
        if (!std::ranges::equal(export_bytes(image, context.post_link, start, literal.width, control), literal.bytes()))
            refusal(declaration->id, "weak-literal-value", "Compiler literal fallback name differs from chosen stored bytes");
        if (!context.weak_literal_fields)
            refusal(declaration->id, "weak-literal-context", "The compiler literal has no recorded field index");
        const auto& fields = *context.weak_literal_fields;
        const auto first = std::ranges::lower_bound(fields, start.value > 3 ? start.value - 3 : 0);
        if (first != fields.end() && *first < end)
            refusal(declaration->id, "weak-literal-field", "Compiler literal fallback contains a symbolic field");
    }
    std::map<StableId,const FunctionSwitchStorage*> switch_owners, internal_switch_tables;
    for(const auto& storage:switch_storage) {
        detail::task_checkpoint(control);
        switch_owners.emplace(storage.function_id,&storage);
        for(const auto& table:storage.tables) internal_switch_tables.emplace(table.symbol_id,&storage);
        for(const auto& id:storage.internal_symbol_ids) internal_switch_tables.emplace(id,&storage);
    }
    const auto address=[&](std::string_view id)->std::optional<Rva> {
        if(id.starts_with("anchor:")) return lookup(contributions,id.substr(7)).rva;
        if(id.empty()) return {};return lookup(symbols,id).rva;
    };
    std::vector<const FoldEmission*> copies;
    std::map<std::string_view,std::vector<const FoldGroup*>> cuts;
    std::map<std::string_view,const FoldEmission*> defined_members;
    std::map<std::string_view,const FoldGroup*> active_groups;
    if(o.mode==ExportMode::Unfolded) for(const auto& e:p.fold_emissions) if(e.enabled) {
        const auto& m=lookup(members,e.member_id);const auto& g=lookup(groups,m.group_id);
        if(selected(o.emissions,e.id)) active_groups.emplace(g.id,&g);
        if(e.unit_id==unit.id && selected(o.emissions,e.id)) {
            copies.push_back(&e);defined_members.emplace(m.id,&e);

        }
    }
    if(owns_layout) for(const auto& [id,g]:active_groups) {
        (void)id;const auto& c=lookup(contributions,g->contribution_id);
        if(c.module_id==unit.module_id) cuts[c.id].push_back(g);
    }
    std::ranges::sort(copies,{},[](const auto* e){return e->id;});
    for(auto& [id,spans]:cuts) {
        (void)id;std::ranges::sort(spans,{},[](const auto* g){return g->start.value;});
        spans.erase(std::unique(spans.begin(),spans.end()),spans.end());
    }
    std::set<std::string_view> verified;
    auto verify_group=[&](const FoldGroup& g) {
        if(verified.contains(g.id)) return;
        if(g.verification_digest.empty() || g.verification_digest!=fold_dependency_digest(p,g.id))
            refusal(g.id,"fold-unverified-group","The source verification record is missing or out of date");
        auto v=detail::preview_fold_with_bytes(p,image,g.id,context.post_link,control);
        if(!v.valid) refusal(v.diagnostics[0].entity_id,v.diagnostics[0].code,v.diagnostics[0].message);
        verified.insert(g.id);
    };
    for(const auto* e:copies) {
        const auto& m=lookup(members,e->member_id);const auto& g=lookup(groups,m.group_id);
        if(m.declaration!=DeclarationStatus::Verified) refusal(m.id,"fold-unverified-member","Review the declaration before exporting");
        (void)g;
    }
    std::map<std::string_view,std::vector<std::pair<std::uint64_t,std::uint64_t>>> allocation_cuts;
    for(const auto& [owner,spans]:cuts) for(const auto* g:spans)
        allocation_cuts[owner].push_back({g->start.value,std::uint64_t(g->start.value)+g->size});
    std::set<std::string_view> replicated_removed_symbols;
    std::set<std::string_view> replicated_cut_owners;
    if(context.replicated) for(const auto& cut:context.replicated->rules().cuts) if(cut.unit==unit.id) {
        allocation_cuts[cut.owner].push_back({cut.start.value,std::uint64_t(cut.start.value)+cut.size});
        replicated_removed_symbols.insert(cut.symbol);
        replicated_cut_owners.insert(cut.owner);
    }
    if(context.replicated) for(const auto& [id,alias]:context.replicated->rules().aliases) {
        (void)alias;replicated_removed_symbols.insert(id);
    }
    for(auto& [owner,spans]:allocation_cuts) {
        (void)owner;std::ranges::sort(spans);
        std::uint64_t end=0;
        for(const auto& span:spans) {
            if(span.first<end) refusal(unit.id,"replicated-fold-overlap","Allocation omissions overlap");
            end=span.second;
        }
    }
    struct Slice {StableId id;const Contribution* owner;Rva start;std::uint64_t size;};
    std::vector<Slice> slices;
    static const std::vector<const Contribution*> no_contributions;
    if(owns_layout) for(const auto* owned:in(context.module_contributions,unit.module_id,no_contributions)) {
        const auto& c=*owned;
        detail::task_checkpoint(control);
        std::uint64_t at=c.rva.value,end=at+c.size;
        auto add=[&](std::uint64_t stop) {
            if(stop==at) return;
            auto id=at==c.rva.value && stop==end?c.id:"slice:"+c.id+":"+std::to_string(at)+":"+std::to_string(stop);
            slices.push_back({std::move(id),&c,Rva{static_cast<std::uint32_t>(at)},stop-at});
        };
        for(const auto& span:allocation_cuts[c.id]) {add(span.first);at=span.second;}
        add(end);
    }
    auto slice_at=[&](std::string_view contribution,std::uint32_t at,bool one_past=false)->const Slice* {
        for(const auto& s:slices) if(s.owner->id==contribution && at>=s.start.value
            && (at<std::uint64_t(s.start.value)+s.size || (one_past && at==std::uint64_t(s.start.value)+s.size))) return &s;
        return nullptr;
    };
    auto cut_at=[&](std::uint32_t at)->const FoldGroup* {
        for(const auto& [id,spans]:cuts) { (void)id;for(const auto* g:spans) if(at>=g->start.value && at<std::uint64_t(g->start.value)+g->size) return g; }
        return nullptr;
    };
    // Do not let a weak expression rewrite fields admitted by a closed storage proof.
    std::set<StableId> protected_fields, protected_symbols;
    std::uint64_t protected_charge=0;
    const auto protect=[&](const auto& storage) {
        for(const auto& function:storage) {
            std::uint64_t bytes=1024+function.evidence_id.size()+function.function_id.size()
                +function.contribution_id.size()+function.dependency_digest.size();
            const auto ids=[&](const auto& values) {
                for(const auto& id:values) {task_checkpoint(control);bytes=sum(bytes,128+id.size());}
            };
            ids(function.internal_symbol_ids);
            for(const auto& table:function.tables) {
                bytes=sum(bytes,128+table.symbol_id.size());ids(table.dispatch_ids);ids(table.entry_ids);
            }
            for(const auto& range:function.ranges) ids(range.reference_ids);
            protected_charge=sum(protected_charge,times(bytes,8));
            admission(o,0,sum(charge,protected_charge));
            protected_symbols.insert(function.internal_symbol_ids.begin(),function.internal_symbol_ids.end());
            for(const auto& table:function.tables) {
                protected_symbols.insert(table.symbol_id);
                protected_fields.insert(table.dispatch_ids.begin(),table.dispatch_ids.end());
                protected_fields.insert(table.entry_ids.begin(),table.entry_ids.end());
            }
            for(const auto& range:function.ranges)
                protected_fields.insert(range.reference_ids.begin(),range.reference_ids.end());
        }
    };
    if(!unit_weak.empty()) protect(switch_storage);
    std::set<std::string_view> checked_storage_modules;
    if(owns_layout) checked_storage_modules.insert(unit.module_id);
    for(const auto* d:unit_weak) if(d->fallback_kind==WeakFallbackKind::Symbol) {
        task_checkpoint(control);
        const auto& fallback=lookup(symbols,d->fallback_id);
        if(fallback.contribution_id.empty()) continue;
        const auto& owner=lookup(contributions,fallback.contribution_id);
        if(checked_storage_modules.insert(owner.module_id).second)
            protect(function_switch_storage(p,&image,owner.module_id,control));
    }
    if(!unit_weak.empty()) for(const auto& [key,projection]:context.weak_projections) {
        task_checkpoint(control);
        if(std::get<0>(key)!=weak_scope.first || std::get<1>(key)!=weak_scope.second) continue;
        const auto& r=lookup(context.references,projection->reference_id);
        const auto& owner=lookup(contributions,r.contribution_id);
        if(checked_storage_modules.insert(owner.module_id).second)
            protect(function_switch_storage(p,&image,owner.module_id,control));
    }
    charge=sum(charge,protected_charge);
    // Bytes, definitions, string tables, field records and origin windows are admitted together.
    std::uint64_t payload=0,nfields=0,nsymbols=copies.size(),names=0;
    std::set<std::string_view> physical_targets, used_aliases;
    for(const auto& s:slices) if(s.owner->kind!=SectionKind::Bss) payload=sum(payload,s.size);
    for(const auto* e:copies) payload=sum(payload,lookup(groups,lookup(members,e->member_id).group_id).size);
    const auto& module_symbols=in(context.module_symbols,unit.module_id,no_symbols);
    if(owns_layout) for(const auto* owned:module_symbols) {
        const auto& s=*owned;
        if(s.rva && cut_at(s.rva->value)) {
            if(s.id!=cut_at(s.rva->value)->body_symbol_id) refusal(s.id,"fold-symbol-dependency","Review how to export the additional symbol inside the copied body");
            continue;
        }
        ++nsymbols;names=sum(names,sum(s.name.size(),s.id.size()));
    }
    if(owns_layout) for(const auto* owned:in(context.module_absolutes,unit.module_id,no_symbols)) {
        ++nsymbols;names=sum(names,sum(owned->name.size(),owned->id.size()));
    }
    // Only a module's own sources can lie in its slices; emission copies may span any source.
    std::vector<const ProjectReference*> all_accepted;
    if(!copies.empty()) for(const auto& r:p.references) if(r.state==ReferenceState::Accepted) all_accepted.push_back(&r);
    const auto& accepted=copies.empty()?in(context.module_sources,unit.module_id,no_references):all_accepted;
    for(const auto* source:accepted) {
        const auto& r=*source;
        const auto before=nfields;
        if(slice_at(r.contribution_id,r.source.value)) {++nfields;physical_targets.insert(r.target_id);}
        for(const auto* e:copies) {
            const auto& g=lookup(groups,lookup(members,e->member_id).group_id);
            if(r.source.value>=g.start.value && r.source.value<std::uint64_t(g.start.value)+g.size) {++nfields;physical_targets.insert(r.target_id);}
        }
        if(!r.alias_id.empty() && nfields!=before) used_aliases.insert(r.alias_id);
    }
    nsymbols=sum(nsymbols,sum(physical_targets.size(),copies.size()));
    for(const auto& id:physical_targets) names=sum(names,id.starts_with("anchor:")?id.size()+24:lookup(symbols,id).name.size()+id.size());
    for(const auto* e:copies) names=sum(names,sum(lookup(members,e->member_id).name.size(),e->id.size()+32));
    nsymbols=sum(nsymbols,used_aliases.size());
    for(const auto& id:used_aliases) {
        const auto& d=lookup(context.weak_declarations,id);names=sum(names,sum(d.name.size(),d.id.size()+32));
    }
    // A single canonical anchor may route to many distinct external declarations.
    std::set<std::string_view> contextual_targets;
    if(o.mode==ExportMode::Unfolded) for(const auto& choice:p.fold_choices)
        if(choice.unit_id==unit.id) contextual_targets.insert(choice.target_member_id);
    nsymbols=sum(nsymbols,contextual_targets.size());
    for(const auto& id:contextual_targets) {
        const auto& member=lookup(members,id);
        names=sum(names,member.name.size()+member.id.size()+32);
    }
    nsymbols=sum(nsymbols,times(unit_weak.size(),2));
    for(const auto* d:unit_weak) {
        names=sum(names,sum(d->name.size()+d->id.size()+32,d->fallback_name.size()+d->fallback_id.size()+32));
    }
    names=sum(names,context.replicated_names);
    const auto object_bound=sum(times(unit_weak.size(),18),sum(payload,sum(times(slices.size()+copies.size(),96),sum(times(nfields,16),sum(times(nsymbols,40),sum(names,4096))))));
    std::set<std::string_view> source_groups;
    for(const auto* e:copies) source_groups.insert(lookup(members,e->member_id).group_id);
    for(const auto& [id,spans]:cuts) { (void)id;for(const auto* g:spans) source_groups.insert(g->id); }
    std::uint64_t source_bytes=0;for(const auto& id:source_groups) source_bytes=sum(source_bytes,lookup(groups,id).size);
    // Include heap text, row vectors, partition windows and package hashing copies.
    // This is a conservative preallocation charge, independent of vector capacity.
    std::uint64_t text_bound=unit.id.size()+unit.object_path.size()+unit.name.size()+256;
    if(context.reference_text) text_bound=std::max<std::uint64_t>(text_bound,*context.reference_text+unit.object_path.size()+unit.id.size()+256);
    if(context.symbol_text) text_bound=std::max<std::uint64_t>(text_bound,*context.symbol_text+unit.id.size()+256);
    if(context.member_text) text_bound=std::max<std::uint64_t>(text_bound,*context.member_text+unit.id.size()+256);
    for(const auto* d:unit_weak)
        text_bound=std::max<std::uint64_t>(text_bound,d->id.size()+d->name.size()+d->fallback_id.size()
            +d->fallback_name.size()+d->provenance.size()+unit.id.size()+256);
    for(const auto& id:used_aliases) {
        const auto& d=lookup(context.weak_declarations,id);
        text_bound=std::max<std::uint64_t>(text_bound,context.reference_text.value_or(0)+2*d.id.size()+d.name.size()
            +d.fallback_id.size()+d.fallback_name.size()+unit.id.size()+256);
    }
    if(context.weak) for(const auto& projection:context.weak->projections) {
        task_checkpoint(control);
        const auto& d=*context.weak_declarations.at(projection.declaration_id);
        if(d.unit_kind==weak_scope.first && d.unit_id==weak_scope.second)
            text_bound=std::max<std::uint64_t>(text_bound,projection.id.size()+projection.declaration_id.size()
                +projection.source_id.size()+projection.reference_id.size()+unit.id.size()+256);
    }
    std::uint64_t switch_charge = 0;
    const auto ids_charge = [&](const auto& ids) {
        std::uint64_t bytes = 0;
        for (const auto& id : ids) { detail::task_checkpoint(control); bytes = sum(bytes, sizeof(StableId)+id.size()); }
        return bytes;
    };
    for (const auto& storage : switch_storage) {
        detail::task_checkpoint(control);
        switch_charge = sum(switch_charge, sizeof(FunctionSwitchStorage)+storage.evidence_id.size()+storage.function_id.size()
            +storage.contribution_id.size()+storage.dependency_digest.size());
        switch_charge = sum(switch_charge, ids_charge(storage.internal_symbol_ids));
        switch_charge = sum(switch_charge, storage.unresolved_calls.size()*sizeof(Rva));
        for (const auto& table : storage.tables) switch_charge = sum(switch_charge,
            sizeof(FunctionSwitchTable)+table.symbol_id.size()+ids_charge(table.dispatch_ids)+ids_charge(table.entry_ids));
        for (const auto& range : storage.ranges) switch_charge = sum(switch_charge,
            sizeof(FunctionStorageRange)+range.symbol_id.size()+ids_charge(range.reference_ids)
            +512+unit.id.size()+storage.evidence_id.size()+storage.function_id.size()+storage.dependency_digest.size()
            +storage.unresolved_calls.size()*16);
    }
    const auto retained=sum(times(switch_charge,8),sum(times(object_bound,4),sum(source_bytes,
        times(nfields+nsymbols+slices.size()+copies.size(),sum(1024,times(text_bound,6))))));
    charge=sum(charge,retained);
    admission(o,object_bound,charge);
    for(const auto& id:source_groups) verify_group(lookup(groups,id));
    // A reviewed grouped name (for example .CRT$XCU) replaces the logical name.
    const auto section_name=[&](const Contribution& owner)->const std::string& {
        if(context.grouped)
            if(const auto at=context.grouped->names.find(owner.id);at!=context.grouped->names.end()) return at->second.name;
        return lookup(logical_sections,owner.section_id).name;
    };
    std::vector<Section> sections;
    for(const auto& s:slices) {
        auto storage=s.owner->kind==SectionKind::Bss
            ?std::variant<InitializedData,UninitializedData>{UninitializedData{s.size}}
            :std::variant<InitializedData,UninitializedData>{InitializedData{export_bytes(image,context.post_link,s.start,s.size,control)}};
        const auto alignment=s.start==s.owner->rva?s.owner->alignment.value_or(1)
            :replicated_cut_owners.contains(s.owner->id)
                ?std::gcd(s.owner->alignment.value_or(1),s.start.value-s.owner->rva.value):1;
        Section section{s.id,section_name(*s.owner),s.start,
            alignment,s.owner->kind,std::move(storage),s.owner->comdat};
        section.origin=Section::Origin{s.owner->id,{},{},{},s.start,s.size,{}};
        section.common=s.owner->common;
        sections.push_back(std::move(section));
    }
    std::vector<FoldSource> sources;
    std::map<std::string_view,std::size_t> source_positions;
    std::map<StableId,Symbol> planned_symbols;
    std::vector<ExportSymbolOrigin> symbol_origins;
    for(const auto* e:copies) {
        const auto& m=lookup(members,e->member_id);const auto& g=lookup(groups,m.group_id);const auto& c=lookup(contributions,g.contribution_id);
        auto [i,added]=source_positions.emplace(g.id,sources.size());
        if(added) sources.push_back({g.id,c.id,c.rva,g.start,c.size,export_bytes(image,context.post_link,g.start,g.size,control),g.verification_digest,{}});
        auto& source=sources[i->second];const auto sid="emission:"+e->id;
        if(symbols.contains(sid)) refusal(sid,"fold-export-id-collision","The generated copy ID conflicts with a symbol in the mapping");
        source.emissions.push_back({m.id,e->id,sid,m.name,m.binding});
        Section section{sid,section_name(c),g.start,1,SectionKind::Code,InitializedData{source.original_bytes}};
        section.origin=Section::Origin{c.id,g.id,m.id,e->id,g.start,g.size,g.verification_digest};
        sections.push_back(std::move(section));
        planned_symbols.emplace(sid,Symbol{sid,m.name,m.binding,SymbolKind::Function,DefinedSymbol{sid,0},m.size});
        symbol_origins.push_back({sid,g.body_symbol_id,g.id,m.id,e->id,unit.id});
    }
    auto physical_symbol=[&](const StableId& id)->StableId {
        if(context.replicated) {
            const auto& aliases=context.replicated->rules().aliases;
            if(const auto selected=aliases.find(id);selected!=aliases.end()) {
                const auto& rule=selected->second;
                if(planned_symbols.contains(rule.output_symbol)) return rule.output_symbol;
                Symbol symbol{rule.output_symbol,rule.name,SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{rule.home_start}};
                if(rule.home_unit==unit.id) {
                    const auto* where=slice_at(rule.home_owner,rule.home_start.value);
                    if(!where || std::uint64_t(rule.home_start.value)+rule.size>std::uint64_t(where->start.value)+where->size)
                        refusal(rule.placement,"replicated-alias-placement","No allocation at the home covers the whole alias");
                    symbol.location=DefinedSymbol{where->id,rule.home_start.value-where->start.value};
                }
                planned_symbols.emplace(rule.output_symbol,std::move(symbol));
                symbol_origins.push_back({rule.output_symbol,rule.representative,{},{},{},unit.id});
                return rule.output_symbol;
            }
            const auto& definitions=context.replicated->rules().definitions;
            if(const auto selected=definitions.find(id);selected!=definitions.end()) {
                const auto& rule=selected->second;
                if(planned_symbols.contains(rule.home_symbol)) return rule.home_symbol;
                Symbol symbol{rule.home_symbol,rule.name,SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{rule.home_start}};
                if(rule.home_unit==unit.id) {
                    const auto* where=slice_at(rule.home_owner,rule.home_start.value);
                    if(!where || std::uint64_t(rule.home_start.value)+rule.size>std::uint64_t(where->start.value)+where->size)
                        refusal(rule.group,"replicated-home-placement","No allocation covers the whole home definition");
                    symbol.location=DefinedSymbol{where->id,rule.home_start.value-where->start.value};
                }
                planned_symbols.emplace(rule.home_symbol,std::move(symbol));
                symbol_origins.push_back({rule.home_symbol,rule.home_symbol,{},{},{},unit.id});
                return rule.home_symbol;
            }
        }
        if(planned_symbols.contains(id)) return id;
        if(id.starts_with("anchor:")) {
            const auto& c=lookup(contributions,std::string_view(id).substr(7));
            if(c.common) refusal(c.id,"common","A relocation targets the start of this COMMON allocation. An object can refer only to a COMMON symbol, so rebind the relocation to a symbol in it");
            Symbol s{id,stored_format::anchor_prefix+c.id,SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{c.rva}};
            if(const auto* where=slice_at(c.id,c.rva.value)) s.location=DefinedSymbol{where->id,c.rva.value-where->start.value};
            planned_symbols.emplace(id,std::move(s));
        } else {
            const auto& original=lookup(symbols,id);
            // The object of the module that defines an absolute symbol defines it; other objects import it.
            Symbol s{id,original.name,original.binding,original.kind,UndefinedSymbol{original.rva, original.absolute_value,
                owns_layout && original.absolute_value && !original.absolute_module_id.empty() && original.absolute_module_id==unit.module_id}};
            if(original.rva) if(const auto* where=slice_at(original.contribution_id,original.rva->value,true)) {
                s.location=DefinedSymbol{where->id,original.rva->value-where->start.value,original.lead,
                    where->owner->common?original.size.value_or(0):0};
                if(original.kind==SymbolKind::Function && original.size && *original.size) {
                    s.size=original.size;
                    if(auto owned=switch_owners.find(id);owned!=switch_owners.end())
                        s.size=owned->second->storage_end-owned->second->start.value;
                }
            }
            // The check allows this only for a static that has no module yet. The object needs some symbol to refer to.
            if(std::holds_alternative<UndefinedSymbol>(s.location) && s.binding==SymbolBinding::Local && original.contribution_id.empty() && !original.absolute_value)
                s.binding=SymbolBinding::External;
            if(std::holds_alternative<UndefinedSymbol>(s.location) && s.binding==SymbolBinding::Local)
                refusal(id,"fold-local-dependency","Local dependency is outside this comparison unit");
            planned_symbols.emplace(id,std::move(s));
        }
        symbol_origins.push_back({id,id,{},{},{},unit.id});return id;
    };
    if(owns_layout) for(const auto* owned:module_symbols) {
        if (owned->lead) {
            const auto* slice = slice_at(owned->contribution_id, owned->extent_start().value);
            if (!slice || owned->extent_end() > std::uint64_t{slice->start.value} + slice->size
                || cut_at(owned->rva->value) || replicated_removed_symbols.contains(owned->id)
                || internal_switch_tables.contains(owned->id))
                refusal(owned->id, "symbol-lead-slice", "One emitted slice must contain the whole symbol lead range");
        }
        if(!replicated_removed_symbols.contains(owned->id) && (!owned->rva || !cut_at(owned->rva->value)) && !internal_switch_tables.contains(owned->id)) physical_symbol(owned->id);
    }
    // Absolute symbols this module defines, whether or not its own code refers to them.
    if(owns_layout) for(const auto* owned:in(context.module_absolutes,unit.module_id,no_symbols)) physical_symbol(owned->id);
    if(context.replicated) for(const auto& [id,alias]:context.replicated->rules().aliases) {
        task_checkpoint(control);
        if(alias.home_unit==unit.id) physical_symbol(id);
    }
    if(owns_layout) for(const auto* r:in(context.module_anchor_targets,unit.module_id,no_references)) {
        const auto& c=lookup(contributions,std::string_view(r->target_id).substr(7));
        if(!cut_at(c.rva.value)) physical_symbol(r->target_id);
    }
    auto logical_symbol=[&](const FoldMember& m)->StableId {
        const auto& g=lookup(groups,m.group_id);verify_group(g);
        if(m.declaration!=DeclarationStatus::Verified) refusal(m.id,"fold-target-unverified","Selected target declaration needs review");
        if(auto e=defined_members.find(m.id);e!=defined_members.end()) return "emission:"+e->second->id;
        if(m.binding==SymbolBinding::Local) refusal(m.id,"fold-local-target","Selected local target has no definition in this TU");
        const auto id="logical:"+m.id;
        if(symbols.contains(id)) refusal(id,"fold-export-id-collision","The generated logical ID conflicts with a symbol in the mapping");
        if(!planned_symbols.contains(id)) {
            planned_symbols.emplace(id,Symbol{id,m.name,m.binding,SymbolKind::Function,UndefinedSymbol{g.start}});
            symbol_origins.push_back({id,g.body_symbol_id,g.id,m.id,{},unit.id});
        }
        return id;
    };
    // Every selected declaration is emitted, including unused declarations.
    // It has no intrinsic address: only its explicit fallback carries original facts.
    for(const auto* d:unit_weak) {
        task_checkpoint(control);
        const auto id="weak:"+d->id;
        if(symbols.contains(id) || planned_symbols.contains(id))
            refusal(d->id,"weak-export-id-collision","Derived weak identity collides with another symbol");
        StableId fallback;
        if(d->fallback_kind==WeakFallbackKind::Member) fallback=logical_symbol(lookup(members,d->fallback_id));
        else {
            if(protected_symbols.contains(d->fallback_id))
                refusal(d->id,"weak-storage-dependency","Internal function storage is not a weak fallback on its own");
            for(const auto& [group,g]:active_groups) {
                (void)group;
                if(d->fallback_rva.value>=g->start.value && d->fallback_rva.value<std::uint64_t(g->start.value)+g->size)
                    refusal(d->id,"weak-fold-dependency","Choose the logical member for the folded fallback by ID");
            }
            fallback=physical_symbol(d->fallback_id);
        }
        if(context.replicated) if(const auto checked=context.replicated->rules().weak.find(d->id);
                                  checked!=context.replicated->rules().weak.end()) {
            const auto actual=planned_symbols.find(fallback);
            if(fallback!=checked->second.output_symbol || actual==planned_symbols.end() ||
               actual->second.name!=d->fallback_name || actual->second.kind!=d->kind ||
               actual->second.binding!=SymbolBinding::External)
                refusal(d->id,"replicated-weak-expression","Emitted fallback changed its conditional contract");
        }
        planned_symbols.emplace(id,Symbol{id,d->name,SymbolBinding::External,d->kind,WeakUndefinedSymbol{fallback,d->search}});
        symbol_origins.push_back({id,{},{},{},{},unit.id,d->id});
    }
    // The relocation of each planned alias symbol that a refusal reports.
    std::map<StableId,const ProjectReference*> alias_uses;
    // The undefined external of a relocation's library alias. Records with one name share it; validation gives one
    // name one default. The default's own symbol is in the object only if something else there uses it.
    const auto alias_symbol=[&](const ProjectReference& r)->StableId {
        const auto& d=lookup(context.weak_declarations,r.alias_id);
        const auto record=context.alias_records.find(d.name);
        if(record==context.alias_records.end() || d.fallback_id!=r.target_id)
            refusal(r.id,"reference-alias","The relocation's alias is not a library alias of its target");
        const auto id="alias:"+std::string(record->second);
        if(symbols.contains(id)) refusal(id,"fold-export-id-collision","The generated alias ID conflicts with a symbol in the mapping");
        if(context.alias_definitions) if(const auto defined=context.alias_definitions->find(d.name);
                                         defined!=context.alias_definitions->end())
            refusal(r.id,"reference-alias-name","This export also defines "+d.name+" ("+defined->second
                +"), so a link would use that definition instead of the library's alias. Clear the alias or rename the definition");
        if(alias_uses.emplace(id,&r).second) {
            planned_symbols.emplace(id,Symbol{id,d.name,SymbolBinding::External,d.kind,UndefinedSymbol{d.fallback_rva}});
            symbol_origins.push_back({id,d.fallback_id,{},{},{},unit.id});symbol_origins.back().alias_id=record->second;
        }
        return id;
    };
    std::vector<Relocation> relocations;
    std::vector<ExportReferenceOrigin> reference_origins;
    auto add_reference=[&](const ProjectReference& r,const StableId& section,Rva start,const FoldEmission* source) {
        detail::task_checkpoint(control);
        auto fixed = symbols.find(r.target_id);
        const auto absolute = fixed != symbols.end() ? fixed->second->absolute_value : std::nullopt;
        std::optional<TargetValue> anchor;
        if (absolute) anchor = TargetValue{*absolute,true};
        else if (const auto rva = address(r.target_id)) anchor = TargetValue{*rva};
        if(!anchor) refusal(r.id,"fold-target-unknown","Original target address is unavailable");
        const auto destination=std::int64_t(anchor->value)+r.addend;
        if(destination<0 || destination>UINT32_MAX) refusal(r.id,"fold-target-overflow","Original intended destination exceeds RVA coordinates");
        auto raw=image.read(r.source,4);std::uint32_t value=0;
        for(unsigned b=0;b<4;++b) value|=std::uint32_t(std::to_integer<unsigned char>(raw[b]))<<(8*b);
        const auto observed_value=value;
        const auto observed_actual=r.kind==RelocationKind::Dir32?std::int64_t(value)-(absolute ? 0 : image.image_base()):std::int64_t(r.source.value)+4+static_cast<std::int32_t>(value);
        if(context.post_link) {
            const auto compiler=export_bytes(image,context.post_link,r.source,4,control);value=0;
            for(unsigned b=0;b<4;++b)value|=std::uint32_t(std::to_integer<unsigned char>(compiler[b]))<<(8*b);
        }
        auto actual=r.kind==RelocationKind::Dir32?std::int64_t(value)-(absolute ? 0 : image.image_base()):std::int64_t(r.source.value)+4+static_cast<std::int32_t>(value);
        const FoldReferenceChoice* choice=nullptr;int priority=-1;
        static const std::vector<const FoldReferenceChoice*> no_choices;
        if(o.mode==ExportMode::Unfolded) for(const auto* listed:in(context.reference_choices,r.id,no_choices)) if(const auto& c=*listed;c.unit_id==unit.id) {
            int rank=-1;
            if(source && c.context==FoldSourceContext::Emission && c.source_id==source->id) rank=2;
            else if(source && c.context==FoldSourceContext::Member && c.source_id==source->member_id) rank=1;
            else if(!source && c.context==FoldSourceContext::Canonical) rank=0;
            if(rank>priority) {choice=&c;priority=rank;}
        }
        const auto decision=weak_decision(r,source);
        const auto* projection=decision.weak;
        const auto* target_member_record=choice?&lookup(members,choice->target_member_id):nullptr;
        const auto* target_group_record=target_member_record?&lookup(groups,target_member_record->group_id):nullptr;
        const auto* declaration_record=projection?&lookup(context.weak_declarations,projection->declaration_id):nullptr;
        const auto intent=detail::resolve_reference_intent_view(r,*anchor,choice,target_member_record,target_group_record,
                                                         projection,declaration_record);
        if(projection && protected_fields.contains(r.id))
            refusal(projection->id,"weak-storage-projection","Weak projection cannot replace a function-owned storage field");
        if (absolute && (r.kind != RelocationKind::Dir32 || choice || actual != destination
            || (r.observed_absolute_value && *r.observed_absolute_value != observed_value)))
            refusal(r.id,"absolute-original-arithmetic","Absolute field, observation and intended destination disagree");
        if ((source || choice || projection || decision.ordinary) && (actual != destination || (r.observed_target && r.observed_target->value != observed_actual)))
            refusal(r.id,"fold-original-arithmetic","Original field, observation and intended destination disagree");
        const auto id=source?"copy:"+source->id+":"+r.id:r.id;
        Relocation emitted{id,section,r.source.value-start.value,r.kind,{},r.addend};
        StableId target_member, written_alias;
        // An alias that another record or the storage of a function overrides cannot be written as recorded.
        const auto no_alias=[&](std::string_view what) {
            if(!r.alias_id.empty()) refusal(r.id,"reference-alias-conflict","The relocation has a library alias, but "
                +std::string(what)+" decides the symbol that this object refers to. Clear the alias or remove the other record");
        };
        if(projection) {
            no_alias("weak reference "+projection->id);
            if(source && r.kind==RelocationKind::Rel32) {
                const auto& g=lookup(groups,lookup(members,source->member_id).group_id);
                const auto opcode=export_bytes(image,context.post_link,Rva{r.source.value-1},1,control)[0];
                if(destination>=g.start.value && destination<std::int64_t(g.start.value)+static_cast<std::int64_t>(g.size)
                    && opcode!=std::byte{0xe8})
                    refusal(projection->id,"weak-internal-branch","The copied branch must still point to the same offset in its section");
            }
            emitted.target_symbol_id="weak:";
            emitted.target_symbol_id.append(intent.target);
            emitted.addend=intent.addend;
            if(choice) target_member=choice->target_member_id;
        } else if(choice) {
            no_alias("fold choice "+choice->id);
            const auto& m=lookup(members,choice->target_member_id);
            emitted.target_symbol_id=logical_symbol(m);emitted.addend=intent.addend;target_member=m.id;
        } else {
            bool internal=false;
            if(source && r.kind==RelocationKind::Rel32) {
                const auto& g=lookup(groups,lookup(members,source->member_id).group_id);
                const auto opcode=export_bytes(image,context.post_link,Rva{r.source.value-1},1,control)[0];
                if(destination>=g.start.value && destination<std::int64_t(g.start.value)+static_cast<std::int64_t>(g.size) && opcode!=std::byte{0xe8}) {
                    emitted.target_section_id=section;emitted.addend=destination-g.start.value;internal=true;
                }
            }
            if(!internal) {
                const FoldGroup* folded=nullptr;
                if (!absolute) for(const auto& [group,g]:active_groups) {
                    (void)group;
                    if(r.target_id==g->body_symbol_id || (destination>=g->start.value && destination<std::int64_t(g->start.value)+static_cast<std::int64_t>(g->size))) {folded=g;break;}
                }
                if(folded) refusal(r.id,"fold-role-missing","An active folded destination requires a reviewed choice for this source instance");
                if(auto owned=internal_switch_tables.find(r.target_id);owned!=internal_switch_tables.end()) {
                    no_alias("the storage of function "+owned->second->function_id);
                    emitted.target_symbol_id=physical_symbol(owned->second->function_id);
                    emitted.addend=destination-owned->second->start.value;
                } else if(r.alias_id.empty()) emitted.target_symbol_id=physical_symbol(r.target_id);
                else {
                    if(context.replicated && (context.replicated->rules().aliases.contains(r.target_id)
                                              || context.replicated->rules().definitions.contains(r.target_id)))
                        no_alias("the replicated definition of "+r.target_id);
                    emitted.target_symbol_id=alias_symbol(r);written_alias=r.alias_id;
                }
            }
        }
        if(emitted.addend<INT32_MIN || emitted.addend>INT32_MAX) refusal(r.id,"fold-addend","Emitted addend exceeds signed i386 range");
        reference_origins.push_back({id,r.id,unit.id,source?source->member_id:StableId{},source?source->id:StableId{},choice?choice->id:StableId{},target_member,r.source,absolute ? std::nullopt : std::optional<Rva>{Rva{static_cast<std::uint32_t>(destination)}},r.addend,
            absolute ? std::optional<std::uint32_t>{static_cast<std::uint32_t>(destination)} : std::nullopt,
            projection?projection->declaration_id:StableId{},projection?projection->id:StableId{}});
        if(decision.ordinary)reference_origins.back().ordinary_override_id=decision.ordinary->id;
        reference_origins.back().alias_id=std::move(written_alias);
        relocations.push_back(std::move(emitted));
    };
    for(const auto* source:accepted) {
        const auto& r=*source;
        if(const auto* where=slice_at(r.contribution_id,r.source.value)) {
            if(std::uint64_t(r.source.value)+4>std::uint64_t(where->start.value)+where->size) refusal(r.id,"fold-crossing-field","Field crosses a sliced physical boundary");
            add_reference(r,where->id,where->start,nullptr);
        }
        for(const auto* e:copies) {
            const auto& g=lookup(groups,lookup(members,e->member_id).group_id);
            if(r.source.value>=g.start.value && r.source.value<std::uint64_t(g.start.value)+g.size)
                add_reference(r,"emission:"+e->id,g.start,e);
        }
    }
    // Keep raw view relocations/identities; add the existing owner only as a comparison dependency.
    for (const auto& view : data_views)
        if(planned_symbols.contains(view.view_id)) physical_symbol(view.owner_id);
    // Also a local symbol or this object's own weak declaration: one object cannot give the name two meanings.
    if(!alias_uses.empty()) {
        std::map<std::string_view,const ProjectReference*> alias_names;
        for(const auto& [id,r]:alias_uses) alias_names.emplace(planned_symbols.at(id).name,r);
        for(const auto& [id,s]:planned_symbols) if(!alias_uses.contains(id))
            if(const auto used=alias_names.find(s.name);used!=alias_names.end())
                refusal(used->second->id,"reference-alias-name","The object already has the name "+s.name+" for "+id
                    +", so it cannot refer to the library's alias. Clear the alias or rename the other symbol");
    }
    std::set<std::string> names_seen;
    if(o.mode==ExportMode::Unfolded && (!copies.empty() || !contextual_targets.empty() || !cuts.empty())) for(const auto& [id,s]:planned_symbols)
        if(!names_seen.insert(s.name).second) refusal(id,"fold-name-ambiguity","Several emitted identities have the same raw linkage");
    if(context.replicated && !context.replicated->rules().definitions.empty()) {
        std::set<std::string_view> projected_names;
        for(const auto& [id,rule]:context.replicated->rules().definitions) {
            (void)id;projected_names.insert(rule.name);
        }
        for(const auto& [id,rule]:context.replicated->rules().aliases) {
            (void)id;projected_names.insert(rule.name);
        }
        std::map<std::string_view,std::string_view> projected_bindings;
        for(const auto& [id,symbol]:planned_symbols) {
            auto [at,added]=projected_bindings.emplace(symbol.name,id);
            (void)at;
            if(!added && projected_names.contains(symbol.name))
                refusal(id,"replicated-name-collision","Reviewed external linkage collides with another emitted identity");
        }
    }
    std::vector<Symbol> planned;for(auto& [id,s]:planned_symbols) {(void)id;planned.push_back(std::move(s));}
    std::ranges::sort(relocations, {}, &Relocation::id);
    std::ranges::sort(reference_origins, {}, &ExportReferenceOrigin::id);
    ExportPlan plan{std::move(sections),std::move(planned),std::move(relocations),std::move(sources)};
    validate_plan(plan);detail::task_checkpoint(control);
    return {std::move(plan),std::move(diagnostics),std::move(unit),std::move(symbol_origins),std::move(reference_origins),charge,retained,std::move(switch_storage)};
}
} // namespace diffzilla
