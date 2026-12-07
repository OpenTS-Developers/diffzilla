#pragma once
#include "json.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/seed.hpp"

namespace diffzilla::detail {
inline std::string names_mapping_guard(const ProjectReadView& p, std::size_t* work = nullptr)
{
    using Json=nlohmann::json;
    // Loaded digests describe the saved base, including in an edited draft.
    // Hash the live records so any edit between preview and apply is fenced.
    std::string text;
    const auto add = [&](const Json& row) { if(work)++*work; text += sha256(row.dump(-1, ' ', false, Json::error_handler_t::replace)); };
    const auto features = comparison_features(p);
    const auto digest = std::ranges::any_of(p.files(), [](const auto& entry) { return annotation_table(entry.first); })
        ? annotation_free_files_digest(p.files().view()) : p.digest();
    add({p.id(),p.name(),p.image().id,p.image().name,p.image().sha256,p.image().image_base,p.image().image_size,
         digest,p.diff_configuration().digest(),p.toolchain(),comparison_schema(p, features),features});
    const auto root=p.root().generic_u8string();
    add(std::string(reinterpret_cast<const char*>(root.data()),root.size()));
    for(const auto& x:p.diagnostics()) add({static_cast<int>(x.severity),x.code,x.entity_id,x.module_id,x.message});
    for (const auto& x : p.sections()) add({x.id,x.name,x.start.value,x.end});
    for (const auto& x : p.modules()) add({x.id,x.name,x.object_path,x.file,static_cast<int>(x.origin)});
    for (const auto& x : p.contributions()) add({x.id,x.module_id,x.section_id,x.rva.value,x.size,static_cast<int>(x.kind),x.alignment,x.comdat,x.provenance});
    for (const auto& x : p.symbols()) add({x.id,x.name,x.display_name,x.contribution_id,x.rva ? Json(x.rva->value) : Json(),static_cast<int>(x.binding),static_cast<int>(x.kind),x.size,x.type_id,x.catalog_id,x.provenance,x.absolute_value,x.lead});
    for (const auto& x : p.references()) add({x.id,x.contribution_id,x.source.value,static_cast<int>(x.kind),x.target_id,x.addend,x.observed_target ? Json(x.observed_target->value) : Json(),static_cast<int>(x.state),x.provenance,x.observed_absolute_value});
    for (const auto& x : p.types()) add({x.id,x.name,x.size,x.alignment,x.bundle});
    for (const auto& x : p.extra_tables()) if (!annotation_table(x.path)) add({x.path,x.header,x.rows});
    // Fold records are immutable for a preview's source. Their source is also
    // included in the guard even when the project has no physical changes.
    for (const auto& x : p.fold_groups()) add({x.id,x.body_symbol_id,x.contribution_id,x.start.value,x.size,x.evidence_id,x.provenance,x.verification_digest});
    for (const auto& x : p.fold_members()) add({x.id,x.group_id,x.declaration_key,x.name,x.scope,static_cast<int>(x.binding),x.size,static_cast<int>(x.name_evidence),static_cast<int>(x.declaration),x.evidence_id,x.provenance});
    for (const auto& x : p.comparison_units()) add({x.id,x.module_id,x.name,x.object_path,x.translation_unit,x.source_view,x.provenance});
    for (const auto& x : p.fold_emissions()) add({x.id,x.member_id,x.unit_id,x.source_view,x.enabled,x.required,x.provenance});
    for (const auto& x : p.fold_choices()) add({x.id,x.reference_id,x.unit_id,static_cast<int>(x.context),x.source_id,x.target_member_id,x.evidence_id,x.provenance});
    return sha256(text);
}
}
