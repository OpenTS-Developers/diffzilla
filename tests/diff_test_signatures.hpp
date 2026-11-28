#pragma once
#include "../src/diff_annotation_json.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/project_read.hpp"
#include "json.hpp"

namespace diffzilla::testing::diff_test {
namespace d=diffzilla::diff;using Json=nlohmann::json;
template<class T> Json optional(const std::optional<T>& value) { return value?Json(*value):Json(nullptr); }
inline Json signature(const d::SymbolInput& input) {
    std::string bytes;for(const auto b:input.bytes) { const auto n=std::to_integer<unsigned>(b);bytes+="0123456789abcdef"[n>>4];bytes+="0123456789abcdef"[n&15]; }
    Json refs=Json::array(),ranges=Json::array(),filler=Json::array();
    for(const auto& r:input.references)refs.push_back({r.offset,r.type,r.width,r.target_name,r.addend,
        r.target_storage?Json(static_cast<int>(*r.target_storage)):Json(nullptr),optional(r.target_address),optional(r.target_value_hash),
        optional(r.local_target_offset),static_cast<int>(r.state),r.native_id,r.native_target,optional(r.target_absolute_value),
        r.coff_target_location?Json(static_cast<int>(*r.coff_target_location)):Json(nullptr),r.coff_undefined_external,
        r.weak_target?Json{r.weak_target->fallback_name,r.weak_target->search,r.weak_target->fallback_type,
            r.weak_target->fallback_storage_class,static_cast<int>(r.weak_target->fallback_location),
            r.weak_target->fallback_storage?Json(static_cast<int>(*r.weak_target->fallback_storage)):Json(nullptr),
            optional(r.weak_target->fallback_value),r.weak_target->fallback_weak}:Json(nullptr)});
    for(const auto& r:input.storage_ranges)ranges.push_back({r.offset,r.size,static_cast<int>(r.kind)});
    for(const auto& r:input.unreachable_filler)filler.push_back({r.offset,r.size});
    return Json{{"name",input.name},{"symbol",input.native_symbol},{"owner",input.native_owner},{"member",input.native_member},
        {"emission",input.native_emission},{"unit",input.native_unit},{"storage",static_cast<int>(input.storage)},
        {"address",input.address},{"size",input.size},{"extent",static_cast<int>(input.extent_source)},{"bytes",bytes},
        {"references",refs},{"ranges",ranges},{"unreachable_filler",filler},{"diagnostics",input.diagnostics},{"annotations",input.annotations}};
}
inline Json line_signature(const std::optional<d::Line>& line) {
    if(!line)return nullptr;Json tokens=Json::array();
    for(const auto& token:line->tokens)tokens.push_back({token.text,static_cast<int>(token.kind),token.differs});
    return Json{line->offset,line->length,static_cast<int>(line->kind),optional(line->branch_row),tokens};
}
inline Json signature(const d::DataStatistics& s) {
    return Json{static_cast<int>(s.state),s.target_bytes,s.base_bytes,s.value_bytes,s.equal_value_bytes,
        s.relocation_bytes,s.equal_relocation_bytes,s.target_only_bytes,s.base_only_bytes,s.reserved_bytes,s.equal_reserved_bytes,
        s.target_fields,s.base_fields,s.fields,s.equal_fields,s.mapping_only_fields,s.missing_target_fields,s.missing_base_fields,
        s.different_fields,s.bss_geometry,s.fully_matched()};
}
inline Json signature(const d::CodeStatistics& s) {
    return Json{s.target_bytes,s.base_bytes,s.target_instructions,s.base_instructions,s.penalty,s.maximum_penalty,s.strict_percent,s.code_only_percent};
}
inline Json signature(const d::Result& result) {
    Json rows=Json::array();for(const auto& row:result.rows)rows.push_back({static_cast<int>(row.change),
        line_signature(row.target),line_signature(row.base),row.causes});
    Json fields=Json::array();for(const auto& field:result.data_fields)fields.push_back({field.offset,field.target_present,field.base_present,field.equal,field.code_equal});
    return Json{{"data_fields",fields},{"rows",rows},{"penalty",result.penalty},{"maximum",result.maximum_penalty},{"equal_bytes",result.equal_bytes},
        {"compared_bytes",result.compared_bytes},{"causes",result.established_causes},{"strict",result.strict_percent},
        {"code_only",result.code_only_percent},{"complete",result.complete},{"extent_confirmed",result.extent_confirmed},
        {"placement",result.placement_matches},{"diagnostics",result.diagnostics},{"annotations",d::annotations_json<Json>(result.annotations)},
        {"row_count",result.row_count},{"rows_complete",result.rows_complete()},
        {"data_statistics",result.data_statistics?signature(*result.data_statistics):Json(nullptr)},
        {"code_statistics",result.code_statistics?signature(*result.code_statistics):Json(nullptr)}};
}
inline Json signature(const ProjectChanges& changes) {
    Json files=Json::array(),entities=Json::array();
    for(const auto& file:changes.files())files.push_back({file.path,optional(file.before),optional(file.after)});
    for(const auto& id:changes.entities())entities.push_back(id);
    return Json{changes.before_digest(),changes.after_digest(),changes.description(),files,entities};
}
inline Json source_signature(const ProjectReadView& model) {
    const auto& image=model.image();
    return Json{model.id(),model.name(),model.digest(),model.mapping_digest(),model.schema_version(),model.required_features(),
        model.toolchain(),image.id,image.name,image.sha256,image.image_base,image.image_size,model.diff_configuration().files()};
}
inline Json signature(const d::CompareOptions& options) {
    const auto& c=options.criteria;
    return Json{Json::array({c.name,c.mapped_address,c.data_value,c.addend,c.storage,c.type,c.relax_externals}),
        Json::array({options.instruction_limit,options.alignment_cells,options.row_limit})};
}
} // namespace diffzilla::testing::diff_test
