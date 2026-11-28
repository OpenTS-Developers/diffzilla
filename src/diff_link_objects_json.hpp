#pragma once
#include "diffzilla/diff_link_objects.hpp"
#include "diff_link_map_json.hpp"
#include "diff_thunk_json.hpp"
namespace diffzilla::diff
{
inline std::string_view linked_coff_location_name(Location value)
{
    switch (value) {
    case Location::Defined:
        return "defined";
    case Location::Undefined:
        return "undefined";
    case Location::Absolute:
        return "absolute";
    case Location::Common:
        return "common";
    case Location::Debug:
        return "debug";
    }
    return {};
}
inline nlohmann::json link_objects_json(const LinkObjectEvidence& evidence, std::size_t row_limit)
{
    using Json = nlohmann::json;
    if (row_limit > 8192)
        throw ValidationError("Linked object output row limit exceeded");
    Json inputs = Json::array(), sections = Json::array(), fields = Json::array();
    std::size_t section_count = 0, field_count = 0;
    for (std::size_t i = 0; i < evidence.objects.size(); ++i) {
        const auto& input = evidence.objects[i];
        const auto& object = input.input.object;
        Json archive = nullptr;
        if (input.input.archive) {
            const auto& a = *input.input.archive;
            archive = {{"sha256", a.sha256},
                       {"member_identity", a.member_identity},
                       {"member_name", a.member_name},
                       {"header_offset", a.header_offset},
                       {"data_offset", a.data_offset}};
        }
        inputs.push_back({{"id", input.input.id},
                          {"map_object", input.input.map_object},
                          {"comparison_unit",
                           input.input.comparison_unit.empty() ? Json(nullptr) : Json(input.input.comparison_unit)},
                          {"map_object_hex", link_map_bytes_hex(input.input.map_object)},
                          {"object_sha256", object.sha256()},
                          {"archive", archive},
                          {"map_lines", input.input.map_lines}});
        for (std::size_t s = 0; s < input.sections.size(); ++s) {
            const auto& p = input.sections[s];
            const auto& raw = object.sections()[s];
            ++section_count;
            if (sections.size() < row_limit) {
                Json anchors = Json::array();
                for (const auto& a : p.anchors)
                    if (anchors.size() < 64)
                        anchors.push_back({{"symbol", a.symbol}, {"map_symbol", a.map_symbol}});
                sections.push_back({{"input", i},
                                    {"section", s},
                                    {"name", raw.name},
                                    {"state", link_section_state_name(p.state)},
                                    {"rva", p.rva ? Json(*p.rva) : Json(nullptr)},
                                    {"size", raw.size},
                                    {"comdat_selection", raw.selection},
                                    {"anchor_count", p.anchors.size()},
                                    {"anchors_complete", anchors.size() == p.anchors.size()},
                                    {"anchors", anchors},
                                    {"field_placement", link_field_placement_name(p.field_placement)},
                                    {"literal_equal", p.literal_equal},
                                    {"literal_different", p.literal_different},
                                    {"relocated_bytes", p.relocated_bytes},
                                    {"field_count", p.field_count}});
            }
        }
        for (const auto& f : input.fields) {
            ++field_count;
            if (fields.size() >= row_limit)
                continue;
            const auto& r = object.sections()[f.section].relocations[f.relocation];
            const auto& target = object.symbols()[r.target];
            const auto optional = [](const auto& v) { return v ? Json(*v) : Json(nullptr); };
            Json weak = nullptr;
            if (target.weak) {
                const auto& fallback = object.symbols()[target.weak->fallback];
                weak = {{"fallback_symbol", target.weak->fallback},
                        {"search", target.weak->search},
                        {"fallback_name", fallback.name},
                        {"fallback_name_hex", link_map_bytes_hex(fallback.name)}};
            }
            fields.push_back({{"input", i},
                              {"section", f.section},
                              {"relocation", f.relocation},
                              {"offset", r.offset},
                              {"type", r.raw_type},
                              {"width", r.width},
                              {"target_symbol", r.target},
                              {"target_coff_location", linked_coff_location_name(target.location)},
                              {"weak", weak},
                              {"target_name", target.name},
                              {"target_name_hex", link_map_bytes_hex(target.name)},
                              {"addend", r.addend},
                              {"state", link_field_state_name(f.state)},
                              {"target_source", link_target_source_name(f.target_source)},
                              {"thunk", f.thunk ? link_thunk_json(*f.thunk) : Json(nullptr)},
                              {"thunk_accepted", f.state == LinkFieldState::ThunkEquivalent},
                              {"thunk_named_conflict", optional(f.thunk_named_conflict)},
                              {"source_rva", optional(f.source_rva)},
                              {"file_offset", optional(f.file_offset)},
                              {"target_value", optional(f.target_value)},
                              {"expected", optional(f.expected)},
                              {"actual", optional(f.actual)},
                              {"target_map_symbol", optional(f.target_map_symbol)},
                              {"target_input", optional(f.target_input)},
                              {"target_input_symbol", optional(f.target_symbol)}});
        }
    }
    return {{"schema", "diffzilla.linked-object-evidence"},
            {"schema_version", 1},
            {"map_sha256", evidence.map.sha256()},
            {"image_sha256", evidence.image_sha256},
            {"build_set_verified", false},
            {"final_link_resolution", false},
            {"matching_original_byte_credit", 0},
            {"contract", "map-anchored-coff-literal-and-relocations-with-thunk-and-field-placement-evidence-v3"},
            {"inputs", inputs},
            {"summary",
             {{"consistent_sections", evidence.consistent_sections},
              {"reserved_sections", evidence.reserved_sections},
              {"partial_sections", evidence.partial_sections},
              {"mismatched_sections", evidence.mismatched_sections},
              {"unplaced_sections", evidence.unplaced_sections},
              {"field_placed_sections", evidence.field_placed_sections},
              {"field_placement_disagreed", evidence.field_placement_disagreed},
              {"field_placement_bytes_differ", evidence.field_placement_bytes_differ},
              {"ambiguous_sections", evidence.ambiguous_sections},
              {"metadata_sections", evidence.metadata_sections},
              {"matched_fields", evidence.matched_fields},
              {"thunk_fields", evidence.thunk_fields},
              {"mismatched_fields", evidence.mismatched_fields},
              {"unresolved_fields", evidence.unresolved_fields},
              {"unsupported_fields", evidence.unsupported_fields},
              {"consistent_initialized_bytes", evidence.consistent_initialized_bytes},
              {"consistent_reserved_input_bytes", evidence.consistent_reserved_bytes}}},
            {"sections",
             {{"count", section_count}, {"rows_complete", sections.size() == section_count}, {"rows", sections}}},
            {"fields", {{"count", field_count}, {"rows_complete", fields.size() == field_count}, {"rows", fields}}}};
}
inline std::string link_objects_text(const LinkObjectEvidence& e)
{
    std::ostringstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out << "Linked objects: " << e.objects.size() << " captured; section projections " << e.consistent_sections
        << " consistent, " << e.reserved_sections << " reserved geometry, " << e.mismatched_sections << " mismatched, "
        << e.partial_sections << " partial, " << e.unplaced_sections << " unplaced, " << e.ambiguous_sections
        << " ambiguous\n"
        << "Placed from the fields that refer to them, with no MAP line: " << e.field_placed_sections << "; fields disagreed "
        << e.field_placement_disagreed << ", bytes differed " << e.field_placement_bytes_differ << "\n"
        << "Relocation equations: " << e.matched_fields << " matched, " << e.mismatched_fields << " mismatched, "
        << e.unresolved_fields << " unresolved, " << e.unsupported_fields << " unsupported; " << e.thunk_fields
        << " verified thunk aliases\n"
        << "Input consistency is not final archive/weak resolution or original matching credit.\n";
    return out.str();
}
} // namespace diffzilla::diff
