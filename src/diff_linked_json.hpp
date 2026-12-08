#pragma once
#include "diffzilla/diff_linked.hpp"
#include "diff_pe_imports_json.hpp"
#include "diff_pe_resources_json.hpp"
#include "diff_resource_inputs_json.hpp"
#include "json.hpp"
#include "diff_link_map_json.hpp"
#include "diff_link_objects_json.hpp"
#include "diffzilla/diff.hpp"
#include <algorithm>
#include <iomanip>
#include <sstream>
namespace diffzilla::diff
{
inline nlohmann::json linked_measure_json(const LinkedMeasure& value, bool rva = false)
{
    using Json = nlohmann::json;
    Json rows = Json::array();
    for (const auto& row : value.ranges)
        rows.push_back({{"offset", row.offset}, {"size", row.size}, {"change", linked_change_name(row.change)}});
    return {{"coordinate", rva ? "rva" : "file-offset"},
            {"percent_basis", rva ? "initialized-present-union" : "file-byte-union"},
            {"identical", value.identical ? Json(*value.identical) : Json(nullptr)},
            {"percent", value.percent ? Json(*value.percent) : Json(nullptr)},
            {"total_bytes", value.total_bytes},
            {"compared_bytes", value.compared_bytes},
            {"equal_bytes", value.equal_bytes},
            {"different_bytes", value.different_bytes},
            {"target_only_bytes", value.target_only_bytes},
            {"base_only_bytes", value.base_only_bytes},
            {"excluded_bytes", value.excluded_bytes},
            {"geometry_equal", value.geometry_equal},
            {"reserved_equal_bytes", value.reserved_equal_bytes},
            {"layout_different_bytes", value.layout_different_bytes},
            {"first_difference", value.first_difference ? Json(*value.first_difference) : Json(nullptr)},
            {"difference_ranges", value.difference_ranges},
            {"rows_complete", value.ranges.size() == value.difference_ranges},
            {"ranges", std::move(rows)}};
}
inline std::string linked_hex(std::uint64_t value, std::size_t width = 0)
{
    std::ostringstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out << "0x" << std::hex << std::setfill('0') << std::setw(static_cast<int>(width * 2)) << value;
    return out.str();
}
inline nlohmann::json linked_report_json(const LinkedImageReport& report, const LinkMapEvidence* map = nullptr,
                                         const LinkObjectEvidence* objects = nullptr,
                                         const PeImportEvidence* imports = nullptr,
                                         const PeResourceEvidence* resources = nullptr,
                                         const ResourceInputEvidence* resource_inputs = nullptr)
{
    using Json = nlohmann::json;
    if (objects && (!map || objects->image_sha256 != report.base_sha256 || objects->map.sha256() != map->map.sha256()))
        throw ValidationError("Linked object evidence belongs to another MAP and executable snapshot");
    if (map && map->image_sha256 != report.base_sha256)
        throw ValidationError("Link MAP evidence belongs to another rebuilt image");
    const auto coverage = [](const LinkedMaskCoverage& input) {
        Json spans = Json::array(), findings = Json::array(), kinds = Json::object(), rules = Json::array();
        for (const auto& r : input.file_spans)
            spans.push_back({{"offset", r.offset}, {"size", r.size}});
        for (const auto& f : input.findings)
            findings.push_back({{"id", f.id},
                                {"state", mask_resolution_state_name(f.state)},
                                {"applied_bytes", f.applied_bytes},
                                {"clipped", f.clipped},
                                {"anchor_extent_known", f.anchor_extent_known}});
        for (std::size_t kind = 0; kind < input.bytes_by_kind.size(); ++kind)
            kinds[diff_mask_kind_name(static_cast<DiffMaskKind>(kind))] = input.bytes_by_kind[kind];
        for (const auto& rule : input.rules) {
            Json ranges = Json::array();
            for (const auto& span : rule.file_spans)
                ranges.push_back({{"offset", span.offset}, {"size", span.size}});
            rules.push_back({{"rule", diff_mask_rule_name(rule.rule)},
                             {"state", pe_rule_state_name(rule.state)},
                             {"detected_bytes", rule.detected_bytes},
                             {"applied_bytes", rule.applied_bytes},
                             {"records", rule.records},
                             {"diagnostic", rule.diagnostic},
                             {"file_spans", std::move(ranges)}});
        }
        return Json{{"masked_file_bytes", input.masked_bytes},
                    {"rules", std::move(rules)},
                    {"bytes_by_kind", kinds},
                    {"file_spans", spans},
                    {"findings", findings}};
    };
    Json decisions = Json::array(), fields = Json::array(), rule_settings = Json::object();
    Json acknowledged = Json::array();
    for (std::size_t i = 0; i < diff_mask_rule_count; ++i) {
        const auto name = diff_mask_rule_name(static_cast<DiffMaskRule>(i));
        rule_settings[name] = report.configured_rules.enabled[i];
        if (report.configured_rules.confirmed_large[i])
            acknowledged.push_back(name);
    }
    rule_settings["confirmed_large"] = std::move(acknowledged);
    for (const auto& m : report.decisions)
        decisions.push_back({{"id", m.id},
                             {"image_sha256", m.image_sha256},
                             {"unit", m.unit},
                             {"location", diff_mask_location_name(m.location)},
                             {"symbol", m.symbol},
                             {"offset", m.offset},
                             {"size", m.size},
                             {"side", diff_mask_side_name(m.side)},
                             {"kind", diff_mask_kind_name(m.kind)},
                             {"note", m.note},
                             {"patch", m.patch},
                             {"confirmed_large", m.confirmed_large}});
    const auto field_row = [](const LinkedHeaderDifference& f) {
        return Json{{"field", f.field},
                    {"width", f.width},
                    {"target", f.target ? Json(linked_hex(*f.target, f.width)) : Json(nullptr)},
                    {"base", f.base ? Json(linked_hex(*f.base, f.width)) : Json(nullptr)},
                    {"target_file_offset", f.target_offset ? Json(*f.target_offset) : Json(nullptr)},
                    {"base_file_offset", f.base_offset ? Json(*f.base_offset) : Json(nullptr)}};
    };
    for (const auto& f : report.headers)
        fields.push_back(field_row(f));
    Json record_rows = Json::array();
    for (const auto& f : report.records)
        record_rows.push_back(field_row(f));
    Json section_rows = Json::array();
    for (const auto& row : report.section_layout) {
        const auto& section = row.section;
        section_rows.push_back(
            {{"side", diff_mask_side_name(row.side)},
             {"section_index", row.section_index},
             {"name_bytes_escaped", escaped_section_name(section.name)},
             {"rva", section.rva},
             {"file_offset", section.raw_offset},
             {"raw_bytes", section.raw_size},
             {"virtual_bytes", section.virtual_size},
             {"span_bytes", std::max(section.raw_size, section.virtual_size)},
             {"reserved_bytes", section.virtual_size > section.raw_size ? section.virtual_size - section.raw_size : 0},
             {"raw_beyond_virtual_bytes",
              section.raw_size > section.virtual_size ? section.raw_size - section.virtual_size : 0},
             {"characteristics", section.characteristics},
             {"raw_same_rva", linked_measure_json(row.raw_same_rva, true)}});
    }
    Json document = {
        {"schema", "diffzilla.linked-image-diff"},
        {"schema_version", 1},
        {"capability", map ? "incomplete" : "raw-only"},
        {"raw_comparison_complete", true},
        {"target",
         {{"sha256", report.target_sha256},
          {"file_bytes", report.target_file_size},
          {"image_bytes", report.target_image_size}}},
        {"base",
         {{"sha256", report.base_sha256},
          {"file_bytes", report.base_file_size},
          {"image_bytes", report.base_image_size}}},
        {"results",
         {{"raw_file", linked_measure_json(report.raw_file)},
          {"raw_image", linked_measure_json(report.raw_image, true)},
          {"masked_file", linked_measure_json(report.masked_file)},
          {"symbolic",
           {{"available", false},
            {"score", nullptr},
            {"reason", objects ? "Symbolic comparison of linked projections is not implemented"
                       : map   ? "Linked-object relocations and confirmed symbol extents are not supplied"
                               : "MAP and linked-object evidence are not supplied"}}}}},
        {"raw_image_contract", "file-backed-rva-and-reserved-geometry-v1"},
        {"capabilities",
         {{"scalar_headers", true},
          {"section_layout", true},
          {"map", map != nullptr},
          {"linked_object_relocations", objects != nullptr},
          {"linked_object_equations", objects != nullptr},
          {"thunk_paths", objects != nullptr},
          {"final_link_resolution", false},
          {"structured_resources", resources != nullptr},
          {"resource_inputs", resource_inputs && resource_inputs->selected},
          {"import_order", imports && imports->order.has_value()},
          {"import_observations", imports != nullptr},
          {"rich_header_structure", true},
          {"pe_records", true},
          {"rule_masks", true},
          {"symbol_masks", report.symbol_mask_source_identity.has_value()},
          {"post_link_patch_masks", false}}},
        {"section_layout",
         {{"schema_version", 1},
          {"comparison", "raw-at-same-rva"},
          {"row_scope", "per-side-section"},
          {"section_pairing", "none"},
          {"rows_additive", false},
          {"target_sections", report.target_section_count},
          {"base_sections", report.base_section_count},
          {"rows_complete", report.section_layout.size() == report.target_section_count + report.base_section_count},
          {"rows", std::move(section_rows)}}},
        {"headers",
         {{"fields_examined", report.header_fields},
          {"different_fields", report.header_differences},
          {"rows_complete", report.headers.size() == report.header_differences},
          {"rows", std::move(fields)}}},
        {"pe_records",
         {{"kinds", {"rich", "dos-stub", "debug", "base-relocation", "overlay"}},
          {"fields_examined", report.record_fields},
          {"different_fields", report.record_differences},
          {"rows_complete", report.records.size() == report.record_differences},
          {"rows", std::move(record_rows)}}},
        {"masking",
         {{"domain", "file-offset"},
          {"binding_version", report.configured_rules.any()        ? 3
                              : report.symbol_mask_source_identity ? 2
                                                                   : 1},
          {"symbol_source_identity",
           report.symbol_mask_source_identity ? Json(*report.symbol_mask_source_identity) : Json(nullptr)},
          {"enabled", report.masks_enabled},
          {"configured_enabled", report.configured_mask_policy.enabled},
          {"confirmation_bytes", report.configured_mask_policy.confirmation_bytes},
          {"decisions", std::move(decisions)},
          {"rules", std::move(rule_settings)},
          {"target", coverage(report.target_masks)},
          {"base", coverage(report.base_masks)}}},
        {"row_limit", report.row_limit}};
    document["imports"] =
        imports ? pe_imports_json(*imports, report.target_sha256, report.base_sha256, report.row_limit) : Json(nullptr);
    document["resources"] =
        resources ? pe_resources_json(*resources, report.target_sha256, report.base_sha256, report.row_limit)
                  : Json(nullptr);
    document["resource_inputs"] =
        resource_inputs ? resource_inputs_json(*resource_inputs, report.base_sha256, report.row_limit) : Json(nullptr);
    document["link_map"] = map ? link_map_json(*map, report.row_limit) : Json(nullptr);
    if (objects)
        document["linked_objects"] = link_objects_json(*objects, report.row_limit);
    return document;
}
inline std::string linked_report_text(const LinkedImageReport& report, const LinkMapEvidence* map = nullptr,
                                      const LinkObjectEvidence* objects = nullptr, std::string_view symbolic = {},
                                      const PeImportEvidence* imports = nullptr,
                                      const PeResourceEvidence* resources = nullptr,
                                      const ResourceInputEvidence* resource_inputs = nullptr)
{
    std::ostringstream text;
    text.exceptions(std::ios::badbit | std::ios::failbit);
    if (objects && (!map || objects->image_sha256 != report.base_sha256 || objects->map.sha256() != map->map.sha256()))
        throw ValidationError("Linked object evidence belongs to another MAP and executable snapshot");
    if (map && map->image_sha256 != report.base_sha256)
        throw ValidationError("Link MAP evidence belongs to another rebuilt image");
    text << "Linked exe comparison: "
         << (objects ? "incomplete (MAP and object equations)"
             : map   ? "incomplete (MAP only)"
                     : "raw-only")
         << '\n';
    const auto show = [&](const char* name, const LinkedMeasure& result, const char* coordinate, bool masked = false) {
        text << name << ": "
             << (!result.identical   ? "no comparable bytes"
                 : *result.identical ? (masked ? "matches outside masks" : "identical")
                                     : "different")
             << "; equal " << result.equal_bytes << " / " << result.compared_bytes << " B";
        if (result.excluded_bytes)
            text << "; excluded " << result.excluded_bytes << " comparison slots";
        if (result.first_difference)
            text << "; first difference " << linked_hex(*result.first_difference);
        if (result.layout_different_bytes)
            text << "; layout differences " << result.layout_different_bytes << " B";
        if (result.reserved_equal_bytes)
            text << "; equal reserved geometry " << result.reserved_equal_bytes << " B";
        text << '\n';
        for (const auto& range : result.ranges)
            text << "  " << coordinate << ' ' << linked_hex(range.offset) << " + " << range.size
                 << " B: " << linked_change_name(range.change) << '\n';
    };
    show("Raw file", report.raw_file, "file offset");
    show("Same-RVA PE representation", report.raw_image, "RVA");
    show("Masked file", report.masked_file, "file offset", true);
    if (report.symbol_mask_source_identity)
        text << "Whole-file symbol source: " << *report.symbol_mask_source_identity << '\n';
    for (const auto& [label, scope] :
         {std::pair{"target", &report.target_masks}, std::pair{"base", &report.base_masks}})
        for (std::size_t kind = 0; kind < scope->bytes_by_kind.size(); ++kind)
            if (scope->bytes_by_kind[kind])
                text << "Masked " << label << " " << diff_mask_kind_name(static_cast<DiffMaskKind>(kind)) << ": "
                     << scope->bytes_by_kind[kind] << " B (kinds may overlap)\n";
    for (const auto& [label, scope] :
         {std::pair{"target", &report.target_masks}, std::pair{"base", &report.base_masks}})
        for (std::size_t i = 0; i < scope->rules.size(); ++i) {
            if (!report.configured_rules.enabled[i])
                continue;
            const auto& f = scope->rules[i];
            text << "rule " << label << " " << diff_mask_rule_name(f.rule) << ": " << pe_rule_state_name(f.state)
                 << "; detected " << f.detected_bytes << " B; applied " << f.applied_bytes << " B; " << f.records
                 << " records";
            if (!f.diagnostic.empty())
                text << "; " << f.diagnostic;
            text << '\n';
        }
    if (!symbolic.empty())
        text << symbolic;
    else
        text << (objects ? "Symbolic: unavailable (comparison of linked projections is pending)\n"
                 : map   ? "Symbolic: unavailable (linked-object relocations and confirmed extents are not supplied)\n"
                         : "Symbolic: unavailable (MAP and linked objects are not supplied)\n");
    text << "Section layout: " << report.target_section_count << " original / " << report.base_section_count
         << " linked sections; per-side same-RVA scopes, not additive or paired by name\n";
    for (const auto& row : report.section_layout) {
        const auto& section = row.section;
        const auto& measure = row.raw_same_rva;
        text << "section " << diff_mask_side_name(row.side) << "[" << row.section_index << "] "
             << escaped_section_name(section.name) << ": RVA " << linked_hex(section.rva) << "; file "
             << linked_hex(section.raw_offset) << "; raw " << section.raw_size << " B; virtual " << section.virtual_size
             << " B; raw same-RVA " << (measure.percent ? format_percent(*measure.percent) + "%" : "unavailable")
             << "; first divergence " << (measure.first_difference ? linked_hex(*measure.first_difference) : "none")
             << "; reserved equal " << measure.reserved_equal_bytes << " B; geometry "
             << (measure.geometry_equal ? "same" : "different") << '\n';
    }
    if (report.section_layout.size() != report.target_section_count + report.base_section_count)
        text << "Section rows are limited; whole-image byte/geometry totals are still complete.\n";
    text << "Header fields: " << report.header_differences << " different / " << report.header_fields << " examined\n";
    for (const auto& f : report.headers)
        text << f.field << ": " << (f.target ? linked_hex(*f.target, f.width) : "absent") << " vs "
             << (f.base ? linked_hex(*f.base, f.width) : "absent") << '\n';
    text << "PE record fields: " << report.record_differences << " different / " << report.record_fields
         << " examined\n";
    for (const auto& f : report.records)
        text << f.field << ": " << (f.target ? linked_hex(*f.target, f.width) : "absent") << " vs "
             << (f.base ? linked_hex(*f.base, f.width) : "absent") << '\n';
    for (const auto& [label, scope] :
         {std::pair{"target", &report.target_masks}, std::pair{"base", &report.base_masks}})
        for (const auto& f : scope->findings)
            text << "mask " << label << " " << f.id << ": " << mask_resolution_state_name(f.state) << "; applied "
                 << f.applied_bytes << " B" << (f.clipped ? "; clipped" : "") << '\n';
    if (report.headers.size() != report.header_differences || report.records.size() != report.record_differences ||
        report.raw_file.ranges.size() != report.raw_file.difference_ranges ||
        report.raw_image.ranges.size() != report.raw_image.difference_ranges ||
        report.masked_file.ranges.size() != report.masked_file.difference_ranges)
        text << "Difference rows are limited; complete byte/field counts are retained.\n";
    if (map)
        text << link_map_text(*map, report.row_limit);
    if (objects)
        text << link_objects_text(*objects);
    if (imports)
        text << pe_imports_text(*imports, report.target_sha256, report.base_sha256, report.row_limit);
    if (resources)
        text << pe_resources_text(*resources, report.target_sha256, report.base_sha256, report.row_limit);
    if (resource_inputs)
        text << resource_inputs_text(*resource_inputs, report.base_sha256, report.row_limit);
    return text.str();
}
} // namespace diffzilla::diff
