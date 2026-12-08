#pragma once
#include "diffzilla/diff_pe_resources.hpp"
#include "diff_pe_imports_json.hpp"
namespace diffzilla::diff
{
namespace resource_output_detail
{
using import_output_detail::Budget;
using import_output_detail::Json;
using import_output_detail::optional;
inline Json statistics(const PeResourceStatistics& s)
{
    return {
#define RESOURCE_STAT(name) {#name, s.name}
        RESOURCE_STAT(directories),
        RESOURCE_STAT(entries),
        RESOURCE_STAT(data_entries),
        RESOURCE_STAT(directory_alias_references),
        RESOURCE_STAT(data_alias_references),
        RESOURCE_STAT(duplicate_entry_keys),
        RESOURCE_STAT(data_entry_payload_bytes),
        RESOURCE_STAT(distinct_payload_rva_bytes),
        RESOURCE_STAT(initialized_payload_bytes),
        RESOURCE_STAT(reserved_payload_bytes),
        RESOURCE_STAT(unmapped_payload_bytes),
        RESOURCE_STAT(exact_payload_aliases),
        RESOURCE_STAT(overlapping_payloads),
        RESOURCE_STAT(payload_metadata_overlaps),
        RESOURCE_STAT(complete_payloads),
        RESOURCE_STAT(unknown_payloads),
        RESOURCE_STAT(invalid_payloads),
        RESOURCE_STAT(hashed_bytes),
        RESOURCE_STAT(payload_work_bytes),
        RESOURCE_STAT(metadata_storage_overlaps),
        RESOURCE_STAT(alignment_valid),
        RESOURCE_STAT(entry_order_valid)
#undef RESOURCE_STAT
    };
}
inline Json name(const PeResourceName& n)
{
    std::string bytes;
    bytes.reserve(n.text.size() * 2);
    for (const auto unit : n.text) {
        bytes += static_cast<char>(unit & 255);
        bytes += static_cast<char>(unit >> 8);
    }
    return {{"kind", n.named ? "name" : "id"},
            {"id", n.named ? Json(nullptr) : Json(n.id)},
            {"utf16le_hex", import_output_detail::hex(bytes)}};
}
inline Json side(const PeResourceInspection& capture, std::string_view hash, std::size_t limit)
{
    if (capture.problem.size() > 4096)
        throw ExportLimitError("Resource diagnostic exceeds the presentation limit");
    if (!capture.layout)
        return {
            {"state", "unavailable"}, {"problem", escaped_import_bytes(capture.problem)}, {"limited", capture.limited}};
    const auto& layout = *capture.layout;
    if (layout.sha256() != hash)
        throw ValidationError("Resource layout belongs to another executable snapshot");
    Budget budget{limit};
    Json directories = Json::array(), data = Json::array();
    bool complete = true;
    for (std::size_t i = 0; i < layout.directories().size(); ++i) {
        if (!budget.take()) {
            complete = false;
            break;
        }
        const auto& d = layout.directories()[i];
        Json entries = Json::array();
        for (const auto& e : d.entries) {
            if (!budget.take(e.name.text.size() * 2)) {
                complete = false;
                break;
            }
            entries.push_back({{"offset", e.offset},
                               {"raw_name", e.raw_name},
                               {"raw_target", e.raw_target},
                               {"name", name(e.name)},
                               {"subdirectory", e.subdirectory},
                               {"target_index", e.target},
                               {"duplicate_key", e.duplicate_key}});
        }
        const auto entries_complete = entries.size() == d.entries.size();
        directories.push_back({{"index", i},
                               {"offset", d.offset},
                               {"characteristics", d.characteristics},
                               {"timestamp", d.timestamp},
                               {"major", d.major},
                               {"minor", d.minor},
                               {"named_count", d.named_count},
                               {"id_count", d.id_count},
                               {"aligned", d.aligned},
                               {"entries_sorted", d.entries_sorted},
                               {"duplicate_keys", d.duplicate_keys},
                               {"entries_complete", entries_complete},
                               {"entries", std::move(entries)}});
        if (!entries_complete)
            break;
    }
    for (std::size_t i = 0; i < layout.data_entries().size(); ++i) {
        const auto& d = layout.data_entries()[i];
        if (!budget.take(d.problem.size())) {
            complete = false;
            break;
        }
        data.push_back({{"index", i},
                        {"offset", d.offset},
                        {"rva", d.data_rva},
                        {"size", d.size},
                        {"codepage", d.codepage},
                        {"reserved", d.reserved},
                        {"aligned", d.aligned},
                        {"payload_state", pe_resource_state_name(d.payload_state)},
                        {"initialized_bytes", optional(d.initialized_bytes)},
                        {"reserved_bytes", optional(d.reserved_bytes)},
                        {"unmapped_bytes", optional(d.unmapped_bytes)},
                        {"payload_sha256", optional(d.payload_sha256)},
                        {"problem", escaped_import_bytes(d.problem)}});
    }
    return {{"state", "captured"},
            {"sha256", layout.sha256()},
            {"graph_state", pe_resource_state_name(layout.state())},
            {"problem", escaped_import_bytes(layout.problem())},
            {"problem_rva", optional(layout.problem_rva())},
            {"directory", import_output_detail::directory(layout.directory())},
            {"statistics", layout.statistics() ? statistics(*layout.statistics()) : Json(nullptr)},
            {"directories", std::move(directories)},
            {"data_entries", std::move(data)},
            {"presentation",
             {{"row_limit", limit},
              {"rows", budget.rows},
              {"rows_complete", complete},
              {"accounted_bytes", budget.bytes},
              {"byte_limit", Budget::byte_limit}}}};
}
inline Json comparison(const PeResourceComparison& c, std::size_t limit)
{
    Budget budget{limit};
    Json rows = Json::array();
    bool complete = true;
    for (const auto& row : c.rows) {
        if (!budget.take(row.key.size())) {
            complete = false;
            break;
        }
        rows.push_back({{"key_hex", import_output_detail::hex(row.key)},
                        {"path", escaped_resource_path(row.key)},
                        {"target_data_index", optional(row.target)},
                        {"base_data_index", optional(row.base)},
                        {"target_occurrences", row.target_occurrences},
                        {"base_occurrences", row.base_occurrences},
                        {"ambiguous", row.ambiguous},
                        {"content_equal", optional(row.content_equal)},
                        {"declared_layout_equal", optional(row.declared_layout_equal)},
                        {"codepage_equal", optional(row.codepage_equal)},
                        {"reserved_equal", optional(row.reserved_equal)}});
    }
    return {
#define RESOURCE_FIELD(name) {#name, optional(c.name)}
        RESOURCE_FIELD(raw_records_equal),
        RESOURCE_FIELD(tree_order_equal),
        RESOURCE_FIELD(resource_set_equal),
        RESOURCE_FIELD(directory_fields_equal),
        RESOURCE_FIELD(timestamps_equal),
        RESOURCE_FIELD(payload_content_equal),
        RESOURCE_FIELD(declared_payload_layout_equal),
        RESOURCE_FIELD(declared_payload_start_order_equal),
        RESOURCE_FIELD(codepages_equal),
        RESOURCE_FIELD(reserved_fields_equal),
        RESOURCE_FIELD(matched_resources),
        RESOURCE_FIELD(target_only_resources),
        RESOURCE_FIELD(base_only_resources),
        RESOURCE_FIELD(ambiguous_resources),
        RESOURCE_FIELD(equal_payloads),
        RESOURCE_FIELD(different_payloads),
        RESOURCE_FIELD(unknown_payloads),
#undef RESOURCE_FIELD
        {"inventory_complete", c.inventory_complete},
        {"limited", c.limited},
        {"problem", escaped_import_bytes(c.problem)},
        {"rows", std::move(rows)},
        {"presentation",
         {{"row_limit", limit},
          {"rows", budget.rows},
          {"rows_complete", complete},
          {"accounted_bytes", budget.bytes},
          {"byte_limit", Budget::byte_limit}}}};
}
} // namespace resource_output_detail
inline nlohmann::json pe_resources_json(const PeResourceEvidence& input, std::string_view target, std::string_view base,
                                        std::size_t limit)
{
    using namespace resource_output_detail;
    if (input.comparison_problem.size() > 4096 || (input.comparison && input.comparison->problem.size() > 4096))
        throw ExportLimitError("Resource comparison diagnostic exceeds the presentation limit");
    if (input.comparison && (!input.target.layout || !input.base.layout || input.comparison->target_sha256 != target ||
                             input.comparison->base_sha256 != base))
        throw ValidationError("Resource comparison belongs to another executable snapshot");
    return {{"schema", "diffzilla.pe-resource-evidence"},
            {"schema_version", 1},
            {"coordinate", "rva"},
            {"name_encoding", "utf16le-code-units"},
            {"masked", false},
            {"affects_scores", false},
            {"target", side(input.target, target, limit)},
            {"base", side(input.base, base, limit)},
            {"comparison", input.comparison ? comparison(*input.comparison, limit) : Json(nullptr)},
            {"comparison_problem", escaped_import_bytes(input.comparison_problem)},
            {"comparison_limited", input.comparison_limited}};
}
inline std::string pe_resources_text(const PeResourceEvidence& input, std::string_view target, std::string_view base,
                                     std::size_t limit)
{
    const auto data = pe_resources_json(input, target, base, limit);
    std::string out = "Resource inspection: exact UTF-16 keys, unaffected by masks and scores\n";
    for (const auto* key : {"target", "base"}) {
        const auto& side = data.at(key);
        out += std::string(key) + " resources: " + side.at("state").get<std::string>() + '\n';
        if (!import_output_detail::is_text(side.at("state"), "captured")) {
            out += "  " + side.at("problem").get<std::string>() + '\n';
            continue;
        }
        out += "  graph: " + side.at("graph_state").get<std::string>() +
               ", statistics: " + side.at("statistics").dump() + '\n';
        out +=
            "  rows complete: " + std::string(side.at("presentation").at("rows_complete").get<bool>() ? "yes" : "no") +
            '\n';
    }
    if (data.at("comparison").is_null())
        out += "Resource comparison unavailable: " + data.at("comparison_problem").get<std::string>() + '\n';
    else {
        auto summary = data.at("comparison");
        summary.erase("rows");
        out += "Resource comparison (true/false/null): " + summary.dump() + '\n';
        for (const auto& row : data.at("comparison").at("rows"))
            out += "  " + row.at("path").get<std::string>() + " content=" + row.at("content_equal").dump() +
                   " layout=" + row.at("declared_layout_equal").dump() +
                   " codepage=" + row.at("codepage_equal").dump() + " reserved=" + row.at("reserved_equal").dump() +
                   (row.at("ambiguous").get<bool>() ? " ambiguous" : "") + '\n';
    }
    return out;
}
} // namespace diffzilla::diff
