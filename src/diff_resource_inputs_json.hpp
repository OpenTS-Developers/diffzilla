#pragma once
#include "diffzilla/diff_resource_inputs.hpp"
#include "diff_pe_resources_json.hpp"
namespace diffzilla::diff
{
namespace resource_input_output_detail
{
using import_output_detail::Budget;
using import_output_detail::Json;
using import_output_detail::optional;
inline Json location(const std::optional<ResourceInputLocation>& at, const CapturedResourceInputs& source)
{
    if (!at)
        return nullptr;
    if (at->input >= source.inputs.size() || at->record >= source.inputs[at->input].file.records().size())
        throw ValidationError("Resource input match has an invalid source coordinate");
    const auto& input = source.inputs[at->input];
    const auto& record = input.file.records()[at->record];
    return {{"input", at->input},
            {"record", at->record},
            {"id", input.id},
            {"id_escaped", escaped_import_bytes(input.id)},
            {"file_sha256", input.file.sha256()},
            {"offset", record.offset},
            {"payload_offset", record.payload_offset},
            {"size", record.size},
            {"payload_sha256", record.payload_sha256}};
}
inline Json files(const CapturedResourceInputs& c, std::size_t limit)
{
    Budget budget{limit};
    Json files = Json::array();
    bool complete = true;
    std::uint64_t records = 0;
    for (const auto& input : c.inputs)
        records += input.file.records().size();
    for (std::size_t i = 0; i < c.inputs.size(); ++i) {
        const auto& input = c.inputs[i];
        const auto& stats = input.file.statistics();
        if (!budget.take(input.id.size() + c.declared_paths[i].size())) {
            complete = false;
            break;
        }
        Json rows = Json::array();
        for (std::size_t n = 0; n < input.file.records().size(); ++n) {
            const auto& r = input.file.records()[n];
            if (!budget.take(r.key.size() + 2 * (r.type.text.size() + r.name.text.size()))) {
                complete = false;
                break;
            }
            rows.push_back({{"index", n},
                            {"offset", r.offset},
                            {"header_size", r.header_size},
                            {"payload_offset", r.payload_offset},
                            {"size", r.size},
                            {"type", resource_output_detail::name(r.type)},
                            {"name", resource_output_detail::name(r.name)},
                            {"language", r.language},
                            {"data_version", r.data_version},
                            {"memory_flags", r.memory_flags},
                            {"version", r.version},
                            {"characteristics", r.characteristics},
                            {"header_extension_offset", r.header_extension_offset},
                            {"header_extension_size", r.header_extension_size},
                            {"name_padding_zero", r.name_padding_zero},
                            {"data_padding_zero", r.data_padding_zero},
                            {"duplicate_key", r.duplicate_key},
                            {"key_hex", import_output_detail::hex(r.key)},
                            {"path", escaped_resource_path(r.key)},
                            {"payload_sha256", r.payload_sha256}});
        }
        const bool rows_complete = rows.size() == input.file.records().size();
        files.push_back({{"index", i},
                         {"id", input.id},
                         {"id_escaped", escaped_import_bytes(input.id)},
                         {"sha256", input.file.sha256()},
                         {"declared_path", c.declared_paths[i]},
                         {"declared_path_escaped", escaped_import_bytes(c.declared_paths[i])},
                         {"file_bytes", input.file.raw_bytes().size()},
                         {"statistics",
                          {{"records", stats.records},
                           {"payload_bytes", stats.payload_bytes},
                           {"header_bytes", stats.header_bytes},
                           {"alignment_padding_bytes", stats.alignment_padding_bytes},
                           {"nonzero_padding_bytes", stats.nonzero_padding_bytes},
                           {"header_extension_bytes", stats.header_extension_bytes},
                           {"duplicate_keys", stats.duplicate_keys},
                           {"duplicate_records", stats.duplicate_records}}},
                         {"records_complete", rows_complete},
                         {"records", std::move(rows)}});
        if (!rows_complete)
            break;
    }
    return {{"manifest_sha256", c.manifest_sha256},
            {"image_sha256", c.image_sha256},
            {"image_pinned", c.image_pinned},
            {"input_count", c.inputs.size()},
            {"record_count", records},
            {"files", std::move(files)},
            {"presentation",
             {{"row_limit", limit},
              {"rows", budget.rows},
              {"rows_complete", complete},
              {"accounted_bytes", budget.bytes},
              {"byte_limit", Budget::byte_limit}}}};
}
inline Json comparison(const ResourceInputComparison& c, const CapturedResourceInputs& source, std::size_t limit)
{
    Budget budget{limit};
    Json rows = Json::array();
    bool complete = true;
    for (const auto& r : c.rows) {
        if (r.input && r.input->input >= source.inputs.size())
            throw ValidationError("Resource input match has an invalid input index");
        if (!budget.take(r.key.size() + (r.input ? source.inputs[r.input->input].id.size() : 0))) {
            complete = false;
            break;
        }
        rows.push_back({{"key_hex", import_output_detail::hex(r.key)},
                        {"path", escaped_resource_path(r.key)},
                        {"input_occurrences", r.input_occurrences},
                        {"image_occurrences", r.image_occurrences},
                        {"input", location(r.input, source)},
                        {"declared_image_rva", optional(r.declared_image_rva)},
                        {"declared_image_size", optional(r.declared_image_size)},
                        {"image_payload_state",
                         r.image_payload_state ? Json(pe_resource_state_name(*r.image_payload_state)) : Json(nullptr)},
                        {"image_data_index", optional(r.image)},
                        {"ambiguous", r.ambiguous},
                        {"content_equal", optional(r.content_equal)}});
    }
    return {{"declared_key_multiset_equal", optional(c.declared_key_multiset_equal)},
            {"payload_content_equal", optional(c.payload_content_equal)},
            {"record_order_compatible", optional(c.record_order_compatible)},
            {"matched_keys", optional(c.matched_keys)},
            {"input_only_keys", optional(c.input_only_keys)},
            {"image_only_keys", optional(c.image_only_keys)},
            {"ambiguous_keys", optional(c.ambiguous_keys)},
            {"equal_payloads", optional(c.equal_payloads)},
            {"different_payloads", optional(c.different_payloads)},
            {"unknown_payloads", optional(c.unknown_payloads)},
            {"order_comparisons", c.order_comparisons},
            {"equal_start_pairs", c.equal_start_pairs},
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
} // namespace resource_input_output_detail
inline nlohmann::json resource_inputs_json(const ResourceInputEvidence& evidence, std::string_view image,
                                           std::size_t limit)
{
    using namespace resource_input_output_detail;
    if (!evidence.selected)
        return nullptr;
    if (evidence.capture_problem.size() > 4096 || evidence.comparison_problem.size() > 4096 ||
        (evidence.comparison && evidence.comparison->problem.size() > 4096))
        throw ExportLimitError("Resource input diagnostic exceeds report bound");
    if (evidence.capture) {
        const auto& c = *evidence.capture;
        if (c.image_sha256 != image || c.inputs.size() > 4096 || c.declared_paths.size() != c.inputs.size())
            throw ValidationError("The resource input records belong to another executable or include invalid inputs");
        if (evidence.comparison) {
            const auto& compared = *evidence.comparison;
            if (compared.image_sha256 != image || (!compared.limited && compared.inputs.size() != c.inputs.size()))
                throw ValidationError("Resource input comparison belongs to a different snapshot of the inputs");
            if (!compared.inputs.empty()) {
                if (compared.inputs.size() != c.inputs.size())
                    throw ValidationError("Resource input comparison input-count mismatch");
                for (std::size_t n = 0; n < c.inputs.size(); ++n)
                    if (compared.inputs[n].id != c.inputs[n].id ||
                        compared.inputs[n].sha256 != c.inputs[n].file.sha256())
                        throw ValidationError("Resource input comparison identities mismatch");
            }
        }
    } else if (evidence.comparison)
        throw ValidationError("Resource input comparison is missing the inputs that were read");
    return {{"schema", "diffzilla.resource-input-evidence"},
            {"schema_version", 1},
            {"coordinate", "file-offset-and-rva"},
            {"scope", "provided-res-files"},
            {"identifier_encoding", "utf8"},
            {"resource_name_encoding", "utf16le-code-units"},
            {"link_selection_established", false},
            {"masked", false},
            {"affects_scores", false},
            {"capture", evidence.capture ? files(*evidence.capture, limit) : Json(nullptr)},
            {"comparison",
             evidence.comparison ? comparison(*evidence.comparison, *evidence.capture, limit) : Json(nullptr)},
            {"capture_problem", escaped_import_bytes(evidence.capture_problem)},
            {"capture_limited", evidence.capture_limited},
            {"comparison_problem", escaped_import_bytes(evidence.comparison_problem)},
            {"comparison_limited", evidence.comparison_limited}};
}
inline std::string resource_inputs_text(const ResourceInputEvidence& evidence, std::string_view image,
                                        std::size_t limit)
{
    const auto data = resource_inputs_json(evidence, image, limit);
    if (data.is_null())
        return {};
    std::string out = "Resource inputs: supplied RES observations; final link selection unavailable\n";
    if (data.at("capture").is_null())
        out += "  unavailable: " + data.at("capture_problem").get<std::string>() + '\n';
    else {
        const auto& capture = data.at("capture");
        out += "  manifest " + capture.at("manifest_sha256").get<std::string>() + ", inputs " +
               capture.at("input_count").dump() + ", records " + capture.at("record_count").dump() + '\n';
        for (const auto& file : capture.at("files"))
            out += "  [" + file.at("index").dump() + "] " + file.at("id_escaped").get<std::string>() + " SHA-256 " +
                   file.at("sha256").get<std::string>() + " path " +
                   file.at("declared_path_escaped").get<std::string>() + '\n';
        out += "  file rows complete: " +
               std::string(capture.at("presentation").at("rows_complete").get<bool>() ? "yes" : "no") + '\n';
    }
    if (data.at("comparison").is_null())
        out += "  comparison unavailable: " + data.at("comparison_problem").get<std::string>() + '\n';
    else {
        auto summary = data.at("comparison");
        summary.erase("rows");
        out += "  comparison (true/false/null): " + summary.dump() + '\n';
    }
    return out;
}
} // namespace diffzilla::diff
