#include "diffzilla/resource_export.hpp"
#include "diffzilla/diff_pe_resources.hpp"
#include "json.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <cstdio>
namespace diffzilla
{
namespace
{
using Json = nlohmann::json;
std::string hex(std::string_view s)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(s.size() * 2);
    for (const unsigned char c : s) {
        result += digits[c >> 4];
        result += digits[c & 15];
    }
    return result;
}
std::string hex_number(std::uint32_t value)
{
    char text[16];
    std::snprintf(text, sizeof text, "0x%x", unsigned(value));
    return text;
}
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Resource export: ") + message);
}
} // namespace
PreparedResourceExport prepare_resource_export(const PeImage& image, const PeResourceLayout& layout,
                                               const ResourceExportOptions& public_options,
                                               const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    const auto* control = &observer;
    if (public_options.paths.size() > 65536 || public_options.header_overrides.size() > 65536 ||
        public_options.image_sha256.size() > 64 || public_options.source_side.size() > 16)
        throw ExportLimitError("Resource export: authored record selection exceeds its bound");
    const auto option_bytes = 4096 + public_options.paths.size() * 32 +
                              public_options.header_overrides.size() * (2 * sizeof(ResourceHeaderOverride) + 64);
    const auto options = public_options; // Admit metadata before sealing caller-owned choices.
    need(options.source_side == "original" || options.source_side == "linked", "invalid source side");
    need(options.order == ResourceExtractionOrder::LookupTree ||
             options.order == ResourceExtractionOrder::DeclaredRva ||
             options.order == ResourceExtractionOrder::Explicit,
         "invalid record ordering choice");
    need((options.order != ResourceExtractionOrder::Explicit && options.header_overrides.empty() &&
          options.image_sha256.empty()) ||
             options.image_sha256 == image.sha256(),
         "Select the same source image used to prepare the resource edits");
    constexpr std::size_t budget = 256 * 1024 * 1024, report_reserve = 16 * 1024 * 1024;
    ResourceExtractionLimits limits;
    limits.working_bytes = budget - report_reserve - option_bytes;
    const auto extraction =
        extract_pe_resources(image, layout, options.headers,
                             {options.order, options.paths, image.sha256(), options.header_overrides}, limits, control);
    if (extraction.retained_bytes() > budget - report_reserve - option_bytes - 4096)
        throw ExportLimitError("Resource export: extracted records leave no emission working budget");
    ResourceOutputLimits output_limits;
    output_limits.working_bytes = budget - report_reserve - option_bytes - extraction.retained_bytes();
    PreparedResourceExport data;
    data.bytes = emit_resource_file(extraction.records(), output_limits, control);
    data.source_sha256 = extraction.source_layout().sha256();
    data.record_count = extraction.records().size();
    data.routes.reserve(data.record_count);
    detail::Sha256 digest;
    for (std::size_t n = 0; n < data.bytes.size();) {
        detail::task_checkpoint(control);
        const auto count = std::min(std::size_t{65536}, data.bytes.size() - n);
        digest.update(std::span(data.bytes.data() + n, count));
        n += count;
    }
    data.sha256 = digest.finish();
    std::uint64_t codepages = 0, reserved = 0, directory_fields = 0;
    for (const auto& row : extraction.sources()) {
        detail::task_checkpoint(control);
        data.payload_bytes += row.size;
        data.routes.push_back(row.route);
        codepages += row.codepage != 0;
        reserved += row.reserved != 0;
    }
    for (const auto& directory : extraction.source_layout().directories()) {
        detail::task_checkpoint(control);
        directory_fields += directory.characteristics || directory.timestamp || directory.major || directory.minor;
    }
    const auto root = extraction.source_layout().directory();
    Json report{{"schema", "diffzilla.resource-export-proposal"},
                {"schema_version", 1},
                {"source_image_sha256", data.source_sha256},
                {"res_sha256", data.sha256},
                {"source_side", options.source_side},
                {"order_basis", options.order == ResourceExtractionOrder::Explicit     ? "explicit"
                                : options.order == ResourceExtractionOrder::LookupTree ? "lookup-tree"
                                                                                       : "declared-rva"},
                {"record_edits",
                 {{"explicit_selection", options.order == ResourceExtractionOrder::Explicit},
                  {"header_overrides", options.header_overrides.size()}}},
                {"original_order_established", false},
                {"link_selection_established", false},
                {"original_image_reproduction_established", false},
                {"header_defaults",
                 {{"data_version", options.headers.data_version},
                  {"version", options.headers.version},
                  {"characteristics", options.headers.characteristics},
                  {"memory_flags", options.headers.memory_flags}}},
                {"record_count", data.record_count},
                {"payload_bytes", data.payload_bytes},
                {"res_bytes", data.bytes.size()},
                {"empty_or_tied_starts", extraction.has_empty_or_tied_starts()},
                {"source_directory", {{"rva", root.rva}, {"size", root.size}}},
                {"pe_only_metadata",
                 {{"directories_with_nonzero_fields", directory_fields},
                  {"nonzero_codepages", codepages},
                  {"nonzero_reserved_words", reserved}}},
                {"records", Json::array()}};
    std::size_t row_bytes = 0;
    for (std::size_t n = 0; n < extraction.sources().size() && n < 512; ++n) {
        detail::task_checkpoint(control);
        const auto& row = extraction.sources()[n];
        const auto& record = extraction.records()[n];
        const ResourceHeaderDefaults headers{record.data_version, record.version, record.characteristics,
                                             record.memory_flags};
        const auto path = diff::escaped_resource_path(row.key);
        Json item{{"index", n},
                  {"key_hex", hex(row.key)},
                  {"path", path},
                  {"source_data_index", row.data_index},
                  {"source_rva", row.rva},
                  {"size", row.size},
                  {"codepage", row.codepage},
                  {"reserved", row.reserved},
                  {"payload_sha256", row.payload_sha256},
                  {"route", row.route},
                  {"ambiguous_path", row.ambiguous_path},
                  {"language", record.language},
                  {"header_override", row.header_override},
                  {"res_headers",
                   {{"data_version", headers.data_version},
                    {"version", headers.version},
                    {"characteristics", headers.characteristics},
                    {"memory_flags", headers.memory_flags}}}};
        const auto bytes = item.dump().size();
        if (bytes > 2 * 1024 * 1024 - row_bytes)
            break;
        row_bytes += bytes;
        data.rows.push_back({path, hex_number(row.rva), std::to_string(row.size), std::to_string(record.language),
                             std::to_string(row.codepage), hex_number(row.reserved), row.payload_sha256,
                             hex_number(row.route[0]) + " / " + hex_number(row.route[1]) + " / " + hex_number(row.route[2]),
                             row.route, headers, row.header_override});
        report["records"].push_back(std::move(item));
    }
    data.rows_complete = data.rows.size() == data.record_count;
    report["presentation"] = {{"rows_complete", data.rows_complete},
                              {"displayed_records", data.rows.size()},
                              {"row_limit", 512},
                              {"record_byte_limit", 2 * 1024 * 1024}};
    data.report = report.dump(2);
    if (data.report.size() > 4 * 1024 * 1024)
        throw ExportLimitError("Resource export: report exceeds its presentation bound");
    detail::task_progress(control, "resource-export-prepared", data.record_count, data.record_count);
    return data;
}
} // namespace diffzilla
