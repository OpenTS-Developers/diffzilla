#pragma once
#include "diffzilla/pe_resources.hpp"
#include "diffzilla/resource_extraction.hpp"
#include <cstdint>
#include <string>
#include <vector>
namespace diffzilla
{
// One image's resources as a .res file: what the GUI's resource export, the CLI's export-resources and the MCP tool
// share. The image's own record order is not known, so the order is a stated basis, never a reproduction claim.
struct ResourceExportOptions {
    ResourceHeaderDefaults headers{0, 0, 0, 0x30};
    ResourceExtractionOrder order = ResourceExtractionOrder::DeclaredRva;
    // Required with explicit order or header overrides: the exact image the records were chosen from.
    std::string image_sha256;
    std::vector<ResourceRoute> paths;
    std::vector<ResourceHeaderOverride> header_overrides;
    // Which side the image is, for the report: "original" or "linked".
    std::string source_side = "original";
};
struct ResourceExportRow {
    std::string path, rva, size, language, codepage, reserved, payload_sha256, route_text;
    ResourceRoute route{};
    ResourceHeaderDefaults headers;
    bool header_override = false;
};
struct PreparedResourceExport {
    std::vector<std::byte> bytes;
    std::string sha256, source_sha256;
    // diffzilla.resource-export-proposal JSON.
    std::string report;
    // The first records for display; rows_complete says whether that is all of them.
    std::vector<ResourceExportRow> rows;
    std::vector<ResourceRoute> routes;
    std::size_t record_count = 0;
    std::uint64_t payload_bytes = 0;
    bool rows_complete = false;
};
// Memory only. Combined extraction and emission admission is 256 MiB, including a 16 MiB report reserve.
PreparedResourceExport prepare_resource_export(const PeImage& image, const PeResourceLayout& layout,
                                               const ResourceExportOptions& options,
                                               const NativeTaskControl* control = nullptr);
} // namespace diffzilla
