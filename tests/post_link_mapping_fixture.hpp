#pragma once
#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/metadata.hpp"
#include <algorithm>

namespace diffzilla::testing
{
inline std::vector<std::byte> patch_preimage() { return {std::byte{2}, std::byte{0}, std::byte{0}, std::byte{0}}; }
inline CsvDocument& patch_evidence(Project& p)
{
    const auto it = std::find_if(p.extra_tables.begin(), p.extra_tables.end(),
                                 [](const auto& table) { return table.path.starts_with("evidence/"); });
    if (it == p.extra_tables.end())
        throw std::runtime_error("Missing fixture patch evidence");
    return *it;
}
inline void add_post_link_fixture(Project& p)
{
    p.schema_version = 3;
    p.required_features["post-link-patches"] = 1;
    auto source = std::find_if(p.extra_tables.begin(), p.extra_tables.end(),
                               [](const auto& table) { return table.path == "sources.csv"; });
    if (source == p.extra_tables.end()) {
        p.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header, {}});
        source = std::prev(p.extra_tables.end());
    }
    source->rows.push_back({"patch-source", "Reviewed synthetic patch notes", sha256("Synthetic preimage notes"), "4"});
    p.extra_tables.push_back(
        {std::string(metadata_schema(MetadataKind::Evidence).default_path),
         metadata_schema(MetadataKind::Evidence).header,
         {{"preimage-high", "post-link-preimage-v1", "stamp", "patch-source", "2",
           R"({"version":1,"offset":2,"bytes":"0000"})"},
          {"stamp", "post-link-patch-v1", p.image.id, "patch-source", "1",
           std::string(R"({"version":1,"location":"rva","offset":4097,"size":4,"preimage_sha256":")") +
               sha256(patch_preimage()) + R"(","note":"Reviewed synthetic stamp"})"},
          {"preimage-low", "post-link-preimage-v1", "stamp", "patch-source", "3",
           R"({"version":1,"offset":0,"bytes":"0200"})"},
          {"checksum", "post-link-patch-v1", p.image.id, "patch-source", "4",
           R"({"version":1,"location":"file","offset":216,"size":4,"preimage_sha256":null,"note":"Unknown checksum preimage"})"}}});
}
inline std::vector<std::string>& patch_row(Project& p, std::string_view id)
{
    for (auto& row : patch_evidence(p).rows)
        if (row[0] == id)
            return row;
    throw std::runtime_error("Missing fixture patch row");
}
} // namespace diffzilla::testing
