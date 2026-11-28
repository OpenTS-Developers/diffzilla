#pragma once
#include "diffzilla/pe_resources.hpp"
namespace diffzilla::diff
{
struct PeResourceCompareLimits {
    std::size_t retained_bytes = 64 * 1024 * 1024, work = 8000000, paths = 131072;
};
void validate_pe_resource_compare_limits(const PeResourceCompareLimits&);
struct PeResourceMatch {
    // Lossless length-framed path: I + uint32 ID, or N + uint32 unit count +
    // little-endian UTF-16 units per component. Names and numeric IDs differ.
    std::string key;
    std::optional<std::size_t> target, base; // data_entries() indices, when unique.
    std::size_t target_occurrences = 0, base_occurrences = 0;
    bool ambiguous = false;
    std::optional<bool> content_equal, declared_layout_equal, codepage_equal, reserved_equal;
};
struct PeResourceComparison {
    std::string target_sha256, base_sha256;
    std::optional<bool> raw_records_equal, tree_order_equal, resource_set_equal;
    std::optional<bool> directory_fields_equal, timestamps_equal;
    std::optional<bool> payload_content_equal, declared_payload_layout_equal;
    std::optional<bool> declared_payload_start_order_equal, codepages_equal, reserved_fields_equal;
    std::optional<std::uint64_t> matched_resources, target_only_resources, base_only_resources;
    std::optional<std::uint64_t> ambiguous_resources, equal_payloads, different_payloads, unknown_payloads;
    bool inventory_complete = false, limited = false;
    std::string problem;
    std::vector<PeResourceMatch> rows;
    // Conservative peak inventory and row charge, including temporary indexes.
    std::size_t retained_bytes = 4096;
};
// Independent raw records, ordered logical paths and by-key payload comparisons.
// Duplicate paths stay ambiguous. Shared physical storage never merges keys or
// earns extra byte credit. Bounded path expansion can be limited on a small DAG.
PeResourceComparison compare_pe_resources(const PeResourceLayout&, const PeResourceLayout&,
                                          const PeResourceCompareLimits& = {}, const NativeTaskControl* = nullptr);
struct PeResourceInspection {
    std::optional<PeResourceLayout> layout;
    std::string problem;
    bool limited = false;
};
struct PeResourceEvidence {
    PeResourceInspection target, base;
    std::optional<PeResourceComparison> comparison;
    std::string comparison_problem;
    bool comparison_limited = false;
};
std::string escaped_resource_path(std::string_view);
} // namespace diffzilla::diff
