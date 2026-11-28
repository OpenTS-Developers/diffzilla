#pragma once
#include "diffzilla/resource_file.hpp"
#include "diffzilla/diff_pe_resources.hpp"
namespace diffzilla::diff
{
struct ResourceInput {
    std::string id;
    ResourceFile file;
};
struct ResourceInputIdentity {
    std::string id, sha256;
};
struct ResourceInputLocation {
    std::size_t input = 0, record = 0;
};
struct ResourceInputMatch {
    std::string key;
    std::size_t input_occurrences = 0, image_occurrences = 0;
    std::optional<ResourceInputLocation> input;
    std::optional<std::size_t> image;
    std::optional<std::uint32_t> declared_image_rva, declared_image_size;
    std::optional<PeResourceState> image_payload_state;
    bool ambiguous = false;
    std::optional<bool> content_equal;
};
struct ResourceInputCompareLimits {
    // Additional indexes/rows beyond already-owned immutable inputs.
    std::size_t retained_bytes = 128 * 1024 * 1024, work = 16000000, inputs = 4096, records = 131072;
    PeResourceCompareLimits image;
};
void validate_resource_input_compare_limits(const ResourceInputCompareLimits&);
struct ResourceInputComparison {
    std::string image_sha256;
    std::vector<ResourceInputIdentity> inputs;
    std::optional<bool> declared_key_multiset_equal, payload_content_equal;
    // Nondecreasing PE payload starts in supplied file/record order. Equal
    // starts are allowed; neither this nor the supplied list proves link order.
    std::optional<bool> record_order_compatible;
    std::optional<std::uint64_t> matched_keys, input_only_keys, image_only_keys, ambiguous_keys;
    std::optional<std::uint64_t> equal_payloads, different_payloads, unknown_payloads;
    std::uint64_t order_comparisons = 0, equal_start_pairs = 0;
    bool inventory_complete = false, limited = false;
    std::string problem;
    std::vector<ResourceInputMatch> rows;
    std::size_t retained_bytes = 4096;
};
struct CapturedResourceInputs {
    std::string manifest_sha256, image_sha256;
    bool image_pinned = false;
    std::vector<ResourceInput> inputs;
    std::vector<std::string> declared_paths;
    std::size_t retained_bytes = 0;
};
struct ResourceInputEvidence {
    bool selected = false;
    std::optional<CapturedResourceInputs> capture;
    std::optional<ResourceInputComparison> comparison;
    std::string capture_problem, comparison_problem;
    bool capture_limited = false, comparison_limited = false;
};
// Exact framed identities and initialized payload evidence only. Supplied RES
// inputs are observations, not final linker selection or full-image score.
// Duplicates (including repeated files and PE ancestors) remain ambiguous even
// when values match. Source-only flags are not guessed from linked PE records.
// Copies handles, IDs, limits and observer before callbacks; no input IO.
ResourceInputComparison compare_resource_inputs(std::span<const ResourceInput>, const PeResourceLayout&,
                                                const ResourceInputCompareLimits& = {},
                                                const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
