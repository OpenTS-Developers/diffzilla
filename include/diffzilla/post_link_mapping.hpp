#pragma once
#include "diffzilla/post_link.hpp"
#include "diffzilla/project_read.hpp"

namespace diffzilla
{
// Schema 3, required feature post-link-patches = 1. Stored in ordinary mapping
// evidence, not diff settings: declarations and bounded preimage blocks.
bool is_post_link_evidence_kind(std::string_view) noexcept;
struct PostLinkMappingLimits {
    std::size_t patches = 65536, blocks = 131072, preimage_bytes = 64 * 1024 * 1024;
    std::size_t working_bytes = 256 * 1024 * 1024, work = 8000000;
};
struct PostLinkMappingData;
class PostLinkMapping
{
  public:
    PostLinkMapping(const PostLinkMapping&) = default;
    PostLinkMapping& operator=(const PostLinkMapping&) = default;
    const std::string& image_sha256() const noexcept;
    std::span<const PostLinkPatch> patches() const noexcept;
    std::size_t retained_bytes() const noexcept;
    std::size_t visited_records() const noexcept;

  private:
    explicit PostLinkMapping(std::shared_ptr<const PostLinkMappingData> data) : data_(std::move(data)) {}
    std::shared_ptr<const PostLinkMappingData> data_;
    friend PostLinkMapping post_link_mapping(const Project&, const PostLinkMappingLimits&, const NativeTaskControl*);
    friend PostLinkMapping post_link_mapping(const ProjectReadView&, const PostLinkMappingLimits&,
                                             const NativeTaskControl*);
};
struct PostLinkReferenceAudit {
    Rva source;
    RelocationKind kind = RelocationKind::Dir32;
    ReferenceState decision = ReferenceState::Unresolved;
    std::optional<TargetValue> target;
    std::int64_t addend = 0;
    std::string image_sha256, patch_set_sha256;
    std::vector<StableId> patches;
    std::uint32_t original_value = 0;
    // Encoded four-byte fields, not symbol addresses. Unknowns stay absent.
    std::optional<std::uint32_t> compiler_value, expected_value;
    std::optional<bool> observations_match, intent_matches;
    bool invalid_intent = false;
};
// Raw saved observations are checked against raw input. Accepted symbolic intent
// is independently checked against complete preimages. Rejected/unresolved
// fields remain numeric and gain no symbolic authority. No mapping mutation.
PostLinkReferenceAudit audit_post_link_reference(const PeImage&, const PostLinkPatchSet&, const ProjectReference&,
                                                 std::optional<TargetValue>, const PostLinkLimits& = {},
                                                 const NativeTaskControl* = nullptr);
// No flattening, filesystem IO or PE copy. Missing blocks, gaps/overlaps, wrong
// hashes, unknown versions/fields and missing or out-of-source provenance refuse. Physical
// backing and cross-domain aliases are checked by capture_post_link_patches.
// All source reads finish before progress observers; returned preimages are owned.
PostLinkMapping post_link_mapping(const Project&, const PostLinkMappingLimits& = {},
                                  const NativeTaskControl* = nullptr);
PostLinkMapping post_link_mapping(const ProjectReadView&, const PostLinkMappingLimits& = {},
                                  const NativeTaskControl* = nullptr);
} // namespace diffzilla
