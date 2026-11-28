#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/task.hpp"
#include <memory>

namespace diffzilla
{
enum class PostLinkLocation { File, Rva };
struct PostLinkPatch {
    StableId id;
    PostLinkLocation location = PostLinkLocation::Rva;
    std::uint64_t offset = 0, size = 0;
    // Missing means known patch location, unknown pre-link bytes. Never zero-fill.
    std::optional<std::vector<std::byte>> preimage;
    std::string note;
};
struct PostLinkLimits {
    std::size_t image_bytes = 128 * 1024 * 1024, preimage_bytes = 64 * 1024 * 1024;
    std::size_t working_bytes = 256 * 1024 * 1024, read_bytes = 64 * 1024 * 1024;
    std::size_t patches = 65536, sections = 4096, parts = 131072, work = 8000000;
};
struct PostLinkPart {
    std::uint64_t file_offset = 0, patch_offset = 0, size = 0;
};
struct PostLinkPatchInfo {
    StableId id;
    PostLinkLocation location;
    std::uint64_t offset, size;
    std::string note, observed_sha256;
    std::optional<std::string> preimage_sha256;
    // Logical patch order; adjacent RVAs need not be adjacent file bytes.
    std::vector<PostLinkPart> backing;
};
struct PostLinkUse {
    StableId id;
    std::uint64_t bytes = 0;
};
struct PreLinkRead {
    std::vector<std::byte> bytes;
    std::string image_sha256, patch_set_sha256;
    std::vector<PostLinkUse> uses;
};
struct PostLinkIntersection {
    std::size_t record = 0;
    std::uint64_t offset = 0, patch_offset = 0, size = 0;
    bool preimage_known = false;
    bool operator==(const PostLinkIntersection&) const = default;
};
struct PostLinkRange {
    std::string image_sha256, patch_set_sha256;
    PostLinkLocation location = PostLinkLocation::File;
    std::uint64_t offset = 0, size = 0;
    // patch_offset in backing is relative to this range, not the patch record.
    std::vector<PostLinkPart> backing;
    std::vector<PostLinkIntersection> intersections;
};
struct PostLinkPatchData;
class PostLinkPatchSet
{
  public:
    PostLinkPatchSet(const PostLinkPatchSet&) = default;
    PostLinkPatchSet& operator=(const PostLinkPatchSet&) = default;
    const std::string& image_sha256() const noexcept;
    const std::string& sha256() const noexcept;
    std::span<const PostLinkPatchInfo> records() const noexcept;
    std::optional<std::span<const std::byte>> preimage(std::size_t index) const;
    // Conservative owned capture/temporary accounting, excludes caller's PE.
    std::size_t retained_bytes() const noexcept;

  private:
    explicit PostLinkPatchSet(std::shared_ptr<const PostLinkPatchData> data) : data_(std::move(data)) {}
    std::shared_ptr<const PostLinkPatchData> data_;
    friend PostLinkPatchSet capture_post_link_patches(const PeImage&, std::string_view, std::span<const PostLinkPatch>,
                                                      const PostLinkLimits&, const NativeTaskControl*);
    friend PostLinkRange inspect_post_link_range(const PeImage&, const PostLinkPatchSet&, PostLinkLocation,
                                                 std::uint64_t, std::uint64_t, const PostLinkLimits&,
                                                 const NativeTaskControl*);
    friend PreLinkRead read_pre_link(const PeImage&, const PostLinkPatchSet&, PostLinkLocation, std::uint64_t,
                                     std::uint64_t, const PostLinkLimits&, const NativeTaskControl*);
};
void validate_post_link_limits(const PostLinkLimits&);
// Source-bound authored evidence, not proof of compiler intent. Physical overlap
// (including File/Rva aliases) refuses; BSS/gaps never acquire invented backing.
// Reads complete before observers run. No whole-image copy or artifact IO.
PostLinkPatchSet capture_post_link_patches(const PeImage&, std::string_view image_sha256,
                                           std::span<const PostLinkPatch>, const PostLinkLimits& = {},
                                           const NativeTaskControl* = nullptr);
// Metadata-only indexed lookup. Unknown preimages remain visible. No byte buffer
// or per-record scan; record indices refer to the captured set named by its hash.
PostLinkRange inspect_post_link_range(const PeImage&, const PostLinkPatchSet&, PostLinkLocation, std::uint64_t offset,
                                      std::uint64_t size, const PostLinkLimits& = {},
                                      const NativeTaskControl* = nullptr);
// Disjoint reads work with unknown preimages; any intersecting unknown refuses.
// Returns owned bytes and patch IDs; never changes the original or mapping.
PreLinkRead read_pre_link(const PeImage&, const PostLinkPatchSet&, PostLinkLocation, std::uint64_t offset,
                          std::uint64_t size, const PostLinkLimits& = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla
