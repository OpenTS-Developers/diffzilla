#pragma once
#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/project_read.hpp"
namespace diffzilla::diff
{
struct ProjectByteCacheWork {
    std::uint64_t captures = 0, hits = 0, data_checks = 0, data_hits = 0, classification_checks = 0,
                  classification_hits = 0, storage_checks = 0, storage_hits = 0, weak_checks = 0, weak_hits = 0;
};
// One read-worker-owned entry. Immutable metadata identity permits reuse across
// mapping edits; a miss releases the prior entry before allocating a replacement.
class ProjectByteCache
{
  public:
    explicit ProjectByteCache(std::size_t working_bytes = 256 * 1024 * 1024) : working_bytes_(working_bytes) {}
    std::shared_ptr<const PostLinkPatchSet> capture(const ProjectReadView&, const PeImage&,
                                                    const NativeTaskControl* = nullptr);
    void reset() noexcept;
    ProjectByteCacheWork work() const noexcept { return work_; }
    std::shared_ptr<const PostLinkPatchSet> patches() const noexcept { return ready_ ? patches_ : nullptr; }

  private:
    std::size_t working_bytes_;
    ProjectByteCacheWork work_;
    ProjectRecords<CsvDocument> metadata_;
    std::string project_, image_, image_sha256_;
    unsigned schema_ = 0;
    bool metadata_proof_ = false, data_views_ = false, classifications_ = false, storage_ = false,
         weak_ = false, changed_ = false, ready_ = false;
    ProjectReadView data_revision_, classification_revision_, storage_revision_, weak_revision_;
    std::shared_ptr<const PostLinkPatchSet> patches_;
};
} // namespace diffzilla::diff
