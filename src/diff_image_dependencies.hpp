#pragma once
#include "diffzilla/project_read.hpp"
#include <memory>
#include <optional>
namespace diffzilla::diff
{
struct ImageRevisionChangeData;
struct ImageInputDependencyData;
// Object results also check the effective replica routes and weak size reads.
enum class ImageRevisionCheck { Mapping, ObjectResults };
class ImageRevisionChanges
{
  public:
    const ProjectReadView& before() const noexcept { return before_; }
    const ProjectReadView& after() const noexcept { return after_; }
    bool full() const noexcept;
    // Global coverage, Locate and not-built observations are unaffected only
    // for this conservative class of metadata edits. Input proofs are still required.
    bool global_observations_unchanged() const noexcept;
    std::string_view reason() const noexcept;
    std::size_t symbol_changes() const noexcept;
    std::size_t reference_changes() const noexcept;
    std::size_t owner_changes() const noexcept;
    std::span<const StableId> module_label_changes() const noexcept;
    bool labels_only() const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    ProjectReadView before_, after_;
    std::shared_ptr<const ImageRevisionChangeData> data_;
    friend ImageRevisionChanges image_revision_changes(const ProjectReadView&, const ProjectReadView&, std::size_t,
                                                       const NativeTaskControl*, ImageRevisionCheck);
    friend class ImageInputDependencies;
};
// Values own read-set storage. Source capabilities are explicit and must be
// charged/deduplicated separately by the eventual unit scheduler.
class ImageInputDependencies
{
  public:
    ImageInputDependencies() noexcept = default;
    bool known() const noexcept;
    bool matches_input(std::size_t index) const noexcept
    {
        return known() && !definition_index_ && input_index_ == index;
    }
    bool matches_definition(std::size_t index) const noexcept { return known() && definition_index_ == index; }
    std::string_view reason() const noexcept;
    const ProjectReadView& source() const noexcept { return source_; }
    std::size_t retained_bytes() const noexcept;
    // Disk evidence. Its source digest is checked by the result store's key.
    std::string serialize() const;
    static ImageInputDependencies restore(std::string_view, const ProjectReadView&);
    // A successful advance proves only normalized mapping dependencies stable.
    // It does not rebind a serialized manifest, bypass input/config epochs or
    // authorize publishing a result with its old generation/provenance.
    std::optional<ImageInputDependencies> advance(const ImageRevisionChanges&,
                                                  const NativeTaskControl* = nullptr) const;

  private:
    ProjectReadView source_;
    std::shared_ptr<const ImageInputDependencyData> data_;
    std::size_t input_index_ = 0;
    std::optional<std::size_t> definition_index_;
    friend struct ImageDependencyBuilder;
    friend class ImageObjectMappingSizes;
};
// Whole families cover changes other than sizes. This index narrows extent
// reads to the proof's identities, owners, spellings and address intervals.
class ImageObjectMappingSizes
{
  public:
    explicit ImageObjectMappingSizes(const ProjectReadView&, const NativeTaskControl* = nullptr);
    std::string digest(const ImageInputDependencies&, const NativeTaskControl* = nullptr) const;
  private:
    struct Data;
    std::shared_ptr<const Data> data_;
};
// How many size digests were computed rather than reused for the same proof and revision.
std::uint64_t image_object_mapping_size_passes() noexcept;
struct ImageReportDependencyData;
struct ImageReportReplayAccess;
class ImageReportDependencies
{
  public:
    bool known() const noexcept { return bool(data_); }
    ImageInputDependencies for_input(std::size_t index) const;
    const ProjectReadView& source() const noexcept { return source_; }
    std::size_t retained_bytes() const noexcept;

  private:
    ProjectReadView source_;
    std::shared_ptr<const ImageReportDependencyData> data_;
    friend struct ImageDependencyBuilder;
    friend struct ImageReportReplayAccess;
};
ImageRevisionChanges image_revision_changes(const ProjectReadView&, const ProjectReadView&,
                                            std::size_t change_limit = 4096, const NativeTaskControl* = nullptr,
                                            ImageRevisionCheck = ImageRevisionCheck::Mapping);
} // namespace diffzilla::diff
