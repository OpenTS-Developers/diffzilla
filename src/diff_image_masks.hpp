#pragma once
#include "diff_project.hpp"
#include <utility>
namespace diffzilla::diff
{
// Small, sealed provenance captured while the container is available. Keeping
// it does not retain an archive's bytes or permit a later path lookup.
class MaskInputOrigin
{
  public:
    static MaskInputOrigin capture(const Object&);
    static MaskInputOrigin capture(const Object&, const Archive&, std::size_t member);
    const std::string& object_sha256() const noexcept { return object_; }
    const std::string& input_sha256() const noexcept { return input_; }
    const std::string& member_identity() const noexcept { return member_; }
    std::uint64_t payload_offset() const noexcept { return offset_; }
    std::optional<std::uint64_t> payload_size() const noexcept { return size_; }

  private:
    friend class ImageInputSnapshot;
    std::string object_, input_, member_;
    std::uint64_t offset_ = 0;
    std::optional<std::uint64_t> size_;
    MaskInputOrigin(std::string object, std::string input, std::string member, std::uint64_t offset,
                    std::optional<std::uint64_t> size)
        : object_(std::move(object)), input_(std::move(input)), member_(std::move(member)), offset_(offset), size_(size)
    {
    }
};
class ImageDecisionIndex;
struct ImageMaskPair {
    StableId target;
    std::size_t base_index = 0;
    // More than one accepted definition has this same raw geometry.
    bool repeated = false;
};
struct ImageMaskContext {
    // Actual captured input unit; empty means unbound or ambiguous. Never infer
    // it from the selected target's current owner.
    StableId unit;
    // Already accepted Mode B pairings for requested symbol anchors. Missing or
    // ambiguous pairings supply no anchor. The binder does not pair by name.
    std::vector<ImageMaskPair> pairs;
    // `unit` is an object's key, not a unit: the object has no unit.
    bool object = false;
    using AnchorIndex = std::map<StableId, std::vector<ImageMaskPair>, std::less<>>;
    std::shared_ptr<const AnchorIndex> anchors;
};
// Consume all caller geometry before progress callbacks, retain source handles,
// and adopt resolved options only after successful completion. Original-image
// anchors stay global; base anchors retain their real COFF storage domains.
ProjectMaskBinding bind_image_masks(CompareOptions&, const ProjectReadView&, const PeImage&, const Object&,
                                    std::size_t base_symbol, const SymbolInput& target, const SymbolInput& base,
                                    const MaskInputOrigin&, const ImageMaskContext&, std::optional<bool> enabled = {},
                                    const NativeTaskControl* = nullptr, const ImageDecisionIndex* = nullptr);
} // namespace diffzilla::diff
