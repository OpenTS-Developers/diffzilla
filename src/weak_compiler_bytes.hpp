#pragma once
#include "diffzilla/weak.hpp"
#include "diffzilla/post_link_mapping.hpp"
namespace diffzilla::detail
{
// Private image-backed weak predicate foundation. The supplied capture must
// belong to this exact mapping/image. Raw observations audit original words;
// current canonical/projected arithmetic audits compiler words. All weak source
// contexts are checked. This does not admit metadata, authorize publication or
// resolve a link. Inputs are borrowed without caller progress callbacks.
WeakExternalModel weak_externals_with_bytes(const Project&, const PeImage&,
    const std::shared_ptr<const PostLinkPatchSet>&, WeakModelLimits = {},
    std::size_t working_bytes = 128u * 1024 * 1024, const NativeTaskControl* = nullptr);
WeakExternalModel weak_externals_with_bytes(const ProjectReadView&, const PeImage&,
    const std::shared_ptr<const PostLinkPatchSet>&, WeakModelLimits = {},
    std::size_t working_bytes = 128u * 1024 * 1024, const NativeTaskControl* = nullptr);
// One image-backed admission and its immutable byte source. Consumers use the
// original image for observations and this source for current intent. The
// aggregate shares the existing combined working-byte admission.
struct WeakContextCapture {
    WeakExternalModel model;
    std::shared_ptr<const PostLinkPatchSet> bytes;
};
WeakContextCapture capture_weak_context(const Project&, const PeImage&,
    WeakModelLimits = {}, std::size_t working_bytes = 128u * 1024 * 1024,
    const NativeTaskControl* = nullptr);
WeakContextCapture capture_weak_context(const ProjectReadView&, const PeImage&,
    WeakModelLimits = {}, std::size_t working_bytes = 128u * 1024 * 1024,
    const NativeTaskControl* = nullptr);
// Image consumer adapter. Preserve the existing original-metadata behavior
// without post-link knowledge; otherwise audit compiler fields and enforce the
// current whole-project proof-family policy. No borrowing progress callbacks.
WeakExternalModel weak_externals_for_context(const Project&, const PeImage&,
    WeakModelLimits = {}, std::size_t working_bytes = 128u * 1024 * 1024,
    const NativeTaskControl* = nullptr);
WeakExternalModel weak_externals_for_context(const ProjectReadView&, const PeImage&,
    WeakModelLimits = {}, std::size_t working_bytes = 128u * 1024 * 1024,
    const NativeTaskControl* = nullptr);
} // namespace diffzilla::detail
