#pragma once
#include "diffzilla/fold.hpp"
#include "diffzilla/post_link.hpp"
namespace diffzilla::detail
{
inline constexpr std::size_t fold_diagnostic_limit = 4096;
// Saved rows already have line limits. Programmatic Project inputs may have
// larger IDs: do not repeat them in each diagnostic navigation field.
inline std::string_view fold_diagnostic_id(std::string_view id) noexcept
{
    return id.size() <= 4096 ? id : std::string_view{};
}
// Trusted internal reuse only: export contexts bind the exact Project pointer;
// live caches bind retained metadata identity. Public previews capture current
// evidence themselves, never accept an arbitrary caller-supplied patch set.
FoldVerification preview_fold_with_bytes(const Project&, const PeImage&, std::string_view,
                                         const std::shared_ptr<const PostLinkPatchSet>&, const NativeTaskControl*);
FoldVerification preview_fold_with_bytes(const ProjectReadView&, const PeImage&, std::string_view,
                                         const std::shared_ptr<const PostLinkPatchSet>&, const NativeTaskControl*);
std::vector<Diagnostic> fold_span_with_bytes(const Project&, const PeImage&, const FoldGroup&,
                                             const std::shared_ptr<const PostLinkPatchSet>&, const NativeTaskControl*);
std::vector<Diagnostic> fold_span_with_bytes(const ProjectReadView&, const PeImage&, const FoldGroup&,
                                             const std::shared_ptr<const PostLinkPatchSet>&, const NativeTaskControl*);
} // namespace diffzilla::detail
