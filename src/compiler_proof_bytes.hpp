#pragma once
#include "diffzilla/post_link_mapping.hpp"
namespace diffzilla::detail
{
struct ProjectReadFields;
// Trusted synchronous reuse only. The supplied capture must already belong to
// this exact immutable Project/image, as held by export or preview contexts.
// Nested scopes restore the previous binding and never retain a PE copy.
class ScopedCompilerProofBytes
{
  public:
    ScopedCompilerProofBytes(const Project&, const PeImage&, std::shared_ptr<const PostLinkPatchSet>);
    ~ScopedCompilerProofBytes();
    ScopedCompilerProofBytes(const ScopedCompilerProofBytes&) = delete;
    ScopedCompilerProofBytes& operator=(const ScopedCompilerProofBytes&) = delete;
    static const std::shared_ptr<const PostLinkPatchSet>* lookup(const Project&, const PeImage&) noexcept;

  private:
    const Project* project_;
    const PeImage* image_;
    std::shared_ptr<const PostLinkPatchSet> bytes_;
    const ScopedCompilerProofBytes* previous_;
    static thread_local const ScopedCompilerProofBytes* current_;
};

// Empty without the feature. Otherwise bind exact declaration cells, sorted by
// stable row ID. This is a dependency fact, not an image-backed verification.
std::string compiler_proof_declaration_digest(const Project&, const NativeTaskControl* = nullptr);
std::string compiler_proof_declaration_digest(const ProjectReadView&, const NativeTaskControl* = nullptr);
std::string compiler_proof_declaration_digest(const ProjectReadFields&, const NativeTaskControl* = nullptr);
// Own one source-bound compiler view under a combined model/capture admission.
// Existing project/image storage is borrowed. Stop-only control prevents caller
// observers from replacing those inputs while they are being read.
std::shared_ptr<const PostLinkPatchSet> capture_compiler_proof_bytes(const Project&, const PeImage&,
                                                                     const NativeTaskControl* = nullptr,
                                                                     std::size_t working_bytes = 256 * 1024 * 1024);
std::shared_ptr<const PostLinkPatchSet> capture_compiler_proof_bytes(const ProjectReadView&, const PeImage&,
                                                                     const NativeTaskControl* = nullptr,
                                                                     std::size_t working_bytes = 256 * 1024 * 1024);
} // namespace diffzilla::detail
