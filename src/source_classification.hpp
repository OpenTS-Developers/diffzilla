#pragma once
#include "diffzilla/project.hpp"
#include "switch_storage_v2.hpp"

namespace diffzilla
{
class PostLinkPatchSet;
}
namespace diffzilla::detail {
struct SourceClassification {
    StableId evidence_id, reference_id, view_symbol;
    Rva source, view;
    std::uint64_t view_size = 0;
    std::string dependency_digest;
};
// Lower proof workspace admission; nested scopes cannot raise the native ceiling.
class ScopedSourceClassificationAdmission
{
  public:
    explicit ScopedSourceClassificationAdmission(std::size_t) noexcept;
    ~ScopedSourceClassificationAdmission();
    ScopedSourceClassificationAdmission(const ScopedSourceClassificationAdmission&) = delete;
    ScopedSourceClassificationAdmission& operator=(const ScopedSourceClassificationAdmission&) = delete;
    static std::size_t current() noexcept;

  private:
    std::size_t previous_;
    static thread_local std::size_t current_;
};
// Trusted worker reuse: bytes must be captured from this immutable mapping/image.
std::vector<SourceClassification>
reference_source_classifications_with_bytes(const ProjectReadView&, const PeImage&,
                                            const std::shared_ptr<const PostLinkPatchSet>&,
                                            const NativeTaskControl* = nullptr);
// Optional dependency references are an empty native output, never an input filter or allowlist.
std::vector<SourceClassification> reference_source_classifications(const Project&, const PeImage* = nullptr,
    const NativeTaskControl* = nullptr, std::set<StableId>* dependency_references = nullptr);
// Same native grammar, freshness and optional image proof; no Project materialization.
std::vector<SourceClassification> reference_source_classifications(const ProjectReadView&, const PeImage* = nullptr,
    const NativeTaskControl* = nullptr, std::set<StableId>* dependency_references = nullptr);
std::string prepare_reference_source_classification_v1(const Project&, const PeImage&, std::string_view reference,
    std::string_view detail, const NativeTaskControl* = nullptr);
std::string storage_proposal_contract(std::string_view, const NativeTaskControl* = nullptr);
// Opaque completed image-backed BEFORE facts, scoped to this exact immutable input.
struct SourceClassificationReproofBefore;
std::shared_ptr<const SourceClassificationReproofBefore> capture_source_classification_reproof_before(const Project&, const PeImage&,
    const NativeTaskControl* = nullptr);
SwitchReproofResult reprove_reference_source_classifications(const Project& before, const Project& post, const PeImage&,
    const SourceClassificationReproofBefore&, std::span<const SwitchReproofRoot>, SwitchProofBudget&);
} // namespace diffzilla::detail
