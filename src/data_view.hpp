#pragma once
#include "diffzilla/project.hpp"
#include "diffzilla/project_read.hpp"
#include "switch_storage_v2.hpp"
#include <map>

namespace diffzilla
{
class PostLinkPatchSet;
}
namespace diffzilla::detail
{
struct OrdinaryDataView {
    StableId evidence_id, owner_id, view_id, contribution_id, module_id;
    Rva owner_rva, view_rva;
    std::uint64_t owner_size = 0, byte_offset = 0;
    std::optional<std::uint64_t> extent;
    std::string dependency_digest;
};
struct OrdinaryDataViewLayout {
    StableId evidence_id, owner_id;
    Rva owner_rva;
    std::uint64_t owner_size = 0, byte_offset = 0;
    std::optional<std::uint64_t> extent;
    std::size_t view_count = 0;
    bool is_owner = false;
};
// Presentation of an already structurally validated stored relation, selected
// by exact symbol ID. Does not materialize the revision or establish another
// image proof. Unknown view extents stay unknown; the owner only bounds preview.
std::optional<OrdinaryDataViewLayout> ordinary_data_view_layout(const ProjectReadView&, std::string_view symbol_id,
                                                                const NativeTaskControl* = nullptr);

// Each stored view's owner and its place in the owner, from the relations themselves.
std::map<StableId, std::pair<StableId, std::uint64_t>, std::less<>> ordinary_data_view_owners(const ProjectReadView&,
                                                                                              const NativeTaskControl* = nullptr);

// Admission can only lower the native data-proof ceiling. Nested scopes restore it.
class ScopedDataViewAdmission
{
  public:
    explicit ScopedDataViewAdmission(std::size_t) noexcept;
    ~ScopedDataViewAdmission();
    ScopedDataViewAdmission(const ScopedDataViewAdmission&) = delete;
    ScopedDataViewAdmission& operator=(const ScopedDataViewAdmission&) = delete;
    static std::size_t current() noexcept;

  private:
    std::size_t previous_;
    static thread_local std::size_t current_;
};
// Opaque completed image-backed checks. Keep the shared receipt alive while
// reading its span; it borrows the exact immutable Project/image identities.
struct OrdinaryDataViewProofs;
std::shared_ptr<const OrdinaryDataViewProofs>
capture_ordinary_data_view_proofs(const Project&, const PeImage&, const std::shared_ptr<const PostLinkPatchSet>&,
                                  std::size_t working_bytes, const NativeTaskControl* = nullptr);
std::span<const OrdinaryDataView> ordinary_data_view_records(const std::shared_ptr<const OrdinaryDataViewProofs>&,
                                                             const Project&, const PeImage&);
std::size_t ordinary_data_view_proof_bytes(const std::shared_ptr<const OrdinaryDataViewProofs>&) noexcept;
class ScopedOrdinaryDataViewProofs
{
  public:
    ScopedOrdinaryDataViewProofs(const Project&, const PeImage&, std::shared_ptr<const OrdinaryDataViewProofs>);
    ~ScopedOrdinaryDataViewProofs();
    ScopedOrdinaryDataViewProofs(const ScopedOrdinaryDataViewProofs&) = delete;
    ScopedOrdinaryDataViewProofs& operator=(const ScopedOrdinaryDataViewProofs&) = delete;
    static const std::shared_ptr<const OrdinaryDataViewProofs>* lookup(const Project&, const PeImage&);

  private:
    const Project* project_;
    const PeImage* image_;
    std::shared_ptr<const OrdinaryDataViewProofs> proofs_;
    const ScopedOrdinaryDataViewProofs* previous_;
    static thread_local const ScopedOrdinaryDataViewProofs* current_;
};
// Reuses only a complete image-backed receipt of these exact immutable inputs.
void validate_ordinary_data_views(const Project&, const PeImage*, const NativeTaskControl* = nullptr);

// Optional dependency references are an empty native output, never an input filter or allowlist.
std::vector<OrdinaryDataView> ordinary_data_views(const Project&, const PeImage* = nullptr,
                                                  const NativeTaskControl* = nullptr,
                                                  std::set<StableId>* dependency_references = nullptr);
// Stable IDs whose names are part of a verified data view's metadata digest; no compiler or image reads.
std::set<StableId, std::less<>> ordinary_data_view_symbol_dependencies(const Project&, const NativeTaskControl* = nullptr);
// Same native grammar, dependency closure and image checks without flattening.
std::vector<OrdinaryDataView> ordinary_data_views(const ProjectReadView&, const PeImage* = nullptr,
                                                  const NativeTaskControl* = nullptr,
                                                  std::set<StableId>* dependency_references = nullptr);
// Trusted internal capture reuse; caller binds bytes to this exact retained model.
std::vector<OrdinaryDataView> ordinary_data_views_with_bytes(const ProjectReadView&, const PeImage&,
                                                             const std::shared_ptr<const PostLinkPatchSet>&,
                                                             const NativeTaskControl* = nullptr);
std::string prepare_ordinary_data_view_v1(const Project&, const PeImage&, std::string_view owner,
                                          std::string_view detail, const NativeTaskControl* = nullptr);
// Opaque completed image-backed BEFORE facts, scoped to this exact immutable input.
struct OrdinaryDataViewReproofBefore;
std::shared_ptr<const OrdinaryDataViewReproofBefore>
capture_ordinary_data_view_reproof_before(const Project&, const PeImage&, const NativeTaskControl* = nullptr);
SwitchReproofResult reprove_ordinary_data_views(const Project& before, const Project& post, const PeImage&,
                                                const OrdinaryDataViewReproofBefore&,
                                                std::span<const SwitchReproofRoot>, SwitchProofBudget&);
} // namespace diffzilla::detail
