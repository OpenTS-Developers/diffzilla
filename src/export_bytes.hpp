#pragma once
#include "diffzilla/post_link_mapping.hpp"
namespace diffzilla::detail
{
void validate_structure_with_post_link_limits(const Project&, const NativeTaskControl*, const PostLinkMappingLimits&);
PostLinkMappingLimits export_mapping_limits(const Project&, const PeImage&, std::uint64_t staging_bytes,
                                            std::uint64_t held_bytes, const NativeTaskControl*);
// Families still lacking compiler-view replay. Exact supported storage and weak
// predicates verify chosen bytes; other reserved versions and replicas stay gated.
bool post_link_proof_evidence_kind(std::string_view) noexcept;
void validate_compiler_proof_basis(const Project&, const PostLinkPatchSet&, const NativeTaskControl*);
std::shared_ptr<const PostLinkPatchSet> capture_export_bytes(const Project&, const PeImage&,
                                                             std::uint64_t staging_bytes, std::uint64_t held_bytes,
                                                             const NativeTaskControl*);
// A compiler-byte view at original image coordinates. Raw image identity and
// observations stay with PeImage; no reconstructed executable is manufactured.
std::vector<std::byte> export_bytes(const PeImage&, const std::shared_ptr<const PostLinkPatchSet>&, Rva, std::uint64_t,
                                    const NativeTaskControl*);
} // namespace diffzilla::detail
