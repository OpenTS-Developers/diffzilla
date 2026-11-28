#pragma once
#include "diffzilla/post_link.hpp"
#include "switch_storage_budget.hpp"

namespace diffzilla::detail
{
// Internal chosen-byte read. The caller owns/admitted the immutable capture;
// this ledger admits the returned bytes and all transient read workspace.
// Raw PE backing/identity remain authoritative. No observers run while inputs
// are borrowed, and unknown compiler bytes never fall back to runtime bytes.
std::vector<std::byte> read_storage_proof_bytes(const PeImage&, const PostLinkPatchSet*, Rva, std::uint64_t,
                                                SwitchProofBudget&);
} // namespace diffzilla::detail
