#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/task.hpp"
#include <filesystem>
#include <set>

namespace diffzilla
{
enum class AlignmentStatus { Proposed, Current, Interval, Conflict, Unexplained, ProofBound };
std::string_view alignment_status(AlignmentStatus) noexcept;

struct AlignmentResult {
    StableId contribution;
    Rva start;
    std::uint32_t lower = 1, upper = 1;     // evidence interval, powers of two
    std::uint32_t gap = 0;                  // unowned bytes directly before the contribution
    std::uint32_t fill = 0;                 // owned fill before those: contributions with no symbol, all fill bytes
    std::string gap_kind;                   // none, zero, int3, filler or other
    std::optional<std::uint32_t> mapped, rebuilt, proposed;
    AlignmentStatus status = AlignmentStatus::Interval;
};
struct AlignmentSummary {
    std::vector<AlignmentResult> contributions;
    std::size_t proposed = 0, current = 0, intervals = 0, conflicts = 0, unexplained = 0, proof_bound = 0;
    std::vector<std::string> notes; // why some evidence was not available
};

// True when every byte decodes to a 32-bit instruction without architectural
// effect: nop forms, mov/xchg of a register with itself, or lea r,[r+0] without
// an index. Flag-setting instructions are never filler.
bool code_filler(std::span<const std::byte> bytes);

// Alignment evidence for contributions (4.15/6.4). The upper bound is the largest
// power of two dividing the start; an unowned fill run of length r directly
// before it bounds the alignment below by the smallest power of two above r.
// Fill is calculated: a contribution with no symbol and nothing but fill bytes
// counts towards r, unless that would put the bound above the start's own limit,
// since it may then be real data.
// A proposal needs a single-valued interval or a paired rebuilt section whose
// declared alignment lies inside it (the section defining the contribution's
// first symbol in ROOT/module object path). Declared alignments are only checked.
// Stored proofs (data views, source classifications, switch/comparison storage)
// digest their contributions' alignment: such a proposal is reported as
// proof-bound and not applied, so no proof silently becomes stale.
AlignmentSummary review_alignment(const Project& project, const PeImage& image,
                                  const std::filesystem::path* rebuilt_root = nullptr,
                                  std::string_view module_id = {}, const NativeTaskControl* control = nullptr);
// The allocations that stored proofs depend on: a superset, because a proof reports the relocations that it read and not
// what it did with them.
std::set<StableId> proof_allocations(const Project& project, const PeImage& image, const NativeTaskControl* control = nullptr);
// Applies proposals with one alignment evidence row each; changed contributions refuse.
void apply_alignment(Project& draft, const PeImage& image, const AlignmentSummary& summary);
std::string alignment_report(const AlignmentSummary&);
} // namespace diffzilla
