#pragma once

#include "diffzilla/operations.hpp"

namespace diffzilla::detail {
MetadataOperation annotation_metadata(const ClaimOperation&);
MetadataOperation annotation_metadata(const ClaimGroupOperation&);
OperationEffect apply_grade(Project&, const GradeOperation&);
void erase_subject_annotations(Project&, GradeSubject, std::string_view);
// The claim's RVA range before a split. The split's symbols are checked against it once the batch is done.
struct SplitClaimRange { std::uint64_t start = 0, end = 0; };
OperationEffect split_claim(Project&, const SplitClaimOperation&, const PeImage*, SplitClaimRange* original = nullptr);
// Each range must be its symbol's extent clipped to the claim's original range.
void validate_split_symbols(const Project&, const SplitClaimOperation&, SplitClaimRange original);
}
