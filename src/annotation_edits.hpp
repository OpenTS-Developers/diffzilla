#pragma once

#include "diffzilla/operations.hpp"

namespace diffzilla::detail {
MetadataOperation annotation_metadata(const ClaimOperation&);
MetadataOperation annotation_metadata(const ClaimGroupOperation&);
OperationEffect apply_grade(Project&, const GradeOperation&);
void erase_subject_annotations(Project&, GradeSubject, std::string_view);
OperationEffect split_claim(Project&, const SplitClaimOperation&, const PeImage*);
void validate_split_symbols(const Project&, const SplitClaimOperation&);
}
