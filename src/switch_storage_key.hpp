#pragma once
#include "switch_storage_budget.hpp"

namespace diffzilla::detail {
// Conservative proof-input projection only, not a validation/serialization seal.
// Excludes Project.root/files/digest and ProjectReference.file/line. Everything
// else, including Module.file and all auxiliary ordering/raw cells, is retained.
std::string switch_proof_input_key(const Project&, SwitchProofBudget&);
} // namespace diffzilla::detail
