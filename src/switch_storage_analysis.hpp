#pragma once
#include "code_analysis.hpp"
#include "switch_storage_budget.hpp"
#include "storage_padding.hpp"
#include "storage_proof_bytes.hpp"

namespace diffzilla::detail {
struct SwitchLookup {
    StableId reference_id;
    Rva field, start;
    std::vector<std::byte> bytes;
};
struct SwitchDispatch {
    StableId reference_id;
    Rva field, start;
    std::size_t slots = 0;
    std::vector<Rva> destinations;
};
struct SwitchAnalysisResult {
    std::set<std::uint32_t> heads;
    std::map<std::uint32_t, InstructionFact> instructions;
};
SwitchAnalysisResult prove_switch_storage_code(const PeImage&, const FunctionSwitchStorage&,
    const std::vector<SwitchDispatch>&, const std::vector<SwitchLookup>&, SwitchProofBudget&,
    const PostLinkPatchSet* compiler = nullptr);
SwitchAnalysisResult prove_comparison_storage_code(const PeImage&, const FunctionSwitchStorage&,
    const std::vector<SwitchDispatch>&, const std::vector<SwitchLookup>&, SwitchProofBudget&,
    const PostLinkPatchSet* compiler = nullptr);
} // namespace diffzilla::detail
