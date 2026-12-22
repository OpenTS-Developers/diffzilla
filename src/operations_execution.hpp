#pragma once
#include "diffzilla/allocation.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/project_read.hpp"
#include "editor_execution.hpp"
#include <optional>

namespace diffzilla::detail {
// Private transaction building blocks. Callers must finish allocation/source,
// ownership adoption and ProjectEditor validation before exposing a candidate.
struct OperationExecution {
    std::vector<OperationEffect> effects;
    std::vector<StableId> accepted_conflicts;
};
OperationExecution execute_operation_sequence(Project&, std::span<const Operation>,
    const PeImage*, const NativeTaskControl*);
void validate_operation_sequence(const Project& before, const Project& candidate,
    const OperationExecution&);

// Shared typed-batch steps: request admission, update-only scope eligibility,
// and the complete candidate execution/conflict/source/proof-adoption gate.
void admit_typed_request(std::string_view description, std::optional<std::string_view> base_digest,
    std::string_view loaded_digest, std::span<const Operation> operations, const NativeTaskControl* control);
std::optional<EditorChangeScope> typed_update_scope(std::span<const Operation> operations);
bool typed_native_dependencies(std::span<const Operation> operations);
std::vector<OperationEffect> execute_typed_candidate(const Project& before,
    Project& candidate, std::span<const Operation> compiled, const PeImage* image, const NativeTaskControl* control,
    bool native_dependencies_changed);
// Whether the project records a strict-v2 or comparison-v1 storage proof.
bool has_storage_proofs(const Project&);
// Whether one of those proofs can depend on the symbol names, kinds and sizes an edit changed.
// Reads no proof digest. It may miss a dependency: validation then refuses the stale proof.
bool storage_proofs_may_change(const Project& before, const Project& candidate, const NativeTaskControl*);

// Exact typed Update semantics shared by table-backed revisions: identity
// checks, field patching/text validation and symbol preconditions with the
// same refusal messages as execute_operation_sequence.
void require_typed_update_id(std::string_view id);
[[noreturn]] void refuse_missing_typed_id(std::string_view id);
void patch_typed_update(Module& record, const ModulePatch& patch);
void patch_typed_update(ProjectSymbol& record, const SymbolPatch& patch);
void check_symbol_update(const ProjectReadView& model, const ProjectSymbol& current, const ProjectSymbol& replacement);
// diffzilla::create_symbol's checks and derived identity over a revision; the
// returned record has its ID and is not yet inserted.
ProjectSymbol prepare_created_symbol(const ProjectReadView& model, ProjectSymbol record);
// diffzilla::remove_symbol's refusals over a revision. Returns whether releasing
// the identity leaves every diagnostic and auxiliary row unchanged.
bool check_symbol_removal(const ProjectReadView& model, std::string_view id, const ReferenceTargetCounts* targets = nullptr);
// diffzilla::split_contribution's refusals, derived tail identity and changes over
// a revision: the shortened head, the tail, and the symbols and references at
// or after the split point (borrowed from the model) that move to the tail.
struct SplitPlan {
    Contribution head, tail;
    std::vector<const ProjectSymbol*> symbols;
    std::vector<const ProjectReference*> references;
};
// `rows` (optional) indexes the model, so owned references are visited directly.
SplitPlan prepare_split(const ProjectReadView& model, const SplitRequest& request, const AllocationRowIndex* rows = nullptr);
// The GUI's allocation gate for a split's group: the tail may not newly cross
// its section or overlap another allocation (no allocation is deliberate).
void check_split_conflicts(const ProjectReadView& model, const SplitPlan& plan);
// diffzilla::merge_contributions' refusals over a revision, with the merged head
// and the rows naming the erased allocation (borrowed from the model). Empty
// when releasing the erased identity would change diagnostics or auxiliary rows.
struct MergePlan {
    Contribution head;
    const Contribution* next = nullptr;
    std::vector<const ProjectSymbol*> symbols;
    std::vector<const ProjectReference*> references;
};
std::optional<MergePlan> prepare_merge(const ProjectReadView& model, std::string_view id, std::string_view next_id,
                                       const AllocationRowIndex* rows = nullptr);
// diffzilla::create_contribution's checks and derived identity over a revision.
Contribution prepare_created_contribution(const ProjectReadView& model, Contribution record);
// diffzilla::update_contribution's checks over a revision; the caller replaces the row.
void check_contribution_update(const ProjectReadView& model, const Contribution& replacement);
// check_allocation_changes for a group that only adds or replaces `written`
// allocations of `before` (sections and other allocations unchanged).
void check_allocation_rows(const ProjectReadView& before, std::span<const Contribution> written,
                           const std::vector<StableId>& deliberate);
} // namespace diffzilla::detail
