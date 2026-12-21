#pragma once

#include "diffzilla/allocation.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/reference.hpp"

#include <span>
#include <type_traits>
#include <utility>
#include <variant>

namespace diffzilla {

class ProjectEditor;
class ProjectReadView;

enum class EditMode { Update, Add, Remove };
struct ClearField {};
// An absent patch preserves the value; ClearField resets an optional value.
template<class T> using OptionalPatch = std::variant<std::monostate, T, ClearField>;

struct SymbolPatch {
    std::optional<std::string> name, display_name, contribution_id;
    OptionalPatch<Rva> rva;
    std::optional<SymbolBinding> binding;
    std::optional<SymbolKind> kind;
    OptionalPatch<std::uint64_t> size;
    std::optional<std::string> type_id, catalog_id, provenance;
    OptionalPatch<std::uint32_t> absolute_value;
    std::optional<std::uint32_t> lead;
    // The module that defines an absolute symbol; an empty string clears it.
    std::optional<StableId> absolute_module_id;
    // An update that sets a size past the allocation's end grows the allocation first,
    // under the rule of plan_symbol_growth. It refuses when the bytes are not free.
    bool grow = false;
};
struct ContributionPatch {
    std::optional<StableId> module_id, section_id;
    std::optional<Rva> rva;
    std::optional<std::uint64_t> size;
    std::optional<SectionKind> kind;
    OptionalPatch<std::uint32_t> alignment;
    std::optional<bool> comdat;
    std::optional<std::string> provenance;
    std::optional<bool> common;
};
struct SectionPatch {
    std::optional<std::string> name;
    std::optional<Rva> start;
    std::optional<std::uint64_t> end;
};
struct ModulePatch {
    std::optional<std::string> name, object_path;
    std::optional<ModuleOrigin> origin;
};
struct TypePatch {
    std::optional<std::string> name;
    OptionalPatch<std::uint64_t> size;
    OptionalPatch<std::uint32_t> alignment;
    std::optional<std::string> bundle;
};
struct RelocationPatch {
    std::optional<StableId> contribution_id;
    std::optional<Rva> source;
    std::optional<RelocationKind> kind;
    std::optional<StableId> target_id;
    std::optional<std::int64_t> addend;
    OptionalPatch<Rva> observed_target;
    std::optional<ReferenceState> state;
    std::optional<std::string> provenance;
    OptionalPatch<std::uint32_t> observed_absolute_value;
    // A library alias record whose default is the target. Empty clears the alias; another target without a new alias
    // clears it too.
    std::optional<StableId> alias_id;
};

template<class Patch> struct RecordOperation {
    StableId id;
    EditMode mode = EditMode::Update;
    Patch patch;
};
using SymbolOperation = RecordOperation<SymbolPatch>;
struct ContributionOperation {
    StableId id;
    EditMode mode = EditMode::Update;
    ContributionPatch patch;
    bool deliberate = false;
};
using SectionOperation = RecordOperation<SectionPatch>;
using ModuleOperation = RecordOperation<ModulePatch>;
using TypeOperation = RecordOperation<TypePatch>;
using RelocationOperation = RecordOperation<RelocationPatch>;

struct FoldGroupPatch {
    std::optional<StableId> body_symbol_id;
    std::optional<StableId> contribution_id;
    std::optional<Rva> start;
    std::optional<std::uint64_t> size;
    std::optional<StableId> evidence_id;
    std::optional<std::string> provenance;
};
struct FoldMemberPatch {
    std::optional<StableId> group_id;
    std::optional<std::string> declaration_key;
    std::optional<std::string> name;
    std::optional<std::string> scope;
    std::optional<SymbolBinding> binding;
    std::optional<std::uint64_t> size;
    std::optional<NameEvidence> name_evidence;
    std::optional<DeclarationStatus> declaration;
    std::optional<StableId> evidence_id;
    std::optional<std::string> provenance;
};
struct ComparisonUnitPatch {
    std::optional<StableId> module_id;
    std::optional<std::string> name;
    std::optional<std::string> object_path;
    std::optional<std::string> translation_unit;
    std::optional<std::string> source_view;
    std::optional<std::string> provenance;
};
struct FoldEmissionPatch {
    std::optional<StableId> member_id;
    std::optional<StableId> unit_id;
    std::optional<std::string> source_view;
    std::optional<bool> enabled;
    std::optional<bool> required;
    std::optional<std::string> provenance;
};
struct FoldReferenceChoicePatch {
    std::optional<StableId> reference_id;
    std::optional<StableId> unit_id;
    std::optional<FoldSourceContext> context;
    std::optional<StableId> source_id;
    std::optional<StableId> target_member_id;
    std::optional<StableId> evidence_id;
    std::optional<std::string> provenance;
};
using FoldGroupOperation = RecordOperation<FoldGroupPatch>;
using FoldMemberOperation = RecordOperation<FoldMemberPatch>;
using ComparisonUnitOperation = RecordOperation<ComparisonUnitPatch>;
using FoldEmissionOperation = RecordOperation<FoldEmissionPatch>;
using FoldReferenceChoiceOperation = RecordOperation<FoldReferenceChoicePatch>;
struct FoldVerifyOperation { StableId id; std::string expected_digest; };

struct RebindOperation { StableId id, to; };
struct DecideOperation { ReferenceFilter filter; ReferenceState state = ReferenceState::Accepted; };
struct SplitOperation { SplitRequest request; bool deliberate = false; };
struct SectionSplitOperation { SectionSplitRequest request; bool deliberate = false; };
struct MergeOperation { StableId id, next_id; };
struct ResizeOperation {
    StableId id;
    std::optional<Rva> start;
    std::optional<std::uint64_t> end;
    bool deliberate = false;
};
struct RemoveDiagnosticOperation { std::string code; StableId entity_id; };
struct MetadataOperation {
    MetadataKind kind = MetadataKind::Source;
    StableId id;
    EditMode mode = EditMode::Update;
    std::map<std::string, std::string> fields;
};

struct ClaimPatch {
    std::optional<StableId> section, replica_group, replica_slot;
    std::optional<Rva> start;
    std::optional<std::uint64_t> end;
    std::optional<std::string> owner, candidate_owner, reason;
    std::optional<ClaimContent> content;
};
struct ClaimGroupPatch {
    std::optional<std::string> label;
    std::optional<std::uint64_t> expected_copies;
    std::optional<StableId> former_group;
};
using ClaimOperation = RecordOperation<ClaimPatch>;
using ClaimGroupOperation = RecordOperation<ClaimGroupPatch>;
struct GradeOperation {
    GradeSubject subject_kind = GradeSubject::Symbol;
    StableId subject;
    GradeAxis axis = GradeAxis::Identity;
    std::optional<EvidenceGrade> grade;
    std::string basis;
    std::optional<std::string> asserted_owner, asserted_name;
    std::optional<std::uint64_t> start, end;
    std::string witness_kind, witness_key;
};
struct ClaimSelection {
    Rva start;
    std::uint64_t end = 0;
    StableId symbol;
};
struct SplitClaimOperation {
    StableId id;
    std::vector<ClaimSelection> ranges;
    std::vector<StableId> residual_ids;
};

using OperationData = std::variant<SymbolOperation, ContributionOperation, SectionOperation,
    ModuleOperation, TypeOperation, RelocationOperation, RebindOperation, DecideOperation,
    SplitOperation, SectionSplitOperation, MergeOperation, ResizeOperation,
    RemoveDiagnosticOperation, MetadataOperation, FoldGroupOperation, FoldMemberOperation, ComparisonUnitOperation, FoldEmissionOperation, FoldReferenceChoiceOperation, FoldVerifyOperation,
    ClaimOperation, ClaimGroupOperation, GradeOperation, SplitClaimOperation>;

class Operation {
public:
    template<class T> requires std::is_constructible_v<OperationData, T>
    Operation(T value) : data_(std::move(value)) {}
    const OperationData& data() const noexcept { return data_; }
private:
    OperationData data_;
};

struct OperationEffect {
    // IDs created by this operation, even if a later operation removes them.
    std::vector<StableId> created_ids;
    std::size_t decided_references = 0;
};
// A relocation that had a library alias before an edit and has none after it. A relocation that the edit removed is
// not in the list. OperationEffect does not tell this, because it is stored with drafts.
struct ClearedReferenceAlias {
    StableId reference_id, alias_id;
    friend bool operator==(const ClearedReferenceAlias&, const ClearedReferenceAlias&) = default;
};
// The relocations that have an alias, with it.
std::vector<ClearedReferenceAlias> reference_aliases(const Project&);
std::vector<ClearedReferenceAlias> reference_aliases(const ProjectReadView&);
// Those in before that have no alias any more, in the order of before.
std::vector<ClearedReferenceAlias> cleared_reference_aliases(std::vector<ClearedReferenceAlias> before, const Project& after);
std::vector<ClearedReferenceAlias> cleared_reference_aliases(std::vector<ClearedReferenceAlias> before, const ProjectReadView& after);

struct OperationResult {
    bool changed = false;
    std::vector<OperationEffect> effects;
};

// Resolve deterministic fold create IDs before retaining a replay intention.
Operation normalize_fold_operation(const Project&, const Operation&);

// Lifecycle fence for private candidates, including sealed service replay.
// Unchanged proof roots with structurally fresh digests may omit the image for
// unrelated edits; dependency changes need freshly reviewed image-backed roots.
// With an image, only the roots this edit can affect replay on it.
void validate_switch_storage_adoption(const Project& before, Project& candidate,
    const PeImage* image, const NativeTaskControl* control = nullptr,
    bool native_dependencies_changed = true);

// Applies one atomic history group; an optional digest checks the loaded base.
OperationResult apply_operations(ProjectEditor& editor, std::span<const Operation> operations,
                                 std::string description,
                                 std::optional<std::string_view> base_digest = std::nullopt,
                                 const PeImage* image = nullptr, const NativeTaskControl* control = nullptr);

} // namespace diffzilla
