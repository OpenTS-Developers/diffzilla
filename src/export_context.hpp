#pragma once
#include "data_view.hpp"
#include "diffzilla/post_link.hpp"
#include "weak_decision_index.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/weak.hpp"
#include "diffzilla/grouped_sections.hpp"
#include <memory>
#include <span>
#include <set>
#include <tuple>
#include <map>
#include <string_view>
#include <vector>

namespace diffzilla::detail {
class ReplicatedExportProjection;
// Read-only indexes shared by every unit of one export. Building one validates
// the project structure, so a unit preparation need not repeat it.
struct ExportContext {
    std::shared_ptr<const PostLinkPatchSet> post_link;
    const Project* post_link_project = nullptr;
    std::uint64_t post_link_charge = 0;
    std::map<std::string_view, const Contribution*> contributions;
    std::map<std::string_view, const ProjectSymbol*> symbols;
    std::map<std::string_view, const LogicalSection*> sections;
    std::map<std::string_view, const FoldGroup*> groups;
    std::map<std::string_view, const FoldMember*> members;
    std::map<std::string_view, const ProjectReference*> references;
    // Each list keeps project table order. module_contributions holds a module's
    // contributions; module_symbols holds symbols owned by them; module_sources
    // holds accepted references whose source contribution belongs to the module;
    // module_anchor_targets holds accepted anchor references whose target
    // contribution belongs to it. reference_choices lists fold choices by reference.
    std::map<std::string_view, std::vector<const Contribution*>> module_contributions;
    std::map<std::string_view, std::vector<const ProjectSymbol*>> module_symbols;
    // Absolute symbols by the module that defines them.
    std::map<std::string_view, std::vector<const ProjectSymbol*>> module_absolutes;
    std::map<std::string_view, std::vector<const ProjectReference*>> module_sources, module_anchor_targets;
    std::map<std::string_view, std::vector<const FoldReferenceChoice*>> reference_choices;
    using WeakScope = std::pair<WeakUnitKind, std::string_view>;
    using WeakProjectionKey = std::tuple<WeakUnitKind, std::string_view, std::string_view,
                                         FoldSourceContext, std::string_view>;
    // Shared ownership keeps these indexes valid when the export context is copied.
    std::shared_ptr<const WeakExternalModel> weak;
    std::shared_ptr<const WeakDecisionIndex> weak_decisions;
    std::map<WeakScope, std::vector<const WeakExternalDeclaration*>> weak_units;
    std::map<std::string_view, const WeakExternalDeclaration*> weak_declarations;
    std::map<WeakProjectionKey, const WeakReferenceProjection*> weak_projections;
    std::map<std::string_view, const WeakReferenceProjection*> weak_projection_ids;
    std::map<std::string_view, const WeakOrdinaryOverride*> ordinary_override_ids;
    std::set<std::string_view> explicit_weak_modules;
    // Sorted accepted four-byte source fields, shared across unit preparations.
    std::shared_ptr<const std::vector<std::uint32_t>> weak_literal_fields;
    std::uint64_t weak_charge = 0;
    const ReplicatedExportProjection* replicated = nullptr;
    // Reviewed grouped COFF names by contribution; null without the feature.
    std::shared_ptr<const GroupedSectionNames> grouped;
    std::uint64_t replicated_charge = 0, replicated_names = 0;
    // Longest unit-independent text of any reference, symbol or fold member.
    std::optional<std::uint64_t> reference_text, symbol_text, member_text;
    // Completed checks of this exact immutable project/image, including empty results.
    std::shared_ptr<const OrdinaryDataViewProofs> data_proofs;
    std::uint64_t data_proof_charge = 0;
    // Comparison units this export writes; empty for the preparation of one unit by itself.
    std::set<StableId, std::less<>> selected_units;
};
// What an export writes: its options and the IDs of its selected comparison units.
struct ExportWrites {
    const ExportOptions& options;
    const std::set<StableId, std::less<>>& units;
};
// Native saved snapshots already carry structural validation; selection must
// not reconstruct preimages before capture/staging admission.
std::vector<ComparisonUnit> select_snapshot_comparison_units(const ProjectSnapshot&,std::string_view,const ExportOptions&);
ExportContext make_export_context(const Project&, const NativeTaskControl* = nullptr);
ExportContext make_export_context(const Project&,const PeImage&,const ExportOptions&,const NativeTaskControl* = nullptr);
PreparedModuleExport prepare_unit_export(const Project&, std::string_view unit, const PeImage&, const ExportOptions&,
                                         const NativeTaskControl*, const ExportContext&);
// check_project for a project whose structure the caller has already validated.
// Dependency-only checks admit the exact roots and their allocations without
// checking unrelated source fields or claiming to verify their code/layout proofs.
// For an export, an absolute definition and a fold emission of one name clash only when it writes both.
std::vector<Diagnostic> check_validated_project(const Project&, std::string_view module_id, const PeImage*,
                                                const NativeTaskControl*, std::vector<FunctionSwitchStorage>*,
                                                std::span<const std::string_view> dependency_roots = {},
                                                bool dependencies_only = false,
                                                std::shared_ptr<const PostLinkPatchSet> compiler = {},
                                                const ExportWrites* written = nullptr);
} // namespace diffzilla::detail
