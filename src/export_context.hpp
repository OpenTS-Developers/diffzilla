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
// For each comparison unit an export writes, the clashes of its own definitions: an absolute definition is in the
// object with its module's layout, and a fold emission is in its own unit's object.
using ExportNameClashes = std::map<StableId, std::vector<Diagnostic>, std::less<>>;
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
    // For each library alias name, the lowest ID of its records. Empty when no relocation has an alias.
    std::map<std::string_view, std::string_view> alias_records;
    // What the units this export writes define under those names. Null when a unit is prepared as the only one.
    std::optional<std::map<std::string, std::string, std::less<>>> alias_definitions;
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
    // The clashes of the units this export writes. Without them, a unit is prepared as the only one.
    std::optional<ExportNameClashes> name_clashes;
};
// Native saved snapshots already carry structural validation; selection must
// not reconstruct preimages before capture/staging admission.
std::vector<ComparisonUnit> select_snapshot_comparison_units(const ProjectSnapshot&,std::string_view,const ExportOptions&);
ExportContext make_export_context(const Project&, const NativeTaskControl* = nullptr);
ExportContext make_export_context(const Project&,const PeImage&,const ExportOptions&,const NativeTaskControl* = nullptr);
PreparedModuleExport prepare_unit_export(const Project&, std::string_view unit, const PeImage&, const ExportOptions&,
                                         const NativeTaskControl*, const ExportContext&);
// An absolute definition and a fold emission of one name clash when the selected units write both. One pass over the
// units and emissions gives the clashes of the whole export; a project without absolute definitions needs none.
ExportNameClashes export_name_clashes(const Project&, const ExportContext&, const ExportOptions&,
                                      std::span<const ComparisonUnit> selected, const NativeTaskControl*);
// The external definitions that the selected units write under the name of a library alias in alias_records, each with
// a description of the definition.
std::map<std::string, std::string, std::less<>> export_alias_definitions(const Project&, const ExportContext&,
    const ExportOptions&, std::span<const ComparisonUnit> selected, const NativeTaskControl*);
void add_name_clashes(std::vector<Diagnostic>&, const ExportNameClashes&, std::string_view unit);
// The two diagnostics of such a clash: the first for the absolute definition, the second for the emission.
std::pair<Diagnostic, Diagnostic> fold_name_clash(const ProjectSymbol& absolute, const FoldEmission&, std::string_view emission_module);
// Records that export_name_clashes has visited on this thread, for tests of its cost.
std::size_t export_name_clash_work() noexcept;
// Sorts diagnostics by severity, code, entity, module and message, and removes repeated ones.
void sort_diagnostics(std::vector<Diagnostic>&);
// check_project for a project whose structure the caller has already validated.
// Dependency-only checks admit the exact roots and their allocations without
// checking unrelated source fields or claiming to verify their code/layout proofs.
// For an export, the clashes of absolute definitions with fold emissions depend on the selected units, so the
// caller adds them from export_name_clashes.
std::vector<Diagnostic> check_validated_project(const Project&, std::string_view module_id, const PeImage*,
                                                const NativeTaskControl*, std::vector<FunctionSwitchStorage>*,
                                                std::span<const std::string_view> dependency_roots = {},
                                                bool dependencies_only = false,
                                                std::shared_ptr<const PostLinkPatchSet> compiler = {},
                                                bool for_export = false);
} // namespace diffzilla::detail
