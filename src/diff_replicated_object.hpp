#pragma once
#include <set>
#include <limits>
#include "diff_replicated_adoption.hpp"
namespace diffzilla::detail
{
struct ReplicatedExportRules;
struct ExportContext;
} // namespace diffzilla::detail
namespace diffzilla::diff
{
struct ReplicatedObjectGroup {
    StableId group, review;
    ReplicatedPolicy policy = ReplicatedPolicy::PerUnit;
    std::string data_digest, lifecycle_digest, comparison_digest;
    int generation = 0;
    bool operator==(const ReplicatedObjectGroup&) const = default;
};
struct ReplicatedObjectOmission {
    StableId group, copy, symbol, owner, unit;
    Rva start;
    std::uint64_t size = 0;
};
struct ReplicatedObjectRoleOmission {
    StableId group, role, copy, entity, owner, unit;
    ReplicatedRoleKind kind = ReplicatedRoleKind::Initializer;
    ReplicatedEntityKind entity_kind = ReplicatedEntityKind::Symbol;
    Rva start;
    std::uint64_t size = 0;
};
struct ReplicatedObjectAlias {
    StableId group, placement, copy, symbol, output_symbol;
    StableId original_owner, home_symbol, home_owner, home_unit;
    std::string name;
    Rva original_start, home_start;
    std::uint64_t size = 0;
    StableId representative;
};
struct ReplicatedObjectLimits {
    std::size_t groups = 4096, visits = 64000000;
    // The project is already in memory when this is read, so its size refuses nothing unless a test lowers it.
    std::size_t project_bytes = std::numeric_limits<std::size_t>::max();
    // What the source's indexes may add to the project and image it holds; those count on top of this.
    std::size_t retained_bytes = 512 * 1024 * 1024;
    // What the projection's own records may hold; a limit left at this default grows with the mapping.
    std::size_t projection_bytes = 128 * 1024 * 1024;
};
// A group whose recorded policy no longer matches its review (Model D, D10 and D20): it is not applied, so its copies
// and roles compare as recorded, and its rows say why. Members are its copies' symbols and its roles' entities.
struct ReplicatedStaleGroup {
    StableId group;
    std::string linkage_name, reason;
    std::vector<StableId> members;
    bool operator==(const ReplicatedStaleGroup&) const = default;
};
struct ReplicatedObjectSummary {
    StableId unit;
    ExportMode mode = ExportMode::Unfolded;
    std::string image_sha256;
    std::vector<ReplicatedObjectGroup> groups;
    std::vector<ReplicatedCopy> copies;
    std::vector<ReplicatedObjectOmission> omissions;
    std::vector<ReplicatedObjectRoleOmission> role_omissions;
    std::vector<ReplicatedObjectAlias> aliases;
    ReplicatedWeakDataSummary weak;
    std::size_t visits = 0, project_bytes = 0;
    std::uint64_t projection_bytes = 0, retained_bytes = 0;
    std::vector<ReplicatedStaleGroup> stale;
};
struct ReplicatedRouteReads {
    std::set<StableId, std::less<>> symbol_names, switch_symbols;
    std::map<std::string, std::string, std::less<>> review_facts;
};
class ReplicaGroupStore;
// Reviewed rules used by both comparison and export. Export builds its own COFF indexes afterwards.
ReplicatedObjectSummary prepare_replicated_rules(const ProjectReadView&, const std::shared_ptr<const PeImage>&, ExportMode,
                                                ReplicatedObjectLimits, detail::ReplicatedExportRules&,
                                                const NativeTaskControl*,
                                                ReplicatedRouteReads* reads = nullptr,
                                                ReplicaGroupStore* store = nullptr);
struct ReplicatedObjectData;
class ReplicatedObjectPreparation
{
  public:
    ReplicatedObjectPreparation(const ReplicatedObjectPreparation&) noexcept = default;
    ReplicatedObjectPreparation& operator=(const ReplicatedObjectPreparation&) noexcept = default;
    const PreparedModuleExport& prepared() const noexcept;
    const ReplicatedObjectSummary& summary() const noexcept;
    bool is_current(const ProjectReadView&, const PeImage&) const noexcept;

  private:
    std::shared_ptr<const ReplicatedObjectData> data_;
    explicit ReplicatedObjectPreparation(std::shared_ptr<const ReplicatedObjectData> d) : data_(std::move(d)) {}
    friend class ReplicatedObjectSource;
};
struct ReplicatedSourceData;
// One immutable reviewed source and one set of native indexes, reusable across
// units. This remains preparation; package publication needs its own provenance
// contract and admission.
class ReplicatedObjectSource
{
  public:
    ReplicatedObjectSource(const ReplicatedObjectSource&) noexcept = default;
    ReplicatedObjectSource& operator=(const ReplicatedObjectSource&) noexcept = default;
    const ReplicatedObjectSummary& summary() const noexcept;
    const detail::ExportContext& indexes() const noexcept;
    const detail::ReplicatedExportRules& rules() const noexcept;
    bool is_current(const ProjectReadView&, const PeImage&) const noexcept;
    PreparedModuleExport prepare_unit(StableId, const ExportOptions& = {}, const NativeTaskControl* = nullptr) const;
    ReplicatedObjectPreparation object(StableId, const ExportOptions& = {}, const NativeTaskControl* = nullptr) const;

  private:
    std::shared_ptr<const ReplicatedSourceData> data_;
    ReplicatedObjectSource(ProjectReadView, std::shared_ptr<const PeImage>, std::shared_ptr<const Project>,
                           detail::ReplicatedExportRules, ReplicatedObjectSummary, ReplicatedObjectLimits,
                           const NativeTaskControl*);
    friend ReplicatedObjectSource prepare_replicated_source(ProjectReadView, std::shared_ptr<const PeImage>, ExportMode,
                                                            ReplicatedObjectLimits, const NativeTaskControl*);
};
ReplicatedObjectSource prepare_replicated_source(ProjectReadView, std::shared_ptr<const PeImage>,
                                                 ExportMode = ExportMode::Unfolded, ReplicatedObjectLimits = {},
                                                 const NativeTaskControl* = nullptr);

// Explicit object preparation of current stored reviewed intent. This does not
// change native rows, publish a package, execute a build or certify runtime
// equivalence. Unsupported contextual/lifecycle dispositions remain refusals.
ReplicatedObjectPreparation prepare_replicated_object(ProjectReadView, std::shared_ptr<const PeImage>, StableId unit,
                                                      ExportOptions = {}, ReplicatedObjectLimits = {},
                                                      const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
