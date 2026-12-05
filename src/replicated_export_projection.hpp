#pragma once
#include "diffzilla/project.hpp"
#include "diffzilla/replicated.hpp"
#include "diffzilla/weak.hpp"
#include <map>
#include <memory>
namespace diffzilla::diff
{
class ReplicatedObjectSource;
}
namespace diffzilla::detail
{
struct ReplicatedExportDefinition {
    StableId group, home_symbol, home_owner, home_unit;
    std::string name;
    Rva home_start;
    std::uint64_t size = 0;
    bool operator==(const ReplicatedExportDefinition&) const = default;
};
struct ReplicatedExportAlias {
    StableId group, placement, copy, source_symbol, symbol, output_symbol;
    StableId home_symbol, home_owner, home_unit;
    std::string name;
    Rva original_start, home_start;
    std::uint64_t size = 0;
    StableId representative;
    bool operator==(const ReplicatedExportAlias&) const = default;
};
struct ReplicatedExportWeak {
    StableId group, declaration, fallback, output_symbol, unit;
    WeakUnitKind unit_kind = WeakUnitKind::Module;
    std::string name, fallback_name;
    std::uint32_t search = 0;
    Rva home_start;
    bool operator==(const ReplicatedExportWeak&) const = default;
};
struct ReplicatedExportCut {
    StableId group, copy, symbol, owner, unit;
    Rva start;
    std::uint64_t size = 0;
    bool operator==(const ReplicatedExportCut&) const = default;
};
// A lifecycle role of an omitted copy: its initializer, destructor or helper function, or its .CRT$XCU slot.
// Under a Single policy it has no rebuilt counterpart by design.
struct ReplicatedExportRoleCut {
    StableId group, role, copy, entity, owner, unit;
    ReplicatedRoleKind kind = ReplicatedRoleKind::Initializer;
    ReplicatedEntityKind entity_kind = ReplicatedEntityKind::Symbol;
    Rva start;
    std::uint64_t size = 0;
    bool operator==(const ReplicatedExportRoleCut&) const = default;
};
struct ReplicatedExportRules {
    ExportMode mode = ExportMode::Unfolded;
    std::string image_sha256;
    std::map<StableId, ReplicatedExportDefinition, std::less<>> definitions;
    std::vector<ReplicatedExportCut> cuts;
    std::vector<ReplicatedExportRoleCut> role_cuts;
    std::map<StableId, ReplicatedExportWeak, std::less<>> weak;
    std::map<StableId, ReplicatedExportAlias, std::less<>> aliases;
    bool operator==(const ReplicatedExportRules&) const = default;
};
// A private immutable source for object preparation, not package publication.
// Its factory retains the exact reviewed model; callers cannot attach rules to
// a different mutable Project or manufacture admission from saved checksums.
class ReplicatedExportProjection
{
  public:
    const Project& project() const noexcept { return *project_; }
    const ReplicatedExportRules& rules() const noexcept { return rules_; }

  private:
    std::shared_ptr<const Project> project_;
    ReplicatedExportRules rules_;
    ReplicatedExportProjection(std::shared_ptr<const Project> project, ReplicatedExportRules rules)
        : project_(std::move(project)), rules_(std::move(rules))
    {
    }
    friend class diffzilla::diff::ReplicatedObjectSource;
};
struct ExportContext;
ExportContext make_replicated_export_context(const ReplicatedExportProjection&,const PeImage&,std::uint64_t,const NativeTaskControl*);
PreparedModuleExport prepare_replicated_unit_export(const ReplicatedExportProjection&, std::string_view unit,
                                                    const PeImage&, const ExportOptions&, const NativeTaskControl*,
                                                    const ExportContext&);
} // namespace diffzilla::detail
