#pragma once
#include "diff_project.hpp"
#include "diffzilla/diff_weak_declarations.hpp"
#include "diffzilla/post_link_mapping.hpp"
#include "diffzilla/weak.hpp"
#include "weak_decision_index.hpp"
#include <set>
#include <tuple>

namespace diffzilla::diff
{
// One comparison run's weak reads. The image-checked weak model of a revision is read once, and each unit's
// whole-mapping name checks run once, instead of once for every compared symbol. A different revision or image
// replaces what is kept. One run uses it from one thread at a time.
struct ProjectWeakReads {
    ProjectReadView model;
    std::string image_sha256;
    std::shared_ptr<const PostLinkPatchSet> bytes;
    std::optional<detail::WeakDecisionIndex> decisions;
    std::set<std::tuple<WeakUnitKind, std::string, bool>> checked_units;
    std::size_t captures = 0; // how many times the weak model was read and checked
};
// Applies explicit saved expressions to this exact retained unit/occurrence.
// Original bytes and canonical reference records remain unchanged. This does
// not resolve a link, produce an export plan or materialize the project.
void apply_project_weak_projections(SymbolInput&, const ProjectReadView&, const PeImage&, const Listing&,
                                    const ComparisonUnit&, const FoldEmission*, const FoldGroup*,
                                    const NativeTaskControl* = nullptr, const ProjectReplicaRoutes* = nullptr,
                                    ProjectWeakReads* = nullptr, detail::FunctionStorageReads* = nullptr,
                                    ReplicaRouteReads* = nullptr);

struct ProjectWeakDeclarationsData;
// Immutable weak metadata over one retained revision. Image and Listing passed
// to unit() must describe that revision for the duration of the call.
class ProjectWeakDeclarations
{
  public:
    ProjectWeakDeclarations(const ProjectWeakDeclarations&) = default;
    ProjectWeakDeclarations& operator=(const ProjectWeakDeclarations&) = default;
    static ProjectWeakDeclarations prepare(const ProjectReadView&, const NativeTaskControl* = nullptr);
    std::span<const WeakExternalDeclaration> known() const noexcept;
    WeakDeclaration declaration(std::string_view exact_declaration_id, const PeImage&, const Listing&,
                                const NativeTaskControl* = nullptr) const;
    std::size_t recorded_count(std::string_view exact_unit_id, const NativeTaskControl* = nullptr) const;
    // A run that compares many units passes its weak reads and storage reads, so each unit does not read and check
    // the whole mapping again.
    std::vector<WeakDeclaration> unit(std::string_view exact_unit_id, const PeImage&, const Listing&,
                                      const NativeTaskControl* = nullptr, ProjectWeakReads* = nullptr,
                                      detail::FunctionStorageReads* = nullptr) const;

  private:
    explicit ProjectWeakDeclarations(std::shared_ptr<const ProjectWeakDeclarationsData> data) : data_(std::move(data))
    {
    }
    std::shared_ptr<const ProjectWeakDeclarationsData> data_;
};
// Unit-level raw records additionally check recognized, defined value names.
// Undefined fallback payloads remain link dependencies, not observed values.
std::vector<WeakDeclaration> checked_object_weak_declarations(const Object&, const NativeTaskControl* = nullptr);

} // namespace diffzilla::diff
