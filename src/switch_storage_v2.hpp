#pragma once
#include "diffzilla/project.hpp"
#include "diffzilla/project_read.hpp"
#include <exception>
#include <map>
#include <set>

namespace diffzilla { class PostLinkPatchSet; }
namespace diffzilla::detail {
struct SwitchProofBudget;
struct SwitchProofReusePolicy {
    std::size_t owner_steps = 262144, aggregate_steps = 16777216;
    std::size_t staging_bytes = 128u * 1024 * 1024, retained_bytes = 64u * 1024 * 1024;
    std::size_t field_bytes = 4096, envelope_bytes = 65536;
    unsigned implementation = 1;
    bool operator==(const SwitchProofReusePolicy&) const = default;
};
// Completed proof-subroutine values only, scoped to one active budget invocation.
void enable_switch_proof_reuse(SwitchProofBudget&, const PeImage&, const SwitchProofReusePolicy& = {});
// Internal read-only differential probes; no service/public request exposes them.
struct SwitchDependencyProbe { std::string digest, framed_bytes; };
SwitchDependencyProbe switch_dependency_probe(const Project&, std::string_view owner, std::string_view detail,
    SwitchProofBudget&, bool scan_oracle, bool candidate_references = false);
// What each strict-v2 or comparison-v1 evidence row's digest is on this model, over
// one index the rows share, each owner paying only for its own relation. An empty
// digest is a row the model refuses or a row after it, which validation reports.
// Running out of budget throws: it says nothing about the row, and the caller must
// not take it for a digest that differs.
std::vector<std::string> switch_dependency_digests(const Project&, std::span<const std::vector<std::string>* const> rows, SwitchProofBudget&);
// A stored proof whose digest no longer matches the mapping.
class StaleStorageProof : public ValidationError { public: using ValidationError::ValidationError; };
// The project's strict-v2 and comparison-v1 evidence rows, borrowed from it.
std::vector<const std::vector<std::string>*> storage_proof_rows(const Project&, const NativeTaskControl* = nullptr);
// A symbol as it was and as an edit leaves it, with another size.
struct ResizedSymbol { const ProjectSymbol* before = nullptr; const ProjectSymbol* after = nullptr; };
// How strict-v2 and comparison-v1 proofs use resized symbols: Inside when an old or new extent
// overlaps an owner's storage, Referenced when only a reference of an owner's proof targets the
// symbol. One pass over the project's references, whatever the number of proofs. A row it cannot
// read has no use here; validation reports that row.
enum class StorageSizeUse { None, Referenced, Inside };
StorageSizeUse storage_size_use(const Project&, std::span<const std::vector<std::string>* const> rows,
    std::span<const ResizedSymbol>, const NativeTaskControl* = nullptr);
struct SwitchReferenceSelectionProbe {
    std::vector<std::uint32_t> ordinals;
    bool indexed = false;
    std::size_t construction_steps = 0, query_steps = 0, staging_bytes = 0;
};
SwitchReferenceSelectionProbe switch_reference_selection_probe(const Project&, std::uint64_t start, std::uint64_t end,
    const std::set<StableId>& identities, std::string_view owner, bool dependency, SwitchProofBudget&, bool epoch_wrap = false);
SwitchDependencyProbe switch_dependency_frame_probe(std::span<const std::string>, SwitchProofBudget&);
SwitchDependencyProbe switch_auxiliary_selection_probe(const Project&, const std::set<StableId>& symbols,
    const std::set<StableId>& references, std::set<StableId> sources, SwitchProofBudget&, bool scan_oracle);
struct SwitchReproofRoot {
    StableId owner_id, evidence_id;
    std::string detail;
};
struct SwitchReproofResult {
    std::vector<SwitchReproofRoot> updates;
    std::vector<StableId> affected_evidence_ids;
};
// Trusted worker reuse: bytes must belong to this exact immutable mapping/image.
// Verify every strict-v2 and comparison-v1 root over one bounded index and ledger.
// Does not authorize publication and never materializes a Project.
void verify_function_storage_with_bytes(const ProjectReadView&, const PeImage&,
    const std::shared_ptr<const PostLinkPatchSet>&, std::size_t working_bytes,
    const NativeTaskControl* = nullptr);
// Image-backed exact function owner over immutable retained records.
// Optional supplied bytes must belong to this exact immutable mapping/image;
// the selected predicate still runs in full and grants no publication authority.
std::optional<FunctionSwitchStorage> function_storage_layout(const ProjectReadView&, const PeImage&,
    std::string_view owner, const NativeTaskControl* = nullptr,
      const std::shared_ptr<const PostLinkPatchSet>* = nullptr,
      std::set<StableId, std::less<>>* named_symbols = nullptr);
// Select an exact declared table/selector/alias ID; return its verified parent.
// Neither addresses nor names establish membership. Normal owner reads stay separate.
std::optional<FunctionSwitchStorage> function_storage_member_layout(const ProjectReadView&, const PeImage&,
    std::string_view member, const NativeTaskControl* = nullptr);
// Owner and member reads for one report over an immutable mapping and image.
// Only symbols that strict-v2 or comparison-v1 evidence names as an
// owner, or as a table, selector or alias member, can have a layout; the names
// are indexed once, and the others are skipped. When the features or roster
// would refuse every read, nothing is skipped. Each first read runs in full with
// its own budget; repeating it replays the result, a refusal included. A member
// reuses its owner's proof only when the owner search plus that proof's measured
// usage stays inside every budget limit, so the combined read could not differ.
class FunctionStorageReads {
public:
    FunctionStorageReads(const ProjectReadView&, const PeImage&, const NativeTaskControl* = nullptr);
    std::optional<FunctionSwitchStorage> owner(std::string_view, const NativeTaskControl* = nullptr);
    std::optional<FunctionSwitchStorage> member(std::string_view, const NativeTaskControl* = nullptr);
private:
    struct Read {
        std::optional<FunctionSwitchStorage> layout;
        std::exception_ptr refusal;
        // Owner steps before the proof's last reset add to the member's owner search.
        std::size_t steps = 0, unreset_owner_steps = 0, staging_peak = 0, retained = 0;
    };
    const Read& owner_read(std::string_view, const NativeTaskControl*);
    std::optional<std::optional<FunctionSwitchStorage>> shared_member(std::string_view, const NativeTaskControl*);
    ProjectReadView model_;
    const PeImage& image_;
    bool indexed_ = false;
    std::set<StableId, std::less<>> owners_, members_;
    std::map<StableId, Read, std::less<>> owner_reads_, member_reads_;
};
// Existing strict-v2 and comparison-v1 roots retain their exact family/topology.
// The caller globally validates before, retains every root during prerequisites,
// then adopts detail-only updates and runs unchanged final validation. Its outer
// ScopedSwitchProofBudget covers all three phases with this same ledger.
SwitchReproofResult reprove_switch_storage_v2(const Project& before, const Project& post, const PeImage&,
    std::span<const SwitchReproofRoot>, SwitchProofBudget&);
void validate_switch_storage_features(const Project&, const NativeTaskControl* = nullptr);
void validate_switch_storage_features(const ProjectReadView&, const NativeTaskControl* = nullptr);
// Checks the structure and dependency digest of every strict-v2 and comparison-v1
// relation, then returns the layouts of one module's owners, or of all owners when
// `module` is empty. Those owners' byte proofs run only when an image is given.
std::vector<FunctionSwitchStorage> function_switch_storage_v2(
    const Project&, const PeImage*, std::string_view module, const NativeTaskControl*);
struct SwitchAdoptionReplay { std::size_t replayed = 0, reused = 0; };
// The image half of adopting `candidate` over `before`, for callers that have run
// the structural pass on `candidate`, which re-derives every relation and digest.
// Replays each strict-v2 and comparison-v1 root that is new, whose row changed, or
// that a change between the models can reach, including what its digest does not
// frame. The others keep the standing of their reviewed row: this does not re-prove
// `before`. A whole-project image check replays every relation, and a module check
// or export replays that module's: see "What adoption replays" in project-format.md.
SwitchAdoptionReplay replay_changed_switch_storage_v2(const Project& before, const Project& candidate,
    const PeImage&, const NativeTaskControl* = nullptr);
// The same, after the image checks of the other proof families.
SwitchAdoptionReplay replay_changed_function_storage(const Project& before, const Project& candidate,
    const PeImage&, const NativeTaskControl* = nullptr);
} // namespace diffzilla::detail
