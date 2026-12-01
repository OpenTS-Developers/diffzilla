#pragma once
#include "diff_replicated_facts.hpp"
#include "diff_replicated_policy.hpp"
#include "diff_replicated_weak.hpp"
#include "diffzilla/operations.hpp"
#include <optional>
namespace diffzilla::detail
{
class RevisionEditor;
}
namespace diffzilla::diff
{
struct ReplicatedAliasChoice {
    StableId alias, copy;
    std::string linkage;
    bool operator==(const ReplicatedAliasChoice&) const = default;
};
struct ReplicatedAliasDisposition {
    ReplicatedAliasChoice choice;
    StableId home_symbol;
    std::string original_name;
    Rva original_start, home_start;
    std::uint64_t size = 0;
    SymbolBinding original_binding = SymbolBinding::Local;
    StableId representative; // Original alias, or the data home when reusing its definition.
    // Placement creates an external definition at home_start under choice.linkage.
};
struct ReplicatedPolicyAdoptionSummary {
    StableId group, review, source;
    ReplicatedPolicy policy = ReplicatedPolicy::PerUnit;
    ReplicatedPolicyAcknowledgements acknowledgements;
    std::string image_sha256, data_digest, lifecycle_digest, comparison_digest;
    std::size_t correspondences = 0, project_bytes = 0;
    bool changed = false;
    std::vector<ReplicatedAliasDisposition> aliases;
    ReplicatedWeakDataSummary weak;
};
struct ReplicatedPolicyAdoptionData;
class ReplicatedPolicyAdoption
{
  public:
    ReplicatedPolicyAdoption(const ReplicatedPolicyAdoption&) noexcept = default;
    ReplicatedPolicyAdoption& operator=(const ReplicatedPolicyAdoption&) noexcept = default;
    const ReplicatedPolicyAdoptionSummary& summary() const noexcept;

  private:
    explicit ReplicatedPolicyAdoption(std::shared_ptr<const ReplicatedPolicyAdoptionData> data) : data_(std::move(data))
    {
    }
    std::shared_ptr<const ReplicatedPolicyAdoptionData> data_;
    friend ReplicatedPolicyAdoption prepare_replicated_policy_adoption(ProjectReadView, std::shared_ptr<const PeImage>,
                                                                       ReplicatedPolicyReview,
                                                                       ReplicatedPolicyAcknowledgements,
                                                                       const NativeTaskControl*);
    friend ReplicatedPolicyAdoption
    prepare_replicated_policy_adoption_with_aliases(ProjectReadView, std::shared_ptr<const PeImage>,
                                                    ReplicatedPolicyReview, ReplicatedPolicyAcknowledgements,
                                                    std::vector<ReplicatedAliasChoice>, const NativeTaskControl*);
    friend bool apply_replicated_policy_adoption(detail::RevisionEditor&, const ReplicatedPolicyAdoption&,
                                                 std::shared_ptr<const PeImage>, const NativeTaskControl*);
};
// The three digests a record stores, by fingerprint generation: 2 is what new records store, 1 is the first formula,
// which framed names, historical range rows and every allocation in the project.
struct ReplicatedReviewDigests {
    std::string data, lifecycle, comparison;
};
ReplicatedReviewDigests replicated_review_digests(const ReplicatedPolicyReview&, int generation);
// Freshness of saved reviewed intent, not authority to omit/export or execute a build.
bool stored_replicated_policy_current(ProjectReadView, std::shared_ptr<const PeImage>, const ReplicatedPolicyReview&,
                                      const NativeTaskControl* = nullptr, ReplicatedWeakDataSummary* = nullptr,
                                      ReplicatedWeakDataLimits = {});
// The same check, giving the generation whose three digests all match the record (2 first, then 1), or 0 when the
// recorded policy is not current.
int stored_replicated_policy_generation(ProjectReadView, std::shared_ptr<const PeImage>, const ReplicatedPolicyReview&,
                                        const NativeTaskControl* = nullptr, ReplicatedWeakDataSummary* = nullptr,
                                        ReplicatedWeakDataLimits = {});
// Why a recorded policy no longer matches its review, in words: "the home changed since review", which kinds of
// fact its copies changed in (when this machine saved the facts the review saw), or what its initializers compare
// changed, naming the groups they read. For a policy stored_replicated_policy_current refuses.
std::string replicated_policy_stale_reason(const ProjectReadView&, const ReplicatedPolicyReview&,
                                          const ReplicatedDefinitions&);
// For a stale policy, each copy or role fact that differs from the saved review, "size ?Y@@3NB (copy-y-left): was 8,
// now 4", at most `limit` per kind. Says so when this machine did not save the facts.
std::vector<std::string> replicated_policy_stale_details(const ProjectReadView&, const ReplicatedPolicyReview&,
                                                         const ReplicatedDefinitions&, std::size_t limit);
// Saves the facts of a review whose recorded policy matches it, in the project's .local folder, for later stale
// details. Best effort, and nothing when the project has no folder or the facts are already saved.
void remember_replicated_review_facts(const ProjectReadView&, const ReplicatedPolicyReview&);
// The review of a group as its record stores it: its policy and its recorded role pairs. Empty, with the reason in
// `unfit`, when those pairs no longer fit the group.
std::optional<ReplicatedPolicyReview> review_recorded_replicated_policy(const ProjectReadView&,
                                                                        std::shared_ptr<const PeImage>,
                                                                        const ReplicatedDefinitions&,
                                                                        std::string_view group, std::string* unfit,
                                                                        const NativeTaskControl* = nullptr);
// The edits that store a current record's digests in the given generation, sealed by a new source: the record, its
// pairs and aliases move to that source, and the old one is removed once nothing else uses it. Refuses a record that
// does not match the review.
std::vector<Operation> replicated_policy_reseal(const ProjectReadView&, const ReplicatedPolicyReview&, int generation,
                                                const NativeTaskControl* = nullptr);
// A person-run refresh: each recorded policy that is current under generation 1 is rewritten in generation 2.
// Generation 2 records are left as they are, and stale ones are refused with their reason. No choice changes, so the
// same policies stay current and no row in a report moves.
struct ReplicatedPolicyRefreshGroup {
    StableId group;
    std::string linkage_name;
    int generation = 0; // The generation its record matched: 1 is refreshed, 2 is already current, 0 is stale.
    std::string reason;  // Why a stale record is refused.
    // For a refreshed record: its generation 2 comparison digest and the facts its review saw, to save after Save.
    std::string comparison_digest;
    std::vector<ReplicatedReviewFact> facts;
};
struct ReplicatedPolicyRefresh {
    std::vector<ReplicatedPolicyRefreshGroup> groups;
    std::vector<Operation> operations;
    std::size_t refreshed = 0, current = 0, stale = 0;
};
ReplicatedPolicyRefresh plan_replicated_policy_refresh(const ProjectReadView&, std::shared_ptr<const PeImage>,
                                                       std::optional<std::string_view> group,
                                                       const NativeTaskControl* = nullptr);
// Applies a refresh as one undoable edit, then checks that the refreshed records are current under generation 2 and
// that the same policies are current as before; otherwise undoes it and refuses. False when there is nothing to do.
bool apply_replicated_policy_refresh(detail::RevisionEditor&, const ReplicatedPolicyRefresh&,
                                     std::shared_ptr<const PeImage>, const NativeTaskControl* = nullptr);
ReplicatedPolicyAdoption prepare_replicated_policy_adoption(ProjectReadView, std::shared_ptr<const PeImage>,
                                                            ReplicatedPolicyReview, ReplicatedPolicyAcknowledgements,
                                                            const NativeTaskControl* = nullptr);
// Alias choices are mapping knowledge, included in provenance and shared history.
// They never grant omission/export authority.
ReplicatedPolicyAdoption
prepare_replicated_policy_adoption_with_aliases(ProjectReadView, std::shared_ptr<const PeImage>, ReplicatedPolicyReview,
                                                ReplicatedPolicyAcknowledgements, std::vector<ReplicatedAliasChoice>,
                                                const NativeTaskControl* = nullptr);

bool apply_replicated_policy_adoption(detail::RevisionEditor&, const ReplicatedPolicyAdoption&,
                                      std::shared_ptr<const PeImage>, const NativeTaskControl* = nullptr);
// The edits that withdraw a group's recorded policy: its review, its role correspondences and the sources only
// they used, so the mapping returns to what it was before adoption. Refuses a policy that placed aliases.
std::vector<Operation> replicated_policy_withdrawal(const ProjectReadView&, std::string_view group,
                                                    const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
