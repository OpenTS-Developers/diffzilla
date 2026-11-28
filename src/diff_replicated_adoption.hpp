#pragma once
#include "diff_replicated_policy.hpp"
#include "diff_replicated_weak.hpp"
#include "diffzilla/operations.hpp"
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
// Freshness of saved reviewed intent, not authority to omit/export or execute a build.
bool stored_replicated_policy_current(ProjectReadView, std::shared_ptr<const PeImage>, const ReplicatedPolicyReview&,
                                      const NativeTaskControl* = nullptr, ReplicatedWeakDataSummary* = nullptr,
                                      ReplicatedWeakDataLimits = {});
// Why a recorded policy no longer matches its review, in words: "the home changed since review", or what its
// initializers compare changed, naming the groups they read. For a policy stored_replicated_policy_current refuses.
std::string replicated_policy_stale_reason(const ProjectReadView&, const ReplicatedPolicyReview&,
                                          const ReplicatedDefinitions&);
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
