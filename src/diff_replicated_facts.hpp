#pragma once
#include "diff_replicated_policy.hpp"
#include <filesystem>
#include <optional>
#include <string>
#include <vector>
namespace diffzilla::diff
{
// One fact a policy review saw, by kind: "member", "place", "size", "bytes", "allocation", "alignment", "allocation
// fields" and "symbol fields" for each copy, "role" for each initializer, helper, destructor, storage or slot, and
// "reference" for each relocated field the group reads. The key is an ID; the label is a name to show and is never
// compared. Facts saved before the alignment and the fields were added still load, and those kinds are not compared.
struct ReplicatedReviewFact {
    std::string kind, key, value, label;
    bool operator==(const ReplicatedReviewFact&) const = default;
};
std::vector<ReplicatedReviewFact> replicated_review_facts(const ProjectReadView&, const ReplicatedPolicyReview&);
// A record stores only digests, so the facts behind one are saved on this machine, in the project's .local folder,
// under the record's comparison digest. Writing is best effort: a failure leaves the details unavailable.
void save_replicated_review_facts(const std::filesystem::path& root, std::string_view comparison_digest,
                                  const std::vector<ReplicatedReviewFact>&);
std::optional<std::vector<ReplicatedReviewFact>> load_replicated_review_facts(const std::filesystem::path& root,
                                                                            std::string_view comparison_digest);
// Only fields used to explain a stale policy are part of this digest.
std::string replicated_review_facts_digest(const std::optional<std::vector<ReplicatedReviewFact>>&);
// The kinds that differ, in plural words ("sizes", "bytes"), in a fixed order.
std::vector<std::string> replicated_fact_kinds_changed(const std::vector<ReplicatedReviewFact>& saved,
                                                       const std::vector<ReplicatedReviewFact>& current);
// One line per fact that differs, "size ?Y@@3NB (copy-y-left): was 8, now 4", at most `limit` per kind and then
// a line with the count of the rest.
std::vector<std::string> replicated_fact_changes(const std::vector<ReplicatedReviewFact>& saved,
                                                 const std::vector<ReplicatedReviewFact>& current, std::size_t limit);
} // namespace diffzilla::diff
