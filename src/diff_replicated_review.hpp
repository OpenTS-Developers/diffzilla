#pragma once
#include "diffzilla/project_read.hpp"
#include "diffzilla/replicated.hpp"
#include <set>
#include <memory>
namespace diffzilla { class PostLinkPatchSet; }
namespace diffzilla::diff
{
enum class ReplicatedExtentKind { Unknown, Symbol, Type, ValueName };
struct ReplicatedDataCopy {
    ReplicatedCopy original;
    ReplicatedExtentKind extent = ReplicatedExtentKind::Unknown;
    std::optional<std::uint64_t> size;
    std::string payload_sha256, normalized_sha256;
    // The original bytes in lowercase hex when the copy has at most 32 of them, for showing what changed.
    std::string payload_hex;
    std::size_t symbolic_fields = 0, numeric_fields = 0;
    bool backed = false, unique_owner = false, payload_valid = false;
    bool operator==(const ReplicatedDataCopy&) const = default;
};
enum class ReplicatedConsumerKind { Direct, Self, Interior, Alias, Numeric, Unresolved, Contextual, Inconsistent };
struct ReplicatedDataField {
    ProjectReference original;
    std::vector<StableId> source_copies, target_copies;
    // Saved observations always describe the original image. Compiler fields
    // describe current intent and never overwrite that evidence.
    std::optional<std::uint32_t> file_offset, word, compiler_word;
    std::optional<TargetValue> intended, observed, compiler_observed;
    std::string target_name;
    ReplicatedConsumerKind consumer = ReplicatedConsumerKind::Inconsistent;
    bool consistent = false, symbolic = false;
};
struct ReplicatedDataAlias {
    ProjectSymbol symbol;
    std::vector<StableId> copies;
};
struct ReplicatedDataReviewLimits {
    std::size_t visits = 4000000, retained_bytes = 128 * 1024 * 1024;
    std::size_t copies = 4096, fields = 100000, aliases = 65536;
    std::size_t member_bytes = 1024 * 1024, payload_bytes = 8 * 1024 * 1024;
};
struct ReplicatedDataReviewSummary {
    ReplicatedDefinition group;
    // dependency_digest is generation 2: no names, no historical range rows, and only the allocations that own or
    // overlap what the group reads. dependency_digest_v1 is the first formula, which older records store.
    std::string image_sha256, dependency_digest, dependency_digest_v1, compiler_patch_set_sha256;
    std::uint32_t image_base = 0, image_size = 0;
    std::vector<ReplicatedDataCopy> copies;
    std::vector<ReplicatedRole> lifecycle;
    std::vector<ReplicatedDataField> fields;
    std::vector<ReplicatedDataAlias> aliases;
    std::vector<Diagnostic> diagnostics;
    std::size_t visits = 0, retained_bytes = 0, payload_bytes = 0;
    bool payload_equivalent = false, original_fields_consistent = false;
    bool ordinary_consumers_routable = false;
    // Always requires a separate policy/lifecycle review, even with no declared roles.
    // This capture never grants emission, omission, routing or marker authority.
};
struct ReplicatedDataReviewData;
class ReplicatedDataReview
{
  public:
    ReplicatedDataReview(const ReplicatedDataReview&) noexcept = default;
    ReplicatedDataReview& operator=(const ReplicatedDataReview&) noexcept = default;
    const ReplicatedDataReviewSummary& summary() const noexcept;
    bool is_current(const ProjectReadView&, const PeImage&) const noexcept;
    // Internal immutable source reuse for this exact retained mapping/image.
    // A byte capture grants no lifecycle, policy or publication authority.
    const std::shared_ptr<const PostLinkPatchSet>& compiler_bytes() const noexcept;

  private:
    explicit ReplicatedDataReview(std::shared_ptr<const ReplicatedDataReviewData> d) : data_(std::move(d)) {}
    std::shared_ptr<const ReplicatedDataReviewData> data_;
    friend ReplicatedDataReview review_replicated_data(ProjectReadView, std::shared_ptr<const PeImage>, StableId,
                                                       ReplicatedDataReviewLimits, const NativeTaskControl*,
                                                       std::set<StableId, std::less<>>*);
};
// Selected group, verified original geometry and optional compiler preimages.
// Raw observations stay separate from current intent. No rebuilt types, demangling, byte-LCS,
// name inference, mutable legacy materialization or mapping mutation.
ReplicatedDataReview review_replicated_data(ProjectReadView, std::shared_ptr<const PeImage>, StableId,
                                            ReplicatedDataReviewLimits = {}, const NativeTaskControl* = nullptr,
                                            std::set<StableId, std::less<>>* weak_fallback_names = nullptr);
} // namespace diffzilla::diff
