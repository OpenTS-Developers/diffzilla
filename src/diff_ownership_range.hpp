#pragma once
#include "diffzilla/project_read.hpp"
#include <memory>
namespace diffzilla::detail
{
class RevisionEditor;
}
namespace diffzilla::diff
{
struct OwnershipRangeRequest {
    StableId symbol, module;
    Rva begin;
    std::uint64_t end = 0;
};
struct OwnershipExpressionChange {
    StableId reference, before_target, after_target;
    std::int64_t before_addend = 0, after_addend = 0;
    Rva intended;
};
struct OwnershipMovedField {
    StableId id;
    Rva source;
    RelocationKind kind = RelocationKind::Dir32;
    diffzilla::ReferenceState state = diffzilla::ReferenceState::Accepted;
};
struct OwnershipRangeSummary {
    OwnershipRangeRequest request;
    Contribution original;
    std::vector<Contribution> parts;
    StableId moved_owner;
    std::vector<ProjectSymbol> moved_symbols;
    std::vector<StableId> moved_references;
    std::vector<OwnershipMovedField> moved_fields;
    std::vector<OwnershipExpressionChange> expressions;
    std::vector<OwnershipExpressionChange> preserved_one_past;
    std::vector<StableId> cleared_fold_seals;
    std::size_t unknown_symbol_extents = 0, outside_expressions = 0;
    std::size_t diagnostic_count = 0, error_count = 0;
    std::vector<Diagnostic> diagnostic_sample;
    std::size_t retained_bytes = 0;
};
struct OwnershipRangeData;
// An explicit original-image allocation edit, not a compiler-layout or link proof.
// The private plan retains exact native IDs and a complete reviewed source revision.
class OwnershipRangeReview
{
  public:
    OwnershipRangeReview(const OwnershipRangeReview&) = default;
    OwnershipRangeReview& operator=(const OwnershipRangeReview&) = default;
    const OwnershipRangeSummary& summary() const noexcept;

  private:
    explicit OwnershipRangeReview(std::shared_ptr<const OwnershipRangeData> data) : data_(std::move(data)) {}
    std::shared_ptr<const OwnershipRangeData> data_;
    friend OwnershipRangeReview prepare_ownership_range(ProjectReadView, std::shared_ptr<const PeImage>,
                                                        OwnershipRangeRequest, const NativeTaskControl*);
    friend bool apply_ownership_range(detail::RevisionEditor&, const OwnershipRangeReview&,
                                      std::shared_ptr<const PeImage>, bool, const NativeTaskControl*);
};
OwnershipRangeReview prepare_ownership_range(ProjectReadView, std::shared_ptr<const PeImage>, OwnershipRangeRequest,
                                             const NativeTaskControl* = nullptr);
// Rebased expressions require separate explicit review. Their intended original
// destinations and decision states survive; their canonical target/addend change.
bool apply_ownership_range(detail::RevisionEditor&, const OwnershipRangeReview&, std::shared_ptr<const PeImage>,
                           bool reviewed_expressions = false, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
