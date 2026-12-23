#pragma once
#include "positioned_records.hpp"
#include <memory>
#include <type_traits>
#include <span>
#include <unordered_map>

namespace diffzilla::detail {
// Rows visited when preparing code metadata in this thread.
std::uint64_t code_metadata_prepared_rows() noexcept;
struct CodeMetadataWork {
    std::size_t interval_nodes = 0;
    std::size_t function_lookups = 0;
};
// Retains one immutable read view. Legacy Project inputs remain borrowed.
// Prepared once, then shared by owner analyses without mutation.
enum class CodeMetadataFunctions { Include, Omit };
struct ContributionStartWork { std::size_t comparisons = 0, nodes = 0; };
class CodeMetadataIndex;
class FirstOwnerIndex;
std::shared_ptr<const CodeMetadataIndex> prepare_function_metadata(
    std::shared_ptr<const CodeMetadataIndex>, const NativeTaskControl* = nullptr);
class CodeMetadataIndex {
public:
    explicit CodeMetadataIndex(const Project&, const NativeTaskControl* = nullptr,
                               CodeMetadataFunctions = CodeMetadataFunctions::Include);
    explicit CodeMetadataIndex(ProjectReadView, const NativeTaskControl* = nullptr,
                               CodeMetadataFunctions = CodeMetadataFunctions::Include,
                               std::shared_ptr<const PositionedRecords<Contribution>> = {});
    bool belongs_to(const Project& project) const noexcept { return model_.contiguous_project()==&project; }
    bool belongs_to(const ProjectReadView& model) const noexcept { return ProjectReadAccess::same_source(model_,model); }
    const PositionedRecords<Contribution>& contributions() const noexcept { return *contributions_; }
    const Contribution& contribution_at(std::size_t index) const noexcept { return (*contributions_)[index]; }
    struct Claims { std::size_t count = 0; const Contribution* owner = nullptr; };
    Claims claims(std::uint32_t, CodeMetadataWork* = nullptr) const;
    bool overlaps_other(std::uint64_t, std::uint64_t, const Contribution*, CodeMetadataWork* = nullptr) const;
    bool overlaps_other_id(std::uint64_t, std::uint64_t, std::string_view) const;
    bool starts_other(std::uint32_t, std::string_view) const;
    std::optional<std::uint32_t> next_contribution(std::uint32_t) const;
    // First nonempty contribution at an exact start, in original model order.
    const Contribution* first_starting_at(std::uint64_t, ContributionStartWork* = nullptr) const;
    bool known_function(std::uint32_t, CodeMetadataWork* = nullptr) const;
    std::optional<std::uint32_t> next_function(std::uint32_t) const;
    std::span<const Rva> function_roots(std::string_view) const;
    // The jump tables that a function owns directly before its entry, by its stored lead.
    struct FunctionLead { std::uint32_t start = 0, entry = 0; };
    const FunctionLead* function_lead_at(std::uint64_t) const;
    // Only with a compiler that puts jump tables there. Without one, function_lead_at needs no prepared functions.
    bool functions_can_have_leads() const noexcept { return functions_can_have_leads_; }
    // Listing ownership excludes empty allocations. Analysis intersection keeps
    // its existing strict endpoint rule, including an empty marker inside an instruction.
    std::vector<std::size_t> query(std::uint64_t, std::uint64_t) const;
private:
    friend class FirstOwnerIndex;
    friend std::shared_ptr<const CodeMetadataIndex> prepare_function_metadata(
        std::shared_ptr<const CodeMetadataIndex>, const NativeTaskControl*);
    CodeMetadataIndex(std::shared_ptr<const CodeMetadataIndex>, const NativeTaskControl*);
    void prepare_functions(const NativeTaskControl*);
    const CodeMetadataIndex& ownership_index() const noexcept { return ownership_ ? *ownership_ : *this; }
    struct Interval { std::uint32_t start; std::uint64_t end; std::size_t index; };
    ProjectReadView model_;
    std::shared_ptr<const PositionedRecords<Contribution>> contributions_;
    bool functions_prepared_ = false, functions_can_have_leads_ = false;
    void require_functions() const;
    std::vector<Interval> intervals_;
    std::vector<std::uint64_t> max_end_;
    std::vector<std::uint32_t> functions_;
    std::vector<FunctionLead> function_leads_;
    std::unordered_map<std::string_view, std::vector<Rva>> function_roots_;
    std::uint64_t build(std::size_t, std::size_t, std::size_t, const NativeTaskControl*);
    bool visit(std::size_t, std::size_t, std::size_t, std::uint64_t, std::uint64_t,
               bool (*)(void*, std::size_t), void*, CodeMetadataWork*) const;
    template<class Function>
    void visit(std::uint64_t start, std::uint64_t end, Function&& function, CodeMetadataWork* work = nullptr) const {
        const auto& ownership = ownership_index();
        if (!ownership.intervals_.empty() && start < end)
            ownership.visit(1, 0, ownership.intervals_.size(), start, end, [](void* context, std::size_t index) {
                return (*static_cast<std::remove_reference_t<Function>*>(context))(index);
            }, std::addressof(function), work);
    }
    std::optional<std::size_t> find_start(std::size_t node, std::size_t first, std::size_t last,
                                        std::size_t lower, std::size_t upper, std::uint32_t address,
                                        ContributionStartWork*) const;
    // Function enrichment retains one ownership root, never a revision chain.
    std::shared_ptr<const CodeMetadataIndex> ownership_;
};
struct FirstOwnerWork { std::size_t interval_nodes = 0, group_comparisons = 0, prefix_comparisons = 0; };
// Retains one ownership root and its model capability. Stores ordering data
// only for starts shared by multiple nonempty allocations, never a second tree.
// Retained entries are the nondominated ID/extent frontier for each start.
class FirstOwnerIndex {
public:
    explicit FirstOwnerIndex(std::shared_ptr<const CodeMetadataIndex>, const NativeTaskControl* = nullptr);
    const Contribution* first_at(std::uint32_t, FirstOwnerWork* = nullptr) const;
    std::size_t groups() const noexcept { return groups_.size(); }
    std::size_t entries() const noexcept { return entries_.size(); }
    std::size_t storage_bytes() const noexcept;
private:
    struct Group { std::uint32_t start; std::size_t first; };
    struct Entry { std::size_t index; std::uint64_t prefix_end; };
    std::shared_ptr<const CodeMetadataIndex> ownership_;
    std::vector<Group> groups_;
    std::vector<Entry> entries_;
};
// Separate capability: diagnostics prepare this only when a reachable field
// needs checking. Ordinary discovery and listing never scan all references.
class CodeReferenceIndex {
public:
    explicit CodeReferenceIndex(const Project&, const NativeTaskControl* = nullptr);
    explicit CodeReferenceIndex(const ProjectReadView&, const NativeTaskControl* = nullptr);
    bool accepted(std::uint32_t, RelocationKind) const;
private:
    std::vector<std::pair<std::uint32_t, RelocationKind>> accepted_;
};
} // namespace diffzilla::detail
