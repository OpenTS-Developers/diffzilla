#include "code_metadata.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include <algorithm>
#include <iterator>
#include <tuple>

namespace diffzilla::detail {
namespace { thread_local std::uint64_t prepared_rows = 0; }
std::uint64_t code_metadata_prepared_rows() noexcept { return prepared_rows; }

CodeMetadataIndex::CodeMetadataIndex(const Project& project, const NativeTaskControl* control, CodeMetadataFunctions functions)
    : CodeMetadataIndex(ProjectReadAccess::borrow(project),control,functions) {}
CodeMetadataIndex::CodeMetadataIndex(ProjectReadView model,const NativeTaskControl* control,CodeMetadataFunctions functions,
                                     std::shared_ptr<const PositionedRecords<Contribution>> positions)
    : model_(std::move(model)),functions_prepared_(functions==CodeMetadataFunctions::Include)
{
    if(!model_.valid()) throw ValidationError("analysis model is empty");
    functions_can_have_leads_ = toolchain_profile(model_.toolchain()).jump_tables == JumpTables::BeforeFunction;
    const auto rows=model_.contributions();
    if (positions && !ProjectReadAccess::same_rows(positions->records(), rows))
        throw ValidationError("analysis positions belong to another contribution table");
    task_progress(control, "analysis-contribution-index", 0, rows.size());
    contributions_ = positions ? std::move(positions)
        : std::make_shared<const PositionedRecords<Contribution>>(rows, control);
    intervals_.reserve(rows.size());
    std::size_t i=0;
    for(const auto& c:rows) {
        if(i%256==0) task_progress(control,"analysis-contribution-index",i,rows.size());
        intervals_.push_back({c.rva.value,std::uint64_t{c.rva.value}+c.size,i++});
    }
    prepared_rows+=rows.size();
    std::size_t comparisons = 0;
    const auto checkpoint = [&] { if (++comparisons % 256 == 0) task_checkpoint(control); };
    std::ranges::sort(intervals_, [&](const auto& a, const auto& b) {
        checkpoint(); return std::tie(a.start, a.index) < std::tie(b.start, b.index);
    });
    max_end_.resize(intervals_.size() * 4);
    if (!intervals_.empty()) build(1, 0, intervals_.size(), control);
    task_progress(control, "analysis-contribution-index", rows.size(), rows.size());
    if (functions_prepared_) prepare_functions(control);
    task_checkpoint(control);
}
CodeMetadataIndex::CodeMetadataIndex(std::shared_ptr<const CodeMetadataIndex> ownership, const NativeTaskControl* control)
    : model_(ownership->model_),contributions_(ownership->contributions_), functions_prepared_(true),
      functions_can_have_leads_(ownership->functions_can_have_leads_),
      ownership_(ownership->ownership_ ? ownership->ownership_ : std::move(ownership))
{
    prepare_functions(control);
}
std::shared_ptr<const CodeMetadataIndex> prepare_function_metadata(
    std::shared_ptr<const CodeMetadataIndex> ownership, const NativeTaskControl* control)
{
    if (!ownership) throw ValidationError("analysis ownership metadata is missing");
    task_checkpoint(control);
    if (ownership->functions_prepared_) return ownership;
    return std::shared_ptr<const CodeMetadataIndex>(new CodeMetadataIndex(std::move(ownership), control));
}
void CodeMetadataIndex::prepare_functions(const NativeTaskControl* control)
{
    const auto symbols=model_.symbols();
    task_progress(control, "analysis-function-index", 0, symbols.size());
    std::size_t i=0;
    for(const auto& symbol:symbols) {
        if(i++%256==0) task_progress(control,"analysis-function-index",i-1,symbols.size());
        if (symbol.kind == SymbolKind::Function && symbol.rva) {
            functions_.push_back(symbol.rva->value);
            function_roots_[symbol.contribution_id].push_back(*symbol.rva);
            if (symbol.lead) function_leads_.push_back({symbol.extent_start().value, symbol.rva->value});
        }
    }
    prepared_rows+=symbols.size();
    std::size_t comparisons = 0;
    std::ranges::sort(functions_, [&](auto a, auto b) {
        if (++comparisons % 256 == 0) task_checkpoint(control);
        return a < b;
    });
    std::ranges::sort(function_leads_, {}, &FunctionLead::start);
    task_progress(control, "analysis-function-index", symbols.size(), symbols.size());
}
std::uint64_t CodeMetadataIndex::build(std::size_t node, std::size_t first, std::size_t last, const NativeTaskControl* control)
{
    task_checkpoint(control);
    if (last - first == 1) return max_end_[node] = intervals_[first].end;
    const auto middle = first + (last-first)/2;
    return max_end_[node] = std::max(build(node*2, first, middle, control), build(node*2+1, middle, last, control));
}
bool CodeMetadataIndex::visit(std::size_t node, std::size_t first, std::size_t last, std::uint64_t start,
                              std::uint64_t end, bool (*visitor)(void*, std::size_t), void* context, CodeMetadataWork* work) const
{
    if (work) ++work->interval_nodes;
    if (max_end_[node] <= start || intervals_[first].start >= end) return true;
    if (last-first == 1) return visitor(context, intervals_[first].index);
    const auto middle = first+(last-first)/2;
    return visit(node*2, first, middle, start, end, visitor, context, work)
        && visit(node*2+1, middle, last, start, end, visitor, context, work);
}
CodeMetadataIndex::Claims CodeMetadataIndex::claims(std::uint32_t address, CodeMetadataWork* work) const
{
    Claims result;
    visit(address, std::uint64_t{address}+1, [&](auto i) {
        ++result.count; result.owner = &contribution_at(i); return result.count < 2;
    }, work);
    return result;
}
bool CodeMetadataIndex::overlaps_other(std::uint64_t start, std::uint64_t end, const Contribution* excluded, CodeMetadataWork* work) const
{
    bool found = false;
    visit(start, end, [&](auto i) { found = &contribution_at(i) != excluded; return !found; }, work);
    return found;
}
bool CodeMetadataIndex::overlaps_other_id(std::uint64_t start, std::uint64_t end, std::string_view excluded) const
{
    bool found = false;
    visit(start, end, [&](auto i) { found = contribution_at(i).id != excluded; return !found; });
    return found;
}
bool CodeMetadataIndex::starts_other(std::uint32_t address, std::string_view excluded) const
{
    const auto& intervals = ownership_index().intervals_;
    auto at = std::ranges::lower_bound(intervals, address, {}, &Interval::start);
    for (; at != intervals.end() && at->start == address; ++at)
        if (contribution_at(at->index).id != excluded) return true;
    return false;
}
std::optional<std::uint32_t> CodeMetadataIndex::next_contribution(std::uint32_t address) const
{
    const auto& intervals = ownership_index().intervals_;
    const auto at = std::ranges::upper_bound(intervals, address, {}, &Interval::start);
    if (at == intervals.end()) return {};
    return at->start;
}
std::optional<std::size_t> CodeMetadataIndex::find_start(
    std::size_t node, std::size_t first, std::size_t last, std::size_t lower, std::size_t upper,
    std::uint32_t address, ContributionStartWork* work) const
{
    if (work) ++work->nodes;
    // Empty-marker runs are rejected as subtrees, including runs sharing a start.
    if (last <= lower || first >= upper || max_end_[node] <= address) return {};
    if (last - first == 1) return intervals_[first].index;
    const auto middle = first + (last - first) / 2;
    if (const auto found = find_start(node * 2, first, middle, lower, upper, address, work)) return found;
    return find_start(node * 2 + 1, middle, last, lower, upper, address, work);
}
const Contribution* CodeMetadataIndex::first_starting_at(std::uint64_t address, ContributionStartWork* work) const
{
    if (address > 0xffffffffull) return nullptr;
    const auto& root = ownership_index();
    const auto& intervals = root.intervals_;
    const auto first = std::lower_bound(intervals.begin(), intervals.end(), address, [&](const Interval& value, auto target) {
        if (work) ++work->comparisons;
        return value.start < target;
    });
    const auto last = std::upper_bound(first, intervals.end(), address, [&](auto target, const Interval& value) {
        if (work) ++work->comparisons;
        return target < value.start;
    });
    if (first == last) return nullptr;
    const auto found = root.find_start(1, 0, intervals.size(), static_cast<std::size_t>(first - intervals.begin()),
                                       static_cast<std::size_t>(last - intervals.begin()), static_cast<std::uint32_t>(address), work);
    return found ? &root.contribution_at(*found) : nullptr;
}
bool CodeMetadataIndex::known_function(std::uint32_t address, CodeMetadataWork* work) const
{
    require_functions();
    if (work) ++work->function_lookups;
    const auto at = std::ranges::lower_bound(functions_, address, [&](auto value, auto target) {
        if (work) ++work->function_lookups;
        return value < target;
    });
    return at != functions_.end() && *at == address;
}
std::optional<std::uint32_t> CodeMetadataIndex::next_function(std::uint32_t address) const
{
    require_functions();
    const auto at = std::ranges::upper_bound(functions_, address);
    if (at == functions_.end()) return {};
    return *at;
}
const CodeMetadataIndex::FunctionLead* CodeMetadataIndex::function_lead_at(std::uint64_t address) const
{
    if (!functions_can_have_leads_) return nullptr;
    require_functions();
    const auto next = std::ranges::upper_bound(function_leads_, address, {}, &FunctionLead::start);
    if (next == function_leads_.begin() || std::prev(next)->entry <= address) return nullptr;
    return &*std::prev(next);
}
std::span<const Rva> CodeMetadataIndex::function_roots(std::string_view owner) const
{
    require_functions();
    const auto found = function_roots_.find(owner);
    if (found == function_roots_.end()) return {};
    return found->second;
}
std::vector<std::size_t> CodeMetadataIndex::query(std::uint64_t start, std::uint64_t end) const
{
    std::vector<std::size_t> result;
    visit(start, end, [&](auto i) { if (contribution_at(i).size) result.push_back(i); return true; });
    return result;
}
void CodeMetadataIndex::require_functions() const
{
    if (!functions_prepared_) throw ValidationError("analysis function index was not prepared");
}
FirstOwnerIndex::FirstOwnerIndex(std::shared_ptr<const CodeMetadataIndex> ownership, const NativeTaskControl* control)
    : ownership_(std::move(ownership))
{
    if (!ownership_) throw ValidationError("owner ordering metadata is missing");
    if (ownership_->ownership_) ownership_ = ownership_->ownership_;
    const auto& intervals = ownership_->intervals_;
    const auto& contributions = ownership_->contributions();
    std::size_t group_count = 0, entry_count = 0;
    task_progress(control, "listing-owner-order-index", 0, intervals.size() * 2);
    for (std::size_t first = 0; first < intervals.size();) {
        std::size_t last = first, positive = 0;
        while (last < intervals.size() && intervals[last].start == intervals[first].start) {
            if (last % 256 == 0) task_progress(control, "listing-owner-order-index", last, intervals.size() * 2);
            positive += intervals[last].end > intervals[last].start;
            ++last;
        }
        if (positive > 1) { ++group_count; entry_count += positive; }
        first = last;
    }
    if (!group_count) { task_progress(control, "listing-owner-order-index", intervals.size() * 2, intervals.size() * 2); return; }
    groups_.reserve(group_count); entries_.reserve(entry_count);
    std::size_t comparisons = 0;
    for (std::size_t first = 0; first < intervals.size();) {
        std::size_t last = first, positive = 0;
        while (last < intervals.size() && intervals[last].start == intervals[first].start) {
            if (last % 256 == 0) task_progress(control, "listing-owner-order-index", intervals.size() + last, intervals.size() * 2);
            positive += intervals[last].end > intervals[last].start;
            ++last;
        }
        if (positive > 1) {
            const auto offset = entries_.size(); groups_.push_back({intervals[first].start, offset});
            for (auto i = first; i < last; ++i) {
                if (i % 256 == 0) task_checkpoint(control);
                if (intervals[i].end > intervals[i].start) entries_.push_back({intervals[i].index, intervals[i].end});
            }
            // Equal-start allocations differ only in how far they extend. Sort
            // numeric endpoints once, then keep a new winner only when its ID
            // beats every owner reaching farther. Dominated owners can never
            // answer a first-owner query.
            std::sort(entries_.begin() + offset, entries_.end(), [&](const Entry& a, const Entry& b) {
                if (++comparisons % 256 == 0) task_checkpoint(control);
                return a.prefix_end > b.prefix_end;
            });
            const auto before = [&](std::size_t a, std::size_t b) {
                return std::tie(contributions[a].id, a) < std::tie(contributions[b].id, b);
            };
            auto write = offset;
            std::optional<std::size_t> best;
            for (auto at = offset; at < entries_.size();) {
                const auto end = entries_[at].prefix_end;
                auto candidate = entries_[at].index;
                do {
                    if (at % 256 == 0) task_checkpoint(control);
                    if (before(entries_[at].index, candidate)) candidate = entries_[at].index;
                    ++at;
                } while (at < entries_.size() && entries_[at].prefix_end == end);
                if (!best || before(candidate, *best)) {
                    best = candidate;
                    entries_[write++] = {candidate, end};
                }
            }
            entries_.resize(write);
            // IDs and endpoints now increase together; the existing upper-bound
            // read selects the first surviving owner whose end exceeds the RVA.
            std::reverse(entries_.begin() + offset, entries_.end());
        }
        first = last;
    }
    if (entries_.capacity() > entries_.size() * 2) entries_.shrink_to_fit();
    task_progress(control, "listing-owner-order-index", intervals.size() * 2, intervals.size() * 2);
}
std::size_t FirstOwnerIndex::storage_bytes() const noexcept
{
    return groups_.capacity() * sizeof(Group) + entries_.capacity() * sizeof(Entry);
}
const Contribution* FirstOwnerIndex::first_at(std::uint32_t address, FirstOwnerWork* work) const
{
    const Contribution* first = nullptr;
    CodeMetadataWork visited;
    ownership_->visit(address, std::uint64_t{address} + 1, [&](auto index) {
        first = &ownership_->contribution_at(index); return false;
    }, work ? &visited : nullptr);
    if (work) work->interval_nodes += visited.interval_nodes;
    if (!first || groups_.empty()) return first;
    const auto group = std::lower_bound(groups_.begin(), groups_.end(), first->rva.value, [&](const Group& value, auto start) {
        if (work) ++work->group_comparisons;
        return value.start < start;
    });
    if (group == groups_.end() || group->start != first->rva.value) return first;
    const auto next = std::next(group);
    const auto begin = entries_.begin() + group->first;
    const auto end = next == groups_.end() ? entries_.end() : entries_.begin() + next->first;
    const auto found = std::upper_bound(begin, end, address, [&](auto value, const Entry& entry) {
        if (work) ++work->prefix_comparisons;
        return value < entry.prefix_end;
    });
    return found == end ? nullptr : &ownership_->contribution_at(found->index);
}
CodeReferenceIndex::CodeReferenceIndex(const Project& project,const NativeTaskControl* control)
    : CodeReferenceIndex(ProjectReadAccess::borrow(project),control) {}
CodeReferenceIndex::CodeReferenceIndex(const ProjectReadView& model,const NativeTaskControl* control)
{
    if(!model.valid()) throw ValidationError("analysis reference model is empty");
    const auto references=model.references();
    task_progress(control, "analysis-field-index", 0, references.size());
    std::size_t i=0;
    for(const auto& ref:references) {
        if(i++%256==0) task_progress(control,"analysis-field-index",i-1,references.size());
        if (ref.state == ReferenceState::Accepted) accepted_.emplace_back(ref.source.value, ref.kind);
    }
    std::size_t comparisons = 0;
    std::ranges::sort(accepted_, [&](const auto& a, const auto& b) {
        if (++comparisons % 256 == 0) task_checkpoint(control);
        return a < b;
    });
    task_progress(control, "analysis-field-index", references.size(), references.size());
}
bool CodeReferenceIndex::accepted(std::uint32_t source, RelocationKind kind) const
{
    return std::ranges::binary_search(accepted_, std::pair{source,kind});
}
} // namespace diffzilla::detail
