#include "diffzilla/reference.hpp"
#include "project_read_access.hpp"
#include "reference_selection.hpp"

#include <algorithm>
#include <atomic>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla {
namespace {

[[noreturn]] void refuse(std::string_view operation, const std::string& message)
{
    throw ValidationError("Cannot " + std::string(operation) + ": " + message);
}

std::string_view decision(ReferenceState state)
{
    switch (state) {
    case ReferenceState::Accepted: return "restore a relocation";
    case ReferenceState::Rejected: return "strike out a relocation";
    case ReferenceState::Unresolved: return "decide a relocation";
    }
    return "decide a relocation";
}

std::atomic<std::uint64_t> sized_steps{0};

} // namespace

std::uint64_t detail::sized_symbol_steps() noexcept { return sized_steps.load(std::memory_order_relaxed); }

struct ReferenceBinder::Impl {
    struct Placed {
        std::uint32_t start = 0;
        std::uint64_t end = 0;
        std::uint64_t size = 0;
        const Contribution* contribution = nullptr;
    };

    // Keeps the records the pointers below refer to.
    ProjectReadView model;
    std::vector<Placed> placed;
    std::vector<std::uint64_t> reach;
    std::unordered_map<std::string_view, std::vector<const ProjectSymbol*>> owned;
    std::vector<const ProjectSymbol*> leading;
    std::vector<const ProjectSymbol*> unowned;
    // Unowned symbols with a size, in the same order, and a tree over them in
    // which each node holds the furthest end of the symbols below it.
    std::vector<const ProjectSymbol*> sized;
    std::vector<std::uint64_t> reaches;

    // Where a sized symbol's bytes end. No address lies at or past 4 GB, so a
    // larger size ends there and the sum cannot wrap.
    static std::uint64_t end_of(const ProjectSymbol& symbol)
    {
        return std::uint64_t{symbol.rva->value} + std::min(*symbol.size, std::uint64_t{1} << 32);
    }

    void plant(std::size_t node, std::size_t low, std::size_t high)
    {
        if (high - low == 1) { reaches[node] = end_of(*sized[low]); return; }
        const auto middle = low + (high - low) / 2;
        plant(2 * node, low, middle);
        plant(2 * node + 1, middle, high);
        reaches[node] = std::max(reaches[2 * node], reaches[2 * node + 1]);
    }

    // The last symbol below position limit whose bytes reach past the address.
    std::optional<std::size_t> last_reaching(std::size_t node, std::size_t low, std::size_t high, std::size_t limit,
                                             std::uint32_t address, std::uint64_t& steps) const
    {
        ++steps;
        if (low >= limit || reaches[node] <= address) return {};
        if (high - low == 1) return low;
        const auto middle = low + (high - low) / 2;
        if (const auto found = last_reaching(2 * node + 1, middle, high, limit, address, steps)) return found;
        return last_reaching(2 * node, low, middle, limit, address, steps);
    }

    // The first symbol in positions [from, to] whose bytes reach past the address.
    std::optional<std::size_t> first_reaching(std::size_t node, std::size_t low, std::size_t high, std::size_t from,
                                              std::size_t to, std::uint32_t address, std::uint64_t& steps) const
    {
        ++steps;
        if (high <= from || low > to || reaches[node] <= address) return {};
        if (high - low == 1) return low;
        const auto middle = low + (high - low) / 2;
        if (const auto found = first_reaching(2 * node, low, middle, from, to, address, steps)) return found;
        return first_reaching(2 * node + 1, middle, high, from, to, address, steps);
    }

    explicit Impl(ProjectReadView view) : model(std::move(view))
    {
        for (const auto& contribution : model.contributions()) {
            if (contribution.size == 0) continue;
            placed.push_back({contribution.rva.value, std::uint64_t{contribution.rva.value} + contribution.size,
                              contribution.size, &contribution});
        }
        std::ranges::sort(placed, [](const Placed& a, const Placed& b) {
            if (a.start != b.start) return a.start < b.start;
            return a.contribution->id < b.contribution->id;
        });
        reach.reserve(placed.size());
        std::uint64_t furthest = 0;
        for (const auto& entry : placed) reach.push_back(furthest = std::max(furthest, entry.end));
        for (const auto& symbol : model.symbols()) {
            if (!symbol.rva) continue;
            if (symbol.lead) leading.push_back(&symbol);
            if (symbol.contribution_id.empty()) unowned.push_back(&symbol);
            else owned[symbol.contribution_id].push_back(&symbol);
        }
        // An external definition outranks a local one at the same address.
        const auto order = [](const ProjectSymbol* a, const ProjectSymbol* b) {
            const auto rank = [](const ProjectSymbol* symbol) {
                return symbol->binding == SymbolBinding::External ? 0 : 1;
            };
            if (a->rva->value != b->rva->value) return a->rva->value < b->rva->value;
            if (rank(a) != rank(b)) return rank(a) < rank(b);
            return a->id < b->id;
        };
        for (auto& [id, symbols] : owned) std::ranges::sort(symbols, order);
        std::ranges::sort(unowned, order);
        std::ranges::sort(leading, {}, [](const auto* symbol) { return symbol->extent_start().value; });
        for (const auto* symbol : unowned) if (symbol->size && *symbol->size != 0) sized.push_back(symbol);
        if (!sized.empty()) {
            reaches.assign(4 * sized.size(), 0);
            plant(1, 0, sized.size());
        }
    }

    // The unowned sized symbol whose bytes hold the address: the one starting
    // nearest below it, and among those the first in binding order. Each of
    // the two searches visits a few nodes per tree level.
    const ProjectSymbol* holding(std::uint32_t address) const
    {
        if (sized.empty()) return nullptr;
        const auto limit = static_cast<std::size_t>(std::upper_bound(sized.begin(), sized.end(), address,
            [](std::uint32_t value, const ProjectSymbol* symbol) { return value < symbol->rva->value; }) - sized.begin());
        std::uint64_t steps = 0;
        const ProjectSymbol* result = nullptr;
        if (const auto last = last_reaching(1, 0, sized.size(), limit, address, steps)) {
            const auto start = sized[*last]->rva->value;
            const auto from = static_cast<std::size_t>(std::lower_bound(sized.begin(), sized.begin() + *last, start,
                [](const ProjectSymbol* symbol, std::uint32_t value) { return symbol->rva->value < value; }) - sized.begin());
            result = sized[*first_reaching(1, 0, sized.size(), from, *last, address, steps)];
        }
        sized_steps.fetch_add(steps, std::memory_order_relaxed);
        return result;
    }

    const ProjectSymbol* preceding(const Contribution& contribution, std::uint32_t address) const
    {
        const auto found = owned.find(contribution.id);
        if (found == owned.end()) return nullptr;
        const auto& symbols = found->second;
        auto above = std::upper_bound(symbols.begin(), symbols.end(), address,
            [](std::uint32_t value, const ProjectSymbol* symbol) { return value < symbol->rva->value; });
        if (above == symbols.begin()) return nullptr;
        const auto last = std::prev(above);
        const auto rva = (*last)->rva->value;
        auto first = std::lower_bound(symbols.begin(), above, rva,
            [](const ProjectSymbol* symbol, std::uint32_t value) { return symbol->rva->value < value; });
        return *first;
    }

    const Placed* narrowest(std::uint32_t address, bool one_past) const
    {
        const Placed* result = nullptr;
        auto index = static_cast<std::ptrdiff_t>(std::upper_bound(placed.begin(), placed.end(), address,
            [](std::uint32_t value, const Placed& entry) { return value < entry.start; }) - placed.begin());
        for (--index; index >= 0; --index) {
            const auto position = static_cast<std::size_t>(index);
            if (reach[position] <= address && !(one_past && reach[position] == address)) break;
            const auto& entry = placed[position];
            const bool inside = one_past ? entry.end == address
                                         : entry.start <= address && address < entry.end;
            if (!inside) continue;
            if (!result || entry.size < result->size
                || (entry.size == result->size && entry.contribution->id < result->contribution->id)) result = &entry;
        }
        return result;
    }
};

ReferenceBinder::ReferenceBinder(const Project& project)
    : impl_(std::make_unique<Impl>(detail::ProjectReadAccess::borrow(project))) {}
ReferenceBinder::ReferenceBinder(ProjectReadView model) : impl_(std::make_unique<Impl>(std::move(model))) {}
ReferenceBinder::~ReferenceBinder() = default;

std::optional<StableId> ReferenceBinder::owner(Rva address) const
{
    const auto* found = impl_->narrowest(address.value, false);
    if (!found) return {};
    return found->contribution->id;
}

std::optional<ReferenceBinding> ReferenceBinder::bind(Rva target) const
{
    const auto next = std::ranges::upper_bound(impl_->leading, target.value, {},
        [](const auto* symbol) { return symbol->extent_start().value; });
    if (next != impl_->leading.begin()) {
        const auto* symbol = *std::prev(next);
        if (target.value < symbol->rva->value)
            return ReferenceBinding{symbol->id, std::int64_t{target.value} - symbol->rva->value};
    }
    if (const auto* found = impl_->narrowest(target.value, false)) {
        if (const auto* symbol = impl_->preceding(*found->contribution, target.value)) {
            return ReferenceBinding{symbol->id, std::int64_t{target.value} - symbol->rva->value};
        }
        return ReferenceBinding{anchor_id(found->contribution->id),
                                std::int64_t{target.value} - found->contribution->rva.value};
    }
    const auto exact = std::lower_bound(impl_->unowned.begin(), impl_->unowned.end(), target.value,
        [](const ProjectSymbol* symbol, std::uint32_t value) { return symbol->rva->value < value; });
    if (exact != impl_->unowned.end() && (*exact)->rva->value == target.value) {
        return ReferenceBinding{(*exact)->id, 0};
    }
    if (const auto* symbol = impl_->holding(target.value))
        return ReferenceBinding{symbol->id, std::int64_t{target.value} - symbol->rva->value};
    if (const auto* ends = impl_->narrowest(target.value, true)) {
        if (const auto* symbol = impl_->preceding(*ends->contribution, target.value)) {
            return ReferenceBinding{symbol->id, std::int64_t{target.value} - symbol->rva->value};
        }
        return ReferenceBinding{anchor_id(ends->contribution->id),
                                std::int64_t{target.value} - ends->contribution->rva.value};
    }
    return {};
}

std::vector<ProjectReference> detail::decided_references(const ProjectReadView& model, const std::vector<StableId>& ids,
                                                         ReferenceState state)
{
    const auto operation = decision(state);
    if (state == ReferenceState::Unresolved) refuse(operation, "Undecided is no longer a state. Restore the relocation or strike it out.");
    if (state != ReferenceState::Accepted && state != ReferenceState::Rejected) refuse(operation, "unknown reference state");
    const auto references = model.references();
    // The first matching record wins, as in select_explicit_references.
    std::vector<const ProjectReference*> selected(ids.size(), nullptr);
    if (references.has_id_index()) {
        for (std::size_t i = 0; i < ids.size(); ++i) selected[i] = references.find_id(ids[i]);
    } else if (!ids.empty()) {
        std::unordered_map<std::string_view, const ProjectReference*> requested;
        requested.reserve(ids.size());
        for (const auto& id : ids) requested.try_emplace(id, nullptr);
        auto remaining = requested.size();
        for (const auto& reference : references) {
            const auto found = requested.find(reference.id);
            if (found != requested.end() && !found->second) {
                found->second = &reference;
                if (--remaining == 0) break;
            }
        }
        for (std::size_t i = 0; i < ids.size(); ++i) selected[i] = requested.at(ids[i]);
    }
    for (std::size_t i = 0; i < selected.size(); ++i) {
        if (!selected[i]) refuse(operation, "no reference has the identity " + ids[i]);
        if (state != ReferenceState::Accepted) continue;
        if (selected[i]->contribution_id.empty()) refuse(operation, selected[i]->id + " has no owning allocation");
    }
    std::vector<ProjectReference> result;
    std::unordered_map<std::string_view, bool> emitted;
    for (const auto* reference : selected) {
        if (reference->state == state || !emitted.try_emplace(reference->id, true).second) continue;
        result.push_back(*reference);
        result.back().state = state;
    }
    return result;
}

detail::ExplicitReferenceSelection detail::select_explicit_references(Project& project, const std::vector<StableId>& ids)
{
    ExplicitReferenceSelection result;
    result.records.reserve(ids.size());
    if (ids.empty()) return result;
    if (ids.size() == 1) {
        ++result.requested_ids_examined;
        ProjectReference* found = nullptr;
        for (auto& reference : project.references) {
            ++result.reference_records_examined;
            if (reference.id == ids.front()) { found = &reference; break; }
        }
        result.records.push_back(found);
        return result;
    }
    // Store only the requested identities, rather than a project-sized index.
    // The first matching record wins, as with the singleton linear lookup.
    std::unordered_map<std::string_view, ProjectReference*> requested;
    requested.reserve(ids.size());
    for (const auto& id : ids) {
        ++result.requested_ids_examined;
        requested.try_emplace(id, nullptr);
    }
    auto remaining = requested.size();
    for (auto& reference : project.references) {
        ++result.reference_records_examined;
        const auto found = requested.find(reference.id);
        if (found != requested.end() && !found->second) {
            found->second = &reference;
            if (--remaining == 0) break;
        }
    }
    for (const auto& id : ids) {
        ++result.requested_ids_examined;
        result.records.push_back(requested.find(id)->second);
    }
    return result;
}

std::size_t decide_references(Project& project, const ReferenceFilter& filter, ReferenceState state)
{
    const auto operation = decision(state);
    if (state == ReferenceState::Unresolved) refuse(operation, "Undecided is no longer a state. Restore the relocation or strike it out.");
    if (state != ReferenceState::Accepted && state != ReferenceState::Rejected) refuse(operation, "unknown reference state");
    std::unordered_map<std::string_view, std::string_view> modules;
    for (const auto& contribution : project.contributions) modules.emplace(contribution.id, contribution.module_id);
    if (!filter.module_id.empty()
        && std::ranges::find(project.modules, filter.module_id, &Module::id) == project.modules.end()) {
        refuse(operation, "no module has the identity " + filter.module_id);
    }
    if (!filter.contribution_id.empty() && !modules.contains(filter.contribution_id)) {
        refuse(operation, "no allocation has the identity " + filter.contribution_id);
    }
    const auto ready = [&](const ProjectReference& reference) {
        if (state != ReferenceState::Accepted) return;
        if (reference.contribution_id.empty()) refuse(operation, reference.id + " has no owning allocation");
    };
    std::unordered_set<std::string_view> targets;
    if (filter.unbound_only) for (const auto& symbol : project.symbols) targets.insert(symbol.id);
    const auto has_target = [&](const ProjectReference& reference) {
        return reference.target_id.starts_with("anchor:") ? modules.contains(std::string_view(reference.target_id).substr(7))
            : targets.contains(reference.target_id);
    };
    std::vector<ProjectReference*> selected;
    if (!filter.ids.empty()) {
        selected = detail::select_explicit_references(project, filter.ids).records;
        for (std::size_t i = 0; i < selected.size(); ++i) {
            if (!selected[i]) refuse(operation, "no reference has the identity " + filter.ids[i]);
            ready(*selected[i]);
        }
    } else {
        if (!filter.unbound_only) refuse(operation, "List relocation IDs, or use unbound_only for relocations without a target.");
        for (auto& reference : project.references) {
            if (has_target(reference)) continue;
            if (!filter.contribution_id.empty() && reference.contribution_id != filter.contribution_id) continue;
            if (!filter.module_id.empty()) {
                const auto owner = modules.find(reference.contribution_id);
                if (owner == modules.end() || owner->second != filter.module_id) continue;
            }
            if (!filter.target_id.empty() && reference.target_id != filter.target_id) continue;
            if (filter.kind && reference.kind != *filter.kind) continue;
            if (filter.begin && (reference.source.value < filter.begin->value
                                 || std::uint64_t{reference.source.value} >= filter.end)) continue;
            ready(reference);
            selected.push_back(&reference);
        }
        if (selected.empty()) refuse(operation, "No relocation without a target matches. List the relocation IDs to decide.");
    }
    std::size_t changed = 0;
    for (auto* reference : selected) if (reference->state != state) { reference->state = state; ++changed; }
    return changed;
}

} // namespace diffzilla
