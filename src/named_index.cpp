#include "named_index.hpp"
#include "code_analysis.hpp"
#include "sha256.hpp"
#include "startup_name.hpp"
#include "text_format.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <iterator>
#include <optional>
#include <utility>

namespace diffzilla::detail {
namespace {

using Access = ProjectReadAccess;
using Index = std::shared_ptr<const NamedSymbolIndex>;

std::atomic<std::uint64_t> builds{0};
std::atomic<std::uint64_t> ownership_builds{0};

// Only retained records prove by identity that their contents are unchanged.
bool retained(const ProjectReadView& model)
{
    return Access::same_retained_header(model, model) && Access::retained(model.sections())
        && Access::retained(model.modules()) && Access::retained(model.contributions())
        && Access::retained(model.symbols()) && Access::retained(model.references())
        && Access::retained(model.types()) && Access::retained(model.diagnostics())
        && Access::retained(model.extra_tables()) && Access::retained(model.fold_groups())
        && Access::retained(model.fold_members()) && Access::retained(model.comparison_units())
        && Access::retained(model.fold_emissions()) && Access::retained(model.fold_choices());
}

bool same_revision(const ProjectReadView& a, const ProjectReadView& b)
{
    return Access::same_retained_header(a, b) && Access::same_source(a, b);
}

// Waits for work another caller runs, while honouring this caller's cancellation.
template<class Value>
void await(const std::shared_future<Value>& future, const NativeTaskControl* control)
{
    while (future.wait_for(std::chrono::milliseconds(5)) != std::future_status::ready) task_checkpoint(control);
}

// A revision and its draft at most alternate in one edit session, so the two
// latest indexes are held even when no caller holds them.
constexpr std::size_t kept_revisions = 2;

// An index being built, what it is built for, and the thread that builds it.
struct Building {
    ProjectReadView model;
    std::string image_sha256;
    std::shared_future<Index> done;
    std::thread::id thread;
};

// Every live index, and every index being built. A live index is held only
// weakly here, so it lives as long as its callers and the kept ones do.
struct Entry {
    std::weak_ptr<const NamedSymbolIndex> index;
    std::shared_ptr<Building> building;
};

std::mutex cache_mutex;
std::vector<Entry> registry;
std::deque<Index> kept;
std::function<void()> build_observer;

// Under the lock. Returns the index that is no longer kept, to release after it.
Index keep(const Index& index)
{
    std::erase(kept, index);
    kept.push_back(index);
    if (kept.size() <= kept_revisions) return {};
    auto dropped = std::move(kept.front());
    kept.pop_front();
    return dropped;
}

} // namespace

NameOwnership::NameOwnership(const ProjectReadView& model, const NativeTaskControl* control) : model_(model)
{
    ownership_builds.fetch_add(1, std::memory_order_relaxed);
    names_.reserve(model_.symbols().size());
    for (const auto& symbol : model_.symbols()) {
        task_checkpoint(control);
        auto& flags = names_[symbol.name];
        if (symbol.rva) flags |= at_address;
        if (!symbol.contribution_id.empty()) flags |= with_module;
    }
    eligible_ = static_cast<std::size_t>(std::ranges::count(names_, at_address, [](const auto& entry) { return entry.second; }));
    if (!eligible_) eligible_ = std::ranges::any_of(model_.symbols(), [&](const auto& symbol) { return eligible(symbol); });
}

bool NameOwnership::eligible(std::string_view name) const
{
    const auto found = names_.find(name);
    return found != names_.end() && found->second == at_address;
}

bool NameOwnership::eligible(const ProjectSymbol& symbol) const
{
    if (symbol.binding == SymbolBinding::Local && static_initializer_name(symbol.name)) return symbol.rva && symbol.contribution_id.empty();
    return eligible(std::string_view(symbol.name));
}

bool NameOwnership::owned(std::string_view name) const
{
    const auto found = names_.find(name);
    return found != names_.end() && (found->second & with_module);
}

NamedSymbolIndex::NamedSymbolIndex(ProjectReadView model, std::string image_sha256, const NativeTaskControl* control,
                                   std::shared_ptr<const NameOwnership> ownership)
    : model_(std::move(model)), image_sha256_(std::move(image_sha256)), binder_(model_),
      metadata_(std::make_shared<const CodeMetadataIndex>(model_, control)),
      ownership_(ownership ? std::move(ownership) : std::make_shared<const NameOwnership>(model_, control))
{
    builds.fetch_add(1, std::memory_order_relaxed);
    const auto sections = model_.sections();
    starts_.resize(sections.size());
    extent_starts_.resize(sections.size());
    // Structural validation allows logical sections to overlap. Cut at every
    // edge of a section, the same sections hold every address of a piece, so
    // the work follows how much the sections overlap.
    for (const auto& section : sections) {
        task_checkpoint(control);
        if (section.start.value >= section.end) continue;
        cuts_.push_back(section.start.value);
        cuts_.push_back(section.end);
    }
    std::ranges::sort(cuts_);
    cuts_.erase(std::ranges::unique(cuts_).begin(), cuts_.end());
    const auto pieces = cuts_.empty() ? std::size_t{0} : cuts_.size() - 1;
    const auto cut = [&](std::uint64_t value) {
        return static_cast<std::size_t>(std::ranges::lower_bound(cuts_, value) - cuts_.begin());
    };
    firsts_.assign(pieces + 1, 0);
    for (const auto& section : sections) {
        task_checkpoint(control);
        if (section.start.value >= section.end) continue;
        for (auto piece = cut(section.start.value), end = cut(section.end); piece < end; ++piece) {
            ++section_work_;
            ++firsts_[piece + 1];
        }
    }
    for (std::size_t piece = 0; piece < pieces; ++piece) firsts_[piece + 1] += firsts_[piece];
    holders_.resize(firsts_.back());
    best_.assign(pieces, no_section);
    std::vector<std::uint64_t> best_size(pieces);
    auto next = firsts_;
    std::size_t index = 0;
    for (const auto& section : sections) {
        task_checkpoint(control);
        const auto at = index++;
        if (section.start.value >= section.end) continue;
        const auto size = section.end - section.start.value;
        for (auto piece = cut(section.start.value), end = cut(section.end); piece < end; ++piece) {
            ++section_work_;
            holders_[next[piece]++] = at;
            // Sections come in model order, so of two as narrow the first stays.
            if (best_[piece] == no_section || size < best_size[piece]) {
                best_[piece] = at;
                best_size[piece] = size;
            }
        }
    }
    for (const auto& symbol : model_.symbols()) {
        task_checkpoint(control);
        if (!symbol.rva || symbol.name.empty()) continue;
        const auto piece = piece_of(symbol.rva->value);
        if (!piece) continue;
        // A name inside several sections is a start of each of them.
        for (auto at = firsts_[*piece]; at < firsts_[*piece + 1]; ++at) {
            ++section_work_;
            starts_[holders_[at]].push_back(symbol.rva->value);
            extent_starts_[holders_[at]].push_back(symbol.extent_start().value);
        }
    }
    Sha256 digest;
    index = 0;
    for (const auto& section : sections) {
        auto& values = starts_[index];
        auto& extents = extent_starts_[index++];
        std::ranges::sort(extents);
        extents.erase(std::ranges::unique(extents).begin(), extents.end());
        std::ranges::sort(values);
        values.erase(std::ranges::unique(values).begin(), values.end());
        digest.update(section.id);
        digest.update(":" + hex(section.start.value) + "-" + hex(section.end));
        for (const auto value : values) digest.update("," + hex(value));
        if (values != extents) {
            digest.update(";extents");
            for (const auto value : extents) digest.update("," + hex(value));
        }
        digest.update("\n");
    }
    starts_digest_ = digest.finish();
}

std::span<const std::uint32_t> NamedSymbolIndex::named_starts(std::size_t section) const
{
    if (section >= starts_.size()) throw ValidationError("named starts: no such section");
    return starts_[section];
}

std::optional<std::size_t> NamedSymbolIndex::piece_of(std::uint32_t address) const
{
    const auto above = std::ranges::upper_bound(cuts_, address);
    if (above == cuts_.begin() || above == cuts_.end()) return {};
    return static_cast<std::size_t>(above - cuts_.begin()) - 1;
}

std::optional<std::size_t> NamedSymbolIndex::section_of(Rva address, std::size_t* work) const
{
    const auto piece = piece_of(address.value);
    if (!piece) return {};
    if (work) ++*work;
    if (best_[*piece] == no_section) return {};
    return best_[*piece];
}

std::optional<std::uint32_t> NamedSymbolIndex::next_named_start(Rva address) const
{
    const auto section = section_of(address);
    if (!section) return {};
    const auto& values = extent_starts_[*section];
    const auto next = std::ranges::upper_bound(values, address.value);
    if (next == values.end()) return {};
    return *next;
}

std::shared_ptr<const FunctionProposal> NamedSymbolIndex::discover(const PeImage& image, Rva address,
                                                                  const NativeTaskControl* control) const
{
    if (image.sha256() != image_sha256_) throw ValidationError("named index belongs to another executable");
    for (;;) {
        // Only the caller that starts the analysis makes a promise.
        std::optional<std::promise<std::shared_ptr<const FunctionProposal>>> promise;
        std::shared_future<std::shared_ptr<const FunctionProposal>> running;
        {
            std::lock_guard lock(discovery_mutex_);
            if (const auto found = discoveries_.find(address.value); found != discoveries_.end()) return found->second;
            if (const auto found = running_.find(address.value); found != running_.end()) {
                // Its own analysis asks for it: waiting would wait forever.
                if (found->second.thread == std::this_thread::get_id())
                    throw ValidationError("named index: the discovery at " + hex(address.value)
                                          + " asked for itself while it runs");
                running = found->second.done;
            } else {
                promise.emplace();
                running_.emplace(address.value, Running{promise->get_future().share(), std::this_thread::get_id()});
            }
        }
        if (!promise) {
            // Another caller analyzes this address. If it fails, for example
            // because it was cancelled, ask again.
            await(running, control);
            try { return running.get(); }
            catch (...) { continue; }
        }
        std::shared_ptr<const FunctionProposal> proposal;
        try {
            analyses_.fetch_add(1, std::memory_order_relaxed);
            proposal = std::make_shared<const FunctionProposal>(
                analyze_function_prepared(model_, image, address, {}, control, metadata_));
            // Publishing can fail too, and then no one may wait for this analysis.
            std::lock_guard lock(discovery_mutex_);
            discoveries_.emplace(address.value, proposal);
            running_.erase(address.value);
        } catch (...) {
            {
                std::lock_guard lock(discovery_mutex_);
                running_.erase(address.value);
            }
            promise->set_exception(std::current_exception());
            throw;
        }
        promise->set_value(proposal);
        return proposal;
    }
}

std::size_t NamedSymbolIndex::discovered() const
{
    std::lock_guard lock(discovery_mutex_);
    return discoveries_.size();
}

std::size_t NamedSymbolIndex::analyzing() const
{
    std::lock_guard lock(discovery_mutex_);
    return running_.size();
}

std::shared_ptr<const diff::NoModuleOriginal> NamedSymbolIndex::ownerless(const std::string& key) const
{
    std::lock_guard lock(ownerless_mutex_);
    const auto found = ownerless_.find(key);
    return found == ownerless_.end() ? nullptr : found->second;
}

std::shared_ptr<const diff::NoModuleOriginal> NamedSymbolIndex::keep_ownerless(
    const std::string& key, std::shared_ptr<const diff::NoModuleOriginal> value) const
{
    std::lock_guard lock(ownerless_mutex_);
    return ownerless_.try_emplace(key, std::move(value)).first->second;
}

std::shared_ptr<const NamedSymbolIndex> shared_named_index(const ProjectReadView& model, const PeImage& image,
                                                           const NativeTaskControl* control,
                                                           std::shared_ptr<const NameOwnership> ownership)
{
    if (!model.valid()) throw ValidationError("named index: the model is empty");
    if (model.image().sha256 != image.sha256()) throw ValidationError("named index: the executable does not match this project");
    if (!retained(model)) return std::make_shared<const NamedSymbolIndex>(model, image.sha256(), control, std::move(ownership));
    for (;;) {
        // Released after the lock, so no index is destroyed while it is held.
        Index dropped;
        std::shared_ptr<Building> waiting, mine;
        // Only the caller that starts the build makes a promise.
        std::optional<std::promise<Index>> promise;
        {
            std::lock_guard lock(cache_mutex);
            std::erase_if(registry, [](const Entry& entry) { return !entry.building && entry.index.expired(); });
            for (const auto& entry : registry) {
                if (entry.building) {
                    if (entry.building->image_sha256 == image.sha256() && same_revision(entry.building->model, model)) {
                        // Its own build asks for it: waiting would wait forever.
                        if (entry.building->thread == std::this_thread::get_id())
                            throw ValidationError("named index: building the index asked for that same index");
                        waiting = entry.building;
                        break;
                    }
                    continue;
                }
                auto live = entry.index.lock();
                if (live && live->image_sha256() == image.sha256() && same_revision(live->model(), model)) {
                    dropped = keep(live);
                    return live;
                }
            }
            if (!waiting) {
                promise.emplace();
                mine = std::make_shared<Building>(
                    Building{model, image.sha256(), promise->get_future().share(), std::this_thread::get_id()});
                registry.push_back({{}, mine});
            }
        }
        if (waiting) {
            // Another caller builds this revision's index. If it fails, ask again.
            await(waiting->done, control);
            try { return waiting->done.get(); }
            catch (...) { continue; }
        }
        // Built outside the lock: other revisions are served meanwhile, and
        // callers for this one wait for this build.
        Index built;
        try {
            // Only tests set the observer. In a normal run this is one test of an
            // empty std::function, once per index build and never per request.
            if (build_observer) build_observer();
            built = std::make_shared<const NamedSymbolIndex>(model, image.sha256(), control, std::move(ownership));
            // Keeping it can fail too, so it comes before the entry changes.
            std::lock_guard lock(cache_mutex);
            dropped = keep(built);
            for (auto& entry : registry) {
                if (entry.building != mine) continue;
                entry.index = built;
                entry.building.reset();
            }
        } catch (...) {
            {
                std::lock_guard lock(cache_mutex);
                std::erase_if(registry, [&](const Entry& entry) { return entry.building == mine; });
            }
            promise->set_exception(std::current_exception());
            throw;
        }
        promise->set_value(built);
        return built;
    }
}

std::uint64_t named_index_builds() noexcept { return builds.load(std::memory_order_relaxed); }
std::uint64_t name_ownership_builds() noexcept { return ownership_builds.load(std::memory_order_relaxed); }

ObserveNamedIndexBuilds::ObserveNamedIndexBuilds(std::function<void()> observer)
    : previous_(std::exchange(build_observer, std::move(observer)))
{
}

ObserveNamedIndexBuilds::~ObserveNamedIndexBuilds() { build_observer = std::move(previous_); }

std::shared_ptr<const diff::LocateIndex> NamedSymbolIndex::locate_index(
    const std::function<std::shared_ptr<const diff::LocateIndex>()> &factory, const NativeTaskControl *control) const
{
    using Value = std::shared_ptr<const diff::LocateIndex>;
    std::shared_future<Value> waiting;
    std::shared_ptr<std::promise<Value>> promise;
    {
        std::lock_guard lock(locate_mutex_);
        if (locate_)
            return locate_;
        if (locate_running_.valid())
        {
            if (locate_thread_ == std::this_thread::get_id())
                throw ValidationError("Locate index construction cannot request itself");
            waiting = locate_running_;
        }
        else
        {
            promise = std::make_shared<std::promise<Value>>();
            locate_running_ = promise->get_future().share();
            locate_thread_ = std::this_thread::get_id();
        }
    }
    if (waiting.valid())
    {
        await(waiting, control);
        try
        {
            return waiting.get();
        }
        catch (const TaskCancelled &)
        {
            task_checkpoint(control);
            return locate_index(factory, control);
        }
    }
    try
    {
        auto built = factory();
        {
            std::lock_guard lock(locate_mutex_);
            locate_ = built;
            locate_running_ = {};
            locate_thread_ = {};
        }
        promise->set_value(built);
        return built;
    }
    catch (...)
    {
        {
            std::lock_guard lock(locate_mutex_);
            locate_running_ = {};
            locate_thread_ = {};
        }
        promise->set_exception(std::current_exception());
        throw;
    }
}

} // namespace diffzilla::detail
