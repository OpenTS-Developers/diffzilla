#include "diff_image_comparison_pool.hpp"
#include "diff_input_charge.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <array>
#include <condition_variable>
#include <list>
#include <map>
#include <mutex>
namespace diffzilla::diff
{
namespace
{
struct Job {
    std::string key, slot_key;
    std::shared_ptr<const ImageComparisonRequest> payload;
    std::optional<std::uint64_t> revision;
    std::stop_source stop;
    std::shared_ptr<const ImageCachedComparison> value;
    std::exception_ptr error;
    std::size_t bytes = 0;
    bool priority = false, running = false, done = false, cancelled = false, reused = false, superseded = false;
};
bool may_replace(std::optional<std::uint64_t> incoming, std::optional<std::uint64_t> active)
{
    if (incoming.has_value() != active.has_value())
        return false; // An unversioned client cannot establish revision authority.
    return !incoming || *incoming >= *active;
}
bool promote(Job& job, std::optional<std::uint64_t> revision)
{
    if (revision && (!job.revision || *revision > *job.revision)) {
        job.revision = revision;
        return true;
    }
    return false;
}
std::string slot_key(std::string_view unit, std::string_view slot)
{
    detail::Sha256 hash;
    hash.update("diffzilla/image-work-slot/v1");
    for (const auto text : {unit, slot}) {
        std::array<char, 8> size{};
        for (unsigned n = 0; n < size.size(); ++n)
            size[n] = static_cast<char>((std::uint64_t(text.size()) >> (8 * n)) & 255);
        hash.update(std::string_view(size.data(), size.size()));
        hash.update(text);
    }
    return hash.finish();
}
} // namespace
struct ImageComparisonWorkState {
    std::shared_ptr<ImageComparisonCache> cache;
    ImageComparisonWorkPool::Work work;
    ImageComparisonWorkLimits limits;
    ImageComparisonWorkStats stats;
    std::mutex mutex;
    std::condition_variable_any condition;
    std::list<std::shared_ptr<Job>> jobs;
    std::map<std::string, std::shared_ptr<Job>, std::less<>> slots;
    bool closed = false;
};
namespace
{
void remove_job(ImageComparisonWorkState& s, const std::shared_ptr<Job>& job)
{
    s.stats.bytes -= job->bytes;
    job->payload.reset();
    const auto slot = s.slots.find(job->slot_key);
    if (slot != s.slots.end() && slot->second == job)
        s.slots.erase(slot);
    const auto at = std::find(s.jobs.begin(), s.jobs.end(), job);
    if (at != s.jobs.end())
        s.jobs.erase(at);
}
void cancel(const std::shared_ptr<ImageComparisonWorkState>& state, bool close)
{
    // Copies of stop sources allocate no state. Request stops outside the pool
    // lock because a supplied worker may register stop callbacks.
    std::array<std::optional<std::stop_source>, 128> stops;
    std::size_t count = 0;
    {
        std::lock_guard lock(state->mutex);
        state->closed = state->closed || close;
        ++state->stats.epoch;
        for (auto it = state->jobs.begin(); it != state->jobs.end();) {
            const auto job = *it++;
            job->cancelled = true;
            stops[count++] = job->stop;
            if (!job->running) {
                job->done = true;
                ++state->stats.cancelled;
                remove_job(*state, job);
            }
        }
    }
    state->condition.notify_all();
    for (std::size_t n = 0; n < count; ++n)
        stops[n]->request_stop();
}
void worker(std::shared_ptr<ImageComparisonWorkState> state)
{
    for (;;) {
        std::shared_ptr<Job> job;
        {
            std::unique_lock lock(state->mutex);
            const auto runnable = [&] {
                return std::ranges::any_of(state->jobs, [](const auto& j) { return !j->running && !j->cancelled; });
            };
            state->condition.wait(lock, [&] { return state->closed || runnable(); });
            if (state->closed)
                return;
            for (const auto& candidate : state->jobs)
                if (!candidate->running && !candidate->cancelled && (!job || (!job->priority && candidate->priority)))
                    job = candidate;
            job->running = true;
            ++state->stats.running;
        }
        ImageComparisonReuse result;
        std::exception_ptr error;
        bool cancelled = false;
        try {
            NativeTaskControl control;
            control.stop_token = job->stop.get_token();
            result = state->work(*state->cache, *job->payload, &control);
        } catch (const TaskCancelled&) {
            cancelled = true;
        } catch (...) {
            error = std::current_exception();
        }
        {
            std::lock_guard lock(state->mutex);
            --state->stats.running;
            job->running = false;
            job->done = true;
            job->cancelled = job->cancelled || state->closed || cancelled;
            if (job->cancelled)
                ++state->stats.cancelled;
            else if (error) {
                job->error = error;
                ++state->stats.failed;
            } else {
                job->value = std::move(result.value);
                job->reused = result.reused;
                ++state->stats.completed;
            }
            remove_job(*state, job);
        }
        state->condition.notify_all();
    }
}
void epoch_check(const ImageComparisonWorkState& state, std::optional<std::uint64_t> epoch)
{
    if (state.closed || (epoch && *epoch != state.stats.epoch))
        throw TaskCancelled{};
}
ImageComparisonReuse ready(const std::shared_ptr<ImageComparisonWorkState>& state, std::optional<std::uint64_t> epoch,
                           std::shared_ptr<const ImageCachedComparison> value, bool reused,
                           const NativeTaskControl* control)
{
    detail::task_progress(control, "image-comparison-job-ready", 1, 1);
    // Progress may retire the input epoch or destroy the pool. Retain only the
    // shared state across that callback and fence adoption afterwards.
    {
        std::lock_guard lock(state->mutex);
        epoch_check(*state, epoch);
    }
    return {std::move(value), reused};
}
} // namespace
ImageComparisonWorkPool::ImageComparisonWorkPool(std::shared_ptr<ImageComparisonCache> cache,
                                                 ImageComparisonWorkLimits limits, Work work)
{
    if (!cache || !limits.workers || limits.workers > 4 || !limits.jobs || limits.jobs > 128 || !limits.unit_jobs ||
        limits.unit_jobs > limits.jobs || limits.bytes < 8192 || limits.bytes > 256 * 1024 * 1024)
        throw ValidationError("Invalid image comparison worker limits");
    state_ = std::make_shared<ImageComparisonWorkState>();
    state_->cache = std::move(cache);
    state_->limits = limits;
    state_->stats.bytes = 4096;
    state_->work = work ? std::move(work) : Work([](auto& memo, const auto& request, const auto* control) {
        return memo.compare(request.unit, request.evidence, request.target, request.base, request.options, control,
                            request.slot);
    });
    try {
        workers_.reserve(limits.workers);
        for (std::size_t n = 0; n < limits.workers; ++n)
            workers_.emplace_back(worker, state_);
    } catch (...) {
        cancel(state_, true);
        for (auto& thread : workers_)
            if (thread.joinable())
                thread.join();
        throw;
    }
}
ImageComparisonWorkPool::~ImageComparisonWorkPool()
{
    cancel(state_, true);
    for (auto& thread : workers_)
        if (thread.joinable())
            thread.join();
}
void ImageComparisonWorkPool::cancel_all() { cancel(state_, false); }
ImageComparisonWorkStats ImageComparisonWorkPool::stats() const
{
    std::lock_guard lock(state_->mutex);
    auto stats = state_->stats;
    stats.jobs = state_->jobs.size();
    stats.pending = stats.jobs - stats.running;
    return stats;
}
ImageComparisonReuse ImageComparisonWorkPool::compare(std::string_view unit, std::string_view slot,
                                                      std::string_view evidence, const SymbolInput& target,
                                                      const SymbolInput& base, const CompareOptions& options,
                                                      const NativeTaskControl* control, bool priority,
                                                      std::optional<std::uint64_t> epoch,
                                                      std::optional<std::uint64_t> revision)
{
    const auto state = state_; // No caller/pool object is accessed after callbacks.
    if (revision && !epoch)
        throw ValidationError("Comparing an edited mapping requires the input version");
    const auto stop = control ? control->stop_token : std::stop_token{};
    detail::task_checkpoint(control);
    {
        std::lock_guard lock(state->mutex);
        epoch_check(*state, epoch);
    }
    const auto inline_work = [&](const ImageComparisonRequest* owned = nullptr) {
        {
            std::lock_guard lock(state->mutex);
            epoch_check(*state, epoch);
            ++state->stats.inline_work;
        }
        auto result = owned ? state->cache->compare(owned->unit, owned->evidence, owned->target, owned->base,
                                                    owned->options, control, owned->slot)
                            : state->cache->compare(unit, evidence, target, base, options, control, slot);
        {
            std::lock_guard lock(state->mutex);
            epoch_check(*state, epoch);
        }
        return result;
    };
    if (unit.size() > 65536 || slot.size() > 65536 || evidence.size() > 65536)
        return inline_work();
    std::string key;
    try {
        key = image_comparison_key(unit, evidence, target, base, options, control);
    } catch (const ExportLimitError&) {
        return inline_work();
    }
    const auto identity = slot_key(unit, slot);
    if (auto hit = state->cache->find_key(key)) {
        std::shared_ptr<Job> obsolete;
        bool promoted = false;
        {
            std::lock_guard lock(state->mutex);
            epoch_check(*state, epoch);
            const auto at = state->slots.find(identity);
            if (at != state->slots.end() && !at->second->cancelled && at->second->key == key)
                promoted = promote(*at->second, revision);
            if (at != state->slots.end() && at->second->key != key && !at->second->cancelled &&
                may_replace(revision, at->second->revision)) {
                obsolete = at->second;
                obsolete->cancelled = true;
                obsolete->superseded = true;
                if (!obsolete->running) {
                    obsolete->done = true;
                    ++state->stats.cancelled;
                    remove_job(*state, obsolete);
                }
            }
        }
        if (obsolete)
            obsolete->stop.request_stop();
        if (obsolete || promoted)
            state->condition.notify_all();
        return ready(state, epoch, std::move(hit), true, control);
    }
    ImageInputCharge charge{state->limits.bytes - 4096};
    if (!charge.add(sizeof(Job) + sizeof(ImageComparisonRequest) + 4096) || !charge.input(target) ||
        !charge.input(base) || !charge.options(options) ||
        !charge.add(unit.size() + slot.size() + evidence.size() + key.size() + 1, 4))
        return inline_work();
    const auto needed = charge.used;
    std::shared_ptr<Job> job;
    std::shared_ptr<const ImageComparisonRequest> owned_request;
    bool joined = false;
    {
        std::unique_lock lock(state->mutex);
        for (;;) {
            if (stop.stop_requested())
                throw TaskCancelled{};
            epoch_check(*state, epoch);
            if (const auto at = state->slots.find(identity); at != state->slots.end()) {
                auto previous = at->second;
                if (!previous->cancelled && previous->key == key) {
                    job = previous;
                    job->priority = job->priority || priority;
                    promote(*job, revision);
                    joined = true;
                    ++state->stats.joined;
                    break;
                }
                if (!previous->cancelled) {
                    if (!may_replace(revision, previous->revision)) {
                        lock.unlock();
                        return inline_work();
                    }
                    previous->cancelled = true;
                    previous->superseded = true;
                    if (!previous->running) {
                        previous->done = true;
                        ++state->stats.cancelled;
                        remove_job(*state, previous);
                    }
                    lock.unlock();
                    previous->stop.request_stop();
                    state->condition.notify_all();
                    lock.lock();
                    continue;
                }
            }
            const auto has_room = [&] {
                if (state->jobs.size() >= state->limits.jobs || needed > state->limits.bytes - state->stats.bytes)
                    return false;
                const auto count = std::ranges::count_if(
                    state->jobs, [&](const auto& j) { return j->payload && j->payload->unit == unit; });
                return static_cast<std::size_t>(count) < state->limits.unit_jobs;
            };
            if (!has_room()) {
                state->condition.wait(lock, stop, [&] {
                    const auto at = state->slots.find(identity);
                    return state->closed || (epoch && *epoch != state->stats.epoch) || has_room() ||
                           (at != state->slots.end() && !at->second->cancelled &&
                            (at->second->key == key || !may_replace(revision, at->second->revision)));
                });
                continue;
            }
            // Reserve before allocating/copying any queued payload. There are no
            // callbacks while owned fields and map/list nodes are prepared.
            state->stats.bytes += needed;
            bool listed = false;
            try {
                job = std::make_shared<Job>();
                job->key = key;
                job->slot_key = identity;
                job->bytes = needed;
                job->priority = priority;
                job->revision = revision;
                job->payload = std::make_shared<const ImageComparisonRequest>(ImageComparisonRequest{
                    std::string(unit), std::string(slot), std::string(evidence), target, base, options});
                state->jobs.push_back(job);
                listed = true;
                const auto [at, inserted] = state->slots.try_emplace(identity, job);
                if (!inserted)
                    at->second = job;
                ++state->stats.submitted;
            } catch (...) {
                if (listed) {
                    const auto at = std::find(state->jobs.begin(), state->jobs.end(), job);
                    state->jobs.erase(at);
                }
                if (job)
                    job->payload.reset();
                job.reset();
                state->stats.bytes -= needed;
                throw;
            }
            break;
        }
        // Retain an immutable lease before callbacks. Worker retirement clears
        // its payload; a replacement may still need these exact old inputs.
        if (revision)
            owned_request = job->payload;
    }
    state->condition.notify_all();
    detail::task_progress(control, joined ? "image-comparison-job-joined" : "image-comparison-job-queued", 1, 1);
    std::shared_ptr<const ImageCachedComparison> result;
    bool reused = false, replaced = false;
    std::exception_ptr error;
    {
        std::unique_lock lock(state->mutex);
        state->condition.wait(lock, stop, [&] {
            return job->done || job->cancelled || state->closed || (epoch && *epoch != state->stats.epoch);
        });
        if (stop.stop_requested())
            throw TaskCancelled{};
        epoch_check(*state, epoch);
        if (job->cancelled) {
            if (!revision || !job->superseded)
                throw TaskCancelled{};
            replaced = true;
        } else {
            error = job->error;
            result = job->value;
            reused = joined || job->reused;
        }
    }
    if (replaced) {
        if (!owned_request)
            throw ValidationError("Replaced image work lost its owned input lease");
        return inline_work(owned_request.get());
    }
    owned_request.reset();
    if (error)
        std::rethrow_exception(error);
    if (!result)
        throw ValidationError("Image comparison worker returned no result");
    return ready(state, epoch, std::move(result), reused, control);
}
} // namespace diffzilla::diff
