#include "diff_image_comparison_pool.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <iostream>
#include <mutex>
#include "test_case.hpp"
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
using namespace std::chrono_literals;
namespace
{
using ::diffzilla::test::need;
d::SymbolInput code(unsigned immediate = 1)
{
    d::SymbolInput v;
    v.name = "Entry";
    v.native_symbol = "entry";
    v.native_owner = "code";
    v.native_unit = "u";
    v.address = 0x401000;
    v.size = 6;
    v.extent_source = d::ExtentSource::Mapping;
    v.bytes = {std::byte{0xb8}, std::byte(immediate), std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
    return v;
}
struct Gate {
    std::mutex mutex;
    std::condition_variable_any condition;
    bool open = false;
    unsigned starts = 0;
    std::atomic<bool> cancelled = false;
    void wait(const NativeTaskControl* control)
    {
        std::unique_lock lock(mutex);
        ++starts;
        condition.notify_all();
        condition.wait(lock, control->stop_token, [&] { return open; });
        cancelled = control->stop_token.stop_requested();
        detail::task_checkpoint(control);
    }
    void release()
    {
        std::lock_guard lock(mutex);
        open = true;
        condition.notify_all();
    }
    void started(unsigned count = 1)
    {
        std::unique_lock lock(mutex);
        need(condition.wait_for(lock, 5s, [&] { return starts >= count; }), "Worker did not start");
    }
};
struct Rig {
    std::array<Gate, 4> gates;
    std::mutex mutex;
    std::vector<std::string> starts;
    std::shared_ptr<d::ImageComparisonCache> cache = std::make_shared<d::ImageComparisonCache>();
    std::shared_ptr<d::ImageComparisonWorkPool> pool;
    std::vector<std::future<d::ImageComparisonReuse>> futures;
    explicit Rig(d::ImageComparisonWorkLimits limits = {})
    {
        pool = std::make_shared<d::ImageComparisonWorkPool>(
            cache, limits, [this](auto& memo, const auto& request, const auto* control) {
                {
                    std::lock_guard lock(mutex);
                    starts.push_back(request.slot);
                }
                const auto n = static_cast<std::size_t>(request.slot.front() - 'A');
                if (n < gates.size())
                    gates[n].wait(control);
                return memo.compare(request.unit, request.evidence, request.target, request.base, request.options,
                                    control);
            });
    }
    ~Rig()
    {
        pool->cancel_all();
        for (auto& gate : gates)
            gate.release();
        futures.clear();
        pool.reset();
    }
    std::size_t launch(std::string slot, unsigned immediate = 1, std::stop_token stop = {}, bool priority = false,
                       std::optional<std::uint64_t> epoch = {}, std::optional<std::uint64_t> revision = {})
    {
        futures.push_back(std::async(std::launch::async, [this, slot, immediate, stop, priority, epoch, revision] {
            NativeTaskControl control;
            control.stop_token = stop;
            return pool->compare(slot, slot, "evidence", code(immediate), code(), {}, &control, priority, epoch,
                                 revision);
        }));
        return futures.size() - 1;
    }
    d::ImageComparisonReuse get(std::size_t index)
    {
        need(futures[index].wait_for(5s) == std::future_status::ready, "Comparison waiter did not finish");
        return futures[index].get();
    }
    void cancelled(std::size_t index)
    {
        try {
            (void)get(index);
            throw std::runtime_error("Cancelled waiter returned a value");
        } catch (const TaskCancelled&) {
        }
    }
    void queued(std::uint64_t count)
    {
        const auto until = std::chrono::steady_clock::now() + 5s;
        while (pool->stats().submitted < count && std::chrono::steady_clock::now() < until)
            std::this_thread::yield();
        need(pool->stats().submitted >= count, "Request was not queued");
    }
    void idle()
    {
        const auto until = std::chrono::steady_clock::now() + 5s;
        while (pool->stats().jobs && std::chrono::steady_clock::now() < until)
            std::this_thread::yield();
        need(!pool->stats().jobs, "Workers did not drain");
        need(pool->stats().bytes == 4096, "Queued payload charge leaked");
    }
};
void detached_waiter()
{
    Rig rig;
    rig.gates[1].release();
    std::stop_source stop;
    auto a = code();
    auto b = code();
    d::CompareOptions options;
    rig.futures.push_back(std::async(std::launch::async, [&] {
        NativeTaskControl control;
        control.stop_token = stop.get_token();
        return rig.pool->compare("A", "A", "evidence", a, b, options, &control);
    }));
    rig.gates[0].started();
    stop.request_stop();
    rig.cancelled(0);
    a.bytes.clear();
    a.references.clear();
    b = {};
    options.toolchain = "caller changed";
    need(!rig.gates[0].cancelled, "Caller cancellation reached independent job");
    const auto other = rig.get(rig.launch("B"));
    need(other.value->selected().strict_percent == 100, "Unrelated unit did not complete");
    need(rig.pool->stats().running == 1, "Detached job was not retained");
    rig.gates[0].release();
    rig.idle();
    const auto hit = rig.pool->compare("A", "A", "evidence", code(), code(), {});
    need(hit.reused && hit.value->selected().strict_percent == 100, "Owned detached result was lost");
    need(rig.pool->stats().submitted == 2, "Cache hit started another job");
}
void replacement()
{
    Rig rig;
    const auto old = rig.launch("A");
    rig.gates[0].started();
    const auto other = rig.launch("B");
    rig.gates[1].started();
    const auto next = rig.launch("A", 2);
    rig.gates[0].started(2);
    rig.cancelled(old);
    need(!rig.gates[1].cancelled, "Replacing one slot cancelled another unit");
    rig.gates[0].release();
    need(rig.get(next).value->selected().strict_percent < 100, "Replacement borrowed obsolete result");
    rig.gates[1].release();
    need(rig.get(other).value->selected().strict_percent == 100, "Other job was lost");
    rig.idle();
    need(rig.pool->stats().cancelled == 1, "Obsolete slot was not cancelled exactly once");
}
void priority()
{
    d::ImageComparisonWorkLimits limits;
    limits.workers = 1;
    Rig rig(limits);
    rig.gates[1].release();
    rig.gates[2].release();
    const auto blocker = rig.launch("A");
    rig.gates[0].started();
    const auto normal = rig.launch("B");
    rig.queued(2);
    const auto preferred = rig.launch("C", 1, {}, true);
    rig.queued(3);
    rig.gates[0].release();
    (void)rig.get(blocker);
    (void)rig.get(normal);
    (void)rig.get(preferred);
    need(rig.starts == std::vector<std::string>{"A", "C", "B"}, "Pending selected unit did not run first");
    rig.idle();
}
void bounds_and_epoch()
{
    d::ImageComparisonWorkLimits limits;
    limits.workers = 1;
    limits.jobs = limits.unit_jobs = 1;
    limits.bytes = 65536;
    Rig rig(limits);
    const auto epoch = rig.pool->stats().epoch;
    const auto a = rig.launch("A", 1, {}, false, epoch);
    rig.gates[0].started();
    std::stop_source stop;
    const auto b = rig.launch("B", 1, stop.get_token());
    stop.request_stop();
    rig.cancelled(b);
    need(rig.pool->stats().submitted == 1 && rig.pool->stats().bytes <= limits.bytes,
         "Admission escaped job/byte bounds");
    rig.pool->cancel_all();
    rig.cancelled(a);
    rig.idle();
    try {
        (void)rig.pool->compare("C", "C", "evidence", code(), code(), {}, nullptr, false, epoch);
        throw std::runtime_error("Old input epoch was adopted");
    } catch (const TaskCancelled&) {
    }
    need(rig.pool->stats().epoch == epoch + 1, "Input epoch did not advance");
    rig.gates[2].release();
    (void)rig.get(rig.launch("C"));
}
void joined_and_callbacks()
{
    Rig rig;
    const auto first = rig.launch("A");
    rig.gates[0].started();
    std::stop_source stop;
    auto a = code();
    auto b = code();
    d::CompareOptions options;
    const auto caller = std::this_thread::get_id();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    control.progress = [&](const auto& progress) {
        need(std::this_thread::get_id() == caller, "Worker invoked caller progress");
        if (progress.phase == "image-comparison-job-joined") {
            a = {};
            b = {};
            options.toolchain = "changed";
            stop.request_stop();
        }
    };
    try {
        (void)rig.pool->compare("A", "A", "evidence", a, b, options, &control);
        throw std::runtime_error("Callback cancellation did not detach");
    } catch (const TaskCancelled&) {
    }
    need(rig.pool->stats().submitted == 1 && rig.pool->stats().joined == 1, "Same slot duplicated a running job");
    rig.gates[0].release();
    need(rig.get(first).value->selected().strict_percent == 100, "Joined job lost owned values");
    rig.gates[1].release();
    bool nested = false;
    NativeTaskControl recursive;
    recursive.progress = [&](const auto& progress) {
        if (progress.phase == "image-comparison-job-queued") {
            const auto result = rig.pool->compare("B", "B", "evidence", code(), code(), {});
            need(result.value->selected().strict_percent == 100, "Recursive join returned wrong result");
            nested = true;
        }
    };
    (void)rig.pool->compare("B", "B", "evidence", code(), code(), {}, &recursive);
    need(nested, "Queued progress was not called");
    rig.idle();
}
void concurrent_cache()
{
    Rig rig;
    rig.futures.push_back(
        std::async(std::launch::async, [&] { return rig.pool->compare("u", "A", "same", code(), code(), {}); }));
    rig.futures.push_back(
        std::async(std::launch::async, [&] { return rig.pool->compare("u", "B", "same", code(), code(), {}); }));
    rig.gates[0].started();
    rig.gates[1].started();
    rig.gates[0].release();
    rig.gates[1].release();
    auto a = rig.get(0), b = rig.get(1);
    need(a.value->selected().strict_percent == 100 && b.value->selected().strict_percent == 100,
         "Concurrent cache result changed");
    need(rig.cache->stats().entries == 1, "Concurrent completion duplicated cache entry");
    need(a.value == b.value, "Concurrent completion did not share immutable winner");
    rig.idle();
}
void cached_replacement()
{
    Rig rig;
    (void)rig.cache->compare("A", "evidence", code(), code(), {});
    const auto old = rig.launch("A", 2);
    rig.gates[0].started();
    const auto hit = rig.pool->compare("A", "A", "evidence", code(), code(), {});
    need(hit.reused, "Returning to a completed key recomputed it");
    rig.cancelled(old);
    rig.idle();
    need(rig.gates[0].cancelled, "Cached replacement left obsolete slot running");
}
void revision_order()
{
    Rig rig;
    const auto epoch = rig.pool->stats().epoch;
    const auto current = rig.launch("A", 2, {}, false, epoch, 20);
    rig.gates[0].started();
    const auto old = rig.launch("A", 1, {}, false, epoch, 10);
    need(rig.get(old).value->selected().strict_percent == 100, "Older request did not finish its own values");
    const auto cached = rig.pool->compare("A", "A", "evidence", code(), code(), {}, nullptr, false, epoch, 9);
    const auto mixed_hit = rig.pool->compare("A", "A", "evidence", code(), code(), {}, nullptr, false, epoch);
    need(cached.reused && mixed_hit.reused && rig.pool->stats().cancelled == 0,
         "Older/mixed cache hit cancelled a newer active slot");
    const auto mixed = rig.launch("A", 3, {}, false, epoch);
    need(rig.get(mixed).value->selected().strict_percent < 100 && rig.pool->stats().submitted == 1 &&
             rig.pool->stats().inline_work == 2,
         "Mixed unversioned request replaced a versioned slot");
    rig.gates[0].release();
    need(rig.get(current).value->selected().strict_percent < 100, "Newer request was lost");
    rig.idle();
    Rig legacy;
    const auto old_legacy = legacy.launch("A");
    legacy.gates[0].started();
    const auto versioned = legacy.launch("A", 2, {}, false, legacy.pool->stats().epoch, 20);
    need(legacy.get(versioned).value->selected().strict_percent < 100 && legacy.pool->stats().cancelled == 0,
         "Versioned request invented authority over an unversioned slot");
    legacy.gates[0].release();
    (void)legacy.get(old_legacy);
    legacy.idle();
}
void revision_replacement()
{
    Rig rig;
    const auto epoch = rig.pool->stats().epoch;
    const auto old = rig.launch("A", 1, {}, false, epoch, 1);
    rig.gates[0].started();
    const auto current = rig.launch("A", 2, {}, false, epoch, 2);
    rig.gates[0].started(2);
    need(rig.get(old).value->selected().strict_percent == 100 && rig.pool->stats().inline_work == 1,
         "Replacement cancelled the older versioned normalizer");
    rig.gates[0].release();
    need(rig.get(current).value->selected().strict_percent < 100, "Replacement returned an obsolete result");
    rig.idle();
    need(rig.pool->stats().cancelled == 1, "Replacement did not cancel exactly one pure job");
    Rig hit;
    (void)hit.cache->compare("A", "evidence", code(2), code(), {});
    const auto obsolete = hit.launch("A", 1, {}, false, hit.pool->stats().epoch, 1);
    hit.gates[0].started();
    const auto result =
        hit.pool->compare("A", "A", "evidence", code(2), code(), {}, nullptr, false, hit.pool->stats().epoch, 2);
    need(result.reused && hit.get(obsolete).value->selected().strict_percent == 100,
         "Newer cache hit discarded an older versioned continuation");
    hit.idle();
}
void revision_join()
{
    Rig rig;
    const auto epoch = rig.pool->stats().epoch;
    const auto old = rig.launch("A", 1, {}, false, epoch, 1);
    rig.gates[0].started();
    const auto joined = rig.launch("A", 1, {}, false, epoch, 30);
    const auto until = std::chrono::steady_clock::now() + 5s;
    while (!rig.pool->stats().joined && std::chrono::steady_clock::now() < until)
        std::this_thread::yield();
    need(rig.pool->stats().joined == 1, "Newer identical request did not join");
    const auto stale = rig.launch("A", 2, {}, false, epoch, 20);
    need(rig.get(stale).value->selected().strict_percent < 100 && rig.pool->stats().submitted == 1 &&
             rig.pool->stats().cancelled == 0,
         "Joined revision did not promote active slot authority");
    rig.gates[0].release();
    const auto a = rig.get(old), b = rig.get(joined);
    need(a.value == b.value && b.reused, "Joined revisions lost their immutable result");
    rig.idle();
}
void revision_queued()
{
    d::ImageComparisonWorkLimits limits;
    limits.workers = 1;
    Rig rig(limits);
    const auto epoch = rig.pool->stats().epoch;
    const auto blocker = rig.launch("A", 1, {}, false, epoch, 1);
    rig.gates[0].started();
    const auto old = rig.launch("B", 1, {}, false, epoch, 1);
    rig.queued(2);
    const auto current = rig.launch("B", 2, {}, false, epoch, 2);
    rig.queued(3);
    need(rig.get(old).value->selected().strict_percent == 100 && rig.pool->stats().inline_work == 1,
         "Queued replacement lost its retired owned payload");
    rig.gates[1].release();
    rig.gates[0].release();
    need(rig.get(blocker).value->selected().strict_percent == 100 &&
             rig.get(current).value->selected().strict_percent < 100,
         "Queued replacement lost other units or current values");
    rig.idle();
}
void revision_stop()
{
    for (bool epoch_stop : {false, true}) {
        Rig rig;
        const auto epoch = rig.pool->stats().epoch;
        std::stop_source stop;
        const auto old = rig.launch("A", 1, stop.get_token(), false, epoch, 1);
        rig.gates[0].started();
        if (epoch_stop)
            rig.pool->cancel_all();
        else
            stop.request_stop();
        rig.cancelled(old);
        need(rig.pool->stats().inline_work == 0, "Hard cancellation was relaxed into continuation");
        rig.gates[0].release();
        rig.idle();
    }
    Rig rig;
    bool refused = false;
    try {
        (void)rig.pool->compare("A", "A", "evidence", code(), code(), {}, nullptr, false, {}, 1);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused && rig.pool->stats().submitted == 0, "Revision authority was accepted without an input epoch");
}
void revision_owned_fallback()
{
    for (bool retire : {false, true}) {
        Rig rig;
        const auto epoch = rig.pool->stats().epoch;
        (void)rig.cache->compare("A", "evidence", code(2), code(), {});
        auto target = code(), base = code();
        d::CompareOptions options;
        std::string unit = "A", slot = "A", evidence = "evidence";
        bool queued = false, retired = false;
        NativeTaskControl control;
        control.progress = [&](const auto& progress) {
            if (progress.phase == "image-comparison-job-queued") {
                queued = true;
                unit.clear();
                slot.clear();
                evidence.clear();
                target = {};
                base = {};
                options.row_limit = 0;
                const auto hit = rig.pool->compare("A", "A", "evidence", code(2), code(), {}, nullptr, false, epoch, 2);
                need(hit.reused, "Replacement control was not a completed result");
            } else if (retire && progress.phase == "image-comparison-ready") {
                retired = true;
                rig.pool->cancel_all();
            }
        };
        bool cancelled = false;
        try {
            const auto result =
                rig.pool->compare(unit, slot, evidence, target, base, options, &control, false, epoch, 1);
            need(!retire && result.value->selected().strict_percent == 100,
                 "Fallback used mutated public values or ignored epoch retirement");
            const auto expected = rig.cache->compare("A", "evidence", code(), code(), {});
            need(expected.reused && expected.value == result.value, "Fallback lost the original captured key");
        } catch (const TaskCancelled&) {
            cancelled = true;
        }
        need(queued && cancelled == retire && retired == retire, "Fallback cancellation/control phase changed");
        rig.idle();
    }
}
void inline_limits()
{
    auto cache = std::make_shared<d::ImageComparisonCache>();
    d::ImageComparisonWorkLimits limits;
    limits.bytes = 8192;
    d::ImageComparisonWorkPool pool(cache, limits);
    auto value = code();
    value.annotations = std::vector<std::string>(8, std::string(2048, 'x'));
    const auto actual = pool.compare("unit", "slot", "evidence", value, value, {});
    need(actual.value->selected().strict_percent == 100 && pool.stats().inline_work == 1 &&
             pool.stats().submitted == 0 && pool.stats().bytes == 4096,
         "Oversized queued input did not use bounded inline comparison");
}
void callback_epoch()
{
    for (unsigned mode = 0; mode < 3; ++mode) {
        auto cache = std::make_shared<d::ImageComparisonCache>();
        d::ImageComparisonWorkLimits limits;
        auto input = code();
        if (mode == 1)
            (void)cache->compare("u", "evidence", input, input, {});
        if (mode == 2) {
            limits.bytes = 8192;
            input.annotations = std::vector<std::string>(8, std::string(2048, 'x'));
        }
        d::ImageComparisonWorkPool pool(cache, limits);
        const auto epoch = pool.stats().epoch;
        bool retired = false;
        NativeTaskControl control;
        control.progress = [&](const auto& progress) {
            if (progress.phase == "image-comparison-job-ready" ||
                (mode == 2 && progress.phase == "image-comparison-ready")) {
                retired = true;
                pool.cancel_all();
            }
        };
        try {
            (void)pool.compare("u", "slot", "evidence", input, input, {}, &control, false, epoch);
            throw std::runtime_error("Progress adopted a result after retiring its epoch");
        } catch (const TaskCancelled&) {
        }
        need(retired, "Epoch test did not reach ready progress");
    }
}
void shutdown()
{
    auto cache = std::make_shared<d::ImageComparisonCache>();
    Gate gate;
    auto pool = std::make_unique<d::ImageComparisonWorkPool>(
        cache, d::ImageComparisonWorkLimits{}, [&](auto& memo, const auto& request, const auto* control) {
            gate.wait(control);
            return memo.compare(request.unit, request.evidence, request.target, request.base, request.options, control);
        });
    NativeTaskControl control;
    std::stop_source stop;
    control.stop_token = stop.get_token();
    auto waiter = std::async(std::launch::async,
                             [&] { return pool->compare("u", "A", "evidence", code(), code(), {}, &control); });
    gate.started();
    stop.request_stop();
    need(waiter.wait_for(5s) == std::future_status::ready, "Shutdown waiter did not detach");
    try {
        (void)waiter.get();
        throw std::runtime_error("Shutdown waiter ignored stop");
    } catch (const TaskCancelled&) {
    }
    pool.reset();
    need(gate.cancelled, "Destructor did not stop and join active work");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"detached_waiter", detached_waiter},
        {"replacement", replacement},
        {"priority", priority},
        {"bounds_and_epoch", bounds_and_epoch},
        {"joined_and_callbacks", joined_and_callbacks},
        {"concurrent_cache", concurrent_cache},
        {"cached_replacement", cached_replacement},
        {"revision_order", revision_order},
        {"revision_replacement", revision_replacement},
        {"revision_join", revision_join},
        {"revision_queued", revision_queued},
        {"revision_stop", revision_stop},
        {"revision_owned_fallback", revision_owned_fallback},
        {"inline_limits", inline_limits},
        {"callback_epoch", callback_epoch},
        {"shutdown", shutdown},
    });
}
