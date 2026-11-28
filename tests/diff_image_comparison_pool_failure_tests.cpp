#include "diff_image_comparison_pool.hpp"
#include "allocation_counter.hpp"
#include <chrono>
#include <condition_variable>
#include <iostream>
#include <mutex>
#ifdef _DEBUG
#error Run comparison queue allocation injection only in Release.
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
using namespace diffzilla::benchmark;
namespace
{
void need(bool b, const char* message)
{
    if (!b)
        throw std::runtime_error(message);
}
struct Detached {
};
d::SymbolInput code()
{
    d::SymbolInput v;
    v.name = "Entry";
    v.size = 6;
    v.extent_source = d::ExtentSource::Mapping;
    v.bytes = {std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
    v.diagnostics = {std::string(200, 'x')};
    return v;
}
struct Fixture {
    std::mutex mutex;
    std::condition_variable_any condition;
    bool started = false;
    std::shared_ptr<d::ImageComparisonCache> cache = std::make_shared<d::ImageComparisonCache>();
    std::unique_ptr<d::ImageComparisonWorkPool> pool;
    d::SymbolInput input = code();
    d::CompareOptions options;
    NativeTaskControl control;
    Fixture()
    {
        d::ImageComparisonWorkLimits limits;
        limits.workers = 1;
        limits.jobs = 4;
        limits.unit_jobs = 2;
        limits.bytes = 256 * 1024;
        pool = std::make_unique<d::ImageComparisonWorkPool>(
            cache, limits, [&](auto& memo, const auto& request, const auto* stop) {
                if (request.slot == "blocker") {
                    std::unique_lock lock(mutex);
                    started = true;
                    condition.notify_all();
                    condition.wait(lock, stop->stop_token, [] { return false; });
                    detail::task_checkpoint(stop);
                }
                return memo.compare(request.unit, request.evidence, request.target, request.base, request.options,
                                    stop);
            });
        control.progress = [](const auto& progress) {
            if (progress.phase == "image-comparison-job-queued")
                throw Detached{};
        };
        try {
            (void)pool->compare("blocked", "blocker", "evidence", input, input, options, &control);
        } catch (const Detached&) {
        }
        std::unique_lock lock(mutex);
        need(condition.wait_for(lock, std::chrono::seconds(5), [&] { return started; }), "Fault blocker did not start");
    }
    ~Fixture()
    {
        pool->cancel_all();
        pool.reset();
    }
    void queue(bool versioned = false)
    {
        (void)pool->compare("candidate", "candidate", std::string(128, 'e'), input, input, options, &control, false,
                            versioned ? std::optional(pool->stats().epoch) : std::nullopt,
                            versioned ? std::optional<std::uint64_t>(1) : std::nullopt);
    }
    void prepare_replacement()
    {
        input.diagnostics.clear();
        auto changed = input;
        changed.bytes[1] = std::byte{2};
        const auto value = cache->compare("candidate", std::string(128, 'e'), changed, input, options);
        need(value.value->selected().complete && value.value->selected().strict_percent < 100,
             "Replacement fault control is not complete");
    }
    void check_current()
    {
        auto changed = input;
        changed.bytes[1] = std::byte{2};
        const auto current = cache->compare("candidate", std::string(128, 'e'), changed, input, options);
        need(current.reused && current.value->selected().strict_percent < 100,
             "A failed older request damaged the newer completed result");
    }
    void replacement()
    {
        auto changed = input;
        changed.bytes[1] = std::byte{2};
        const auto epoch = pool->stats().epoch;
        const auto evidence = std::string(128, 'e');
        NativeTaskControl observer;
        observer.progress = [&](const auto& progress) {
            if (progress.phase == "image-comparison-job-queued") {
                const auto hit = pool->compare("candidate", "candidate", evidence, changed, input, options, nullptr,
                                               false, epoch, 2);
                need(hit.reused, "Replacement fault control missed its completed key");
            }
        };
        const auto value =
            pool->compare("candidate", "candidate", evidence, input, input, options, &observer, false, epoch, 1);
        need(value.value->selected().strict_percent == 100, "Replacement fault returned another input");
    }
    void recover()
    {
        const auto before = pool->stats();
        need(before.jobs <= 2 && before.running == 1 && before.bytes <= 256 * 1024, "Fault corrupted admission bounds");
        pool->cancel_all();
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (pool->stats().jobs && std::chrono::steady_clock::now() < until)
            std::this_thread::yield();
        need(pool->stats().jobs == 0 && pool->stats().bytes == 4096, "Failed queued request leaked its reservation");
        const auto result = pool->compare("recovered", "ok", "evidence", input, input, options);
        need(result.value->selected().strict_percent == 100, "Queue did not recover after allocation failure");
    }
};
} // namespace
int main()
{
    std::uint64_t position = 0;
    try {
        for (unsigned mode = 0; mode != 3; ++mode) {
            const auto execute = [&](Fixture& fixture) {
                if (mode == 2)
                    fixture.replacement();
                else
                    fixture.queue(mode == 1);
            };
            std::uint64_t count = 0;
            {
                Fixture fixture;
                if (mode == 2)
                    fixture.prepare_replacement();
                begin_allocations();
                try {
                    execute(fixture);
                } catch (const Detached&) {
                }
                count = end_allocations().calls;
                fixture.recover();
                if (mode == 2)
                    fixture.check_current();
            }
            need(count > 0, "No queue allocation positions observed");
            std::cout << (mode == 0   ? "queue admission"
                          : mode == 1 ? "versioned queue admission"
                                      : "versioned queued replacement")
                      << ": " << count << " positions\n";
            for (std::uint64_t n = 0; n < count; ++n) {
                position = n;
                Fixture fixture;
                if (mode == 2)
                    fixture.prepare_replacement();
                fail_allocation_after(n);
                try {
                    execute(fixture);
                } catch (const std::bad_alloc&) {
                } catch (const Detached&) {
                }
                const auto triggered = end_allocation_failure();
                need(triggered, "Queue fault position did not execute");
                fixture.recover();
                if (mode == 2)
                    fixture.check_current();
            }
        }
        std::cout << "diff_image_comparison_pool_failure_tests: passed\n";
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        std::cerr << "position " << position << ": " << error.what() << '\n';
        return 1;
    }
}
