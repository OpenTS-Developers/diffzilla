#pragma once
#include "diff_image_comparison_cache.hpp"
#include <functional>
#include <thread>
namespace diffzilla::diff
{
struct ImageComparisonRequest {
    std::string unit, slot, evidence;
    SymbolInput target, base;
    CompareOptions options;
};
struct ImageComparisonWorkLimits {
    std::size_t workers = 2, jobs = 64, unit_jobs = 8, bytes = 128 * 1024 * 1024;
};
struct ImageComparisonWorkStats {
    std::size_t jobs = 0, running = 0, pending = 0, bytes = 0;
    std::uint64_t submitted = 0, joined = 0, completed = 0, cancelled = 0, failed = 0, inline_work = 0, epoch = 0;
};
struct ImageComparisonWorkState;
// Jobs own normalized values only. Caller cancellation detaches the waiter;
// replacement of the same unit/definition cancels only that obsolete job.
class ImageComparisonWorkPool
{
  public:
    // Worker execution hook; it must implement the same pure cache semantics.
    // Inline fallback uses the cache directly and does not invoke this hook.
    using Work = std::function<ImageComparisonReuse(ImageComparisonCache&, const ImageComparisonRequest&,
                                                    const NativeTaskControl*)>;
    explicit ImageComparisonWorkPool(std::shared_ptr<ImageComparisonCache>, ImageComparisonWorkLimits = {}, Work = {});
    ~ImageComparisonWorkPool();
    ImageComparisonWorkPool(const ImageComparisonWorkPool&) = delete;
    ImageComparisonWorkPool& operator=(const ImageComparisonWorkPool&) = delete;
    // Revisions are ordered within the supplied input epoch. Older/mixed
    // different-key requests compute without replacing an active slot. A
    // superseded versioned waiter finishes its owned values inline; caller
    // cancellation and epoch retirement still stop it. Limits cover queued/
    // running payloads; the caller must bound its inline work and retained runs.
    ImageComparisonReuse compare(std::string_view unit, std::string_view slot, std::string_view evidence,
                                 const SymbolInput&, const SymbolInput&, const CompareOptions&,
                                 const NativeTaskControl* = nullptr, bool priority = false,
                                 std::optional<std::uint64_t> epoch = {}, std::optional<std::uint64_t> revision = {});
    void cancel_all();
    ImageComparisonWorkStats stats() const;

  private:
    std::shared_ptr<ImageComparisonWorkState> state_;
    std::vector<std::thread> workers_;
};
} // namespace diffzilla::diff
