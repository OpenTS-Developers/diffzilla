#pragma once
#include "diffzilla/diff_records.hpp"
#include <memory>
namespace diffzilla::diff
{
struct ImageCachedComparison {
    std::optional<DataRecordComparison> data;
    Result object;
    const Result& selected() const noexcept
    {
        return data ? (data->inputs.record_view_available() ? data->record : data->allocation) : object;
    }
};
struct ImageComparisonReuse {
    std::shared_ptr<const ImageCachedComparison> value;
    bool reused = false;
};
struct ImageComparisonCacheLimits {
    std::size_t bytes = 64 * 1024 * 1024, unit_bytes = 8 * 1024 * 1024;
    std::size_t entries = 8192, unit_entries = 512, units = 4096;
};
struct ImageComparisonCacheStats {
    std::size_t bytes = 0, entries = 0, units = 0;
    std::uint64_t hits = 0, computed = 0, evicted = 0, not_retained = 0;
};
struct ImageComparisonCacheData;
// Thread-safe. Completed immutable calculations survive request cancellation;
// cancelled/incomplete work is never stored. This is not a report/proof cache.
class ImageComparisonCache
{
  public:
    explicit ImageComparisonCache(ImageComparisonCacheLimits = {});
    ~ImageComparisonCache();
    ImageComparisonCache(const ImageComparisonCache&) = delete;
    ImageComparisonCache& operator=(const ImageComparisonCache&) = delete;
    ImageComparisonReuse compare(std::string_view unit, std::string_view evidence, const SymbolInput&,
                                 const SymbolInput&, const CompareOptions&, const NativeTaskControl* = nullptr,
                                 std::string_view object_slot = {});
    ImageComparisonCacheStats stats() const;

  private:
    std::unique_ptr<ImageComparisonCacheData> data_;
    std::shared_ptr<const ImageCachedComparison> find_key(std::string_view);
    friend class ImageComparisonWorkPool;
};
// Framed complete normalized-input key. Includes raw/resolved object evidence
// supplied by the adapter. No progress callback or filesystem access.
std::string image_comparison_key(std::string_view unit, std::string_view evidence, const SymbolInput&,
                                 const SymbolInput&, const CompareOptions&, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
