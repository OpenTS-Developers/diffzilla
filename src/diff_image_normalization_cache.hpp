#pragma once
#include "diff_image_dependencies.hpp"
#include "diff_image_capture.hpp"
#include <memory>
namespace diffzilla::diff
{
struct ImageNormalizedDefinition {
    ImageDetailCollection details;
    std::size_t definition_index = 0, observed_references = 0;
    std::string extent, observed_json;
};
struct ImageNormalizationCacheLimits {
    std::size_t bytes = 64 * 1024 * 1024, unit_bytes = 16 * 1024 * 1024;
    std::size_t entries = 8192, unit_entries = 2048, units = 4096;
};
struct ImageNormalizationCacheStats {
    std::size_t bytes = 0, entries = 0, units = 0;
    std::uint64_t hits = 0, misses = 0, invalidated = 0, evicted = 0, not_retained = 0, stale = 0;
};
struct ImageNormalizationCacheData;
// Frozen pre-comparison normalization only. Every retained proof shares one
// current mapping source. Rebase stages proof advancement outside locks; older
// callers can read proven values but cannot replace newer source authority.
// Source backing is separate from the payload budget and must be admitted.
class ImageNormalizationCache
{
  public:
    explicit ImageNormalizationCache(ImageNormalizationCacheLimits = {});
    ~ImageNormalizationCache();
    ImageNormalizationCache(const ImageNormalizationCache&) = delete;
    ImageNormalizationCache& operator=(const ImageNormalizationCache&) = delete;
    ImageNormalizationCacheLimits limits() const;
    ImageNormalizationCacheStats stats() const;
    ProjectReadView source() const;
    bool owns(const ProjectReadView&, std::uint64_t epoch, std::uint64_t revision) const;
    void clear(std::uint64_t epoch);
    // Fence workers from older input epochs while preserving exact-input keys.
    void retain_for_epoch(std::uint64_t epoch);
    bool rebase(const ProjectReadView&, std::uint64_t epoch, std::uint64_t revision,
                const NativeTaskControl* = nullptr);
    std::shared_ptr<const ImageNormalizedDefinition> find(std::string_view unit, std::string_view key,
                                                          const ProjectReadView&, std::uint64_t epoch,
                                                          std::uint64_t revision, const NativeTaskControl* = nullptr);
    bool put(std::string_view unit, std::string_view key, std::shared_ptr<const ImageNormalizedDefinition>,
             ImageInputDependencies, std::uint64_t epoch, std::uint64_t revision, const NativeTaskControl* = nullptr);

  private:
    std::unique_ptr<ImageNormalizationCacheData> data_;
};
} // namespace diffzilla::diff
