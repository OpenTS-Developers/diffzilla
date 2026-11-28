#include "diff_image_normalization_cache.hpp"
#include "project_read_access.hpp"
#include <algorithm>
#include <limits>
#include <map>
#include <mutex>
namespace diffzilla::diff
{
namespace
{
using Key = std::pair<std::string, std::string>;
using Access = diffzilla::detail::ProjectReadAccess;
struct Entry {
    std::shared_ptr<const ImageNormalizedDefinition> value;
    ImageInputDependencies proof;
    std::size_t bytes = 0;
    std::uint64_t stamp = 0;
};
struct Unit {
    std::size_t bytes = 0, entries = 0;
};
Key key_for(std::string_view unit, std::string_view key)
{
    if (unit.empty() || unit.size() > 65536 || key.empty() || key.size() > 1024)
        throw ValidationError("Invalid image normalization cache key");
    return {std::string(unit), std::string(key)};
}
} // namespace
struct ImageNormalizationCacheData {
    mutable std::mutex mutex;
    ImageNormalizationCacheLimits limits;
    ImageNormalizationCacheStats counts;
    ProjectReadView source;
    std::map<Key, Entry> entries;
    std::map<std::string, Unit> units;
    std::uint64_t epoch = 0, revision = 0, source_epoch = 0, sequence = 0, clock = 0;
    bool ready = false, loading = false, retired = false;
    void erase(std::map<Key, Entry>::iterator at, std::string_view preserve = {})
    {
        auto unit = units.find(at->first.first);
        unit->second.bytes -= at->second.bytes;
        --unit->second.entries;
        counts.bytes -= at->second.bytes;
        if (!unit->second.entries && unit->first != preserve)
            units.erase(unit);
        entries.erase(at);
    }
};
ImageNormalizationCache::ImageNormalizationCache(ImageNormalizationCacheLimits limits)
    : data_(std::make_unique<ImageNormalizationCacheData>())
{
    if (limits.bytes < 4096 || limits.bytes > 512 * 1024 * 1024 || limits.unit_bytes < 4096 ||
        limits.unit_bytes > limits.bytes || !limits.entries || limits.entries > 65536 || !limits.unit_entries ||
        limits.unit_entries > limits.entries || !limits.units || limits.units > 65536)
        throw ValidationError("Invalid image normalization cache limits");
    data_->limits = limits;
}
ImageNormalizationCache::~ImageNormalizationCache() = default;
ImageNormalizationCacheLimits ImageNormalizationCache::limits() const { return data_->limits; }
ImageNormalizationCacheStats ImageNormalizationCache::stats() const
{
    std::lock_guard lock(data_->mutex);
    auto value = data_->counts;
    value.entries = data_->entries.size();
    value.units = data_->units.size();
    return value;
}
ProjectReadView ImageNormalizationCache::source() const
{
    std::lock_guard lock(data_->mutex);
    return data_->source;
}
bool ImageNormalizationCache::owns(const ProjectReadView& model, std::uint64_t epoch, std::uint64_t revision) const
{
    std::lock_guard lock(data_->mutex);
    return data_->ready && epoch == data_->epoch && revision == data_->revision &&
           Access::same_source(model, data_->source);
}
void ImageNormalizationCache::clear(std::uint64_t epoch)
{
    std::lock_guard lock(data_->mutex);
    if (epoch < data_->epoch)
        return;
    if (epoch > data_->epoch)
        data_->revision = 0;
    data_->epoch = epoch;
    data_->entries.clear();
    data_->units.clear();
    data_->counts.bytes = 0;
    data_->source = {};
    data_->ready = false;
    data_->loading = false;
    data_->retired = true;
    ++data_->sequence;
}
void ImageNormalizationCache::retain_for_epoch(std::uint64_t epoch)
{
    std::lock_guard lock(data_->mutex);
    if (epoch <= data_->epoch)
        return;
    data_->epoch = epoch;
    data_->source_epoch = epoch;
    data_->revision = 0;
    // Any interrupted rebase left the source and proven entries committed.
    data_->ready = data_->source.valid();
    data_->loading = false;
    data_->retired = false;
    ++data_->sequence;
}
bool ImageNormalizationCache::rebase(const ProjectReadView& public_model, std::uint64_t epoch, std::uint64_t revision,
                                     const NativeTaskControl* control)
{
    const auto model = public_model;
    detail::task_checkpoint(control);
    if (!revision)
        throw ValidationError("Normalization requests require a positive revision");
    if (image_revision_changes(model, model, 4096, control).full())
        return false;
    std::map<Key, Entry> staged;
    ProjectReadView previous;
    std::uint64_t sequence = 0;
    {
        std::lock_guard lock(data_->mutex);
        if (epoch < data_->epoch ||
            (epoch == data_->epoch && (revision < data_->revision || (data_->retired && revision <= data_->revision) ||
                                       (data_->loading && revision == data_->revision)))) {
            ++data_->counts.stale;
            return false;
        }
        if (epoch == data_->epoch && data_->ready && Access::same_source(model, data_->source)) {
            data_->revision = revision;
            ++data_->sequence;
            return true;
        }
        if (epoch == data_->epoch && revision == data_->revision && data_->ready)
            return false;
        if (epoch == data_->source_epoch && data_->source.valid()) {
            staged = data_->entries;
            previous = data_->source;
        }
        data_->epoch = epoch;
        data_->revision = revision;
        data_->ready = false;
        data_->loading = true;
        data_->retired = false;
        sequence = ++data_->sequence;
    }
    try {
        const auto original_size = staged.size();
        if (previous.valid()) {
            const auto changes = image_revision_changes(previous, model, 4096, control);
            for (auto at = staged.begin(); at != staged.end();) {
                auto advanced = at->second.proof.advance(changes, control);
                if (!advanced)
                    at = staged.erase(at);
                else {
                    at->second.proof = std::move(*advanced);
                    ++at;
                }
            }
        }
        std::map<std::string, Unit> units;
        std::size_t bytes = 0;
        for (const auto& [key, value] : staged) {
            detail::task_checkpoint(control);
            auto& unit = units[key.first];
            unit.bytes += value.bytes;
            ++unit.entries;
            bytes += value.bytes;
        }
        detail::task_checkpoint(control);
        std::lock_guard lock(data_->mutex);
        if (data_->sequence != sequence)
            return false;
        data_->entries.swap(staged);
        data_->units.swap(units);
        data_->source = model;
        data_->source_epoch = epoch;
        data_->counts.bytes = bytes;
        data_->counts.invalidated += original_size - data_->entries.size();
        data_->ready = true;
        data_->loading = false;
        return true;
    } catch (...) {
        std::lock_guard lock(data_->mutex);
        if (data_->sequence == sequence) {
            // The committed source/entries remain intact for a bounded retry.
            // They cannot be read or written until a successful rebase restores ready.
            data_->loading = false;
            data_->ready = false;
        }
        throw;
    }
}
std::shared_ptr<const ImageNormalizedDefinition>
ImageNormalizationCache::find(std::string_view public_unit, std::string_view public_key,
                              const ProjectReadView& public_model, std::uint64_t epoch, std::uint64_t revision,
                              const NativeTaskControl* control)
{
    const auto key = key_for(public_unit, public_key);
    const auto model = public_model;
    Entry entry;
    std::uint64_t sequence = 0;
    detail::task_checkpoint(control);
    {
        std::lock_guard lock(data_->mutex);
        const auto at = data_->entries.find(key);
        if (!data_->ready || epoch != data_->epoch || revision > data_->revision || at == data_->entries.end()) {
            ++data_->counts.misses;
            return {};
        }
        entry = at->second;
        sequence = data_->sequence;
    }
    if (!Access::same_source(entry.proof.source(), model)) {
        const auto changes = image_revision_changes(entry.proof.source(), model, 4096, control);
        if (!entry.proof.advance(changes, control)) {
            std::lock_guard lock(data_->mutex);
            ++data_->counts.misses;
            return {};
        }
    }
    detail::task_checkpoint(control);
    std::lock_guard lock(data_->mutex);
    if (sequence != data_->sequence || !data_->ready) {
        ++data_->counts.stale;
        return {};
    }
    const auto at = data_->entries.find(key);
    if (at == data_->entries.end()) {
        ++data_->counts.misses;
        return {};
    }
    if (data_->clock != UINT64_MAX)
        at->second.stamp = ++data_->clock;
    ++data_->counts.hits;
    return entry.value;
}
bool ImageNormalizationCache::put(std::string_view public_unit, std::string_view public_key,
                                  std::shared_ptr<const ImageNormalizedDefinition> public_value,
                                  ImageInputDependencies proof, std::uint64_t epoch, std::uint64_t revision,
                                  const NativeTaskControl* control)
{
    auto key = key_for(public_unit, public_key);
    // Copy the public record: a const shared_ptr can still have mutable aliases.
    const auto value = public_value ? std::make_shared<const ImageNormalizedDefinition>(*public_value) : nullptr;
    detail::task_checkpoint(control);
    if (!value || !proof.matches_definition(value->definition_index) || value->details.size() != 1 ||
        !value->details.find(0) ||
        (value->extent != "mapped" && value->extent != "inferred" && value->extent != "provisional"))
        return false;
    const auto& [details, index, observed, extent, json] = *value;
    (void)details;
    (void)index;
    (void)observed;
    (void)extent;
    (void)json;
    std::size_t bytes = 4096;
    const auto limit = data_->limits.unit_bytes;
    for (const auto cost : {value->details.retained_bytes(), proof.retained_bytes(), value->extent.capacity(),
                            value->observed_json.capacity(), 2 * key.first.size(), 2 * key.second.size()}) {
        if (cost > limit - bytes) {
            std::lock_guard lock(data_->mutex);
            ++data_->counts.not_retained;
            return false;
        }
        bytes += cost;
    }
    std::map<Key, Entry> node;
    node.emplace(std::move(key), Entry{value, std::move(proof), bytes, 0});
    auto incoming = node.extract(node.begin());
    std::lock_guard lock(data_->mutex);
    if (!data_->ready || epoch != data_->epoch || revision != data_->revision ||
        !Access::same_source(incoming.mapped().proof.source(), data_->source)) {
        ++data_->counts.stale;
        return false;
    }
    const auto& unit_name = incoming.key().first;
    auto [unit_at, inserted] = data_->units.try_emplace(unit_name);
    (void)inserted;
    if (auto old = data_->entries.find(incoming.key()); old != data_->entries.end())
        data_->erase(old, unit_name);
    const auto evict = [&](bool only_unit) {
        auto oldest = data_->entries.end();
        for (auto at = data_->entries.begin(); at != data_->entries.end(); ++at)
            if ((!only_unit || at->first.first == unit_name) &&
                (oldest == data_->entries.end() || at->second.stamp < oldest->second.stamp))
                oldest = at;
        if (oldest == data_->entries.end())
            throw ValidationError("Normalization cache accounting is inconsistent");
        data_->erase(oldest, unit_name);
        ++data_->counts.evicted;
    };
    while (unit_at->second.bytes + bytes > limit || unit_at->second.entries >= data_->limits.unit_entries)
        evict(true);
    while (data_->counts.bytes + bytes > data_->limits.bytes || data_->entries.size() >= data_->limits.entries ||
           data_->units.size() > data_->limits.units)
        evict(false);
    if (data_->clock == UINT64_MAX) {
        for (auto& [unused, e] : data_->entries) {
            (void)unused;
            e.stamp = 0;
        }
        data_->clock = 0;
    }
    incoming.mapped().stamp = ++data_->clock;
    data_->entries.insert(std::move(incoming));
    data_->counts.bytes += bytes;
    unit_at->second.bytes += bytes;
    ++unit_at->second.entries;
    return true;
}
} // namespace diffzilla::diff
