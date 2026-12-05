#include "diff_image_normalization_cache.hpp"
#include "project_read_access.hpp"
#include <iterator>
#include <list>
#include <map>
#include <mutex>
#include <vector>
namespace diffzilla::diff
{
namespace
{
using Key = std::pair<std::string, std::string>;
using Access = diffzilla::detail::ProjectReadAccess;
using Order = std::list<const Key*>;
struct EntryData {
    std::shared_ptr<const ImageNormalizedDefinition> value;
    ImageInputDependencies proof;
    std::size_t bytes = 0;
};
struct Entry {
    EntryData data;
    Order::iterator global, local;
};
struct Unit {
    std::size_t bytes = 0;
    Order order;
};
struct Contents {
    std::map<Key, Entry> entries;
    std::map<std::string, Unit> units;
    Order order;
    std::size_t bytes = 0;

    void link(std::map<Key, Entry>::iterator at, Unit& unit, Order& nodes)
    {
        // The map owns the keys. Allocate both list nodes before changing the cache.
        nodes.front() = nodes.back() = &at->first;
        at->second.global = nodes.begin();
        at->second.local = std::prev(nodes.end());
        order.splice(order.end(), nodes, at->second.global);
        unit.order.splice(unit.order.end(), nodes, at->second.local);
        unit.bytes += at->second.data.bytes;
        bytes += at->second.data.bytes;
    }
    void erase(std::map<Key, Entry>::iterator at, std::string_view preserve = {})
    {
        auto unit = units.find(at->first.first);
        unit->second.bytes -= at->second.data.bytes;
        bytes -= at->second.data.bytes;
        order.erase(at->second.global);
        unit->second.order.erase(at->second.local);
        if (unit->second.order.empty() && unit->first != preserve)
            units.erase(unit);
        entries.erase(at);
    }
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
    Contents contents;
    std::uint64_t epoch = 0, revision = 0, source_epoch = 0, sequence = 0;
    bool ready = false, loading = false, retired = false;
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
    value.entries = data_->contents.entries.size();
    value.units = data_->contents.units.size();
    value.bytes = data_->contents.bytes;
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
    data_->contents.order.clear();
    data_->contents.units.clear();
    data_->contents.entries.clear();
    data_->contents.bytes = 0;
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
    std::vector<std::pair<Key, EntryData>> snapshot;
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
            const auto& contents = data_->contents;
            snapshot.reserve(contents.entries.size());
            for (const auto* key : contents.order)
                snapshot.emplace_back(*key, contents.entries.at(*key).data);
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
        Contents staged;
        if (previous.valid()) {
            const auto changes = image_revision_changes(previous, model, 4096, control);
            for (auto& [key, entry] : snapshot) {
                if (auto advanced = entry.proof.advance(changes, control)) {
                    entry.proof = std::move(*advanced);
                    auto& unit = staged.units[key.first];
                    auto at = staged.entries.emplace(std::move(key), Entry{std::move(entry), {}, {}}).first;
                    Order nodes(2);
                    staged.link(at, unit, nodes);
                }
            }
        }
        detail::task_checkpoint(control);
        std::lock_guard lock(data_->mutex);
        if (data_->sequence != sequence)
            return false;
        data_->contents.entries.swap(staged.entries);
        data_->contents.units.swap(staged.units);
        data_->contents.order.swap(staged.order);
        data_->contents.bytes = staged.bytes;
        data_->source = model;
        data_->source_epoch = epoch;
        data_->counts.invalidated += snapshot.size() - data_->contents.entries.size();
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
    EntryData entry;
    std::uint64_t sequence = 0;
    detail::task_checkpoint(control);
    {
        std::lock_guard lock(data_->mutex);
        const auto at = data_->contents.entries.find(key);
        if (!data_->ready || epoch != data_->epoch || revision > data_->revision || at == data_->contents.entries.end()) {
            ++data_->counts.misses;
            return {};
        }
        entry = at->second.data;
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
    auto& contents = data_->contents;
    const auto at = contents.entries.find(key);
    if (at == contents.entries.end()) {
        ++data_->counts.misses;
        return {};
    }
    auto& local = contents.units.at(at->first.first).order;
    contents.order.splice(contents.order.end(), contents.order, at->second.global);
    local.splice(local.end(), local, at->second.local);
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
    node.emplace(std::move(key), Entry{{value, std::move(proof), bytes}, {}, {}});
    auto incoming = node.extract(node.begin());
    Order nodes(2);
    std::lock_guard lock(data_->mutex);
    if (!data_->ready || epoch != data_->epoch || revision != data_->revision ||
        !Access::same_source(incoming.mapped().data.proof.source(), data_->source)) {
        ++data_->counts.stale;
        return false;
    }
    const auto& unit_name = incoming.key().first;
    auto& contents = data_->contents;
    auto& unit = contents.units.try_emplace(unit_name).first->second;
    if (auto old = contents.entries.find(incoming.key()); old != contents.entries.end())
        contents.erase(old, unit_name);
    const auto evict = [&](const Order& order) {
        contents.erase(contents.entries.find(*order.front()), unit_name);
        ++data_->counts.evicted;
    };
    while (unit.bytes + bytes > limit || unit.order.size() >= data_->limits.unit_entries)
        evict(unit.order);
    while (contents.bytes + bytes > data_->limits.bytes || contents.entries.size() >= data_->limits.entries ||
           contents.units.size() > data_->limits.units)
        evict(contents.order);
    contents.link(contents.entries.insert(std::move(incoming)).position, unit, nodes);
    return true;
}
} // namespace diffzilla::diff
