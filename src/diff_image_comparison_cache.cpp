#include "diff_image_comparison_cache.hpp"
#include "diff_image_comparison_observer.hpp"
#include "sha256.hpp"
#include <array>
#include <list>
#include <map>
#include <mutex>
#include <type_traits>
namespace diffzilla::diff
{
namespace
{
struct Key {
    detail::Sha256 hash;
    const NativeTaskControl* control;
    std::size_t remaining = 256 * 1024 * 1024;
    void charge(std::size_t bytes)
    {
        if (bytes > remaining)
            throw ExportLimitError("Image comparison key work limit exceeded");
        remaining -= bytes;
    }
    template <class T> void n(T value)
    {
        charge(8);
        std::array<char, 8> bytes{};
        for (unsigned i = 0; i < bytes.size(); ++i)
            bytes[i] = static_cast<char>((static_cast<std::uint64_t>(value) >> (8 * i)) & 255);
        hash.update(std::string_view(bytes.data(), bytes.size()));
    }
    void text(std::string_view value)
    {
        n(value.size());
        charge(value.size());
        while (!value.empty()) {
            detail::task_checkpoint(control);
            const auto part = value.substr(0, 65536);
            hash.update(part);
            value.remove_prefix(part.size());
        }
    }
    template <class T> void optional(const std::optional<T>& value)
    {
        n(bool(value));
        if (value) {
            if constexpr (std::is_same_v<T, std::string>)
                text(*value);
            else
                n(*value);
        }
    }
    template <class T, class F> void sequence(const T& items, F visit)
    {
        if (items.size() > 1000000)
            throw ExportLimitError("Image comparison key record limit exceeded");
        n(items.size());
        for (const auto& item : items) {
            detail::task_checkpoint(control);
            visit(item);
        }
    }
    void field(const DebugField& f)
    {
        const auto& [name, type, offset, size, bit_offset, bit_size, index, kind, names] = f;
        text(name);
        text(type);
        n(offset);
        optional(size);
        optional(bit_offset);
        optional(bit_size);
        n(index);
        n(kind);
        enumerators(names);
    }
    void enumerators(const DebugEnumerators& names)
    {
        sequence(names, [&](const auto& entry) {
            n(entry.first);
            text(entry.second);
        });
    }
    void input(const SymbolInput& value)
    {
        // Aggregate decomposition intentionally fails to compile when fields are
        // added. New dependencies must be encoded before the cache can build.
        const auto& [name, symbol, owner, member, emission, unit, storage, address, size, extent, bytes, refs, places, unnamed, repeated_base,
                     diagnostics, ranges, annotations, filler, pending, cut, section, grouped, stale, type, lines,
                     end_alignment, pairing_rule, lead, shared, charged] = value;
        (void)shared; // It decides what the references say, and those are encoded.
        (void)charged; // What reading charged against a memory limit changes no comparison.
        n(end_alignment);
        n(lead);
        text(name);
        text(symbol);
        text(owner);
        text(member);
        text(emission);
        text(unit);
        n(storage);
        n(address);
        n(size);
        n(extent);
        text(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
        std::shared_ptr<const std::vector<StableId>> last_statics;
        sequence(refs, [&](const Reference& ref) {
            const auto& [offset, kind, width, target, addend, target_storage, target_address, value_hash, local, state,
                         id, native, absolute, location, own_static, other_module, mapped_static, policy_definition, undefined, weak, ordinary, data, relocated,
                         view_owner, view_offset, no_name, observed_address, named_start, nearest_name, nearest_start, nearest_size, address_in_image, mapped_address, section_target, alias_default,
                         alias_module, assembled_branch, recorded_alias, other_statics, unproved_static] = ref;
            n(assembled_branch);
            n(offset);
            n(kind);
            n(width);
            text(target);
            n(addend);
            optional(target_storage);
            optional(target_address);
            optional(value_hash);
            optional(data);
            optional(view_owner);
            n(view_offset);
            n(no_name);
            optional(observed_address);
            // Only when set, so the keys of other relocations stay as before.
            if (policy_definition) text("policy-definition-v1");
            if (!named_start.empty()) {
                text("named-start-v1");
                text(named_start);
            }
            if (nearest_start) {
                text("nearest-start-v1");
                text(nearest_name);
                n(*nearest_start);
            }
            if (nearest_size) {
                text("nearest-size-v1");
                n(*nearest_size);
            }
            if (address_in_image || mapped_address) {
                text("mapped-place-v1");
                n(address_in_image);
                n(mapped_address.has_value());
                n(mapped_address.value_or(0));
            }
            n(section_target);
            sequence(relocated, [&](const auto& field) {
                n(field.first);
                n(field.second);
            });
            optional(local);
            n(state);
            text(id);
            text(native);
            optional(absolute);
            optional(location);
            n(own_static);
            n(other_module);
            n(mapped_static);
            n(undefined);
            n(bool(weak));
            if (weak) {
                const auto& [fallback, search, fallback_type, fallback_class, fallback_location, fallback_storage,
                             fallback_value, fallback_weak] = *weak;
                text(fallback);
                n(search);
                n(fallback_type);
                n(fallback_class);
                n(fallback_location);
                optional(fallback_storage);
                optional(fallback_value);
                n(fallback_weak);
            }
            text(ordinary);
            text(alias_default);
            text(alias_module);
            // Only when set, so the keys of other relocations stay as before.
            if (!recorded_alias.empty()) {
                text("recorded-alias-v1");
                text(recorded_alias);
            }
            if (other_statics || !unproved_static.empty()) {
                text("static-scope-v3");
                text(unproved_static);
                // Written once when the reference before has the same list.
                const bool again = other_statics && last_statics && (other_statics == last_statics || *other_statics == *last_statics);
                n(again);
                if (!again) sequence(other_statics ? *other_statics : std::vector<StableId>{}, [&](const auto& v) { text(v); });
                last_statics = other_statics;
            }
        });
        sequence(unnamed, [&](const UnnamedMatch& match) {
            const auto& [field, item_section, offset, same, at, text_only] = match;
            n(field);
            n(item_section);
            n(offset);
            n(same);
            n(at);
            n(text_only);
        });
        // Only when set, so the keys of other symbols stay as before.
        if (repeated_base) {
            const auto& [both_sides, reason] = *repeated_base;
            text("repeated-base-v1");
            n(both_sides);
            text(reason);
        }
        sequence(places, [&](const BranchPlace& place) {
            const auto& [start, names, distance, other, statics, owned] = place;
            n(start);
            sequence(names, [&](const auto& v) { text(v); });
            n(distance);
            n(other);
            sequence(statics, [&](const auto& v) { text(v); });
            sequence(owned, [&](const auto& v) { text(v); });
        });
        sequence(diagnostics, [&](const auto& v) { text(v); });
        sequence(ranges, [&](const StorageRange& r) {
            const auto& [start, count, kind] = r;
            n(start);
            n(count);
            n(kind);
        });
        sequence(annotations, [&](const auto& v) { text(v); });
        sequence(filler, [&](const FillerRange& r) {
            const auto& [start, count] = r;
            n(start);
            n(count);
        });
        n(pending);
        n(cut);
        text(section);
        n(grouped);
        text(stale);
        n(pairing_rule.has_value());
        if (pairing_rule) n(*pairing_rule);
        n(bool(type));
        if (type) {
            const auto& [debug_index, debug_size, debug_name, fields, complete, aggregate, unions, diagnostic, nested,
                         nested_complete, nested_diagnostic, value_kind, names] = *type;
            n(debug_index);
            optional(debug_size);
            text(debug_name);
            sequence(fields, [&](const auto& f) { field(f); });
            n(complete);
            n(aggregate);
            n(unions);
            text(diagnostic);
            sequence(nested, [&](const auto& f) { field(f); });
            n(nested_complete);
            text(nested_diagnostic);
            n(value_kind);
            enumerators(names);
        }
        sequence(lines, [&](const SourceLine& l) {
            const auto& [line_offset, line] = l;
            n(line_offset);
            n(line);
        });
    }
    void options(const CompareOptions& options)
    {
        const auto& [criteria, padding, instructions, cells, rows, target_masks, base_masks, resolved, profile,
                     data_padding] = options;
        const auto& [name, address, value, addend, storage, type, externs] = criteria;
        n(name);
        n(address);
        n(value);
        n(addend);
        n(storage);
        n(type);
        n(externs);
        n(padding);
        n(instructions);
        n(cells);
        n(rows);
        const auto mask = [&](const MaskSpan& span) {
            const auto& [offset, size] = span;
            n(offset);
            n(size);
        };
        sequence(target_masks, mask);
        sequence(base_masks, mask);
        n(resolved);
        text(profile);
        n(data_padding);
    }
};
ImageComparisonReuse ready(std::shared_ptr<const ImageCachedComparison> value, bool reused,
                           const NativeTaskControl* control)
{
    detail::task_progress(control, reused ? "image-comparison-reused" : "image-comparison-ready", 1, 1);
    return {std::move(value), reused};
}
struct Charge {
    std::size_t remaining, used = 0;
    bool add(std::size_t count, std::size_t width = 1)
    {
        if (width && count > remaining / width)
            return false;
        used += count * width;
        remaining -= count * width;
        return true;
    }
    bool strings(const std::vector<std::string>& values)
    {
        if (!add(values.capacity(), sizeof(std::string)))
            return false;
        for (const auto& value : values)
            if (!add(value.capacity() + 1))
                return false;
        return true;
    }
    bool line(const std::optional<Line>& line)
    {
        if (!line)
            return true;
        if (!add(line->tokens.capacity(), sizeof(Token)))
            return false;
        for (const auto& token : line->tokens)
            if (!add(token.text.capacity() + 1))
                return false;
        return true;
    }
    bool result(const Result& r, bool policy = false)
    {
        if (!r.complete || !add(sizeof(Result) + 512 + r.repeated_base_flag_note.capacity()) || !strings(r.diagnostics) ||
            !add(r.annotations.capacity(), sizeof(ComparisonAnnotation)) ||
            !add(r.name_operands.capacity(), sizeof(NameOperand)) || !add(r.rows.capacity(), sizeof(Row)) || !add(r.data_fields.capacity(), sizeof(DataFieldOutcome)) ||
            !add(r.padding_target_excluded.capacity() + r.padding_base_excluded.capacity(), sizeof(MaskSpan)))
            return false;
        for (const auto& annotation : r.annotations)
            if (!add(annotation.message.capacity() + 1))
                return false;
        for (const auto& row : r.rows)
            if (!line(row.target) || !line(row.base) || !strings(row.causes) || !strings(row.masked_causes)
                || !add(row.encoding.capacity() + row.note.capacity() + 2))
                return false;
        if (r.padding &&
            !add(r.padding->target.established.capacity() + r.padding->base.established.capacity(), sizeof(MaskSpan)))
            return false;
        if (r.masked) {
            const auto& m = *r.masked;
            if (!add(m.target_masks.capacity() + m.base_masks.capacity() + m.target_excluded.capacity() +
                         m.base_excluded.capacity(),
                     sizeof(MaskSpan)) ||
                !add(m.target_assessments.capacity() + m.base_assessments.capacity(), sizeof(MaskAssessment)))
                return false;
        }
        if (r.policy && (policy || !result(*r.policy, true)))
            return false;
        return true;
    }
};
} // namespace
std::string image_comparison_key(std::string_view unit, std::string_view evidence, const SymbolInput& target,
                                 const SymbolInput& base, const CompareOptions& options,
                                 const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (unit.size() > 65536 || evidence.size() > 65536)
        throw ExportLimitError("Image comparison key identity is oversized");
    Key key{{}, control};
    key.text("diffzilla/image-comparison/v8");
    key.n(data_record_scope_version);
    key.n(absolute_reference_rule_version);
    key.n(weak_reference_rule_version);
    key.text(unit);
    key.text(evidence);
    key.input(target);
    key.input(base);
    key.options(options);
    return key.hash.finish();
}
struct ImageComparisonCacheData {
    using Order = std::list<std::string>;
    struct Unit {
        std::size_t bytes = 0;
        Order order;
    };
    struct Entry {
        std::shared_ptr<const ImageCachedComparison> value;
        std::size_t bytes;
        std::string unit;
        Order::iterator global, local;
    };
    std::mutex mutex;
    ImageComparisonCacheLimits limits;
    ImageComparisonCacheStats stats;
    Order order;
    std::map<std::string, Unit, std::less<>> units;
    std::map<std::string, Entry, std::less<>> entries;
    void evict(const std::string& key)
    {
        const auto found = entries.find(key);
        const auto unit = units.find(found->second.unit);
        stats.bytes -= found->second.bytes;
        unit->second.bytes -= found->second.bytes;
        order.erase(found->second.global);
        unit->second.order.erase(found->second.local);
        entries.erase(found);
        if (unit->second.order.empty())
            units.erase(unit);
        ++stats.evicted;
    }
};
ImageComparisonCache::ImageComparisonCache(ImageComparisonCacheLimits limits)
{
    if (limits.bytes < 8192 || limits.bytes > 128 * 1024 * 1024 || !limits.unit_bytes ||
        limits.unit_bytes > limits.bytes - 4096 || !limits.entries || limits.entries > 16384 || !limits.unit_entries ||
        limits.unit_entries > limits.entries || !limits.units || limits.units > 4096)
        throw ValidationError("Invalid image comparison cache limits");
    data_ = std::make_unique<ImageComparisonCacheData>();
    data_->limits = limits;
    data_->stats.bytes = 4096;
}
ImageComparisonCache::~ImageComparisonCache() = default;
ImageComparisonCacheStats ImageComparisonCache::stats() const
{
    std::lock_guard lock(data_->mutex);
    auto stats = data_->stats;
    stats.entries = data_->entries.size();
    stats.units = data_->units.size();
    return stats;
}
std::shared_ptr<const ImageCachedComparison> ImageComparisonCache::find_key(std::string_view key)
{
    std::lock_guard lock(data_->mutex);
    const auto at = data_->entries.find(key);
    if (at == data_->entries.end())
        return {};
    auto& local = data_->units.at(at->second.unit).order;
    data_->order.splice(data_->order.end(), data_->order, at->second.global);
    local.splice(local.end(), local, at->second.local);
    ++data_->stats.hits;
    return at->second.value;
}
ImageComparisonReuse ImageComparisonCache::compare(std::string_view public_unit, std::string_view evidence,
                                                   const SymbolInput& target, const SymbolInput& base,
                                                   const CompareOptions& options, const NativeTaskControl* control,
                                                   std::string_view object_slot)
{
    detail::task_checkpoint(control);
    std::string unit;
    std::optional<std::string> key;
    if (public_unit.size() <= 65536 && evidence.size() <= 65536) {
        unit = public_unit;
        try {
            key = image_comparison_key(unit, evidence, target, base, options, control);
        } catch (const ExportLimitError&) { /* Cache refusal does not refuse comparison. */
        }
    }
    if (key)
        if (auto hit = find_key(*key))
            return ready(std::move(hit), true, control);
    {
        std::lock_guard lock(data_->mutex);
        ++data_->stats.computed;
    }
    // No lock covers computation or user progress. Record capture seals both
    // inputs before callbacks; compare seals ordinary inputs itself.
    const auto captured_options = options;
    auto value = std::make_shared<ImageCachedComparison>();
    note_image_comparison_slot(object_slot);
    const auto scopes = DataRecordPair::capture(target, base, captured_options.toolchain, control);
    if (scopes)
        value->data.emplace(compare_data_record_pair(*scopes, captured_options, control));
    else
        value->object = diffzilla::diff::compare(target, base, captured_options, control);
    detail::task_checkpoint(control);
    Charge charge{data_->limits.unit_bytes};
    bool retain =
        key.has_value() && charge.add(sizeof(ImageCachedComparison) + 2048) && charge.add(unit.capacity() + 1, 8);
    if (retain && value->data) {
        const auto& d = *value->data;
        retain = charge.add(d.inputs.target().retained_bytes()) && charge.add(d.inputs.base().retained_bytes()) &&
                 charge.result(d.allocation) && charge.result(d.record) && (!d.trailing || charge.result(*d.trailing));
    } else if (retain)
        retain = charge.result(value->object);
    std::shared_ptr<const ImageCachedComparison> result = value;
    {
        std::unique_lock lock(data_->mutex);
        const auto duplicate = key ? data_->entries.find(*key) : data_->entries.end();
        if (duplicate != data_->entries.end())
            result = duplicate->second.value;
        else if (!retain)
            ++data_->stats.not_retained;
        else {
            for (;;) {
                const auto at = data_->units.find(unit);
                if (at != data_->units.end() && (charge.used > data_->limits.unit_bytes - at->second.bytes ||
                                                 at->second.order.size() >= data_->limits.unit_entries))
                    data_->evict(at->second.order.front());
                else if (charge.used > data_->limits.bytes - data_->stats.bytes ||
                         data_->entries.size() >= data_->limits.entries ||
                         (at == data_->units.end() && data_->units.size() >= data_->limits.units))
                    data_->evict(data_->order.front());
                else
                    break;
            }
            auto [unit_at, new_unit] = data_->units.try_emplace(unit);
            bool global_added = false, local_added = false;
            try {
                data_->order.push_back(*key);
                global_added = true;
                unit_at->second.order.push_back(*key);
                local_added = true;
                data_->entries.emplace(*key, ImageComparisonCacheData::Entry{value, charge.used, unit,
                                                                             std::prev(data_->order.end()),
                                                                             std::prev(unit_at->second.order.end())});
            } catch (...) {
                if (local_added)
                    unit_at->second.order.pop_back();
                if (global_added)
                    data_->order.pop_back();
                if (new_unit)
                    data_->units.erase(unit_at);
                throw;
            }
            data_->stats.bytes += charge.used;
            unit_at->second.bytes += charge.used;
        }
    }
    // Includes duplicate completion and reentrant progress. Every callback runs
    // after cache locks are released, with an owning immutable value.
    return ready(std::move(result), false, control);
}
} // namespace diffzilla::diff
