#include "diffzilla/diff_resource_inputs.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::diff
{
namespace
{
struct Limit {
    const char* message;
};
struct Work {
    const ResourceInputCompareLimits& limits;
    const NativeTaskControl* control;
    std::size_t bytes = 4096, used = 0;
    void charge(std::size_t count)
    {
        if (count > limits.retained_bytes - bytes)
            throw Limit{"Resource input comparison memory limit reached"};
        bytes += count;
    }
    void step(std::size_t count = 1)
    {
        if (count > limits.work - used)
            throw Limit{"Resource input comparison work limit reached"};
        used += count;
        detail::task_checkpoint(control);
    }
};
struct Less {
    Work* work;
    bool operator()(std::string_view a, std::string_view b) const
    {
        work->step(std::min(a.size(), b.size()) + 1);
        return a < b;
    }
};
struct Occurrence {
    std::size_t count = 0;
    ResourceInputLocation first;
};
struct Verdict {
    bool different = false, unknown = false;
    void add(std::optional<bool> value)
    {
        if (!value)
            unknown = true;
        else if (!*value)
            different = true;
    }
    std::optional<bool> get() const
    {
        return different ? std::optional<bool>{false} : unknown ? std::nullopt : std::optional<bool>{true};
    }
};
ResourceInputComparison analyze(std::span<const ResourceInput> inputs, const PeResourceLayout& image, Work& work)
{
    std::vector<ResourceInput> owned;
    work.charge(inputs.size() * (sizeof(ResourceInput) + sizeof(ResourceInputIdentity) + 128));
    owned.reserve(inputs.size());
    std::set<std::string_view, Less> ids{Less{&work}};
    ResourceInputComparison identity;
    identity.image_sha256 = image.sha256();
    identity.inputs.reserve(inputs.size());
    std::size_t records = 0;
    for (const auto& input : inputs) {
        work.step();
        if (input.id.empty() || input.id.size() > 4096 ||
            std::ranges::any_of(input.id, [](unsigned char c) { return c < 32 || c == 127; }))
            throw ValidationError("Resource input comparison: invalid input ID");
        work.charge(4 * input.id.size() + 256);
        if (!ids.insert(input.id).second)
            throw ValidationError("Resource input comparison: duplicate input ID");
        if (input.file.records().size() > work.limits.records - records)
            throw Limit{"Resource input comparison record limit reached"};
        records += input.file.records().size();
        owned.push_back(input);
        identity.inputs.push_back({input.id, input.file.sha256()});
    }
    // The ID views above refer to caller storage and are needed only before
    // observers can replace it. Release them before the first callback.
    ids.clear();
    detail::task_progress(work.control, "resource-inputs-owned", 0, records);
    auto image_limits = work.limits.image;
    if (work.limits.retained_bytes - work.bytes < 4096)
        throw Limit{"Resource image inventory memory limit reached"};
    image_limits.retained_bytes = std::min(image_limits.retained_bytes, work.limits.retained_bytes - work.bytes);
    const auto catalog = compare_pe_resources(image, image, image_limits, work.control);
    work.charge(catalog.retained_bytes);
    if (!catalog.inventory_complete) {
        identity.limited = catalog.limited;
        identity.problem = catalog.problem.empty() ? "Complete PE resource inventory is unavailable" : catalog.problem;
        return identity;
    }
    std::map<std::string_view, Occurrence, Less> source{Less{&work}};
    std::map<std::string_view, const PeResourceMatch*, Less> linked{Less{&work}};
    for (std::size_t i = 0; i < owned.size(); ++i) {
        const auto rows = owned[i].file.records();
        for (std::size_t n = 0; n < rows.size(); ++n) {
            work.step();
            work.charge(256);
            const auto [at, inserted] = source.try_emplace(rows[n].key, Occurrence{0, {i, n}});
            (void)inserted;
            ++at->second.count;
        }
    }
    for (const auto& row : catalog.rows) {
        work.step();
        work.charge(256);
        linked.emplace(row.key, &row);
    }
    ResourceInputComparison result;
    result.image_sha256 = std::move(identity.image_sha256);
    result.inputs = std::move(identity.inputs);
    std::uint64_t matched = 0, left = 0, right = 0, ambiguous = 0, equal = 0, different = 0, unknown = 0;
    bool same_keys = true;
    Verdict content;
    auto a = source.begin();
    auto b = linked.begin();
    const Less less{&work};
    while (a != source.end() || b != linked.end()) {
        work.step();
        const bool take_a = b == linked.end() || (a != source.end() && !less(b->first, a->first));
        const bool take_b = a == source.end() || (b != linked.end() && !less(a->first, b->first));
        const auto key = take_a ? a->first : b->first;
        work.charge(768 + 2 * key.size());
        ResourceInputMatch row;
        row.key = key;
        const auto* src = take_a ? &a->second : nullptr;
        const auto* dst = take_b ? b->second : nullptr;
        row.input_occurrences = src ? src->count : 0;
        row.image_occurrences = dst ? dst->target_occurrences : 0;
        row.ambiguous = (src && src->count != 1) || (dst && dst->ambiguous);
        if (src && src->count == 1)
            row.input = src->first;
        if (dst && !dst->ambiguous)
            row.image = dst->target;
        if (row.image) {
            const auto& payload = image.data_entries()[*row.image];
            row.declared_image_rva = payload.data_rva;
            row.declared_image_size = payload.size;
            row.image_payload_state = payload.payload_state;
        }
        same_keys &= row.input_occurrences == row.image_occurrences;
        if (row.ambiguous)
            ++ambiguous;
        if (!src || !dst) {
            if (src)
                ++left;
            else
                ++right;
            row.content_equal = false;
        } else {
            ++matched;
            if (!row.ambiguous && row.input && row.image) {
                const auto& p = owned[row.input->input].file.records()[row.input->record];
                const auto& q = image.data_entries()[*row.image];
                work.step(65);
                if (p.size != q.size)
                    row.content_equal = false;
                else if (q.payload_sha256)
                    row.content_equal = p.payload_sha256 == *q.payload_sha256;
            }
            if (!row.content_equal)
                ++unknown;
            else if (*row.content_equal)
                ++equal;
            else
                ++different;
        }
        content.add(row.content_equal);
        result.rows.push_back(std::move(row));
        if (take_a)
            ++a;
        if (take_b)
            ++b;
    }
    bool order_unknown = false, order_different = false;
    std::optional<std::uint32_t> previous;
    for (const auto& input : owned)
        for (const auto& record : input.file.records()) {
            work.step();
            if (!record.size)
                continue; // Empty inputs supply no physical-order constraint.
            const auto src = source.find(record.key);
            const auto dst = linked.find(record.key);
            if (src == source.end() || src->second.count != 1 || dst == linked.end() || dst->second->ambiguous ||
                !dst->second->target) {
                order_unknown = true;
                continue;
            }
            const auto& payload = image.data_entries()[*dst->second->target];
            if (!payload.size || payload.data_rva > image.image_size() ||
                payload.size > image.image_size() - payload.data_rva) {
                order_unknown = true;
                continue;
            }
            if (previous) {
                ++result.order_comparisons;
                if (payload.data_rva == *previous)
                    ++result.equal_start_pairs;
                if (payload.data_rva < *previous)
                    order_different = true;
            }
            previous = payload.data_rva;
        }
    result.declared_key_multiset_equal = same_keys;
    result.payload_content_equal = content.get();
    if (order_different)
        result.record_order_compatible = false;
    else if (!order_unknown && result.order_comparisons)
        result.record_order_compatible = true;
    result.matched_keys = matched;
    result.input_only_keys = left;
    result.image_only_keys = right;
    result.ambiguous_keys = ambiguous;
    result.equal_payloads = equal;
    result.different_payloads = different;
    result.unknown_payloads = unknown;
    result.inventory_complete = true;
    detail::task_progress(work.control, "resource-inputs-compared", records, records);
    return result;
}
} // namespace
void validate_resource_input_compare_limits(const ResourceInputCompareLimits& limits)
{
    if (limits.retained_bytes < 4096 || limits.retained_bytes > 512ull * 1024 * 1024 || !limits.work ||
        limits.work > 128000000 || limits.inputs > 4096 || limits.records > 1000000)
        throw ValidationError("Invalid resource input comparison limits");
    validate_pe_resource_compare_limits(limits.image);
}
ResourceInputComparison compare_resource_inputs(std::span<const ResourceInput> inputs,
                                                const PeResourceLayout& public_image,
                                                const ResourceInputCompareLimits& public_limits,
                                                const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    const auto limits = public_limits;
    validate_resource_input_compare_limits(limits);
    if (inputs.size() > limits.inputs)
        throw ExportLimitError("Resource input comparison input-count limit exceeded");
    const auto image = public_image;
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    Work work{limits, &observer};
    ResourceInputComparison out;
    out.image_sha256 = image.sha256();
    try {
        out = analyze(inputs, image, work);
    } catch (const Limit& limit) {
        out.limited = true;
        out.problem = limit.message;
    }
    out.retained_bytes = work.bytes;
    return out;
}
} // namespace diffzilla::diff
