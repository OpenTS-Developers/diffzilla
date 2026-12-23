#include "diff_shared_input_limit.hpp"
#include "diff_image_coverage.hpp"
#include <algorithm>
namespace diffzilla::diff
{
std::string_view image_coverage_state_name(ImageCoverageState state, bool effective) noexcept
{
    switch (state) {
    case ImageCoverageState::Unmapped:
        return "unmapped";
    case ImageCoverageState::Mapped:
        return "mapped";
    case ImageCoverageState::Excluded:
        return "excluded";
    case ImageCoverageState::Matching:
        return effective ? "matching" : "matched";
    case ImageCoverageState::Differing:
        return "differing";
    case ImageCoverageState::Omitted:
        return "omitted";
    }
    return "unknown";
}
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Image coverage: ") + message);
}
void geometry(ReportRange range)
{
    constexpr auto end = std::uint64_t{1} << 32;
    need(range.size && range.start < end && range.size <= end - range.start, "invalid RVA range");
}
struct Budget {
    std::size_t remaining;
    void charge(std::size_t size, std::size_t count)
    {
        if (count && size > remaining / count)
            throw ExportLimitError("Image coverage retention limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        remaining -= size * count;
    }
};
struct Event {
    std::uint64_t at;
    unsigned channel;
    bool begin;
};
// section, mapped, raw matching/differing, effective matching/differing/excluded, omitted.
constexpr unsigned channels = 8;
void emit(std::vector<Event>& events, ReportRange range, unsigned channel)
{
    if (!range.size)
        return;
    events.push_back({range.start, channel, true});
    events.push_back({range.start + range.size, channel, false});
}
void append(ImageCoveragePartition& partition, std::uint64_t start, std::uint64_t size, ImageCoverageState state)
{
    if (!size)
        return;
    partition.bytes[static_cast<std::size_t>(state)] += size;
    if (!partition.ranges.empty() && partition.ranges.back().state == state &&
        partition.ranges.back().range.start + partition.ranges.back().range.size == start)
        partition.ranges.back().range.size += size;
    else
        partition.ranges.push_back({{start, size}, state});
}
} // namespace
std::vector<ReportRange> image_coverage_sections(const PeImage& image, std::vector<ReportRange> owned, std::string_view toolchain)
{
    std::ranges::sort(owned, {}, &ReportRange::start);
    std::vector<ReportRange> result;
    for (const auto& section : image.sections()) {
        const std::uint64_t size = loaded_section_size(section);
        if (!size)
            continue;
        const auto end = section.rva + size;
        std::uint64_t start = section.rva, at = start;
        for (auto range = std::ranges::lower_bound(owned, start, {}, &ReportRange::start); range != owned.end() && range->start < end; ++range) {
            if (range->start > at && image_alignment_fill(image, at, range->start, toolchain)) {
                if (at > start)
                    result.push_back({start, at - start});
                start = range->start;
            }
            at = std::max(at, range->start + range->size);
        }
        if (end > start)
            result.push_back({start, end - start});
    }
    return result;
}
ImageCoverageResult image_coverage(std::span<const ReportRange> public_sections,
                                   std::span<const ReportRange> public_mapped,
                                   std::span<const ImageCoverageSample> public_samples, ImageCoverageLimits limits,
                                   const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (public_samples.size() > limits.samples)
        throw ExportLimitError("Image coverage admission limit exceeded");
    std::size_t count = 0, exclusions = 0;
    const auto charge_ranges = [&](std::size_t n) {
        if (n > limits.ranges - count)
            throw ExportLimitError("Image coverage range count exceeded");
        count += n;
    };
    charge_ranges(public_sections.size());
    charge_ranges(public_mapped.size());
    charge_ranges(public_samples.size());
    for (const auto& sample : public_samples) {
        detail::task_checkpoint(control);
        charge_ranges(sample.exclusions.size());
        exclusions += sample.exclusions.size();
    }
    const auto roots = public_sections.size() + public_mapped.size();
    const auto event_capacity = 2 * roots + 4 * public_samples.size() + 4 * exclusions;
    const auto raw_capacity = 2 * (roots + public_samples.size());
    const auto effective_capacity = raw_capacity + 4 * exclusions;
    Budget budget{limits.retained_bytes};
    budget.charge(4096, 1);
    budget.charge(sizeof(ReportRange), roots + exclusions);
    budget.charge(sizeof(ImageCoverageSample) + 128, public_samples.size());
    budget.charge(sizeof(Event), event_capacity);
    budget.charge(sizeof(ImageCoverageRange), raw_capacity + effective_capacity);
    // No public progress callback runs until all borrowed geometry is owned.
    const std::vector<ReportRange> sections(public_sections.begin(), public_sections.end());
    const std::vector<ReportRange> mapped(public_mapped.begin(), public_mapped.end());
    std::vector<ImageCoverageSample> samples(public_samples.begin(), public_samples.end());
    detail::task_progress(control, "image-coverage-captured", count, count);
    std::vector<Event> events;
    events.reserve(event_capacity);
    for (const auto& range : sections) {
        detail::task_checkpoint(control);
        geometry(range);
        emit(events, range, 0);
    }
    for (const auto& range : mapped) {
        detail::task_checkpoint(control);
        geometry(range);
        emit(events, range, 1);
    }
    for (auto& sample : samples) {
        detail::task_checkpoint(control);
        geometry(sample.range);
        need(!sample.unmasked_matching || sample.effective_matching, "exclusions cannot degrade a raw match");
        if (sample.omitted) {
            need(sample.exclusions.empty() && !sample.unmasked_matching, "an omitted range is not compared");
            emit(events, sample.range, 7);
            continue;
        }
        emit(events, sample.range, sample.unmasked_matching ? 2 : 3);
        std::ranges::sort(sample.exclusions, {}, &ReportRange::start);
        std::size_t used = 0;
        for (const auto range : sample.exclusions) {
            detail::task_checkpoint(control);
            geometry(range);
            need(range.start >= sample.range.start && range.start - sample.range.start <= sample.range.size &&
                     range.size <= sample.range.size - (range.start - sample.range.start),
                 "exclusion is outside the scope that was read");
            if (used && range.start <= sample.exclusions[used - 1].start + sample.exclusions[used - 1].size)
                sample.exclusions[used - 1].size =
                    std::max(sample.exclusions[used - 1].start + sample.exclusions[used - 1].size,
                             range.start + range.size) -
                    sample.exclusions[used - 1].start;
            else
                sample.exclusions[used++] = range;
        }
        sample.exclusions.resize(used);
        auto cursor = sample.range.start;
        for (const auto range : sample.exclusions) {
            emit(events, {cursor, range.start - cursor}, sample.effective_matching ? 4 : 5);
            emit(events, range, 6);
            cursor = range.start + range.size;
        }
        emit(events, {cursor, sample.range.start + sample.range.size - cursor}, sample.effective_matching ? 4 : 5);
    }
    std::size_t comparisons = 0;
    std::ranges::sort(events, [&](const Event& a, const Event& b) {
        if ((++comparisons & 4095) == 0)
            detail::task_checkpoint(control);
        return a.at < b.at;
    });
    ImageCoverageResult result;
    result.unmasked.ranges.reserve(raw_capacity);
    result.effective.ranges.reserve(effective_capacity);
    std::array<std::size_t, channels> active{};
    std::uint64_t position = 0;
    for (std::size_t n = 0; n < events.size();) {
        detail::task_checkpoint(control);
        const auto next = events[n].at;
        if (active[0] && next > position) {
            const auto raw = active[3]   ? ImageCoverageState::Differing
                             : active[2] ? ImageCoverageState::Matching
                             : active[7] ? ImageCoverageState::Omitted
                             : active[1] ? ImageCoverageState::Mapped
                                         : ImageCoverageState::Unmapped;
            const auto effective = active[5]   ? ImageCoverageState::Differing
                                   : active[4] ? ImageCoverageState::Matching
                                   : active[6] ? ImageCoverageState::Excluded
                                   : active[7] ? ImageCoverageState::Omitted
                                   : active[1] ? ImageCoverageState::Mapped
                                               : ImageCoverageState::Unmapped;
            append(result.unmasked, position, next - position, raw);
            append(result.effective, position, next - position, effective);
        }
        position = next;
        while (n < events.size() && events[n].at == next) {
            const auto event = events[n++];
            if (event.begin)
                ++active[event.channel];
            else {
                need(active[event.channel] != 0, "unbalanced coverage events");
                --active[event.channel];
            }
        }
    }
    detail::task_progress(control, "image-coverage-complete", count, count);
    return result;
}
} // namespace diffzilla::diff
