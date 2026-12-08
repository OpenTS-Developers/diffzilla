#include "diff_report_internal.hpp"
#include "diffzilla/diff_report.hpp"
#include <algorithm>
#include <cmath>
#include <set>

namespace diffzilla::diff
{
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Masked report: ") + message);
}
std::uint64_t add(std::uint64_t a, std::uint64_t b)
{
    need(b <= UINT64_MAX - a, "byte count overflow");
    return a + b;
}
std::uint64_t bytes(const std::vector<ReportRange>& ranges)
{
    std::uint64_t result = 0;
    for (const auto& r : ranges)
        result = add(result, r.size);
    return result;
}
struct Budget {
    std::size_t used = 0, limit;
    void charge(std::size_t n)
    {
        need(n <= limit - used, "retained-byte limit exceeded");
        used += n;
    }
};
std::vector<ReportRange> normalize(const std::vector<ReportRange>& input, const NativeTaskControl* control)
{
    auto result = input;
    std::ranges::sort(result, {}, &ReportRange::start);
    std::size_t count = 0;
    for (const auto range : result) {
        detail::task_checkpoint(control);
        need(range.size && range.size <= UINT64_MAX - range.start, "invalid exclusion geometry");
        if (count && range.start <= result[count - 1].start + result[count - 1].size)
            result[count - 1].size =
                std::max(result[count - 1].start + result[count - 1].size, range.start + range.size) -
                result[count - 1].start;
        else
            result[count++] = range;
    }
    result.resize(count);
    return result;
}
std::vector<ReportRange> subtract(const std::vector<ReportRange>& captured, const std::vector<ReportRange>& exclusions,
                                  const NativeTaskControl* control)
{
    auto original = captured;
    std::ranges::sort(original, {}, &ReportRange::start);
    std::vector<ReportRange> output;
    std::size_t cursor = 0;
    std::uint64_t removed = 0;
    for (const auto& range : original) {
        detail::task_checkpoint(control);
        const auto end = range.start + range.size;
        auto at = range.start;
        while (cursor < exclusions.size() && exclusions[cursor].start + exclusions[cursor].size <= at)
            ++cursor;
        auto n = cursor;
        while (n < exclusions.size() && exclusions[n].start < end) {
            const auto begin = std::max(at, exclusions[n].start),
                       stop = std::min(end, exclusions[n].start + exclusions[n].size);
            if (begin < stop) {
                if (at < begin)
                    output.push_back({at, begin - at});
                removed = add(removed, stop - begin);
                at = stop;
            }
            if (exclusions[n].start + exclusions[n].size <= end)
                ++n;
            else
                break;
        }
        cursor = n;
        if (at < end)
            output.push_back({at, end - at});
    }
    need(removed == bytes(exclusions), "exclusion is not a subset of the coverage read from the inputs");
    return output;
}
struct CoverageEvent {
    std::uint64_t at;
    unsigned channel;
    bool begin;
};
void coverage(const std::vector<ReportSample>& raw, const std::vector<ReportSample>& effective,
              MaskedReportTotals& result, const NativeTaskControl* control)
{
    std::map<std::string, std::vector<CoverageEvent>, std::less<>> spaces;
    for (std::size_t n = 0; n < raw.size(); ++n) {
        detail::task_checkpoint(control);
        if (raw[n].disposition != ReportDisposition::Included || raw[n].probable_padding)
            continue;
        const auto install = [&](const ReportSample& s, bool after) {
            const auto ranges = [&](const auto& input, const auto& space, unsigned channel) {
                for (const auto& r : input) {
                    spaces[space].push_back({r.start, channel, true});
                    spaces[space].push_back({r.start + r.size, channel, false});
                }
            };
            ranges(s.target_ranges, s.target_space, after ? 2 : 0);
            ranges(s.base_only_ranges, s.base_only_space, after ? 3 : 1);
        };
        install(raw[n], false);
        install(effective[n], true);
    }
    for (auto& [space, events] : spaces) {
        (void)space;
        std::ranges::sort(events, {}, &CoverageEvent::at);
        std::array<std::size_t, 4> active{};
        std::uint64_t at = 0;
        std::size_t n = 0;
        while (n < events.size()) {
            detail::task_checkpoint(control);
            const auto next = events[n].at, size = next - at;
            if (active[0] && !active[2])
                result.target_excluded_bytes = add(result.target_excluded_bytes, size);
            const bool before_base = !active[0] && active[1], after_base = !active[2] && active[3];
            if (before_base && !after_base)
                result.base_only_excluded_bytes = add(result.base_only_excluded_bytes, size);
            if (!before_base && after_base)
                result.base_only_uncovered_bytes = add(result.base_only_uncovered_bytes, size);
            at = next;
            while (n < events.size() && events[n].at == next) {
                const auto& e = events[n++];
                if (e.begin)
                    ++active[e.channel];
                else
                    --active[e.channel];
            }
        }
    }
}
} // namespace
MaskedReportTotals aggregate_masked_report(std::span<const ReportSample> public_samples,
                                           std::span<const ReportMaskSample> public_masks, ReportLimits limits,
                                           const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(public_samples.size() <= limits.samples && public_masks.size() <= limits.samples, "limit exceeded");
    if (public_masks.empty()) {
        MaskedReportTotals result;
        result.raw = aggregate_report(public_samples, limits, control);
        result.effective = result.raw;
        return result;
    }
    Budget budget{0, limits.retained_bytes};
    std::size_t count = 0;
    const auto charge_ranges = [&](std::size_t n) {
        need(n <= limits.ranges - count, "limit on ranges read from the input exceeded");
        count += n;
        budget.charge(n * (sizeof(ReportRange) * 6 + sizeof(CoverageEvent) * 6));
    };
    for (const auto& s : public_samples) {
        detail::task_checkpoint(control);
        budget.charge(sizeof(ReportSample) * 3 + 128);
        for (const auto* text :
             {&s.id, &s.unit, &s.module, &s.section, &s.owner, &s.target_space, &s.base_only_space}) {
            need(text->size() <= 4096, "identity length exceeded");
            budget.charge(text->size() * 3);
        }
        charge_ranges(s.target_ranges.size() + s.base_only_ranges.size());
    }
    for (const auto& m : public_masks) {
        detail::task_checkpoint(control);
        need(m.id.size() <= 4096 && m.unit.size() <= 4096, "mask identity length exceeded");
        budget.charge(sizeof(ReportMaskSample) * 2 + 128 + (m.id.size() + m.unit.size()) * 2);
        charge_ranges(m.target_exclusions.size() + m.base_only_exclusions.size());
    }
    // Both public spans are sealed before aggregate_report invokes callbacks.
    const std::vector<ReportSample> raw(public_samples.begin(), public_samples.end());
    const std::vector<ReportMaskSample> masks(public_masks.begin(), public_masks.end());
    auto inner_limits = limits;
    inner_limits.retained_bytes -= budget.used;
    MaskedReportTotals result;
    result.raw = aggregate_report(raw, inner_limits, control);
    std::map<std::pair<std::string_view, std::string_view>, std::size_t> scopes;
    for (std::size_t n = 0; n < raw.size(); ++n)
        scopes.emplace(std::pair<std::string_view, std::string_view>{raw[n].unit, raw[n].id}, n);
    std::set<std::pair<std::string_view, std::string_view>> seen;
    auto effective = raw;
    std::size_t remaining_ranges = 0;
    for (const auto& mask : masks) {
        detail::task_checkpoint(control);
        const auto key = std::pair<std::string_view, std::string_view>{mask.unit, mask.id};
        const auto found = scopes.find(key);
        need(found != scopes.end() && seen.insert(key).second, "unknown or repeated mask scope");
        for (const auto score : {mask.target_strict_percent, mask.target_code_only_percent})
            need(!score || (std::isfinite(*score) && *score >= 0 && *score <= 100), "invalid remaining-byte density");
        need(mask.target_strict_percent.has_value() == mask.target_code_only_percent.has_value(),
             "remaining-byte densities must be supplied together");
        need(!mask.target_strict_percent || *mask.target_code_only_percent >= *mask.target_strict_percent,
             "Code-only density is below Strict");
        const auto left = normalize(mask.target_exclusions, control),
                   right = normalize(mask.base_only_exclusions, control);
        auto& sample = effective[found->second];
        sample.target_ranges = subtract(sample.target_ranges, left, control);
        sample.base_only_ranges = subtract(sample.base_only_ranges, right, control);
        need(!sample.analysis_complete || sample.target_ranges.empty() || mask.target_strict_percent,
             "remaining target coverage requires measured densities");
        if (mask.target_strict_percent) {
            sample.target_strict_percent = mask.target_strict_percent;
            sample.target_code_only_percent = mask.target_code_only_percent;
        }
        if (sample.disposition == ReportDisposition::Included) {
            result.scoped_target_excluded_bytes = add(result.scoped_target_excluded_bytes, bytes(left));
            result.scoped_base_only_excluded_bytes = add(result.scoped_base_only_excluded_bytes, bytes(right));
        }
    }
    for (const auto& sample : effective) {
        const auto n = sample.target_ranges.size() + sample.base_only_ranges.size();
        need(n <= limits.ranges - remaining_ranges, "remaining range limit exceeded");
        remaining_ranges += n;
    }
    result.effective = report_detail::aggregate_geometry(effective, inner_limits, control, true);
    // Excluding coverage is not a repair for raw conflicts or invalid input.
    result.effective.analysis_complete &= result.raw.analysis_complete;
    result.effective.extent_confirmed &= result.raw.extent_confirmed;
    result.effective.fully_matched &= result.raw.fully_matched;
    // A value difference every remaining byte of which the masks settle is not a finding, though its state stays raw.
    for (const auto& mask : masks) {
        const auto& sample = effective[scopes.at({mask.unit, mask.id})];
        if (sample.disposition == ReportDisposition::Included && sample.analysis_complete && sample.placement_matches &&
            (sample.state == ReportState::ValueDiff || sample.state == ReportState::RelocationDiff) &&
            sample.base_only_ranges.empty() &&
            (sample.target_ranges.empty() || sample.target_strict_percent.value_or(0) == 100) &&
            result.effective.findings)
            --result.effective.findings;
    }
    coverage(raw, effective, result, control);
    return result;
}
} // namespace diffzilla::diff
