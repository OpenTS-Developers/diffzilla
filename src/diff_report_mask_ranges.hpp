#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_report.hpp"
#include <algorithm>

namespace diffzilla::diff::report_detail
{
// Reposition already admitted full-input masks to independently captured child
// ranges. This supplies geometry only; compare still checks actual backing.
inline CompareOptions slice_mask_options(const CompareOptions& original, MaskSpan target, MaskSpan base,
                                         const NativeTaskControl* control = nullptr)
{
    return slice_comparison_options(original,target,base,control);
}
inline std::vector<ReportRange> mask_coverage(const std::vector<MaskSpan>& relative, std::uint64_t origin,
                                              const std::vector<ReportRange>& coverage)
{
    if (relative.size() > 500000)
        throw ValidationError("Report projected mask count exceeded");
    std::vector<ReportRange> masks;
    for (const auto& r : relative) {
        if (!r.size || r.offset > UINT64_MAX - origin || r.size > UINT64_MAX - origin - r.offset)
            throw ValidationError("Invalid report mask projection");
        masks.push_back({origin + r.offset, r.size});
    }
    std::ranges::sort(masks, {}, &ReportRange::start);
    std::size_t count = 0;
    for (const auto r : masks) {
        if (count && r.start <= masks[count - 1].start + masks[count - 1].size)
            masks[count - 1].size =
                std::max(masks[count - 1].start + masks[count - 1].size, r.start + r.size) - masks[count - 1].start;
        else
            masks[count++] = r;
    }
    masks.resize(count);
    auto ranges = coverage;
    std::ranges::sort(ranges, {}, &ReportRange::start);
    std::vector<ReportRange> out;
    std::size_t a = 0, b = 0;
    while (a < ranges.size() && b < masks.size()) {
        const auto begin = std::max(ranges[a].start, masks[b].start),
                   end = std::min(ranges[a].start + ranges[a].size, masks[b].start + masks[b].size);
        if (begin < end)
            out.push_back({begin, end - begin});
        if (ranges[a].start + ranges[a].size <= masks[b].start + masks[b].size)
            ++a;
        else
            ++b;
    }
    return out;
}
inline std::vector<ReportRange> without_coverage(const std::vector<ReportRange>& ranges,const std::vector<ReportRange>& removed)
{
    if(ranges.size()>500000 || removed.size()>500000)throw ValidationError("Padding coverage range limit exceeded");
    for(const auto& input:{&ranges,&removed})for(const auto& r:*input)
        if(!r.size || r.size>UINT64_MAX-r.start)throw ValidationError("Invalid padding coverage geometry");
    std::vector<ReportRange> out;std::size_t index=0;
    for(const auto& range:ranges) {
        auto at=range.start;const auto end=at+range.size;
        while(index<removed.size() && removed[index].start+removed[index].size<=at)++index;
        for(auto n=index;n<removed.size() && removed[n].start<end;++n) {
            if(removed[n].start>at)out.push_back({at,removed[n].start-at});
            at=std::max(at,removed[n].start+removed[n].size);
        }
        if(at<end)out.push_back({at,end-at});
    }
    return out;
}
inline ReportMaskSample result_mask_sample(const ReportSample& sample, const SymbolInput& target, const Result& result)
{
    if (!result.masked)
        throw ValidationError("Missing report mask result");
    const auto& m = *result.masked;
    ReportMaskSample out;
    out.id = sample.id;
    out.unit = sample.unit;
    out.target_exclusions = mask_coverage(m.target_excluded, target.address, sample.target_ranges);
    out.base_only_exclusions = mask_coverage(m.base_excluded, 0, sample.base_only_ranges);
    std::uint64_t remaining = 0;
    for (const auto& r : sample.target_ranges)
        remaining += r.size;
    for (const auto& r : out.target_exclusions)
        remaining -= r.size;
    if (remaining && sample.analysis_complete) {
        if (sample.kind == ReportKind::Code && m.code_statistics) {
            out.target_strict_percent = m.code_statistics->strict_percent;
            out.target_code_only_percent = m.code_statistics->code_only_percent;
        } else {
            if (!result.data_statistics || !m.code_only_percent)
                throw ValidationError("Remaining report bytes have no masked density evidence");
            out.target_strict_percent = std::clamp(100.0 * m.equal_bytes / remaining, 0.0, 100.0);
            out.target_code_only_percent = std::clamp(*m.code_only_percent * m.compared_bytes / remaining, 0.0, 100.0);
        }
    }
    return out;
}
} // namespace diffzilla::diff::report_detail
