#include "../src/diff_report_mask_ranges.hpp"
#include "allocation_counter.hpp"
#include "diffzilla/diff_report.hpp"
#include <iostream>
#include <tuple>

#ifdef _DEBUG
#error Run allocation injection only in Release.
#endif
namespace
{
using namespace diffzilla;
using namespace diffzilla::diff;
using namespace diffzilla::benchmark;
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
auto category(const ReportCategory& c)
{
    return std::tie(c.target_bytes, c.base_only_bytes, c.matched_bytes, c.strict_weight, c.code_only_weight);
}
bool same(const ReportTotals& a, const ReportTotals& b)
{
    return category(a.code) == category(b.code) && category(a.data) == category(b.data) &&
           std::tie(a.padding_bytes, a.conflicting_bytes, a.denominator, a.included_scopes, a.symbols,
                    a.matched_symbols, a.zero_size_symbols, a.states, a.dispositions, a.buckets, a.strict_percent,
                    a.code_only_percent, a.analysis_complete, a.extent_confirmed, a.fully_matched) ==
               std::tie(b.padding_bytes, b.conflicting_bytes, b.denominator, b.included_scopes, b.symbols,
                        b.matched_symbols, b.zero_size_symbols, b.states, b.dispositions, b.buckets, b.strict_percent,
                        b.code_only_percent, b.analysis_complete, b.extent_confirmed, b.fully_matched);
}
bool same(const MaskedReportTotals& a, const MaskedReportTotals& b)
{
    return same(a.raw, b.raw) && same(a.effective, b.effective) &&
           std::tie(a.target_excluded_bytes, a.base_only_excluded_bytes, a.scoped_target_excluded_bytes,
                    a.scoped_base_only_excluded_bytes, a.base_only_uncovered_bytes) ==
               std::tie(b.target_excluded_bytes, b.base_only_excluded_bytes, b.scoped_target_excluded_bytes,
                        b.scoped_base_only_excluded_bytes, b.base_only_uncovered_bytes);
}
template <class Operation, class Check> void failures(const char* label, Operation operation, Check unchanged)
{
    begin_allocations();
    operation();
    const auto count = end_allocations().calls;
    need(count > 0, "No refusal positions captured");
    for (std::uint64_t n = 0; n < count; ++n) {
        fail_allocation_after(n);
        bool failed = false;
        try {
            operation();
        } catch (const std::bad_alloc&) {
            failed = true;
        } catch (const ValidationError&) {
            failed = true;
        }
        const bool triggered = end_allocation_failure();
        need(triggered && failed, "Masked report refusal returned success");
        unchanged();
    }
    operation();
    unchanged();
    std::cout << label << ": " << count << " refusal positions\n";
}
void tests()
{
    ReportSample a;
    a.id = "long-stable-data-scope";
    a.unit = "long-comparison-unit";
    a.target_space = "image:" + std::string(64, 'a');
    a.base_only_space = "tail:" + std::string(64, 'a');
    a.kind = ReportKind::Data;
    a.state = ReportState::SizeDiff;
    a.analysis_complete = a.extent_confirmed = a.placement_matches = true;
    a.target_bytes = 10;
    a.base_bytes = 14;
    a.target_ranges = {{0, 10}};
    a.base_only_ranges = {{0, 4}};
    a.strict_percent = a.code_only_percent = 100.0 * 10 / 14;
    a.target_strict_percent = a.target_code_only_percent = 100;
    auto b = a;
    b.id = "other-stable-data-scope";
    const std::vector samples{a, b};
    ReportMaskSample mask;
    mask.id = a.id;
    mask.unit = a.unit;
    mask.target_exclusions = {{0, 2}};
    mask.base_only_exclusions = {{1, 2}};
    mask.target_strict_percent = mask.target_code_only_percent = 100;
    auto other = mask;
    other.id = b.id;
    const std::vector masks{mask, other};
    const auto expected = aggregate_masked_report(samples, masks);
    failures(
        "masked aggregate",
        [&] {
            need(same(aggregate_masked_report(samples, masks), expected), "Masked aggregate changed after refusal");
        },
        [&] {
            need(samples.size() == 2 && samples[0].id == a.id && samples[0].target_ranges == a.target_ranges &&
                     masks[0].target_exclusions == mask.target_exclusions && masks[1].id == b.id,
                 "Refusal changed original measurements");
        });
    auto missing = a;
    missing.state = ReportState::Incomplete;
    missing.analysis_complete = false;
    missing.strict_percent = missing.code_only_percent = 0;
    missing.base_bytes = missing.target_bytes;
    missing.base_only_ranges.clear();
    missing.target_strict_percent = missing.target_code_only_percent = 0;
    auto all = mask;
    all.target_exclusions = {{0, 10}};
    all.base_only_exclusions.clear();
    all.target_strict_percent = all.target_code_only_percent = {};
    const std::vector incomplete{missing};
    const std::vector excluded{all};
    const auto unknown = aggregate_masked_report(incomplete, excluded);
    need(!unknown.effective.strict_percent && !unknown.effective.analysis_complete,
         "Fully excluded incomplete scope became certified");
    failures(
        "fully excluded aggregate",
        [&] {
            need(same(aggregate_masked_report(incomplete, excluded), unknown), "Empty aggregate changed after refusal");
        },
        [&] {
            need(incomplete[0].target_bytes == 10 && !incomplete[0].analysis_complete &&
                     excluded[0].target_exclusions[0].size == 10,
                 "Refusal changed unknown coverage");
        });
    CompareOptions options;
    options.target_masks = {{5, 12}, {8, 4}, {30, 2}};
    options.base_masks = {{101, 4}};
    options.mask_settings_resolved = true;
    const auto scoped = report_detail::slice_mask_options(options, {4, 10}, {100, 8});
    failures(
        "child mask rebasing",
        [&] {
            const auto result = report_detail::slice_mask_options(options, {4, 10}, {100, 8});
            need(result.target_masks == scoped.target_masks && result.base_masks == scoped.base_masks &&
                     result.mask_settings_resolved,
                 "Child rebasing changed after refusal");
        },
        [&] {
            need(options.target_masks.size() == 3 && options.target_masks[0] == MaskSpan{5, 12} &&
                     options.base_masks[0] == MaskSpan{101, 4},
                 "Child refusal changed parent captures");
        });
}
} // namespace
int main()
{
    try {
        tests();
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        std::cerr << error.what() << '\n';
        return 1;
    }
}
