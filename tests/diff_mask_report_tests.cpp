#include "../src/diff_report_mask_ranges.hpp"
#include "diffzilla/diff_report.hpp"
#include <cmath>
#include <iostream>
#include <limits>
#include <random>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
using namespace diffzilla::diff;
using ::diffzilla::test::need;
void close(double a, double b) { need(std::abs(a - b) < 1e-8, "Masked aggregate score mismatch"); }
template <class F> void refuses(F operation)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool caught = false;
    try {
        operation();
    } catch (const ValidationError&) {
        caught = true;
    }
    need(caught, "Invalid masked report was admitted");
}
ReportSample sample(std::string id, ReportKind kind, double score, std::uint64_t size, std::string space = "image",
                    std::uint64_t start = 0)
{
    ReportSample s;
    s.id = std::move(id);
    s.unit = "unit";
    s.kind = kind;
    s.state = score == 100 ? ReportState::Exact : ReportState::ValueDiff;
    s.analysis_complete = s.extent_confirmed = s.placement_matches = true;
    s.strict_percent = s.code_only_percent = score;
    s.target_bytes = s.base_bytes = size;
    s.target_space = std::move(space);
    if (size)
        s.target_ranges = {{start, size}};
    return s;
}
ReportMaskSample mask(std::string id, std::vector<ReportRange> target, std::vector<ReportRange> base = {},
                      std::optional<double> density = 100)
{
    ReportMaskSample m;
    m.unit = "unit";
    m.id = std::move(id);
    m.target_exclusions = std::move(target);
    m.base_only_exclusions = std::move(base);
    m.target_strict_percent = m.target_code_only_percent = density;
    return m;
}
void coverage_cases()
{
    auto a = sample("a", ReportKind::Data, 60, 5);
    auto m = mask("a", {{1, 1}, {3, 1}});
    auto r = aggregate_masked_report(std::vector{a}, std::vector{m});
    need(r.raw.denominator == 5 && r.effective.denominator == 3 && r.target_excluded_bytes == 2 &&
             r.scoped_target_excluded_bytes == 2,
         "Positional exclusions counted incorrectly");
    close(*r.raw.strict_percent, 60);
    close(*r.effective.strict_percent, 100);
    need(!r.effective.fully_matched && r.effective.matched_symbols == 0 && r.effective.data.matched_bytes == 0,
         "Mask promoted a raw logical state to exact");
    need(r.effective.states == r.raw.states && r.effective.buckets == r.raw.buckets,
         "Masks changed raw logical accounting");
    auto b = sample("b", ReportKind::Code, 50, 8);
    a = sample("a", ReportKind::Code, 100, 8);
    m = mask("b", {{0, 8}}, {}, {});
    r = aggregate_masked_report(std::vector{a, b}, std::vector{m});
    need(r.effective.denominator == 8 && r.target_excluded_bytes == 0 && r.scoped_target_excluded_bytes == 8,
         "A folded alias inflated or erased physical coverage");
    close(*r.effective.strict_percent, 100);
    need(r.effective.symbols == 2 && r.effective.matched_symbols == 1 && !r.effective.fully_matched,
         "Masked copy became a raw exact symbol");
    auto c = sample("c", ReportKind::Code, 25, 8);
    r = aggregate_masked_report(std::vector{a, b, c}, std::vector{m});
    close(*r.effective.strict_percent, 25);
    r = aggregate_masked_report(std::vector{a, b}, std::vector{mask("a", {{0, 8}}, {}, {}), m});
    need(!r.effective.strict_percent && r.effective.denominator == 0 && r.target_excluded_bytes == 8 &&
             r.scoped_target_excluded_bytes == 16,
         "All-excluded folded coverage fabricated a percentage");
    need(r.effective.zero_size_symbols == 0 && r.effective.symbols == 2, "Fully excluded symbols became zero-sized");
    m = mask("b", {{0, 4}}, {}, 0);
    r = aggregate_masked_report(std::vector{a, b}, std::vector{m});
    close(*r.effective.strict_percent, 50);
    a = sample("a", ReportKind::Data, 50, 8);
    m = mask("a", {{1, 3}, {2, 2}, {1, 3}});
    r = aggregate_masked_report(std::vector{a}, std::vector{m});
    need(r.target_excluded_bytes == 3 && r.scoped_target_excluded_bytes == 3 && r.effective.denominator == 5,
         "Overlapping exclusions counted more than once");
    b = sample("b", ReportKind::Data, 100, 8, "other-image");
    r = aggregate_masked_report(std::vector{a, b}, std::vector{mask("a", {{0, 8}}, {}, {})});
    need(r.target_excluded_bytes == 8 && r.effective.denominator == 8,
         "Equal offsets from different domains were merged");
}
void probable_tail_coverage()
{
    auto data = sample("content", ReportKind::Data, 81.25, 16);
    auto tail = sample("probable", ReportKind::Padding, 0, 3, "image", 13);
    tail.probable_padding = true; tail.count_symbol = false;
    tail.extent_confirmed = false; tail.state = ReportState::ExtentUnconfirmed;
    tail.strict_percent.reset(); tail.code_only_percent.reset();
    const auto masked = aggregate_masked_report(std::vector{data, tail}, std::vector{mask("content", {{13, 3}})});
    need(masked.raw.denominator == 16 && masked.effective.denominator == 13 && masked.target_excluded_bytes == 3,
         "Probable tail hid physical mask exclusion");
    need(masked.raw.probable_padding_bytes == 3 && masked.effective.probable_padding_bytes == 3 &&
             !masked.effective.extent_confirmed && masked.effective.conflicting_bytes == 0,
         "Mask changed probable-tail evidence or manufactured established geometry");
    data.target_ranges = {{0, 13}}; data.target_bytes = data.base_bytes = 13;
    const auto omitted = aggregate_masked_report(std::vector{data, tail}, std::vector{mask("content", {}, {}, 100)});
    need(omitted.raw.denominator == 13 && omitted.effective.denominator == 13 && omitted.target_excluded_bytes == 0,
         "Probable padding was subtracted from content twice");
}
void tails_and_conflicts()
{
    auto a = sample("a", ReportKind::Data, 100.0 * 10 / 14, 10);
    a.base_bytes = 14;
    a.state = ReportState::SizeDiff;
    a.target_strict_percent = a.target_code_only_percent = 100;
    a.base_only_space = "tail";
    a.base_only_ranges = {{0, 4}};
    auto b = a;
    b.id = "b";
    auto r = aggregate_masked_report(std::vector{a, b}, std::vector{mask("a", {}, {{1, 2}}), mask("b", {}, {{1, 2}})});
    need(r.raw.denominator == 14 && r.effective.denominator == 12 && r.base_only_excluded_bytes == 2 &&
             r.scoped_base_only_excluded_bytes == 4,
         "A masked data tail was charged twice");
    close(*r.effective.strict_percent, 100.0 * 10 / 12);
    a.kind = ReportKind::Code;
    r = aggregate_masked_report(std::vector{a}, std::vector{mask("a", {}, {{1, 2}})});
    need(r.effective.denominator == 10 && r.effective.code.base_only_bytes == 2,
         "Code extras entered target-weight denominator");
    a = sample("a", ReportKind::Code, 100, 8);
    b = sample("b", ReportKind::Data, 100, 8);
    r = aggregate_masked_report(std::vector{a, b}, std::vector{mask("b", {{0, 8}}, {}, {})});
    need(r.raw.conflicting_bytes == 8 && r.effective.conflicting_bytes == 0 && !r.effective.analysis_complete &&
             !r.effective.fully_matched,
         "Masks repaired raw ownership conflict");
    a = sample("a", ReportKind::Data, 50, 4);
    a.state = ReportState::Incomplete;
    a.analysis_complete = false;
    r = aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{0, 2}})});
    need(!r.effective.analysis_complete && r.effective.matched_symbols == 0, "Incomplete scope acquired masked proof");
    close(*r.effective.strict_percent, 0);
    a = sample("a", ReportKind::Data, 100, 4);
    a.state = ReportState::ExtentUnconfirmed;
    a.extent_confirmed = false;
    r = aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{0, 1}})});
    need(!r.effective.extent_confirmed && !r.effective.fully_matched && r.effective.data.matched_bytes == 0,
         "Masks established an uncertain extent");
    a = sample("a", ReportKind::Data, 100.0 * 10 / 15, 10);
    a.state = ReportState::SizeDiff;
    a.base_bytes = 15;
    a.target_strict_percent = a.target_code_only_percent = 100;
    a.base_only_space = a.target_space;
    a.base_only_ranges = {{5, 10}};
    r = aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{5, 5}})});
    need(r.target_excluded_bytes == 5 && r.base_only_excluded_bytes == 0 && r.base_only_uncovered_bytes == 5 &&
             r.effective.data.target_bytes == 5 && r.effective.data.base_only_bytes == 10,
         "Target/base precedence lost newly uncovered coverage");
    close(*r.effective.strict_percent, 100.0 / 3);
    a = sample("a", ReportKind::Data, 100, 4);
    a.disposition = ReportDisposition::View;
    r = aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{0, 1}})});
    need(!r.effective.strict_percent && r.target_excluded_bytes == 0 && r.scoped_target_excluded_bytes == 0,
         "Inactive view added masked progress");
    a = sample("a", ReportKind::Data, 100, 0);
    r = aggregate_masked_report(std::vector{a}, std::vector{mask("a", {}, {}, {})});
    need(r.effective.zero_size_symbols == 1 && r.effective.fully_matched && !r.effective.strict_percent,
         "Exact zero-size logic changed");
}
void invalid()
{
    auto a = sample("a", ReportKind::Data, 50, 6);
    a.target_ranges = {{0, 2}, {4, 2}};
    for (const auto ranges :
         {std::vector<ReportRange>{{2, 1}}, std::vector<ReportRange>{{1, 4}}, std::vector<ReportRange>{{5, 2}},
          std::vector<ReportRange>{{0, 0}}, std::vector<ReportRange>{{UINT64_MAX, 2}}})
        refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{mask("a", ranges)}); });
    a = sample("a", ReportKind::Data, 50, 4);
    refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{mask("missing", {{0, 1}})}); });
    refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{0, 1}}), mask("a", {{1, 1}})}); });
    refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{0, 1}}, {}, {})}); });
    for (double score : {-1.0, 101.0, std::numeric_limits<double>::quiet_NaN()})
        refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{0, 1}}, {}, score)}); });
    auto m = mask("a", {{0, 1}});
    m.target_code_only_percent = 99;
    refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{m}); });
    m.target_code_only_percent.reset();
    refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{m}); });
    auto exact = sample("a", ReportKind::Data, 100, 4);
    refuses([&] { aggregate_masked_report(std::vector{exact}, std::vector{mask("a", {{0, 1}}, {}, 50)}); });
    exact.strict_percent = 0;
    refuses([&] { aggregate_masked_report(std::vector{exact}, std::vector{mask("a", {{0, 4}}, {}, {})}); });
    a.target_ranges.clear();
    refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{mask("a", {}, {}, {})}); });
    a = sample("a", ReportKind::Data, 50, 4);
    ReportLimits limits;
    limits.retained_bytes = 1;
    refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{0, 1}})}, limits); });
    limits = {};
    limits.ranges = 1;
    refuses([&] { aggregate_masked_report(std::vector{a}, std::vector{mask("a", {{0, 1}})}, limits); });
    need(aggregate_masked_report(std::vector{a}, {}, limits).effective.denominator == 4,
         "Empty mask path changed raw limits");
}
void lifetime()
{
    std::vector samples{sample("a", ReportKind::Data, 50, 4)};
    std::vector masks{mask("a", {{0, 1}})};
    NativeTaskControl control;
    bool cleared = false;
    control.progress = [&](const auto&) {
        if (!cleared) {
            samples.clear();
            masks.clear();
            cleared = true;
        }
    };
    auto result = aggregate_masked_report(samples, masks, {}, &control);
    need(cleared && result.effective.denominator == 3, "Callback changed sealed report inputs");
    std::stop_source stop;
    control = {};
    control.stop_token = stop.get_token();
    control.progress = [&](const auto&) { stop.request_stop(); };
    bool cancelled = false;
    try {
        aggregate_masked_report(std::vector{sample("a", ReportKind::Data, 50, 4)}, std::vector{mask("a", {{0, 1}})}, {},
                                &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Mid-report cancellation returned success");
}
void child_ranges()
{
    CompareOptions options;
    options.target_masks = {{105, 12}, {110, 2}, {200, 4}, {95, 10}};
    options.base_masks = {{403, 10}, {0, 9}};
    options.mask_settings_resolved = true;
    options.criteria.addend = false;
    options.row_limit = 0;
    options.instruction_limit = 33;
    const auto scoped = report_detail::slice_mask_options(options, {100, 20}, {400, 10});
    need(scoped.target_masks == std::vector<MaskSpan>{{5, 12}, {10, 2}, {0, 5}} &&
             scoped.base_masks == std::vector<MaskSpan>{{3, 7}},
         "Child masks borrowed the other side's layout or lost request order");
    need(scoped.mask_settings_resolved && !scoped.criteria.addend && scoped.row_limit == 0 &&
             scoped.instruction_limit == 33,
         "Child mask rebasing changed comparison policy");
    need(options.target_masks.size() == 4 && options.base_masks.size() == 2,
         "Child mask rebasing changed parent captures");
    const auto empty = report_detail::slice_mask_options(options, {0, 0}, {0, 0});
    need(empty.target_masks.empty() && empty.base_masks.empty(), "Empty child fabricated masked bytes");
    options = {};
    options.target_masks = {{4, 1}};
    const auto child = report_detail::slice_mask_options(options, {3, 4}, {10, 4});
    SymbolInput a, b;
    a.storage = b.storage = Storage::Data;
    a.extent_source = b.extent_source = ExtentSource::Mapping;
    a.bytes = {std::byte{10}, std::byte{11}, std::byte{12}, std::byte{13}};
    b.bytes = a.bytes;
    b.bytes[1] = std::byte{99};
    a.size = b.size = 4;
    const auto compared = compare(a, b, child);
    need(compared.strict_percent == 75 && compared.masked && compared.masked->strict_percent == 100,
         "Rebased data mask did not exclude the captured child byte");
    refuses([&] { report_detail::slice_mask_options(options, {UINT64_MAX, 2}, {0, 1}); });
    options.target_masks = {{0, 0}};
    refuses([&] { report_detail::slice_mask_options(options, {0, 1}, {0, 1}); });
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        report_detail::slice_mask_options({}, {0, 1}, {0, 1}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled child rebasing returned success");
}
void measured_projection()
{
    SymbolInput a, b;
    a.storage = b.storage = Storage::Data;
    a.extent_source = b.extent_source = ExtentSource::Mapping;
    a.address = 0x4000;
    a.bytes = {std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    b.bytes = a.bytes;
    b.bytes.push_back(std::byte{9});
    b.bytes.push_back(std::byte{9});
    a.size = 4;
    b.size = 6;
    CompareOptions options;
    options.base_masks = {{4, 2}};
    auto result = compare(a, b, options);
    auto scope = sample("data", ReportKind::Data, result.strict_percent, 4, "image", a.address);
    scope.base_bytes = 6;
    scope.target_strict_percent = scope.target_code_only_percent = 100;
    scope.base_only_space = "tail";
    scope.base_only_ranges = {{4, 2}};
    auto measured = report_detail::result_mask_sample(scope, a, result);
    need(measured.target_exclusions.empty() && measured.base_only_exclusions.size() == 1,
         "Base tail mask changed target geometry");
    close(*measured.target_strict_percent, 100);
    auto totals = aggregate_masked_report(std::vector{scope}, std::vector{measured});
    need(totals.raw.denominator == 6 && totals.effective.denominator == 4 && totals.base_only_excluded_bytes == 2,
         "Measured data tail was counted twice or retained");
    close(*totals.effective.strict_percent, 100);
    a.storage = b.storage = Storage::Code;
    a.bytes = {std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
    b.bytes = a.bytes;
    b.bytes.push_back(std::byte{0x90});
    a.size = 6;
    b.size = 7;
    options.base_masks = {{6, 1}};
    result = compare(a, b, options);
    scope = sample("code", ReportKind::Code, result.strict_percent, 6, "image", a.address);
    scope.base_bytes = 7;
    measured = report_detail::result_mask_sample(scope, a, result);
    need(measured.target_exclusions.empty() && measured.base_only_exclusions.empty() && result.strict_percent < 100,
         "Code-extra control has no independent density change");
    close(*measured.target_strict_percent, 100);
    totals = aggregate_masked_report(std::vector{scope}, std::vector{measured});
    need(totals.target_excluded_bytes == 0 && totals.effective.denominator == 6,
         "Extra code fabricated target exclusion");
    close(*totals.effective.strict_percent, 100);
}
void oracle()
{
    std::mt19937 random(0x6ba31);
    for (unsigned round = 0; round < 400; ++round) {
        std::vector<ReportSample> samples;
        std::vector<ReportMaskSample> masks;
        const auto count = 1 + random() % 6;
        for (unsigned n = 0; n < count; ++n) {
            auto s = sample(std::to_string(n), static_cast<ReportKind>(random() % 3), random() % 101, 1 + random() % 10,
                            "domain-" + std::to_string(random() % 2), random() % 20);
            s.state = ReportState::ValueDiff;
            s.analysis_complete = random() % 5 != 0;
            if (random() % 6 == 0)
                s.disposition = ReportDisposition::View;
            if (random() % 2) {
                const auto offset = random() % s.target_bytes;
                auto m = mask(s.id, {{s.target_ranges[0].start + offset, 1 + random() % (s.target_bytes - offset)}}, {},
                              random() % 101);
                masks.push_back(std::move(m));
            }
            samples.push_back(std::move(s));
        }
        const auto r = aggregate_masked_report(samples, masks);
        std::uint64_t code = 0, data = 0, padding = 0, conflict = 0, excluded = 0, scoped = 0;
        long double weight = 0;
        for (const auto& m : masks) {
            const auto& s = samples[static_cast<std::size_t>(std::stoul(m.id))];
            if (s.disposition == ReportDisposition::Included)
                scoped += m.target_exclusions[0].size;
        }
        for (unsigned domain = 0; domain < 2; ++domain)
            for (std::uint64_t at = 0; at < 32; ++at) {
                bool raw = false;
                std::array<bool, 3> kinds{};
                double lowest = 100;
                bool remaining = false;
                for (const auto& s : samples) {
                    if (s.disposition != ReportDisposition::Included ||
                        s.target_space != "domain-" + std::to_string(domain) || at < s.target_ranges[0].start ||
                        at >= s.target_ranges[0].start + s.target_ranges[0].size)
                        continue;
                    raw = true;
                    bool removed = false;
                    double density = *s.strict_percent;
                    for (const auto& m : masks)
                        if (m.id == s.id) {
                            const auto range = m.target_exclusions[0];
                            removed = at >= range.start && at < range.start + range.size;
                            density = *m.target_strict_percent;
                            break;
                        }
                    if (removed)
                        continue;
                    remaining = true;
                    kinds[static_cast<unsigned>(s.kind)] = true;
                    lowest = std::min(lowest, s.analysis_complete ? density : 0);
                }
                excluded += raw && !remaining;
                if (!remaining)
                    continue;
                const auto k = static_cast<unsigned>(kinds[0]) + kinds[1] + kinds[2];
                if (k > 1)
                    ++conflict;
                else if (kinds[2])
                    ++padding;
                else {
                    if (kinds[0])
                        ++code;
                    else
                        ++data;
                    weight += lowest / 100.0L;
                }
            }
        need(r.effective.code.target_bytes == code && r.effective.data.target_bytes == data &&
                 r.effective.padding_bytes == padding && r.effective.conflicting_bytes == conflict &&
                 r.target_excluded_bytes == excluded && r.scoped_target_excluded_bytes == scoped,
             "Independent masked-coverage oracle disagrees");
        const auto denominator = code + data + conflict;
        need(r.effective.denominator == denominator, "Oracle denominator mismatch");
        if (denominator)
            close(*r.effective.strict_percent, static_cast<double>(100 * weight / denominator));
        else
            need(!r.effective.strict_percent, "Empty oracle denominator claimed 100 percent");
        need(r.effective.states == r.raw.states && r.effective.buckets == r.raw.buckets,
             "Oracle logical states changed");
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"coverage_cases", coverage_cases},
        {"probable_tail_coverage", probable_tail_coverage},
        {"tails_and_conflicts", tails_and_conflicts},
        {"invalid", invalid},
        {"lifetime", lifetime},
        {"child_ranges", child_ranges},
        {"measured_projection", measured_projection},
        {"oracle", oracle},
    });
}
