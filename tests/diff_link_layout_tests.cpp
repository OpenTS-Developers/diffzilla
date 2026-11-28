#include "diffzilla/diff_link_layout.hpp"
#include <algorithm>
#include <iostream>
#include <random>
#include "test_case.hpp"
using namespace diffzilla;
using namespace diffzilla::diff;
namespace
{
void expect(bool value, const char* message)
{
    ::diffzilla::test::need(true, "Local check helper reached");
    if (!value)
        throw std::runtime_error(message);
}
template <class Error> void rejects(auto work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        work();
    } catch (const Error&) {
        return;
    }
    throw std::runtime_error("Expected layout refusal");
}
LinkedLayoutSample pair(std::uint32_t target, std::uint32_t base, std::uint64_t a = 8, std::uint64_t b = 8)
{
    return {{target, a, ExtentSource::Mapping}, {base, b, ExtentSource::FunctionAuxiliary}, true};
}
void geometry_and_order()
{
    std::vector samples{pair(100, 120), pair(200, 180, 12, 4), pair(300, 300)};
    auto report = compare_linked_layout(samples);
    expect(report.rows.size() == 3 && report.compared_order_rows == 3 && !report.inverted_rows,
           "Increasing starts reordered");
    expect(report.rows[0].rva_delta == 20 && report.rows[1].rva_delta == -20, "Signed RVA deltas");
    expect(report.rows[1].declared_size_delta == -8 && report.rows[1].size_equal == false, "Confirmed size change");
    expect(report.rows[2].rva_delta == 0 && report.rows[2].target_start_group == 2, "Zero delta/rank unavailable");
    samples[0].base.rva = 250;
    report = compare_linked_layout(samples);
    expect(report.inverted_rows == 2 && report.rows[0].order_inverted == true &&
               report.rows[1].order_inverted == true && report.rows[2].order_inverted == false,
           "Strict inversion participants");
    samples = {pair(100, 200), pair(100, 200), pair(300, 300)};
    report = compare_linked_layout(samples);
    expect(!report.inverted_rows && !report.ties_changed_rows && report.rows[1].base_start_group == 0,
           "Aliases merged or reordered");
    samples[1].base.rva = 250;
    report = compare_linked_layout(samples);
    expect(!report.inverted_rows && report.ties_changed_rows == 2, "Split original start group");
    samples = {pair(100, 200), pair(150, 200), pair(300, 300)};
    report = compare_linked_layout(samples);
    expect(!report.inverted_rows && report.ties_changed_rows == 2, "New physical fold");
    samples[1].paired = false;
    report = compare_linked_layout(samples);
    expect(report.compared_order_rows == 2 && !report.ties_changed_rows && !report.rows[1].rva_delta &&
               !report.rows[1].size_equal && !report.rows[1].order_inverted,
           "Unestablished correspondence became comparable");
    samples[1].paired = true;
    samples[1].base.rva.reset();
    samples[1].base.extent_source = ExtentSource::Inferred;
    report = compare_linked_layout(samples);
    expect(report.compared_order_rows == 2 && !report.rows[1].order_inverted &&
               report.rows[1].declared_size_delta == 0 && !report.rows[1].size_equal,
           "Missing address or inferred extent promoted");
    samples[1].base.extent_source = ExtentSource::CommonDeclaration;
    expect(!compare_linked_layout(samples).rows[1].size_equal, "Common declaration became final extent");
    samples = {pair(0, UINT32_MAX, 0, 1)};
    report = compare_linked_layout(samples);
    expect(report.rows[0].rva_delta == std::int64_t{UINT32_MAX}, "PE32 edge delta overflow");
    samples[0].base.size = 2;
    rejects<ValidationError>([&] { compare_linked_layout(samples); });
    samples[0].base.size.reset();
    samples[0].base.extent_source = static_cast<ExtentSource>(99);
    rejects<ValidationError>([&] { compare_linked_layout(samples); });
    expect(compare_linked_layout({}).rows.empty(), "Empty inventory refused");
}
void independent_order_oracle()
{
    std::mt19937 random(0x4c41594f);
    for (unsigned trial = 0; trial < 2000; ++trial) {
        std::vector<LinkedLayoutSample> samples;
        for (std::size_t n = 0, count = random() % 20; n < count; ++n) {
            auto sample = pair(random() % 8, random() % 8, 0, 0);
            if (random() % 7 == 0)
                sample.target.rva.reset();
            if (random() % 7 == 0)
                sample.base.rva.reset();
            sample.paired = random() % 5 != 0;
            samples.push_back(sample);
        }
        const auto report = compare_linked_layout(samples);
        const auto eligible = [&](std::size_t n) {
            return samples[n].paired && samples[n].target.rva.has_value() && samples[n].base.rva.has_value();
        };
        for (std::size_t n = 0; n < samples.size(); ++n) {
            if (!eligible(n)) {
                expect(!report.rows[n].order_inverted, "Unavailable order was guessed");
                continue;
            }
            bool inverted = false, ties = false;
            std::vector<std::uint32_t> a, b;
            for (std::size_t other = 0; other < samples.size(); ++other) {
                if (!eligible(other))
                    continue;
                const auto left = *samples[n].target.rva, right = *samples[n].base.rva;
                const auto oa = *samples[other].target.rva, ob = *samples[other].base.rva;
                inverted |= (left < oa && right > ob) || (left > oa && right < ob);
                ties |= (left == oa) != (right == ob);
                if (oa < left)
                    a.push_back(oa);
                if (ob < right)
                    b.push_back(ob);
            }
            std::ranges::sort(a);
            std::ranges::sort(b);
            a.erase(std::unique(a.begin(), a.end()), a.end());
            b.erase(std::unique(b.begin(), b.end()), b.end());
            expect(report.rows[n].order_inverted == inverted && report.rows[n].start_ties_changed == ties,
                   "Native order differs from pairwise oracle");
            expect(report.rows[n].target_start_group == a.size() && report.rows[n].base_start_group == b.size(),
                   "Dense start group differs from oracle");
        }
    }
}
void limits_ownership_and_cancellation()
{
    std::vector samples{pair(10, 20), pair(20, 10)};
    auto limits = LinkedLayoutLimits{};
    limits.samples = 1;
    rejects<ExportLimitError>([&] { compare_linked_layout(samples, limits); });
    limits = {};
    limits.retained_bytes = 2048;
    rejects<ExportLimitError>([&] { compare_linked_layout(samples, limits); });
    limits = {};
    limits.work = 1;
    rejects<ExportLimitError>([&] { compare_linked_layout(samples, limits); });
    limits.work = 0;
    rejects<ValidationError>([&] { compare_linked_layout(samples, limits); });
    NativeTaskControl control;
    bool replaced = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "linked-layout-owned") {
            samples.clear();
            control = {};
            replaced = true;
        }
    };
    const auto report = compare_linked_layout(samples, {}, &control);
    expect(replaced && report.rows.size() == 2 && report.inverted_rows == 2,
           "Caller replacement changed sealed observations");
    samples = {pair(10, 20)};
    for (const auto phase : {"linked-layout-owned", "linked-layout-ready"}) {
        std::stop_source stop;
        control = {};
        control.stop_token = stop.get_token();
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == phase) {
                control = {};
                stop.request_stop();
            }
        };
        rejects<TaskCancelled>([&] { compare_linked_layout(samples, {}, &control); });
    }
    std::vector<LinkedLayoutSample> large;
    for (std::uint32_t n = 0; n < 100000; ++n)
        large.push_back(pair(16 * n, 16 * (100000 - n)));
    const auto reverse = compare_linked_layout(large);
    expect(reverse.compared_order_rows == 100000 && reverse.inverted_rows == 100000, "Large bounded reverse order");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"geometry_and_order", geometry_and_order},
        {"independent_order_oracle", independent_order_oracle},
        {"limits_ownership_and_cancellation", limits_ownership_and_cancellation},
    });
}
