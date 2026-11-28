#include "diff_image_coverage.hpp"
#include <iostream>
#include <chrono>
#include <random>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
std::uint64_t bytes(const d::ImageCoveragePartition& p, d::ImageCoverageState s)
{
    return p.bytes[static_cast<std::size_t>(s)];
}
template <class F> void refuses(F f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool no = false;
    try {
        f();
    } catch (const ValidationError&) {
        no = true;
    }
    need(no, "Expected coverage refusal");
}
d::ImageCoverageState at(const d::ImageCoveragePartition& p, std::uint64_t address)
{
    for (const auto& r : p.ranges)
        if (address >= r.range.start && address - r.range.start < r.range.size)
            return r.state;
    throw std::runtime_error("Missing coverage coordinate");
}
void cases()
{
    using S = d::ImageCoverageState;
    std::vector<d::ReportRange> sections{{0, 12}}, mapped{{0, 8}};
    std::vector<d::ImageCoverageSample> samples{{{0, 8}, false, true, {{2, 2}}}};
    auto r = d::image_coverage(sections, mapped, samples);
    need(bytes(r.unmasked, S::Differing) == 8 && bytes(r.effective, S::Matching) == 6 &&
             bytes(r.effective, S::Excluded) == 2 && bytes(r.effective, S::Unmapped) == 4,
         "Wrong single-scope partition");
    samples.push_back({{0, 8}, false, false, {}});
    r = d::image_coverage(sections, mapped, samples);
    need(bytes(r.effective, S::Excluded) == 0 && bytes(r.effective, S::Differing) == 8,
         "Masked copy concealed unmasked required evidence");
    samples = {{{0, 8}, false, true, {{0, 4}}}, {{0, 8}, false, false, {{4, 4}}}};
    r = d::image_coverage(sections, mapped, samples);
    need(bytes(r.effective, S::Excluded) == 0 && bytes(r.effective, S::Differing) == 4 &&
             bytes(r.effective, S::Matching) == 4,
         "Complementary masks were unioned across required copies");
    samples[1].exclusions = {{2, 6}};
    r = d::image_coverage(sections, mapped, samples);
    need(bytes(r.effective, S::Excluded) == 2 && at(r.effective, 2) == S::Excluded &&
             at(r.effective, 0) == S::Differing,
         "Excluded coverage is not the intersection of required scope exclusions");
    samples = {{{0, 8}, false, false, {{0, 8}}}};
    r = d::image_coverage(sections, mapped, samples);
    need(bytes(r.effective, S::Excluded) == 8 && bytes(r.effective, S::Matching) == 0,
         "All-excluded scope invented matching bytes");
    samples = {{{0, 4}, true, true, {}}, {{4, 4}, false, false, {}}};
    r = d::image_coverage(sections, mapped, samples);
    need(bytes(r.effective, S::Matching) == 4 && bytes(r.effective, S::Differing) == 4,
         "Unclassified tail was promoted to matching");
    samples = {{{0, 8}, false, true, {{2, 3}, {3, 2}, {2, 3}}}};
    r = d::image_coverage(std::vector<d::ReportRange>{{0, 8}, {4, 8}}, mapped, samples);
    need(bytes(r.effective, S::Excluded) == 3 && bytes(r.effective, S::Unmapped) == 4,
         "Duplicate sections or exclusions inflated physical bytes");
    const auto full = d::image_coverage(std::vector<d::ReportRange>{{0, std::uint64_t{1} << 32}}, {}, {});
    need(bytes(full.unmasked, S::Unmapped) == (std::uint64_t{1} << 32), "32-bit endpoint overflow");
    refuses([&] { (void)d::image_coverage(std::vector<d::ReportRange>{{UINT32_MAX, 2}}, {}, {}); });
    samples[0].exclusions = {{8, 1}};
    refuses([&] { (void)d::image_coverage(sections, mapped, samples); });
    samples[0].exclusions = {{0, 0}};
    refuses([&] { (void)d::image_coverage(sections, mapped, samples); });
    samples[0].exclusions.clear();
    d::ImageCoverageLimits limits;
    limits.retained_bytes = 1;
    refuses([&] { (void)d::image_coverage(sections, mapped, samples, limits); });
    limits = {};
    limits.ranges = 2;
    refuses([&] { (void)d::image_coverage(sections, mapped, samples, limits); });
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        sections.clear();
        mapped.clear();
        samples.clear();
    };
    r = d::image_coverage(sections, mapped, samples, {}, &control);
    need(sections.empty() && mapped.empty() && samples.empty() && bytes(r.unmasked, S::Differing) == 8,
         "Progress callback replaced borrowed coverage geometry");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::image_coverage({}, {}, {}, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Coverage ignored cancellation");
}
void oracle()
{
    using S = d::ImageCoverageState;
    std::mt19937 random(0x381bad);
    for (unsigned test = 0; test < 500; ++test) {
        std::vector<d::ReportRange> sections, mapped;
        std::vector<d::ImageCoverageSample> samples;
        const auto range = [&] {
            const std::uint64_t start = random() % 32;
            return d::ReportRange{start, 1 + random() % (32 - start)};
        };
        for (unsigned i = 0; i < 3; ++i)
            sections.push_back(range());
        for (unsigned i = 0; i < 4; ++i)
            mapped.push_back(range());
        for (unsigned i = 0; i < 8; ++i) {
            d::ImageCoverageSample sample;
            sample.range = range();
            sample.unmasked_matching = (random() % 2) != 0;
            sample.effective_matching = sample.unmasked_matching || random() % 2;
            for (unsigned n = 0; n < 3; ++n) {
                const auto start = sample.range.start + random() % sample.range.size;
                sample.exclusions.push_back({start, 1 + random() % (sample.range.start + sample.range.size - start)});
            }
            samples.push_back(sample);
        }
        const auto result = d::image_coverage(sections, mapped, samples);
        const auto covers = [](const d::ReportRange& r, unsigned p) { return p >= r.start && p - r.start < r.size; };
        std::array<std::uint64_t, 6> raw_counts{}, effective_counts{};
        for (unsigned p = 0; p < 32; ++p) {
            bool inside = false, owned = false, raw_match = false, raw_diff = false, match = false, diff = false,
                 excluded = false;
            for (const auto& r : sections)
                inside |= covers(r, p);
            if (!inside)
                continue;
            for (const auto& r : mapped)
                owned |= covers(r, p);
            for (const auto& s : samples)
                if (covers(s.range, p)) {
                    raw_match |= s.unmasked_matching;
                    raw_diff |= !s.unmasked_matching;
                    bool mask = false;
                    for (const auto& r : s.exclusions)
                        mask |= covers(r, p);
                    if (mask)
                        excluded = true;
                    else {
                        match |= s.effective_matching;
                        diff |= !s.effective_matching;
                    }
                }
            const auto raw = raw_diff ? S::Differing : raw_match ? S::Matching : owned ? S::Mapped : S::Unmapped;
            const auto effective = diff       ? S::Differing
                                   : match    ? S::Matching
                                   : excluded ? S::Excluded
                                   : owned    ? S::Mapped
                                              : S::Unmapped;
            need(at(result.unmasked, p) == raw && at(result.effective, p) == effective,
                 "Sweep disagrees with independent per-byte oracle");
            ++raw_counts[static_cast<std::size_t>(raw)];
            ++effective_counts[static_cast<std::size_t>(effective)];
        }
        need(result.unmasked.bytes == raw_counts && result.effective.bytes == effective_counts,
             "Physical totals disagreed with oracle");
    }
}
void scale()
{
    using S = d::ImageCoverageState;
    constexpr std::size_t count = 100000;
    std::vector<d::ImageCoverageSample> samples;
    samples.reserve(count);
    for (std::size_t n = 0; n < count; ++n)
        samples.push_back({{16 * n, 16}, false, true, {{16 * n + 1, 1}}});
    const auto start = std::chrono::steady_clock::now();
    const auto result = d::image_coverage(std::vector<d::ReportRange>{{0, 16 * count + 32}}, {}, samples);
    need(bytes(result.unmasked, S::Differing) == 16 * count && bytes(result.effective, S::Matching) == 15 * count &&
             bytes(result.effective, S::Excluded) == count && bytes(result.effective, S::Unmapped) == 32 &&
             result.unmasked.ranges.size() == 2,
         "Large sparse coverage lost physical ranges or duplicated exclusions");
    std::cout << "coverage 100000 scopes: "
              << std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count()
              << " ms\n";
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"cases", cases},
        {"oracle", oracle},
        {"scale", scale},
    });
}
