#include "diff_image_coverage.hpp"
#include "diffzilla/seed.hpp"
#include "native_coverage.hpp"
#include "pe_resources_fixture.hpp"
#include <iostream>
#include <chrono>
#include <numeric>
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

void native_fill()
{
    using namespace std::literals;
    using namespace diffzilla::testing;
    const auto classify = [](std::string_view forms, std::uint32_t end = 0x1180) {
        auto bytes = SyntheticPe{}.build();
        const auto start = end - forms.size();
        put_text(bytes, 0x200 + start - 0x1000, forms);
        const auto image = parse_pe(std::move(bytes));
        return classify_native_fill(image, image.sections().front(), start, end);
    };
    constexpr auto lea = "\x8d\xa4\x24\x00\x00\x00\x00"sv;
    for (const auto tail : {"\x8b\xff"sv, "\x90"sv, "\x8d\x49\x00"sv})
        need(classify(std::string(lea) + std::string(tail)) == NativeFill::CodeAlignment, "Mixed MASM ALIGN forms");
    need(classify(std::string(lea) + std::string(lea) + std::string(lea) + "\x8b\xff") == NativeFill::CodeAlignment,
         "23-byte MASM ALIGN run");
    need(classify("\x90\x8b\xc0\x8d\x64\x24\x00\x8d\x9b\x00\x00\x00\x00"sv) == NativeFill::CodeAlignment,
         "Remaining code alignment forms");
    for (const auto length : {18, 58, 63})
        need(classify(std::string(length, '\xcc'), 0x1140) == NativeFill::Trap, "Long trap run before 64-byte alignment");
    need(classify(std::string(64, '\xcc'), 0x1140) == NativeFill::None, "Gap equals its alignment");
    need(classify("\x00\x00\x00"sv, 0x1104) == NativeFill::Zero &&
         classify("\x00\x00\x00\x00"sv, 0x1104) == NativeFill::None, "Zero run alignment bound");
    for (const auto invalid : {"\x90\xcc"sv, "\xcc\x00"sv, "\x90\x00"sv, "\x8d\x49"sv,
                              "\x8d\x49\x00\x28\x11\x40\x00\x90"sv})
        need(classify(invalid) == NativeFill::None, "Mixed kinds, truncated form or table after alignment");

    const auto watcom = [](std::string_view forms) {
        auto original = SyntheticPe{}.build();
        put_text(original, 0x200 + 0x180 - forms.size(), forms);
        const auto image = parse_pe(std::move(original));
        const auto start = static_cast<std::uint32_t>(0x1180 - forms.size());
        return std::pair{classify_native_fill(image, image.sections().front(), start, 0x1180, "watcom10.6"),
                         image_alignment_fill(image, start, 0x1180, "watcom10.6")};
    };
    need(watcom("\x8d\x40\x00\x00\x00\x00\x00"sv) == std::pair{NativeFill::CodeAlignment, true}, "Watcom fill and the linker's zeros");
    need(watcom("\x8d\x40\x00\x00\x00\x00\x00\x00"sv) == std::pair{NativeFill::None, false}, "Zeros of the linker start at a multiple of 4");
    need(watcom("\x8d\x54\x22\x00\x8b\xd2"sv) == std::pair{NativeFill::CodeAlignment, true}, "Watcom library fill");

    auto bytes = SyntheticPe{}.build();
    put_section(bytes, 2, ".data", 0x3000, 0x240, 0x800, 0x200, 0xc0000040);
    put_text(bytes, 0x801, "\x90\x90\x90"sv);
    put_text(bytes, 0x805, "\xcc\xcc\xcc"sv);
    const auto image = parse_pe(std::move(bytes));
    need(classify_native_fill(image, image.sections()[2], 0x3001, 0x3004) == NativeFill::None &&
             classify_native_fill(image, image.sections()[2], 0x3005, 0x3008) == NativeFill::None,
         "Code and trap fill outside a code section");
    need(classify_native_fill(image, image.sections()[2], 0x3201, 0x3204) == NativeFill::None,
         "Zero run in the uninitialised tail of data");
}

void native_partition()
{
    using namespace std::literals;
    using namespace diffzilla::testing;
    auto bytes = SyntheticPe{}.build();
    put_section(bytes, 0, ".text", 0x1000, 0x100, 0x200, 0x200, 0x60000020);
    put_section(bytes, 2, ".bss\0"sv, 0x3000, 0x40, 0, 0, 0xc0000080);
    put_text(bytes, 0x200, "\x90\x90\x90\x90\xc3\x90\x90\x90\x90\x90\x90\x90\x8b\xff\x8b\xc0"sv);
    put_text(bytes, 0x221, "\x8d\x49\x00\x28\x11\x40\x00"sv);
    const auto image = parse_pe(std::move(bytes));
    auto project = create_project(image, "Coverage", "coverage.exe");
    project.modules = {{"a", "A", "a.obj"}, {"b", "B", "b.obj"}};
    project.contributions = {{"first", "a", project.sections[0].id, {0x1004}, 0x10, SectionKind::Code},
                             {"second", "b", project.sections[0].id, {0x1020}, 0xe0, SectionKind::Code},
                             {"bss", "a", project.sections[2].id, {0x3003}, 6, SectionKind::Bss}};
    const auto add = [&](const char* id, const char* owner, Rva rva, std::optional<std::uint64_t> size,
                         SymbolKind kind = SymbolKind::Function) {
        project.symbols.push_back({id, id, {}, owner, rva, SymbolBinding::External, kind, size});
    };
    add("entry", "first", {0x1004}, {});
    add("same", "first", {0x1010}, 4);
    add("alias", "first", {0x1010}, 4);
    add("table-user", "second", {0x1020}, 1);
    add("following", "second", {0x1030}, 0xcd);
    add("bss-first", "bss", {0x3003}, 1, SymbolKind::Data);
    add("bss-last", "bss", {0x3008}, 1, SymbolKind::Data);

    const auto report = native_coverage(project, image);
    need(report.size() == 3 && report[0].size == 0x100 && report[2].size == 0x40, "PE virtual section bounds");
    const auto count = [&](std::size_t index, NativeCoverageClass kind) {
        return report[index].bytes[static_cast<std::size_t>(kind)];
    };
    for (const auto& section : report) {
        auto total = std::accumulate(section.bytes.begin(), section.bytes.end(), std::uint64_t{0});
        for (const auto& fill : section.fill)
            total += std::accumulate(fill.begin(), fill.end(), std::uint64_t{0});
        need(total == section.size, "Coverage partition sums to virtual size");
    }
    need(count(0, NativeCoverageClass::Symbol) == 211 && count(0, NativeCoverageClass::Unmapped) == 19 &&
         report[0].fill[0][0] == 11 && report[0].fill[1][1] == 12 && report[0].fill[1][2] == 3,
         "Distinct aliases, unsized function, module placement and section tail");
    const auto& gaps = report[0].gaps;
    need(gaps.size() == 2 && gaps[0].start == 0x1000 && gaps[0].end == 0x1004 &&
         !gaps[0].contribution && !gaps[0].before && gaps[0].after->id == "entry", "Section start gap context");
    need(gaps[1].start == 0x1021 && gaps[1].end == 0x1030 && gaps[1].contribution->id == "second" &&
         gaps[1].before->id == "table-user" && gaps[1].after->id == "following", "Jump table has both neighbours");
    need(count(1, NativeCoverageClass::Import) == 60 + 20 + 24 + 15 + 14 + 13 + 12,
         "PE import records count once without project symbols");
    need(count(2, NativeCoverageClass::Unmapped) == 0x3e && report[2].fill[2] == decltype(report[2].fill)::value_type{},
         "Zero gap in BSS is unexplained");
    need(native_coverage(project, image, ".bss").size() == 1, "Filter by PE section");
}

void native_resource_aliases()
{
    using namespace diffzilla::testing;
    auto bytes = pe_resources_fixture();
    const auto root = synthetic_at(0x2200);
    put32(bytes, root + 0xd0, 0x2380); // Shares the first payload's four bytes.
    put32(bytes, root + 0xe0, 0x2382); // Extends the same span by four bytes.
    const auto image = parse_pe(std::move(bytes));
    const auto project = create_project(image, "Coverage", "coverage.exe");
    const auto report = native_coverage(project, image);
    const auto resource = static_cast<std::size_t>(NativeCoverageClass::Resource);
    need(report[1].bytes[resource] == 6 * 16 + 8 * 8 + 3 * 16 + 8 + 8,
         "Resource headers, entries, name storage and overlapping payload union");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"cases", cases},
        {"oracle", oracle},
        {"scale", scale},
        {"native_fill", native_fill},
        {"native_partition", native_partition},
        {"native_resource_aliases", native_resource_aliases},
    });
}
