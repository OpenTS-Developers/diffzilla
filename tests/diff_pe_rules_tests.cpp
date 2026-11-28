#include "diffzilla/diff_linked.hpp"
#include "diff_pe_rules_fixture.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <set>
#include "test_case.hpp"
#ifdef _MSC_VER
#include <crtdbg.h>
#endif
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace t = diffzilla::testing;
using R = DiffMaskRule;
using S = d::PeRuleState;
using ::diffzilla::test::need;
d::LinkedOptions selected(std::initializer_list<R> rules)
{
    d::LinkedOptions out;
    for (auto rule : rules)
        out.rules.enabled[static_cast<std::size_t>(rule)] = true;
    return out;
}
const d::PeRuleFinding& finding(const d::LinkedImageReport& report, R rule)
{
    return report.target_masks.rules[static_cast<std::size_t>(rule)];
}
template <class Work> void refuses(Work work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused = false;
    try {
        work();
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Invalid rule request was accepted");
}
void cases()
{
    const auto bytes = t::pe_rules_fixture();
    const auto image = parse_pe(bytes);
    auto options =
        selected({R::CoffTimestamp, R::Checksum, R::ResourceTimestamps, R::DebugTimestamps, R::DebugData,
                  R::CoffSymbols, R::RichHeader, R::HeaderSlack, R::SectionPadding, R::Overlay, R::Certificates});
    const auto report = d::compare_linked_images(image, image, options);
    const std::array<std::uint64_t, diff_mask_rule_count> counts{4, 4, 12, 8, 104, 48, 32, 16, 464, 96, 32};
    std::set<std::uint64_t> physical;
    for (std::size_t i = 0; i < counts.size(); ++i) {
        const auto& f = report.target_masks.rules[i];
        if (f.state != S::Applied || f.detected_bytes != counts[i])
            throw std::runtime_error(std::string(diff_mask_rule_name(static_cast<R>(i))) + ": " +
                                     std::string(d::pe_rule_state_name(f.state)) + "; " + f.diagnostic);
        need(f.applied_bytes == counts[i], "Rule byte count differs");
        for (const auto& range : f.file_spans)
            for (std::uint64_t n = range.offset; n < range.offset + range.size; ++n)
                physical.insert(n);
    }
    need(report.target_masks.masked_bytes == physical.size() && report.masked_file.excluded_bytes == physical.size(),
         "Overlapping categories counted twice");
    need(report.raw_file.equal_bytes == bytes.size() && report.raw_image.identical == true,
         "Masking changed raw facts");
    need(finding(report, R::ResourceTimestamps).records == 3 && finding(report, R::Certificates).records == 2,
         "Nested metadata records were not traversed");
    auto changed = bytes;
    changed[t::SyntheticPe::pe + 8] ^= std::byte{1};
    auto base = parse_pe(changed);
    options = selected({R::CoffTimestamp});
    auto result = d::compare_linked_images(image, base, options);
    need(result.raw_file.identical == false && result.raw_image.identical == false && result.header_differences == 1 &&
             result.masked_file.identical == true,
         "Timestamp rule hid raw result or failed to mask");
    DiffMask mask;
    mask.id = "stamp";
    mask.note = "Synthetic overlap";
    mask.image_sha256 = image.sha256();
    mask.location = DiffMaskLocation::File;
    mask.offset = t::SyntheticPe::pe + 8;
    mask.size = 4;
    options.masks = {mask};
    result = d::compare_linked_images(image, base, options);
    need(result.target_masks.masked_bytes == 4 && result.target_masks.bytes_by_kind[4] == 4,
         "Listed mask/rule union changed per-kind accounting");
    options.masks_enabled = false;
    result = d::compare_linked_images(image, base, options);
    need(result.masked_file.identical == false && finding(result, R::CoffTimestamp).state == S::Disabled,
         "Global mask override did not disable rules");
    options = selected({R::ResourceTimestamps});
    options.mask_policy.confirmation_bytes = 4;
    result = d::compare_linked_images(image, image, options);
    need(finding(result, R::ResourceTimestamps).state == S::ConfirmationRequired && !result.target_masks.masked_bytes &&
             finding(result, R::ResourceTimestamps).detected_bytes == 12,
         "Large rule applied without acknowledgment");
    options.rules.confirmed_large[2] = true;
    need(d::compare_linked_images(image, image, options).target_masks.masked_bytes == 12,
         "Large acknowledgment was ignored");
    options.rules.enabled[2] = false;
    refuses([&] { (void)d::compare_linked_images(image, image, options); });
    const auto malformed = [&](std::vector<std::byte> b, R rule, S state) {
        const auto bad = parse_pe(b);
        const auto value = d::compare_linked_images(bad, image, selected({rule}));
        const auto& f = finding(value, rule);
        if (f.state != state || f.applied_bytes || !f.file_spans.empty() || f.diagnostic.empty())
            throw std::runtime_error(std::string(diff_mask_rule_name(rule)) + ": expected " +
                                     std::string(d::pe_rule_state_name(state)) + "; got " +
                                     std::string(d::pe_rule_state_name(f.state)) + "; " + f.diagnostic);
    };
    auto b = bytes;
    t::put32(b, 0x514, 0x80000000);
    malformed(b, R::ResourceTimestamps, S::Malformed);
    b = bytes;
    t::put32(b, 0x51c, 0x800000f8);
    malformed(b, R::ResourceTimestamps, S::Malformed);
    b = bytes;
    t::put32(b, 0x514, 0x8000001c);
    malformed(b, R::ResourceTimestamps, S::Conflict);
    b = bytes;
    t::put32(b, 0x580, 0x2184);
    malformed(b, R::ResourceTimestamps, S::Conflict);
    b = bytes;
    t::put32(b, 0x580, 0x3f00);
    malformed(b, R::ResourceTimestamps, S::MissingBacking);
    b = bytes;
    t::put32(b, 0x510, 0x80000070);
    malformed(b, R::ResourceTimestamps, S::Malformed);
    b = bytes;
    t::put32(b, t::SyntheticPe::directories, 0x2100);
    t::put32(b, t::SyntheticPe::directories + 4, 16);
    malformed(b, R::ResourceTimestamps, S::Conflict);
    b = bytes;
    t::put32(b, t::SyntheticPe::directories + 6 * 8, 0x2100);
    t::put32(b, t::SyntheticPe::directories + 6 * 8 + 4, 28);
    malformed(b, R::DebugTimestamps, S::Conflict);
    b = bytes;
    t::put32(b, 0x51c, 0x80000020);
    result = d::compare_linked_images(parse_pe(b), image, selected({R::ResourceTimestamps}));
    need(finding(result, R::ResourceTimestamps).applied_bytes == 8,
         "Shared resource child counted twice or treated as cycle");
    b = bytes;
    t::put16(b, 0x50c, 1);
    t::put16(b, 0x50e, 1);
    t::put32(b, 0x510, 0x80000070);
    t::put16(b, 0x570, 2);
    t::put16(b, 0x572, 'A');
    t::put16(b, 0x574, 'B');
    need(finding(d::compare_linked_images(parse_pe(b), image, selected({R::ResourceTimestamps})), R::ResourceTimestamps)
                 .state == S::Applied,
         "Bounded UTF-16 resource name refused");
    b = bytes;
    t::put32(b, 0x69c + 24, 0x701);
    malformed(b, R::DebugData, S::Conflict);
    b = bytes;
    t::put32(b, 0x69c + 24, 0xa60);
    t::put32(b, 0x69c + 20, 0);
    malformed(b, R::DebugData, S::MissingBacking);
    b = bytes;
    t::put32(b, t::SyntheticPe::directories + 6 * 8 + 4, 55);
    malformed(b, R::DebugTimestamps, S::Malformed);
    b = bytes;
    t::put32(b, 0x69c + 20, 0x1000);
    t::put32(b, 0x69c + 24, 0x200);
    malformed(b, R::DebugData, S::Conflict);
    b = bytes;
    b[0x700] ^= std::byte{1};
    b[0x684] ^= std::byte{1};
    result = d::compare_linked_images(image, parse_pe(b), selected({R::DebugData}));
    need(result.masked_file.identical == false && result.masked_file.different_bytes == 1,
         "Debug-data rule silently enabled timestamp masking");
    need(d::compare_linked_images(image, parse_pe(b), selected({R::DebugData, R::DebugTimestamps}))
                 .masked_file.identical == true,
         "Independent debug criteria failed");
    b = bytes;
    t::put32(b, 0xa58, 0);
    malformed(b, R::Certificates, S::Malformed);
    b = bytes;
    t::put32(b, t::SyntheticPe::directories + 4 * 8, 0xa49);
    malformed(b, R::Certificates, S::Malformed);
    b = bytes;
    t::put32(b, t::SyntheticPe::directories + 4 * 8, 0x800);
    malformed(b, R::Certificates, S::Conflict);
    b = bytes;
    b[0xa20 + 17] = std::byte{2};
    malformed(b, R::CoffSymbols, S::Malformed);
    b = bytes;
    t::put32(b, 0xa44, 3);
    malformed(b, R::CoffSymbols, S::MissingBacking);
    b = bytes;
    t::put32(b, 0x40, 0);
    malformed(b, R::RichHeader, S::Malformed);
    b = bytes;
    std::copy_n(bytes.begin() + 0x40, 32, b.begin() + 0x60);
    malformed(b, R::RichHeader, S::Conflict);
    b = bytes;
    t::put32(b, 0x58, 0);
    need(finding(d::compare_linked_images(parse_pe(b), image, selected({R::RichHeader})), R::RichHeader).state ==
             S::NotPresent,
         "Bare DanS/XOR prefix was treated as a Rich header");
    b = bytes;
    t::put32(b, t::SyntheticPe::directories + 2 * 8, 0x1f0);
    t::put32(b, t::SyntheticPe::directories + 2 * 8 + 4, 16);
    malformed(b, R::HeaderSlack, S::Conflict);
    b = bytes;
    t::put32(b, t::SyntheticPe::directories + 2 * 8, 0x1030);
    t::put32(b, t::SyntheticPe::directories + 2 * 8 + 4, 16);
    std::fill_n(b.begin() + 0x230, 16, std::byte{0});
    malformed(b, R::SectionPadding, S::Conflict);
    b = bytes;
    t::put32(b, 0x580, 0x1050);
    malformed(b, R::SectionPadding, S::Conflict);
    b = bytes;
    t::put32(b, 0x69c + 20, 0x1060);
    t::put32(b, 0x69c + 24, 0x260);
    malformed(b, R::SectionPadding, S::Conflict);
    b = bytes;
    const auto header = std::vector<std::byte>(b.begin() + 0x80, b.begin() + 0x1f0);
    std::copy(header.begin(), header.end(), b.begin() + 0x40);
    t::put32(b, 0x3c, 0x40);
    t::put32(b, 0x40 + 24 + 96 + 6 * 8, 0x1c0);
    t::put32(b, 0x40 + 24 + 96 + 6 * 8 + 4, 28);
    std::copy_n(bytes.begin() + 0x680, 28, b.begin() + 0x1c0);
    need(finding(d::compare_linked_images(parse_pe(b), image, selected({R::DebugData})), R::DebugData).state ==
             S::Applied,
         "Valid debug metadata in header slack was refused");
    malformed(b, R::HeaderSlack, S::Conflict);
    b = bytes;
    t::put32(b, t::SyntheticPe::section_table + 8, 0);
    need(
        finding(d::compare_linked_images(parse_pe(b), image, selected({R::SectionPadding})), R::SectionPadding).state ==
            S::NotPresent,
        "Zero VirtualSize was used as an established boundary");
    b = bytes;
    t::put32(b, t::SyntheticPe::section_table + 16, 0);
    need(finding(d::compare_linked_images(parse_pe(b), image, selected({R::HeaderSlack})), R::HeaderSlack)
                 .applied_bytes == 0x210,
         "Header slack stopped before the first backed section");
    b = bytes;
    t::put32(b, t::SyntheticPe::directories + 8 * 8, 0x3100);
    need(finding(d::compare_linked_images(parse_pe(b), image, selected({R::HeaderSlack})), R::HeaderSlack).state ==
             S::Applied,
         "Global-pointer directory's specified zero size was rejected");
    options = selected({R::ResourceTimestamps});
    options.limits.mask_work = 1;
    refuses([&] { (void)d::compare_linked_images(image, image, options); });
    options = selected({R::ResourceTimestamps});
    options.limits.metadata_bytes = 1024 * 1024;
    refuses([&] { (void)d::compare_linked_images(image, image, options); });
    auto mutable_image = image;
    options = selected({R::ResourceTimestamps});
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "linked-inputs-sealed") {
            mutable_image = base;
            options = {};
        }
    };
    need(finding(d::compare_linked_images(mutable_image, image, options, &control), R::ResourceTimestamps)
                 .applied_bytes == 12,
         "Progress callback altered captured rule inputs");
    std::stop_source stop;
    stop.request_stop();
    control = {stop.get_token()};
    bool cancelled = false;
    try {
        (void)d::compare_linked_images(image, image, selected({R::RichHeader}), &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "PE rule cancellation ignored");
    // Seeded corruption remains data; never execute a generated image.
    std::uint32_t seed = 0x98712345;
    for (unsigned i = 0; i < 500; ++i) {
        b = bytes;
        seed = seed * 1664525u + 1013904223u;
        const auto offset = std::array<std::size_t, 5>{0x500, 0x680, 0xa20, 0xa48, 0x40}[i % 5] + (seed % 24);
        b[offset] ^= static_cast<std::byte>(seed >> 24);
        try {
            (void)d::compare_linked_images(
                parse_pe(b), image,
                selected({R::ResourceTimestamps, R::DebugData, R::CoffSymbols, R::Certificates, R::RichHeader}));
        } catch (const ValidationError&) {
        }
    }
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit") {
            const std::filesystem::path root = argv[2];
            need(std::filesystem::create_directory(root), "Fixture destination exists");
            auto bytes = testing::pe_rules_fixture();
            for (const auto* name : {"original.exe", "linked.exe"}) {
                std::ofstream out(root / name, std::ios::binary);
                out.exceptions(std::ios::badbit | std::ios::failbit);
                out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
                bytes[testing::SyntheticPe::pe + 8] ^= std::byte{1};
                bytes[0x700] ^= std::byte{1};
                bytes[0x684] ^= std::byte{1};
            }
            return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"cases", cases},
    });
}
