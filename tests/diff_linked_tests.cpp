#include "diffzilla/diff_linked.hpp"
#include "diff_fixture.hpp"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
template <class Work> void refused(Work work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool bad = false;
    try {
        work();
    } catch (const ValidationError&) {
        bad = true;
    }
    need(bad, "Invalid or over-budget linked comparison was accepted");
}
void write(const fs::path& path, std::span<const std::byte> bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
DiffMask mask(const PeImage& image, std::uint64_t offset, std::uint64_t size = 4)
{
    DiffMask value;
    value.id = "review";
    value.note = "Reviewed synthetic difference";
    value.image_sha256 = image.sha256();
    value.location = DiffMaskLocation::File;
    value.offset = offset;
    value.size = size;
    value.kind = DiffMaskKind::Timestamp;
    return value;
}
const d::LinkedHeaderDifference* field(const d::LinkedImageReport& report, std::string_view name)
{
    const auto at = std::ranges::find(report.headers, name, &d::LinkedHeaderDifference::field);
    return at == report.headers.end() ? nullptr : &*at;
}
const d::LinkedSectionLayout& section(const d::LinkedImageReport& report, DiffMaskSide side, std::size_t index)
{
    const auto row = std::ranges::find_if(
        report.section_layout, [&](const auto& value) { return value.side == side && value.section_index == index; });
    if (row == report.section_layout.end())
        throw std::runtime_error("Missing section-layout observation");
    return *row;
}
const d::LinkedHeaderDifference* record(const d::LinkedImageReport& report, std::string_view name)
{
    const auto at = std::ranges::find(report.records, name, &d::LinkedHeaderDifference::field);
    return at == report.records.end() ? nullptr : &*at;
}
// Rich, debug/CodeView and base-relocation records in otherwise unused bytes.
std::vector<std::byte> structured_pe()
{
    using testing::put16;
    using testing::put32;
    using P = testing::SyntheticPe;
    auto bytes = P{}.build();
    constexpr std::uint32_t key = 0x1234abcd;
    put32(bytes, 0x40, 0x536e6144 ^ key); // DanS
    for (std::size_t n = 1; n < 4; ++n)
        put32(bytes, 0x40 + n * 4, key);
    put32(bytes, 0x50, ((0x0093u << 16) | 8168) ^ key);
    put32(bytes, 0x54, 7 ^ key);
    put32(bytes, 0x58, ((0x0095u << 16) | 8447) ^ key);
    put32(bytes, 0x5c, 2 ^ key);
    put32(bytes, 0x60, 0x68636952); // Rich
    put32(bytes, 0x64, key);
    put32(bytes, P::directories + 6 * 8, 0x2100);
    put32(bytes, P::directories + 6 * 8 + 4, 28);
    const auto debug = P::at(0x2100);
    put32(bytes, debug + 4, 0x40000000);
    put32(bytes, debug + 12, 2);
    put32(bytes, debug + 16, 0x30);
    put32(bytes, debug + 20, 0x2200);
    put32(bytes, debug + 24, static_cast<std::uint32_t>(P::at(0x2200)));
    const auto view = P::at(0x2200);
    put32(bytes, view, 0x53445352); // RSDS
    put32(bytes, view + 4, 0x01020304);
    put32(bytes, view + 20, 1);
    testing::put_text(bytes, view + 24, "game.pdb");
    put32(bytes, P::directories + 5 * 8, 0x2300);
    put32(bytes, P::directories + 5 * 8 + 4, 12);
    const auto relocations = P::at(0x2300);
    put32(bytes, relocations, 0x1000);
    put32(bytes, relocations + 4, 12);
    put16(bytes, relocations + 8, 0x3002);
    put16(bytes, relocations + 10, 0x3008);
    return bytes;
}
void record_cases()
{
    using P = testing::SyntheticPe;
    const auto bytes = structured_pe();
    const auto original = parse_pe(bytes);
    auto report = d::compare_linked_images(original, original);
    need(report.record_fields > 20 && !report.record_differences && report.records.empty(),
         "Identical structured records differ");
    const auto compare = [&](auto&& change) {
        auto rebuilt = bytes;
        change(rebuilt);
        return d::compare_linked_images(original, parse_pe(rebuilt));
    };
    // Decoded Rich values, not the XOR-encoded words.
    report = compare([](auto& b) { testing::put32(b, 0x5c, 3 ^ 0x1234abcd); });
    const auto* count = record(report, "Rich[1].Count");
    need(report.record_differences == 1 && count && count->target == 2 && count->base == 3 &&
             count->target_offset == 0x5c && !report.header_differences,
         "Rich entry was not decoded and paired");
    report = compare([](auto& b) {
        testing::put32(b, P::at(0x2100) + 4, 0x40000001);
        testing::put32(b, P::at(0x2200) + 20, 2);
        testing::put_text(b, P::at(0x2200) + 24, "game2.pdb");
    });
    const auto* stamp = record(report, "Debug[0].TimeDateStamp");
    const auto* age = record(report, "Debug[0].CodeView.Age");
    const auto* path = record(report, "Debug[0].CodeView.PathBytes");
    need(report.record_differences == 3 && stamp && stamp->base == 0x40000001 && age && age->base == 2 && path &&
             path->target == 8 && path->base == 9,
         "Debug or CodeView fields were not compared");
    // One changed fixup is visible through its block hash, not as a count change.
    report = compare([](auto& b) { testing::put16(b, P::at(0x2300) + 10, 0x300c); });
    need(report.record_differences == 1 && record(report, "Relocation[page 0x00001000].EntryHash"),
         "Changed fixup was not visible in its block");
    // An inserted page pairs by page RVA: the existing block stays equal.
    report = compare([](auto& b) {
        testing::put32(b, P::directories + 5 * 8 + 4, 24);
        testing::put32(b, P::at(0x2300) + 12, 0x3000);
        testing::put32(b, P::at(0x2300) + 16, 12);
        testing::put16(b, P::at(0x2300) + 20, 0x3004);
    });
    const auto* block = record(report, "Relocation[page 0x00003000].BlockSize");
    need(block && !block->target && block->base == 12 && !block->target_offset &&
             record(report, "Relocation.Blocks") && !record(report, "Relocation[page 0x00001000].EntryHash"),
         "Relocation blocks were paired by position");
    // Stub bytes after the Rich block are not stub content; without one they are.
    auto plain = P{}.build();
    plain[0x48] = std::byte{0x0e};
    report = d::compare_linked_images(parse_pe(P{}.build()), parse_pe(plain));
    const auto* stub = record(report, "DOS.Stub[+0x0008]");
    need(report.record_differences == 1 && stub && stub->width == 8 && stub->base == 0x0e && stub->base_offset == 0x48,
         "DOS stub chunk was not compared");
    auto overlay = bytes;
    overlay.insert(overlay.end(), 16, std::byte{0x41});
    report = d::compare_linked_images(original, parse_pe(overlay));
    const auto* size = record(report, "Overlay.Size");
    need(size && size->target == 0 && size->base == 16 && size->base_offset == 0xa00 && !size->target_offset,
         "Overlay was not measured");
    // A malformed kind is one marker field; the rest of the report survives.
    report = compare([](auto& b) { testing::put32(b, P::directories + 6 * 8 + 4, 27); });
    const auto* bad = record(report, "Debug.Malformed");
    need(bad && !bad->target && bad->base == 1 && record(report, "Debug[0].Type") &&
             !record(report, "Debug[0].Type")->base &&
             !record(report, "Rich.Malformed") && report.header_differences == 1,
         "Malformed debug directory was not isolated");
    d::LinkedOptions limited;
    limited.row_limit = 0;
    report = d::compare_linked_images(original, parse_pe(overlay), limited);
    need(report.records.empty() && report.record_differences == 2, "Record rows ignored the row limit");
}
void section_cases()
{
    const auto bytes = testing::SyntheticPe{}.build();
    const auto original = parse_pe(bytes);
    auto report = d::compare_linked_images(original, original);
    need(report.target_section_count == 3 && report.base_section_count == 3 && report.section_layout.size() == 6,
         "Section counts or complete per-side rows were lost");
    for (std::size_t index = 0; index != 3; ++index) {
        const auto& a = report.section_layout[index * 2];
        const auto& b = report.section_layout[index * 2 + 1];
        need(a.side == DiffMaskSide::Target && b.side == DiffMaskSide::Base && a.section_index == index &&
                 b.section_index == index && a.raw_same_rva.percent == 100 && a.raw_same_rva.identical == true &&
                 a.raw_same_rva.ranges.empty() && !a.raw_same_rva.first_difference,
             "Section rows changed order, raw measures or summary-only retention");
    }
    auto changed = bytes;
    changed[0x405] ^= std::byte{1};
    d::LinkedOptions options;
    options.masks = {mask(original, 0x405, 1)};
    report = d::compare_linked_images(original, parse_pe(changed), options);
    const auto& altered = section(report, DiffMaskSide::Target, 1).raw_same_rva;
    need(altered.different_bytes == 1 && altered.equal_bytes == 1023 && altered.first_difference == 0x2005 &&
             report.masked_file.identical == true,
         "A reporting mask hid a raw section difference or used file coordinates");

    // Ordinals are per-side observations, not a name or section-order pairing.
    changed = bytes;
    const auto table = testing::SyntheticPe::section_table;
    std::fill_n(changed.begin() + table, 8, std::byte{});
    changed[table] = std::byte{0xff};
    std::swap_ranges(changed.begin() + table, changed.begin() + table + 40, changed.begin() + table + 40);
    report = d::compare_linked_images(original, parse_pe(changed));
    need(section(report, DiffMaskSide::Target, 0).raw_same_rva.percent == 100 &&
             section(report, DiffMaskSide::Base, 0).section.rva == 0x2000 &&
             section(report, DiffMaskSide::Base, 0).raw_same_rva.percent == 100 &&
             d::escaped_section_name(section(report, DiffMaskSide::Base, 1).section.name) == "\\xFF",
         "Names or header order substituted section-relative comparison");
    const std::string spelling{'A', static_cast<char>(0x5c), static_cast<char>(0xff)};
    need(d::escaped_section_name(spelling) == "A\\x5C\\xFF",
         "Section name presentation lost non-ASCII bytes or confused escape spellings");
    refused([&] { (void)d::escaped_section_name("123456789"); });

    changed = bytes;
    changed.insert(changed.end(), bytes.begin() + 0x200, bytes.begin() + 0x400);
    std::fill(changed.begin() + 0x200, changed.begin() + 0x400, std::byte{0x99});
    testing::put32(changed, table + 20, 0xa00);
    report = d::compare_linked_images(original, parse_pe(changed));
    need(section(report, DiffMaskSide::Base, 0).section.raw_offset == 0xa00 &&
             section(report, DiffMaskSide::Target, 0).raw_same_rva.percent == 100 &&
             !section(report, DiffMaskSide::Target, 0).raw_same_rva.first_difference,
         "Section measures compared backing offsets instead of the same RVA");

    changed = bytes;
    testing::put32(changed, testing::SyntheticPe::optional + 56, 0x5000);
    testing::put32(changed, testing::SyntheticPe::optional + 16, 0x4000);
    testing::put32(changed, table + 12, 0x4000);
    report = d::compare_linked_images(original, parse_pe(changed));
    need(section(report, DiffMaskSide::Target, 0).raw_same_rva.target_only_bytes == 512 &&
             section(report, DiffMaskSide::Target, 0).raw_same_rva.first_difference == 0x1000 &&
             section(report, DiffMaskSide::Base, 0).raw_same_rva.base_only_bytes == 512 &&
             section(report, DiffMaskSide::Base, 0).raw_same_rva.first_difference == 0x4000,
         "A moved same-named section received matching-byte credit");

    auto reserved = bytes;
    testing::put32(reserved, table + 2 * 40 + 16, 0);
    testing::put32(reserved, table + 2 * 40 + 20, 0);
    changed = bytes;
    std::fill(changed.begin() + 0x800, changed.end(), std::byte{});
    report = d::compare_linked_images(parse_pe(reserved), parse_pe(changed));
    const auto& bss = section(report, DiffMaskSide::Target, 2).raw_same_rva;
    need(bss.percent == 0 && bss.base_only_bytes == 512 && !bss.geometry_equal && bss.first_difference == 0x3000 &&
             !bss.equal_bytes,
         "Reserved geometry was materialized as matching zero bytes");

    changed = bytes;
    testing::put32(changed, table + 2 * 40 + 8, 0x280);
    auto longer = bytes;
    testing::put32(longer, table + 2 * 40 + 8, 0x300);
    report = d::compare_linked_images(parse_pe(longer), parse_pe(changed));
    const auto& tail = section(report, DiffMaskSide::Target, 2).raw_same_rva;
    need(tail.percent == 100 && tail.identical == false && !tail.geometry_equal && tail.reserved_equal_bytes == 0x80 &&
             tail.layout_different_bytes == 0x80 && tail.first_difference == 0x3280,
         "A pure layout divergence disappeared behind a 100-percent byte measure");

    testing::put32(reserved, testing::SyntheticPe::optional + 56, 0x40000000);
    testing::put32(reserved, table + 2 * 40 + 8, 0x3fffd000);
    const auto huge = parse_pe(reserved);
    std::size_t callbacks = 0;
    NativeTaskControl control;
    control.progress = [&](const auto&) { ++callbacks; };
    report = d::compare_linked_images(huge, huge, {}, &control);
    const auto& geometry = section(report, DiffMaskSide::Target, 2).raw_same_rva;
    need(!geometry.percent && !geometry.identical && !geometry.compared_bytes && geometry.geometry_equal &&
             geometry.reserved_equal_bytes == 0x3fffd000 && callbacks < 64,
         "A large reserved section earned byte credit or expanded its virtual size");

    testing::put32(reserved, testing::SyntheticPe::optional + 56, testing::SyntheticPe::image_size);
    testing::put32(reserved, table + 2 * 40 + 8, 0);
    const auto empty = parse_pe(reserved);
    report = d::compare_linked_images(empty, empty);
    const auto& empty_section = section(report, DiffMaskSide::Base, 2).raw_same_rva;
    need(!empty_section.percent && !empty_section.identical && !empty_section.first_difference,
         "An empty section became a fully matched byte scope");

    for (const std::size_t rows : {0u, 1u}) {
        options = {};
        options.row_limit = rows;
        report = d::compare_linked_images(original, original, options);
        need(report.section_layout.size() == rows && report.target_section_count == 3 &&
                 report.base_section_count == 3 && report.raw_image.identical == true,
             "Section row retention changed complete raw-image analysis");
    }
    std::stop_source stop;
    control = NativeTaskControl{stop.get_token()};
    control.progress = [&](const auto& progress) {
        if (progress.phase == "linked-rva-ranges")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)d::compare_linked_images(original, original, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Section sweep ignored native cancellation");
}
void cases(const fs::path& root)
{
    testing::SyntheticPe fixture;
    const auto bytes = fixture.build();
    const auto original = parse_pe(bytes);
    auto raw = bytes;
    testing::put32(raw, testing::SyntheticPe::pe + 8, 0x12345678);
    auto rebuilt = parse_pe(raw);
    auto report = d::compare_linked_images(original, original);
    need(report.raw_file.identical == true && report.raw_image.identical == true &&
             report.masked_file.identical == true && !report.header_differences &&
             report.raw_file.equal_bytes == bytes.size(),
         "Identical linked images differ");
    report = d::compare_linked_images(original, rebuilt);
    const auto* timestamp = field(report, "COFF.TimeDateStamp");
    need(report.raw_file.identical == false && report.raw_image.identical == false && timestamp &&
             timestamp->width == 4 && timestamp->base == 0x12345678 &&
             timestamp->target_offset == testing::SyntheticPe::pe + 8,
         "Timestamp difference lost its header identity");
    d::LinkedOptions options;
    options.masks = {mask(original, testing::SyntheticPe::pe + 8)};
    for (const auto side : {DiffMaskSide::Target, DiffMaskSide::Base, DiffMaskSide::Both}) {
        options.masks.front().side = side;
        report = d::compare_linked_images(original, rebuilt, options);
        need(report.masked_file.identical == true && report.masked_file.excluded_bytes == 4 &&
                 report.raw_file.identical == false && report.raw_image.identical == false,
             "Masked identity replaced raw identity or counted paired bytes twice");
    }
    options.masks.front().side = DiffMaskSide::Target;
    options.masks_enabled = false;
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.masked_file.identical == false && !report.target_masks.masked_bytes &&
             report.target_masks.findings.front().state == d::MaskResolutionState::Disabled,
         "Disabled mask excluded bytes");
    options.masks_enabled.reset();
    options.masks.front().location = DiffMaskLocation::Rva;
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.masked_file.identical == true &&
             report.target_masks.file_spans.front().offset == testing::SyntheticPe::pe + 8,
         "Header RVA mask did not translate to file coordinates");
    raw = bytes;
    raw.at(0x200) ^= std::byte{1};
    rebuilt = parse_pe(raw);
    options.masks.front().offset = 0x1000;
    options.masks.front().size = 1;
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.masked_file.identical == true && report.target_masks.file_spans.front().offset == 0x200,
         "Section RVA mask used an RVA as a file offset");
    options.masks.front().image_sha256 = std::string(64, '0');
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.masked_file.identical == false &&
             report.target_masks.findings.front().state == d::MaskResolutionState::OtherImage,
         "Wrong-image mask applied");
    options.masks.front().image_sha256 = original.sha256();
    options.masks.front().kind = DiffMaskKind::PostLinkPatch;
    options.masks.front().patch = "unproved";
    report = d::compare_linked_images(original, rebuilt, options);
    need(!report.target_masks.masked_bytes &&
             report.target_masks.findings.front().state == d::MaskResolutionState::MissingPatch,
         "Post-link mask applied without patch evidence");
    options.masks = {mask(original, 0)};
    options.masks.front().location = DiffMaskLocation::Symbol;
    options.masks.front().symbol = "entry";
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.target_masks.findings.front().state == d::MaskResolutionState::MissingAnchor,
         "Raw-only comparison invented symbol coordinates");
    options.masks = {mask(original, 0)};
    options.masks.front().unit = "unit";
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.target_masks.findings.front().state == d::MaskResolutionState::OtherUnit,
         "Object-unit mask applied to an executable");
    raw = bytes;
    raw.push_back(std::byte{0x42});
    rebuilt = parse_pe(raw);
    report = d::compare_linked_images(original, rebuilt);
    need(report.raw_file.identical == false && report.raw_file.base_only_bytes == 1 &&
             report.raw_image.identical == true,
         "Overlay byte was lost or mapped into the image");
    options.masks = {mask(original, bytes.size() - 2)};
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.masked_file.identical == false && report.target_masks.findings.front().clipped &&
             report.target_masks.masked_bytes == 2,
         "Target mask excused an absent target's rebuilt-only tail");
    options.masks.front().side = DiffMaskSide::Base;
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.masked_file.identical == true && report.base_masks.masked_bytes == 3,
         "Explicit rebuilt tail mask did not apply");
    options.masks = {mask(original, 0, bytes.size())};
    options.masks.front().side = DiffMaskSide::Both;
    report = d::compare_linked_images(original, original, options);
    need(!report.masked_file.identical && !report.masked_file.percent && !report.masked_file.compared_bytes,
         "All-excluded file received matching-byte credit");
    raw = bytes;
    raw.at(0x206) ^= std::byte{1};
    raw.at(0x210) ^= std::byte{1};
    rebuilt = parse_pe(raw);
    options = {};
    options.row_limit = 1;
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.raw_file.different_bytes == 2 && report.raw_file.difference_ranges == 2 &&
             report.raw_file.ranges.size() == 1,
         "Row retention truncated analysis");
    options.row_limit = 0;
    report = d::compare_linked_images(original, rebuilt, options);
    need(report.raw_file.different_bytes == 2 && report.raw_file.ranges.empty(), "Zero-row comparison lost statistics");
    raw = bytes;
    testing::put32(raw, testing::SyntheticPe::optional + 72, 0x200000);
    report = d::compare_linked_images(original, parse_pe(raw));
    need(field(report, "Optional.SizeOfStackReserve") != nullptr, "Stack reserve was only an opaque byte difference");
    raw = bytes;
    raw.insert(raw.end(), bytes.begin() + 0x200, bytes.begin() + 0x400);
    std::fill(raw.begin() + 0x200, raw.begin() + 0x400, std::byte{0x99});
    testing::put32(raw, testing::SyntheticPe::section_table + 20, 0xa00);
    report = d::compare_linked_images(original, parse_pe(raw));
    need(report.raw_image.geometry_equal && report.raw_image.different_bytes == 1 &&
             !report.raw_image.target_only_bytes && !report.raw_image.base_only_bytes &&
             report.raw_file.base_only_bytes == 512,
         "Same-RVA comparison compared physical file positions");
    raw = bytes;
    testing::put32(raw, testing::SyntheticPe::optional + 56, 0x40000000);
    testing::put32(raw, testing::SyntheticPe::section_table + 2 * 40 + 8, 0x3fffd000);
    testing::put32(raw, testing::SyntheticPe::section_table + 2 * 40 + 16, 0);
    testing::put32(raw, testing::SyntheticPe::section_table + 2 * 40 + 20, 0);
    const auto reserved = parse_pe(raw);
    std::size_t callbacks = 0;
    NativeTaskControl control;
    control.progress = [&](const auto&) { ++callbacks; };
    report = d::compare_linked_images(reserved, reserved, {}, &control);
    need(report.raw_image.identical == true && report.raw_image.compared_bytes == 2048 &&
             report.raw_image.reserved_equal_bytes == 0x3fffd000 && callbacks < 64,
         "Large reserved space was materialized or counted as initialized matching bytes");
    auto alias = original;
    raw = bytes;
    testing::put32(raw, testing::SyntheticPe::pe + 8, 0x12345678);
    rebuilt = parse_pe(raw);
    options = {};
    options.masks = {mask(original, testing::SyntheticPe::pe + 8)};
    const auto before = original.sha256(), rebuilt_before = rebuilt.sha256();
    control.progress = [&](const auto&) {
        alias = reserved;
        rebuilt = reserved;
        options.masks.clear();
    };
    report = d::compare_linked_images(alias, rebuilt, options, &control);
    need(report.target_sha256 == before && report.base_sha256 == rebuilt_before && report.raw_file.identical == false &&
             report.masked_file.identical == true && report.decisions.size() == 1,
         "Progress callback mutated captured executable inputs or mask decisions");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::compare_linked_images(original, original, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Linked comparison ignored cancellation");
    auto moved = original;
    const auto destination = std::move(moved);
    refused([&] { (void)d::compare_linked_images(moved, destination); });
    refused([&] { (void)d::compare_linked_images(destination, moved); });
    need(d::compare_linked_images(destination, original).raw_file.identical == true,
         "Moving a PE damaged the destination capture");
    options = {};
    options.limits.input_bytes = bytes.size() - 1;
    refused([&] { (void)d::compare_linked_images(original, original, options); });
    options = {};
    options.row_limit = 8193;
    refused([&] { (void)d::compare_linked_images(original, original, options); });
    options = {};
    options.limits.retained_bytes = 1;
    refused([&] { (void)d::compare_linked_images(original, original, options); });
    options = {};
    options.masks = {mask(original, 0), mask(original, 0)};
    refused([&] { (void)d::compare_linked_images(original, original, options); });
    options.masks.resize(1);
    options.limits.mask_work = 1;
    refused([&] { (void)d::compare_linked_images(original, original, options); });
    const auto file = root / "captured.exe";
    write(file, bytes);
    need(d::load_linked_image(file).sha256() == original.sha256(), "Bounded PE capture changed bytes");
    d::LinkedLimits limits;
    limits.input_bytes = bytes.size() - 1;
    refused([&] { (void)d::load_linked_image(file, limits); });
}
void emit(const fs::path& root)
{
    need(fs::create_directory(root), "Fixture destination must be a new directory");
    testing::DiffFixture fixture(root);
    auto bytes = read_binary(fixture.image_path);
    testing::put32(bytes, testing::SyntheticPe::pe + 8, 0x12345678);
    testing::put32(bytes, testing::SyntheticPe::optional + 72, 0x200000);
    write(root / "linked.exe", bytes);
    const auto original = load_pe(fixture.image_path);
    auto stamp = mask(original, testing::SyntheticPe::pe + 8);
    auto config = with_diff_mask({}, stamp);
    stamp.id = "stack";
    stamp.kind = DiffMaskKind::HeaderSlack;
    stamp.offset = testing::SyntheticPe::optional + 72;
    config = with_diff_mask(config, stamp);
    const auto& csv = config.files().at("diff/masks.csv");
    std::ofstream out(root / "masks.csv", std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(csv.data(), static_cast<std::streamsize>(csv.size()));
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit") {
            emit(argv[2]);
            return 0;
        }
        need(argc == 1, "Linked test accepts only --emit NEW_DIRECTORY");
        const auto root =
            fs::temp_directory_path() /
            ("diffzilla-linked-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        struct Cleanup {
            fs::path p;
            ~Cleanup()
            {
                std::error_code e;
                fs::remove_all(p, e);
            }
        } cleanup{root};
        fs::create_directory(root);
        section_cases();
        record_cases();
        cases(root);
        std::cout << "diff_linked_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"section_cases", section_cases},
        {"record_cases", record_cases},
        {"cases", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); cases(root); }},
    });
}
