#include "pe_resources_fixture.hpp"
#include "diffzilla/diff_pe_resources.hpp"
#include <algorithm>
#include <array>
#include <iostream>
#include <random>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
constexpr auto at = testing::synthetic_at(0x2200);
using ::diffzilla::test::need;
auto capture(const std::vector<std::byte>& bytes, const PeResourceLimits& limits = {})
{
    return inspect_pe_resources(parse_pe(bytes), limits);
}
template <class T> const T& item(std::span<const T> values, std::size_t index)
{
    need(index < values.size(), "Missing resource fixture record");
    return values[index];
}
const PeResourceStatistics& stats(const PeResourceLayout& layout)
{
    need(layout.statistics().has_value(), "Missing complete resource statistics");
    return layout.statistics().value();
}
void ordinary()
{
    const auto bytes = testing::pe_resources_fixture();
    const auto image = parse_pe(bytes);
    const auto layout = inspect_pe_resources(image);
    need(layout.sha256() == image.sha256() && layout.state() == PeResourceState::Complete &&
             layout.directory() == DataDirectory{0x2200, 0x200} && layout.statistics(),
         "Resource capture lost its source or structural state");
    const auto& observed = stats(layout);
    need(observed.directories == 6 && observed.entries == 8 && observed.data_entries == 3 &&
             observed.data_entry_payload_bytes == 14 && observed.distinct_payload_rva_bytes == 14 &&
             observed.initialized_payload_bytes == 14 && observed.reserved_payload_bytes == 0 &&
             observed.unmapped_payload_bytes == 0 && observed.complete_payloads == 3 &&
             observed.unknown_payloads == 0 && observed.hashed_bytes == 14 && observed.payload_work_bytes == 14 &&
             !observed.metadata_storage_overlaps && observed.entry_order_valid && observed.alignment_valid,
         "Resource physical statistics conflated metadata, storage or payloads");
    need(item(layout.directories(), 4).entries.at(0).name.text == std::u16string({u'A', u'\0', u'Z'}) &&
             item(layout.data_entries(), 2).reserved == 7,
         "Length-prefixed names were NUL-scanned or reserved fields disappeared");
    const auto comparison = d::compare_pe_resources(layout, layout);
    need(comparison.inventory_complete && !comparison.limited && comparison.raw_records_equal == true &&
             comparison.tree_order_equal == true && comparison.resource_set_equal == true &&
             comparison.payload_content_equal == true && comparison.declared_payload_layout_equal == true &&
             comparison.declared_payload_start_order_equal == true && comparison.codepages_equal == true &&
             comparison.reserved_fields_equal == true && comparison.timestamps_equal == true &&
             comparison.matched_resources == 3ull && comparison.equal_payloads == 3ull &&
             comparison.unknown_payloads == 0ull,
         "Identical resource inventories did not compare completely");
    bool embedded = false;
    for (const auto& row : comparison.rows)
        embedded |= d::escaped_resource_path(row.key) == "#24/name:\"A\\u0000Z\"/#1041";
    need(embedded, "Embedded NUL identity was lost in resource path presentation");
    need(std::ranges::equal(image.bytes(), bytes), "Resource capture changed input bytes");
}
void independent_comparisons()
{
    const auto original = testing::pe_resources_fixture();
    const auto target = capture(original);
    auto bytes = original;
    std::array<std::byte, 8> first{};
    std::copy_n(bytes.begin() + at + 16, 8, first.begin());
    std::copy_n(bytes.begin() + at + 24, 8, bytes.begin() + at + 16);
    std::copy(first.begin(), first.end(), bytes.begin() + at + 24);
    auto base = capture(bytes);
    auto r = d::compare_pe_resources(target, base);
    need(!stats(base).entry_order_valid && r.tree_order_equal == false && r.resource_set_equal == true &&
             r.payload_content_equal == true && r.declared_payload_layout_equal == true &&
             r.declared_payload_start_order_equal == true && r.directory_fields_equal == true,
         "Directory order was used to pair resource payloads");
    bytes = original;
    testing::put32(bytes, at + 0xc0, 0x2390);
    testing::put32(bytes, at + 0xd0, 0x2380);
    for (unsigned n = 0; n < 4; ++n)
        std::swap(bytes.at(at + 0x180 + n), bytes.at(at + 0x190 + n));
    r = d::compare_pe_resources(target, capture(bytes));
    need(r.tree_order_equal == true && r.resource_set_equal == true && r.payload_content_equal == true &&
             r.declared_payload_layout_equal == false && r.declared_payload_start_order_equal == false,
         "Payload start order was merged with content or tree order");
    bytes = original;
    bytes.at(at + 0x180) ^= std::byte{1};
    r = d::compare_pe_resources(target, capture(bytes));
    need(r.raw_records_equal == true && r.payload_content_equal == false && r.equal_payloads == 2ull &&
             r.different_payloads == 1ull && r.declared_payload_layout_equal == true,
         "Payload bytes were hidden by matching resource metadata");
    bytes = original;
    testing::put32(bytes, at + 4, 5678);
    r = d::compare_pe_resources(target, capture(bytes));
    need(r.timestamps_equal == false && r.directory_fields_equal == true && r.payload_content_equal == true,
         "Directory timestamps altered unrelated resource evidence");
    bytes = original;
    testing::put32(bytes, at + 0xc8, 65001);
    r = d::compare_pe_resources(target, capture(bytes));
    need(r.codepages_equal == false && r.payload_content_equal == true && r.reserved_fields_equal == true,
         "Codepage changes became payload byte differences");
    bytes = original;
    testing::put32(bytes, at + 0xec, 0);
    r = d::compare_pe_resources(target, capture(bytes));
    need(r.reserved_fields_equal == false && r.payload_content_equal == true, "Reserved fields were silently ignored");
}
void header_resources()
{
    auto bytes = testing::pe_resources_fixture();
    std::array<std::byte, 0x200> resource{};
    std::copy_n(bytes.begin() + at, resource.size(), resource.begin());
    bytes.insert(bytes.begin() + 0x200, 0x200, std::byte{});
    testing::put32(bytes, testing::SyntheticPe::optional + 60, 0x400);
    for (unsigned n = 0; n < 3; ++n) {
        const auto field = testing::SyntheticPe::section_table + n * 40 + 20;
        const std::uint32_t raw[] = {0x400, 0x600, 0xa00};
        testing::put32(bytes, field, raw[n]);
    }
    std::copy(resource.begin(), resource.end(), bytes.begin() + 0x200);
    testing::put32(bytes, testing::SyntheticPe::directories + 16, 0x200);
    for (unsigned n = 0; n < 3; ++n)
        testing::put32(bytes, 0x200 + 0xc0 + n * 16, 0x380 + n * 16);
    const auto layout = capture(bytes);
    const auto result = d::compare_pe_resources(capture(testing::pe_resources_fixture()), layout);
    need(layout.state() == PeResourceState::Complete && layout.directory().rva == 0x200 &&
             result.resource_set_equal == true && result.tree_order_equal == true &&
             result.payload_content_equal == true && result.declared_payload_layout_equal == false,
         "Header-backed resources were rejected or paired through file offsets");
}
void aliases_and_ambiguity()
{
    auto bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0xd0, 0x2380);
    auto layout = capture(bytes);
    const auto& observed = stats(layout);
    need(observed.data_entries == 3 && observed.data_entry_payload_bytes == 14 &&
             observed.distinct_payload_rva_bytes == 10 && observed.initialized_payload_bytes == 10 &&
             observed.exact_payload_aliases == 1 && observed.overlapping_payloads == 1 && observed.hashed_bytes == 10,
         "Exact payload aliases earned duplicate storage or hashing credit");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0x94, 0xc0); // Entry target, preserving its language ID.
    layout = capture(bytes);
    need(stats(layout).data_entries == 2 && stats(layout).data_alias_references == 1 &&
             d::compare_pe_resources(layout, layout).matched_resources == 3ull,
         "Shared data-entry storage collapsed distinct resource paths");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0x54, 0x80000060);
    layout = capture(bytes);
    need(stats(layout).directories == 5 && stats(layout).directory_alias_references == 1 &&
             d::compare_pe_resources(layout, layout).matched_resources == 3ull,
         "Shared resource directory was expanded or merged incorrectly");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 24, 10);
    layout = capture(bytes);
    auto comparison = d::compare_pe_resources(layout, layout);
    need(stats(layout).duplicate_entry_keys == 1 && comparison.tree_order_equal == true &&
             comparison.resource_set_equal == true && !comparison.payload_content_equal.has_value() &&
             comparison.ambiguous_resources == 3ull && comparison.unknown_payloads == 3ull &&
             comparison.equal_payloads == 0ull,
         "A duplicate ancestor authorized payload identity");
    bytes = testing::pe_resources_fixture();
    testing::put16(bytes, at + 0x140, 0);
    layout = capture(bytes);
    need(layout.state() == PeResourceState::Complete && item(layout.directories(), 4).entries.at(0).name.text.empty(),
         "An empty named resource was treated as numeric ID zero");
    bytes = testing::pe_resources_fixture();
    testing::put16(bytes, at + 0x142, 0xd800);
    layout = capture(bytes);
    comparison = d::compare_pe_resources(layout, layout);
    bool surrogate = false;
    for (const auto& row : comparison.rows)
        surrogate |= d::escaped_resource_path(row.key).find("\\ud800") != std::string::npos;
    need(surrogate, "An unpaired UTF-16 unit was replaced or normalized");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0xc0, 0x2200);
    layout = capture(bytes);
    need(stats(layout).payload_metadata_overlaps == 1 && item(layout.data_entries(), 0).payload_sha256,
         "An explicit payload/metadata alias was discarded");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0x50, 0x80000000);
    testing::put32(bytes, at, 0);
    layout = capture(bytes);
    need(layout.state() == PeResourceState::Complete && stats(layout).metadata_storage_overlaps &&
             item(layout.directories(), 4).entries.at(0).name.text.empty(),
         "A relative-zero length-prefixed name alias was treated as absent");
}
void unavailable_payloads()
{
    auto bytes = testing::pe_resources_fixture();
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 8, 0x400);
    testing::put32(bytes, at + 0xc0, 0x3200);
    auto layout = capture(bytes);
    need(layout.state() == PeResourceState::Complete &&
             item(layout.data_entries(), 0).payload_state == PeResourceState::MissingBacking &&
             !item(layout.data_entries(), 0).payload_sha256 &&
             item(layout.data_entries(), 0).initialized_bytes == 0ull &&
             item(layout.data_entries(), 0).reserved_bytes == 4ull && stats(layout).reserved_payload_bytes == 4 &&
             stats(layout).initialized_payload_bytes == 10,
         "Reserved payload storage was synthesized or erased the resource graph");
    auto r = d::compare_pe_resources(layout, layout);
    need(!r.payload_content_equal.has_value() && r.unknown_payloads == 1ull && r.equal_payloads == 2ull,
         "Two unavailable payloads established equality");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 8, 0x400);
    testing::put32(bytes, at + 0xc0, 0x31fe);
    layout = capture(bytes);
    need(item(layout.data_entries(), 0).initialized_bytes == 2ull &&
             item(layout.data_entries(), 0).reserved_bytes == 2ull && !item(layout.data_entries(), 0).payload_sha256 &&
             stats(layout).initialized_payload_bytes == 12 && stats(layout).reserved_payload_bytes == 2,
         "A partly backed payload was zero-filled or fully matched");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0xc0, 0x3500);
    layout = capture(bytes);
    need(item(layout.data_entries(), 0).unmapped_bytes == 4ull && stats(layout).unmapped_payload_bytes == 4,
         "An unallocated gap was counted as reserved storage");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0xc0, 0xfffffff0);
    layout = capture(bytes);
    r = d::compare_pe_resources(layout, layout);
    need(layout.state() == PeResourceState::Complete &&
             item(layout.data_entries(), 0).payload_state == PeResourceState::Malformed &&
             stats(layout).invalid_payloads == 1 && !r.payload_content_equal.has_value() &&
             !r.declared_payload_start_order_equal.has_value(),
         "Invalid payload geometry became valid placement or byte credit");
    PeResourceLimits limits;
    limits.payload_bytes = 0;
    layout = capture(testing::pe_resources_fixture(), limits);
    need(layout.state() == PeResourceState::Complete && stats(layout).unknown_payloads == 3 &&
             stats(layout).initialized_payload_bytes == 14 && stats(layout).hashed_bytes == 0 &&
             !item(layout.data_entries(), 0).initialized_bytes.has_value(),
         "Hashing limits discarded declared storage or invented per-entry coverage");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0xc4, 0);
    testing::put32(bytes, at + 0xc0, 0x4000);
    layout = capture(bytes);
    need(item(layout.data_entries(), 0).payload_state == PeResourceState::Complete &&
             item(layout.data_entries(), 0).payload_sha256 == sha256(std::span<const std::byte>{}),
         "An established empty resource needed fabricated backing");
}
void refusal_limits_and_ownership()
{
    auto bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 20, 0x80000000);
    auto layout = capture(bytes);
    need(layout.state() == PeResourceState::Malformed && layout.directories().empty() &&
             layout.data_entries().empty() && !layout.statistics(),
         "A cyclic graph retained partial resource authority");
    bytes = testing::pe_resources_fixture();
    testing::put16(bytes, at + 12, 1);
    testing::put16(bytes, at + 14, 1);
    layout = capture(bytes);
    need(layout.state() == PeResourceState::Malformed, "Contradictory name/ID partitions supplied identity");
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, testing::SyntheticPe::directories + 2 * 8 + 4, 16);
    layout = capture(bytes);
    need(layout.state() == PeResourceState::Malformed, "Resource metadata crossed its declared bounds");
    for (auto field : {0, 1, 2, 3}) {
        PeResourceLimits l;
        if (field == 0)
            l.work = 1;
        if (field == 1)
            l.entries = 1;
        if (field == 2)
            l.retained_bytes = 16384;
        if (field == 3)
            l.depth = 1;
        layout = capture(testing::pe_resources_fixture(), l);
        need(layout.state() == PeResourceState::Limited && layout.directories().empty() && !layout.statistics(),
             "Resource admission retained a partial graph");
    }
    bytes = testing::pe_resources_fixture();
    testing::put32(bytes, at + 0x54, 0x80000020);
    PeResourceLimits depth;
    depth.depth = 3;
    layout = capture(bytes, depth);
    need(layout.state() == PeResourceState::Limited && layout.directories().empty(),
         "Reusing a completed subtree bypassed the logical depth bound");
    auto image = parse_pe(testing::pe_resources_fixture());
    const auto hash = image.sha256();
    PeResourceLimits l;
    NativeTaskControl control;
    control.progress = [&](const auto& p) {
        if (p.phase == "pe-resource-image-owned") {
            image = parse_pe(testing::SyntheticPe{.imports = false}.build());
            l.entries = 1;
            control = {};
        }
    };
    layout = inspect_pe_resources(image, l, &control);
    need(layout.sha256() == hash && stats(layout).data_entries == 3,
         "Caller replacement changed the retained resource source or observer");
    auto caller = layout;
    d::PeResourceCompareLimits c;
    control = {};
    control.progress = [&](const auto& p) {
        if (p.phase == "pe-resource-comparison-owned") {
            caller = capture(testing::SyntheticPe{.imports = false}.build());
            c.paths = 1;
            control = {};
        }
    };
    const auto result = d::compare_pe_resources(caller, layout, c, &control);
    need(result.target_sha256 == hash && result.payload_content_equal == true,
         "Comparison callback invalidated retained resource handles");
    c = {};
    c.paths = 5;
    const auto limited = d::compare_pe_resources(layout, layout, c);
    need(limited.limited && !limited.inventory_complete && limited.raw_records_equal == true &&
             !limited.matched_resources && limited.rows.empty(),
         "Path expansion limits produced a complete partial inventory");
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const auto& p) {
        if (p.phase == "pe-resource-directories")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)inspect_pe_resources(parse_pe(testing::pe_resources_fixture()), {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Resource inspection ignored cancellation");
    control = {};
    control.progress = [](const auto& p) {
        if (p.phase == "pe-resource-directories")
            throw ValidationError("resource observer");
    };
    bool propagated = false;
    try {
        (void)inspect_pe_resources(parse_pe(testing::pe_resources_fixture()), {}, &control);
    } catch (const ValidationError& e) {
        propagated = std::string_view(e.what()) == "resource observer";
    }
    need(propagated, "An observer exception became metadata evidence");
    std::mt19937 random(0x75cfa19);
    l = {};
    l.work = 8192;
    l.entries = 64;
    l.directories = 16;
    l.data_entries = 16;
    l.name_units = 128;
    l.payload_bytes = 4096;
    const auto original = testing::pe_resources_fixture();
    for (unsigned n = 0; n < 500; ++n) {
        bytes = original;
        bytes.at(at + random() % 0x200) ^= std::byte{static_cast<unsigned char>(random() % 255 + 1)};
        const auto value = capture(bytes, l);
        if (value.state() != PeResourceState::Complete)
            need(value.directories().empty() && value.data_entries().empty() && !value.statistics(),
                 "Corruption retained partial metadata");
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"ordinary", ordinary},
        {"independent_comparisons", independent_comparisons},
        {"header_resources", header_resources},
        {"aliases_and_ambiguity", aliases_and_ambiguity},
        {"unavailable_payloads", unavailable_payloads},
        {"refusal_limits_and_ownership", refusal_limits_and_ownership},
    });
}
