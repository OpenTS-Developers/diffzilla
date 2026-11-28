#include "diffzilla/resource_extraction.hpp"
#include "resource_inputs_fixture.hpp"
#include <algorithm>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
constexpr auto root = testing::synthetic_at(0x2200);
ResourceHeaderDefaults headers() { return {0x12345678, 0xabcdef01, 0x10203040, 0x30}; }
using ::diffzilla::test::need;
template <class F> void refuses(F&& action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused = false;
    try {
        action();
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Invalid resource extraction succeeded");
}
ResourceExtraction capture(const std::vector<std::byte>& bytes,
                           const ResourceExtractionSelection& selection = {ResourceExtractionOrder::DeclaredRva, {}})
{
    const auto image = parse_pe(bytes);
    auto pinned = selection;
    if (pinned.order == ResourceExtractionOrder::Explicit && pinned.image_sha256.empty())
        pinned.image_sha256 = image.sha256();
    return extract_pe_resources(image, inspect_pe_resources(image), headers(), pinned);
}
void orders_and_fields()
{
    const auto bytes = testing::resource_inputs_image_fixture();
    const auto result = capture(bytes);
    need(result.records().size() == 3 && result.sources().size() == 3, "Lost resource paths");
    need(result.records()[0].name.id == 302 && result.records()[1].name.id == 101 &&
             result.records()[2].name.text == u"ALPHA",
         "Declared-RVA proposal did not preserve source order constraints");
    need(emit_resource_file(result.records()) == testing::resource_file_fixture(), "Extraction changed bytes/defaults");
    need(result.sources()[0].rva == 0x2380 && result.sources()[0].codepage == 1252 &&
             result.sources()[2].codepage == 932 && result.sources()[2].reserved == 7 &&
             result.source_layout().directories()[0].timestamp == 1234 && result.header_defaults() == headers() &&
             !result.has_empty_or_tied_starts(),
         "PE-only metadata was lost or used as RES header defaults");
    const auto parsed = parse_resource_file(emit_resource_file(result.records()));
    need(parsed.records().size() == result.records().size(), "Encoded extraction lost records");
    for (std::size_t n = 0; n < result.records().size(); ++n)
        need(result.sources()[n].key == parsed.records()[n].key &&
                 result.sources()[n].payload_sha256 == parsed.records()[n].payload_sha256,
             "Source keys/hashes lost their selected records");
    const auto tree = capture(bytes, {ResourceExtractionOrder::LookupTree, {}});
    need(tree.records().size() == 3 && tree.records()[0].name.text == u"ALPHA" && tree.records()[2].name.id == 302,
         "Lookup-tree order was silently replaced by RVA order");
    const ResourceExtractionSelection selected{ResourceExtractionOrder::Explicit,
                                               {result.sources()[2].route, result.sources()[0].route}};
    const auto explicit_order = capture(bytes, selected);
    need(explicit_order.records().size() == 2 && explicit_order.records()[0].name.text == u"ALPHA" &&
             explicit_order.records()[1].name.id == 302,
         "Explicit route order was changed");
    const auto empty = capture(bytes, {ResourceExtractionOrder::Explicit, {}});
    need(empty.records().empty() && emit_resource_file(empty.records()) == testing::resource_file_marker(),
         "Explicit empty selection acquired guessed resources");
    auto copy = std::move(result);
    need(copy.records().data() == result.records().data(), "Extraction handle move copied or invalidated source data");
}
void authored_headers_are_route_and_image_bound()
{
    auto image = parse_pe(testing::resource_inputs_image_fixture());
    auto layout = inspect_pe_resources(image);
    ResourceExtractionSelection selection{
        ResourceExtractionOrder::DeclaredRva,
        {},
        image.sha256(),
        {{{0x10, 0x30, 0xb0}, {1, 2, 3, 0x1030}}, {{0x10, 0x40, 0x90}, {4, 5, 6, 0}}}};
    const auto authored = extract_pe_resources(image, layout, headers(), selection);
    need(authored.records()[0].name.id == 302 && authored.records()[0].data_version == 4 &&
             authored.records()[0].version == 5 && authored.records()[0].characteristics == 6 &&
             authored.records()[0].memory_flags == 0 && authored.sources()[0].header_override &&
             !authored.sources()[1].header_override && authored.records()[1].version == headers().version &&
             authored.records()[2].name.text == u"ALPHA" && authored.records()[2].data_version == 1 &&
             authored.records()[2].memory_flags == 0x1030 && authored.sources()[2].reserved == 7 &&
             authored.header_defaults() == headers(),
         "Authored fields followed row order or PE metadata instead of their route");
    const auto encoded = emit_resource_file(authored.records());
    // Independent fixture offsets, not production parser/writer-derived fields.
    auto reference = testing::resource_file_fixture();
    testing::put32(reference, 48, 4);
    testing::put16(reference, 52, 0);
    testing::put32(reference, 56, 5);
    testing::put32(reference, 60, 6);
    testing::put32(reference, 128, 1);
    testing::put16(reference, 132, 0x1030);
    testing::put32(reference, 136, 2);
    testing::put32(reference, 140, 3);
    need(encoded == reference, "Authored RES header bytes disagree with the independent fixture offsets");
    auto reordered = std::vector<std::byte>(reference.begin(), reference.begin() + 32);
    reordered.insert(reordered.end(), reference.begin() + 104, reference.end());
    reordered.insert(reordered.end(), reference.begin() + 32, reference.begin() + 68);
    auto explicit_selection = selection;
    explicit_selection.order = ResourceExtractionOrder::Explicit;
    explicit_selection.paths = {authored.sources()[2].route, authored.sources()[0].route};
    need(emit_resource_file(extract_pe_resources(image, layout, headers(), explicit_selection).records()) == reordered,
         "Reordering/omission changed authored headers or copied a different record");
    const auto baseline = capture(testing::resource_inputs_image_fixture());
    for (std::size_t n = 0; n < authored.records().size(); ++n)
        need(authored.records()[n].payload == baseline.records()[n].payload &&
                 authored.sources()[n].payload_sha256 == baseline.sources()[n].payload_sha256 &&
                 authored.sources()[n].key == baseline.sources()[n].key,
             "Header authoring changed payload, key or language identity");
    auto bad = selection;
    bad.image_sha256.clear();
    refuses([&] { (void)extract_pe_resources(image, layout, headers(), bad); });
    bad.image_sha256 = std::string(64, '0');
    refuses([&] { (void)extract_pe_resources(image, layout, headers(), bad); });
    bad = selection;
    bad.header_overrides.push_back(bad.header_overrides.front());
    refuses([&] { (void)extract_pe_resources(image, layout, headers(), bad); });
    bad = selection;
    bad.order = ResourceExtractionOrder::Explicit;
    bad.paths = {{0x10, 0x38, 0x70}};
    refuses([&] { (void)extract_pe_resources(image, layout, headers(), bad); });
    bad = selection;
    bad.header_overrides[0].route[1] = 0xdead;
    refuses([&] { (void)extract_pe_resources(image, layout, headers(), bad); });
    ResourceExtractionLimits limits;
    limits.records = 1;
    refuses([&] { (void)extract_pe_resources(image, layout, headers(), selection, limits); });
    NativeTaskControl control;
    const auto replacement = parse_pe(testing::SyntheticPe{.imports = false}.build());
    control.progress = [&](const NativeTaskProgress&) {
        selection = {};
        image = replacement;
        control = {};
    };
    const auto retained = extract_pe_resources(image, layout, headers(), selection, {}, &control);
    need(emit_resource_file(retained.records()) == encoded && retained.sources()[2].header_override,
         "Callback replacement changed authored metadata or bytes");
}
void ambiguity_and_aliases()
{
    auto bytes = testing::resource_inputs_image_fixture();
    testing::put32(bytes, root + 0x40, 101);
    refuses([&] { (void)capture(bytes); });
    const auto chosen = capture(bytes, {ResourceExtractionOrder::Explicit, {{0x10, 0x40, 0x90}}});
    need(chosen.records().size() == 1 && chosen.records()[0].name.id == 101 && chosen.sources()[0].ambiguous_path &&
             chosen.records()[0].payload.size() == 4 && chosen.records()[0].payload.front() == std::byte{0x20},
         "Explicit ambiguous route lost its actual source");
    const auto duplicate =
        capture(bytes, {ResourceExtractionOrder::Explicit, {{0x10, 0x38, 0x70}, {0x10, 0x40, 0x90}}});
    need(duplicate.records().size() == 2 && duplicate.sources()[0].ambiguous_path &&
             duplicate.sources()[1].ambiguous_path &&
             parse_resource_file(emit_resource_file(duplicate.records())).statistics().duplicate_records == 2,
         "Explicit distinct duplicate paths acquired a winner");
    refuses(
        [&] { (void)capture(bytes, {ResourceExtractionOrder::Explicit, {{0x10, 0x38, 0x70}, {0x10, 0x38, 0x70}}}); });
    bytes = testing::resource_inputs_image_fixture();
    testing::put32(bytes, root + 0xd0, 0x2390);
    const auto alias = capture(bytes);
    need(alias.records().size() == 3 && alias.has_empty_or_tied_starts() &&
             alias.records()[0].payload == alias.records()[1].payload &&
             alias.sources()[0].key != alias.sources()[1].key,
         "Shared physical payload merged logical keys");
    bytes = testing::resource_inputs_image_fixture();
    testing::put32(bytes, root + 0x34, 0x80000060);
    const auto directory_alias = capture(bytes);
    need(directory_alias.records().size() == 3 &&
             directory_alias.sources()[1].data_index == directory_alias.sources()[2].data_index,
         "Shared data description collapsed paths");
    bytes = testing::resource_inputs_image_fixture();
    const auto size = parse_pe(bytes).image_size();
    testing::put32(bytes, root + 0xe0, size);
    testing::put32(bytes, root + 0xe4, 0);
    const auto empty = capture(bytes);
    need(empty.records().size() == 3 && empty.has_empty_or_tied_starts() && empty.records()[2].payload.empty(),
         "An empty payload invented backing or physical order");
}
void unsupported_and_backing()
{
    const auto nonrepresentable = testing::pe_resources_fixture();
    refuses([&] { (void)capture(nonrepresentable); }); // Named path contains an embedded NUL.
    need(capture(nonrepresentable, {ResourceExtractionOrder::Explicit, {{0x10, 0x30, 0x70}}}).records().size() == 1,
         "A selected supported path was blocked by an unrelated unsupported path");
    auto bytes = testing::resource_inputs_image_fixture();
    testing::put32(bytes, root + 0x10, 65536);
    refuses([&] { (void)capture(bytes); });
    bytes = testing::resource_inputs_image_fixture();
    testing::put16(bytes, root + 0x6c, 1);
    testing::put16(bytes, root + 0x6e, 0);
    testing::put32(bytes, root + 0x70, 0x80000140);
    refuses([&] { (void)capture(bytes); });
    bytes = testing::resource_inputs_image_fixture();
    testing::put32(bytes, root + 0xd0, 0x3200);
    refuses([&] { (void)capture(bytes); });
    need(capture(bytes, {ResourceExtractionOrder::Explicit, {{0x10, 0x30, 0xb0}}}).records().size() == 1,
         "An unrelated missing payload blocked explicit known content");
    bytes = testing::resource_inputs_image_fixture();
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 16, 0);
    testing::put32(bytes, root + 0xd0, 0x3000);
    refuses([&] { (void)capture(bytes); }); // Reserved storage is not initialized zero data.
    bytes = testing::resource_inputs_image_fixture();
    testing::put32(bytes, root + 0x14, 0xd0); // Early leaf.
    refuses([&] { (void)capture(bytes); });
    bytes = testing::resource_inputs_image_fixture();
    testing::put32(bytes, root + 0x74, 0x800000a0); // Extra directory level.
    refuses([&] { (void)capture(bytes); });
    for (const auto route : {ResourceRoute{0x11, 0x30, 0xb0}, ResourceRoute{0x10, 0x31, 0xb0},
                             ResourceRoute{0x10, 0x30, 0x70}, ResourceRoute{0xffffffff, 0, 0}})
        refuses([&] {
            (void)capture(testing::resource_inputs_image_fixture(), {ResourceExtractionOrder::Explicit, {route}});
        });
}
void split_backing()
{
    const auto original = testing::resource_inputs_image_fixture();
    std::vector<std::byte> bytes(0x1a00);
    std::copy_n(original.begin(), 0x400, bytes.begin());
    std::copy_n(original.begin() + 0x400, 0x400, bytes.begin() + 0x1400);
    std::copy_n(original.begin() + 0x800, 0x200, bytes.begin() + 0x1800);
    testing::put32(bytes, testing::SyntheticPe::section_table + 16, 0x1000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 40 + 20, 0x1400);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 20, 0x1800);
    testing::put32(bytes, 0x1600 + 0xc0, 0x1ffe);
    bytes[0x11fe] = std::byte{0xa1};
    bytes[0x11ff] = std::byte{0xb2};
    bytes[0x1400] = std::byte{0xc3};
    bytes[0x1401] = std::byte{0xd4};
    const auto image = parse_pe(bytes);
    need(!image.file_offset(Rva{0x1ffe}, 4), "Split-backing fixture unexpectedly fits one mapping");
    const auto result =
        extract_pe_resources(image, inspect_pe_resources(image), headers(), {ResourceExtractionOrder::DeclaredRva, {}});
    need(result.records().size() == 3 && result.records()[0].name.id == 101 &&
             result.records()[0].payload ==
                 std::vector<std::byte>{std::byte{0xa1}, std::byte{0xb2}, std::byte{0xc3}, std::byte{0xd4}},
         "Extraction assumed a contiguous file range for adjacent initialized mappings");
}
void header_backing_and_new_observation()
{
    auto bytes = testing::resource_inputs_image_fixture();
    std::array<std::byte, 0x200> resource{};
    std::copy_n(bytes.begin() + root, resource.size(), resource.begin());
    bytes.insert(bytes.begin() + 0x200, 0x200, std::byte{});
    testing::put32(bytes, testing::SyntheticPe::optional + 60, 0x400);
    const std::uint32_t raw[]{0x400, 0x600, 0xa00};
    for (unsigned n = 0; n < 3; ++n)
        testing::put32(bytes, testing::SyntheticPe::section_table + n * 40 + 20, raw[n]);
    std::copy(resource.begin(), resource.end(), bytes.begin() + 0x200);
    testing::put32(bytes, testing::SyntheticPe::directories + 16, 0x200);
    testing::put32(bytes, 0x200 + 0xc0, 0x390);
    testing::put32(bytes, 0x200 + 0xd0, 0x380);
    testing::put32(bytes, 0x200 + 0xe0, 0x3a0);
    const auto result = capture(bytes);
    need(result.records().size() == 3 && result.sources()[0].rva == 0x380 &&
             result.source_layout().directory().rva == 0x200 &&
             emit_resource_file(result.records()) == testing::resource_file_fixture(),
         "Header-backed payload extraction changed content or required a section");
    const auto image = parse_pe(testing::resource_inputs_image_fixture());
    PeResourceLimits low;
    low.payload_bytes = 0;
    const auto observed = inspect_pe_resources(image, low);
    need(observed.state() == PeResourceState::Complete && !observed.data_entries().empty() &&
             !observed.data_entries()[0].payload_sha256,
         "Hash-limited fixture has no complete graph/unknown payload");
    const auto captured = extract_pe_resources(image, observed, headers(), {ResourceExtractionOrder::DeclaredRva, {}});
    need(emit_resource_file(captured.records()) == testing::resource_file_fixture() &&
             !captured.source_layout().data_entries()[0].payload_sha256 &&
             captured.sources()[0].payload_sha256.size() == 64,
         "New owned observation was confused with earlier limited evidence");
}
void limits_and_ownership()
{
    auto image = parse_pe(testing::resource_inputs_image_fixture());
    auto layout = inspect_pe_resources(image);
    auto defaults = headers();
    ResourceExtractionSelection selection{ResourceExtractionOrder::DeclaredRva, {}};
    ResourceExtractionLimits limits;
    const auto baseline = extract_pe_resources(image, layout, defaults, selection);
    const auto expected = emit_resource_file(baseline.records());
    for (const auto field : {0, 1, 2, 3, 4}) {
        limits = {};
        if (field == 0)
            limits.payload_bytes = 11;
        if (field == 1)
            limits.records = 2;
        if (field == 2)
            limits.name_units = 4;
        if (field == 3)
            limits.working_bytes = 4096;
        if (field == 4)
            limits.work = 1;
        refuses([&] { (void)extract_pe_resources(image, layout, defaults, selection, limits); });
    }
    const auto absent = parse_pe(testing::SyntheticPe{.imports = false}.build());
    refuses([&] { (void)extract_pe_resources(absent, layout, defaults, selection); });
    refuses([&] { (void)extract_pe_resources(image, layout, defaults, {ResourceExtractionOrder::Explicit, {}}); });
    refuses([&] {
        (void)extract_pe_resources(image, layout, defaults,
                                   {ResourceExtractionOrder::Explicit, {{0x10, 0x30, 0xb0}}, absent.sha256()});
    });
    need(extract_pe_resources(absent, inspect_pe_resources(absent), defaults, selection).records().empty(),
         "Absent resource directory acquired records");
    refuses([&] { (void)extract_pe_resources(image, layout, defaults, {ResourceExtractionOrder::LookupTree, {{}}}); });
    refuses(
        [&] { (void)extract_pe_resources(image, layout, defaults, {static_cast<ResourceExtractionOrder>(99), {}}); });
    limits = {};
    const auto hash = image.sha256();
    NativeTaskControl control;
    bool callback = false;
    control.progress = [&](const NativeTaskProgress&) {
        callback = true;
        image = absent;
        layout = inspect_pe_resources(image);
        defaults = {};
        selection = {};
        limits.working_bytes = 4096;
        control = {};
    };
    const auto retained = extract_pe_resources(image, layout, defaults, selection, limits, &control);
    need(callback && retained.source_layout().sha256() == hash && retained.header_defaults() == headers() &&
             emit_resource_file(retained.records()) == expected,
         "Callback replacement changed retained resource bytes or source identity");
    image = parse_pe(testing::resource_inputs_image_fixture());
    layout = inspect_pe_resources(image);
    std::stop_source early;
    early.request_stop();
    control = {early.get_token()};
    bool precancelled = false;
    try {
        (void)extract_pe_resources(image, layout, headers(), {}, {}, &control);
    } catch (const TaskCancelled&) {
        precancelled = true;
    }
    need(precancelled, "Pre-cancellation was ignored");
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const NativeTaskProgress&) {
        control = {};
        stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)extract_pe_resources(image, layout, headers(), {}, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Callback replacement discarded extraction cancellation");
    control = {};
    control.progress = [](const NativeTaskProgress&) { throw std::logic_error("observer"); };
    bool propagated = false;
    try {
        (void)extract_pe_resources(image, layout, headers(), {}, {}, &control);
    } catch (const std::logic_error&) {
        propagated = true;
    }
    need(propagated, "Extraction swallowed an observer error");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"orders_and_fields", orders_and_fields},
        {"authored_headers_are_route_and_image_bound", authored_headers_are_route_and_image_bound},
        {"ambiguity_and_aliases", ambiguity_and_aliases},
        {"unsupported_and_backing", unsupported_and_backing},
        {"split_backing", split_backing},
        {"header_backing_and_new_observation", header_backing_and_new_observation},
        {"limits_and_ownership", limits_and_ownership},
    });
}
