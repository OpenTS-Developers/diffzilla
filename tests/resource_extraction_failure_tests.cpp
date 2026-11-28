#include "diffzilla/resource_extraction.hpp"
#include "resource_inputs_fixture.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <iostream>
#include <optional>
#ifdef _DEBUG
#error Run extraction allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace
{
void need(bool value, const char* reason)
{
    if (!value)
        throw std::runtime_error(reason);
}
std::string fingerprint(const ResourceExtraction& value)
{
    const auto bytes = emit_resource_file(value.records());
    std::string out(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    const auto add = [&](auto n) { out += ':' + std::to_string(n); };
    out += value.source_layout().sha256();
    add(value.retained_bytes());
    add(static_cast<int>(value.order()));
    add(value.has_empty_or_tied_starts());
    for (const auto& source : value.sources()) {
        for (const auto offset : source.route)
            add(offset);
        add(source.data_index);
        add(source.rva);
        add(source.size);
        add(source.codepage);
        add(source.reserved);
        add(source.ambiguous_path);
        add(source.header_override);
        add(source.key.size());
        out += source.key;
        out += source.payload_sha256;
    }
    return out;
}
std::uint64_t sweep(const PeImage& image, const ResourceExtractionSelection& selection)
{
    const auto layout = inspect_pe_resources(image);
    begin_allocations();
    const auto baseline = extract_pe_resources(image, layout, {0, 0, 0, 0x30}, selection);
    const auto allocation = end_allocations();
    const auto expected = fingerprint(baseline);
    need(allocation.calls < 1000, "Unexpected extraction allocation scale");
    std::uint64_t refused = 0;
    for (std::uint64_t position = 0; position <= allocation.calls; ++position) {
        std::optional<ResourceExtraction> actual;
        bool failed = false;
        fail_allocation_after(position);
        try {
            actual = extract_pe_resources(image, layout, {0, 0, 0, 0x30}, selection);
        } catch (const std::bad_alloc&) {
            failed = true;
        } catch (...) {
            end_allocation_failure();
            throw;
        }
        const bool injected = end_allocation_failure();
        need(injected == failed, "Extraction allocation error became partial success");
        if (failed)
            ++refused;
        else
            need(actual && fingerprint(*actual) == expected, "Extraction returned partial provenance/bytes");
        need(fingerprint(extract_pe_resources(image, layout, {0, 0, 0, 0x30}, selection)) == expected,
             "Failed extraction changed caller evidence");
    }
    need(refused == allocation.calls, "Missed an extraction allocation position");
    return refused;
}
void overlay_traffic()
{
    auto bytes = testing::resource_inputs_image_fixture();
    bytes.resize(16 * 1024 * 1024, std::byte{0x55});
    const auto image = parse_pe(std::move(bytes));
    const auto layout = inspect_pe_resources(image);
    begin_allocations();
    const auto result = extract_pe_resources(image, layout, {}, {ResourceExtractionOrder::DeclaredRva, {}});
    const auto counts = end_allocations();
    need(result.records().size() == 3 && counts.requested_bytes < 128 * 1024,
         "Small-resource extraction copied the 16 MiB executable");
    std::cout << "16 MiB PE extraction traffic=" << counts.requested_bytes << '\n';
}
PeImage large_payload()
{
    const auto original = testing::resource_inputs_image_fixture();
    constexpr auto payload = 2 * 1024 * 1024;
    std::vector<std::byte> bytes(payload + 0xa00, std::byte{0x6a});
    std::copy_n(original.begin(), 0x800, bytes.begin());
    std::copy_n(original.begin() + 0x800, 0x200, bytes.begin() + payload + 0x800);
    testing::put32(bytes, testing::SyntheticPe::optional + 56, 0x401000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 40 + 16, payload + 0x400);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 12, 0x400000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 20, payload + 0x800);
    const auto root = testing::synthetic_at(0x2200);
    testing::put32(bytes, root + 0xc0, 0x2400);
    testing::put32(bytes, root + 0xc4, payload);
    return parse_pe(std::move(bytes));
}
void payload_traffic(const PeImage& image)
{
    const auto layout = inspect_pe_resources(image);
    const ResourceExtractionSelection selection{ResourceExtractionOrder::Explicit,
                                                {{0x10, 0x38, 0x70}},
                                                image.sha256(),
                                                {{{0x10, 0x38, 0x70}, {1, 2, 3, 0x1030}}}};
    begin_allocations();
    const auto result = extract_pe_resources(image, layout, {}, selection);
    const auto counts = end_allocations();
    need(result.records().size() == 1 && result.records()[0].payload.size() == 2 * 1024 * 1024 &&
             counts.requested_bytes < 2 * 1024 * 1024 + 128 * 1024,
         "Extraction made another large payload/image copy");
    ResourceExtractionLimits limits;
    limits.payload_bytes = 2 * 1024 * 1024 - 1;
    bool refused = false;
    begin_allocations();
    try {
        (void)extract_pe_resources(image, layout, {}, selection, limits);
    } catch (const ExportLimitError&) {
        refused = true;
    }
    const auto failure = end_allocations();
    need(refused && failure.requested_bytes < 128 * 1024, "Extraction copied a payload before quota refusal");
    auto invalid = selection;
    invalid.header_overrides.front().route[1] = 0xdead;
    refused = false;
    begin_allocations();
    try {
        (void)extract_pe_resources(image, layout, {}, invalid);
    } catch (const ValidationError&) {
        refused = true;
    }
    const auto unknown = end_allocations();
    need(refused && unknown.requested_bytes < 128 * 1024, "Unselected override copied a payload before refusal");
    std::cout << "2 MiB payload extraction traffic=" << counts.requested_bytes
              << "; admission-refusal traffic=" << failure.requested_bytes << '\n';
}
} // namespace
int main()
{
    try {
        const auto image = parse_pe(testing::resource_inputs_image_fixture());
        auto bytes = testing::resource_inputs_image_fixture();
        testing::put32(bytes, testing::synthetic_at(0x2200) + 0x40, 101);
        const auto ambiguous = parse_pe(std::move(bytes));
        const auto large = large_payload();
        const auto faults =
            sweep(image, {ResourceExtractionOrder::LookupTree, {}}) +
            sweep(image, {ResourceExtractionOrder::DeclaredRva, {}}) +
            sweep(ambiguous,
                  {ResourceExtractionOrder::Explicit, {{0x10, 0x38, 0x70}, {0x10, 0x40, 0x90}}, ambiguous.sha256()}) +
            sweep(large, {ResourceExtractionOrder::Explicit, {{0x10, 0x38, 0x70}}, large.sha256()}) +
            sweep(image, {ResourceExtractionOrder::DeclaredRva,
                          {},
                          image.sha256(),
                          {{{0x10, 0x40, 0x90}, {1, 2, 3, 0x1030}}, {{0x10, 0x30, 0xb0}, {4, 5, 6, 0}}}}) +
            sweep(large, {ResourceExtractionOrder::Explicit,
                          {{0x10, 0x38, 0x70}},
                          large.sha256(),
                          {{{0x10, 0x38, 0x70}, {1, 2, 3, 0x1030}}}});
        overlay_traffic();
        payload_traffic(large);
        std::cout << "Resource extraction allocation faults=" << faults << "; passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
