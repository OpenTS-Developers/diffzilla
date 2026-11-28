#include "diff_pe_imports_fixture.hpp"
#include "diffzilla/diff_pe_imports.hpp"
#include <algorithm>
#include <iostream>
#include <random>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace
{
constexpr auto root = 0x2300u;
constexpr auto raw = testing::synthetic_at(root);
using ::diffzilla::test::need;
auto capture(const std::vector<std::byte>& bytes) { return inspect_pe_imports(parse_pe(bytes)); }
void records_and_comparison()
{
    const auto bytes = testing::pe_bound_imports_fixture();
    const auto layout = capture(bytes);
    const auto& bound = layout.bound();
    need(bound.state == PeImportState::Complete && bound.descriptor_count == 2ull && bound.forwarder_count == 2ull &&
             bound.directory == DataDirectory{root, 0x90} && bound.terminator_rva == root + 32 &&
             bound.reserved_fields_zero == true && bound.name_storage_overlaps_records == false,
         "Bound DLL groups or interleaved forwarders were lost");
    const auto& dll = bound.descriptors.at(0);
    need(dll.library == "KERNEL32.dll" && dll.timestamp == 0x11111111 && dll.name_offset == 0x40 &&
             dll.name_rva == root + 0x40 && dll.forwarders.size() == 2 && dll.forwarder_count == 2 &&
             dll.forwarders.at(0).library == "NTDLL.dll" && dll.forwarders.at(0).rva == root + 8 &&
             dll.forwarders.at(1).library == "ALT.dll" && bound.descriptors.at(1).library == "WSOCK32.dll",
         "Bound names used RVAs or a flat descriptor stride");
    need(read_imports(layout).size() == 3 && layout.normal().identities_complete && layout.delay().identities_complete,
         "Independent bound metadata changed explicit lookup identity");
    auto comparison = d::compare_pe_imports(layout, layout).bound;
    need(comparison.dll_order_equal == true && comparison.forwarder_order_equal == true &&
             comparison.timestamp_sequence_equal == true && comparison.record_fields_equal == true,
         "Identical bound records differed");
    auto changed = bytes;
    testing::put32(changed, raw + 8, 0x22222223);
    comparison = d::compare_pe_imports(layout, capture(changed)).bound;
    need(comparison.dll_order_equal == true && comparison.forwarder_order_equal == true &&
             comparison.timestamp_sequence_equal == false && comparison.record_fields_equal == false,
         "A timestamp change altered name-order evidence");
    changed = bytes;
    testing::put16(changed, raw + 12, 0x70);
    testing::put16(changed, raw + 20, 0x60);
    comparison = d::compare_pe_imports(layout, capture(changed)).bound;
    need(comparison.dll_order_equal == true && comparison.forwarder_order_equal == false &&
             comparison.timestamp_sequence_equal == true && comparison.record_fields_equal == false,
         "Forwarder order was flattened or hidden by equal timestamps");
    changed = bytes;
    testing::put16(changed, raw + 28, 0x40);
    const auto duplicate = capture(changed);
    need(duplicate.bound().descriptors.size() == 2 && duplicate.bound().descriptors.at(1).library == dll.library,
         "Duplicate bound DLL groups were deduplicated");
    const auto aliased = capture(testing::pe_bound_alias_fixture());
    need(aliased.bound().state == PeImportState::Complete && aliased.bound().name_storage_overlaps_records == true &&
             aliased.bound().descriptors.at(0).library == "D.dll" &&
             aliased.bound().descriptors.at(1).library == "Other.dll" &&
             d::compare_pe_imports(aliased, aliased).bound.dll_order_equal == true,
         "Explicit DLL-name/record aliases lost either observed role");
    changed = bytes;
    testing::put32(changed, raw, 0x00612e62); // "b.a" at table-relative offset zero.
    testing::put16(changed, raw + 4, 0);
    testing::put16(changed, raw + 12, 0);
    const auto at_zero = capture(changed);
    need(at_zero.bound().state == PeImportState::Complete && at_zero.bound().name_storage_overlaps_records == true &&
             at_zero.bound().descriptors.at(0).library == "b.a" &&
             at_zero.bound().descriptors.at(0).forwarders.at(0).library == "b.a",
         "A valid zero relative offset was treated as an absent DLL name");
    changed = bytes;
    testing::put16(changed, raw + 14, 5);
    const auto reserved = capture(changed);
    comparison = d::compare_pe_imports(layout, reserved).bound;
    need(reserved.bound().state == PeImportState::Complete && reserved.bound().reserved_fields_zero == false &&
             reserved.bound().descriptors.at(0).forwarders.at(0).reserved == 5 && comparison.dll_order_equal == true &&
             comparison.timestamp_sequence_equal == true && comparison.record_fields_equal == false,
         "Reserved fields were assigned meaning or silently discarded");
    changed = bytes;
    changed.at(raw + 0x60) = std::byte{0xff};
    const auto raw_names = capture(changed);
    need(static_cast<unsigned char>(raw_names.bound().descriptors.at(0).forwarders.at(0).library.at(0)) == 0xff,
         "Bound DLL bytes passed through the system code page");
}
void refusals_and_limits()
{
    const auto original = testing::pe_bound_imports_fixture();
    auto check = [&](auto mutate, PeImportState state) {
        auto bytes = original;
        mutate(bytes);
        const auto layout = capture(bytes);
        const auto& bound = layout.bound();
        need(bound.state == state && bound.descriptors.empty() && !bound.descriptor_count && !bound.forwarder_count &&
                 !bound.terminator_rva && !bound.reserved_fields_zero.has_value() &&
                 !bound.name_storage_overlaps_records.has_value() &&
                 !d::compare_pe_imports(layout, layout).bound.dll_order_equal.has_value(),
             "Refused bound component retained partial authority or established equality");
        need(layout.normal().import_count == 3ull && layout.delay().import_count == 2ull &&
                 read_imports(layout).size() == 3,
             "Bound failure erased independently backed import identities");
    };
    check(
        [](auto& b) {
            testing::put16(b, raw + 4, 0);
            testing::put32(b, raw, 0);
        },
        PeImportState::Malformed);
    check([](auto& b) { testing::put16(b, raw + 12, 0x90); }, PeImportState::Malformed);
    check([](auto& b) { testing::put16(b, raw + 4, 0x90); }, PeImportState::Malformed);
    check([](auto& b) { testing::put16(b, raw + 6, 65535); }, PeImportState::Malformed);
    check([](auto& b) { testing::put32(b, testing::SyntheticPe::directories + 11 * 8 + 4, 32); },
          PeImportState::Malformed);
    check(
        [](auto& b) {
            testing::put16(b, raw + 20, 0x8f);
            b.at(raw + 0x8f) = std::byte{'A'};
        },
        PeImportState::Malformed);
    check([](auto& b) { testing::put32(b, testing::SyntheticPe::directories + 11 * 8, 0x3500); },
          PeImportState::MissingBacking);
    auto bytes = original;
    d::PeImportLimits limits;
    limits.descriptors = 3;
    auto layout = inspect_pe_imports(parse_pe(bytes), limits);
    need(layout.bound().state == PeImportState::Limited && layout.bound().descriptors.empty() &&
             layout.normal().import_count == 3ull && layout.delay().import_count == 2ull,
         "Bound records escaped global descriptor admission or erased earlier components");
    limits = {};
    limits.entries = 12;
    need(inspect_pe_imports(parse_pe(bytes), limits).bound().state == PeImportState::Limited,
         "Bound forwarders escaped entry admission");
    limits = {};
    limits.name_bytes = 8;
    layout = inspect_pe_imports(parse_pe(bytes), limits);
    need(layout.bound().state == PeImportState::Limited && layout.bound().descriptors.empty(),
         "Bound name limit returned partial declarations");
    bytes = original;
    std::fill_n(bytes.begin() + raw, 40, std::byte{});
    layout = capture(bytes);
    need(layout.bound().state == PeImportState::Complete && layout.bound().descriptor_count == 0ull &&
             layout.bound().terminator_rva == root,
         "An established empty bound table became missing evidence");
    const auto absent = capture(testing::pe_imports_fixture());
    need(absent.bound().state == PeImportState::NotPresent && absent.bound().descriptor_count == 0ull,
         "Absent bound directory acquired records");
    // Offsets are unsigned WORDs. A name above 0x7fff must remain supported.
    bytes = original;
    bytes.resize(0x10600);
    testing::put32(bytes, testing::SyntheticPe::section_table + 40 + 8, 0x10000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 40 + 16, 0x10000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 12, 0x20000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 20, 0x10400);
    testing::put32(bytes, testing::SyntheticPe::optional + 56, 0x21000);
    testing::put32(bytes, testing::SyntheticPe::directories + 11 * 8 + 4, 0x8100);
    std::fill_n(bytes.begin() + raw, 40, std::byte{});
    testing::put32(bytes, raw, 1);
    testing::put16(bytes, raw + 4, 0x8000);
    testing::put_text(bytes, testing::synthetic_at(root + 0x8000), "HIGH.dll");
    layout = capture(bytes);
    need(layout.bound().state == PeImportState::Complete && layout.bound().descriptors.at(0).library == "HIGH.dll" &&
             layout.bound().descriptors.at(0).name_offset == 0x8000,
         "High-bit bound name offset became signed");
}
void callbacks_and_corruptions()
{
    auto image = parse_pe(testing::pe_bound_imports_fixture());
    const auto original_hash = image.sha256();
    const auto empty = parse_pe(testing::SyntheticPe{.imports = false}.build());
    PeImportLimits limits;
    NativeTaskControl control;
    control.progress = [&](const auto& p) {
        if (p.phase == "pe-import-bound-descriptors") {
            image = empty;
            limits.entries = 1;
        }
    };
    auto layout = inspect_pe_imports(image, limits, &control);
    need(layout.sha256() == original_hash && layout.bound().descriptor_count == 2ull,
         "Bound callbacks changed the owned source or limits");
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const auto& p) {
        if (p.phase == "pe-import-bound-descriptors")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)inspect_pe_imports(parse_pe(testing::pe_bound_imports_fixture()), {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Bound import capture ignored cancellation");
    control = {};
    control.progress = [](const auto& p) {
        if (p.phase == "pe-import-bound-descriptors")
            throw std::runtime_error("bound observer");
    };
    bool observer = false;
    try {
        (void)inspect_pe_imports(parse_pe(testing::pe_bound_imports_fixture()), {}, &control);
    } catch (const std::runtime_error& e) {
        observer = std::string_view(e.what()) == "bound observer";
    }
    need(observer, "Bound observer failure became an in-band metadata refusal");
    const auto original = testing::pe_bound_imports_fixture();
    std::mt19937 random(0xfd4dd22);
    limits = {};
    limits.entries = 64;
    limits.descriptors = 16;
    limits.name_bytes = 128;
    limits.work = 8192;
    for (unsigned n = 0; n < 500; ++n) {
        auto bytes = original;
        bytes.at(raw + random() % 0x90) ^= std::byte(static_cast<unsigned char>(random() % 255 + 1));
        const auto capture = inspect_pe_imports(parse_pe(bytes), limits);
        if (capture.bound().state != PeImportState::Complete)
            need(capture.bound().descriptors.empty() && !capture.bound().descriptor_count &&
                     !capture.bound().forwarder_count,
                 "Corrupt bound component retained partial authority");
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"records_and_comparison", records_and_comparison},
        {"refusals_and_limits", refusals_and_limits},
        {"callbacks_and_corruptions", callbacks_and_corruptions},
    });
}
