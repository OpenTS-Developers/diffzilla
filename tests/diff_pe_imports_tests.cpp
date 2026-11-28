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
    need(bad, "Invalid import limits were accepted");
}
void ordinary()
{
    const auto image = parse_pe(testing::SyntheticPe{}.build());
    const auto layout = d::inspect_pe_imports(image);
    const auto& table = layout.normal();
    need(layout.sha256() == image.sha256() && table.state == d::PeImportState::Complete &&
             table.descriptor_count == 2ull && table.import_count == 3ull && table.identities_complete &&
             table.iat_slots_unique && table.terminator_rva == 0x2028u,
         "Ordinary import grouping or source identity was lost");
    const auto& kernel = table.descriptors.at(0);
    need(kernel.library == "KERNEL32.dll" && kernel.index == 0 && kernel.lookup_rva == 0x2040 &&
             kernel.iat_rva == 0x2060 && kernel.symbols.size() == 2 &&
             kernel.identity_basis == d::PeImportIdentityBasis::LookupTable &&
             kernel.lookup_terminator_rva == 0x2048u && kernel.iat_terminator_rva == 0x2068u,
         "Descriptor order or actual lookup/IAT placement was lost");
    need(kernel.symbols.at(0).kind == d::PeImportedSymbolKind::Name && kernel.symbols.at(0).name == "GetStdHandle" &&
             kernel.symbols.at(0).hint_name_rva == 0x2080u && kernel.symbols.at(0).iat_rva == 0x2060 &&
             kernel.symbols.at(0).iat_value == 0x2080u,
         "Name evidence was confused with an IAT address");
    need(table.descriptors.at(1).symbols.at(0).ordinal == 23 &&
             table.descriptors.at(1).symbols.at(0).kind == d::PeImportedSymbolKind::Ordinal,
         "Ordinal import was interpreted as a name pointer");
    const auto& iat = layout.declared_iat();
    need(iat.state == d::PeImportState::Complete && iat.slot_count == 6ull && iat.words.size() == 6 &&
             iat.words.at(2).value == 0u && iat.words.at(3).value == 0u && iat.words.at(4).rva == 0x2070,
         "Declared IAT lost nulls, gaps or physical order");
    need(layout.delay().state == d::PeImportState::NotPresent && layout.delay().descriptor_count == 0ull,
         "An absent delay table acquired records");
    const auto comparison = d::compare_pe_imports(layout, layout);
    need(comparison.normal.dll_order_equal == true && comparison.normal.lookup_import_order_equal == true &&
             comparison.normal.physical_iat_import_order_equal == true &&
             comparison.normal.iat_slot_rvas_equal == true && comparison.normal.iat_raw_values_equal == true &&
             comparison.normal.descriptor_fields_equal == true && comparison.declared_iat_values_equal == true,
         "Identical imports differ");
    auto moved = std::move(layout);
    need(moved.sha256() == layout.sha256(), "Moving a sealed import handle invalidated the source");
}
void delayed()
{
    const auto modern = d::inspect_pe_imports(parse_pe(testing::pe_imports_fixture()));
    const auto legacy = d::inspect_pe_imports(parse_pe(testing::pe_imports_fixture(true)));
    const auto& table = modern.delay();
    need(table.state == d::PeImportState::Complete && table.descriptor_count == 1ull && table.import_count == 2ull,
         "Delay imports were not retained independently");
    const auto& a = table.descriptors.at(0);
    const auto& b = legacy.delay().descriptors.at(0);
    need(a.library == "DELAY.dll" && a.addresses_are_rvas && !b.addresses_are_rvas && a.name_rva == 0x2280 &&
             b.name_rva == a.name_rva && a.lookup_rva == 0x22a0 && a.iat_rva == 0x3040 && b.iat_rva == a.iat_rva &&
             a.module_value == 0u && a.symbols.at(0).name == "DelayedFunction" &&
             b.symbols.at(0).name == a.symbols.at(0).name && a.symbols.at(0).hint == 7 &&
             a.symbols.at(1).ordinal == 19 && a.symbols.at(0).iat_value == 0x401040u &&
             a.symbols.at(0).bound_value == 0x71001000u && a.symbols.at(1).unload_value == 0x401060u &&
             b.symbols.at(0).lookup_value == 0x4022c0,
         "Delay pointers, function values or optional table observations were normalized incorrectly");
    const auto order = d::compare_pe_imports(modern, legacy);
    need(order.delay.dll_order_equal == true && order.delay.lookup_import_order_equal == true &&
             order.delay.physical_iat_import_order_equal == true && order.delay.iat_slot_rvas_equal == true &&
             order.delay.iat_raw_values_equal == true && order.delay.descriptor_fields_equal == false,
         "Legacy/current delay structure differences changed observed import identity");
}
void ordering()
{
    const auto original = testing::SyntheticPe{}.build();
    const auto baseline = d::inspect_pe_imports(parse_pe(original));
    auto bytes = original;
    std::swap_ranges(bytes.begin() + 0x400, bytes.begin() + 0x414, bytes.begin() + 0x414);
    auto changed = d::inspect_pe_imports(parse_pe(bytes));
    auto order = d::compare_pe_imports(baseline, changed);
    need(order.normal.dll_order_equal == false && order.normal.lookup_import_order_equal == false &&
             order.normal.physical_iat_import_order_equal == true && order.declared_iat_values_equal == true,
         "Descriptor order was merged with physical IAT order");
    bytes = original;
    testing::put32(bytes, 0x410, 0x2070);
    testing::put32(bytes, 0x424, 0x2060);
    testing::put32(bytes, 0x460, 0x80000017);
    testing::put32(bytes, 0x464, 0);
    testing::put32(bytes, 0x468, 0);
    testing::put32(bytes, 0x470, 0x2080);
    testing::put32(bytes, 0x474, 0x2090);
    testing::put32(bytes, 0x478, 0);
    testing::put32(bytes, testing::SyntheticPe::table_directory + 4, 32);
    changed = d::inspect_pe_imports(parse_pe(bytes));
    order = d::compare_pe_imports(baseline, changed);
    need(order.normal.dll_order_equal == true && order.normal.lookup_import_order_equal == true &&
             order.normal.physical_iat_import_order_equal == false && order.normal.iat_slot_rvas_equal == false &&
             order.declared_iat_geometry_equal == false,
         "IAT placement/order differences were hidden by unchanged lookup names");
    bytes = original;
    testing::put16(bytes, 0x480, 99);
    order = d::compare_pe_imports(baseline, d::inspect_pe_imports(parse_pe(bytes)));
    need(order.normal.lookup_import_order_equal == true && order.normal.lookup_hint_sequence_equal == false,
         "A hint difference changed import identity or disappeared");
    bytes = original;
    bytes[0x4a0] = std::byte{'k'};
    order = d::compare_pe_imports(baseline, d::inspect_pe_imports(parse_pe(bytes)));
    need(order.normal.dll_order_equal == false, "Raw DLL-name case was normalized");
}
void opaque_and_aliases()
{
    auto bytes = testing::SyntheticPe{}.build();
    const auto baseline = d::inspect_pe_imports(parse_pe(bytes));
    testing::put32(bytes, 0x400, 0);
    auto fallback = d::inspect_pe_imports(parse_pe(bytes));
    need(fallback.normal().descriptors.at(0).identity_basis == d::PeImportIdentityBasis::UnboundIat &&
             fallback.normal().descriptors.at(0).symbols.at(0).name == "GetStdHandle" &&
             d::compare_pe_imports(baseline, fallback).normal.lookup_import_order_equal == true,
         "Supported unbound IAT fallback lost its provenance or identity");
    testing::put32(bytes, 0x404, 1);
    // These values happen to be valid name RVAs. Binding context still makes
    // them opaque, so their arithmetic coincidence cannot establish names.
    auto bound = d::inspect_pe_imports(parse_pe(bytes));
    need(bound.normal().state == d::PeImportState::Complete && !bound.normal().identities_complete &&
             bound.normal().descriptors.at(0).symbols.at(0).kind == d::PeImportedSymbolKind::Unknown &&
             bound.normal().descriptors.at(0).symbols.at(0).name.empty() &&
             !d::compare_pe_imports(baseline, bound).normal.lookup_import_order_equal,
         "Bound IAT values were guessed as names");
    testing::put32(bytes, 0x450, 0x80000018);
    bound = d::inspect_pe_imports(parse_pe(bytes));
    need(d::compare_pe_imports(baseline, bound).normal.lookup_import_order_equal == false,
         "A known difference was lost behind another opaque import");
    bytes = testing::SyntheticPe{}.build();
    testing::put32(bytes, 0x400, 0);
    testing::put32(bytes, 0x404, 1);
    testing::put32(bytes, 0x460, 0);
    const auto empty = d::inspect_pe_imports(parse_pe(bytes));
    need(empty.normal().identities_complete && empty.normal().descriptors.at(0).symbols.empty(),
         "An empty opaque table falsely claimed unknown import identities");
    bytes = testing::SyntheticPe{}.build();
    testing::put32(bytes, 0x414, 0x2040);
    testing::put32(bytes, 0x424, 0x2060);
    const auto alias = d::inspect_pe_imports(parse_pe(bytes));
    const auto order = d::compare_pe_imports(alias, alias);
    need(alias.normal().state == d::PeImportState::Complete && !alias.normal().iat_slots_unique &&
             !order.normal.physical_iat_import_order_equal.has_value() && order.normal.iat_slot_rvas_equal == true &&
             order.normal.iat_raw_values_equal == true,
         "Conflicting named claims were deduplicated into a physical identity");
    testing::put32(bytes, 0x420, 0x20a0);
    const auto repeated = d::inspect_pe_imports(parse_pe(bytes));
    std::fill_n(bytes.begin() + 0x414, 20, std::byte{});
    const auto single = d::inspect_pe_imports(parse_pe(bytes));
    const auto reduced = d::compare_pe_imports(repeated, single);
    need(repeated.normal().descriptor_count == 2ull && repeated.normal().import_count == 4ull &&
             single.normal().descriptor_count == 1ull && single.normal().import_count == 2ull &&
             reduced.normal.dll_order_equal == false && reduced.normal.lookup_import_order_equal == false &&
             reduced.normal.physical_iat_import_order_equal == true && reduced.normal.iat_raw_values_equal == true,
         "Physical alias agreement collapsed logical groups or was discarded as ambiguous");
}
void bound_lookup_aliases()
{
    const auto original = testing::SyntheticPe{}.build();
    const auto baseline = d::inspect_pe_imports(parse_pe(original));
    auto bytes = original;
    testing::put32(bytes, 0x400, 0x2060);
    // An optimized unbound image may explicitly share lookup/IAT storage.
    auto layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.normal().state == d::PeImportState::Complete &&
             layout.normal().descriptors.at(0).symbols.at(0).name == "GetStdHandle",
         "Unbound shared lookup storage lost declared names");
    testing::put32(bytes, 0x404, 1);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    const auto& shared = layout.normal().descriptors.at(0);
    need(layout.normal().state == d::PeImportState::Complete && !layout.normal().identities_complete &&
             shared.identity_basis == d::PeImportIdentityBasis::AddressStorageAlias &&
             shared.symbols.at(0).kind == d::PeImportedSymbolKind::Unknown &&
             !d::compare_pe_imports(baseline, layout).normal.lookup_import_order_equal.has_value(),
         "A bound lookup/IAT alias guessed names from coincidental RVAs");
    // Partial overlap keeps the safe first lookup word and withholds the second.
    testing::put32(bytes, 0x410, 0x2064);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    const auto& partial = layout.normal().descriptors.at(0);
    need(layout.normal().state == d::PeImportState::Complete && partial.symbols.at(0).name == "GetStdHandle" &&
             partial.symbols.at(1).kind == d::PeImportedSymbolKind::Unknown &&
             partial.symbols.at(1).identity_basis == d::PeImportIdentityBasis::AddressStorageAlias,
         "Partial address-storage overlap either invented or discarded independent name evidence");
    bytes = testing::pe_imports_fixture();
    // Delay IAT values are addresses even before binding. The overlapping INT
    // therefore remains opaque despite values that look like valid name RVAs.
    testing::put32(bytes, 0x610, 0x3040);
    testing::put32(bytes, 0x840, 0x22c0);
    testing::put32(bytes, 0x844, 0x80000013);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.delay().state == d::PeImportState::Complete &&
             layout.delay().descriptors.at(0).symbols.at(0).kind == d::PeImportedSymbolKind::Unknown &&
             layout.delay().descriptors.at(0).symbols.at(1).kind == d::PeImportedSymbolKind::Unknown &&
             !layout.delay().descriptors.at(0).symbols.at(1).ordinal.has_value() &&
             layout.delay().descriptors.at(0).identity_basis == d::PeImportIdentityBasis::AddressStorageAlias &&
             layout.normal().identities_complete,
         "Delay address slots were decoded as names or invalidated independent ordinary imports");
    // A named-lookup failure is atomic, while the already captured IAT remains.
    bytes = testing::pe_imports_fixture();
    testing::put32(bytes, 0x440, 0x3500);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.normal().state != d::PeImportState::Complete && layout.normal().descriptors.empty() &&
             layout.delay().state == d::PeImportState::Complete &&
             layout.declared_iat().state == d::PeImportState::Complete,
         "Identity decoding failure retained partial authority or discarded independent raw evidence");
}
void reserved_address_storage()
{
    for (const bool legacy : {false, true}) {
        const auto image = parse_pe(testing::pe_reserved_iat_fixture(legacy));
        const auto layout = d::inspect_pe_imports(image);
        const auto& normal = layout.normal();
        const auto& delay = layout.delay();
        need(normal.state == d::PeImportState::Complete && normal.identities_complete && normal.import_count == 3ull &&
                 !normal.iat_values_complete && delay.state == d::PeImportState::Complete &&
                 delay.identities_complete && delay.import_count == 2ull && !delay.iat_values_complete,
             "Reserved IAT storage discarded backed lookup identities");
        const auto& dll = normal.descriptors.at(0);
        need(dll.symbols.at(0).name == "GetStdHandle" && dll.symbols.at(0).iat_rva == 0x3200 &&
                 !dll.symbols.at(0).iat_value && !dll.iat_values_complete && dll.iat_terminator_rva == 0x3208 &&
                 !dll.iat_terminator_value && delay.descriptors.at(0).symbols.at(0).name == "DelayedFunction",
             "Reserved IAT word or terminator became a synthesized zero");
        const auto& declared = layout.declared_iat();
        need(declared.state == d::PeImportState::Complete && declared.slot_count == 6ull && !declared.values_complete &&
                 declared.words.at(4).rva == 0x3210 &&
                 std::ranges::all_of(declared.words, [](const auto& word) { return !word.value; }),
             "Declared IAT lost reserved geometry or claimed observed values");
        const auto order = d::compare_pe_imports(layout, layout);
        need(order.normal.lookup_import_order_equal == true && order.normal.physical_iat_import_order_equal == true &&
                 order.normal.iat_slot_rvas_equal == true && !order.normal.iat_raw_values_equal.has_value() &&
                 !order.delay.iat_raw_values_equal.has_value() && order.declared_iat_geometry_equal == true &&
                 !order.declared_iat_values_equal.has_value(),
             "Two missing IAT values compared equal");
        const auto mapped = read_imports(layout);
        need(mapped.size() == 3 && mapped.at(0).name == "GetStdHandle" && mapped.at(0).slot == Rva{0x3200} &&
                 import_address_table(layout) == ImageRange{Rva{0x3200}, 0x3218},
             "Known import identity required fabricated IAT bytes for mapping");
    }
    auto bytes = testing::pe_reserved_iat_fixture();
    // A DWORD can straddle initialized and reserved storage; neither its value
    // nor a zero terminator is then established by the file.
    testing::put32(bytes, testing::SyntheticPe::kernel_descriptor + 16, 0x31fe);
    auto layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.normal().state == d::PeImportState::Complete &&
             !layout.normal().descriptors.at(0).symbols.at(0).iat_value,
         "A partly backed IAT word was decoded as an observed value");
    // A known mismatch still wins over other unavailable words.
    testing::put32(bytes, testing::SyntheticPe::table_directory, 0x31fc);
    testing::put32(bytes, testing::SyntheticPe::table_directory + 4, 8);
    const auto left = d::inspect_pe_imports(parse_pe(bytes));
    testing::put32(bytes, 0x9fc, 0x12345678);
    const auto right = d::inspect_pe_imports(parse_pe(bytes));
    need(d::compare_pe_imports(left, right).declared_iat_values_equal == false,
         "Unavailable word hid an established raw mismatch");
    testing::put32(bytes, testing::SyntheticPe::table_directory + 4, 4);
    need(d::compare_pe_imports(left, d::inspect_pe_imports(parse_pe(bytes))).declared_iat_values_equal == false,
         "Reserved-word uncertainty hid a different slot count");
    bytes = testing::pe_reserved_iat_fixture();
    testing::put32(bytes, testing::SyntheticPe::kernel_descriptor, 0);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.normal().state == d::PeImportState::MissingBacking && !layout.normal().iat_values_complete,
         "Reserved IAT fallback guessed a lookup terminator or names");
    bytes = testing::pe_reserved_iat_fixture();
    testing::put32(bytes, testing::SyntheticPe::kernel_descriptor + 16, 0x3500);
    testing::put32(bytes, testing::SyntheticPe::table_directory, 0x3500);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.normal().state == d::PeImportState::MissingBacking &&
             layout.declared_iat().state == d::PeImportState::MissingBacking && !layout.declared_iat().values_complete,
         "A SizeOfImage gap was admitted as allocated reserved storage");
}
void diagnostics()
{
    auto bytes = testing::pe_imports_fixture();
    testing::put32(bytes, testing::SyntheticPe::import_directory + 4, 40);
    auto layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.normal().state == d::PeImportState::Malformed && !layout.normal().descriptor_count &&
             layout.normal().descriptors.empty() && layout.delay().state == d::PeImportState::Complete &&
             layout.declared_iat().state == d::PeImportState::Complete,
         "An unterminated descriptor table published partial authority or discarded another component");
    bytes = testing::pe_imports_fixture();
    testing::put32(bytes, 0x600, 2);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.delay().state == d::PeImportState::Unsupported && layout.normal().state == d::PeImportState::Complete &&
             !d::compare_pe_imports(layout, layout).delay.dll_order_equal,
         "Unsupported delay attributes became a successful empty comparison");
    bytes = testing::pe_imports_fixture(true);
    testing::put32(bytes, 0x604, 0x2280);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.delay().state == d::PeImportState::Malformed, "Legacy pointers were read as RVAs");
    bytes = testing::pe_imports_fixture();
    testing::put32(bytes, 0x440, 0x80010001);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.normal().state == d::PeImportState::Malformed && !layout.normal().import_count,
         "Reserved ordinal bits were silently ignored");
    bytes = testing::pe_imports_fixture();
    testing::put32(bytes, testing::SyntheticPe::table_directory + 4, 23);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.declared_iat().state == d::PeImportState::Malformed && !layout.declared_iat().slot_count &&
             layout.declared_iat().words.empty() && layout.normal().state == d::PeImportState::Complete,
         "A malformed declared IAT replaced known descriptor evidence");
    bytes = testing::pe_imports_fixture();
    testing::put32(bytes, 0x400, 0x3500);
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(layout.normal().state == d::PeImportState::MissingBacking && layout.normal().descriptors.empty(),
         "Missing initialized backing became fake zero slots");
    bytes = testing::pe_imports_fixture();
    bytes[0x482] = std::byte{0xff};
    layout = d::inspect_pe_imports(parse_pe(bytes));
    need(static_cast<unsigned char>(layout.normal().descriptors.at(0).symbols.at(0).name.at(0)) == 0xff &&
             d::compare_pe_imports(layout, layout).normal.lookup_import_order_equal == true,
         "Raw import-name bytes were decoded through a locale or substituted");
}
void limits_and_ownership()
{
    const auto bytes = testing::pe_imports_fixture();
    auto image = parse_pe(bytes);
    const auto original_hash = image.sha256();
    testing::SyntheticPe none;
    none.imports = false;
    const auto replacement = parse_pe(none.build());
    d::PeImportLimits limits;
    NativeTaskControl control;
    control.progress = [&](const auto& progress) {
        if (progress.phase == "pe-import-image-owned") {
            image = replacement;
            limits.entries = 1;
        }
    };
    const auto owned = d::inspect_pe_imports(image, limits, &control);
    need(owned.sha256() == original_hash && owned.normal().import_count == 3ull && owned.delay().import_count == 2ull,
         "Caller mutation changed an in-flight import capture");
    limits = {};
    limits.retained_bytes = 16384;
    const auto small = d::inspect_pe_imports(parse_pe(bytes), limits);
    need(small.normal().state == d::PeImportState::Limited && !small.normal().descriptor_count &&
             small.normal().descriptors.empty() && small.retained_bytes() <= limits.retained_bytes,
         "Import retention refusal retained partial records");
    limits = {};
    limits.entries = 1;
    const auto capped = d::inspect_pe_imports(parse_pe(bytes), limits);
    need(capped.normal().state == d::PeImportState::Limited && capped.normal().descriptors.empty(),
         "Import entry admission was not atomic");
    limits = {};
    limits.work = 1;
    need(d::inspect_pe_imports(parse_pe(bytes), limits).normal().state == d::PeImportState::Limited,
         "Inspection ignored its work limit");
    limits = {};
    limits.name_bytes = 2;
    need(d::inspect_pe_imports(parse_pe(bytes), limits).normal().state == d::PeImportState::Limited,
         "Inspection ignored its name limit");
    limits = {};
    limits.retained_bytes = 1;
    refused([&] { (void)d::inspect_pe_imports(replacement, limits); });
    d::PeImportCompareLimits compare_limits;
    compare_limits.work = 1;
    bool work_refused = false;
    try {
        (void)d::compare_pe_imports(owned, owned, compare_limits);
    } catch (const ExportLimitError&) {
        work_refused = true;
    }
    need(work_refused, "Order comparison ignored its work limit");
    auto caller = owned;
    control.progress = [&](const auto& progress) {
        if (progress.phase == "pe-import-orders-owned")
            caller = d::inspect_pe_imports(replacement);
    };
    const auto order = d::compare_pe_imports(caller, owned, {}, &control);
    need(order.target_sha256 == original_hash && order.normal.lookup_import_order_equal == true,
         "Caller replacement changed order comparison evidence");
    std::stop_source stop;
    control = NativeTaskControl{stop.get_token()};
    control.progress = [&](const auto& progress) {
        if (progress.phase == "pe-import-descriptors")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)d::inspect_pe_imports(parse_pe(bytes), {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Import capture ignored cancellation");
    control = {};
    control.progress = [](const auto& progress) {
        if (progress.phase == "pe-import-descriptors")
            throw std::runtime_error("observer failed");
    };
    bool observer = false;
    try {
        (void)d::inspect_pe_imports(parse_pe(bytes), {}, &control);
    } catch (const std::runtime_error& error) {
        observer = std::string_view(error.what()) == "observer failed";
    }
    need(observer, "Caller exceptions became ordinary metadata diagnostics");
    limits = {};
    limits.input_bytes = bytes.size() - 1;
    bool input_refused = false, callback_ran = false;
    control.progress = [&](const auto&) { callback_ran = true; };
    try {
        (void)d::inspect_pe_imports(parse_pe(bytes), limits, &control);
    } catch (const ExportLimitError&) {
        input_refused = true;
    }
    need(input_refused && !callback_ran, "Input admission ran callbacks or copied oversized import evidence");
}
void repeated_descriptor_scale()
{
    auto bytes = testing::SyntheticPe{}.build();
    std::array<std::byte, 20> descriptor{};
    std::copy_n(bytes.begin() + 0x400, descriptor.size(), descriptor.begin());
    constexpr std::uint32_t count = 1024, root = 0x600;
    bytes.resize(0x6600);
    testing::put32(bytes, testing::SyntheticPe::optional + 56, 0x11000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 40 + 8, 0x6000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 40 + 16, 0x6000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 12, 0x10000);
    testing::put32(bytes, testing::SyntheticPe::section_table + 80 + 20, 0x6400);
    testing::put32(bytes, testing::SyntheticPe::import_directory, 0x2200);
    testing::put32(bytes, testing::SyntheticPe::import_directory + 4, (count + 1) * 20);
    std::fill_n(bytes.begin() + root, (count + 1) * 20, std::byte{});
    for (std::uint32_t index = 0; index != count; ++index)
        std::copy(descriptor.begin(), descriptor.end(), bytes.begin() + root + index * 20);
    const auto image = parse_pe(bytes);
    const auto layout = d::inspect_pe_imports(image);
    need(layout.normal().state == d::PeImportState::Complete &&
             layout.normal().descriptor_count == std::uint64_t{count} &&
             layout.normal().import_count == std::uint64_t{count * 2} && layout.normal().descriptors.size() == count &&
             !layout.normal().iat_slots_unique && layout.normal().identities_complete &&
             layout.retained_bytes() <= layout.limits().retained_bytes,
         "Repeated descriptors lost logical groups or escaped admission");
    const auto order = d::compare_pe_imports(layout, layout);
    need(order.normal.lookup_import_order_equal == true && order.normal.physical_iat_import_order_equal == true &&
             order.normal.iat_slot_rvas_equal == true,
         "Large agreeing alias sets lost a unique physical import order");
}
void corruptions()
{
    const auto original = testing::pe_imports_fixture();
    std::mt19937 random(0x1726d10);
    d::PeImportLimits limits;
    limits.entries = 128;
    limits.descriptors = 16;
    limits.name_bytes = 512;
    limits.work = 4096;
    for (unsigned index = 0; index != 500; ++index) {
        auto bytes = original;
        const auto at = random() % bytes.size();
        bytes[at] ^= std::byte{static_cast<unsigned char>((random() % 255) + 1)};
        try {
            const auto image = parse_pe(bytes);
            const auto layout = d::inspect_pe_imports(image, limits);
            need(layout.sha256() == image.sha256() && std::ranges::equal(image.bytes(), bytes),
                 "Corruption inspection changed caller-owned evidence");
            for (const auto* table : {&layout.normal(), &layout.delay()})
                if (table->state != d::PeImportState::Complete && table->state != d::PeImportState::NotPresent)
                    need(table->descriptors.empty() && !table->descriptor_count && !table->import_count,
                         "Refused corruption retained partial named authority");
        } catch (const ValidationError&) {
        }
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"ordinary", ordinary},
        {"delayed", delayed},
        {"ordering", ordering},
        {"opaque_and_aliases", opaque_and_aliases},
        {"bound_lookup_aliases", bound_lookup_aliases},
        {"reserved_address_storage", reserved_address_storage},
        {"diagnostics", diagnostics},
        {"limits_and_ownership", limits_and_ownership},
        {"repeated_descriptor_scale", repeated_descriptor_scale},
        {"corruptions", corruptions},
    });
}
