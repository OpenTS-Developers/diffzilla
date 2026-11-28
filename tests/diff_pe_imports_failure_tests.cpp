#include "diff_pe_imports_fixture.hpp"
#include "diffzilla/diff_pe_imports.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <iostream>
#ifdef _DEBUG
#error Run PE import allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace
{
std::uint64_t position = 0;
void need(bool ok, const char* problem)
{
    if (!ok)
        throw std::runtime_error(problem);
}
template <class Work, class Verify, class Unchanged>
void sweep(const char* name, Work work, Verify verify, Unchanged unchanged)
{
    begin_allocations();
    const auto baseline = work();
    const auto count = end_allocations().calls;
    verify(baseline);
    need(count > 0, "No PE import allocation positions observed");
    std::size_t refusals = 0;
    for (std::uint64_t index = 0; index != count; ++index) {
        position = index;
        std::optional<decltype(work())> result;
        fail_allocation_after(index);
        try {
            result = work();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        }
        need(end_allocation_failure(), "PE import allocation fault did not fire");
        if (result)
            verify(*result);
        else
            ++refusals;
        unchanged();
    }
    need(refusals > 0, "PE import allocation sweep never refused work");
    verify(work());
    unchanged();
    std::cout << name << ": " << count << " positions; " << refusals << " refusals\n";
}
void run()
{
    const auto bytes = testing::pe_imports_fixture();
    const auto legacy_bytes = testing::pe_imports_fixture(true);
    const auto image = parse_pe(bytes), legacy_image = parse_pe(legacy_bytes);
    const auto unchanged = [&] {
        need(std::ranges::equal(image.bytes(), bytes) && std::ranges::equal(legacy_image.bytes(), legacy_bytes),
             "Import allocation failure changed captured input bytes");
    };
    const auto complete = [&](const d::PeImportLayout& value) {
        need(value.sha256() == image.sha256() && value.normal().state == d::PeImportState::Complete &&
                 value.normal().descriptor_count == 2ull && value.normal().import_count == 3ull &&
                 value.delay().state == d::PeImportState::Complete && value.delay().descriptor_count == 1ull &&
                 value.delay().import_count == 2ull && value.declared_iat().state == d::PeImportState::Complete &&
                 value.declared_iat().slot_count == 6ull &&
                 value.delay().descriptors.at(0).symbols.at(0).name == "DelayedFunction",
             "Allocation failure returned incomplete import authority");
    };
    sweep("PE ordinary and RVA delay imports", [&] { return d::inspect_pe_imports(image); }, complete, unchanged);
    sweep(
        "PE legacy delay imports", [&] { return d::inspect_pe_imports(legacy_image); },
        [&](const auto& value) {
            need(value.sha256() == legacy_image.sha256() && value.delay().state == d::PeImportState::Complete &&
                     value.delay().import_count == 2ull && !value.delay().descriptors.at(0).addresses_are_rvas &&
                     value.delay().descriptors.at(0).symbols.at(0).name == "DelayedFunction",
                 "Allocation failure changed legacy import evidence");
        },
        unchanged);
    auto opaque_bytes = bytes;
    testing::put32(opaque_bytes, 0x400, 0);
    testing::put32(opaque_bytes, 0x404, 1);
    const auto opaque_image = parse_pe(opaque_bytes);
    sweep(
        "PE opaque bound IAT", [&] { return d::inspect_pe_imports(opaque_image); },
        [&](const auto& value) {
            need(value.sha256() == opaque_image.sha256() && value.normal().state == d::PeImportState::Complete &&
                     !value.normal().identities_complete &&
                     value.normal().descriptors.at(0).symbols.at(0).kind == d::PeImportedSymbolKind::Unknown,
                 "Allocation failure guessed bound IAT names");
        },
        unchanged);
    auto alias_bytes = bytes;
    testing::put32(alias_bytes, 0x400, 0x2060);
    testing::put32(alias_bytes, 0x404, 1);
    const auto alias_image = parse_pe(alias_bytes);
    sweep(
        "PE bound lookup storage alias", [&] { return d::inspect_pe_imports(alias_image); },
        [&](const auto& value) {
            need(value.sha256() == alias_image.sha256() && value.normal().state == d::PeImportState::Complete &&
                     value.normal().descriptors.at(0).identity_basis == d::PeImportIdentityBasis::AddressStorageAlias &&
                     value.normal().descriptors.at(0).symbols.at(0).kind == d::PeImportedSymbolKind::Unknown &&
                     value.delay().state == d::PeImportState::Complete,
                 "Allocation failure promoted aliased bound values or dropped independent delay imports");
        },
        unchanged);
    auto bad_bytes = bytes;
    testing::put32(bad_bytes, testing::SyntheticPe::import_directory + 4, 40);
    const auto bad_image = parse_pe(bad_bytes);
    sweep(
        "PE independent import refusal", [&] { return d::inspect_pe_imports(bad_image); },
        [&](const auto& value) {
            need(value.normal().state == d::PeImportState::Malformed && value.normal().descriptors.empty() &&
                     !value.normal().descriptor_count && value.delay().state == d::PeImportState::Complete &&
                     value.delay().import_count == 2ull && value.declared_iat().slot_count == 6ull,
                 "Allocation failure retained partial names or dropped independent evidence");
        },
        unchanged);
    d::PeImportLimits limited;
    limited.retained_bytes = 16384;
    sweep(
        "PE import budget refusal", [&] { return d::inspect_pe_imports(image, limited); },
        [&](const auto& value) {
            need(value.normal().state == d::PeImportState::Limited && value.normal().descriptors.empty() &&
                     !value.normal().import_count && value.retained_bytes() <= limited.retained_bytes,
                 "Allocation failure weakened import admission");
        },
        unchanged);
    const auto reserved_bytes = testing::pe_reserved_iat_fixture();
    const auto reserved_image = parse_pe(reserved_bytes);
    sweep(
        "PE reserved IAT capture", [&] { return d::inspect_pe_imports(reserved_image); },
        [&](const auto& value) {
            need(value.normal().import_count == 3ull && value.normal().identities_complete &&
                     !value.normal().iat_values_complete && !value.normal().descriptors.at(0).symbols.at(0).iat_value &&
                     value.delay().import_count == 2ull && value.delay().identities_complete &&
                     value.declared_iat().slot_count == 6ull && !value.declared_iat().values_complete,
                 "Allocation failure erased reserved geometry or fabricated IAT values");
            need(std::ranges::equal(reserved_image.bytes(), reserved_bytes), "Reserved capture changed input bytes");
        },
        unchanged);
    const auto reserved = d::inspect_pe_imports(reserved_image);
    sweep(
        "PE reserved IAT order", [&] { return d::compare_pe_imports(reserved, reserved); },
        [&](const auto& value) {
            need(value.normal.lookup_import_order_equal == true && value.normal.iat_slot_rvas_equal == true &&
                     !value.normal.iat_raw_values_equal.has_value() && !value.declared_iat_values_equal.has_value(),
                 "Allocation failure promoted unavailable IAT bytes to equality");
        },
        unchanged);
    const auto bound_bytes = testing::pe_bound_imports_fixture();
    const auto bound_image = parse_pe(bound_bytes);
    const auto bound_unchanged = [&] {
        need(std::ranges::equal(bound_image.bytes(), bound_bytes), "Bound allocation fault changed original bytes");
        unchanged();
    };
    sweep(
        "PE bound DLL and forwarder capture", [&] { return inspect_pe_imports(bound_image); },
        [&](const auto& value) {
            need(value.bound().state == PeImportState::Complete && value.bound().descriptor_count == 2ull &&
                     value.bound().forwarder_count == 2ull && value.bound().reserved_fields_zero == true &&
                     value.bound().descriptors.at(0).forwarders.at(0).library == "NTDLL.dll" &&
                     value.normal().import_count == 3ull && value.delay().import_count == 2ull,
                 "Allocation fault returned partial bound/import authority");
        },
        bound_unchanged);
    auto bad_bound_bytes = bound_bytes;
    testing::put16(bad_bound_bytes, testing::synthetic_at(0x2300) + 4, 0);
    testing::put32(bad_bound_bytes, testing::synthetic_at(0x2300), 0);
    const auto bad_bound_image = parse_pe(bad_bound_bytes);
    sweep(
        "PE independent bound refusal", [&] { return inspect_pe_imports(bad_bound_image); },
        [&](const auto& value) {
            need(value.bound().state == PeImportState::Malformed && value.bound().descriptors.empty() &&
                     !value.bound().descriptor_count && !value.bound().forwarder_count &&
                     !value.bound().reserved_fields_zero.has_value() &&
                     !value.bound().name_storage_overlaps_records.has_value() && value.normal().import_count == 3ull &&
                     value.delay().import_count == 2ull,
                 "Allocation fault retained refused bound evidence or erased independent imports");
            need(std::ranges::equal(bad_bound_image.bytes(), bad_bound_bytes), "Bound refusal changed input bytes");
        },
        bound_unchanged);
    const auto aliased_bytes = testing::pe_bound_alias_fixture();
    const auto aliased_image = parse_pe(aliased_bytes);
    sweep(
        "PE explicit bound name/record aliases", [&] { return inspect_pe_imports(aliased_image); },
        [&](const auto& value) {
            need(value.bound().state == PeImportState::Complete &&
                     value.bound().name_storage_overlaps_records == true &&
                     value.bound().descriptors.at(0).library == "D.dll" &&
                     value.bound().descriptors.at(1).library == "Other.dll",
                 "Allocation failure dropped an explicit bound-name role");
            need(std::ranges::equal(aliased_image.bytes(), aliased_bytes), "Alias capture changed original bytes");
        },
        bound_unchanged);
    const auto bound = inspect_pe_imports(bound_image);
    auto timed_bytes = bound_bytes;
    testing::put32(timed_bytes, testing::synthetic_at(0x2300) + 8, 0x22222223);
    const auto timed = inspect_pe_imports(parse_pe(timed_bytes));
    sweep(
        "PE independent bound order", [&] { return d::compare_pe_imports(bound, timed); },
        [&](const auto& value) {
            need(value.bound.dll_order_equal == true && value.bound.forwarder_order_equal == true &&
                     value.bound.timestamp_sequence_equal == false && value.bound.record_fields_equal == false &&
                     value.normal.lookup_import_order_equal == true,
                 "Allocation fault substituted bound order/timestamp evidence");
        },
        bound_unchanged);
    const auto modern = d::inspect_pe_imports(image), legacy = d::inspect_pe_imports(legacy_image);
    sweep(
        "PE import mapping projection", [&] { return read_imports(modern); },
        [&](const auto& rows) {
            need(rows.size() == 3 && rows.at(0).name == "GetStdHandle" && rows.at(2).ordinal == 23u &&
                     modern.normal().import_count == 3ull,
                 "Mapping fault returned partial or changed import identities");
        },
        unchanged);
    auto shared_bytes = bytes;
    std::copy_n(shared_bytes.begin() + testing::SyntheticPe::kernel_descriptor, 20,
                shared_bytes.begin() + testing::SyntheticPe::socket_descriptor);
    const auto shared_imports = d::inspect_pe_imports(parse_pe(shared_bytes));
    sweep(
        "PE shared import mapping", [&] { return read_imports(shared_imports); },
        [&](const auto& rows) {
            need(rows.size() == 2 && rows.at(0).name == "GetStdHandle" && rows.at(1).name == "ExitProcess" &&
                     shared_imports.normal().import_count == 4ull,
                 "Mapping fault duplicated physical slots or collapsed source observations");
        },
        unchanged);
    const auto opaque_projection = d::inspect_pe_imports(opaque_image);
    sweep(
        "PE opaque mapping refusal",
        [&] {
            try {
                (void)read_imports(opaque_projection);
            } catch (const ValidationError& error) {
                return std::string(error.what());
            }
            throw std::runtime_error("Opaque import names were accepted for mapping");
        },
        [&](const auto& problem) {
            need(problem.find("identities are unavailable") != std::string::npos &&
                     !opaque_projection.normal().identities_complete,
                 "Mapping allocation failure changed its refusal authority");
        },
        unchanged);

    sweep(
        "PE import order and legacy identity", [&] { return d::compare_pe_imports(modern, legacy); },
        [&](const auto& value) {
            need(value.target_sha256 == modern.sha256() && value.base_sha256 == legacy.sha256() &&
                     value.normal.dll_order_equal == true && value.delay.lookup_import_order_equal == true &&
                     value.delay.physical_iat_import_order_equal == true &&
                     value.delay.descriptor_fields_equal == false,
                 "Allocation failure changed import order conclusions");
        },
        unchanged);
    const auto opaque = d::inspect_pe_imports(opaque_image);
    sweep(
        "PE opaque order evidence", [&] { return d::compare_pe_imports(modern, opaque); },
        [&](const auto& value) {
            need(value.normal.dll_order_equal == true && !value.normal.lookup_import_order_equal.has_value() &&
                     value.normal.iat_slot_rvas_equal == true,
                 "Allocation failure promoted unknown import identity");
        },
        unchanged);
}
} // namespace
int main()
{
    std::cout << std::unitbuf;
    try {
        run();
        return 0;
    } catch (const std::exception& error) {
        end_allocation_failure();
        end_allocations();
        std::cerr << "PE import allocation position " << position << ": " << error.what() << '\n';
        return 1;
    }
}
