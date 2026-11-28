#include "diffzilla/pe_imports.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <iostream>
#include <type_traits>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
using Pe = testing::SyntheticPe;
using ::diffzilla::test::need;
template <class F> void refused(F work, std::string_view fragment)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        work();
    } catch (const ValidationError& error) {
        need(std::string_view(error.what()).find(fragment) != std::string_view::npos,
             "Unexpected import mapping diagnostic");
        return;
    }
    throw std::runtime_error("Unsafe import mapping projection was accepted");
}
void aliases()
{
    auto bytes = Pe{}.build();
    std::copy_n(bytes.begin() + Pe::kernel_descriptor, 20, bytes.begin() + Pe::socket_descriptor);
    testing::put32(bytes, Pe::socket_descriptor, Pe::socket_lookup_rva);
    testing::put32(bytes, Pe::socket_lookup, 0x20c0);
    testing::put32(bytes, Pe::socket_lookup + 4, Pe::exit_name_rva);
    testing::put32(bytes, Pe::socket_lookup + 8, 0);
    testing::put16(bytes, Pe::at(0x20c0), 99);
    testing::put_text(bytes, Pe::at(0x20c2), "GetStdHandle");
    const auto image = parse_pe(bytes);
    const auto capture = inspect_pe_imports(image);
    need(capture.image_size() == image.image_size() && capture.normal().import_count == 4ull &&
             capture.normal().descriptors.size() == 2 && !capture.normal().iat_slots_unique &&
             capture.normal().descriptors.at(1).symbols.at(0).hint == 99u,
         "Image-only capture lost duplicate observations or source geometry");
    const auto rows = read_imports(capture);
    need(rows.size() == 2 && rows.at(0).name == "GetStdHandle" && rows.at(0).hint == 0 &&
             rows.at(1).name == "ExitProcess" && rows.at(0).slot == Rva{Pe::kernel_slots_rva} &&
             capture.normal().import_count == 4ull && std::ranges::equal(image.bytes(), bytes),
         "Agreeing aliases duplicated mapping IDs or changed captured evidence");
    testing::put32(bytes, Pe::socket_descriptor + 12, Pe::socket_library_rva);
    const auto conflict = inspect_pe_imports(parse_pe(bytes));
    refused([&] { (void)read_imports(conflict); }, "conflicting IAT");
}
void overlapping()
{
    auto bytes = Pe{}.build();
    testing::put32(bytes, Pe::kernel_lookup + 4, 0);
    testing::put32(bytes, Pe::socket_descriptor + 16, Pe::kernel_slots_rva + 2);
    testing::put32(bytes, Pe::kernel_slots, 0x00800000);
    testing::put32(bytes, Pe::kernel_slots + 4, 0);
    testing::put32(bytes, Pe::kernel_slots + 8, 0);
    const auto capture = inspect_pe_imports(parse_pe(bytes));
    need(capture.normal().state == PeImportState::Complete && !capture.normal().iat_slots_unique,
         "Overlapping DWORD fixture lost its raw observations");
    refused([&] { (void)read_imports(capture); }, "overlapping IAT");
}
void names_and_geometry()
{
    auto bytes = Pe{}.build();
    testing::put32(bytes, Pe::kernel_descriptor, 0);
    testing::put32(bytes, Pe::kernel_descriptor + 4, 1);
    testing::put32(bytes, Pe::table_directory, 0);
    testing::put32(bytes, Pe::table_directory + 4, 0);
    const auto capture = inspect_pe_imports(parse_pe(bytes));
    need(capture.normal().state == PeImportState::Complete && !capture.normal().identities_complete &&
             import_address_table(capture) == ImageRange{Rva{Pe::kernel_slots_rva}, Pe::socket_slots_rva + 8},
         "Unavailable names erased independently observed IAT geometry");
    refused([&] { (void)read_imports(capture); }, "identities are unavailable");
    bytes = Pe{}.build();
    testing::put32(bytes, Pe::table_directory + 4, 23);
    const auto malformed_iat = inspect_pe_imports(parse_pe(bytes));
    need(malformed_iat.declared_iat().state == PeImportState::Malformed && read_imports(malformed_iat).size() == 3,
         "Unrelated declared-IAT metadata poisoned known import identities");
    bytes = Pe{}.build();
    testing::put32(bytes, Pe::table_directory + 4, 0);
    const auto incomplete_directory = inspect_pe_imports(parse_pe(bytes));
    need(incomplete_directory.declared_iat().state == PeImportState::Malformed &&
             read_imports(incomplete_directory).size() == 3 &&
             import_address_table(incomplete_directory) ==
                 ImageRange{Rva{Pe::kernel_slots_rva}, Pe::socket_slots_rva + 8},
         "Incomplete directory fields erased complete descriptor geometry");
    bytes = Pe{}.build();
    bytes.at(Pe::kernel_library) = std::byte{0xe9};
    const auto raw_name = inspect_pe_imports(parse_pe(bytes));
    need(static_cast<unsigned char>(raw_name.normal().descriptors.at(0).library.at(0)) == 0xe9,
         "Raw name bytes were transcoded");
    refused([&] { (void)read_imports(raw_name); }, "unsupported characters");
}
void ownership_and_cancellation()
{
    const auto image = parse_pe(Pe{}.build());
    auto capture = inspect_pe_imports(image);
    NativeTaskControl control;
    control.progress = [&](const auto&) { capture = inspect_pe_imports(parse_pe(Pe{.imports = false}.build())); };
    const auto rows = read_imports(capture, &control);
    need(rows.size() == 3 && rows.at(0).name == "GetStdHandle" && capture.normal().import_count == 0ull,
         "Mapping callback replaced retained source evidence");
    const auto owned = inspect_pe_imports(image);
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)read_imports(owned, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && owned.normal().import_count == 3ull, "Cancellation changed or ignored the source capture");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"aliases", aliases},
        {"overlapping", overlapping},
        {"names_and_geometry", names_and_geometry},
        {"ownership_and_cancellation", ownership_and_cancellation},
    });
}
