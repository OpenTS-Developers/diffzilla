#include "code_fields.hpp"
#include "discovery_fixture.hpp"
#include "project_read_access.hpp"
#include "text_format.hpp"
#include "../tools/allocation_counter.hpp"

#include "diffzilla/reference.hpp"
#include "diffzilla/scan.hpp"

#include <algorithm>
#include <string>
#include <vector>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
using ::diffzilla::test::require;

// One code allocation over the whole code section, with a named start at 0x1000.
Project code_project(const PeImage& image, std::uint32_t size, std::vector<std::uint32_t> starts = {0x1000})
{
    auto project = testing::discovery_project(image);
    project.sections = {{"text", ".text", Rva{0x1000}, std::uint64_t{0x1000} + size}};
    project.contributions = {{"code", "module", "text", Rva{0x1000}, size, SectionKind::Code}};
    for (const auto start : starts)
        project.symbols.push_back({"f" + std::to_string(start), "_f" + std::to_string(start), {}, "code", Rva{start},
                                   SymbolBinding::External, SymbolKind::Function});
    validate_structure(project);
    return project;
}

detail::CodeFieldResult propose(const Project& project, const PeImage& image, const detail::CodeFieldRequest& request)
{
    const auto view = detail::ProjectReadAccess::borrow(project);
    const ReferenceBinder binder(view);
    return detail::propose_code_fields(view, image, request, binder, std::make_shared<detail::CodeMetadataIndex>(view));
}

// A five-byte window that holds an address operand, followed in the same
// allocation by more reachable code than one analysis may decode.
void a_short_window_ignores_the_code_after_it()
{
    constexpr std::uint32_t size = 0x5000;
    auto bytes = testing::long_code_bytes(size);
    bytes[0x200] = std::byte{0xb8};                                // mov eax, 0x401000
    testing::put32(bytes, 0x201, 0x00401000);
    const auto image = parse_pe(bytes);
    const auto project = code_project(image, size);
    const std::vector<std::uint32_t> starts{0x1000};

    detail::CodeFieldRequest request;
    request.begin = 0x1000;
    request.end = 0x1005;
    request.fields_begin = 0x1000;
    request.fields_end = 0x1005;
    request.label = "code";
    request.starts = starts;
    const auto found = propose(project, image, request);
    require(!found.limited, "code after the requested window made the analysis reach its ceiling");
    require(found.instructions == 1, "the analysis decoded outside the requested window: "
            + std::to_string(found.instructions) + " instructions");
    require(found.fields.size() == 1 && found.fields[0].source == 0x1001 && found.fields[0].observed == 0x1000
            && found.fields[0].kind == RelocationKind::Dir32, "the address operand in the window was not proposed");

    // The whole allocation still reaches the ceiling, as the scanner has always reported.
    request.end = request.fields_end = std::uint64_t{0x1000} + size;
    require(propose(project, image, request).limited, "the whole allocation no longer reaches the ceiling");
}

// A five-byte window in the middle of an allocation. The bytes before it, in
// the same allocation, do not change what the window reports.
void bytes_before_a_window_do_not_change_it()
{
    constexpr std::uint32_t size = 0x1000;
    const auto window = [&](unsigned char before) {
        auto bytes = testing::long_code_bytes(size);
        std::fill(bytes.begin() + 0x200, bytes.begin() + 0x300, std::byte{before});
        bytes[0x300] = std::byte{0xb8};                            // mov eax, 0x401000
        testing::put32(bytes, 0x301, 0x00401000);
        const auto image = parse_pe(bytes);
        const auto project = code_project(image, size);
        const std::vector<std::uint32_t> starts{0x1000};
        detail::CodeFieldRequest request;
        request.begin = 0x1100;
        request.end = 0x1105;
        request.fields_begin = 0x1100;
        request.fields_end = 0x1105;
        request.label = "code";
        request.starts = starts;
        return propose(project, image, request);
    };
    const auto padded = window(0x90), other = window(0x00);
    require(padded.instructions == 1 && padded.fields.size() == 1 && padded.fields[0].source == 0x1101,
            "the window was not analyzed: " + std::to_string(padded.instructions) + " instructions");
    require(other.notes == padded.notes, "bytes before the window changed its notes"
            + (other.notes.empty() ? std::string{} : ": " + other.notes.front()));
    require(other.instructions == padded.instructions && other.fields.size() == padded.fields.size()
            && other.unmapped == padded.unmapped && other.limited == padded.limited
            && other.fields[0].source == padded.fields[0].source && other.fields[0].detail == padded.fields[0].detail,
            "bytes before the window changed its fields");
}

// Bytes the scanner asks to allocate for many code allocations, each holding
// one address operand.
std::uint64_t scan_traffic(std::uint32_t count)
{
    auto bytes = testing::long_code_bytes(count * 8);
    const unsigned char code[]{0x8b, 0x05, 0x00, 0x10, 0x40, 0x00, 0xc3, 0xcc}; // mov eax, [0x401000]; ret
    for (std::uint32_t i = 0; i < count; ++i)
        for (std::size_t n = 0; n < sizeof(code); ++n) bytes[0x200 + i * 8 + n] = std::byte{code[n]};
    const auto image = parse_pe(bytes);
    auto project = testing::discovery_project(image);
    project.sections = {{"text", ".text", Rva{0x1000}, std::uint64_t{0x1000} + count * 8}};
    for (std::uint32_t i = 0; i < count; ++i)
        project.contributions.push_back({"c" + std::to_string(i), "module", "text", Rva{0x1000 + i * 8}, 8, SectionKind::Code});
    validate_structure(project);
    benchmark::begin_allocations();
    const auto summary = scan_references(project, image, {"module"});
    const auto traffic = benchmark::end_allocations().requested_bytes;
    require(summary.contributions == count && summary.instructions == 2 * count,
            "wrong scan: " + scan_report(summary));
    return traffic;
}

// Twice the allocations ask for about twice the bytes. Room reserved for
// exactly each allocation's fields made it about four times.
void a_scan_allocates_in_proportion_to_its_allocations()
{
    constexpr std::uint32_t count = 3000;
    const auto once = scan_traffic(count), twice = scan_traffic(2 * count);
    require(twice < 3 * once, "twice the allocations asked for " + std::to_string(twice) + " bytes against "
            + std::to_string(once));
}

// Conditional short jumps that enter the named functions at 0x1080 and
// 0x1100, each giving one note: 64 jumps to the first and 63 to the second.
std::vector<std::byte> short_branches()
{
    auto bytes = testing::long_code_bytes(0x200);
    const auto put = [&](std::uint32_t at, std::uint32_t target) {
        bytes[0x200 + at - 0x1000] = std::byte{0x74};
        bytes[0x201 + at - 0x1000] = static_cast<std::byte>(target - (at + 2));
    };
    for (std::uint32_t at = 0x1000; at < 0x1080; at += 2) put(at, 0x1080);
    for (std::uint32_t at = 0x1081; at < 0x10ff; at += 2) put(at, 0x1100);
    bytes[0x200 + 0x100] = std::byte{0xc3};
    return bytes;
}

std::string branch_note(std::uint32_t at, std::uint32_t target)
{
    return "the branch at " + detail::hex(at) + " enters the mapped function at " + detail::hex(target)
        + " through an 8-bit field, which no relocation can express";
}

void notes_beyond_the_room_are_counted_not_kept()
{
    const auto image = parse_pe(short_branches());
    const auto project = code_project(image, 0x101, {0x1000, 0x1080, 0x1100});
    const std::vector<std::uint32_t> starts{0x1000, 0x1080, 0x1100};
    detail::CodeFieldRequest request;
    request.begin = 0x1000;
    request.end = request.fields_end = 0x1101;
    request.fields_begin = 0x1000;
    request.label = "code";
    request.starts = starts;
    const auto all = propose(project, image, request);
    // The branch notes come first, in address order, then the analysis's own.
    require(all.notes.size() > 127 && all.notes_omitted == 0, "wrong note count: " + std::to_string(all.notes.size()));
    require(all.notes[0] == branch_note(0x1000, 0x1080) && all.notes[63] == branch_note(0x107e, 0x1080)
            && all.notes[64] == branch_note(0x1081, 0x1100) && all.notes[126] == branch_note(0x10fd, 0x1100),
            "wrong notes: " + all.notes.front());

    request.note_room = 5;
    const auto some = propose(project, image, request);
    require(some.notes.size() == 5 && some.notes_omitted == all.notes.size() - 5,
            "notes beyond the room were kept: " + std::to_string(some.notes.size()));
    require(std::equal(some.notes.begin(), some.notes.end(), all.notes.begin()), "the kept notes are not the first ones");

    // The scan report keeps its first 64 notes and then says the rest were left out.
    auto scanned = project;
    const auto summary = scan_references(scanned, image, {"module"});
    require(summary.notes.size() == 65 && summary.notes.back() == "further notes omitted",
            "wrong scan notes: " + std::to_string(summary.notes.size()));
    require(std::equal(summary.notes.begin(), summary.notes.begin() + 64, all.notes.begin()),
            "the scan report notes changed");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"a_short_window_ignores_the_code_after_it", a_short_window_ignores_the_code_after_it},
        {"bytes_before_a_window_do_not_change_it", bytes_before_a_window_do_not_change_it},
        {"notes_beyond_the_room_are_counted_not_kept", notes_beyond_the_room_are_counted_not_kept},
        {"a_scan_allocates_in_proportion_to_its_allocations", a_scan_allocates_in_proportion_to_its_allocations},
    });
}
