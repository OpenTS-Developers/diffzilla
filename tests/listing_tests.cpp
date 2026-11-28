#include "diffzilla/listing.hpp"
#include "../src/listing_previews.hpp"
#include "diff_pe_imports_fixture.hpp"
#include "pe_resources_fixture.hpp"
#include "discovery_fixture.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/edit.hpp"
#include "../tools/allocation_counter.hpp"
#include <chrono>
#include <type_traits>

#include "synthetic_pe.hpp"

#include <algorithm>
#include <functional>
#include <iostream>
#include <memory>
#include "test_case.hpp"

namespace {
using namespace diffzilla;

using ::diffzilla::test::require;

template<class Function> void rejects(Function function)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError&) { return; }
    throw std::runtime_error("Expected listing validation failure");
}

void put(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value, unsigned width = 4)
{
    for (unsigned i = 0; i < width; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (8 * i));
}

std::vector<std::byte> image_bytes(std::uint32_t raw_size = 0x400, std::uint32_t virtual_size = 0x800)
{
    std::vector<std::byte> bytes(0x200 + raw_size + 0x20, std::byte{0xee});
    std::fill(bytes.begin(), bytes.begin() + 0x200, std::byte{0});
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0x200 + raw_size, std::byte{0x90});
    constexpr std::uint32_t pe = 0x80, optional = pe + 24, section = optional + 224;
    put(bytes, 0, 0x5a4d, 2); put(bytes, 0x3c, pe); put(bytes, pe, 0x00004550);
    put(bytes, pe + 4, 0x14c, 2); put(bytes, pe + 6, 1, 2); put(bytes, pe + 20, 224, 2); put(bytes, pe + 22, 0x0102, 2);
    put(bytes, optional, 0x10b, 2); put(bytes, optional + 28, 0x400000);
    put(bytes, optional + 32, 0x1000); put(bytes, optional + 36, 0x200);
    put(bytes, optional + 56, (0x1000 + std::max(raw_size, virtual_size) + 0xfff) & ~0xfffu);
    put(bytes, optional + 60, 0x200); put(bytes, optional + 92, 16);
    const std::string_view name = ".text";
    for (std::size_t i = 0; i < name.size(); ++i) bytes[section + i] = static_cast<std::byte>(name[i]);
    put(bytes, section + 8, virtual_size); put(bytes, section + 12, 0x1000);
    put(bytes, section + 16, raw_size); put(bytes, section + 20, 0x200); put(bytes, section + 36, 0x60000020);
    const unsigned char code[]{0x55,0x8b,0xec,0xe8,0x08,0x00,0x00,0x00,0xc3};
    for (std::size_t i = 0; i < std::size(code); ++i) bytes[0x200 + i] = static_cast<std::byte>(code[i]);
    std::fill(bytes.begin() + 0x400, bytes.begin() + 0x440, std::byte{0});
    return bytes;
}

Project fixture(const PeImage& image)
{
    Project p;
    p.id = "project"; p.name = "Listing fixture";
    p.image = {"image", "synthetic.exe", image.sha256(), image.image_base(), image.image_size()};
    p.sections = {{"logical", ".mapped", Rva{0x1000}, image.image_size()}};
    p.modules = {{"module", "main", "main.obj", "modules/main.toml"}};
    p.contributions = {
        {"code", "module", "logical", Rva{0x1000}, 0x20, SectionKind::Code, 1},
        {"data", "module", "logical", Rva{0x1100}, 0x20, SectionKind::Data, 4},
        {"bss", "module", "logical", Rva{0x1200}, 0x40, SectionKind::Bss, 4},
        {"virtual-bss", "module", "logical", Rva{0x1500}, 0x40, SectionKind::Bss, 4},
        {"unbacked-code", "module", "logical", Rva{0x1900}, 0x10, SectionKind::Code, 1},
    };
    p.symbols = {{"entry", "_entry", {}, "code", Rva{0x1000}},
                 {"target", "_target", {}, "code", Rva{0x1010}},
                 {"alias", "entry_alias", {}, "code", Rva{0x1000}}};
    p.references = {{"call", "code", Rva{0x1004}, RelocationKind::Rel32, "target", 0,
                    Rva{0x1010}, ReferenceState::Accepted}};
    return p;
}

bool note(const ListingRow& row, std::string_view text)
{
    return std::ranges::any_of(row.notes, [&](const auto& value) { return value.find(text) != value.npos; });
}

void instruction_navigation_and_fields()
{
    const auto image = parse_pe(image_bytes());
    const auto project = fixture(image);
    Listing listing(project, &image);
    require(listing.stats().decode_calls == 0, "Listing eagerly decoded the image");
    const auto first = listing.page(Rva{0x1000}, 3);
    require(first.rows.size() == 3 && first.rows[0].start == Rva{0x1000} && first.rows[0].end == 0x1001
        && first.rows[1].start == Rva{0x1001} && first.rows[1].end == 0x1003
        && first.rows[2].start == Rva{0x1003} && first.rows[2].end == 0x1008, "Incorrect forward instruction boundaries");
    require(first.rows[0].label_count == 2 && first.rows[0].bytes == std::vector<std::byte>{std::byte{0x55}},
            "Labels or original instruction bytes were lost");
    const auto& call = first.rows[2];
    require(call.kind == ListingRowKind::Instruction && call.text.starts_with("call"), "Call was not decoded");
    require(call.reference_ids == std::vector<std::string>{"call"}, "Unaligned REL32 field was not attached to its instruction");
    require(call.instruction_targets.size() == 1 && call.instruction_targets[0].rva == Rva{0x1010}
        && call.instruction_targets[0].va == 0x401010 && call.instruction_targets[0].field_offset == 1
        && call.instruction_targets[0].field_size == 4 && call.instruction_targets[0].relative,
        "Decoded branch target or encoded field location is wrong");
    require(listing.previous(Rva{0x1008}) == Rva{0x1003} && listing.previous(Rva{0x1003}) == Rva{0x1001},
            "Previous navigation did not use forward-decoded boundaries");
    const auto interior = listing.page(Rva{0x1005}, 1);
    require(interior.rows[0].start == Rva{0x1003} && note(interior.rows[0], "inside"), "Interior jump invented a new instruction boundary");
    require(first.continuation.has_value(), "Forward page has no continuation");
    const auto next = listing.resume(*first.continuation, 1);
    require(next.rows.size() == 1 && next.rows[0].start == Rva{0x1008} && next.rows[0].text == "ret", "Page continuation skipped an instruction");
    rejects([&] { (void)listing.resume(*first.continuation); });
    require(!listing.previous(Rva{0x1800}), "Previous navigation guessed an unknown predecessor");
}

void data_fields_form_observed_dword_rows()
{
    auto bytes = image_bytes();
    for (unsigned i = 0; i < 32; ++i) put(bytes, 0x300 + i * 4, i == 1 ? 0xfffffff0u : 0x401010u + i * 4);
    const auto image = parse_pe(std::move(bytes));
    auto project = fixture(image);
    project.contributions[1].size = 0x80;
    project.contributions[1].kind = SectionKind::ReadOnlyData;
    project.symbols.push_back({"table", "??_7Widget@@6B@", {}, "data", Rva{0x1100}});
    project.references.clear();
    for (unsigned i = 0; i < 32; ++i) project.references.push_back({
        "slot-" + std::to_string(i), "data", Rva{0x1100 + i * 4}, i == 1 ? RelocationKind::Rel32 : RelocationKind::Dir32,
        "target", static_cast<std::int64_t>(i * 4), {}, i == 2 ? ReferenceState::Rejected : i == 3 ? ReferenceState::Unresolved : ReferenceState::Accepted});
    const auto original_references = project.references;
    const auto original_bytes = image.read(Rva{0x1100}, 0x80);
    Listing listing(project, &image);
    const auto page = listing.page(Rva{0x1100}, 32);
    require(page.rows.size() == 32 && !page.pending, "Read-only pointer table did not produce all field rows");
    for (std::size_t i = 0; i < page.rows.size(); ++i) {
        const auto& row = page.rows[i];
        require(row.start.value == 0x1100 + i * 4 && row.end == 0x1104 + i * 4
            && row.kind == ListingRowKind::Bytes && row.relocation_field && row.bytes.size() == 4,
            "Pointer table slot is not its exact four-byte source field");
        require(row.reference_ids == std::vector<std::string>{"slot-" + std::to_string(i)},
            "Pointer table slot lost its original reference identity");
        require(row.bytes == image.read(row.start, 4) && row.instruction_targets.empty(),
            "Data field bytes or pointer observations were inferred from the saved target");
    }
    require(page.rows[0].text == "dd 0x401010" && page.rows[1].text == "dd 0xfffffff0",
            "DWORD text resolves an address instead of displaying the original encoded bits");
    require(listing.reference("slot-2")->reference.state == ReferenceState::Rejected
        && listing.reference("slot-3")->reference.state == ReferenceState::Unresolved,
        "Field formatting changed rejected or unresolved reference state");
    Listing cold(project, &image);
    require(cold.previous(Rva{0x1180}) == Rva{0x117c} && cold.previous(Rva{0x117c}) == Rva{0x1178},
            "Uncached read-only data predecessors are unavailable at a contribution end");
    project.symbols.back().name = "ordinary_data";
    listing.reset(project, &image);
    require(listing.page(Rva{0x1100}, 32).rows.size() == 32
        && listing.page(Rva{0x1100}, 1).rows[0].relocation_field,
        "Field rows depend on a vtable naming heuristic");
    require(project.references.size() == original_references.size(), "Listing created or removed reference records");
    for (std::size_t i = 0; i < project.references.size(); ++i) {
        const auto& current = project.references[i]; const auto& before = original_references[i];
        require(current.id == before.id && current.contribution_id == before.contribution_id && current.source == before.source
            && current.kind == before.kind && current.target_id == before.target_id && current.addend == before.addend
            && current.observed_target == before.observed_target && current.state == before.state,
            "Listing mutated a saved data-field binding");
    }
    require(image.read(Rva{0x1100}, 0x80) == original_bytes && listing.stats().decode_calls == 0,
            "Data presentation modified the source image or called the instruction decoder");
}

void data_raw_runs_interior_fields_and_backpaging()
{
    auto bytes = image_bytes();
    put(bytes, 0x303, 0x402000); put(bytes, 0x314, 0xfffffffc);
    const auto image = parse_pe(std::move(bytes));
    auto project = fixture(image);
    project.symbols.push_back({"prefix", "prefix", {}, "data", Rva{0x1101}});
    project.symbols.push_back({"interior", "interior", {}, "data", Rva{0x1105}});
    project.symbols.push_back({"between", "between", {}, "data", Rva{0x110b}});
    project.references = {{"unaligned", "data", Rva{0x1103}, RelocationKind::Dir32, "target", 0},
                          {"relative", "data", Rva{0x1114}, RelocationKind::Rel32, "target", -4}};
    Listing listing(project, &image);
    const std::uint32_t starts[]{0x1100, 0x1101, 0x1103, 0x1107, 0x110b, 0x1114, 0x1118};
    const std::uint32_t ends[]{0x1101, 0x1103, 0x1107, 0x110b, 0x1114, 0x1118, 0x1120};
    const auto page = listing.page(Rva{0x1100}, std::size(starts));
    require(page.rows.size() == std::size(starts), "Raw runs were not split at existing symbol/field boundaries");
    for (std::size_t i = 0; i < page.rows.size(); ++i) {
        const auto& row = page.rows[i];
        require(row.start.value == starts[i] && row.end == ends[i] && row.bytes.size() <= 16,
                "Data rows are not contiguous bounded raw runs and complete fields");
        require(row.relocation_field == (i == 2 || i == 5), "A raw run was promoted to a known field");
        require(row.bytes == image.read(row.start, row.end - row.start.value), "A raw run changed original bytes");
    }
    require(page.rows[2].labels.size() == 1 && page.rows[2].labels[0].id == "interior",
            "An interior symbol split a complete field or disappeared");
    const auto interior = listing.page(Rva{0x1104}, 1);
    require(interior.requested == Rva{0x1104} && interior.rows[0].start == Rva{0x1103}
        && interior.rows[0].end == 0x1107 && interior.rows[0].text == "dd 0x402000"
        && note(interior.rows[0], "inside a relocation field"), "Interior data jump invented another field boundary");
    const auto after = listing.resume(*interior.continuation, 1);
    require(after.rows[0].start == Rva{0x1107} && after.rows[0].end == 0x110b,
            "Continuation after an interior field jump overlaps or skips bytes");
    Listing cold(project, &image);
    require(cold.previous(Rva{0x1107}) == Rva{0x1103} && cold.previous(Rva{0x1114}) == Rva{0x110b}
        && cold.previous(Rva{0x1120}) == Rva{0x1118},
        "Cold backward navigation did not retain field/raw-run boundaries");
    Listing metadata(project);
    const auto allocation = metadata.page(Rva{0x1100}, 1).rows[0];
    require(allocation.kind == ListingRowKind::Metadata && allocation.end == 0x1120
        && !allocation.relocation_field && allocation.bytes.empty() && allocation.reference_count == 2,
        "Metadata-only data allocation was split into invented byte payloads");
}

void invalid_data_fields_remain_raw()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    project.references = {{"overlap-a", "data", Rva{0x1102}, RelocationKind::Dir32, "target", 0},
                          {"overlap-b", "data", Rva{0x1104}, RelocationKind::Rel32, "target", 0},
                          {"wrong-owner", "code", Rva{0x1109}, RelocationKind::Dir32, "target", 0},
                          {"valid", "data", Rva{0x1110}, RelocationKind::Dir32, "target", 0},
                          {"truncated", "data", Rva{0x111e}, RelocationKind::Dir32, "target", 0}};
    Listing listing(project, &image);
    const auto overlap = listing.page(Rva{0x1104}, 1).rows[0];
    require(!overlap.relocation_field && overlap.text == "bytes" && overlap.reference_count == 2
        && note(overlap, "overlapping relocation fields"), "Overlapping fields were selected or accepted as one DWORD");
    const auto owner = listing.page(Rva{0x1109}, 1).rows[0];
    require(!owner.relocation_field && note(owner, "unambiguous data owner"), "Mismatched saved ownership was silently inferred");
    require(listing.page(Rva{0x1110}, 1).rows[0].relocation_field, "Independent valid field was lost beside malformed fields");
    const auto tail = listing.page(Rva{0x111e}, 2);
    require(!tail.rows[0].relocation_field && tail.rows[0].end == 0x1120 && tail.rows[0].bytes.size() == 2
        && note(tail.rows[0], "boundary") && tail.rows[1].start == Rva{0x1120},
        "A truncated field crossed a contribution boundary");
    project.contributions.push_back({"overlap-owner", "module", "logical", Rva{0x1110}, 4, SectionKind::Data, 1});
    listing.reset(project, &image);
    const auto ambiguous = listing.page(Rva{0x1110}, 1).rows[0];
    require(ambiguous.kind == ListingRowKind::Overlap && !ambiguous.relocation_field && ambiguous.owner_count == 2,
            "Ambiguous contribution ownership produced a typed field");
    project.contributions.pop_back();
    project.contributions.push_back({"physical-tail", "module", "logical", Rva{0x13f0}, 0x20, SectionKind::Data, 1});
    project.references.push_back({"backed-end", "physical-tail", Rva{0x13f8}, RelocationKind::Dir32, "target", 0});
    project.references.push_back({"backing-truncated", "physical-tail", Rva{0x13fe}, RelocationKind::Dir32, "target", 0});
    project.references.push_back({"bss-source", "bss", Rva{0x1204}, RelocationKind::Dir32, "target", 0});
    listing.reset(project, &image);
    const auto backing = listing.page(Rva{0x13fe}, 2);
    require(!backing.rows[0].relocation_field && backing.rows[0].bytes.size() == 2 && backing.rows[0].end == 0x1400
        && backing.rows[1].bytes.empty() && backing.rows[1].backing == ListingBacking::VirtualZeroFill,
        "A data field consumed virtual or file-overlay bytes");
    Listing cold(project, &image);
    require(cold.previous(Rva{0x1400}) == Rva{0x13fe} && cold.previous(Rva{0x13fc}) == Rva{0x13f8},
            "Backing-boundary predecessors are missing or start inside a valid field");
    const auto bss = listing.page(Rva{0x1200}, 1).rows[0];
    require(bss.kind == ListingRowKind::Bss && bss.end == 0x1240 && !bss.relocation_field
        && bss.reference_ids == std::vector<std::string>{"bss-source"},
        "A BSS source field became initialized data or ceased to be inspectable");
}

void file_tables_read_as_what_they_are()
{
    const auto has = [](const std::vector<ListingPreview>& previews, std::string_view needle) {
        return std::ranges::any_of(previews, [&](const auto& preview) { return preview.text.find(needle) != std::string::npos; });
    };
    const auto imports = image_previews(parse_pe(testing::pe_imports_fixture()));
    for (const auto* needle : {"DOS header", "PE signature", "Image base", "Import directory", "Section ", "Import KERNEL32", "!GetStdHandle", "hint ", "End of import descriptors"})
        require(has(imports, needle), std::string("Missing preview: ") + needle);
    for (std::size_t n = 1; n < imports.size(); ++n)
        require(imports[n].start >= imports[n - 1].end, "Previews overlap");
    const auto resources = image_previews(parse_pe(testing::pe_resources_fixture()));
    require(has(resources, "Resource directory root") && has(resources, "Resource entry ") && has(resources, "Resource data "), "Resources aren't read");
    require(std::ranges::any_of(resources, &ListingPreview::chunked), "A resource payload isn't read as ordinary rows");
    const auto bytes = [](std::string_view value) {
        std::vector<std::byte> out;
        for (const auto c : value) out.push_back(static_cast<std::byte>(c));
        return out;
    };
    using namespace std::string_view_literals;
    require(text_preview(bytes("Hello\0\0\0"sv)) == "\"Hello\"", "A string isn't text");
    require(text_preview(bytes("H\0i\0!\0x\0"sv)) == "L\"Hi!x\"", "UTF-16 isn't text");
    require(text_preview(bytes("ab\0cdefg"sv)).empty() && text_preview(bytes("\x8b\xec\x55\x90"sv)).empty() && text_preview(bytes("abc\0"sv)).empty(),
            "Bytes that aren't text read as text");
    // A rejected number inside a table is that table's bytes: not shown there, and still in the mapping.
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    project.references.push_back({"rejected", "data", Rva{0x10}, RelocationKind::Dir32, "target", 0, {}, ReferenceState::Rejected, ""});
    Listing listing(project, &image);
    const auto row = listing.page(Rva{0}, 1).rows[0];
    require(row.preview.starts_with("DOS header") && row.end == 0x40, "A record isn't one row");
    require(row.reference_ids.empty() && row.reference_count == 0, "A rejected number shows in a table the file explains");
}

void relocation_tables_read_as_what_they_are()
{
    constexpr std::size_t directory = 0x120, table = 0x500;
    constexpr std::uint32_t rva = 0x1300;
    auto bytes = image_bytes();
    put(bytes, directory, rva);
    put(bytes, directory + 4, 44);
    // HIGHLOW five times, then padding, and a second block with a HIGHADJ and its parameter.
    put(bytes, table, 0x1000); put(bytes, table + 4, 20);
    for (unsigned n = 0; n != 5; ++n) put(bytes, table + 8 + n * 2, 0x3004 + n * 4, 2);
    put(bytes, table + 18, 0, 2);
    put(bytes, table + 20, 0x2000); put(bytes, table + 24, 12);
    put(bytes, table + 28, 0x4010, 2); put(bytes, table + 30, 0x7777, 2);
    std::fill_n(bytes.begin() + table + 32, 12, std::byte{0});
    const auto previews = image_previews(parse_pe(bytes));
    const auto text_at = [&](const std::vector<ListingPreview>& list, std::uint64_t start) {
        const auto found = std::ranges::find(list, start, &ListingPreview::start);
        return found == list.end() ? std::string{} : found->text;
    };
    require(text_at(previews, rva) == "Relocation block · page 0x401000 · 6 entries", "A relocation block isn't read");
    require(text_at(previews, rva + 8) == "HIGHLOW 0x401004, 0x401008, 0x40100c, 0x401010", "Relocation entries aren't read");
    require(text_at(previews, rva + 16) == "HIGHLOW 0x401014" && text_at(previews, rva + 18) == "Padding", "A row of entries ran on");
    require(text_at(previews, rva + 28) == "HIGHADJ 0x402010 · adjust 0x7777", "A HIGHADJ parameter read as an address");
    require(text_at(previews, rva + 32) == "End of relocation table", "The end of the table isn't read");
    // A block that can't be walked leaves its bytes and what follows. The blocks before it stand.
    put(bytes, table + 24, 5);
    const auto malformed = image_previews(parse_pe(bytes));
    require(!text_at(malformed, rva).empty() && text_at(malformed, rva + 20).empty() && text_at(malformed, rva + 32).empty(),
            "A malformed relocation block was read anyway");
}

void crt_initializer_tables_name_what_they_call()
{
    auto bytes = image_bytes();
    constexpr std::size_t table = 0x540;
    put(bytes, table, 0);
    put(bytes, table + 4, 0x401010); put(bytes, table + 8, 0x401234); put(bytes, table + 12, 0);
    put(bytes, table + 16, 0); put(bytes, table + 20, 0x401010);
    const auto image = parse_pe(bytes);
    auto project = fixture(image);
    project.sections.push_back({"xca", ".CRT$XCA", Rva{0x1340}, 0x1344});
    project.sections.push_back({"xcu", ".CRT$XCU", Rva{0x1344}, 0x1350});
    project.sections.push_back({"xcz", ".CRT$XCZ", Rva{0x1350}, 0x1354});
    project.sections.push_back({"xta", ".CRT$XTA", Rva{0x1354}, 0x1358});
    Listing listing(project, &image);
    const auto preview = [&](std::uint32_t rva) { return listing.page(Rva{rva}, 1).rows[0]; };
    require(preview(0x1340).preview == "Start of C++ initializers · .CRT$XCA", "The start marker isn't read");
    const auto named = preview(0x1344);
    require(named.preview == "C++ initializer · .CRT$XCU · _target" && named.end == 0x1348, "A slot doesn't name its function");
    require(preview(0x1348).preview == "C++ initializer · .CRT$XCU · 0x401234", "A slot with no symbol doesn't show its address");
    require(preview(0x134c).preview == "C++ initializer · .CRT$XCU · empty", "An empty slot isn't read");
    require(preview(0x1350).preview == "End of C++ initializers · .CRT$XCZ", "The end marker isn't read");
    require(preview(0x1354).preview.empty(), "A termination table read as an initializer table");
    require(crt_initializer_section(".CRT$XIC") && !crt_initializer_section(".CRT$XTA") && !crt_initializer_section(".CRT$XPX"), "The wrong tables count as initializers");
}

void what_the_file_explains_is_labelled()
{
    // Raw bytes past the virtual size pad the file; what's in front of the first section is its headers.
    const auto image = parse_pe(image_bytes(0x400, 0x300));
    auto project = fixture(image);
    Listing listing(project, &image);
    require(listing.page(Rva{0}, 1).rows[0].text == listing_pe_headers, "The PE headers read as a gap");
    const auto padding = listing.page(Rva{0x1300}, 1).rows[0];
    require(padding.kind == ListingRowKind::Gap && padding.text == listing_section_padding, "Section padding read as a gap");
    require(listing.page(Rva{0x1080}, 1).rows[0].text == "unassigned image range", "A real gap lost its name");
    // Addresses no section covers: between the headers and the first section, and past the last one's bytes.
    require(listing.page(Rva{0x800}, 1).rows[0].text == listing_outside_sections
            && listing.page(Rva{0x1800}, 1).rows[0].text == listing_outside_sections, "Addresses outside every section read as a gap");
    require(image_alignment_fill(image, 0x13e0, 0x1400) == false && image_alignment_fill(image, 0x13f4, 0x13ff) == false,
            "A long or unaligned run counted as alignment fill");
    require(image_alignment_fill(image, 0x13f4, 0x1400), "Zero bytes up to an aligned start aren't fill");
    require(!image_alignment_fill(image, 0x1004, 0x1010), "Code bytes counted as alignment fill");
}

void gaps_bss_and_metadata()
{
    const auto image = parse_pe(image_bytes());
    const auto project = fixture(image);
    Listing listing(project, &image);
    const auto raw_gap = listing.page(Rva{0x1080}, 1).rows[0];
    require(raw_gap.kind == ListingRowKind::Gap && raw_gap.backing == ListingBacking::FileBytes && raw_gap.bytes.size() == 16,
            "Unassigned file bytes were hidden");
    const auto bss = listing.page(Rva{0x1205}, 1).rows[0];
    require(bss.kind == ListingRowKind::Bss && bss.end == 0x1240 && bss.backing == ListingBacking::FileBytes
        && note(bss, "original file backing"), "Physical BSS backing was confused with an output payload");
    const auto virtual_bss = listing.page(Rva{0x1500}, 1).rows[0];
    require(virtual_bss.kind == ListingRowKind::Bss && virtual_bss.backing == ListingBacking::VirtualZeroFill
        && virtual_bss.bytes.empty() && !virtual_bss.file_offset, "Virtual BSS consumed file overlay bytes");
    const auto unbacked = listing.page(Rva{0x1900}, 1).rows[0];
    require(unbacked.backing == ListingBacking::Unbacked && unbacked.bytes.empty(), "Unbacked code fabricated bytes");
    Listing metadata(project);
    const auto row = metadata.page(Rva{0x1000}, 1).rows[0];
    require(row.kind == ListingRowKind::Metadata && row.bytes.empty() && row.end == 0x1020 && row.label_count == 3,
            "Metadata-only code allocation did not retain its labels");
    require(metadata.stats().decode_calls == 0, "Metadata-only listing called the decoder");
    require(metadata.page(Rva{image.image_size()}, 1).at_end, "Image-end navigation did not terminate");
    rejects([&] { (void)metadata.page(Rva{image.image_size() + 1}); });
    rejects([&] { (void)metadata.page(Rva{0}, 0); });
}

void unmapped_project_pages_from_its_entry_point()
{
    using Pe = diffzilla::testing::SyntheticPe;
    const auto image = parse_pe(Pe{}.build());
    auto project = create_project(image, "Bare", "fixture.exe");
    Listing bare(project, &image);
    const auto page = bare.page(image.entry_point(), 4);
    require(page.rows.size() == 4 && page.requested == image.entry_point(), "A project with no allocation paged nothing");
    for (const auto& row : page.rows) {
        require(row.kind == ListingRowKind::Gap && row.owner_ids.empty() && row.owner_count == 0,
                "Unowned image bytes were given an owner");
        require(row.backing == ListingBacking::FileBytes && row.bytes.size() == 16, "Unowned file bytes were hidden");
    }
    require(bare.stats().decode_calls == 0, "An unowned range was decoded as code");

    (void)seed_imports(project, image);
    Listing seeded(project, &image);
    // Each slot is its own row, read as the import it is.
    const auto slots = seeded.page(Rva{Pe::kernel_slots_rva}, 2).rows;
    const auto& slot = slots[0];
    require(slot.kind == ListingRowKind::Gap && slot.label_count == 1 && slot.end == Pe::kernel_slots_rva + 4
            && slot.labels[0].name == "__imp__GetStdHandle" && slot.labels[0].rva == Rva{Pe::kernel_slots_rva}
            && slot.preview.ends_with("!GetStdHandle") && slots[1].labels[0].name == "__imp__ExitProcess", "Seeded import slots carry no labels");
    Listing metadata(project);
    require(metadata.page(image.entry_point(), 1).rows[0].kind == ListingRowKind::Gap,
            "An unowned address without an image is not a gap");
}

void overlaps_unresolved_and_boundaries()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    project.contributions.push_back({"overlap", "module", "logical", Rva{0x1003}, 3, SectionKind::Data, 1});
    project.references.push_back({"unresolved", {}, Rva{0x1802}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Unresolved});
    project.references.push_back({"rejected", "code", Rva{0x1004}, RelocationKind::Rel32, "target", 0, {}, ReferenceState::Rejected});
    Listing listing(project, &image);
    const auto overlap = listing.page(Rva{0x1003}, 1).rows[0];
    require(overlap.kind == ListingRowKind::Overlap && overlap.owner_count == 2 && overlap.reference_count == 2
        && overlap.end == 0x1006, "Overlapping ownership or reference states were silently selected away");
    const auto unresolved = listing.page(Rva{0x1802}, 1).rows[0];
    require(unresolved.reference_ids == std::vector<std::string>{"unresolved"}, "Unowned reference disappeared from its source address");
    require(listing.reference("unresolved")->reference.state == ReferenceState::Unresolved
        && !listing.reference("unresolved")->intended_target, "Unresolved target was invented");
    project.contributions.pop_back();
    project.contributions[0].size = 4;
    project.contributions.push_back({"next-code", "module", "logical", Rva{0x1004}, 0x1c, SectionKind::Code, 1});
    listing.reset(project, &image);
    const auto crossing = listing.page(Rva{0x1003}, 1).rows[0];
    require(crossing.kind == ListingRowKind::Bytes && crossing.end == 0x1004
        && crossing.bytes == std::vector<std::byte>{std::byte{0xe8}} && crossing.instruction_targets.empty()
        && note(crossing, "would cross a contribution") && crossing.owner_count == 1,
        "Boundary-crossing probe was presented as an ordinary instruction");
    const auto independent = listing.page(Rva{0x1004}, 1).rows[0];
    require(independent.start == Rva{0x1004} && independent.end <= 0x1020,
        "The next contribution did not retain its independent decode seed");
}

void invalid_and_truncated_decode()
{
    auto bytes = image_bytes();
    std::fill(bytes.begin() + 0x500, bytes.begin() + 0x520, std::byte{0x66});
    bytes[0x5ff] = std::byte{0x0f};
    const auto image = parse_pe(std::move(bytes));
    auto project = fixture(image);
    project.contributions.push_back({"prefixes", "module", "logical", Rva{0x1300}, 0x20, SectionKind::Code, 1});
    project.contributions.push_back({"last-byte", "module", "logical", Rva{0x13ff}, 1, SectionKind::Code, 1});
    Listing listing(project, &image);
    const auto invalid = listing.page(Rva{0x1300}, 8);
    require(invalid.rows.size() == 8, "Invalid decoding stalled pagination");
    for (std::size_t i = 0; i < invalid.rows.size(); ++i)
        require(invalid.rows[i].start.value == 0x1300 + i && invalid.rows[i].end == 0x1301 + i,
                "Invalid prefix run did not make one-byte progress");
    const auto tail = listing.page(Rva{0x13ff}, 2);
    require(tail.rows[0].kind == ListingRowKind::Bytes && tail.rows[0].end == 0x1400
        && tail.rows[0].bytes == std::vector<std::byte>{std::byte{0x0f}} && note(tail.rows[0], "truncated"),
        "Truncated instruction read past its physical backing");
    require(tail.rows[1].bytes.empty() && tail.rows[1].backing == ListingBacking::VirtualZeroFill,
            "Virtual tail was decoded from file overlay");
}

void a_record_holding_a_whole_module_is_walked_to_its_end()
{
    // More instructions than one function ever has, one after another.
    constexpr std::uint32_t instructions = 4000, code_size = instructions * 5 + 1;
    auto bytes = image_bytes(0x8000, 0x8000);
    for (std::uint32_t n = 0; n < instructions; ++n) {
        bytes[0x200 + n * 5] = std::byte{0xb8};
        put(bytes, 0x200 + n * 5 + 1, n);
    }
    bytes[0x200 + instructions * 5] = std::byte{0xc3};
    // Then an instruction nothing leads to.
    bytes[0x200 + code_size] = std::byte{0xb8};
    const auto image = parse_pe(bytes);
    auto project = fixture(image);
    project.contributions = {{"code", "module", "logical", Rva{0x1000}, code_size + 5, SectionKind::Code, 1}};
    project.symbols = {{"entry", "_entry", {}, "code", Rva{0x1000}}};
    project.references.clear();
    Listing listing(project, &image);
    const auto read = [&](Rva address) {
        auto page = listing.page(address, 1);
        for (unsigned jobs = 0; page.pending; ++jobs) {
            require(jobs < 100000, "Classification did not finish");
            page = listing.resume(*page.continuation, 1);
        }
        return page.rows.at(0);
    };
    const auto last = read(Rva{0x1000 + (instructions - 1) * 5});
    require(!last.tentative && !last.analysis_stopped, "An instruction that plainly runs was reported as unreached");
    const auto stranded = read(Rva{0x1000 + code_size});
    require(stranded.tentative && !stranded.analysis_stopped, "Code nothing reaches stopped being reported");
}

void bounded_seek_cache_and_resume()
{
    constexpr std::uint32_t code_size = 0x14000;
    const auto image = parse_pe(image_bytes(0x16000, 0x16000));
    auto project = fixture(image);
    project.contributions = {{"code", "module", "logical", Rva{0x1000}, code_size, SectionKind::Code, 1}};
    Listing listing(project, &image);
    const auto target = Rva{0x1000 + code_size - 1};
    auto page = listing.page(target, 1);
    unsigned jobs = 1;
    while (page.pending) {
        require(page.rows.empty() && page.continuation && page.decoded_bytes <= 64 * 1024,
                "Seek did not stop at its decode-work budget");
        require(++jobs < 1000, "Bounded seek failed to resume forward progress");
        page = listing.resume(*page.continuation, 1);
    }
    require(jobs > 1 && page.rows.size() == 1 && page.rows[0].start == target,
            "Cold distant seek did not produce the requested instruction");
    require(page.decoded_bytes <= 64 * 1024 && listing.stats().cached_bytes <= 32 * 1024 * 1024,
            "Decode job or retained cache exceeded its budget");
    require(listing.previous(target) == Rva{target.value - 1}, "Previous address was lost after bounded forward scanning");
    const auto calls = listing.stats().decode_calls;
    const auto warm = listing.page(target, 1);
    require(warm.rows[0].start == target && listing.stats().decode_calls == calls, "Warm seek decoded cached bytes again");
}

void reset_binding_and_owned_replies()
{
    const auto image = parse_pe(image_bytes());
    auto project = std::make_unique<Project>(fixture(image));
    Listing listing(*project, &image);
    const auto old = listing.page(Rva{0x1000}, 3);
    const auto calls = listing.stats().decode_calls;
    require(listing.reference("call")->intended_target == Rva{0x1010}
        && listing.references_to("target") == std::vector<std::string>{"call"}, "Initial reference indexes are wrong");
    auto replacement = std::make_unique<Project>(*project);
    replacement->symbols[0].name = "renamed_entry";
    replacement->references[0].target_id = "anchor:code";
    replacement->references[0].addend = 0x10;
    project = std::move(replacement);
    listing.reset(*project, &image);
    require(old.rows[0].labels[0].name == "entry_alias" || old.rows[0].labels[0].name == "_entry",
            "Owned page labels changed after draft destruction");
    require(std::ranges::any_of(old.rows[0].labels, [](const auto& label) { return label.name == "_entry"; }),
            "Old reply borrowed labels from the destroyed draft");
    require(old.continuation.has_value(), "Fixture did not retain an old cursor");
    rejects([&] { (void)listing.resume(*old.continuation); });
    const auto current = listing.page(Rva{0x1000}, 3);
    require(current.generation != old.generation && listing.stats().decode_calls == calls,
            "Reset reused stale annotations or discarded unchanged-image decode bytes");
    require(std::ranges::any_of(current.rows[0].labels, [](const auto& label) { return label.name == "renamed_entry"; }),
            "Reset failed to rebuild labels");
    const auto reference = listing.reference("call");
    require(reference && reference->reference.target_id == "anchor:code" && reference->reference.addend == 0x10
        && reference->reference.observed_target == Rva{0x1010} && reference->intended_target == Rva{0x1010},
        "Rebinding confused saved observation with current intent");
    require(listing.references_to("target").empty() && listing.references_to("anchor:code") == std::vector<std::string>{"call"},
            "Reset kept stale incoming references");
    auto invalid = *project; invalid.image.sha256 = std::string(64, 'f');
    rejects([&] { listing.reset(invalid, &image); });
    rejects([&] { (void)listing.page(Rva{0x1000}); });
    listing.reset(*project, &image);
    require(listing.page(Rva{0x1000}, 1).rows.size() == 1, "Listing could not recover from failed reset");
}

void operand_observations_are_not_relocations()
{
    auto bytes = image_bytes();
    const unsigned char code[]{0xa1,0x00,0x11,0x40,0x00,0x64,0xa1,0x00,0x11,0x40,0x00};
    for (std::size_t i = 0; i < std::size(code); ++i) bytes[0x200 + i] = static_cast<std::byte>(code[i]);
    const auto image = parse_pe(std::move(bytes));
    auto project = fixture(image); project.references.clear();
    Listing listing(project, &image);
    const auto page = listing.page(Rva{0x1000}, 2);
    require(page.rows[0].instruction_targets.size() == 1 && page.rows[0].instruction_targets[0].rva == Rva{0x1100}
        && !page.rows[0].instruction_targets[0].relative && page.rows[0].instruction_targets[0].field_offset == 1,
        "Absolute memory observation has wrong operand address");
    require(page.rows[1].instruction_targets.empty(), "FS-relative address was treated as a flat image pointer");
    require(project.references.empty() && page.rows[0].reference_ids.empty(), "Decoder silently created accepted relocations");
}

void scale_and_annotation_limits()
{
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    project.image.image_size = 0x400000;
    project.sections[0].end = project.image.image_size;
    project.contributions.clear(); project.symbols.clear(); project.references.clear();
    for (unsigned i = 0; i < 25000; ++i) {
        const auto owner = "c" + std::to_string(i);
        project.contributions.push_back({owner, "module", "logical", Rva{0x1000 + i * 8}, 4, SectionKind::Data, 1});
        project.symbols.push_back({"s" + std::to_string(i), "symbol_" + std::to_string(i), {}, owner, Rva{0x1000 + i * 8}});
    }
    for (unsigned i = 0; i < 130000; ++i) {
        const auto owner = i % 25000;
        project.references.push_back({"r" + std::to_string(i), "c" + std::to_string(owner), Rva{0x1000 + owner * 8},
            RelocationKind::Dir32, "s0", 0, {}, ReferenceState::Accepted});
    }
    for (unsigned i = 0; i < 40; ++i) {
        project.symbols.push_back({"alias" + std::to_string(i), "alias_" + std::to_string(i), {}, "c0", Rva{0x1000}});
        project.references.push_back({"unknown" + std::to_string(i), {}, Rva{0x1000}, RelocationKind::Dir32,
                                      {}, 0, {}, ReferenceState::Unresolved});
    }
    Listing listing(project);
    const auto page = listing.page(Rva{0x1000}, 10000);
    require(page.rows.size() == 256 && page.rows[0].labels.size() == 16 && page.rows[0].label_count == 41
        && page.rows[0].reference_ids.size() == 16 && page.rows[0].reference_count == 46
        && page.rows[0].annotations_truncated, "Dense metadata escaped bounded row/annotation limits");
    require(listing.stats().decode_calls == 0, "Metadata index eagerly decoded large-scale data");
    const auto targets = listing.search("s24999", ListingTargetKind::Symbol);
    require(targets.size() == 1 && targets[0].id == "s24999", "Indexed target search missed the final symbol");
    require(listing.references_to("s0", 10000).size() == 256, "Incoming-reference response is unbounded");
    const auto counts = listing.symbol_reference_counts("s0");
    require(counts.bound == 130000 && counts.foreign_accepted == 0, "Dense symbol summary lost bound/same-module references");
    require(listing.symbol_reference_counts("s24999").bound == 0, "Unreferenced symbol inherited another summary");
    rejects([&] { listing.symbol_reference_counts("missing"); });
    rejects([&] { listing.symbol_reference_counts("anchor:c0"); });
    require(listing.reference("unknown0")->reference.state == ReferenceState::Unresolved, "Truncated annotation is no longer inspectable by ID");
}

std::vector<std::byte> decodable_bytes()
{
    auto bytes = image_bytes();
    // An unowned prologue at 0x1020, a padding byte, and a five-byte load at 0x103c.
    const unsigned char gap[]{0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3, 0xcc};
    for (std::size_t i = 0; i < std::size(gap); ++i) bytes[0x220 + i] = static_cast<std::byte>(gap[i]);
    const unsigned char load[]{0xb8, 0x01, 0x00, 0x00, 0x00};
    for (std::size_t i = 0; i < std::size(load); ++i) bytes[0x23c + i] = static_cast<std::byte>(load[i]);
    bytes[0x240] = std::byte{0xc3};
    bytes[0x2ff] = std::byte{0xf0}; bytes[0x300] = std::byte{0x90};
    bytes[0x5fe] = std::byte{0xb8}; bytes[0x5ff] = std::byte{0x01};
    return bytes;
}

void decoding_on_request_marks_unowned_instructions()
{
    const auto image = parse_pe(decodable_bytes());
    const auto project = fixture(image);
    Listing listing(project, &image);
    require(listing.page(Rva{0x1020}, 1).rows[0].kind == ListingRowKind::Gap, "Unowned bytes decoded without a seed");
    require(listing.decode_seeds().empty() && !listing.decode_seed(Rva{0x1020}), "A fresh listing already carries seeds");

    listing.set_decode_seeds({Rva{0x1020}, Rva{0x1000}, Rva{0x1500}});
    require(listing.decode_seeds() == std::vector<Rva>{Rva{0x1020}}, "Owned or unbacked seeds were retained");
    require(listing.decode_seed(Rva{0x1025}) == Rva{0x1020} && !listing.decode_seed(Rva{0x1010}),
            "Seed lookup does not follow its own region");
    const auto page = listing.page(Rva{0x1020}, 4);
    require(page.rows.size() == 4 && page.rows[0].end == 0x1021 && page.rows[1].end == 0x1023
        && page.rows[2].end == 0x1025 && page.rows[3].end == 0x1026, "Requested decoding produced wrong boundaries");
    for (const auto& row : page.rows) {
        require(row.kind == ListingRowKind::Instruction && row.tentative && row.owner_ids.empty(),
                "Unowned decoded rows are not marked tentative");
    }
    require(page.rows[1].text.starts_with("mov"), "Unowned bytes were not formatted as instructions");
    const auto interior = listing.page(Rva{0x1022}, 1);
    require(interior.rows[0].start == Rva{0x1021} && note(interior.rows[0], "inside"),
            "Interior seek into unowned code invented a boundary");
    require(listing.previous(Rva{0x1023}) == Rva{0x1021}, "Previous navigation ignores requested decoding");

    listing.set_decode_seeds({Rva{0x103c}, Rva{0x1040}});
    const auto crossing = listing.page(Rva{0x103c}, 1);
    require(crossing.rows[0].kind == ListingRowKind::Bytes && !crossing.rows[0].tentative
        && crossing.rows[0].end == 0x1040 && note(crossing.rows[0], "would cross"),
        "A decoded instruction ran into the following seed's region");
    require(listing.page(Rva{0x1040}, 1).rows[0].kind == ListingRowKind::Instruction, "The following seed lost its own region");

    listing.set_decode_seeds({Rva{0x1020}});
    auto owned = project;
    owned.contributions.push_back({"claimed", "module", "logical", Rva{0x1020}, 0x10, SectionKind::Code, 1});
    listing.reset(owned, &image);
    require(listing.decode_seeds().empty(), "A seed survived the allocation that claimed it");
    listing.set_decode_seeds({Rva{0x1040}});
    listing.reset(owned, &image);
    require(listing.decode_seeds() == std::vector<Rva>{Rva{0x1040}}, "Reset dropped a still-unowned seed");
    listing.set_decode_seeds({});
    require(listing.page(Rva{0x1040}, 1).rows[0].kind == ListingRowKind::Gap, "Clearing a seed left its rows decoded");
}

void linear_sweep_proposes_an_extent()
{
    const auto image = parse_pe(decodable_bytes());
    const auto project = fixture(image);
    Listing listing(project, &image);
    const auto call = listing.sweep(Rva{0x1000}, true);
    require(call.start == Rva{0x1000} && call.end == 0x1009 && call.instructions == 4
        && call.reason == SweepEnd::Transfer, "A sweep did not end after the returning instruction");
    const auto whole = listing.sweep(Rva{0x1000}, false);
    require(whole.end == 0x1020 && whole.reason == SweepEnd::Boundary && whole.instructions == 27,
            "A sweep without a transfer stop did not run to the boundary");
    const auto unowned = listing.sweep(Rva{0x1020}, true);
    require(unowned.end == 0x1027 && unowned.instructions == 5 && unowned.reason == SweepEnd::Transfer,
            "A sweep of unowned bytes did not reach its return");
    const auto padding = listing.sweep(Rva{0x1027}, true);
    require(padding.end == 0x1027 && padding.instructions == 0 && padding.reason == SweepEnd::Padding,
            "A sweep consumed padding");
    const auto invalid = listing.sweep(Rva{0x10ff}, true);
    require(invalid.end == 0x10ff && invalid.reason == SweepEnd::Invalid, "A sweep accepted an invalid encoding");
    const auto truncated = listing.sweep(Rva{0x13fe}, true);
    require(truncated.end == 0x13fe && truncated.reason == SweepEnd::Backing,
            "A sweep read past its file backing");
    const auto virtual_fill = listing.sweep(Rva{0x1500}, true);
    require(virtual_fill.instructions == 0 && virtual_fill.reason == SweepEnd::Backing,
            "A sweep decoded virtual zero-fill");
    require(listing.decode_seeds().empty(), "Sweeping created a decode seed");
    rejects([&] { (void)listing.sweep(Rva{image.image_size()}, true); });
}

void branch_discovery_and_limits()
{
    auto bytes = testing::switch_bytes();
    const unsigned diamond[]{0x85,0xc0,0x74,0x03,0x90,0xc3,0xcc,0xb8,0x01,0x00,0x00,0x00,0xc3};
    for (std::size_t i = 0; i < std::size(diamond); ++i) bytes[0x200 + i] = static_cast<std::byte>(diamond[i]);
    const auto image = parse_pe(bytes);
    auto project = testing::discovery_project(image);
    project.symbols = {{"alias", "alias", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
                       {"next", "next", {}, {}, Rva{0x1010}, SymbolBinding::External, SymbolKind::Function}};
    Listing listing(project, &image);
    const auto proposal = listing.discover_function(Rva{0x1000});
    require(proposal.primary.end == 0x100d && proposal.complete && proposal.safe_layout
        && proposal.executable.size() == 6, "Diamond discovery stopped at the first return or claimed padding beyond its paths");
    require(listing.sweep(Rva{0x1000}, true).end == 0x1006, "Discovery changed the compatible linear sweep");
    DiscoveryLimits limits; limits.instructions = 2;
    const auto cold = listing.discover_function(Rva{0x1000}, limits);
    (void)listing.page(Rva{0x1000}, 5);
    const auto warm = listing.discover_function(Rva{0x1000}, limits);
    require(cold == warm && cold.limited && !cold.complete, "Cold/warm discovery limits differ");
    std::stop_source stopped; stopped.request_stop(); NativeTaskControl control{stopped.get_token()};
    try { (void)listing.discover_function(Rva{0x1000}, {}, &control); throw std::runtime_error("Cancellation was ignored"); }
    catch (const TaskCancelled&) {}
    bytes[0x200] = std::byte{0xe8}; testing::put32(bytes, 0x201, 0x1b); bytes[0x205] = std::byte{0xc3};
    const auto called_image = parse_pe(bytes); auto called_project = testing::discovery_project(called_image);
    const auto called = discover_function(called_project, called_image, Rva{0x1000});
    require(called.executable.size() == 2 && called.primary.end == 0x1006
        && std::ranges::any_of(called.edges, [](auto e) { return e.kind == DiscoveryEdgeKind::Call && e.target.value == 0x1020; }),
        "Function discovery absorbed an ordinary callee");
    testing::put32(bytes, 0x201, 0xfffffffbu);
    const auto recursive_image = parse_pe(bytes); const auto recursive_project = testing::discovery_project(recursive_image);
    require(discover_function(recursive_project, recursive_image, Rva{0x1000}).executable.size() == 2,
        "Recursive call created extra ownership");
    bytes[0x200] = std::byte{0x90}; bytes[0x201] = std::byte{0xeb}; bytes[0x202] = std::byte{0xfd};
    const auto loop_image = parse_pe(bytes); const auto loop_project = testing::discovery_project(loop_image);
    require(discover_function(loop_project, loop_image, Rva{0x1000}).executable.size() == 2, "Backward loop did not converge");
    bytes[0x200] = std::byte{0x75}; bytes[0x201] = std::byte{1}; bytes[0x202] = std::byte{0xb8};
    testing::put32(bytes, 0x203, 1); bytes[0x207] = std::byte{0xc3};
    const auto interior_image = parse_pe(bytes); const auto interior_project = testing::discovery_project(interior_image);
    const auto interior = discover_function(interior_project, interior_image, Rva{0x1000});
    require(std::ranges::any_of(interior.exits, [](auto e) { return e.kind == DiscoveryExitKind::Conflict; })
        && !interior.safe_layout, "Instruction-interior target was accepted as a second stream");
}

void inline_tables_are_lazy_owned_data()
{
    for (const auto after : {false, true}) {
        const auto image = parse_pe(testing::switch_bytes(after));
        auto project = testing::discovery_project(image, true, after);
        Listing listing(project, &image);
        require(listing.stats().decode_calls == 0, "Constructing mixed listing decoded eagerly");
        const auto proposal = listing.discover_function(Rva{0x1000});
        require(proposal.tables.size() == 1 && proposal.tables[0].confirmed && proposal.tables[0].span.end == 0x1028
            && proposal.primary.end == (after ? 0x1031u : 0x1028u), "Short symbol size truncated the inline allocation/table");
        auto page = listing.page(Rva{0x1023}, 1);
        while (page.pending) page = listing.resume(*page.continuation, 1);
        require(page.rows.size() == 1 && page.rows[0].start.value == 0x1020 && page.rows[0].end == 0x1024
            && page.rows[0].inline_table && page.rows[0].text.starts_with("dd ") && page.rows[0].owner_ids == std::vector<StableId>{"switch"}
            && project.references.empty(), "Cold interior table seek needed a scan or changed ownership");
        const auto next = listing.resume(*page.continuation, 1);
        require(next.rows[0].start.value == 0x1024 && next.rows[0].inline_table, "Table pagination lost DWORD boundaries");
        require(listing.previous(Rva{0x1028}) == Rva{0x1024}, "Table backward navigation lost the trailing entry");
        Listing cold(project, &image);
        require(cold.previous(Rva{0x1028}) == Rva{0x1024}, "Cold backward navigation decoded the table as instructions");
        const auto dispatch = listing.page(Rva{0x1008}, 1);
        require(dispatch.rows[0].kind == ListingRowKind::Instruction && !dispatch.rows[0].inline_table,
            "A dispatch operand DIR32 became a data row");
        if (after) require(listing.page(Rva{0x1028}, 1).rows[0].kind == ListingRowKind::Instruction,
            "Listing failed to restart code after an inline table");
        project.symbols.clear(); listing.reset(project, &image);
        require(listing.page(Rva{0x1020}, 1).rows[0].inline_table, "Table rendering depends on saved labels");
    }
    const auto image = parse_pe(testing::switch_bytes());
    auto project = testing::discovery_project(image);
    project.symbols.push_back({"next", "next", {}, {}, Rva{0x1028}, SymbolBinding::External, SymbolKind::Function});
    const auto proposal = discover_function(project, image, Rva{0x1000});
    require(proposal.primary.end == 0x1028 && proposal.safe_layout && proposal.complete,
        "Unowned switch proposal failed to include its trailing table without claiming the next function");
    auto changed = testing::switch_bytes(); changed[0x203] = std::byte{0x74};
    const auto unsupported_image = parse_pe(changed); const auto unsupported_project = testing::discovery_project(unsupported_image);
    const auto unsupported = discover_function(unsupported_project, unsupported_image, Rva{0x1000});
    require(!unsupported.complete && unsupported.tables.empty() && unsupported.primary.end < 0x1028,
        "An unproven signed/equality guard grew unowned storage through pointer-looking words");
}

void large_table_classification_resumes_with_a_cold_budget()
{
    auto bytes = image_bytes(0x4000, 0x4000);
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0x4200, std::byte{0xcc});
    const unsigned code[]{0x81,0xf8,0xff,0x07,0x00,0x00,0x0f,0x87,0x07,0x00,0x00,0x00,0xff,0x24,0x85};
    for (std::size_t i = 0; i < std::size(code); ++i) bytes[0x200 + i] = static_cast<std::byte>(code[i]);
    put(bytes, 0x20f, 0x401020); bytes[0x213] = bytes[0x218] = std::byte{0xc3};
    for (unsigned i = 0; i < 2048; ++i) put(bytes, 0x220 + i * 4, 0x401018);
    const auto image = parse_pe(bytes); auto project = fixture(image);
    project.contributions = {{"large-table", "module", "logical", Rva{0x1000}, 0x2020, SectionKind::Code}};
    project.symbols.clear(); project.references.clear();
    Listing listing(project, &image);
    auto page = listing.page(Rva{0x301f}, 1);
    require(page.pending && page.continuation && page.rows.empty(), "Large cold table classification was eager");
    unsigned slices = 0;
    while (page.pending) {
        require(page.decoded_bytes <= 64 * 1024 && ++slices < 40, "Table classification exceeded its job budget or failed to resume");
        page = listing.resume(*page.continuation, 1);
    }
    require(slices > 1 && page.rows[0].start.value == 0x301c && page.rows[0].inline_table,
        "Large cold seek did not preserve the final DWORD boundary");
    require(listing.stats().cached_bytes <= 32 * 1024 * 1024, "Transient table facts exceeded the retained cache bound");
}

void guarded_values_reject_modification_and_bypass()
{
    for (const auto modified : {false, true}) {
        auto bytes = testing::switch_bytes();
        std::fill(bytes.begin() + 0x200, bytes.begin() + 0x220, std::byte{0xcc});
        const unsigned prefix[]{0x83,0x7d,0xfc,0x01,0x77,0x0c,0x8b,0x45,0xfc};
        for (std::size_t i = 0; i < std::size(prefix); ++i) bytes[0x200 + i] = static_cast<std::byte>(prefix[i]);
        auto dispatch = std::size_t{0x209};
        if (modified) bytes[dispatch++] = std::byte{0x40};
        bytes[dispatch] = std::byte{0xff}; bytes[dispatch + 1] = std::byte{0x24}; bytes[dispatch + 2] = std::byte{0x85};
        testing::put32(bytes, dispatch + 3, 0x401020);
        bytes[0x212] = bytes[0x218] = bytes[0x21c] = std::byte{0xc3};
        testing::put32(bytes, 0x220, 0x401018); testing::put32(bytes, 0x224, 0x40101c);
        const auto image = parse_pe(bytes); const auto project = testing::discovery_project(image);
        const auto proposal = discover_function(project, image, Rva{0x1000});
        require(modified ? proposal.tables.empty() : proposal.tables.size() == 1 && proposal.tables[0].confirmed,
            "Stack-value guard failed to preserve the guarded index or accepted its modification");
    }
    auto bytes = testing::switch_bytes();
    const unsigned bypass[]{0x74,0x07,0x83,0xf8,0x01,0x77,0x07,0x90,0x90,0xff,0x24,0x85};
    for (std::size_t i = 0; i < std::size(bypass); ++i) bytes[0x200 + i] = static_cast<std::byte>(bypass[i]);
    testing::put32(bytes, 0x20c, 0x401020); bytes[0x210] = std::byte{0xc3};
    const auto image = parse_pe(bytes); const auto project = testing::discovery_project(image);
    require(discover_function(project, image, Rva{0x1000}).tables.empty(), "Guard bypass was treated as domination");
    bytes = testing::switch_bytes();
    std::fill(bytes.begin() + 0x200, bytes.begin() + 0x240, std::byte{0xcc});
    const unsigned stack_cycle[]{0x83,0x7d,0xfc,0x00,0x77,0x1a,0x8b,0x45,0xfc,0xff,0x24,0x85};
    for (std::size_t i = 0; i < std::size(stack_cycle); ++i) bytes[0x200 + i] = static_cast<std::byte>(stack_cycle[i]);
    testing::put32(bytes, 0x20c, 0x401030);
    const unsigned store[]{0xc7,0x45,0xfc,0xff,0x00,0x00,0x00,0xeb,0xed};
    for (std::size_t i = 0; i < std::size(store); ++i) bytes[0x210 + i] = static_cast<std::byte>(store[i]);
    bytes[0x220] = std::byte{0xc3}; testing::put32(bytes, 0x230, 0x401010);
    const auto cycle_image = parse_pe(bytes); const auto cycle_project = testing::discovery_project(cycle_image);
    const auto cycle = discover_function(cycle_project, cycle_image, Rva{0x1000});
    require(cycle.tables.size() == 1 && !cycle.tables[0].confirmed && cycle.primary.end < 0x1034,
        "A stack-slot rewrite bypassing a repeated guard retained automatic table extent");
    for (const auto opcode : {0xe2u, 0xe3u}) {
        bytes = testing::switch_bytes(); bytes[0x200] = static_cast<std::byte>(opcode);
        bytes[0x201] = std::byte{0xfe}; bytes[0x202] = std::byte{0xc3};
        const auto loop_image = parse_pe(bytes); const auto loop_project = testing::discovery_project(loop_image);
        const auto p = discover_function(loop_project, loop_image, Rva{0x1000});
        require(p.executable.size() == 2 && p.complete, "LOOP/JECXZ lost target, fallthrough or convergence");
    }
}

void discovery_shared_and_boundary_exits()
{
    auto bytes = testing::switch_bytes(); bytes[0x200] = std::byte{0xeb}; bytes[0x201] = std::byte{0x1f};
    const auto image = parse_pe(bytes); auto project = testing::discovery_project(image);
    project.contributions = {{"shared", "module", "text", Rva{0x1020}, 0x20, SectionKind::Code}};
    auto p = discover_function(project, image, Rva{0x1000});
    require(p.primary.end == 0x1002 && p.reused == std::vector<Rva>{Rva{0x1021}}, "Shared interior was duplicated into the primary owner");
    project.symbols = {{"known", "known", {}, "shared", Rva{0x1021}, SymbolBinding::External, SymbolKind::Function}};
    p = discover_function(project, image, Rva{0x1000});
    require(std::ranges::any_of(p.exits, [](auto e) { return e.kind == DiscoveryExitKind::KnownFunction; }), "Tail transfer absorbed another function entry");
    project.contributions.clear(); project.symbols.clear(); project.sections[0].end = 0x1010;
    p = discover_function(project, image, Rva{0x1000});
    require(p.detached == std::vector<Rva>{Rva{0x1021}} && p.primary.end == 0x1002, "Section boundary did not expose an unchecked detached candidate");
}


static_assert(!std::is_default_constructible_v<ProjectRevision>);
static_assert(!std::is_constructible_v<ProjectRevision, std::shared_ptr<const Project>>);
static_assert(std::is_nothrow_copy_constructible_v<ProjectRevision>);

struct RevisionDirectory {
    std::filesystem::path root;
    RevisionDirectory() {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned i = 0; i < 100; ++i) {
            root = std::filesystem::temp_directory_path() / ("em-revision-" + std::to_string(seed) + "-" + std::to_string(i));
            if (std::filesystem::create_directory(root)) return;
        }
        throw std::runtime_error("Cannot create revision listing fixture");
    }
    ~RevisionDirectory() { std::error_code ignored; std::filesystem::remove_all(root, ignored); }
};

void owned_revision_lifetime_and_reset()
{
    const auto image = parse_pe(image_bytes());
    std::unique_ptr<Listing> initial, current;
    std::weak_ptr<const Project> previous;
    {
        RevisionDirectory directory;
        save_project_new(fixture(image), directory.root / "project");
        ProjectEditor editor(load_project_snapshot(directory.root / "project"));
        auto revision = editor.retain_revision();
        require(&revision.project() == &editor.draft(), "Revision handle copied the project");
        initial = std::make_unique<Listing>(revision, &image);
        const auto original = initial->page(Rva{0x1000}, 3);
        require(original.continuation.has_value(), "Owned listing fixture has no cursor");
        require(editor.apply("Rename retained entry", [](Project& p) { p.symbols[0].name = "owned_revision_entry"; }),
                "Revision fixture edit failed");
        current = std::make_unique<Listing>(editor.retain_revision(), &image);
        const auto old_current = current->page(Rva{0x1000}, 3);
        require(old_current.continuation.has_value(), "Owned current listing has no cursor");
        const auto calls = current->stats().decode_calls;
        (void)current->discover_function(Rva{0x1000});
        previous = editor.retain_draft();
        require(editor.apply("Rename another revision", [](Project& p) { p.symbols[0].name = "latest_revision_entry"; }),
                "Second revision edit failed");
        require(!previous.expired(), "Listing did not retain its indexed revision");
        current->reset(editor.retain_revision(), &image);
        require(previous.expired(), "Listing reset retained a revision parent chain");
        const auto page = current->page(Rva{0x1000}, 3);
        require(current->stats().decode_calls == calls, "Owned reset discarded same-image decoded bytes");
        require(std::ranges::any_of(page.rows[0].labels, [](const auto& l) { return l.name == "latest_revision_entry"; }),
                "Owned reset retained stale annotations");
        rejects([&] { (void)current->resume(*old_current.continuation); });
        require(std::ranges::any_of(initial->page(Rva{0x1000}, 3).rows[0].labels,
                    [](const auto& l) { return l.name == "_entry"; }), "Later edits changed a retained initial listing");
        const auto changes = editor.prepare_save("Save retained revision");
        editor.mark_saved(commit_project_changes(editor.base(), changes).snapshot);
        current->reset(editor.retain_revision(), &image);
        require(editor.undo() && editor.redo(), "Owned revision readers broke Save history");
        auto moved_from = editor.retain_revision();
        auto moved = std::move(moved_from);
        rejects([&] { (void)moved_from.project(); });
        auto mismatch_bytes = image_bytes(); mismatch_bytes[0x200] = std::byte{0xcc};
        const auto mismatch = parse_pe(mismatch_bytes);
        rejects([&] { current->reset(moved, &mismatch); });
        rejects([&] { (void)current->page(Rva{0x1000}); });
        current->reset(moved, &image);
    }
    // Both editor/snapshot and on-disk fixture are gone; image remains borrowed.
    require(initial->reference("call")->intended_target == Rva{0x1010}, "Owned listing outlived its project incorrectly");
    require(!current->search("latest_revision_entry").empty(), "Owned reset lost project storage after editor destruction");
    auto invalid = fixture(image); invalid.modules[0].id = "missing-owner";
    rejects([&] { Listing borrowed(invalid, &image); });
}

void owned_revision_skips_revalidation()
{
    RevisionDirectory directory;
    const auto measure = [](auto&& operation) {
        benchmark::begin_allocations();
        try { operation(); }
        catch (...) { (void)benchmark::end_allocations(); throw; }
        return benchmark::end_allocations();
    };
    for (const std::size_t count : {64u, 4096u}) {
        Project p; p.id = "project"; p.name = "Listing validation allocation fixture";
        p.image = {"image", "not-executed.exe", std::string(64, 'a'), 0x400000, static_cast<std::uint32_t>(0x3000 + 4 * count)};
        p.sections = {{"section", ".data", Rva{0x1000}, 0x1000 + 4 * (count + 1)}};
        p.modules = {{"module", "Main", "main.obj", "modules/main.toml"}};
        p.contributions = {{"data", "module", "section", Rva{0x1000}, 4 * (count + 1), SectionKind::Data, 4}};
        p.symbols = {{"target", "Target", {}, "data", Rva{0x1000}}};
        for (std::size_t i = 0; i < count; ++i)
            p.references.push_back({"ref-" + std::to_string(i), "data", Rva{static_cast<std::uint32_t>(0x1004 + 4 * i)},
                                   RelocationKind::Dir32, "target", 0, Rva{0x1000}, ReferenceState::Accepted});
        const auto path = directory.root / std::to_string(count); save_project_new(p, path);
        ProjectEditor editor(load_project_snapshot(path));
        const auto validation = measure([&] { validate_structure(editor.draft()); });
        const auto borrowed = measure([&] { Listing listing(editor.draft()); require(listing.symbol_reference_counts("target").bound == count, "Borrowed listing count differs"); });
        const auto owned = measure([&] { Listing listing(editor.retain_revision()); require(listing.symbol_reference_counts("target").bound == count, "Owned listing count differs"); });
        std::cout << "revision listing " << count << " borrowed/owned/validator bytes " << borrowed.requested_bytes
                  << '/' << owned.requested_bytes << '/' << validation.requested_bytes << '\n';
        require(validation.calls >= count && validation.requested_bytes > count * 32, "Independent validation allocation control is inactive");
        require(borrowed.calls >= owned.calls + validation.calls
                && borrowed.requested_bytes >= owned.requested_bytes + validation.requested_bytes,
                "Owned listing repeated structural validation");
    }
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"owned_revision_lifetime_and_reset", owned_revision_lifetime_and_reset},
        {"owned_revision_skips_revalidation", owned_revision_skips_revalidation},
        {"instruction_navigation_and_fields", instruction_navigation_and_fields},
        {"data_fields_form_observed_dword_rows", data_fields_form_observed_dword_rows},
        {"data_raw_runs_interior_fields_and_backpaging", data_raw_runs_interior_fields_and_backpaging},
        {"invalid_data_fields_remain_raw", invalid_data_fields_remain_raw},
        {"file_tables_read_as_what_they_are", file_tables_read_as_what_they_are},
        {"relocation_tables_read_as_what_they_are", relocation_tables_read_as_what_they_are},
        {"crt_initializer_tables_name_what_they_call", crt_initializer_tables_name_what_they_call},
        {"what_the_file_explains_is_labelled", what_the_file_explains_is_labelled},
        {"gaps_bss_and_metadata", gaps_bss_and_metadata},
        {"unmapped_project_pages_from_its_entry_point", unmapped_project_pages_from_its_entry_point},
        {"overlaps_unresolved_and_boundaries", overlaps_unresolved_and_boundaries},
        {"invalid_and_truncated_decode", invalid_and_truncated_decode},
        {"bounded_seek_cache_and_resume", bounded_seek_cache_and_resume},
        {"a_record_holding_a_whole_module_is_walked_to_its_end", a_record_holding_a_whole_module_is_walked_to_its_end},
        {"reset_binding_and_owned_replies", reset_binding_and_owned_replies},
        {"operand_observations_are_not_relocations", operand_observations_are_not_relocations},
        {"scale_and_annotation_limits", scale_and_annotation_limits},
        {"decoding_on_request_marks_unowned_instructions", decoding_on_request_marks_unowned_instructions},
        {"linear_sweep_proposes_an_extent", linear_sweep_proposes_an_extent},
        {"branch_discovery_and_limits", branch_discovery_and_limits},
        {"inline_tables_are_lazy_owned_data", inline_tables_are_lazy_owned_data},
        {"discovery_shared_and_boundary_exits", discovery_shared_and_boundary_exits},
        {"guarded_values_reject_modification_and_bypass", guarded_values_reject_modification_and_bypass},
        {"large_table_classification_resumes_with_a_cold_budget", large_table_classification_resumes_with_a_cold_budget},
    });
}
