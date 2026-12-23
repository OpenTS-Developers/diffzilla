#include "diffzilla/diff_link_map.hpp"
#include "diff_link_inputs_draft.hpp"
#include "diff_link_map_fixture.hpp"
#include "diff_link_map_json.hpp"
#include "wlink_map_fixture.hpp"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <source_location>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::need;
template <class Work> void refused(Work work, std::source_location location = std::source_location::current())
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool bad = false;
    try {
        work();
    } catch (const ValidationError&) {
        bad = true;
    }
    if (!bad)
        throw std::runtime_error("Invalid MAP accepted at test line " + std::to_string(location.line()));
}
std::string replaced(std::string value, std::string_view old, std::string_view next)
{
    const auto at = value.find(old);
    need(at != value.npos, "Fixture replacement not found");
    value.replace(at, old.size(), next);
    return value;
}
void cases(const fs::path& root)
{
    auto source = testing::synthetic_link_map();
    const auto bytes = source;
    const auto map = d::parse_link_map(source);
    auto image = testing::synthetic_link_map_image();
    need(map.sha256() == sha256(bytes) && map.timestamp() == 0 && map.preferred_base() == 0x400000u &&
             map.module() == "synthetic" && map.groups().size() == 4 && map.symbols().size() == 9 &&
             !map.unknown_lines(),
         "MAP facts changed");
    const auto evidence = d::bind_link_map(map, image);
    need(evidence.groups.size() == 4 && evidence.located_groups == 3 && evidence.initialized_group_bytes == 1024 &&
             evidence.reserved_group_bytes == 64 && evidence.unlocated_group_bytes == 1024,
         "Group coverage inferred or counted aliases twice");
    need(evidence.initialized_symbols == 4 && evidence.reserved_symbols == 1 && evidence.boundary_symbols == 1 &&
             evidence.absolute_symbols == 1 && evidence.unlocated_symbols == 1 && evidence.unmapped_symbols == 1,
         "Public storage facts lost");
    need(evidence.symbols[0].rva == 0x1000u && evidence.symbols[1].rva == 0x1000u &&
             evidence.symbols[0].file_offset == 0x200u && evidence.symbols[3].rva == 0x3200u &&
             !evidence.symbols[3].file_offset && !evidence.groups[3].rva,
         "Segment ordinal or fake initialized BSS used");
    need(map.symbols().back().local && map.symbols().back().indirect &&
             map.symbols().back().object == "C:\\folder with spaces\\local.obj" &&
             map.symbols()[0].object == "code.lib:entry.obj",
         "Static/indirect/provenance facts lost");
    need(evidence.entry_checked && evidence.entry_rva == 0x1000u && evidence.entry_jumps.empty(),
         "Direct entry was not checked");
    const auto jump_map = d::parse_link_map(testing::synthetic_entry_jump_map());
    const auto jump_image = testing::synthetic_entry_jump_image();
    const auto jump = d::bind_link_map(jump_map, jump_image);
    need(jump.entry_checked && jump.entry_rva == 0x1010u && jump.entry_jumps.size() == 1 &&
             jump.entry_jumps[0].source_rva == 0x1005u && jump.entry_jumps[0].target_rva == 0x1010u &&
             jump.entry_jumps[0].size == 5,
         "Incremental entry JMP was rejected or guessed");
    auto chain_bytes = std::vector<std::byte>(jump_image.bytes().begin(), jump_image.bytes().end());
    testing::put32(chain_bytes, 0x206, 1);
    chain_bytes[0x20b] = std::byte{0xeb};
    chain_bytes[0x20c] = std::byte{3};
    need(d::bind_link_map(jump_map, parse_pe(chain_bytes)).entry_jumps.size() == 2, "Short entry jump chain lost");
    auto bad_entry = chain_bytes;
    testing::put32(bad_entry, 0x206, 0xfffffffbu);
    refused([&] { (void)d::bind_link_map(jump_map, parse_pe(bad_entry)); });
    bad_entry = chain_bytes;
    bad_entry[0x205] = std::byte{0x90};
    refused([&] { (void)d::bind_link_map(jump_map, parse_pe(bad_entry)); });
    bad_entry = chain_bytes;
    testing::put32(bad_entry, 0x206, 0x7fffffffu);
    refused([&] { (void)d::bind_link_map(jump_map, parse_pe(bad_entry)); });
    auto unanchored = testing::synthetic_entry_jump_map();
    for (const auto name : {"_entry", "_alias"}) {
        const auto at = unanchored.find(std::string(" 0007:00000010 ") + name);
        const auto end = unanchored.find('\n', at);
        need(at != unanchored.npos, "Entry row missing");
        unanchored.erase(at, end - at + 1);
    }
    const auto unknown_entry = d::bind_link_map(d::parse_link_map(unanchored), jump_image);
    need(!unknown_entry.entry_checked && !unknown_entry.entry_rva && !unknown_entry.groups.front().rva,
         "Entry address guessed an unanchored segment base");
    auto retained = map;
    auto copied = std::move(retained);
    need(retained.sha256() == copied.sha256(), "Rvalue invalidated immutable MAP handle");
    std::string crlf;
    for (char c : source) {
        if (c == '\n')
            crlf += '\r';
        crlf += c;
    }
    const auto dos = d::parse_link_map(crlf);
    need(dos.sha256() != map.sha256() && dos.symbols().size() == map.symbols().size(), "CRLF normalized captured hash");
    need(d::parse_link_map(std::string("\xef\xbb\xbf") + source).symbols().size() == 9, "UTF-8 BOM rejected");
    const auto unknown = d::parse_link_map(source + "\nExports\n  1 unknown record\n");
    need(unknown.unknown_lines() == 2 && unknown.diagnostics().size() == 2, "Unknown MAP lines were silently guessed");
    const auto no_guess =
        d::parse_link_map(source + "\nUnknown table\n 0007:00000000 _guessed 00401000 f guessed.obj\n");
    need(no_guess.symbols().size() == 9 && no_guess.unknown_lines() == 2, "Unknown table rows became public facts");
    const auto fixups = d::parse_link_map(source + "\nFIXUPS: 1006\n");
    need(fixups.symbols().size() == map.symbols().size() && fixups.unknown_lines() == 1 &&
             fixups.diagnostics().size() == 1 && fixups.diagnostics()[0].text == "FIXUPS: 1006",
         "VC5 FIXUPS footer became a malformed symbol or lost diagnostics");
    auto bounds = d::LinkMapLimits{};
    bounds.diagnostics = 0;
    need(d::parse_link_map(source + "\nUnknown\n", bounds).unknown_lines() == 1,
         "Diagnostic retention changed recognition");
    for (const auto& invalid :
         {replaced(source, "00000000 (fixture", "0000000x (fixture"),
          replaced(source, "0009:00000020 00000040H", "0009:00000020 ffffffffH"),
          replaced(source, "0007:00000000 _entry", "0007:00xxxxxx _entry"),
          replaced(source, "00401000 f", "00401000 f f"), replaced(source, "Timestamp is", "Time is"),
          source + "Timestamp is 00000000\n", source + std::string(1, '\0')})
        refused([&] { (void)d::parse_link_map(invalid); });
    for (const auto& invalid : {replaced(source, "Timestamp is 00000000", "Timestamp is 00000001"),
                                replaced(source, "address is 00400000", "address is 00500000"),
                                replaced(source, "entry point at 0007:00000000", "entry point at 0007:00000010"),
                                replaced(source, "0000:00000000 __except_list", "0009:00000000 __except_list")})
        refused([&] { (void)d::bind_link_map(d::parse_link_map(invalid), image); });
    // One line whose address does not add up is named and left unplaced; the rest of the MAP still binds (A33).
    for (const auto& [value, words] : {std::pair{"_data 00403001", "but the other lines put it at 00403000"},
                                       std::pair{"_data 00503000", "but the other lines put it at 00403000"}}) {
        const auto odd = d::bind_link_map(d::parse_link_map(replaced(source, "_data 00403000", value)), image);
        need(odd.inconsistent_lines.size() == 1 && odd.inconsistent_lines[0].line == map.symbols()[2].line &&
                 odd.inconsistent_lines[0].text.starts_with("_data at 0009:00000000 says ") &&
                 odd.inconsistent_lines[0].text.find(words) != std::string::npos &&
                 odd.inconsistent_lines[0].text.ends_with("; not placed"),
             "An inconsistent MAP line was not named by its line");
        need(!odd.symbols[2].rva && odd.unlocated_symbols == evidence.unlocated_symbols + 1 &&
                 odd.initialized_symbols == evidence.initialized_symbols - 1 && odd.symbols[3].rva == 0x3200u,
             "An inconsistent MAP line was placed or moved its neighbours");
    }
    bounds = {};
    bounds.input_bytes = source.size() - 1;
    refused([&] { (void)d::parse_link_map(source, bounds); });
    bounds = {};
    bounds.symbols = 8;
    refused([&] { (void)d::parse_link_map(source, bounds); });
    bounds = {};
    bounds.groups = 3;
    refused([&] { (void)d::parse_link_map(source, bounds); });
    bounds = {};
    bounds.retained_bytes = 1;
    refused([&] { (void)d::bind_link_map(map, image, bounds); });
    bounds = {};
    bounds.placement_work = 1;
    refused([&] { (void)d::bind_link_map(map, image, bounds); });
    bounds = {};
    bounds.lines = 5;
    refused([&] { (void)d::parse_link_map(source, bounds); });
    bounds = {};
    bounds.line_bytes = 64;
    bounds.name_bytes = 64;
    need(d::parse_link_map(source, bounds).symbols().size() == 9, "Exact physical line limit refused");
    bounds.line_bytes = 63;
    bounds.name_bytes = 63;
    refused([&] { (void)d::parse_link_map(source, bounds); });
    bounds = {};
    bounds.name_bytes = 8;
    refused([&] { (void)d::parse_link_map(source, bounds); });
    bounds = {};
    bounds.groups = 1;
    refused([&] { (void)d::bind_link_map(map, image, bounds); });
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::parse_link_map(source, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "MAP capture ignored cancellation");
    control = {};
    control.progress = [&](const auto&) { source.clear(); };
    const auto sealed = d::parse_link_map(source, {}, &control);
    need(source.empty() && sealed.sha256() == map.sha256() && sealed.symbols().size() == 9,
         "Callback changed captured MAP facts");
    auto original = image;
    const auto expected = image.sha256();
    control.progress = [&](const auto&) { image = parse_pe(testing::SyntheticPe{}.build()); };
    const auto frozen = d::bind_link_map(map, image, {}, &control);
    need(frozen.image_sha256 == expected && image.sha256() != expected && frozen.reserved_symbols == 1,
         "Callback changed captured binding image");
    auto moved = original;
    auto destination = std::move(moved);
    refused([&] { (void)d::bind_link_map(map, moved); });
    need(d::bind_link_map(map, destination).reserved_symbols == 1, "PE move damaged destination");
    auto public_map = map;
    const auto other_map = d::parse_link_map(replaced(bytes, "_entry", "_another"));
    image = original;
    control = {};
    control.progress = [&](const auto&) { public_map = other_map; };
    const auto held = d::bind_link_map(public_map, image, {}, &control);
    need(held.map.sha256() == map.sha256() && public_map.sha256() == other_map.sha256(),
         "Binding callback replaced the retained MAP");
    std::stop_source during;
    control = {};
    control.stop_token = during.get_token();
    control.progress = [&](const auto&) { during.request_stop(); };
    cancelled = false;
    try {
        (void)d::parse_link_map(bytes, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "MAP parse ignored cancellation after capture");
    during = std::stop_source{};
    control.stop_token = during.get_token();
    cancelled = false;
    try {
        (void)d::bind_link_map(map, original, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "MAP binding ignored cancellation after capture");
    const auto file = root / "captured.map";
    {
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    need(d::load_link_map(file).sha256() == map.sha256(), "File capture changed MAP bytes");
    bounds = {};
    bounds.input_bytes = bytes.size() - 1;
    refused([&] { (void)d::load_link_map(file, bounds); });
}
// The refusal has to say why, because the reader has many.
template <class Work> void refused_for(std::string_view reason, Work work, std::source_location location = std::source_location::current())
{
    std::string message = "accepted";
    try {
        work();
    } catch (const ValidationError& error) {
        message = error.what();
    }
    need(message.find(reason) != message.npos, "Line " + std::to_string(location.line()) + ": expected \"" + std::string(reason) +
                                                   "\", got: " + message);
}
void wlink_cases()
{
    const auto text = testing::wlink_map();
    const auto image = parse_pe(testing::wlink_image_bytes());
    const auto map = d::parse_link_map(text);
    need(map.format() == d::LinkMapFormat::Wlink && !map.timestamp() && !map.preferred_base() &&
             map.created() == testing::wlink_map_time && map.module() == "game.exe" && !map.unknown_lines(),
         "WLINK header facts wrong");
    need(map.groups().size() == 7 && map.groups()[1].name == "TRANSFER CODE" && map.groups()[1].classification == "CODE" &&
             map.groups()[4].name == "a_segment_name_longer_than_its_column" &&
             map.groups()[4].classification == "a_class_that_is_long" && map.groups()[4].size == 4,
         "WLINK segment columns wrong");
    const auto segments = map.segments();
    need(segments.size() == 3 && segments[0].name == "BEGTEXT" && segments[1].name == "a_long_far_DATA" &&
             segments[2].name == "DGROUP" && segments[2].number == 3 && segments[2].size == 0x1080,
         "WLINK segments wrong, or the stack counts as part of the image");
    const auto symbols = map.symbols();
    need(symbols.size() == 8 && symbols[1].local && !symbols[0].local && !symbols[2].local && symbols[2].name == "W?spare$n()v" &&
             symbols[0].object == "a.obj(C:\\src\\a.cpp)" &&
             symbols[6].object == "C:\\Program Files (x86)\\lib\\clib3r.lib(cstart)" && !map.readable_names(),
         "WLINK symbols wrong");

    const auto evidence = d::bind_link_map(map, image);
    const auto placed = evidence.map.symbols();
    const std::uint32_t values[]{0x401010, 0x401020, 0x401030, 0x402000, 0x403004, 0x404000, 0x404080, 0x9876};
    for (std::size_t n = 0; n < std::size(values); ++n)
        need(placed[n].value == values[n], "Wrong address for WLINK symbol " + placed[n].name);
    need(evidence.entry_checked && evidence.entry_rva == 0x1010u && evidence.absolute_symbols == 1 &&
             evidence.reserved_symbols == 1 && evidence.inconsistent_lines.empty() && evidence.located_groups == 6,
         "WLINK placement wrong, or the stack was placed");
    need(evidence.map.sha256() == map.sha256() && d::bind_link_map(evidence.map, image).map.symbols()[5].value == 0x404000u,
         "A placed WLINK map does not bind again");
    const auto json = d::link_map_json(evidence, 100);
    need(json["format"] == "wlink" && json["timestamp"].is_null() && json["preferred_base"].is_null() && json["readable_names"] == 0 &&
             json["symbols"]["rows"][0]["function_flag"].is_null(),
         "WLINK map facts are not reported");

    // The time in the PE header is UTC, and the zone comes from TZ.
    const auto linked_at = [&](std::int64_t shift) {
        auto bytes = testing::wlink_image_bytes();
        testing::put32(bytes, testing::SyntheticPe::pe + 8, static_cast<std::uint32_t>(testing::wlink_map_time + shift));
        return parse_pe(std::move(bytes));
    };
    for (const auto shift : {-14 * 3600, 0, 3, 19800, 12 * 3600})
        (void)d::bind_link_map(map, linked_at(shift));
    for (const auto shift : {-14 * 3600 - 1, -1, 4, 5 * 3600 + 400, 13 * 3600, 86400})
        refused_for("timestamp does not match", [&] { (void)d::bind_link_map(map, linked_at(shift)); });

    // The same program linked again a few seconds later has other addresses, so its map must not pass.
    const auto linked_in = [&](std::string_view duration) { return d::parse_link_map(replaced(text, "Link time: 00:00.05", duration)); };
    refused_for("timestamp does not match", [&] { (void)d::bind_link_map(map, linked_at(5 * 3600 + 1 + 4)); });
    (void)d::bind_link_map(linked_in("Link time: 00:04.00"), linked_at(6));
    (void)d::bind_link_map(linked_in("Link time: 01:04.10"), linked_at(67));
    refused_for("timestamp does not match", [&] { (void)d::bind_link_map(linked_in("Link time: 01:04.10"), linked_at(68)); });
    (void)d::bind_link_map(linked_in(""), linked_at(60));
    refused_for("timestamp does not match", [&] { (void)d::bind_link_map(linked_in(""), linked_at(61)); });
    for (const auto duration : {"Link time: 5", "Link time: 00:x.05", "Link time: 00:00.", "Link time: 99999:00.00"})
        refused_for("link duration", [&] { (void)linked_in(duration); });
    // With 2 seconds for the clocks, 14:57 already fits every second of a quarter hour.
    for (const auto duration : {"Link time: 15:00.00", "Link time: 14:57.00", "Link time: 60:00.00"})
        refused_for("cannot be checked", [&] { (void)linked_in(duration); });
    refused_for("timestamp does not match", [&] { (void)d::bind_link_map(linked_in("Link time: 14:56.00"), linked_at(899)); });

    const auto altered = [&](std::size_t at, std::uint32_t value) {
        auto bytes = testing::wlink_image_bytes();
        testing::put32(bytes, at, value);
        return parse_pe(std::move(bytes));
    };
    constexpr auto table = testing::SyntheticPe::section_table;
    refused_for("sections are not the ones", [&] { (void)d::bind_link_map(map, altered(table + 40, 0x41414141)); });
    refused_for("larger than its section", [&] { (void)d::bind_link_map(map, altered(table + 3 * 40 + 8, 0x40)); });
    // WLINK pads a section to the file alignment, 0x200 here, and no further.
    (void)d::bind_link_map(map, altered(table + 3 * 40 + 8, 0x27f));
    refused_for("larger than its segment", [&] { (void)d::bind_link_map(map, altered(table + 3 * 40 + 8, 0x280)); });
    refused([&] { (void)d::bind_link_map(map, altered(testing::SyntheticPe::optional + 16, 0x1020)); });
    const auto outside = d::bind_link_map(d::parse_link_map(replaced(text, "0002:00000000+ _far", "0002:00000900+ _far")), image);
    need(outside.inconsistent_lines.size() == 1, "A symbol outside its segment was accepted");

    // Without option mangledname C++ symbols have the readable form.
    const auto readable = d::parse_link_map(replaced(text, "W?spare$n()v", "void near spare( void )"));
    need(readable.readable_names() == 1 && d::link_map_readable_names_text(readable).find("option mangledname") != std::string::npos &&
             d::link_map_readable_names_text(map).empty(),
         "Readable C++ names were not noticed");

    const auto parse = [&](std::string_view old, std::string_view next) { (void)d::parse_link_map(replaced(text, old, next)); };
    refused_for("linear addresses", [&] { parse("0001:00000010  _start_", "00401010  _start_"); });
    refused_for("linear addresses", [&] { parse("0001:00000000   00000007", "00401000        00000007"); });
    refused_for("duplicate WLINK table", [&] { parse("|   Imported Symbols   |", "|   Memory Map   |"); });
    refused_for("duplicate link time", [&] { parse("creating a", "Created on: 96/05/06 12:00:00\r\ncreating a"); });
    for (const auto time : {"96/02/30 12:00:00", "96/13/06 12:00:00", "96/05/06 24:00:00", "96-05-06 12:00:00", "96/05/06", "96/05/0x 12:00:00"})
        refused_for("link time", [&] { parse("96/05/06 12:00:00", time); });
    refused_for("ends before", [&] { (void)d::parse_link_map(text.substr(0, text.find("|   Linker Statistics   |"))); });
    refused_for("no Memory Map", [&] { (void)d::parse_link_map(text.substr(0, text.find("|   Memory Map   |"))); });
    refused_for("offset overflow", [&] { parse("0002:00000000   00000034", "0002:fffffff0   00000034"); });
    refused_for("same segment number", [&] {
        parse("DGROUP                          0003:00000000        00001300\r\n",
              "DGROUP                          0003:00000000        00001300\r\nOTHER 0003:00000000 00001300\r\n");
    });
    refused_for("another group", [&] { parse("_BSS                   BSS            DGROUP", "_BSS                   BSS            OTHER "); });
    refused_for("symbol row", [&] { parse("0001:00000010  _start_", "0001:00000010  "); });
    refused_for("section:offset address", [&] { parse("0001:00000010  _start_", "0001:00000010? _start_"); });
    refused([&] { parse("0001:00000000   00000007", "0001:00000000   0000000g"); });
    refused([&] { parse("BEGTEXT                CODE                          0001:00000000   00000007", "BEGTEXT"); });
    const auto unknown = d::parse_link_map(replaced(text, "ExitProcess  ", "|   New Table   |\r\nExitProcess  "));
    need(unknown.unknown_lines() == 2 && unknown.diagnostics().front().text == "|   New Table   |", "An unknown WLINK table was not reported");

    // Any damage is refused or read, and never worse.
    for (std::size_t size = 0; size < text.size(); size += 7)
        try {
            (void)d::parse_link_map(text.substr(0, size));
        } catch (const ValidationError&) {
        }
    const auto limited = [&](auto change) {
        d::LinkMapLimits bounds;
        change(bounds);
        refused([&] { (void)d::parse_link_map(text, bounds); });
    };
    limited([](auto& b) { b.symbols = 7; });
    limited([](auto& b) { b.groups = 6; });
    limited([](auto& b) { b.name_bytes = 10; });
    limited([&](auto& b) { b.retained_bytes = text.size() + 200; });

    const auto origin = [](d::LinkMapFormat format, std::string_view value) { return d::link_map_origin(format, value); };
    const auto w = d::LinkMapFormat::Wlink;
    need(origin(w, "a.obj(C:\\src\\a.cpp)").file == "a.obj" && !origin(w, "a.obj(C:\\src\\a.cpp)").member &&
             origin(w, symbols[6].object).file == "C:\\Program Files (x86)\\lib\\clib3r.lib" &&
             origin(w, symbols[6].object).member == "cstart" && origin(w, "plain.obj").file == "plain.obj" &&
             origin(w, "A.LIB(b)").member == "b" && origin(w, "(").file == "(" && origin(w, ")").file == ")",
         "WLINK module headings are read wrongly");
    need(origin(d::LinkMapFormat::Microsoft, "code.lib:entry.obj").member == "entry.obj" &&
             !origin(d::LinkMapFormat::Microsoft, "C:\\x\\a.obj").member,
         "LINK origins changed");
}
} // namespace
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc > 1) {
                need((argc - 1) % 2 == 0, "Supply MAP/PE pairs");
                for (int n = 1; n < argc; n += 2) {
                    const auto map = d::load_link_map(argv[n]);
                    const auto evidence = d::bind_link_map(map, load_pe(argv[n + 1]));
                    std::cout << map.module() << ": " << map.symbols().size() << " symbols; " << evidence.located_groups
                              << " located groups\n";
                }
                return 0;
            }
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"cases", [] { ::diffzilla::test::TempDir root; cases(root.path()); }},
        {"wlink", wlink_cases},
    });
}
