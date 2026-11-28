#include "diffzilla/diff_link_map.hpp"
#include "diff_link_map_fixture.hpp"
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
    });
}
