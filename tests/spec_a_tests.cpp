// Model A (docs/model/binary-and-mapping.md) as tests. Each case is named for its rule.
// Model words: the byte-for-byte verdict is `results.raw_file.identical` of the linked comparison; the original is the
// program's "target" and the rebuilt side its "base". Symbol-level rules use the same scenes as the Model B tests.
#include "spec_scene.hpp"
#include "synthetic_pe.hpp"

#include <cmath>

using namespace diffzilla::spec;
using diffzilla::test::TempDir;
using diffzilla::test::need;

namespace {

const char* f_name = "?f@@YAHH@Z";

Bytes seq_bytes(int from, int count)
{
    Bytes b;
    for (int i = 0; i < count; ++i) b.push_back(std::uint8_t(from + i));
    return b;
}
void expect_not_matched(const SymbolDiff& d, const std::string& what)
{
    diffzilla::test::need(d.parsed(), what + ": no result: " + d.describe());
    diffzilla::test::need(!d.matched(), what + ": reported as matched. " + d.describe());
}

// `diff - --image ORIGINAL --mode linked --rebuilt-exe REBUILT`: the raw comparison of two files.
struct RawResult {
    json report;
    json raw_file;
    std::string output;
    int status = 0;
    bool parsed() const { return !raw_file.is_null(); }
    bool identical() const { return parsed() && raw_file.value("identical", false); }
    std::int64_t different() const { return parsed() ? raw_file.value("different_bytes", -1) : -1; }
    std::int64_t first() const { return parsed() && raw_file["first_difference"].is_number() ? raw_file["first_difference"].get<std::int64_t>() : -1; }
    std::string describe() const
    {
        return parsed() ? raw_file.dump().substr(0, 400) : "no result (exit " + std::to_string(status) + "): " + output.substr(0, 200);
    }
};

RawResult raw_compare(const TempDir& dir, const Bytes& original, const Bytes& rebuilt, const std::vector<std::string>& more = {})
{
    static int serial = 0;
    const auto folder = dir.path() / ("raw-" + std::to_string(++serial));
    write_file(folder / "original.bin", original);
    write_file(folder / "rebuilt.bin", rebuilt);
    std::vector<std::string> args{"diff", "-", "--image", (folder / "original.bin").string(), "--mode", "linked",
                                  "--rebuilt-exe", (folder / "rebuilt.bin").string(), "--format", "json"};
    for (const auto& m : more) args.push_back(m);
    const auto run = run_cli(dir, args);
    RawResult r;
    r.output = run.output;
    r.status = run.status;
    try {
        r.report = parse_json_output(run.output);
        if (r.report.contains("results") && r.report["results"].contains("raw_file")) r.raw_file = r.report["results"]["raw_file"];
    } catch (const std::exception&) {}
    return r;
}

// A small image shaped like the model's F: headers, a .text with a tail, .rdata, .data, and an overlay.
Bytes image_with_overlay(std::size_t overlay = 0x40)
{
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 8B 45 08 5D C3"));
    auto bytes = left.image();
    for (std::size_t i = 0; i < overlay; ++i) bytes.push_back(std::uint8_t(0x11 + i));
    return bytes;
}

}  // namespace

TEST_CASE(rule_a8_a_difference_only_in_the_overlay_is_not_identical)
{
    TempDir dir;
    const auto original = image_with_overlay();
    auto rebuilt = original;
    const auto at = rebuilt.size() - 0x10;
    rebuilt[at] ^= 0xFF;
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result: " + r.describe());
    need(!r.identical(), "files that differ in the overlay were called identical: " + r.describe());
    need(r.different() == 1 && r.first() == std::int64_t(at), "expected one difference at the overlay offset " + std::to_string(at) + ": " + r.describe());
}

TEST_CASE(rule_a9_a_copy_of_the_file_is_identical)
{
    TempDir dir;
    const auto original = image_with_overlay();
    const auto r = raw_compare(dir, original, original);
    need(r.parsed(), "no result: " + r.describe());
    need(r.identical() && r.different() == 0, "a copy should be identical: " + r.describe());
}
TEST_CASE(rule_a9_one_more_zero_byte_at_the_end_is_not_identical)
{
    TempDir dir;
    const auto original = image_with_overlay();
    auto longer = original;
    longer.push_back(0);
    const auto r = raw_compare(dir, original, longer);
    need(r.parsed(), "no result: " + r.describe());
    need(!r.identical(), "a file with one extra byte was called identical: " + r.describe());
    need(r.first() == std::int64_t(original.size()), "the first difference should be at the old length " + std::to_string(original.size()) + ": " + r.describe());
}
TEST_CASE(rule_a9_a_difference_in_the_padding_after_the_code_is_not_identical)
{
    TempDir dir;
    const auto original = image_with_overlay();
    auto rebuilt = original;
    rebuilt[0x400 + 0x1F0] ^= 0xFF;   // the tail of .text's raw data, owned by no symbol
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result: " + r.describe());
    need(!r.identical(), "a difference in the .text tail was called identical: " + r.describe());
}
TEST_CASE(rule_a9_two_equal_text_files_are_identical)
{
    TempDir dir;
    const auto text = text_bytes("these are two equal text files, not executables");
    const auto r = raw_compare(dir, text, text);
    need(r.parsed(), "equal files that are not images should still give the identical verdict: " + r.describe());
    need(r.identical(), "two equal text files should be identical: " + r.describe());
}

TEST_CASE(rule_a10_flipping_any_one_byte_stops_the_verdict_and_is_reported_at_that_byte)
{
    TempDir dir;
    const auto original = image_with_overlay();
    // Header fields, section table, padding, content, tail and overlay: every kind of place a byte can be.
    std::vector<std::size_t> offsets{0x00, 0x01, 0x3C, 0x40, 0x7F, 0x80, 0x84, 0x86, 0x94, 0x98, 0xA8, 0xB4, 0xDC, 0xF8, 0x108,
                                     0x120, 0x178, 0x17C, 0x1D8, 0x1E0, 0x1F8, 0x300, 0x3FF, 0x400, 0x401, 0x405, 0x5FF,
                                     0x600, 0x7FF, 0x800, 0x9FF, 0xA00, 0xBFF, 0xC00, 0xE00};
    for (std::size_t i = original.size() - 0x40; i < original.size(); i += 7) offsets.push_back(i);
    std::string failures;
    for (const auto at : offsets) {
        if (at >= original.size()) continue;
        auto rebuilt = original;
        rebuilt[at] ^= 0xFF;
        const auto r = raw_compare(dir, original, rebuilt);
        if (!r.parsed() || r.identical() || r.different() != 1 || r.first() != std::int64_t(at))
            failures += "offset 0x" + [&] { char b[16]; std::snprintf(b, sizeof b, "%zX", at); return std::string(b); }() + ": " + r.describe() + "\n";
    }
    need(failures.empty(), "these single-byte flips were not reported as exactly one difference at their offset:\n" + failures);
}

TEST_CASE(rule_a22_a_zero_after_a_data_symbol_does_not_prove_the_symbol_size)
{
    TempDir dir;
    // char c = 1 at +0x40 and the next symbol 4 bytes up: 01 00 00 00 fits a 1-byte char and a 4-byte int alike.
    Scene s;
    s.left.datum("_c", Where::Data, 0x40, hex("01 00 00 00")).size.reset();
    s.left.datum("_next", Where::Data, 0x44, hex("07 00 00 00"));
    s.rdatum("_c", Where::Data, 0, hex("01"));
    const auto d = s.diff(dir, "_c");
    need(d.parsed(), "no result");
    need(!d.j.value("extent_confirmed", true), "the extent of _c was reported as confirmed from three zeros: " + d.describe());
}

TEST_CASE(rule_a37_real_bytes_in_a_gap_between_contributions_are_unmapped_not_padding)
{
    TempDir dir;
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn(f_name, 0, hex("33 C0 C3"), "a");
    s.left.fn("?g@@YAXXZ", 0x80, hex("33 C0 C3"), "b");
    s.left.put(Where::Text, 0x40, hex("55 8B EC 5D C3"));   // real code between the two contributions that nobody owns
    s.rfn(f_name, 0, hex("33 C0 C3"));
    Scene b;
    b.rfn("?g@@YAXXZ", 0, hex("33 C0 C3"));
    s.other_objects.push_back({"b", b.right});
    const auto report = s.image_report_root(dir);
    bool found = false;
    std::uint64_t covered = 0;
    for (const auto& e : report["overview"]) {
        const auto rva = e["rva"].get<std::uint64_t>(), size = e["size"].get<std::uint64_t>();
        if (rva >= 0x1000 && rva < 0x1200) covered += size;
        if (rva <= 0x1040 && 0x1040 < rva + size) found = e.value("state", std::string()) == "unmapped";
    }
    need(found, "the real bytes at 0x401040 should be in an unmapped range: " + report["overview"].dump().substr(0, 500));
    need(covered == 0x200, "the ranges of .text should add up to its size 0x200, they add up to " + std::to_string(covered));
}

namespace {
const json* module_row(const json& report, const std::string& name, const std::string& module_id)
{
    for (const auto& x : report["symbols"])
        if (x.value("name", std::string()) == name && x.value("module_id", std::string()) == module_id) return &x;
    return nullptr;
}
}  // namespace

TEST_CASE(rule_a42_a_virtual_and_a_non_virtual_member_that_demangle_alike_are_not_paired)
{
    TempDir dir;
    Scene s;
    s.left.fn("?bar@Foo@@QAEXXZ", 0, hex("C3"));
    s.rfn("?bar@Foo@@UAEXXZ", 0, hex("C3"));
    const auto report = s.image_report(dir);
    need(report["summary"].value("paired", -1) == 0, "?bar@Foo@@QAEXXZ and ?bar@Foo@@UAEXXZ were paired: " + report["summary"].dump());
}
TEST_CASE(rule_a42_an_equal_section_offset_alone_does_not_pair_two_data_symbols)
{
    TempDir dir;
    Scene s;
    s.left.datum("_left_name", Where::Data, 0x20, hex("61 62 63 00"));
    s.rdatum("_right_name", Where::Data, 0x20, hex("61 62 63 00"));
    const auto report = s.image_report(dir);
    need(report["summary"].value("paired", -1) == 0, "two differently named symbols at the same section offset were paired: " + report["summary"].dump());
}

TEST_CASE(rule_a43_a_static_of_the_same_name_in_two_modules_gets_two_rows_each_paired_in_its_own_module)
{
    TempDir dir;
    Scene s;
    s.left.modules = {"a", "b"};
    // Not xor eax,eax; ret twice: Windows Defender quarantines that image, so the run cannot open it.
    s.left.fn("_helper", 0, hex("B8 01 00 00 00 C3"), "a");
    s.left.fn("_helper", 0x40, hex("B8 01 00 00 00 C3"), "b");
    s.rfn("_helper", 0, hex("B8 01 00 00 00 C3"), {}, true);
    Scene b;
    b.rfn("_helper", 0, hex("B8 02 00 00 00 C3"), {}, true);
    s.other_objects.push_back({"b", b.right});
    const auto report = s.image_report_root(dir);
    const auto* in_a = module_row(report, "_helper", "mod-a");
    const auto* in_b = module_row(report, "_helper", "mod-b");
    need(in_a && in_b, "there should be a row for each module: " + report["summary"].dump());
    need((*in_a).value("state", std::string()) != "differing", "a's _helper was paired with b's body: " + (*in_a).value("state", std::string()));
    need((*in_b).value("state", std::string()) == "differing", "b's _helper should be differing: " + (*in_b).value("state", std::string()));
}

TEST_CASE(rule_a50_uninitialized_data_of_another_size_differs_and_of_the_same_size_matches_without_bytes)
{
    TempDir dir;
    auto make = [](std::uint32_t right_size) {
        Scene s;
        s.left.bss("_g_buf", 0x200, 0x400);
        s.left.bss("_g_next", 0x600, 4);
        s.rbss("_g_buf", 0, right_size);
        return s;
    };
    const auto same = make(0x400).diff(dir, "_g_buf"), smaller = make(0x300).diff(dir, "_g_buf");
    need(same.parsed() && smaller.parsed(), "no result: " + same.describe() + " / " + smaller.describe());
    need(same.matched(), "equal sizes should match with no bytes: " + same.describe());
    need(smaller.differing() && !smaller.matched(), "a size that differs by 0x100 should differ: " + smaller.describe());
}
TEST_CASE(rule_a50_a_smaller_rebuilt_symbol_with_less_than_the_alignment_left_over_reads_as_matched)
{
    TempDir dir;
    Scene s;
    s.left.bss("_g_ptr", 0x200, 8).size.reset();
    s.left.bss("_g_next", 0x208, 8);
    s.rbss("_g_ptr", 0, 4);
    s.section(Where::Bss).flags = flag_bss | 0x400000;   // 8-byte alignment
    const auto d = s.diff(dir, "_g_ptr");
    need(d.parsed(), "no result");
    need(d.percent() == 100.0 && !d.differing(), "4 bytes against 8 with 4 left over, under alignment 8, should read as matched: " + d.describe());
}

TEST_CASE(rule_a52_a_partial_comparison_is_never_called_a_full_match)
{
    TempDir dir;
    // _t is inferred 16 bytes (the next symbol is 16 up); the rebuilt one is 8 bytes; the other 8 are zero.
    auto make = [](const Bytes& left, const Bytes& right) {
        Scene s;
        s.left.datum("_t", Where::Data, 0x40, left).size.reset();
        s.left.datum("_next", Where::Data, 0x50, hex("01 02 03 04"));
        s.rdatum("_t", Where::Data, 0, right);
        s.section(Where::Data).flags = flag_data | 0x400000;   // 8-byte alignment
        return s;
    };
    const Bytes eight = seq_bytes(1, 8);
    Bytes zeros = eight;
    append(zeros, Bytes(8, 0));
    Bytes real = eight;
    append(real, hex("DE AD BE EF 01 02 03 04"));
    const auto with_zeros = make(zeros, eight).diff(dir, "_t");
    need(with_zeros.parsed(), "no result");
    // The rule's words are "extent not proved": 100 over what was compared is right, as B38 says, if the row says that.
    need(!with_zeros.matched() || !with_zeros.j.value("extent_confirmed", true),
         "8 bytes compared of 16, the rest not compared, yet the row is matched: " + with_zeros.describe());
    expect_not_matched(make(real, eight).diff(dir, "_t"), "non-zero bytes after the rebuilt end");
    Bytes longer = eight;
    append(longer, Bytes(16, 0x55));
    const auto over = make(zeros, longer).diff(dir, "_t");
    need(over.parsed() && over.differing(), "a rebuilt symbol that runs 8 bytes into the next one should differ: " + over.describe());
}

TEST_CASE(rule_a53_equal_bytes_alone_do_not_make_an_inferred_extent_proved)
{
    TempDir dir;
    Scene s;
    s.left.datum("_t", Where::Data, 0x40, hex("01 02 03 04 05 06 07 08")).size.reset();
    s.left.datum("_next", Where::Data, 0x48, hex("0A 0B 0C 0D"));
    s.rdatum("_t", Where::Data, 0, hex("01 02 03 04 05 06 07 08"));
    const auto d = s.diff(dir, "_t");
    need(d.parsed(), "no result");
    need(!d.j.value("extent_confirmed", true), "8 equal bytes made an inferred extent proved: " + d.describe());
}

namespace {
Bytes big_image(bool flip)
{
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    left.data = Bytes(0x6FF000, 0x5A);   // about 7 MB of .data
    auto bytes = left.image();
    if (flip) bytes[bytes.size() - 0x1000] ^= 0xFF;
    return bytes;
}
}  // namespace
TEST_CASE(rule_a63_one_differing_byte_in_seven_megabytes_is_not_shown_as_100)
{
    TempDir dir;
    const auto original = big_image(false);
    const auto r = raw_compare(dir, original, big_image(true));
    need(r.parsed(), "no result: " + r.describe());
    need(!r.identical(), "one differing byte in a 7 MB file, yet identical: " + r.describe());
    need(r.raw_file.value("percent", 100.0) < 100.0, "the percent should be below 100: " + r.describe());
    // The display of the raw-file line must not round to 100 either: it has to say that a byte differs.
    const auto folder = dir.path() / "text";
    write_file(folder / "o.bin", original);
    write_file(folder / "r.bin", big_image(true));
    const auto run = run_cli(dir, {"diff", "-", "--image", (folder / "o.bin").string(), "--mode", "linked", "--rebuilt-exe", (folder / "r.bin").string()});
    const auto line = run.output.find("Raw file:");
    need(line != std::string::npos && run.output.substr(line, run.output.find('\n', line) - line).find("100.00%") == std::string::npos,
         "the raw file line reads 100.00% for a file with a differing byte: " + run.output.substr(0, 300));
}
TEST_CASE(rule_a63_a_file_level_100_appears_only_with_the_identical_verdict)
{
    TempDir dir;
    const auto original = image_with_overlay();
    auto rebuilt = original;
    rebuilt[0x405] ^= 0x01;
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result");
    need(r.raw_file.value("percent", 100.0) < 100.0, "a file with a differing byte shows percent 100: " + r.describe());
    const auto same = raw_compare(dir, original, original);
    need(same.parsed() && same.raw_file.value("percent", 0.0) == 100.0 && same.identical(), "identical files should show 100: " + same.describe());
}

TEST_CASE(rule_a13_a_mask_over_the_only_differing_byte_does_not_make_the_files_identical)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    left.masks.push_back({"", 0x405, 1, diffzilla::DiffMaskSide::Both, true});
    const auto original = write_original(dir.path(), left);
    const Bytes image = left.image();
    auto rebuilt = image;
    rebuilt[0x405] ^= 0xFF;
    const auto folder = dir.path() / "masked";
    write_file(folder / "rebuilt.bin", rebuilt);
    const auto run = run_cli(dir, {"diff", original.project_dir.string(), "--image", original.image_path.string(), "--mode", "linked",
                                   "--rebuilt-exe", (folder / "rebuilt.bin").string(), "--format", "json"});
    json report;
    try { report = parse_json_output(run.output); } catch (const std::exception&) {}
    need(!report.is_null(), "no result: " + run.output.substr(0, 300));
    const auto& raw = report["results"]["raw_file"];
    need(raw.value("identical", true) == false && raw.value("different_bytes", -1) == 1,
         "the raw verdict must stay 'not identical, one byte differs' under a mask: " + raw.dump().substr(0, 400));
}
TEST_CASE(rule_a13_equal_files_with_a_mask_are_identical)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    left.masks.push_back({"", 0x405, 1, diffzilla::DiffMaskSide::Both, true});
    const auto original = write_original(dir.path(), left);
    const auto run = run_cli(dir, {"diff", original.project_dir.string(), "--image", original.image_path.string(), "--mode", "linked",
                                   "--rebuilt-exe", original.image_path.string(), "--format", "json"});
    json report;
    try { report = parse_json_output(run.output); } catch (const std::exception&) {}
    need(!report.is_null(), "no result: " + run.output.substr(0, 300));
    need(report["results"]["raw_file"].value("identical", false), "equal files with a mask should be identical: " + report["results"]["raw_file"].dump().substr(0, 300));
}

// ---------------------------------------------------------------------------------------------- A62, A48: never scored as matching

TEST_CASE(rule_a62_a_symbol_with_a_neighbour_inside_its_extent_is_not_matched)
{
    TempDir dir;
    // _t at +0x40 stated 16 bytes, _u at +0x48 stated 4: _u starts 8 bytes into _t, and neither is a reviewed view.
    Scene s;
    s.left.datum("_t", Where::Data, 0x40, seq_bytes(1, 16));
    s.left.datum("_u", Where::Data, 0x48, seq_bytes(9, 4));
    s.rdatum("_t", Where::Data, 0, seq_bytes(1, 16));
    s.rdatum("_u", Where::Data, 8, seq_bytes(9, 4));
    expect_not_matched(s.diff(dir, "_t"), "_t, which has _u starting 8 bytes into it");
    expect_not_matched(s.diff(dir, "_u"), "_u, which starts 8 bytes into _t");
}

TEST_CASE(rule_a62_a_linked_comparison_with_no_map_claims_nothing_beyond_its_byte_results)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    const auto original = write_original(dir.path(), left);
    const auto run = run_cli(dir, {"diff", original.project_dir.string(), "--image", original.image_path.string(), "--mode", "linked",
                                   "--rebuilt-exe", original.image_path.string(), "--format", "json"});
    json report;
    try { report = parse_json_output(run.output); } catch (const std::exception&) {}
    need(!report.is_null(), "no result: " + run.output.substr(0, 300));
    need(report["results"]["raw_file"].value("identical", false), "the byte verdict should still be given: " + report["results"].dump().substr(0, 300));
    const auto& symbolic = report["results"]["symbolic"];
    need(symbolic.is_object() && !symbolic.value("available", true) && symbolic["score"].is_null(),
         "with no MAP the symbolic result should be declined: " + symbolic.dump());
    need(symbolic.value("reason", std::string()).find("MAP") != std::string::npos, "the reason should name the missing MAP: " + symbolic.dump());
}

// ---------------------------------------------------------------------------------------------- A5, A11, A12, A70: the byte report

TEST_CASE(rule_a5_a_header_difference_names_its_field)
{
    TempDir dir;
    const auto original = image_with_overlay();
    // Offsets in this image: PE header at 0x80, optional header at 0x98, section table at 0x178.
    const std::pair<std::size_t, const char*> fields[] = {
        {0x86, "NumberOfSections"}, {0x88, "TimeDateStamp"}, {0xA8, "AddressOfEntryPoint"}, {0xB4, "ImageBase"},
        {0xD0, "SizeOfImage"}, {0xD8, "CheckSum"}, {0x180, "VirtualSize"}};
    std::string failures;
    for (const auto& [at, name] : fields) {
        auto rebuilt = original;
        rebuilt[at] ^= 0x01;
        const auto r = raw_compare(dir, original, rebuilt);
        const json rows = r.report.is_object() && r.report.contains("headers") && r.report["headers"].is_object() ? r.report["headers"]["rows"] : json();
        bool named = false;
        if (rows.is_array())
            for (const auto& row : rows)
                named = named || row.value("field", std::string()).find(name) != std::string::npos;
        if (!named) failures += std::string(name) + " at 0x" + [&] { char b[16]; std::snprintf(b, sizeof b, "%zX", at); return std::string(b); }() +
                                ": " + (rows.is_null() ? "no header rows: " + r.output.substr(0, 300) : rows.dump().substr(0, 200)) + "\n";
    }
    need(failures.empty(), "these header differences did not name their field:\n" + failures);
}

TEST_CASE(rule_a11_a_removed_byte_reports_the_length_change_and_the_true_first_disagreement)
{
    TempDir dir;
    const auto original = image_with_overlay();
    // .text raw data is 0x400..0x5FF: code at the start, CC up to 0x5FF, then .rdata starts with zeros at 0x600.
    auto shorter = original;
    shorter.erase(shorter.begin() + 0x510);
    const auto r = raw_compare(dir, original, shorter);
    need(r.parsed(), "no result: " + r.describe());
    need(!r.identical(), "a file one byte shorter was called identical: " + r.describe());
    need(r.first() == 0x5FF, "the files agree up to 0x5FE, so the first disagreement is 0x5FF, not the edit at 0x510: " + r.describe());
    need(r.raw_file.value("target_only_bytes", -1) == 1 && r.raw_file.value("base_only_bytes", -1) == 0,
         "the length change of 1 should be reported as one byte only in the original: " + r.describe());
}

TEST_CASE(rule_a12_comparing_a_file_with_itself_gives_zero_differences_in_every_class)
{
    TempDir dir;
    const auto original = image_with_overlay();
    const auto r = raw_compare(dir, original, original);
    need(r.parsed(), "no result: " + r.describe());
    need(r.identical() && r.different() == 0 && r.raw_file.value("base_only_bytes", -1) == 0 && r.raw_file.value("target_only_bytes", -1) == 0,
         "a file against itself should be identical with nothing different, missing or extra: " + r.describe());
    need(r.report["headers"].value("different_fields", -1) == 0, "a file against itself has header differences: " + r.report["headers"].dump().substr(0, 300));
}
TEST_CASE(rule_a12_swapping_the_sides_exchanges_missing_and_extra_and_keeps_the_counts)
{
    TempDir dir;
    const auto original = image_with_overlay();
    auto longer = original;
    longer.push_back(0);
    longer[0x405] ^= 0xFF;
    const auto ab = raw_compare(dir, original, longer), ba = raw_compare(dir, longer, original);
    need(ab.parsed() && ba.parsed(), "no result: " + ab.describe() + " / " + ba.describe());
    need(ab.identical() == ba.identical() && !ab.identical(), "the verdict changed with the direction: " + ab.describe() + " / " + ba.describe());
    need(ab.different() == ba.different(), "the differing count changed with the direction: " + ab.describe() + " / " + ba.describe());
    need(ab.first() == ba.first(), "the first difference changed with the direction: " + ab.describe() + " / " + ba.describe());
    need(ab.raw_file.value("base_only_bytes", -1) == 1 && ba.raw_file.value("target_only_bytes", -1) == 1 &&
             ab.raw_file.value("target_only_bytes", -1) == 0 && ba.raw_file.value("base_only_bytes", -1) == 0,
         "one byte only in the right should become one byte only in the left: " + ab.describe() + " / " + ba.describe());
}
TEST_CASE(rule_a12_running_the_same_comparison_twice_gives_the_same_report)
{
    TempDir dir;
    const auto original = image_with_overlay();
    auto rebuilt = original;
    rebuilt[0x405] ^= 0xFF;
    rebuilt[0x88] ^= 0x01;
    const auto first = raw_compare(dir, original, rebuilt), second = raw_compare(dir, original, rebuilt);
    need(first.parsed() && second.parsed(), "no result");
    need(first.report["results"] == second.report["results"] && first.report["headers"] == second.report["headers"],
         "two runs of the same comparison gave different results");
}

TEST_CASE(rule_a70_a_non_i386_image_still_gets_the_byte_verdict)
{
    TempDir dir;
    auto original = image_with_overlay();
    original[0x84] = 0x64;   // Machine 0x8664
    original[0x85] = 0x86;
    const auto same = raw_compare(dir, original, original);
    need(same.parsed() && same.identical(), "two equal non-i386 files should still be identical: " + same.describe());
    auto rebuilt = original;
    rebuilt[0x405] ^= 0xFF;
    const auto other = raw_compare(dir, original, rebuilt);
    need(other.parsed() && !other.identical() && other.different() == 1 && other.first() == 0x405,
         "a non-i386 pair differing in one byte should say so at 0x405: " + other.describe());
}

// ---------------------------------------------------------------------------------------------- A44: mapping errors

TEST_CASE(rule_a44_an_overlap_in_the_mapping_does_not_change_the_verdict)
{
    TempDir dir;
    Left left;
    left.modules = {"a", "b"};
    left.fn(f_name, 0, hex("55 8B EC 8B 45 08 5D C3 CC CC CC CC CC CC CC CC"), "a");
    left.fn("?g@@YAXXZ", 0x8, hex("C3 CC CC CC CC CC CC CC"), "b");   // b's contribution overlaps a's by 8 bytes
    Original original;
    try { original = write_original(dir.path(), left); }
    catch (const std::exception& e) { need(false, std::string("fixture: a project with an overlap could not be saved: ") + e.what()); }
    auto rebuilt = left.image();
    const auto folder = dir.path() / "rebuilt";
    write_file(folder / "same.bin", rebuilt);
    rebuilt[0x500] ^= 0xFF;
    write_file(folder / "other.bin", rebuilt);
    auto verdict = [&](const char* file) {
        const auto run = run_cli(dir, {"diff", original.project_dir.string(), "--image", original.image_path.string(), "--mode", "linked",
                                       "--rebuilt-exe", (folder / file).string(), "--format", "json"});
        json report;
        try { report = parse_json_output(run.output); } catch (const std::exception&) {}
        return report.is_null() ? json() : report["results"]["raw_file"];
    };
    const auto same = verdict("same.bin"), other = verdict("other.bin");
    need(!same.is_null() && same.value("identical", false), "equal files with an overlap in the mapping should be identical: " + same.dump().substr(0, 300));
    need(!other.is_null() && !other.value("identical", true) && other.value("different_bytes", -1) == 1,
         "unequal files with the same mapping should still get their byte report: " + other.dump().substr(0, 300));
}

TEST_CASE(rule_a34_an_overlap_is_reported_with_both_names_and_the_shared_range)
{
    TempDir dir;
    Left left;
    left.modules = {"a", "b"};
    left.fn(f_name, 0, hex("55 8B EC 8B 45 08 5D C3 CC CC CC CC CC CC CC CC"), "a");   // con-a: [0x401000,0x401010)
    left.fn("?g@@YAXXZ", 0x8, hex("C3 CC CC CC CC CC CC CC CC CC CC CC"), "b");           // con-b: [0x401008,0x401014)
    const auto original = write_original(dir.path(), left);
    const auto r = run_cli(dir, {"check", original.project_dir.string(), "--image", original.image_path.string()});
    std::string text = r.output;
    for (auto& c : text) c = char(std::tolower(static_cast<unsigned char>(c)));
    need(text.find("con-a-0") != std::string::npos && text.find("con-b-0") != std::string::npos, "the overlap does not name both contributions: " + r.output.substr(0, 300));
    need(text.find("1008") != std::string::npos && text.find("1010") != std::string::npos,
         "the overlap does not give the shared range [0x401008,0x401010): " + r.output.substr(0, 300));
}

TEST_CASE(rule_a47_a_zero_gap_too_large_for_the_alignment_is_a_finding_with_a_size_range)
{
    TempDir dir;
    // _a at +0x40 stated 4, the next symbol at +0x60, 28 zero bytes between: alignment 16 cannot explain them.
    Scene s;
    s.left.datum("_a", Where::Data, 0x40, hex("01 02 03 04"));
    s.left.datum("_next", Where::Data, 0x60, hex("05 06 07 08"));
    s.rdatum("_a", Where::Data, 0, hex("01 02 03 04"));
    s.rdatum("_next", Where::Data, 0x10, hex("05 06 07 08"));
    const auto report = s.image_report(dir);
    const auto w = s.write(dir);
    const auto check = run_cli(dir, {"check", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--module", "a"});
    const auto text = report["layout_findings"].dump() + check.output;
    need(text.find("_a") != std::string::npos && text.find("28") != std::string::npos,
         "no finding names _a and the 28-byte gap: findings " + report["layout_findings"].dump().substr(0, 300) + "; check: " + check.output.substr(0, 300));
}

// ---------------------------------------------------------------------------------------------- A46, A51: sizes, fill and neighbours

TEST_CASE(rule_a46_a_size_followed_by_fill_up_to_an_aligned_neighbour_reads_as_matched)
{
    TempDir dir;
    struct Row { Where where; std::uint32_t x, n, u; Bytes code; const char* label; };
    const std::vector<Row> rows = {
        {Where::Data, 0x40, 8, 0x48, seq_bytes(1, 8), "data, exact fit"},
        {Where::Data, 0x40, 6, 0x48, seq_bytes(1, 6), "data, 2 zero bytes before an 8-aligned neighbour"},
        {Where::Data, 0x41, 1, 0x44, hex("01"), "data, 1 byte then 2 zeros before a 4-aligned neighbour"},
        {Where::Text, 0x00, 0x1D, 0x20, [] { Bytes b = hex("55 8B EC"); b.resize(0x1C, 0x40); b.push_back(0xC3); return b; }(), "code, 3 bytes of 90 before a 16-aligned neighbour"},
        {Where::Text, 0x100, 6, 0x110, hex("33 C0 40 C2 04 00"), "code ending in ret 4, then 10 bytes of 90"},
    };
    std::string failures;
    for (const auto& r : rows) {
        Scene s;
        Bytes left = r.code;
        left.resize(r.u - r.x, r.where == Where::Text ? 0x90 : 0x00);
        if (r.where == Where::Text) {
            s.left.fn("?x@@YAXXZ", r.x, left).size = r.n;
            s.left.fn("?next@@YAXXZ", r.u, hex("C3"));
            s.rfn("?x@@YAXXZ", 0, r.code);
        } else {
            s.left.datum("_x", r.where, r.x, left).size = r.n;
            s.left.datum("_next", r.where, r.u, hex("0A 0B 0C 0D"));
            s.rdatum("_x", r.where, 0, r.code);
        }
        const auto d = s.diff(dir, r.where == Where::Text ? "?x@@YAXXZ" : "_x");
        if (!d.parsed() || d.differing() || d.percent() != 100.0) failures += std::string(r.label) + ": " + d.describe() + "\n";
    }
    need(failures.empty(), "these layout fits were not read as matched at 100:\n" + failures);
}

TEST_CASE(rule_a51_fill_inside_a_recorded_code_size_is_charged)
{
    TempDir dir;
    // _foo recorded 0x20; the rebuilt function is 0x1D and the original has 90 90 90 at +0x1D.
    Bytes body = hex("55 8B EC");
    body.resize(0x1C, 0x40);
    body.push_back(0xC3);
    Bytes left = body;
    append(left, hex("90 90 90"));
    Scene s;
    s.left.fn("_foo", 0, left);   // size 0x20, recorded
    s.left.fn("_bar", 0x20, hex("C3"));
    s.rfn("_foo", 0, body);
    const auto d = s.diff(dir, "_foo");
    need(d.parsed(), "no result: " + d.describe());
    need(d.percent() < 100.0, "3 bytes of fill inside the recorded size 0x20 should be charged: " + d.describe());
}
TEST_CASE(rule_a51_fill_after_data_inside_a_stated_size_is_not_a_difference)
{
    TempDir dir;
    // The same excess after data: a stated 8 with 2 zero bytes past the rebuilt 6, then an aligned neighbour.
    Scene s;
    Bytes left = seq_bytes(1, 6);
    append(left, hex("00 00"));
    s.left.datum("_d", Where::Data, 0x40, left);   // stated 8
    s.left.datum("_next", Where::Data, 0x48, hex("01 02 03 04"));
    s.rdatum("_d", Where::Data, 0, seq_bytes(1, 6));
    const auto d = s.diff(dir, "_d");
    need(d.parsed(), "no result: " + d.describe());
    need(!d.differing(), "fill after data inside a stated size should not be a difference: " + d.describe());
}
TEST_CASE(rule_a51_a_real_byte_past_the_shorter_rebuilt_code_is_a_difference)
{
    TempDir dir;
    Bytes body = hex("55 8B EC");
    body.resize(0x1C, 0x40);
    body.push_back(0xC3);
    Bytes left = body;
    append(left, hex("C3 90 90"));
    Scene s;
    s.left.fn("_foo", 0, left);
    s.left.fn("_bar", 0x20, hex("C3"));
    s.rfn("_foo", 0, body);
    const auto d = s.diff(dir, "_foo");
    need(d.parsed() && !d.matched() && d.percent() < 100.0, "the original has a real byte (C3) at +0x1D past the rebuilt end: " + d.describe());
}

// ============================================================================================== batch 4
// Offsets in the images Left::image() writes: PE header at 0x80, optional header at 0x98, data directories at
// 0xF8, section table at 0x178 (.text, .rdata, .data, then any extra sections); raw data from 0x400 on 0x200 steps.

namespace {

constexpr std::size_t coff_stamp_at = 0x88, symbol_table_at = 0x8C, symbol_count_at = 0x90, characteristics_at = 0x96;
constexpr std::size_t file_alignment_at = 0xBC, header_size_at = 0xD4, checksum_at = 0xD8;
constexpr std::size_t directory_at(int index) { return 0xF8 + 8 * std::size_t(index); }
constexpr std::size_t section_record_at(int index) { return 0x178 + 40 * std::size_t(index); }
constexpr std::size_t text_file = 0x400, rdata_file = 0x600, data_file = 0x800, sections_end_file = 0xA00;

std::string lower(std::string text)
{
    for (auto& c : text) c = char(std::tolower(static_cast<unsigned char>(c)));
    return text;
}
std::string hex32(std::uint64_t v)
{
    char b[32];
    std::snprintf(b, sizeof b, "0x%llX", static_cast<unsigned long long>(v));
    return b;
}
Bytes from_bytes(const std::vector<std::byte>& v)
{
    Bytes out(v.size());
    for (std::size_t i = 0; i < v.size(); ++i) out[i] = std::uint8_t(v[i]);
    return out;
}
std::uint32_t get32(const Bytes& b, std::size_t at)
{
    return std::uint32_t(b[at]) | std::uint32_t(b[at + 1]) << 8 | std::uint32_t(b[at + 2]) << 16 | std::uint32_t(b[at + 3]) << 24;
}
// The PE checksum: 16-bit words with carries folded, skipping the field, plus the file length.
std::uint32_t pe_checksum(const Bytes& b)
{
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i + 1 < b.size(); i += 2) {
        if (i == checksum_at || i == checksum_at + 2) continue;
        sum += std::uint32_t(b[i]) | std::uint32_t(b[i + 1]) << 8;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    if (b.size() % 2) { sum += b.back(); sum = (sum & 0xFFFF) + (sum >> 16); }
    sum = (sum & 0xFFFF) + (sum >> 16);
    return std::uint32_t(sum + b.size());
}
Bytes with_checksum(Bytes b, std::optional<std::uint32_t> value = std::nullopt)
{
    set32(b, checksum_at, 0);
    set32(b, checksum_at, value ? *value : pe_checksum(b));
    return b;
}

// The text form of the same linked comparison.
std::string linked_text(const TempDir& dir, const Bytes& original, const Bytes& rebuilt, const std::vector<std::string>& more = {})
{
    static int serial = 0;
    const auto folder = dir.path() / ("text-" + std::to_string(++serial));
    write_file(folder / "original.bin", original);
    write_file(folder / "rebuilt.bin", rebuilt);
    std::vector<std::string> args{"diff", "-", "--image", (folder / "original.bin").string(), "--mode", "linked",
                                  "--rebuilt-exe", (folder / "rebuilt.bin").string()};
    for (const auto& m : more) args.push_back(m);
    return run_cli(dir, args).output;
}

// Header and record rows (headers.rows and pe_records.rows) whose field contains the text.
std::vector<json> field_rows(const json& report, const std::string& field_part)
{
    std::vector<json> out;
    for (const char* group : {"headers", "pe_records"})
        if (report.contains(group) && report[group].is_object() && report[group].contains("rows"))
            for (const auto& row : report[group]["rows"])
                if (row.value("field", std::string()).find(field_part) != std::string::npos) out.push_back(row);
    return out;
}
std::string all_fields(const json& report)
{
    std::string text;
    for (const char* group : {"headers", "pe_records"})
        if (report.contains(group) && report[group].is_object() && report[group].contains("rows"))
            for (const auto& row : report[group]["rows"]) text += row.value("field", std::string()) + " ";
    return text;
}
bool row_covers(const json& row, std::size_t offset)
{
    for (const char* key : {"target_file_offset", "base_file_offset"})
        if (row.contains(key) && row[key].is_number()) {
            const auto at = row[key].get<std::uint64_t>();
            if (at <= offset && offset < at + row.value("width", std::uint64_t(1))) return true;
        }
    return false;
}

Bytes small_image(std::size_t overlay = 0)
{
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 8B 45 08 5D C3"));
    auto bytes = left.image();
    for (std::size_t i = 0; i < overlay; ++i) bytes.push_back(std::uint8_t(0x11 + i));
    return bytes;
}

}  // namespace

// ---------------------------------------------------------------------------------------------- A4: memory-only tail

TEST_CASE(rule_a4_a_larger_virtual_size_is_a_section_table_difference_and_no_file_bytes_are_added)
{
    TempDir dir;
    const auto original = small_image(0x40);
    auto rebuilt = original;
    set32(rebuilt, section_record_at(2) + 8, 0x2200);   // .data VirtualSize 0x200 -> 0x2200
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result: " + r.describe());
    need(!r.identical() && r.different() == 1 && r.raw_file.value("target_only_bytes", -1) == 0 &&
             r.raw_file.value("base_only_bytes", -1) == 0,
         "the file sum must not change: one header byte differs and no byte is added: " + r.describe());
    need(r.first() >= std::int64_t(section_record_at(2) + 8) && r.first() < std::int64_t(section_record_at(2) + 12),
         "the one difference should be in .data's VirtualSize field: " + r.describe());
    const auto rows = field_rows(r.report, "VirtualSize");
    need(!rows.empty() && row_covers(rows.front(), section_record_at(2) + 9), "the section-table field is not named: " + all_fields(r.report));
    // The second sum, per section: content stays 0x200 file bytes, the memory size becomes 0x2200.
    bool seen = false;
    for (const auto& s : r.report["section_layout"]["rows"])
        if (s.value("side", std::string()) == "base" && s.value("name_bytes_escaped", std::string()) == ".data") {
            seen = true;
            need(s.value("raw_bytes", -1) == 0x200 && s.value("virtual_bytes", -1) == 0x2200,
                 "the rebuilt .data should have 0x200 file bytes and 0x2200 memory bytes: " + s.dump().substr(0, 300));
        }
    need(seen, "no section row for the rebuilt .data");
}

// ---------------------------------------------------------------------------------------------- A6, A7: outside every section

namespace {
// The image, padded with zeros so a table can start at file offset `at`, then `table` there.
Bytes with_trailer(Bytes image, std::size_t at, const Bytes& table)
{
    image.resize(at, 0);
    append(image, table);
    return image;
}
}  // namespace

TEST_CASE(rule_a6_a_byte_in_the_certificate_table_is_found_by_file_pointer)
{
    TempDir dir;
    // The table starts at file offset 0x1000. Read as an RVA, 0x1000 would be the start of .text.
    auto original = with_trailer(small_image(), 0x1000, seq_bytes(0x40, 0x40));
    set32(original, directory_at(4), 0x1000);
    set32(original, directory_at(4) + 4, 0x40);
    auto rebuilt = original;
    rebuilt[0x1010] ^= 0xFF;
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result: " + r.describe());
    need(!r.identical() && r.different() == 1 && r.first() == 0x1010, "one difference at 0x1010: " + r.describe());
    need(r.report["results"]["raw_image"].value("identical", false), "the certificate table is not loaded, yet the memory image differs: " +
         r.report["results"]["raw_image"].dump().substr(0, 300));
    for (const auto& s : r.report["section_layout"]["rows"])
        need(s["raw_same_rva"].value("different_bytes", -1) == 0, "section " + s.value("name_bytes_escaped", std::string()) +
             " shows a difference for a byte of the certificate table");
    const auto text = lower(linked_text(dir, original, rebuilt));
    need(text.find("certificate") != std::string::npos, "the difference at 0x1010 is not named as the certificate table: " + text.substr(0, 400));
}

TEST_CASE(rule_a7_debug_data_outside_every_section_is_named_debug_data)
{
    TempDir dir;
    // A CodeView entry in .rdata at +0x20 (file 0x620) with RVA 0: its 0x19 bytes of NB10 data follow the last section.
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    Bytes entry;
    put32(entry, 0); put32(entry, 0x3A1B2C3D); put16(entry, 0); put16(entry, 0);
    put32(entry, 2); put32(entry, 0x19); put32(entry, 0); put32(entry, std::uint32_t(sections_end_file));
    left.put(Where::Rdata, 0x20, entry);
    auto original = left.image();
    set32(original, directory_at(6), rdata_rva + 0x20);
    set32(original, directory_at(6) + 4, 0x1C);
    Bytes nb10 = text_bytes("NB10", false);
    put32(nb10, 0); put32(nb10, 0x11223344); put32(nb10, 1);
    append(nb10, text_bytes("a.pdb"));
    nb10.resize(0x19, 0);
    original = with_trailer(original, sections_end_file, nb10);
    append(original, seq_bytes(0x80, 0x27));   // overlay after the debug data
    std::string failures;
    auto named = [&](std::size_t at, const std::string& part) {
        auto rebuilt = original;
        rebuilt[at] ^= 0xFF;
        const auto r = raw_compare(dir, original, rebuilt);
        bool found = false;
        for (const auto& row : field_rows(r.report, part)) found = found || row_covers(row, at);
        if (!found) failures += "flip at " + hex32(at) + " is not named '" + part + "...': " + all_fields(r.report) + "\n";
    };
    named(rdata_file + 0x24, "Debug[0].TimeDateStamp");   // the entry's stamp, section content
    named(sections_end_file + 0x0C, "Debug");             // inside the unmapped debug data
    need(failures.empty(), failures);
}

TEST_CASE(rule_a7_a_coff_symbol_table_outside_every_section_is_its_own_category)
{
    TempDir dir;
    // PointerToSymbolTable 0xA00, 2 symbols of 18 bytes, then a string table of length 4: coff-symbols is [0xA00,0xA28).
    auto original = small_image();
    Bytes table = seq_bytes(0x30, 36);
    put32(table, 4);
    original = with_trailer(original, sections_end_file, table);
    append(original, seq_bytes(0x90, 0x20));   // overlay
    set32(original, symbol_table_at, std::uint32_t(sections_end_file));
    set32(original, symbol_count_at, 2);
    auto rebuilt = original;
    rebuilt[sections_end_file + 5] ^= 0xFF;
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed() && r.different() == 1, "one difference expected: " + r.describe());
    bool found = false;
    for (const auto& row : field_rows(r.report, "ymbol")) found = found || row_covers(row, sections_end_file + 5);
    const auto text = lower(linked_text(dir, original, rebuilt));
    need(found || text.find("coff-symbols") != std::string::npos || text.find("coff symbol") != std::string::npos,
         "a byte of the COFF symbol table is not named as such: " + all_fields(r.report));
}

// ---------------------------------------------------------------------------------------------- A14, A15: the section table

TEST_CASE(rule_a14_a_section_address_off_the_section_alignment_is_a_finding_and_the_comparison_carries_on)
{
    TempDir dir;
    const auto original = small_image(0x20);
    auto rebuilt = original;
    set32(rebuilt, section_record_at(1) + 12, rdata_rva + 0x400);   // .rdata at 0x10400: not on SectionAlignment 0x1000
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "the byte comparison did not run: " + r.describe());
    need(!r.identical() && r.different() == 1, "one byte differs: " + r.describe());
    const auto text = lower(r.output + linked_text(dir, original, rebuilt));
    need(text.find("align") != std::string::npos, "no finding says .rdata's address is not aligned to SectionAlignment: " + text.substr(0, 400));
    need(r.report.contains("headers") && r.report["headers"].is_object(), "the structural report stopped at the finding: " + r.output.substr(0, 300));
}

namespace {
Bytes synthetic_with_imports(const std::string& rdata_name = ".rdata")
{
    auto bytes = from_bytes(diffzilla::testing::SyntheticPe{}.build());
    for (std::size_t i = 0; i < 8; ++i) bytes[diffzilla::testing::SyntheticPe::section_table + 40 + i] = i < rdata_name.size() ? std::uint8_t(rdata_name[i]) : 0;
    return bytes;
}
// "DLL!function" or "DLL!#ordinal" for every normal import of one side, in table order.
std::vector<std::string> import_list(const json& report, const char* side)
{
    std::vector<std::string> out;
    if (!report.contains("imports") || !report["imports"].contains(side)) return out;
    for (const auto& d : report["imports"][side]["normal"]["descriptors"])
        for (const auto& s : d["symbols"]) {
            const auto dll = d.value("library_bytes_escaped", std::string());
            out.push_back(s.value("kind", std::string()) == "ordinal" && s["ordinal"].is_number()
                              ? dll + "!#" + std::to_string(s["ordinal"].get<int>())
                              : dll + "!" + s.value("name_bytes_escaped", std::string()));
        }
    return out;
}
std::string joined(const std::vector<std::string>& v)
{
    std::string s;
    for (const auto& x : v) s += x + " ";
    return s;
}
}  // namespace

TEST_CASE(rule_a15_imports_are_found_through_the_directories_whatever_the_section_is_called)
{
    TempDir dir;
    const auto in_rdata = synthetic_with_imports(".rdata"), in_idata = synthetic_with_imports(".idata");
    const auto r = raw_compare(dir, in_rdata, in_idata);
    need(r.parsed(), "no result: " + r.describe());
    const auto left = import_list(r.report, "target"), right = import_list(r.report, "base");
    const std::vector<std::string> expected{"KERNEL32.dll!GetStdHandle", "KERNEL32.dll!ExitProcess", "WSOCK32.dll!#23"};
    need(left == expected, "imports in .rdata were not found from directory 1: " + joined(left));
    need(right == expected, "imports in a section named .idata read differently: " + joined(right));
    need(!field_rows(r.report, "Name").empty(), "the section name difference is not reported as a section-table difference: " + all_fields(r.report));
}

// ---------------------------------------------------------------------------------------------- A24, A66: imports

TEST_CASE(rule_a24_an_ordinal_slot_reads_as_an_ordinal_and_not_as_an_address)
{
    TempDir dir;
    const auto image = synthetic_with_imports();
    const auto r = raw_compare(dir, image, image);
    need(r.parsed(), "no result: " + r.describe());
    const auto list = import_list(r.report, "target");
    need(list.size() == 3 && list[2] == "WSOCK32.dll!#23", "the slot 0x80000017 should read as WSOCK32 ordinal 23: " + joined(list));
}
TEST_CASE(rule_a24_an_iat_that_differs_from_its_ilt_in_an_unbound_image_is_a_finding)
{
    TempDir dir;
    using P = diffzilla::testing::SyntheticPe;
    const auto original = synthetic_with_imports();
    auto rebuilt = original;
    set32(rebuilt, P::kernel_slots + 4, P::handle_name_rva);   // IAT slot 1 now names GetStdHandle; the ILT still says ExitProcess
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result: " + r.describe());
    const auto& side = r.report["imports"]["base"]["normal"];
    bool flagged = side.value("problem", std::string()) != "" || side.value("state", std::string()) != "complete";
    for (const auto& d : side["descriptors"]) flagged = flagged || d.value("problem", std::string()) != "";
    need(flagged, "the rebuilt image's IAT disagrees with its ILT with no binding stamp, and nothing flags it: state " +
         side.value("state", std::string()) + ", problem '" + side.value("problem", std::string()) + "'");
}

TEST_CASE(rule_a66_a_hint_difference_and_a_function_order_difference_are_separate_items)
{
    TempDir dir;
    using P = diffzilla::testing::SyntheticPe;
    const auto original = synthetic_with_imports();
    auto hinted = original;
    hinted[P::exit_name] = 0x80;   // ExitProcess hint 1 -> 0x80, same name
    const auto h = raw_compare(dir, original, hinted);
    need(h.parsed(), "no result: " + h.describe());
    const auto& ho = h.report["imports"]["order"]["normal"];
    need(ho.value("lookup_hint_sequence_equal", true) == false, "the hint difference is not reported: " + ho.dump());
    need(ho.value("lookup_import_order_equal", false) == true && ho.value("dll_order_equal", false) == true,
         "a hint-only difference was also reported as an order difference: " + ho.dump());
    need(import_list(h.report, "target") == import_list(h.report, "base"), "a hint difference changed the (DLL, function) identities");
    // Function order: swap GetStdHandle and ExitProcess in both the ILT and the IAT.
    auto swapped = original;
    for (const auto table : {P::kernel_lookup, P::kernel_slots}) {
        set32(swapped, table, P::exit_name_rva);
        set32(swapped, table + 4, P::handle_name_rva);
    }
    const auto o = raw_compare(dir, original, swapped);
    const auto& oo = o.report["imports"]["order"]["normal"];
    need(oo.value("lookup_import_order_equal", true) == false, "the function order difference is not reported: " + oo.dump());
    need(oo.value("dll_order_equal", false) == true, "the DLL order was reported as different for a function order change: " + oo.dump());
}

// ---------------------------------------------------------------------------------------------- A27: EH data

TEST_CASE(rule_a27_an_exception_directory_on_i386_is_a_finding)
{
    TempDir dir;
    auto image = small_image();
    set32(image, directory_at(3), rdata_rva + 0x100);
    set32(image, directory_at(3) + 4, 0x10);
    const auto text = lower(linked_text(dir, image, image));
    need(text.find("exception") != std::string::npos || text.find("directory 3") != std::string::npos ||
             text.find("directory[3]") != std::string::npos,
         "a non-empty exception directory in an i386 image is not reported: " + text.substr(0, 400));
}

// ---------------------------------------------------------------------------------------------- A29, A68: resources

namespace {
constexpr std::uint32_t rsrc_rva = 0x30000;
// A .rsrc whose root lists the given type ids in the given order, each with name 1 and language 1033.
Bytes resource_section(const std::vector<std::pair<std::uint32_t, Bytes>>& types)
{
    const auto n = std::uint32_t(types.size());
    Bytes b(0x400, 0);
    auto directory = [&](std::size_t at, std::uint16_t ids) { b[at + 14] = std::uint8_t(ids); b[at + 15] = std::uint8_t(ids >> 8); };
    directory(0, std::uint16_t(n));
    std::uint32_t at = 16 + 8 * n;
    const auto first_dir = at;
    const auto entries = first_dir + 48 * n;
    std::uint32_t data = (entries + 16 * n + 7) & ~7u;
    for (std::uint32_t i = 0; i < n; ++i) {
        const auto name_dir = first_dir + 48 * i, lang_dir = name_dir + 24;
        set32(b, 16 + 8 * i, types[i].first);
        set32(b, 20 + 8 * i, 0x80000000u | name_dir);
        directory(name_dir, 1);
        set32(b, name_dir + 16, 1);
        set32(b, name_dir + 20, 0x80000000u | lang_dir);
        directory(lang_dir, 1);
        set32(b, lang_dir + 16, 1033);
        set32(b, lang_dir + 20, entries + 16 * i);
        set32(b, entries + 16 * i, rsrc_rva + data);
        set32(b, entries + 16 * i + 4, std::uint32_t(types[i].second.size()));
        for (std::size_t k = 0; k < types[i].second.size(); ++k) b[data + k] = types[i].second[k];
        data = (data + std::uint32_t(types[i].second.size()) + 7) & ~7u;
    }
    b.resize(data);
    return b;
}
Bytes image_with_resources(const std::vector<std::pair<std::uint32_t, Bytes>>& types)
{
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    const auto r = resource_section(types);
    left.extra_sections.push_back({".rsrc", rsrc_rva, 0, r, flag_rdata});
    left.patches.push_back({directory_at(2), le32(rsrc_rva)});
    left.patches.push_back({directory_at(2) + 4, le32(std::uint32_t(r.size()))});
    return left.image();
}
const json* resource_row(const json& report, const std::string& path)
{
    for (const auto& row : report["resources"]["comparison"]["rows"])
        if (row.value("path", std::string()) == path) return &row;
    return nullptr;
}
}  // namespace

TEST_CASE(rule_a29_resource_ids_out_of_order_are_a_finding)
{
    TempDir dir;
    const auto sorted = image_with_resources({{3, Bytes(0x20, 0x11)}, {16, seq_bytes(0, 0x40)}});
    const auto unsorted = image_with_resources({{16, seq_bytes(0, 0x40)}, {3, Bytes(0x20, 0x11)}});
    const auto r = raw_compare(dir, sorted, unsorted);
    need(r.parsed(), "no result: " + r.describe());
    need(r.report["resources"]["target"]["statistics"].value("entry_order_valid", false),
         "the sorted tree was reported as unsorted");
    need(!r.report["resources"]["base"]["statistics"].value("entry_order_valid", true),
         "ID 16 before ID 3 in one table is not reported as an unsorted resource directory");
}
TEST_CASE(rule_a68_a_resource_difference_is_reported_by_path_and_offset)
{
    TempDir dir;
    auto version = seq_bytes(0, 0x40);
    const auto original = image_with_resources({{3, Bytes(0x20, 0x11)}, {16, version}});
    version[0x34] ^= 0xFF;
    const auto rebuilt = image_with_resources({{3, Bytes(0x20, 0x11)}, {16, version}});
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result: " + r.describe());
    const auto* icon = resource_row(r.report, "#3/#1/#1033");
    const auto* ver = resource_row(r.report, "#16/#1/#1033");
    need(icon && ver, "the resources are not listed by path: " + r.report["resources"]["comparison"]["rows"].dump().substr(0, 400));
    need(icon->value("content_equal", false), "the unchanged resource (3, 1, 1033) was reported as different");
    need(!ver->value("content_equal", true), "the changed resource (16, 1, 1033) was not reported as different");
    const auto text = lower(ver->dump() + linked_text(dir, original, rebuilt));
    need(text.find("+0x34") != std::string::npos || text.find("\"offset\":52") != std::string::npos,
         "the difference is not given as an offset inside the resource, (16, 1, 1033) +0x34: " + ver->dump());
}
TEST_CASE(rule_a68_a_resource_moved_by_earlier_growth_with_equal_bytes_is_a_consequence_not_a_difference)
{
    TempDir dir;
    const auto version = seq_bytes(0, 0x40);
    const auto original = image_with_resources({{3, Bytes(0x20, 0x11)}, {16, version}});
    const auto rebuilt = image_with_resources({{3, Bytes(0x30, 0x11)}, {16, version}});   // the icon grew by 0x10
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result: " + r.describe());
    const auto* icon = resource_row(r.report, "#3/#1/#1033");
    const auto* ver = resource_row(r.report, "#16/#1/#1033");
    need(icon && ver, "the resources are not listed by path");
    need(!icon->value("content_equal", true), "the icon that grew is not reported as different");
    need(ver->value("content_equal", false), "the version block moved with equal bytes, yet its content is reported as different");
}

// ---------------------------------------------------------------------------------------------- A23: incremental traces

TEST_CASE(rule_a23_a_rebuild_linked_incrementally_is_one_leading_finding)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0x100, hex("B8 01 00 00 00 C3"));
    left.fn("?g@@YAXXZ", 0x110, hex("B8 02 00 00 00 C3"));
    const auto original = left.image();
    // The rebuilt .text: five CC, then one E9 per function, jumping to 0x401100 and 0x401110.
    Left incremental = left;
    Bytes table = hex("CC CC CC CC CC E9 00 00 00 00 E9 00 00 00 00");
    set32(table, 6, 0x1100 - 0x100A);
    set32(table, 11, 0x1110 - 0x100F);
    incremental.put(Where::Text, 0, table);
    const auto rebuilt = incremental.image();
    const auto text = lower(linked_text(dir, original, rebuilt));
    const auto at = text.find("incremental");
    need(at != std::string::npos, "the rebuilt .text starts with an E9 thunk table and nothing says it appears incrementally linked: " + text.substr(0, 300));
    need(at < text.find("section layout"), "the incremental-link finding is not shown first: " + text.substr(0, 300));
}

// ---------------------------------------------------------------------------------------------- A33: the MAP against its exe

namespace {
std::string map_text(const std::string& stamp, const std::string& bar_rva_plus_base)
{
    return " spec\n\n Timestamp is " + stamp + " (Mon Nov 20 00:00:00 2000)\n\n Preferred load address is 00400000\n\n"
           " Start         Length     Name                   Class\n"
           " 0001:00000000 00000008H .text                   CODE\n\n"
           "  Address         Publics by Value              Rva+Base     Lib:Object\n\n"
           " 0001:00000000       _foo                       00401000 f   main.obj\n"
           " 0001:00000004       _bar                       " + bar_rva_plus_base + " f   main.obj\n\n"
           " entry point at        0001:00000000\n";
}
Run linked_with_map(const TempDir& dir, const Bytes& original, const Bytes& rebuilt, const std::string& map, bool json_format)
{
    static int serial = 0;
    const auto folder = dir.path() / ("map-" + std::to_string(++serial));
    write_file(folder / "original.bin", original);
    write_file(folder / "rebuilt.bin", rebuilt);
    write_file(folder / "rebuilt.map", Bytes(map.begin(), map.end()));
    std::vector<std::string> args{"diff", "-", "--image", (folder / "original.bin").string(), "--mode", "linked",
                                  "--rebuilt-exe", (folder / "rebuilt.bin").string(), "--map", (folder / "rebuilt.map").string()};
    if (json_format) { args.push_back("--format"); args.push_back("json"); }
    return run_cli(dir, args);
}
}  // namespace

// Changed (owner Q7): a MAP with another timestamp is refused, naming the timestamp; every name in it is unreliable.
TEST_CASE(rule_a33_a_map_with_another_timestamp_is_refused_naming_the_timestamp)
{
    TempDir dir;
    const auto original = small_image();
    auto rebuilt = original;
    set32(rebuilt, coff_stamp_at, 0x3A1B2C3D);
    rebuilt[text_file + 5] ^= 0xFF;
    const auto run = linked_with_map(dir, original, rebuilt, map_text("3a1b2c40", "00401004"), true);
    need(run.status == 1, "a stale MAP did not refuse with exit 1: exit " + std::to_string(run.status) + ": " + run.output.substr(0, 300));
    need(lower(run.output).find("timestamp") != std::string::npos, "the refusal does not name the timestamp: " + run.output.substr(0, 300));
}
TEST_CASE(rule_a33_a_map_line_whose_address_does_not_add_up_is_named_by_its_line_and_the_byte_verdict_stays)
{
    TempDir dir;
    const auto original = small_image();
    auto rebuilt = original;
    set32(rebuilt, coff_stamp_at, 0x3A1B2C3D);
    // 0001:00000004 is 0x401004; the line says 00401010.
    const auto map = map_text("3a1b2c3d", "00401010");
    const auto run = linked_with_map(dir, original, rebuilt, map, false);
    need(run.output.find("Raw file:") != std::string::npos, "an inconsistent MAP line stopped the byte verdict: " + run.output.substr(0, 300));
    // The _bar line is line 12 of the MAP.
    std::size_t line = 1;
    for (std::size_t i = 0; i < map.find("_bar"); ++i) line += map[i] == '\n';
    need(lower(run.output).find("line " + std::to_string(line)) != std::string::npos || run.output.find(":" + std::to_string(line) + ":") != std::string::npos,
         "the inconsistent line " + std::to_string(line) + " is not named: " + run.output.substr(0, 300));
}

// ---------------------------------------------------------------------------------------------- A32: the MAP is a partial witness

TEST_CASE(rule_a32_absence_from_the_map_is_not_missing_and_map_arithmetic_proves_no_size)
{
    TempDir dir;
    Left left;
    left.fn("_foo", 0, hex("55 8B EC 5D C3"));
    left.fn("_bar", 4, hex("C3"));
    left.datum("$SG1234", Where::Rdata, 0x20, text_bytes("abc"));
    auto original = left.image();
    set32(original, coff_stamp_at, 0x3A1B2C3D);
    const auto o = write_original(dir.path(), left);
    write_file(o.image_path, original);
    const auto map = map_text("3a1b2c3d", "00401004");
    const auto folder = dir.path() / "rebuilt";
    write_file(folder / "rebuilt.bin", original);
    write_file(folder / "rebuilt.map", Bytes(map.begin(), map.end()));
    const auto run = run_cli(dir, {"diff", "-", "--image", o.image_path.string(), "--mode", "linked", "--rebuilt-exe",
                                   (folder / "rebuilt.bin").string(), "--map", (folder / "rebuilt.map").string(), "--format", "json"});
    json report;
    try { report = parse_json_output(run.output); } catch (const std::exception&) {}
    need(!report.is_null() && report["link_map"].is_object(), "no MAP result: " + run.output.substr(0, 300));
    for (const auto& row : report["link_map"]["symbols"]["rows"])
        need(row["extent"].is_null() || lower(row.value("extent_source", std::string())).find("map") == std::string::npos,
             "a size was taken from MAP arithmetic as an extent: " + row.dump().substr(0, 300));
    need(report["link_map"]["summary"].value("confirmed_symbol_extents", -1) == 0, "MAP addresses alone confirmed a symbol extent");
    std::istringstream lines(lower(report.dump(1)));
    std::string line;
    while (std::getline(lines, line))
        need(!(line.find("missing") != std::string::npos && line.find("$sg1234") != std::string::npos), "$SG1234 was called missing because the MAP does not list it: " + line);
}

// ---------------------------------------------------------------------------------------------- A57, A58: known fields

TEST_CASE(rule_a57_two_builds_that_differ_only_in_timestamps_are_told_apart_by_location)
{
    TempDir dir;
    const auto original = small_image();
    auto rebuilt = original;
    set32(rebuilt, coff_stamp_at, 0x3A1B2C3D);
    const auto r = raw_compare(dir, original, rebuilt, {"--mask-rules", "coff_timestamp,debug_timestamps,resource_timestamps"});
    need(r.parsed(), "no result: " + r.describe());
    need(!r.identical(), "builds that differ in the COFF stamp were called identical");
    need(r.report["results"]["masked_file"].value("identical", false), "the only difference, the COFF stamp at 0x88, is not recognised as a timestamp: " +
         r.report["results"]["masked_file"].dump().substr(0, 300));
}
TEST_CASE(rule_a57_the_same_four_bytes_in_data_are_data_and_not_a_timestamp)
{
    TempDir dir;
    auto original = small_image();
    set32(original, coff_stamp_at, 0x3A1B2C3D);
    set32(original, data_file + 0x10, 0x3A1B2C3D);
    auto rebuilt = original;
    set32(rebuilt, coff_stamp_at, 0x3A1B2C40);
    set32(rebuilt, data_file + 0x10, 0x3A1B2C40);
    const auto r = raw_compare(dir, original, rebuilt, {"--mask-rules", "coff_timestamp,debug_timestamps,resource_timestamps"});
    need(r.parsed(), "no result: " + r.describe());
    const auto& masked = r.report["results"]["masked_file"];
    need(!masked.value("identical", true) && masked.value("first_difference", -1) == std::int64_t(data_file + 0x10),
         "the stamp value in .data was treated as a timestamp: " + masked.dump().substr(0, 300));
}

TEST_CASE(rule_a58_a_checksum_difference_that_follows_from_the_rest_is_a_consequence)
{
    TempDir dir;
    const auto base = small_image();
    auto other = base;
    other[text_file + 5] ^= 0xFF;
    // Stored 0 on both: no checksum finding.
    const auto zero = raw_compare(dir, base, other);
    need(zero.parsed() && field_rows(zero.report, "CheckSum").empty(), "a checksum of 0 on both sides was reported");
    const auto left = with_checksum(base), right = with_checksum(other);
    const auto r = raw_compare(dir, left, right);
    need(r.parsed() && !field_rows(r.report, "CheckSum").empty(), "fixture: the checksums should differ: " + all_fields(r.report));
    const auto text = lower(linked_text(dir, left, right));
    need(text.find("consequence") != std::string::npos, "both stored checksums equal their recompute, so the difference is a consequence, "
         "and the report does not say so: " + text.substr(0, 400));
    need(text.find("stale") == std::string::npos, "a correct checksum was called stale");
}
TEST_CASE(rule_a58_a_stored_checksum_that_fails_its_recompute_is_a_finding_on_that_side)
{
    TempDir dir;
    const auto base = small_image();
    auto other = base;
    other[text_file + 5] ^= 0xFF;
    const auto left = with_checksum(base), right = with_checksum(other, 0x1234);
    need(pe_checksum(right) != 0x1234, "fixture: 0x1234 happens to be right");
    const auto r = raw_compare(dir, left, right, {"--mask-rules", "checksum"});
    need(r.parsed(), "no result: " + r.describe());
    const auto text = lower(linked_text(dir, left, right, {"--mask-rules", "checksum"}));
    const auto& rules = r.report["masking"];
    auto diagnostic = [&](const char* side) {
        for (const auto& rule : rules[side]["rules"]) if (rule.value("rule", std::string()) == "checksum") return rule.value("diagnostic", std::string());
        return std::string();
    };
    need(text.find("stale") != std::string::npos || (!diagnostic("base").empty() && diagnostic("target").empty()),
         "the rebuilt side's stored checksum 0x1234 fails its recompute and nothing says so: " + text.substr(0, 300));
}

// ---------------------------------------------------------------------------------------------- A60, A67: single causes

TEST_CASE(rule_a60_a_different_file_alignment_is_one_cause_and_memory_contents_compare_equal)
{
    TempDir dir;
    const auto original = small_image();
    // The same sections at FileAlignment 0x1000: headers and every raw range take 0x1000 bytes.
    Bytes rebuilt(0x1000, 0);
    for (std::size_t i = 0; i < 0x400; ++i) rebuilt[i] = original[i];
    set32(rebuilt, file_alignment_at, 0x1000);
    set32(rebuilt, header_size_at, 0x1000);
    for (int s = 0; s < 3; ++s) {
        const auto rec = section_record_at(s);
        const auto raw = get32(original, rec + 20);
        set32(rebuilt, rec + 16, 0x1000);
        set32(rebuilt, rec + 20, 0x1000 * std::uint32_t(s + 1));
        rebuilt.resize(0x1000 * (s + 2), 0);
        for (std::size_t k = 0; k < 0x200; ++k) rebuilt[0x1000 * (s + 1) + k] = original[raw + k];
    }
    const auto r = raw_compare(dir, original, rebuilt);
    need(r.parsed(), "no result: " + r.describe());
    need(!field_rows(r.report, "FileAlignment").empty(), "FileAlignment is not named: " + all_fields(r.report));
    for (const auto& s : r.report["section_layout"]["rows"])
        need(s["raw_same_rva"].value("different_bytes", -1) == 0,
             "section " + s.value("name_bytes_escaped", std::string()) + " content differs in memory, it should compare equal");
    const auto text = lower(linked_text(dir, original, rebuilt));
    need(text.find("cause") != std::string::npos || text.find("consequence") != std::string::npos,
         "the raw pointer and size differences are not traced to the one cause, FileAlignment: " + all_fields(r.report));
}

TEST_CASE(rule_a67_a_relocation_table_on_one_side_only_is_one_cause)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0, hex("A1 00 00 42 00 C3"));
    auto original = left.image();
    original[characteristics_at] = 0x0F;   // 0x010F: relocations stripped
    Left with_reloc = left;
    Bytes block;
    put32(block, 0x1000); put32(block, 12); put16(block, 0x3001); put16(block, 0);
    with_reloc.extra_sections.push_back({".reloc", 0x30000, 0, block, 0x42000040});
    with_reloc.patches.push_back({directory_at(5), le32(0x30000)});
    with_reloc.patches.push_back({directory_at(5) + 4, le32(12)});
    auto rebuilt = with_reloc.image();
    rebuilt[characteristics_at] = 0x0E;
    const auto text = lower(linked_text(dir, original, rebuilt));
    need(text.find("cause") != std::string::npos && (text.find("relocation") != std::string::npos || text.find("/fixed") != std::string::npos),
         "the one cause, 'the rebuilt side has a relocation table', is not reported: " + text.substr(0, 400));
}

namespace {
// A MAP of the rebuilt exe: one .text of `length` bytes and the publics given as (name, offset, object).
std::string publics_map(std::uint32_t length, const std::vector<std::tuple<std::string, std::uint32_t, std::string>>& publics)
{
    char line[160];
    std::snprintf(line, sizeof line, " 0001:00000000 %08XH .text                   CODE\n\n", length);
    std::string map = " spec\n\n Timestamp is 00000000 (Thu Jan 01 00:00:00 1970)\n\n Preferred load address is 00400000\n\n"
                      " Start         Length     Name                   Class\n" + std::string(line) +
                      "  Address         Publics by Value              Rva+Base     Lib:Object\n\n";
    for (const auto& [name, offset, object] : publics) {
        std::snprintf(line, sizeof line, " 0001:%08X       %-26s %08X f   %s\n", offset, name.c_str(), 0x401000 + offset, object.c_str());
        map += line;
    }
    return map + "\n entry point at        0001:00000000\n";
}
// The project side's linked comparison: the original image and its mapping against a rebuilt exe and its MAP.
Run linked_against_project(const TempDir& dir, const Left& left, const Bytes& rebuilt, const std::string& map, bool json_format)
{
    static int serial = 0;
    const auto folder = dir.path() / ("linked-" + std::to_string(++serial));
    const auto o = write_original(folder, left);
    write_file(folder / "rebuilt.bin", rebuilt);
    write_file(folder / "rebuilt.map", Bytes(map.begin(), map.end()));
    std::vector<std::string> args{"diff", o.project_dir.string(), "--image", o.image_path.string(), "--mode", "linked",
                                  "--rebuilt-exe", (folder / "rebuilt.bin").string(), "--map", (folder / "rebuilt.map").string()};
    if (json_format) { args.push_back("--format"); args.push_back("json"); }
    return run_cli(dir, args);
}
Bytes cat(Bytes a, const Bytes& b)
{
    append(a, b);
    return a;
}
Bytes call_to(std::uint32_t from_rva, std::uint32_t to_rva) { return cat(hex("E8"), le32(to_rva - (from_rva + 5))); }
}  // namespace

TEST_CASE(rule_a59_one_grown_function_is_one_cause_and_the_shifted_bytes_are_counted_as_consequences)
{
    TempDir dir;
    // Left: _foo 0x20 bytes fills to _bar at 0x401020; _baz at 0x401040 calls _bar, then _foo.
    Bytes foo = hex("B8 01 00 00 00");
    foo.resize(0x1F, 0x90);
    foo.push_back(0xC3);
    Left left;
    left.modules = {"main"};
    left.fn("_foo", 0, foo, "main");
    left.fn("_bar", 0x20, hex("B8 02 00 00 00 C3"), "main");
    left.fn("_baz", 0x40, cat(cat(call_to(0x1040, 0x1020), call_to(0x1045, 0x1000)), hex("C3")), "main");
    left.ref(Where::Text, 0x41, "_bar", -4, true);
    left.ref(Where::Text, 0x46, "_foo", -4, true);
    // Right: _foo gains one byte at +0x1C, so _bar moves to the next 16-aligned start and everything after by 0x10.
    Bytes grown = foo;
    grown.insert(grown.begin() + 0x1C, 0x90);
    Left right;
    right.modules = {"main"};
    right.fn("_foo", 0, grown, "main");
    right.fn("_bar", 0x30, hex("B8 02 00 00 00 C3"), "main");
    right.fn("_baz", 0x50, cat(cat(call_to(0x1050, 0x1030), call_to(0x1055, 0x1000)), hex("C3")), "main");
    const auto map = publics_map(0x5B, {{"_foo", 0, "main.obj"}, {"_bar", 0x30, "main.obj"}, {"_baz", 0x50, "main.obj"}});
    const auto json_run = linked_against_project(dir, left, right.image(), map, true);
    const auto text = lower(linked_against_project(dir, left, right.image(), map, false).output);
    need(json_run.output.find("{") != std::string::npos, "no result: " + json_run.output.substr(0, 300));
    need(text.find("cause") != std::string::npos, "the report names no cause; it should give 1 cause (_foo grew at +0x1C) and count the moved bytes as consequences: " + text.substr(0, 400));
    need(text.find("consequence") != std::string::npos, "the moved bytes are not counted as consequences: " + text.substr(0, 400));
}

TEST_CASE(rule_a64_two_objects_in_the_other_order_are_one_order_finding)
{
    TempDir dir;
    // Left: main.obj at 0x401000 (0x40 bytes), util.obj at 0x401040 (0x60). Right: util.obj first, main.obj at 0x401060.
    Bytes main_code = hex("B8 01 00 00 00");
    main_code.resize(0x3F, 0x90);
    main_code.push_back(0xC3);
    Bytes util_code = hex("B8 02 00 00 00");
    util_code.resize(0x5F, 0x90);
    util_code.push_back(0xC3);
    Left left;
    left.modules = {"main", "util"};
    left.fn("_main", 0, main_code, "main");
    left.fn("_util", 0x40, util_code, "util");
    Left right;
    right.modules = {"util", "main"};
    right.fn("_util", 0, util_code, "util");
    right.fn("_main", 0x60, main_code, "main");
    const auto map = publics_map(0xA0, {{"_util", 0, "util.obj"}, {"_main", 0x60, "main.obj"}});
    const auto run = linked_against_project(dir, left, right.image(), map, false);
    const auto text = lower(run.output);
    need(text.find("linked exe comparison") != std::string::npos, "no result: " + run.output.substr(0, 300));
    // One finding that names the order of the two objects (not the import table's order fields).
    bool order_finding = false;
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);)
        order_finding = order_finding || (line.find("order") != std::string::npos && line.find("util") != std::string::npos && line.find("main") != std::string::npos);
    need(order_finding, "the swapped objects are not reported as one order finding naming util.obj before main.obj: " + text.substr(0, 400));
}

// ---------------------------------------------------------------------------------------------- Part 3: what a mapping says

namespace {
std::string read_all(const std::filesystem::path& p)
{
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}
// Replaces text in whichever project file under `folder` holds it, as a hand edit would.
void hand_edit(const std::filesystem::path& project, const std::string& folder, const std::string& from, const std::string& to)
{
    for (const auto& e : std::filesystem::recursive_directory_iterator(project)) {
        if (!e.is_regular_file()) continue;
        const auto rel = std::filesystem::relative(e.path(), project).generic_string();
        if (rel.rfind(folder, 0) != 0) continue;
        auto text = read_all(e.path());
        const auto at = text.find(from);
        if (at == std::string::npos) continue;
        text.replace(at, from.size(), to);
        std::ofstream out(e.path(), std::ios::binary | std::ios::trunc);
        out << text;
        return;
    }
    throw std::runtime_error("fixture: no " + folder + " file holds '" + from + "'");
}
std::string check_image(const TempDir& dir, const Original& o, const std::vector<std::string>& more = {})
{
    std::vector<std::string> args{"check", o.project_dir.string(), "--image", o.image_path.string()};
    for (const auto& m : more) args.push_back(m);
    return run_cli(dir, args).output;
}
// The error lines of a check that name the given record.
std::string errors_naming(const std::string& output, const std::string& id)
{
    std::istringstream lines(output);
    std::string line, out;
    while (std::getline(lines, line))
        if (line.rfind("error", 0) == 0 && line.find(id) != std::string::npos) out += line + "\n";
    return out;
}
const json* symbol_row(const json& report, const std::string& name)
{
    for (const auto& x : report["symbols"]) if (x.value("name", std::string()) == name) return &x;
    return nullptr;
}
std::string state_in(const json& report, const std::string& name)
{
    const auto* x = symbol_row(report, name);
    return x ? x->value("state", std::string("?")) : std::string("absent");
}
// Image mode reads "extent-unconfirmed" as a row at 100 with a size chip (B54), as the earlier spec tests do.
bool is_matched(const std::string& state) { return state == "matched" || state == "exact" || state == "extent-unconfirmed" || state == "bytes-match"; }
std::size_t rows_named(const json& report, const std::string& name)
{
    std::size_t n = 0;
    for (const auto& x : report["symbols"]) n += x.value("name", std::string()) == name;
    return n;
}
std::string rows_dump(const json& report, const std::string& name)
{
    std::string out;
    for (const auto& x : report["symbols"])
        if (x.value("name", std::string()) == name) out += x.dump().substr(0, 300) + "; ";
    return out;
}
// An object holding one COMDAT .text section (selection `selection`) that defines `name`.
CoffObject comdat_object(const std::string& name, const Bytes& code, int selection = 2)
{
    CoffObject o;
    CoffSection text;
    text.name = ".text";
    text.flags = flag_code | flag_align16;
    text.data = code;
    text.comdat_selection = selection;
    o.sections.push_back(text);
    o.symbols.push_back({name, 1, 0, 0x20, 2, "", 2});
    return o;
}
Bytes function_bytes(std::size_t size, std::uint8_t value)
{
    Bytes b = hex("B8 00 00 00 00");
    b[1] = value;
    b.resize(size - 1, 0x90);
    b.push_back(0xC3);
    return b;
}
}  // namespace

TEST_CASE(rule_a16_a_mapping_that_names_an_image_section_with_a_dollar_is_an_error)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    const auto o = write_original(dir.path(), left);
    hand_edit(o.project_dir, "sections.csv", "sec-.text,.text,", "sec-.text,.text$x,");
    const auto out = check_image(dir, o);
    need(lower(out).find("error") != std::string::npos && out.find(".text$x") != std::string::npos,
         "an image section named .text$x is not reported as an error: " + out.substr(0, 400));
}

TEST_CASE(rule_a18_a_comdat_kept_from_one_object_is_compared_once_and_the_other_copy_is_not_missing)
{
    TempDir dir;
    const std::string ctor = "??0Foo@@QAE@XZ";
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn(ctor, 0, function_bytes(0x20, 1), "a");          // the copy linked first survives, in a's position
    s.left.fn("?other@@YAXXZ", 0x40, hex("B8 02 00 00 00 C3"), "b");
    s.right = comdat_object(ctor, function_bytes(0x20, 1));
    auto b = comdat_object(ctor, function_bytes(0x20, 1));
    b.sections.push_back({".text", hex("B8 02 00 00 00 C3"), flag_code | flag_align16});
    b.symbols.push_back({"?other@@YAXXZ", 2, 0, 0x20, 2, "", 2});
    s.other_objects.push_back({"b", b});
    const auto report = s.image_report_root(dir);
    need(rows_named(report, ctor) == 1, "the kept COMDAT should be one comparison row, there are " + std::to_string(rows_named(report, ctor)) + ": " + rows_dump(report, ctor));
    need(is_matched(state_in(report, ctor)), "the kept copy should match: " + state_in(report, ctor));
    need(report["not_built"].dump().find(ctor) == std::string::npos, "the COMDAT is listed as missing");
    need(report["summary"].value("unpaired", -1) == 0, "b's dropped copy became a row of its own: " + report["summary"].dump().substr(0, 300));
}
TEST_CASE(rule_a18_with_selection_largest_the_larger_copy_is_the_one_compared)
{
    TempDir dir;
    const std::string ctor = "??0Foo@@QAE@XZ";
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn("?first@@YAXXZ", 0, hex("B8 03 00 00 00 C3"), "a");
    s.left.fn(ctor, 0x40, function_bytes(0x30, 1), "b");   // b's 0x30-byte copy survived
    s.right = comdat_object(ctor, function_bytes(0x20, 1), 6);
    s.right.sections.push_back({".text", hex("B8 03 00 00 00 C3"), flag_code | flag_align16});
    s.right.symbols.push_back({"?first@@YAXXZ", 2, 0, 0x20, 2, "", 2});
    s.other_objects.push_back({"b", comdat_object(ctor, function_bytes(0x30, 1), 6)});
    const auto report = s.image_report_root(dir);
    need(rows_named(report, ctor) == 1, "one comparison row expected, there are " + std::to_string(rows_named(report, ctor)) + ": " + rows_dump(report, ctor));
    need(is_matched(state_in(report, ctor)), "the 0x30-byte copy in b should match the original: " + state_in(report, ctor));
    need(report["summary"].value("unpaired", -1) == 0, "a's smaller dropped copy became a row: " + report["summary"].dump().substr(0, 300));
}

TEST_CASE(rule_a19_an_unreferenced_comdat_in_the_rebuilt_object_counts_no_difference)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, hex("B8 01 00 00 00 C3"));
    s.rfn(f_name, 0, hex("B8 01 00 00 00 C3"));
    s.right.sections.push_back({".text", function_bytes(0x10, 7), flag_code | flag_align16, {}, 0, 2});   // /Gy _unused
    s.right.symbols.push_back({"_unused", 5, 0, 0x20, 2, "", 2});
    const auto report = s.image_report(dir);
    const auto state = state_in(report, "_unused");
    need(state != "differing", "an unreferenced COMDAT the linker removed was counted as a difference: " + state);
    // "In rebuilt object, not in image" is not an extra: a plain function would be one (next case), a removed COMDAT is not.
    need(report["summary"].value("unpaired", -1) == 0,
         "the COMDAT the linker removed is reported as an extra, like a plain function would be: _unused " + state + ", unpaired " +
             std::to_string(report["summary"].value("unpaired", -1)));
    need(is_matched(state_in(report, f_name)), "f should still match");
}
TEST_CASE(rule_a19_a_plain_function_absent_from_the_image_is_still_an_extra)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, hex("B8 01 00 00 00 C3"));
    s.rfn(f_name, 0, hex("B8 01 00 00 00 C3"));
    s.rfn("_unused", 0x10, function_bytes(0x10, 7));   // not a COMDAT: the linker keeps it
    const auto report = s.image_report(dir);
    need(state_in(report, "_unused") != "absent" && report["summary"].value("unpaired", 0) >= 1,
         "a plain function in the rebuilt .text with no counterpart should be an extra row: " + report["summary"].dump().substr(0, 300));
}

TEST_CASE(rule_a20_two_names_at_one_address_are_not_an_overlap_and_each_compares_against_the_same_bytes)
{
    TempDir dir;
    auto make = [](const char* b_code) {
        Scene s;
        s.left.fn("_getA", 0x100, hex("B8 01 00 00 00 C3"));
        s.left.fn("_getB", 0x100, hex("B8 01 00 00 00 C3"));
        s.rfn("_getA", 0, hex("B8 01 00 00 00 C3"));
        s.rfn("_getB", 0x10, hex(b_code));
        return s;
    };
    const auto same = make("B8 01 00 00 00 C3");
    const auto w = same.write(dir);
    const auto out = run_cli(dir, {"check", w.original.project_dir.string(), "--image", w.original.image_path.string()}).output;
    need(lower(out).find("overlap") == std::string::npos, "two names at one address were reported as an overlap: " + out.substr(0, 300));
    const auto a = same.image_report(dir);
    need(is_matched(state_in(a, "_getA")) && is_matched(state_in(a, "_getB")),
         "both folded names should match the same bytes: _getA " + state_in(a, "_getA") + ", _getB " + state_in(a, "_getB"));
    const auto b = make("B8 02 00 00 00 C3").image_report(dir);
    need(is_matched(state_in(b, "_getA")) && state_in(b, "_getB") == "differing",
         "_getA should match and _getB differ: _getA " + state_in(b, "_getA") + ", _getB " + state_in(b, "_getB"));
}

TEST_CASE(rule_a21_compiler_fill_inside_a_contribution_is_compared_as_object_bytes)
{
    TempDir dir;
    // _foo is 0x1D bytes, then the compiler's 90 90 90, then _bar at +0x20: all inside a's .text contribution.
    Bytes foo = hex("55 8B EC");
    foo.resize(0x1C, 0x40);
    foo.push_back(0xC3);
    Scene s;
    Bytes left = foo;
    append(left, hex("90 90 90"));
    s.left.fn("_foo", 0, left).size = 0x1D;
    s.left.fn("_bar", 0x20, hex("B8 01 00 00 00 C3"));
    Bytes right = foo;
    append(right, hex("CC CC CC"));
    s.rfn("_foo", 0, right);
    s.rfn("_bar", 0x20, hex("B8 01 00 00 00 C3"));
    const auto report = s.image_report(dir);
    // The three bytes are object bytes that differ: some range covering 0x40101D..0x40101F must not read as equal.
    bool counted = false;
    for (const auto& e : report["overview"]) {
        const auto rva = e["rva"].get<std::uint64_t>(), size = e["size"].get<std::uint64_t>();
        const auto state = e.value("state", std::string());
        if (rva <= text_rva + 0x1D && text_rva + 0x1D < rva + size) counted = state != "matched" && state != "padding" && state != "fill";
    }
    for (const auto& [k, v] : report["summary"]["overview_bytes"].items())
        if (k.find("fill") != std::string::npos && k.find("diff") != std::string::npos && v.is_number() && v.get<std::int64_t>() >= 3) counted = true;
    need(counted, "90 90 90 inside a's .text against CC CC CC should count as 3 differing fill bytes: " +
         report["summary"]["overview_bytes"].dump() + " " + report["overview"].dump().substr(0, 500));
}

TEST_CASE(rule_a25_a_call_through_a_thunk_against_a_call_through_the_iat_is_a_call_form_difference)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, hex("E8 00 00 00 00 C3"));
    s.left.fn("_ExitProcess@4", 0x100, hex("FF 25 00 00 00 00"));   // the import thunk
    s.left.datum("__imp__ExitProcess@4", Where::Rdata, 0x40, hex("00 00 00 00"));
    s.left.ref(Where::Text, 1, "_ExitProcess@4", 0, true);
    s.left.ref(Where::Text, 0x102, "__imp__ExitProcess@4");
    s.rfn(f_name, 0, hex("FF 15 00 00 00 00 C3"), {{2, "__imp__ExitProcess@4", reloc_dir32}});
    s.undefined("__imp__ExitProcess@4");
    const auto d = s.diff(dir, f_name);
    need(d.parsed(), "no result: " + d.describe());
    need(d.differing() && !d.matched(), "call via thunk against call via IAT should be a code difference: " + d.describe());
    const auto text = lower(d.reasons() + d.j.dump());
    need(text.find("thunk") != std::string::npos || text.find("call form") != std::string::npos,
         "the reason does not say the call form differs (via thunk / via IAT): " + d.reasons().substr(0, 300));
}

TEST_CASE(rule_a26_a_zero_slot_in_an_initializer_table_is_an_empty_slot_not_a_link_or_an_error)
{
    TempDir dir;
    Scene s;
    s.left.fn("?i1@@YAXXZ", 0x100, hex("B8 01 00 00 00 C3"));
    s.left.fn("?i2@@YAXXZ", 0x110, hex("B8 02 00 00 00 C3"));
    s.left.datum("_slots", Where::Data, 0x40, Bytes(12, 0));
    s.left.ref(Where::Data, 0x40, "?i1@@YAXXZ");
    s.left.ref(Where::Data, 0x48, "?i2@@YAXXZ");
    s.rdatum("_slots", Where::Data, 0, Bytes(12, 0), {{0, "?i1@@YAXXZ", reloc_dir32}, {8, "?i2@@YAXXZ", reloc_dir32}});
    const auto d = s.diff(dir, "_slots");
    need(d.matched(), "a table with a zero slot between two links should match with no warning: " + d.describe());
    const auto w = s.write(dir);
    const auto out = run_cli(dir, {"check", w.original.project_dir.string(), "--image", w.original.image_path.string()}).output;
    need(errors_naming(out, "_slots").empty() && lower(out).find("0x20044") == std::string::npos,
         "the zero slot was reported as an error or a link to address 0: " + out.substr(0, 300));
}

TEST_CASE(rule_a28_relocation_entries_and_mapped_absolute_references_must_agree_both_ways)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0, hex("A1 00 00 00 00 C3"));
    left.fn("?h@@YAXXZ", 0x80, hex("A1 00 00 00 00 C3"));
    left.datum("_g", Where::Data, 0x40, hex("01 00 00 00"));
    left.ref(Where::Text, 0x01, "_g");
    left.ref(Where::Text, 0x81, "_g");   // mapped, but the table has no entry for it
    // Bytes at 0x401041 hold an address, with a table entry, and no mapped reference.
    left.put(Where::Text, 0x40, hex("68"));
    left.put(Where::Text, 0x41, le32(image_base + data_rva + 0x40));
    left.put(Where::Text, 0x45, hex("C3"));
    Bytes block;
    put32(block, 0x1000); put32(block, 12); put16(block, 0x3001); put16(block, 0x3041);
    left.extra_sections.push_back({".reloc", 0x30000, 0, block, 0x42000040});
    left.patches.push_back({directory_at(5), le32(0x30000)});
    left.patches.push_back({directory_at(5) + 4, le32(12)});
    const auto o = write_original(dir.path(), left);
    const auto out = lower(check_image(dir, o));
    need(out.find("401041") != std::string::npos || out.find("0x1041") != std::string::npos,
         "the relocation entry at 0x401041 with no mapped reference is not reported: " + out.substr(0, 400));
    need(out.find("401081") != std::string::npos || out.find("0x1081") != std::string::npos || out.find("ref-2") != std::string::npos,
         "the mapped absolute reference at 0x401081 with no relocation entry is not reported: " + out.substr(0, 400));
}

TEST_CASE(rule_a30_an_object_rdata_placed_in_image_text_pairs_with_the_rebuilt_rdata)
{
    TempDir dir;
    // /MERGE:.rdata=.text: b's .rdata sits in image .text.
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn(f_name, 0, hex("B8 01 00 00 00 C3"), "a");
    s.left.datum("_table", Where::Text, 0x80, seq_bytes(1, 16), "b");
    s.rfn(f_name, 0, hex("B8 01 00 00 00 C3"));
    Scene b;
    b.rdatum("_table", Where::Rdata, 0, seq_bytes(1, 16));
    s.other_objects.push_back({"b", b.right});
    const auto w = s.write(dir);
    hand_edit(w.original.project_dir, "contribs", "con-b-0,mod-b,sec-.text,0x1080,0x10,code", "con-b-0,mod-b,sec-.text,0x1080,0x10,rodata");
    const auto check = run_cli(dir, {"check", w.original.project_dir.string(), "--image", w.original.image_path.string()}).output;
    need(errors_naming(check, "con-b-0").empty(), "an object's .rdata inside image .text was reported as an error: " + check.substr(0, 300));
    const auto report = s.image_report_root(dir, w);
    // Matched with its size confirmed: a pairing that loses the size check does not pass.
    need(state_in(report, "_table") == "matched", "b's .rdata in image .text should pair with the rebuilt .rdata and match: " + state_in(report, "_table"));
}

TEST_CASE(rule_a31_a_non_zero_file_byte_under_uninitialized_data_is_named)
{
    TempDir dir;
    // _buf is uninitialized, at .data+0x1E0, inside the file-backed part of the section; its first byte is 55.
    Scene s;
    s.left.datum("_d", Where::Data, 0x10, hex("01 00 00 00"));
    s.left.symbols.push_back({"_buf", Where::Bss, 0x1E0, 0x20, false, "a", false});
    s.left.put(Where::Data, 0x1E0, hex("55"));
    s.rdatum("_d", Where::Data, 0, hex("01 00 00 00"));
    s.rbss("_buf", 0, 0x20);
    const auto d = s.diff(dir, "_buf");
    need(d.parsed() && !d.matched(), "an uninitialized symbol over a non-zero file byte was matched: " + d.describe());
    const auto w = s.write(dir);
    const auto out = lower(run_cli(dir, {"check", w.original.project_dir.string(), "--image", w.original.image_path.string()}).output + d.reasons());
    need(out.find("nonzero") != std::string::npos || out.find("non-zero") != std::string::npos,
         "nothing says 'non-zero file byte under uninitialized data': " + out.substr(0, 300));
}

TEST_CASE(rule_a35_a_contribution_outside_its_section_or_past_the_image_is_a_finding)
{
    TempDir dir;
    std::string failures;
    auto attempt = [&](const std::string& label, const std::string& from, const std::string& to, const std::string& id) {
        Left left;
        left.modules = {"a", "b"};
        left.fn(f_name, 0, hex("55 8B EC 5D C3"));
        left.fn("?g@@YAXXZ", 0x20, hex("C3"), "b");
        left.datum("_d", Where::Data, 0x10, hex("01 02 03 04"));
        left.bss_size = 0x400;   // .data VirtualSize 0x600 against 0x200 raw bytes
        static int n = 0;
        const auto o = write_original(dir.path() / ("a35-" + std::to_string(++n)), left);
        hand_edit(o.project_dir, "contribs", from, to);
        const auto out = check_image(dir, o);
        if (errors_naming(out, id).empty()) failures += label + ": no error names " + id + ": " + out.substr(0, 200) + "\n";
    };
    attempt("crosses .text into .rdata", "con-a-0,mod-a,sec-.text,0x1000,0x5", "con-a-0,mod-a,sec-.text,0x1000,0xF100", "con-a-0");
    attempt("runs past .text's VirtualSize", "con-b-0,mod-b,sec-.text,0x1020,0x1", "con-b-0,mod-b,sec-.text,0x11FC,0x8", "con-b-0");
    attempt("lies in the headers", "con-b-0,mod-b,sec-.text,0x1020,0x1", "con-b-0,mod-b,sec-.text,0x300,0x10", "con-b-0");
    attempt("lies past SizeOfImage", "con-a-2,mod-a,sec-.data,0x20010,0x4", "con-a-2,mod-a,sec-.data,0x30000,0x10", "con-a-2");
    attempt("initialized data with no file bytes", "con-a-2,mod-a,sec-.data,0x20010,0x4", "con-a-2,mod-a,sec-.data,0x20300,0x4", "con-a-2");
    need(failures.empty(), failures);
}
TEST_CASE(rule_a35_uninitialized_data_before_initialized_data_in_one_section_is_a_finding)
{
    TempDir dir;
    Left left;
    left.datum("_late", Where::Data, 0x100, hex("01 02 03 04"));
    left.symbols.push_back({"_early", Where::Bss, 0x80, 0x10, false, "a", false});   // a BSS contribution below initialized data
    const auto o = write_original(dir.path(), left);
    const auto out = check_image(dir, o);
    need(!errors_naming(out, "con-a-3").empty() || !errors_naming(out, "con-a-2").empty(),
         "a .bss contribution at 0x420080 before a .data contribution at 0x420100 is not reported: " + out.substr(0, 300));
}

TEST_CASE(rule_a36_a_symbol_outside_every_contribution_is_a_finding)
{
    TempDir dir;
    Left left;
    left.modules = {"a", "b"};
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    left.fn("?g@@YAXXZ", 0x20, hex("C3"), "b");
    const auto o = write_original(dir.path(), left);
    hand_edit(o.project_dir, "symbols", "con-b-0,0x1020", "con-b-0,0x1100");
    need(!errors_naming(check_image(dir, o), "?g@@YAXXZ").empty(), "the symbol at 0x401100, in no contribution, is not reported");
}
TEST_CASE(rule_a36_a_symbol_whose_size_runs_past_its_contribution_is_a_finding)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3 CC CC CC CC CC CC CC CC CC CC CC"));
    left.fn("?x@@YAXXZ", 0x10, hex("B8 01 00 00 00 C3 CC CC CC CC CC CC CC CC CC CC"));   // con-a-0 is [0x401000,0x401020)
    const auto o = write_original(dir.path(), left);
    hand_edit(o.project_dir, "symbols", "con-a-0,0x1010,external,function,0x10", "con-a-0,0x1010,external,function,0x20");
    const auto out = check_image(dir, o);
    need(!errors_naming(out, "?x@@YAXXZ").empty(), "?x@@YAXXZ at 0x401010 with size 0x20 runs 0x10 past con-a-0 and is not reported: " + out.substr(0, 300));
}

TEST_CASE(rule_a38_a_contribution_that_includes_fill_past_its_object_is_a_finding)
{
    TempDir dir;
    // a's .text is mapped as 0x4C bytes; the rebuilt object's .text is 0x40; the original's extra 12 bytes are 90.
    Bytes body = function_bytes(0x40, 1);
    Bytes left = body;
    append(left, Bytes(12, 0x90));
    Scene s;
    s.left.fn("_main", 0, left).size = 0x40;
    s.left.fn("_next", 0x50, hex("B8 02 00 00 00 C3"), "b");
    s.left.modules = {"a", "b"};
    s.rfn("_main", 0, body);
    const auto w = s.write(dir);
    hand_edit(w.original.project_dir, "contribs", "con-a-0,mod-a,sec-.text,0x1000,0x40", "con-a-0,mod-a,sec-.text,0x1000,0x4c");
    const auto report = s.image_report(dir);
    const auto objects = w.directory / "objects";
    std::filesystem::create_directories(objects);
    std::filesystem::copy_file(w.object, objects / "a.obj");
    const auto align = run_cli(dir, {"align", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--rebuilt-root",
                                     objects.string(), "--preview"}).output;
    const auto check = run_cli(dir, {"check", w.original.project_dir.string(), "--image", w.original.image_path.string()}).output;
    const auto text = lower(report["layout_findings"].dump() + align + check);
    need(text.find("fill") != std::string::npos && (text.find("12") != std::string::npos || text.find("0xc ") != std::string::npos),
         "no finding says the contribution includes 12 bytes of fill: " + text.substr(0, 500));
}

TEST_CASE(rule_a39_an_object_module_claiming_the_import_address_table_is_an_origin_contradiction)
{
    TempDir dir;
    Left left;
    left.fn(f_name, 0, hex("55 8B EC 5D C3"));
    left.datum("_slots", Where::Rdata, 0x100, Bytes(0x10, 0));   // module a claims [0x410100,0x410110)
    left.patches.push_back({directory_at(12), le32(rdata_rva + 0x100)});
    left.patches.push_back({directory_at(12) + 4, le32(0x10)});
    const auto o = write_original(dir.path(), left);
    const auto out = check_image(dir, o);
    need(!errors_naming(out, "con-a-1").empty() || lower(out).find("origin") != std::string::npos,
         "an object module claiming the IAT (directory 12) is not reported as an origin contradiction: " + out.substr(0, 300));
}
TEST_CASE(rule_a39_a_linker_made_module_is_not_waiting_for_a_rebuilt_object)
{
    TempDir dir;
    Scene s;
    s.left.modules = {"a", "lnk"};
    s.left.fn(f_name, 0, hex("B8 01 00 00 00 C3"), "a");
    s.left.datum("_made", Where::Rdata, 0x40, seq_bytes(1, 16), "lnk");
    s.rfn(f_name, 0, hex("B8 01 00 00 00 C3"));
    const auto w = s.write(dir);
    for (const auto& e : std::filesystem::directory_iterator(w.original.project_dir / "modules"))
        if (read_all(e.path()).find("'mod-lnk'") != std::string::npos) {
            std::ofstream out(e.path(), std::ios::binary | std::ios::app);
            out << "origin = 'linker'\n";
        }
    const auto objects = w.directory / "objects";
    std::filesystem::create_directories(objects);
    std::filesystem::copy_file(w.object, objects / "a.obj");
    const auto run = run_cli(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--mode", "image",
                                   "--rebuilt-root", objects.string(), "--format", "json"});
    json report;
    try { report = parse_json_output(run.output); } catch (const std::exception&) {}
    need(!report.is_null(), "no result: " + run.output.substr(0, 300));
    const auto* made = symbol_row(report, "_made");
    const auto text = lower(made ? made->dump() : std::string());
    need(text.find("no rebuilt object") == std::string::npos,
         "a linker-made module was reported as waiting for a rebuilt object: " + text.substr(0, 300));
    need(!made || !is_matched(made->value("state", std::string())), "linker-made bytes with nothing to compare were called matched");
}

TEST_CASE(rule_a40_a_contribution_start_off_its_object_alignment_is_a_finding)
{
    TempDir dir;
    // The rebuilt .text has flags 0x60500020 (16-byte alignment); the mapping puts a's .text at 0x401043.
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn("?z@@YAXXZ", 0, hex("B8 02 00 00 00 C3"), "b");
    s.left.fn(f_name, 0x43, hex("B8 01 00 00 00 C3"), "a");
    s.rfn(f_name, 0, hex("B8 01 00 00 00 C3"));
    const auto w = s.write(dir);
    const auto objects = w.directory / "objects";
    std::filesystem::create_directories(objects);
    std::filesystem::copy_file(w.object, objects / "a.obj");
    const auto report = s.image_report(dir);
    const auto align = run_cli(dir, {"align", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--rebuilt-root",
                                     objects.string(), "--preview"}).output;
    const auto text = lower(report["layout_findings"].dump() + align);
    need(text.find("1043") != std::string::npos || text.find("align") != std::string::npos,
         "a start at 0x401043 for a 16-aligned object section is not reported: " + text.substr(0, 400));
}
TEST_CASE(rule_a40_a_rebuilt_object_section_larger_than_its_contribution_is_a_finding_on_the_rebuild)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, function_bytes(0x64, 1));
    s.left.fn("?n@@YAXXZ", 0x70, hex("B8 02 00 00 00 C3"), "b");
    s.left.modules = {"a", "b"};
    Bytes right = function_bytes(0x64, 1);
    append(right, hex("90 90 90 90"));   // the rebuilt .text is 0x68
    s.rfn(f_name, 0, right);
    const auto report = s.image_report(dir);
    const auto text = lower(report.at("layout_findings").dump() + report.value("diagnostics", json::array()).dump());
    need(text.find("4 bytes") != std::string::npos || text.find("0x68") != std::string::npos || text.find("larger") != std::string::npos,
         "a rebuilt contribution 4 bytes larger than the mapped 0x64 is not reported: " + text.substr(0, 400));
}

TEST_CASE(rule_a41_a_field_that_decodes_to_another_target_or_runs_past_its_contribution_is_a_finding)
{
    TempDir dir;
    std::string failures;
    {
        Left left;
        left.fn(f_name, 0, hex("A1 00 00 00 00 C3"));
        left.datum("_g_value", Where::Data, 0x34, hex("01 00 00 00"));
        left.datum("_g_other", Where::Data, 0x40, hex("02 00 00 00"));
        left.ref(Where::Text, 1, "_g_other", 0, false, "_g_value");   // the field holds _g_value, the mapping says _g_other
        const auto o = write_original(dir.path() / "target", left);
        const auto out = check_image(dir, o);
        if (errors_naming(out, "ref-1").empty()) failures += "a field holding 0x420034 with stated target 0x420040: " + out.substr(0, 200) + "\n";
    }
    {
        Left left;
        left.fn(f_name, 0, hex("A1 00 00 00 00 C3"));
        left.datum("_g_value", Where::Data, 0x34, hex("01 00 00 00"));
        left.ref(Where::Text, 1, "_g_value");
        const auto o = write_original(dir.path() / "crosses", left);
        hand_edit(o.project_dir, "relocs", "ref-1,con-a-0,0x1001", "ref-1,con-a-0,0x1003");   // [0x401003,0x401007) crosses the end 0x401006
        const auto out = check_image(dir, o);
        if (errors_naming(out, "ref-1").empty()) failures += "a field crossing its contribution's end: " + out.substr(0, 200) + "\n";
    }
    {
        Left left;
        left.fn(f_name, 0, hex("C7 05 00 00 00 00 00 00 00 00 C3"));
        left.datum("_g_value", Where::Data, 0x34, hex("01 00 00 00"));
        left.ref(Where::Text, 2, "_g_value");
        left.ref(Where::Text, 6, "_g_value");
        const auto o = write_original(dir.path() / "overlap", left);
        hand_edit(o.project_dir, "relocs", "ref-2,con-a-0,0x1006", "ref-2,con-a-0,0x1004");   // overlaps ref-1 by 2 bytes
        const auto out = check_image(dir, o);
        if (errors_naming(out, "ref-1").empty() && errors_naming(out, "ref-2").empty())
            failures += "two fields overlapping by 2 bytes: " + out.substr(0, 200) + "\n";
    }
    need(failures.empty(), "these field errors were not reported:\n" + failures);
}

TEST_CASE(rule_a48_a_sized_neighbour_inside_an_extent_is_a_finding_naming_both)
{
    TempDir dir;
    Scene s;
    s.left.datum("_t", Where::Data, 0x40, seq_bytes(1, 16));
    s.left.datum("_u", Where::Data, 0x48, seq_bytes(9, 4));
    s.rdatum("_t", Where::Data, 0, seq_bytes(1, 16));
    s.rdatum("_u", Where::Data, 0x10, seq_bytes(9, 4));
    const auto w = s.write(dir);
    const auto report = s.image_report(dir);
    const auto out = run_cli(dir, {"check", w.original.project_dir.string(), "--image", w.original.image_path.string()}).output;
    const auto text = report["layout_findings"].dump() + out;
    need(text.find("_t") != std::string::npos && text.find("_u") != std::string::npos,
         "_u starts 8 bytes into _t and no finding names both: " + text.substr(0, 400));
}
TEST_CASE(rule_a48_a_size_less_label_inside_a_function_neither_bounds_nor_overlaps_it)
{
    TempDir dir;
    Bytes body = function_bytes(0x40, 1);
    Scene s;
    s.left.fn("_foo2", 0x100, body);
    s.left.symbols.push_back({"$L1234", Where::Text, 0x105, std::nullopt, false, "a", true});
    s.rfn("_foo2", 0, body);
    const auto d = s.diff(dir, "_foo2");
    need(d.matched(), "a size-less $L label inside _foo2 changed its comparison: " + d.describe());
    need(d.j.value("target_bytes", -1) == 0x40, "_foo2 should keep its 0x40 bytes: " + d.j["target_bytes"].dump());
    const auto w = s.write(dir);
    const auto out = run_cli(dir, {"check", w.original.project_dir.string(), "--image", w.original.image_path.string()}).output;
    need(lower(out).find("overlap") == std::string::npos && errors_naming(out, "$L1234").empty(), "the label was reported as a finding: " + out.substr(0, 300));
}

TEST_CASE(rule_a49_a_symbol_running_past_its_section_end_is_a_finding)
{
    TempDir dir;
    Left left;
    Bytes code(0x1FA, 0x90);
    code.back() = 0xC3;
    left.fn("_body", 0, code);
    left.fn("_last", 0x1FA, hex("FF 25 00 00 00 00"));   // ends exactly at .text's end, 0x401200
    const auto o = write_original(dir.path(), left);
    need(errors_naming(check_image(dir, o), "_last").empty(), "a symbol that ends exactly at the section end was reported");
    hand_edit(o.project_dir, "symbols", "con-a-0,0x11fa,external,function,0x6", "con-a-0,0x11fa,external,function,0x8");
    const auto out = check_image(dir, o);
    need(!errors_naming(out, "_last").empty(), "_last with size 8 runs 2 bytes past the section end and is not reported: " + out.substr(0, 300));
}

// ---------------------------------------------------------------------------------------------- A54, A56, A65: what the report shows

TEST_CASE(rule_a54_a_warning_that_needs_action_comes_first_and_survives_a_mask)
{
    TempDir dir;
    // Many matched symbols, and one neighbour inside another's extent; a mask over the overlapped bytes.
    Scene s;
    for (int i = 0; i < 40; ++i) {
        s.left.datum("_v" + std::to_string(i), Where::Data, 0x100 + 4 * std::uint32_t(i), le32(std::uint32_t(i + 1)));
        s.rdatum("_v" + std::to_string(i), Where::Data, 4 * std::uint32_t(i), le32(std::uint32_t(i + 1)));
    }
    s.left.datum("_t", Where::Data, 0x40, seq_bytes(1, 16));
    s.left.datum("_u", Where::Data, 0x48, seq_bytes(9, 4));
    s.rdatum("_t", Where::Data, 0xA0, seq_bytes(1, 16));
    s.rdatum("_u", Where::Data, 0xB0, seq_bytes(9, 4));
    s.left.masks.push_back({"_t", 8, 8});
    const auto w = s.write(dir);
    const auto text = run_cli(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--mode", "image",
                                    "--rebuilt-object", w.object.string()}).output;
    const auto warning = text.find("_u"), first_row = text.find("_v0");
    need(warning != std::string::npos, "with a mask over the shared bytes there is no warning naming _u, which starts inside _t: " + text.substr(0, 400));
    need(first_row == std::string::npos || warning < first_row, "the warning that needs action is not listed before the symbol rows: " + text.substr(0, 400));
}

TEST_CASE(rule_a56_a_code_difference_shows_the_offset_and_both_instruction_forms)
{
    TempDir dir;
    Scene s;
    s.left.fn("_foo", 0, hex("55 8B EC 90 90 8B 45 08 5D C3"));
    s.rfn("_foo", 0, hex("55 8B EC 90 90 8B 4D 08 5D C3"));
    const auto d = s.diff(dir, "_foo");
    need(d.parsed() && d.flagged().size() == 1, "one flagged row expected: " + d.describe());
    const auto row = d.flagged().front();
    need(row.value("target_offset", -1) == 5 && row.value("base_offset", -1) == 5, "the row should be at +5 on both sides: " + row.dump().substr(0, 300));
    const auto t = lower(side(row, "target")), b = lower(side(row, "base"));
    need(t.find("eax") != std::string::npos && b.find("ecx") != std::string::npos,
         "both instruction forms should be shown, mov eax,[ebp+8] and mov ecx,[ebp+8]: " + t + " | " + b);
    // The place: the instruction's VA, or the function's VA beside the row offset.
    std::string scalars;
    bool placed = false;
    for (const auto& [k, v] : d.j.items()) {
        if (v.is_structured()) continue;
        scalars += k + "=" + v.dump() + " ";
        for (const std::uint64_t at : {0x401005ull, 0x1005ull, 0x401000ull, 0x1000ull})
            placed = placed || (v.is_number_unsigned() && v.get<std::uint64_t>() == at) ||
                     (v.is_string() && lower(v.get<std::string>()).find(lower(hex32(at)).substr(2)) != std::string::npos);
    }
    for (const auto& [k, v] : row.items())
        if (v.is_string() && lower(v.get<std::string>()).find("401005") != std::string::npos) placed = true;
    need(placed, "the result does not say where the function is, so the row offset +5 has no VA: " + scalars.substr(0, 500));
}
TEST_CASE(rule_a56_a_data_difference_shows_the_symbol_offset_and_both_byte_runs)
{
    TempDir dir;
    Scene s;
    s.left.datum("_g_speed", Where::Data, 0x38, hex("00 00 80 3F"));
    s.rdatum("_g_speed", Where::Data, 0, hex("00 00 00 40"));
    const auto d = s.diff(dir, "_g_speed");
    need(d.parsed() && d.differing(), "_g_speed should differ: " + d.describe());
    const auto text = lower(d.j.dump());
    auto has_run = [&](const char* spaced, const char* tight) { return text.find(spaced) != std::string::npos || text.find(tight) != std::string::npos; };
    need(has_run("00 00 80 3f", "0000803f") && has_run("00 00 00 40", "00000040"), "both byte runs are not shown: " + d.describe());
}

TEST_CASE(rule_a65_the_same_bytes_read_only_on_one_side_and_writable_on_the_other_is_a_placement_difference)
{
    TempDir dir;
    Scene s;
    s.left.datum("_g_table", Where::Rdata, 0x100, seq_bytes(1, 16));
    s.rdatum("_g_table", Where::Data, 0, seq_bytes(1, 16));
    const auto d = s.diff(dir, "_g_table");
    need(d.parsed() && !d.matched(), "read-only against writable with equal bytes was matched: " + d.describe());
    const auto report = s.image_report(dir);
    const auto text = lower(d.reasons());
    need(text.find("placement") != std::string::npos || text.find("storage") != std::string::npos ||
             (text.find("read-only") != std::string::npos && text.find("writable") != std::string::npos),
         "the difference is not named as placement, read-only on the left and writable on the right: " + d.reasons().substr(0, 300));
    need(!is_matched(state_in(report, "_g_table")), "in the image report the misplaced _g_table reads as matching: " + state_in(report, "_g_table"));
}

int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }
