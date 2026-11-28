// Model B (docs/model/comparison.md) as tests. Each case is named for its rule.
// Words: the model's `matched` is SymbolDiff::matched(), `differing` is SymbolDiff::differing(); see spec_scene.hpp.
#include "spec_scene.hpp"

#include <cmath>

using namespace diffzilla::spec;
using diffzilla::test::TempDir;

namespace {

const char* f_name = "?f@@YAHH@Z";
const char* g_name = "?g@@YAHH@Z";
const char* h_name = "?h@@YAHH@Z";
const char* f_hex = "55 8B EC 8B 45 08 50 E8 00 00 00 00 83 C4 04 A3 00 00 00 00 5D C3";
const Bytes f_code = hex(f_hex);

// Fixture F of the model: f calls g (REL32 at +8) and stores to _total (DIR32 at +0x10).
Scene fixture_f()
{
    Scene s;
    s.left.fn(f_name, 0, f_code);
    s.left.fn(g_name, 0x100, hex("C3"));
    s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
    s.left.ref(Where::Text, 8, g_name, 0, true);
    s.left.ref(Where::Text, 0x10, "_total");
    s.rfn(f_name, 0, f_code, {{8, g_name, reloc_rel32}, {0x10, "_total", reloc_dir32}});
    return s;
}

// A function with no fields on either side.
Scene plain(const char* left_code, const char* right_code)
{
    Scene s;
    s.left.fn(f_name, 0, hex(left_code));
    s.rfn(f_name, 0, hex(right_code));
    return s;
}

void expect_differs(const SymbolDiff& d, const std::string& what)
{
    need(d.parsed(), what + ": no result: " + d.describe());
    need(!d.matched(), what + ": reported as matched. " + d.describe());
    need(d.differing(), what + ": expected differing. " + d.describe());
}
void expect_same(const SymbolDiff& d, const std::string& what)
{
    need(d.parsed(), what + ": no result: " + d.describe());
    need(d.matched(), what + ": expected matched. " + d.describe());
}

// A tuple that two reports of the same symbol must share when nothing about the symbol changed.
std::string signature(const SymbolDiff& d)
{
    std::string s = std::to_string(d.percent()) + "|" + (d.complete() ? "c" : "i") + "|" + std::to_string(d.rows()) +
                    "|" + std::to_string(d.flagged().size()) + "|" + (d.matched() ? "m" : "d");
    if (d.j.contains("rows"))
        for (const auto& r : d.j["rows"]) s += "|" + std::to_string(r.value("change", -1));
    return s;
}

const json* find_symbol(const json& report, const std::string& name)
{
    for (const auto& x : report["symbols"]) if (x.value("name", std::string()) == name) return &x;
    return nullptr;
}
std::string state_of(const json& report, const std::string& name)
{
    const auto* x = find_symbol(report, name);
    return x ? x->value("state", std::string("?")) : std::string("absent");
}
double percent_of(const json& report, const std::string& name)
{
    const auto* x = find_symbol(report, name);
    return x && (*x)["strict_percent"].is_number() ? (*x)["strict_percent"].get<double>() : -1.0;
}

}  // namespace

// ===================================================================================== Part 6, metamorphic rules

namespace {
// f pushes the address of a numbered constant and stores to a named variable.
Scene named_and_numbered(const std::string& right_total, const std::string& right_number, const std::string& left_total = "_total")
{
    Scene s;
    const char* code = "68 00 00 00 00 A3 00 00 00 00 C3";
    s.left.fn(f_name, 0, hex(code));
    s.left.datum("$T1234", Where::Rdata, 0x40, hex("01 00 00 00 02 00 00 00"));
    s.left.datum(left_total, Where::Data, 0x30, hex("00 00 00 00"));
    s.left.ref(Where::Text, 1, "$T1234");
    s.left.ref(Where::Text, 6, left_total);
    s.rfn(f_name, 0, hex(code), {{1, right_number, reloc_dir32}, {6, right_total, reloc_dir32}});
    s.rdatum(right_number, Where::Rdata, 0, hex("01 00 00 00 02 00 00 00"), {}, true);
    return s;
}
}  // namespace

TEST_CASE(rule_b64_renaming_a_named_symbol_on_both_sides_changes_nothing)
{
    TempDir dir;
    const auto before = named_and_numbered("_total", "$T999").diff(dir, f_name);
    const auto after = named_and_numbered("_sum", "$T999", "_sum").diff(dir, f_name);
    expect_same(before, "before the rename");
    need(signature(before) == signature(after), "renaming _total to _sum everywhere changed the result: " +
                                                    before.describe() + " against " + after.describe());
}

TEST_CASE(rule_b64_renumbering_a_numbered_symbol_on_the_right_changes_nothing)
{
    TempDir dir;
    const auto before = named_and_numbered("_total", "$T999").diff(dir, f_name);
    const auto after = named_and_numbered("_total", "$T5").diff(dir, f_name);
    expect_same(before, "before the renumbering");
    need(signature(before) == signature(after),
         "renumbering $T999 to $T5 changed the result: " + before.describe() + " against " + after.describe());
}

TEST_CASE(rule_b64_negative_control_renaming_a_named_symbol_on_the_right_only_makes_it_differ)
{
    TempDir dir;
    const auto d = named_and_numbered("_sum", "$T999").diff(dir, f_name);
    expect_differs(d, "_total renamed to _sum on the right only");
}

TEST_CASE(rule_b66_reordering_unrelated_functions_does_not_change_their_scores)
{
    TempDir dir;
    auto make = [](bool swapped) {
        Scene s;
        s.left.fn(f_name, 0, f_code);
        s.left.fn(g_name, 0x100, hex("C3"));
        s.left.fn("?h@@YAXXZ", 0x200, hex("33 C0 C3"));
        s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
        s.left.ref(Where::Text, 8, g_name, 0, true);
        s.left.ref(Where::Text, 0x10, "_total");
        const std::uint32_t f_at = swapped ? 0x40 : 0, h_at = swapped ? 0 : 0x40;
        s.rfn(f_name, f_at, f_code, {{8, g_name, reloc_rel32}, {0x10, "_total", reloc_dir32}});
        s.rfn(g_name, 0x80, hex("C3"));
        s.rfn("?h@@YAXXZ", h_at, hex("33 C0 C3"));
        return s;
    };
    const auto before = make(false), after = make(true);
    const auto a = before.diff(dir, f_name), b = after.diff(dir, f_name);
    expect_same(a, "f before the reorder");
    need(signature(a) == signature(b), "f's result changed when h moved ahead of it: " + a.describe() + " against " + b.describe());
    const auto ra = before.image_report(dir), rb = after.image_report(dir);
    need(state_of(ra, f_name) == state_of(rb, f_name), "f's state in the report changed: " + state_of(ra, f_name) + " against " + state_of(rb, f_name));
    need(percent_of(ra, f_name) == percent_of(rb, f_name), "f's percent in the report changed with the order");
    need(state_of(ra, "?h@@YAXXZ") == state_of(rb, "?h@@YAXXZ"), "h's state changed with the order");
}

TEST_CASE(rule_b67_a_byte_flipped_in_another_named_function_changes_only_that_function)
{
    TempDir dir;
    auto make = [](const char* g_right) {
        Scene s;
        s.left.fn(f_name, 0, f_code);
        s.left.fn(g_name, 0x100, hex("33 C0 C3"));
        s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
        s.left.ref(Where::Text, 8, g_name, 0, true);
        s.left.ref(Where::Text, 0x10, "_total");
        s.rfn(f_name, 0, f_code, {{8, g_name, reloc_rel32}, {0x10, "_total", reloc_dir32}});
        s.rfn(g_name, 0x80, hex(g_right));
        return s;
    };
    const auto same = make("33 C0 C3"), flipped = make("33 C1 C3");
    const auto f1 = same.diff(dir, f_name), f2 = flipped.diff(dir, f_name);
    expect_same(f1, "f with g unchanged");
    need(signature(f1) == signature(f2), "f changed when a byte inside g flipped: " + f2.describe());
    expect_same(same.diff(dir, g_name), "g with its body unchanged");
    expect_differs(flipped.diff(dir, g_name), "g with a flipped byte");
}

TEST_CASE(rule_b67_a_byte_flipped_in_a_numbered_constant_changes_the_constant_and_its_readers_only)
{
    TempDir dir;
    auto make = [](const char* constant) {
        Scene s;
        s.left.fn(f_name, 0, hex("68 00 00 00 00 C3"));       // reads the constant
        s.left.fn("?k@@YAXXZ", 0x40, hex("33 C0 C3"));          // reads nothing
        s.left.datum("$T1234", Where::Rdata, 0x40, hex("01 00 00 00 02 00 00 00"));
        s.left.ref(Where::Text, 1, "$T1234");
        s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "$T999", reloc_dir32}});
        s.rfn("?k@@YAXXZ", 0x40, hex("33 C0 C3"));
        s.rdatum("$T999", Where::Rdata, 0, hex(constant), {}, true);
        return s;
    };
    const auto same = make("01 00 00 00 02 00 00 00"), flipped = make("01 00 00 00 03 00 00 00");
    expect_same(same.diff(dir, f_name), "the reader with the constant unchanged");
    expect_differs(flipped.diff(dir, f_name), "the reader of the flipped constant");
    const auto k1 = same.diff(dir, "?k@@YAXXZ"), k2 = flipped.diff(dir, "?k@@YAXXZ");
    expect_same(k1, "k, which reads nothing");
    need(signature(k1) == signature(k2), "a function that does not read the constant changed: " + k2.describe());
}

TEST_CASE(rule_b69_inserting_a_nop_changes_one_row_plus_shifts)
{
    TempDir dir;
    const Bytes with_nop = hex("55 8B EC 8B 45 08 50 E8 00 00 00 00 90 83 C4 04 A3 00 00 00 00 5D C3");
    auto make = [&](bool nop) {
        Scene s;
        s.left.fn(f_name, 0, f_code);
        s.left.fn(g_name, 0x100, hex("C3"));
        s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
        s.left.ref(Where::Text, 8, g_name, 0, true);
        s.left.ref(Where::Text, 0x10, "_total");
        if (nop) s.rfn(f_name, 0, with_nop, {{8, g_name, reloc_rel32}, {0x11, "_total", reloc_dir32}});
        else s.rfn(f_name, 0, f_code, {{8, g_name, reloc_rel32}, {0x10, "_total", reloc_dir32}});
        s.rfn(g_name, 0x100, hex("C3"));
        return s;
    };
    const auto base = make(false), nopped = make(true);
    const auto d = nopped.diff(dir, f_name);
    need(d.parsed(), "no result: " + d.describe());
    need(d.rows() == 10, "expected 10 rows, got " + d.describe());
    need(d.flagged().size() == 1, "expected exactly one flagged row, got " + d.describe());
    need(d.right_only() == 1, "the flagged row should be right-only: " + d.describe());
    const auto flagged = d.flagged().front();
    need(flagged["base_offset"].is_number() && flagged["base_offset"].get<int>() == 0x0C,
         "the inserted nop should sit at right offset 0C: " + d.describe());
    // Rows after the insertion: the right offset is the left offset plus one.
    bool shifted = true;
    for (const auto& r : d.j["rows"])
        if (r.value("change", 0) == 0 && r["target_offset"].get<int>() >= 0x0C && r["base_offset"].get<int>() != r["target_offset"].get<int>() + 1)
            shifted = false;
    need(shifted, "right offsets after the insertion should be one higher than the left offsets");
    need(d.differing(), "f should be differing: " + d.describe());
    // In the report only f changes.
    const auto before = base.image_report(dir), after = nopped.image_report(dir);
    need(state_of(before, f_name) != "differing" && state_of(after, f_name) == "differing",
         "f should turn differing: " + state_of(before, f_name) + " then " + state_of(after, f_name));
    need(state_of(before, g_name) == state_of(after, g_name), "g's row changed when a nop went into f");
    expect_same(base.diff(dir, f_name), "f with the nop removed");
}

// ===================================================================================== Part 1, code comparison

namespace {
std::uint32_t data_va(std::uint32_t offset) { return image_base + data_rva + offset; }

// Left f = code with fields at the given offsets pointing at targets; right f = rcode with relocations.
struct Fields {
    std::vector<std::tuple<std::uint32_t, std::string, std::int64_t>> left;   // offset, target, addend (DIR32)
    std::vector<CoffReloc> right;
};
Scene with_fields(const char* left_code, const char* right_code, const Fields& fields)
{
    Scene s;
    s.left.fn(f_name, 0, hex(left_code));
    s.left.datum("_g", Where::Data, 0x30, hex("00 00 00 00"));
    s.left.datum("_h", Where::Data, 0x34, hex("00 00 00 00"));
    s.left.datum("_total", Where::Data, 0x38, hex("00 00 00 00 00 00 00 00"));
    for (const auto& [offset, target, addend] : fields.left) s.left.ref(Where::Text, offset, target, addend);
    s.rfn(f_name, 0, hex(right_code), fields.right);
    return s;
}
}  // namespace

TEST_CASE(rule_b1_fixture_f_with_left_fields_and_right_zeros_is_matched)
{
    TempDir dir;
    const auto d = fixture_f().diff(dir, f_name);
    expect_same(d, "F");
    need(d.rows() == 9 && d.flagged().empty(), "F should have 9 unflagged rows: " + d.describe());
    need(d.percent() == 100.0, "F should score 100: " + d.describe());
}

TEST_CASE(rule_b1_different_code_length_is_not_equal)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, f_code);
    s.left.fn(g_name, 0x100, hex("C3"));
    s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
    s.left.ref(Where::Text, 8, g_name, 0, true);
    s.left.ref(Where::Text, 0x10, "_total");
    // One more instruction (inc eax) before the pop.
    s.rfn(f_name, 0, hex("55 8B EC 8B 45 08 50 E8 00 00 00 00 83 C4 04 A3 00 00 00 00 40 5D C3"),
          {{8, g_name, reloc_rel32}, {0x10, "_total", reloc_dir32}});
    expect_differs(s.diff(dir, f_name), "F with one more instruction");
}

TEST_CASE(rule_b1_a_byte_outside_a_field_is_not_equal)
{
    TempDir dir;
    auto s = fixture_f();
    s.right.sections[0].data[0x14] = 0x5B;   // pop ebp -> pop ebx
    expect_differs(s.diff(dir, f_name), "F with pop ebx for pop ebp");
}

TEST_CASE(rule_b1_a_field_of_another_kind_is_not_equal)
{
    TempDir dir;
    auto s = fixture_f();
    s.right.sections[0].relocs[1].type = reloc_rel32;   // the store field becomes a relative one
    expect_differs(s.diff(dir, f_name), "F with REL32 where the original has an absolute address");
}

TEST_CASE(rule_b1_a_field_with_another_target_is_not_equal)
{
    TempDir dir;
    auto s = fixture_f();
    s.right.sections[0].relocs[1].symbol = "_other";
    expect_differs(s.diff(dir, f_name), "F storing to _other");
}

TEST_CASE(rule_b2_a_reference_that_disagrees_with_the_bytes_is_not_matched)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, f_code);
    s.left.fn(g_name, 0x100, hex("C3"));
    s.left.fn(h_name, 0x200, hex("C3"));
    s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
    s.left.ref(Where::Text, 8, h_name, 0, true, g_name);   // the mapping says h, the bytes reach g
    s.left.ref(Where::Text, 0x10, "_total");
    s.rfn(f_name, 0, f_code, {{8, h_name, reloc_rel32}, {0x10, "_total", reloc_dir32}});
    const auto d = s.diff(dir, f_name);
    need(d.parsed(), "no result: " + d.describe());
    need(!d.matched(), "the mapping and the bytes disagree, yet f is matched: " + d.describe());
}

TEST_CASE(rule_b2_the_warning_names_the_field_and_both_addresses)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, f_code);
    s.left.fn(g_name, 0x100, hex("C3"));
    s.left.fn(h_name, 0x200, hex("C3"));
    s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
    s.left.ref(Where::Text, 8, h_name, 0, true, g_name);
    s.left.ref(Where::Text, 0x10, "_total");
    s.rfn(f_name, 0, f_code, {{8, h_name, reloc_rel32}, {0x10, "_total", reloc_dir32}});
    const auto d = s.diff(dir, f_name);
    need(d.parsed(), "no result");
    std::string text = d.j.dump();
    for (auto& c : text) c = char(std::tolower(static_cast<unsigned char>(c)));
    for (const char* address : {"401008", "401100", "401200"})
        need(text.find(address) != std::string::npos, std::string("the warning should name 0x") + address + ": " + d.reasons());
}

TEST_CASE(rule_b5_two_swapped_instructions_are_a_difference)
{
    TempDir dir;
    const auto d = plain("8B 45 08 8B 4D 0C C3", "8B 4D 0C 8B 45 08 C3").diff(dir, f_name);
    expect_differs(d, "mov eax / mov ecx swapped");
    need(d.percent() < 100.0, "the percent should be below 100: " + d.describe());
}

TEST_CASE(rule_b7_xor_eax_eax_in_two_encodings_differs)
{
    TempDir dir;
    expect_differs(plain("33 C0 C3", "31 C0 C3").diff(dir, f_name), "33 C0 against 31 C0");
}
TEST_CASE(rule_b7_mov_eax_ebx_in_two_encodings_differs)
{
    TempDir dir;
    expect_differs(plain("8B C3 C3", "89 D8 C3").diff(dir, f_name), "8B C3 against 89 D8");
}
TEST_CASE(rule_b7_add_eax_1_in_two_encodings_differs)
{
    TempDir dir;
    expect_differs(plain("83 C0 01 C3", "05 01 00 00 00 C3").diff(dir, f_name), "83 C0 01 against 05 01 00 00 00");
}
TEST_CASE(rule_b7_mov_eax_global_in_two_encodings_differs)
{
    TempDir dir;
    Fields same{{{1, "_g", 0}}, {{1, "_g", reloc_dir32}}};
    expect_same(with_fields("A1 00 00 00 00 C3", "A1 00 00 00 00 C3", same).diff(dir, f_name), "control: the same encoding");
    Fields other{{{1, "_g", 0}}, {{2, "_g", reloc_dir32}}};
    expect_differs(with_fields("A1 00 00 00 00 C3", "8B 05 00 00 00 00 C3", other).diff(dir, f_name),
                   "A1 <_g> against 8B 05 <_g>");
}
TEST_CASE(rule_b7_undecodable_bytes_that_differ_differ)
{
    TempDir dir;
    // The model's `0F 04` is left out: a scanner on this machine withholds a fresh image holding it.
    // What follows undecodable bytes can't be proved, so the symbol also says it isn't complete.
    const auto d = plain("0F 0A C3", "0F 0C C3").diff(dir, f_name);
    need(d.parsed() && !d.matched() && d.percent() < 100 && !d.flagged().empty(), "0F 0A against 0F 0C: " + d.describe());
    need(d.raw.find("Bytes that do not decode as an instruction") != std::string::npos,
         "0F 0A against 0F 0C is incomplete without saying why: " + d.describe());
}

TEST_CASE(rule_b8_an_original_number_against_a_rebuilt_pointer_is_differing)
{
    TempDir dir;
    // The original stores 0; the rebuilt stores the address of $SG1 and its placeholder is also zero.
    Scene s;
    s.left.fn(f_name, 0, hex("C7 45 FC 00 00 00 00 C3"));
    s.rfn(f_name, 0, hex("C7 45 FC 00 00 00 00 C3"), {{3, "$SG1", reloc_dir32}});
    s.rdatum("$SG1", Where::Rdata, 0, text_bytes("abc"), {}, true);
    expect_differs(s.diff(dir, f_name), "mov dword ptr [ebp-4],0 against mov ... OFFSET $SG1");
}
TEST_CASE(rule_b8_an_original_reference_against_a_rebuilt_fixed_number_is_differing)
{
    TempDir dir;
    Bytes code = hex("68");
    put32(code, data_va(0x30));
    code.push_back(0xC3);
    Scene s;
    s.left.fn(f_name, 0, code);
    s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
    s.left.ref(Where::Text, 1, "_total");
    s.rfn(f_name, 0, code);
    expect_differs(s.diff(dir, f_name), "push <_total> against push 0x420030 with no relocation");
}
TEST_CASE(rule_b8_a_number_equal_to_a_mapped_address_against_a_rebuilt_relocation_is_differing)
{
    TempDir dir;
    Bytes code = hex("68");
    put32(code, data_va(0x30));
    code.push_back(0xC3);
    Scene s;
    s.left.fn(f_name, 0, code);
    s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
    s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "_total", reloc_dir32}});
    expect_differs(s.diff(dir, f_name), "push 0x420030 (no reference) against push <_total>");
}
TEST_CASE(rule_b8_the_arithmetic_compatible_case_says_review_is_required)
{
    TempDir dir;
    Bytes code = hex("68");
    put32(code, data_va(0x30));
    code.push_back(0xC3);
    Scene s;
    s.left.fn(f_name, 0, code);
    s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
    s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "_total", reloc_dir32}});
    const auto d = s.diff(dir, f_name);
    need(d.parsed(), "no result");
    std::string text = d.j.dump();
    for (auto& c : text) c = char(std::tolower(static_cast<unsigned char>(c)));
    need(text.find("arithmetic-compatible mapping reference differs; review required") != std::string::npos,
         "the reason should read 'arithmetic-compatible mapping reference differs; review required': " + d.reasons());
}

TEST_CASE(rule_b9_two_fields_in_one_instruction_both_match)
{
    TempDir dir;
    Fields f{{{2, "_g", 0}, {6, "_h", 0}}, {{2, "_g", reloc_dir32}, {6, "_h", reloc_dir32}}};
    expect_same(with_fields("C7 05 00 00 00 00 00 00 00 00 C3", "C7 05 00 00 00 00 00 00 00 00 C3", f).diff(dir, f_name),
                "mov [_g],OFFSET _h against the same");
}
TEST_CASE(rule_b9_a_wrong_second_field_differs)
{
    TempDir dir;
    Fields f{{{2, "_g", 0}, {6, "_h", 0}}, {{2, "_g", reloc_dir32}, {6, "_other", reloc_dir32}}};
    expect_differs(with_fields("C7 05 00 00 00 00 00 00 00 00 C3", "C7 05 00 00 00 00 00 00 00 00 C3", f).diff(dir, f_name),
                   "second field points at _other");
}
TEST_CASE(rule_b9_a_wrong_first_field_differs)
{
    TempDir dir;
    Fields f{{{2, "_g", 0}, {6, "_h", 0}}, {{2, "_other", reloc_dir32}, {6, "_h", reloc_dir32}}};
    expect_differs(with_fields("C7 05 00 00 00 00 00 00 00 00 C3", "C7 05 00 00 00 00 00 00 00 00 C3", f).diff(dir, f_name),
                   "first field points at _other");
}
TEST_CASE(rule_b9_a_missing_second_relocation_differs)
{
    TempDir dir;
    Fields f{{{2, "_g", 0}, {6, "_h", 0}}, {{2, "_g", reloc_dir32}}};
    expect_differs(with_fields("C7 05 00 00 00 00 00 00 00 00 C3", "C7 05 00 00 00 00 00 00 00 00 C3", f).diff(dir, f_name),
                   "no second relocation on the right");
}

TEST_CASE(rule_b10_a_different_addend_differs)
{
    TempDir dir;
    // Original: mov eax,[_total+4]. Rebuilt: mov eax,[_total].
    Fields f{{{1, "_total", 4}}, {{1, "_total", reloc_dir32}}};
    expect_differs(with_fields("A1 00 00 00 00 C3", "A1 00 00 00 00 C3", f).diff(dir, f_name), "_total+4 against _total+0");
}
TEST_CASE(rule_b10_the_same_addend_written_in_the_field_is_the_same)
{
    TempDir dir;
    Fields f{{{1, "_total", 4}}, {{1, "_total", reloc_dir32}}};
    expect_same(with_fields("A1 00 00 00 00 C3", "A1 04 00 00 00 C3", f).diff(dir, f_name), "_total+4 against _total+4");
}
TEST_CASE(rule_b10_an_address_and_an_offset_in_the_same_position_differ)
{
    TempDir dir;
    auto make = [&](std::uint16_t type) {
        Scene s;
        s.left.fn(g_name, 0x100, hex("C3"));
        s.left.datum("_tbl", Where::Data, 0x40, hex("00 00 00 00"));
        s.left.ref(Where::Data, 0x40, g_name);
        s.rdatum("_tbl", Where::Data, 0, hex("00 00 00 00"), {{0, g_name, type}});
        return s;
    };
    expect_same(make(reloc_dir32).diff(dir, "_tbl"), "control: dd OFFSET g on both sides");
    expect_differs(make(reloc_dir32nb).diff(dir, "_tbl"), "dd OFFSET g against an RVA of g");
}

namespace {
bool is_jne(const json& row)
{
    const auto text = side(row, "target") + side(row, "base");
    return text.find("jne") != std::string::npos || text.find("jnz") != std::string::npos;
}
const char* branch_left = "85 C0 75 03 33 C0 40 C3";
}
TEST_CASE(rule_b11_a_branch_that_reaches_another_row_differs_and_only_that_row_is_flagged)
{
    TempDir dir;
    const auto d = plain(branch_left, "85 C0 75 02 33 C0 40 C3").diff(dir, f_name);
    expect_differs(d, "jne reaching inc eax instead of ret");
    need(d.flagged().size() == 1 && is_jne(d.flagged().front()),
         "only the jne row should be flagged: " + d.describe());
}
TEST_CASE(rule_b11_a_shift_that_still_reaches_the_paired_row_is_not_a_difference_in_the_branch)
{
    TempDir dir;
    const auto d = plain(branch_left, "85 C0 75 04 90 33 C0 40 C3").diff(dir, f_name);
    need(d.parsed(), "no result");
    need(d.flagged().size() == 1 && d.right_only() == 1, "only the inserted nop should be flagged: " + d.describe());
}
TEST_CASE(rule_b11_a_long_form_branch_differs_as_another_encoding)
{
    TempDir dir;
    const auto d = plain(branch_left, "85 C0 0F 85 03 00 00 00 33 C0 40 C3").diff(dir, f_name);
    expect_differs(d, "jne rel8 against jne rel32 reaching the same row");
    need(d.flagged().size() == 1 && is_jne(d.flagged().front()),
         "only the jne row should be flagged: " + d.describe());
}

TEST_CASE(rule_b14_the_same_decorated_name_is_the_same)
{
    TempDir dir;
    expect_same(fixture_f().diff(dir, f_name), "F");
}
TEST_CASE(rule_b14_a_different_calling_convention_in_the_name_differs)
{
    TempDir dir;
    auto s = fixture_f();
    s.right.sections[0].relocs[0].symbol = "?g@@YGHH@Z";
    const auto d = s.diff(dir, f_name);
    expect_differs(d, "call ?g@@YGHH@Z against ?g@@YAHH@Z");
    const auto text = d.j.dump();
    need(text.find("?g@@YGHH@Z") != std::string::npos && text.find("?g@@YAHH@Z") != std::string::npos,
         "both spellings should appear in the result");
}
TEST_CASE(rule_b14_a_different_return_type_in_the_name_differs)
{
    TempDir dir;
    auto s = fixture_f();
    s.right.sections[0].relocs[0].symbol = "?g@@YAXH@Z";
    expect_differs(s.diff(dir, f_name), "call ?g@@YAXH@Z against ?g@@YAHH@Z");
}

namespace {
Scene numbered_push(const char* left_constant, const char* right_constant)
{
    Scene s;
    s.left.fn(f_name, 0, hex("68 00 00 00 00 C3"));
    s.left.datum("$T1234", Where::Rdata, 0x40, hex(left_constant));
    s.left.ref(Where::Text, 1, "$T1234");
    s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "$T999", reloc_dir32}});
    s.rdatum("$T999", Where::Rdata, 0, hex(right_constant), {}, true);
    return s;
}
}  // namespace
TEST_CASE(rule_b15_a_numbered_target_with_the_same_contents_is_the_same)
{
    TempDir dir;
    expect_same(numbered_push("01 00 00 00 02 00 00 00", "01 00 00 00 02 00 00 00").diff(dir, f_name),
                "$T1234 against $T999 with equal contents");
}
TEST_CASE(rule_b15_a_numbered_target_that_differs_inside_differs)
{
    TempDir dir;
    expect_differs(numbered_push("01 00 00 00 02 00 00 00", "01 00 00 00 03 00 00 00").diff(dir, f_name),
                   "$T1234 against $T999 differing at +4");
}

TEST_CASE(rule_b17_the_same_numbered_name_with_different_contents_differs)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, hex("68 00 00 00 00 C3"));
    s.left.datum("$T12", Where::Rdata, 0x40, hex("01 00 00 00"));
    s.left.ref(Where::Text, 1, "$T12");
    s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "$T12", reloc_dir32}});
    s.rdatum("$T12", Where::Rdata, 0, hex("02 00 00 00"), {}, true);
    expect_differs(s.diff(dir, f_name), "$T12 holding 1 against $T12 holding 2");
}
TEST_CASE(rule_b17_a_static_of_the_rebuilt_object_is_not_a_variable_of_another_module)
{
    TempDir dir;
    Scene s;
    s.object_module = "b";
    s.left.modules = {"a", "b"};
    s.left.datum("_counter", Where::Data, 0x100, hex("00 00 00 00"), "a");
    s.left.fn(f_name, 0, hex("A1 00 00 00 00 C3"), "b");
    s.left.ref(Where::Text, 1, "_counter");
    s.rfn(f_name, 0, hex("A1 00 00 00 00 C3"), {{1, "_counter", reloc_dir32}});
    s.rdatum("_counter", Where::Data, 0, hex("00 00 00 00"), {}, true);   // storage class 3 in b.obj
    expect_differs(s.diff(dir, f_name), "_counter of module a against the own static _counter of b.obj");
}

TEST_CASE(rule_b18_two_strings_with_different_text_differ)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, hex("68 00 00 00 00 C3"));
    s.left.datum("??_C@_05AAAA@hello?$AA@", Where::Rdata, 0x40, text_bytes("hello"));
    s.left.ref(Where::Text, 1, "??_C@_05AAAA@hello?$AA@");
    s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "??_C@_05BBBB@world?$AA@", reloc_dir32}});
    s.rdatum("??_C@_05BBBB@world?$AA@", Where::Rdata, 0, text_bytes("world"), {}, true);
    expect_differs(s.diff(dir, f_name), "\"hello\" against \"world\"");
}
TEST_CASE(rule_b18_two_long_strings_that_share_their_first_32_characters_differ)
{
    TempDir dir;
    const std::string head = "abcdefghijklmnopqrstuvwxyz012345";   // 32 characters
    auto make = [&](char at50) {
        std::string t = head;
        while (t.size() < 80) t.push_back(char('a' + t.size() % 26));
        t[49] = at50;
        return t;
    };
    const std::string left_text = make('X'), right_text = make('Y');
    const std::string left_name = "??_C@_0FA@AAAA@" + left_text.substr(0, 32) + "@";
    const std::string right_name = "??_C@_0FA@BBBB@" + right_text.substr(0, 32) + "@";
    Scene s;
    s.left.fn(f_name, 0, hex("68 00 00 00 00 C3"));
    s.left.datum(left_name, Where::Rdata, 0x40, text_bytes(left_text));
    s.left.ref(Where::Text, 1, left_name);
    s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, right_name, reloc_dir32}});
    s.rdatum(right_name, Where::Rdata, 0, text_bytes(right_text), {}, true);
    expect_differs(s.diff(dir, f_name), "two 80-character strings differing at character 50");
}

TEST_CASE(rule_b22_equivalent_code_in_other_words_is_still_a_difference)
{
    TempDir dir;
    std::string failures;
    const std::pair<const char*, const char*> pairs[] = {
        {"33 C0 C3", "B8 00 00 00 00 C3"}, {"83 C0 01 C3", "40 C3"}, {"8B E5 5D C3", "C9 C3"}};
    for (const auto& [l, r] : pairs) {
        const auto d = plain(l, r).diff(dir, f_name);
        if (!d.parsed() || d.matched() || !d.differing()) failures += std::string(l) + " against " + r + ": " + d.describe() + "\n";
    }
    need(failures.empty(), "these should all be differing:\n" + failures);
}

// B23: every line of the table must give a state other than matched.
TEST_CASE(rule_b23_nothing_in_the_never_equal_table_is_called_matched)
{
    TempDir dir;
    std::string failures;
    auto row = [&](const std::string& label, const Scene& s, const std::string& symbol = f_name) {
        const auto d = s.diff(dir, symbol);
        if (!d.parsed() || d.matched()) failures += label + ": " + d.describe() + "\n";
    };
    row("33 C0 / 31 C0", plain("33 C0 C3", "31 C0 C3"));
    {
        auto s = fixture_f();
        s.right.sections[0].relocs[0].symbol = "?g@@YGHH@Z";
        row("E8 <?g@@YAHH@Z> / E8 <?g@@YGHH@Z>", s);
    }
    row("68 <$T1> bytes 01 / bytes 02", numbered_push("01 00 00 00", "02 00 00 00"));
    {
        Scene s;
        s.left.fn(f_name, 0, hex("68 00 00 00 00 C3"));
        s.left.datum("??_C@_05AAAA@hello?$AA@", Where::Rdata, 0x40, text_bytes("hello"));
        s.left.ref(Where::Text, 1, "??_C@_05AAAA@hello?$AA@");
        s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "??_C@_05BBBB@world?$AA@", reloc_dir32}});
        s.rdatum("??_C@_05BBBB@world?$AA@", Where::Rdata, 0, text_bytes("world"), {}, true);
        row("68 <\"hello\"> / 68 <\"world\">", s);
    }
    {
        Fields f{{{2, "_g", 0}, {6, "_h", 0}}, {{2, "_g", reloc_dir32}, {6, "_other", reloc_dir32}}};
        row("C7 05 <_g> <_h> / C7 05 <_g> <_other>",
            with_fields("C7 05 00 00 00 00 00 00 00 00 C3", "C7 05 00 00 00 00 00 00 00 00 C3", f));
    }
    {
        Scene s;
        s.left.fn(f_name, 0, hex("C7 45 FC 00 00 00 00 C3"));
        s.rfn(f_name, 0, hex("C7 45 FC 00 00 00 00 C3"), {{3, "$SG1", reloc_dir32}});
        s.rdatum("$SG1", Where::Rdata, 0, text_bytes("abc"), {}, true);
        row("C7 45 FC 00 00 00 00 / same with DIR32 on the immediate", s);
    }
    {
        Fields f{{{1, "_total", 4}}, {{1, "_total", reloc_dir32}}};
        row("A1 <_t+4> / A1 <_t+0>", with_fields("A1 00 00 00 00 C3", "A1 00 00 00 00 C3", f));
    }
    row("75 03 to ret / 75 02 to inc eax", plain(branch_left, "85 C0 75 02 33 C0 40 C3"));
    {
        // dd _a, dd _b against dd _b, dd _a
        Scene s;
        s.left.fn("?a@@YAXXZ", 0x100, hex("C3"));
        s.left.fn("?b@@YAXXZ", 0x110, hex("C3"));
        s.left.datum("_tbl", Where::Data, 0x40, hex("00 00 00 00 00 00 00 00"));
        s.left.ref(Where::Data, 0x40, "?a@@YAXXZ");
        s.left.ref(Where::Data, 0x44, "?b@@YAXXZ");
        s.rdatum("_tbl", Where::Data, 0, hex("00 00 00 00 00 00 00 00"),
                 {{0, "?b@@YAXXZ", reloc_dir32}, {4, "?a@@YAXXZ", reloc_dir32}});
        row("dd _a, dd _b / dd _b, dd _a", s, "_tbl");
    }
    {
        Scene s;
        s.left.datum("_p", Where::Data, 0x40, hex("00 00 00 00"));
        s.left.datum("_x", Where::Data, 0x50, hex("00 00 00 00"));
        s.rdatum("_p", Where::Data, 0, hex("00 00 00 00"), {{0, "_x", reloc_dir32}});
        row("data 00 00 00 00 / 00 00 00 00 with DIR32", s, "_p");
    }
    need(failures.empty(), "these lines were called matched or had no result:\n" + failures);
}

namespace {
Scene big_function(bool wrong)
{
    Bytes left;
    for (int i = 0; i < 3000; ++i) append(left, hex("B8 01 00 00 00"));
    left.push_back(0xC3);
    Bytes right = left;
    if (wrong) right[5 * 1500 + 1] = 2;
    Scene s;
    s.left.fn(f_name, 0, left);
    s.rfn(f_name, 0, right);
    return s;
}
}  // namespace
TEST_CASE(rule_b24_one_wrong_immediate_in_a_large_function_is_below_100_and_differing)
{
    TempDir dir;
    const auto d = big_function(true).diff(dir, f_name);
    expect_differs(d, "3000 instructions with one wrong immediate");
    need(d.percent() < 100.0, "the percent should be below 100: " + d.describe());
}
TEST_CASE(rule_b24_the_text_output_does_not_show_100_for_an_imperfect_function)
{
    TempDir dir;
    const auto s = big_function(true);
    const auto w = s.write(dir);
    const auto run = run_cli(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(),
                                   "--rebuilt-object", w.object.string(), "--symbol", f_name});
    need(run.output.find("100.00%") == std::string::npos && run.output.find("100%") == std::string::npos,
         "the text output shows 100 for a function with a wrong immediate: " + run.output.substr(0, 200));
}

TEST_CASE(rule_b25_the_score_stays_between_0_and_100_when_the_right_side_is_much_longer)
{
    TempDir dir;
    Bytes right;
    for (int i = 0; i < 49; ++i) right.push_back(0x41);   // inc ecx
    right.push_back(0xC3);
    Scene s;
    s.left.fn(f_name, 0, hex("33 C0 C3"));
    s.rfn(f_name, 0, right);
    const auto d = s.diff(dir, f_name);
    need(d.parsed(), "no result");
    need(d.percent() >= 0.0 && d.percent() <= 100.0, "the percent is out of range: " + d.describe());
    need(!d.matched(), "unrelated code was called matched: " + d.describe());
}


// ===================================================================================== Part 3, data comparison

namespace {
bool near(double a, double b) { return std::fabs(a - b) < 0.01; }

// A named datum `_a` in the original (.data at 0x40) and in the rebuilt object (.data at 0).
Scene data_pair(const Bytes& left, const Bytes& right, bool left_size_stated = true, bool next_follows_at_16 = false)
{
    Scene s;
    auto& sym = s.left.datum("_a", Where::Data, 0x40, left);
    if (!left_size_stated) sym.size.reset();
    if (next_follows_at_16) s.left.datum("_next", Where::Data, 0x50, hex("01 02 03 04"));
    s.rdatum("_a", Where::Data, 0, right);
    return s;
}
Bytes seq(int from, int count)
{
    Bytes b;
    for (int i = 0; i < count; ++i) b.push_back(std::uint8_t(from + i));
    return b;
}
}  // namespace

TEST_CASE(rule_b32_one_differing_byte_in_16_scores_93_75)
{
    TempDir dir;
    Bytes right = seq(1, 16);
    right[5] ^= 0x40;
    const auto d = data_pair(seq(1, 16), right).diff(dir, "_a");
    expect_differs(d, "16 bytes, one differs");
    need(near(d.percent(), 93.75), "expected 93.75: " + d.describe());
}
TEST_CASE(rule_b32_a_nonzero_tail_past_the_shorter_side_scores_by_position_over_the_longer_extent)
{
    TempDir dir;
    // Left 16 bytes (soft: the next symbol is 16 up), right the first 12; the left tail is not zero.
    const auto d = data_pair(seq(1, 16), seq(1, 12), false, true).diff(dir, "_a");
    need(d.parsed(), "no result");
    need(near(d.percent(), 75.0), "expected 12 of 16 positions, 75.00: " + d.describe());
    need(!d.matched(), "a non-zero tail was called matched: " + d.describe());
}
TEST_CASE(rule_b32_a_zero_tail_past_the_shorter_side_leaves_the_row_at_100)
{
    TempDir dir;
    Bytes left = seq(1, 12);
    append(left, hex("00 00 00 00"));
    const auto d = data_pair(left, seq(1, 12), false, true).diff(dir, "_a");
    need(d.parsed(), "no result");
    need(near(d.percent(), 100.0), "a zero tail under alignment should leave the row at 100: " + d.describe());
}

TEST_CASE(rule_b33_one_inserted_byte_at_the_front_scores_by_position_not_by_realigning)
{
    TempDir dir;
    Bytes right = hex("AA");
    append(right, seq(1, 16));
    const auto d = data_pair(seq(1, 16), right).diff(dir, "_a");
    expect_differs(d, "16 bytes against the same 16 behind one inserted byte");
    need(near(d.percent(), 0.0), "expected 0 of 17 positions equal, 0%: " + d.describe());
}

namespace {
// ??_7Foo@@6B@ with three entries; the original points at a, b, c.
Scene vtable(const char* first, const char* second, const char* third)
{
    Scene s;
    s.left.fn("?a@Foo@@UAEXXZ", 0x100, hex("C3"));
    s.left.fn("?b@Foo@@UAEXXZ", 0x110, hex("C3"));
    s.left.fn("?c@Foo@@UAEXXZ", 0x120, hex("C3"));
    s.left.datum("??_7Foo@@6B@", Where::Data, 0x40, Bytes(12, 0));
    s.left.ref(Where::Data, 0x40, "?a@Foo@@UAEXXZ");
    s.left.ref(Where::Data, 0x44, "?b@Foo@@UAEXXZ");
    s.left.ref(Where::Data, 0x48, "?c@Foo@@UAEXXZ");
    s.rdatum("??_7Foo@@6B@", Where::Data, 0, Bytes(12, 0), {{0, first, reloc_dir32}, {4, second, reloc_dir32}, {8, third, reloc_dir32}});
    return s;
}
}  // namespace
TEST_CASE(rule_b34_a_vtable_with_the_same_targets_is_matched_at_100)
{
    TempDir dir;
    const auto d = vtable("?a@Foo@@UAEXXZ", "?b@Foo@@UAEXXZ", "?c@Foo@@UAEXXZ").diff(dir, "??_7Foo@@6B@");
    expect_same(d, "the vtable with the same three targets");
}
TEST_CASE(rule_b34_two_swapped_entries_score_4_of_12_bytes)
{
    TempDir dir;
    const auto d = vtable("?a@Foo@@UAEXXZ", "?c@Foo@@UAEXXZ", "?b@Foo@@UAEXXZ").diff(dir, "??_7Foo@@6B@");
    expect_differs(d, "the vtable with b and c swapped");
    need(near(d.percent(), 33.33), "expected 4 of 12 bytes, 33.33: " + d.describe());
}
TEST_CASE(rule_b34_three_wrong_entries_score_0)
{
    TempDir dir;
    const auto d = vtable("?x@Foo@@UAEXXZ", "?y@Foo@@UAEXXZ", "?z@Foo@@UAEXXZ").diff(dir, "??_7Foo@@6B@");
    expect_differs(d, "the vtable with three wrong entries");
    need(near(d.percent(), 0.0), "expected 0: " + d.describe());
}
TEST_CASE(rule_b34_a_function_table_with_two_entries_swapped_and_a_null_scores_4_of_12_bytes)
{
    TempDir dir;
    Scene s;
    s.left.fn("_on_a", 0x100, hex("C3"));
    s.left.fn("_on_b", 0x110, hex("C3"));
    s.left.datum("_handlers", Where::Data, 0x40, Bytes(12, 0));
    s.left.ref(Where::Data, 0x40, "_on_a");
    s.left.ref(Where::Data, 0x44, "_on_b");
    s.rdatum("_handlers", Where::Data, 0, Bytes(12, 0), {{0, "_on_b", reloc_dir32}, {4, "_on_a", reloc_dir32}});
    const auto d = s.diff(dir, "_handlers");
    expect_differs(d, "dd _on_a, dd _on_b, dd 0 against dd _on_b, dd _on_a, dd 0");
    need(near(d.percent(), 33.33), "expected 4 of 12 bytes, 33.33: " + d.describe());
}

TEST_CASE(rule_b35_a_pointer_to_a_differing_target_stays_matched_while_the_target_differs)
{
    TempDir dir;
    Scene s;
    s.left.datum("_total", Where::Data, 0x40, hex("01 00 00 00"));
    s.left.datum("_p", Where::Data, 0x50, hex("00 00 00 00"));
    s.left.ref(Where::Data, 0x50, "_total");
    s.rdatum("_total", Where::Data, 0, hex("02 00 00 00"));
    s.rdatum("_p", Where::Data, 0x10, hex("00 00 00 00"), {{0, "_total", reloc_dir32}});
    expect_same(s.diff(dir, "_p"), "_p, whose own field points at the same _total");
    expect_differs(s.diff(dir, "_total"), "_total, whose contents differ");
}
TEST_CASE(rule_b35_null_against_a_pointer_is_a_difference)
{
    TempDir dir;
    Scene s;
    s.left.datum("_p", Where::Data, 0x40, hex("00 00 00 00"));
    s.left.datum("_x", Where::Data, 0x50, hex("00 00 00 00"));
    s.rdatum("_p", Where::Data, 0, hex("00 00 00 00"), {{0, "_x", reloc_dir32}});
    expect_differs(s.diff(dir, "_p"), "NULL against a pointer to _x");
}
TEST_CASE(rule_b35_a_number_that_looks_like_an_address_is_not_a_reference)
{
    TempDir dir;
    Bytes number;
    put32(number, data_va(0x30));
    expect_same(data_pair(number, number).diff(dir, "_a"), "the same address-like number on both sides, no references");
}

TEST_CASE(rule_b36_fields_that_overlap_between_the_sides_are_a_difference_not_a_fault)
{
    TempDir dir;
    Scene s;
    s.left.datum("_a", Where::Data, 0x40, hex("00 00 00 00 11 22 33 44"));
    s.left.datum("_t", Where::Data, 0x60, hex("00 00 00 00"));
    s.left.ref(Where::Data, 0x40, "_t");
    // Right: 00 00, a field at +2..+5, then 33 44.
    s.rdatum("_a", Where::Data, 0, hex("00 00 00 00 00 00 33 44"), {{2, "_t", reloc_dir32}});
    const auto d = s.diff(dir, "_a");
    need(d.parsed(), "the program gave no result for overlapping fields: " + d.describe());
    expect_differs(d, "left field +0..+3, right field +2..+5");
    need(near(d.percent(), 25.0), "expected 2 of 8 positions equal, 25.00: " + d.describe());
}
TEST_CASE(rule_b36_two_references_that_overlap_on_one_side_are_not_proved_and_the_run_continues)
{
    TempDir dir;
    Scene s;
    s.left.datum("_a", Where::Data, 0x40, Bytes(8, 0));
    s.left.datum("_t", Where::Data, 0x60, hex("00 00 00 00"));
    s.left.datum("_u", Where::Data, 0x64, hex("00 00 00 00"));
    s.left.ref(Where::Data, 0x40, "_t");
    s.left.ref(Where::Data, 0x42, "_u");
    s.rdatum("_a", Where::Data, 0, Bytes(8, 0), {{0, "_t", reloc_dir32}});
    const auto d = s.diff(dir, "_a");
    need(d.parsed(), "the run did not finish with a result: " + d.describe());
    need(!d.matched(), "overlapping references on the left were called matched: " + d.describe());
}

namespace {
// Right `_a` is the last object of its section (aligned to 4); the original's `_next` follows 16 bytes up.
Scene tail_case(const Bytes& left, const Bytes& right, bool stated)
{
    return data_pair(left, right, stated, true);
}
Bytes head(int n) { return seq(1, n); }
}  // namespace
TEST_CASE(rule_b38_a_zero_tail_of_3_past_a_13_byte_rebuilt_object_is_fill_and_matched)
{
    TempDir dir;
    Bytes left = head(13);
    append(left, hex("00 00 00"));
    const auto d = tail_case(left, head(13), false).diff(dir, "_a");
    need(d.parsed(), "no result");
    need(near(d.percent(), 100.0) && !d.differing(), "expected fill, matched, 100: " + d.describe());
}
TEST_CASE(rule_b38_a_zero_tail_of_4_past_a_12_byte_rebuilt_object_leaves_the_row_at_100)
{
    TempDir dir;
    Bytes left = head(12);
    append(left, hex("00 00 00 00"));
    const auto d = tail_case(left, head(12), false).diff(dir, "_a");
    need(d.parsed(), "no result");
    need(near(d.percent(), 100.0) && !d.differing(), "expected the zero tail left out, row 100: " + d.describe());
}
TEST_CASE(rule_b38_a_nonzero_tail_is_not_proved_at_75)
{
    TempDir dir;
    Bytes left = head(12);
    append(left, hex("11 22 33 44"));
    const auto d = tail_case(left, head(12), false).diff(dir, "_a");
    need(d.parsed(), "no result");
    need(!d.matched(), "a non-zero tail was called matched: " + d.describe());
    need(near(d.percent(), 75.0), "expected 75: " + d.describe());
}
TEST_CASE(rule_b38_a_stated_size_with_a_zero_tail_leaves_the_tail_out_at_100)
{
    TempDir dir;
    Bytes left = head(12);
    append(left, hex("00 00 00 00"));
    const auto d = tail_case(left, head(12), true).diff(dir, "_a");
    need(d.parsed(), "no result");
    need(near(d.percent(), 100.0) && !d.differing(), "expected the zero tail left out, row 100: " + d.describe());
}
TEST_CASE(rule_b38_a_stated_size_with_a_nonzero_tail_is_differing_at_75)
{
    TempDir dir;
    Bytes left = head(12);
    append(left, hex("11 22 33 44"));
    const auto d = tail_case(left, head(12), true).diff(dir, "_a");
    expect_differs(d, "stated size 16, rebuilt 12, non-zero tail");
    need(near(d.percent(), 75.0), "expected 75: " + d.describe());
}
TEST_CASE(rule_b38_a_rebuilt_object_longer_than_the_soft_extent_runs_over_the_next_symbol)
{
    TempDir dir;
    const auto d = tail_case(head(16), head(20), false).diff(dir, "_a");
    expect_differs(d, "rebuilt 20 bytes over a soft extent of 16");
}

TEST_CASE(rule_b39_a_common_symbol_of_the_same_size_as_the_original_bss_matches_with_no_bytes)
{
    TempDir dir;
    Scene s;
    s.left.bss("_buf", 0x200, 0x100);
    s.common("_buf", 0x100);
    expect_same(s.diff(dir, "_buf"), "_buf, 0x100 bytes of bss against a common symbol of 0x100");
}
TEST_CASE(rule_b39_a_common_symbol_of_another_size_differs)
{
    TempDir dir;
    Scene s;
    s.left.bss("_buf", 0x200, 0x100);
    s.common("_buf", 0x80);
    expect_differs(s.diff(dir, "_buf"), "_buf, 0x100 bytes of bss against a common symbol of 0x80");
}
TEST_CASE(rule_b39_initialized_zero_against_uninitialized_differs)
{
    TempDir dir;
    Scene s;
    s.left.datum("_z", Where::Data, 0x40, hex("00 00 00 00"));
    s.rbss("_z", 0, 4);
    expect_differs(s.diff(dir, "_z"), "00 00 00 00 in .data against a 4-byte .bss object");
}

namespace {
Scene named_string(const char* left_text, const char* right_text, const char* left_name = "$SG1", const char* right_name = "$SG1")
{
    Scene s;
    s.left.datum(left_name, Where::Rdata, 0x40, text_bytes(left_text));
    s.rdatum(right_name, Where::Rdata, 0, text_bytes(right_text), {}, true);
    return s;
}
}  // namespace
TEST_CASE(rule_b40_hello_against_hallo_scores_5_of_6)
{
    TempDir dir;
    const auto d = named_string("hello", "hallo").diff(dir, "$SG1");
    expect_differs(d, "\"hello\" against \"hallo\"");
    need(near(d.percent(), 83.33), "expected 83.33: " + d.describe());
}
TEST_CASE(rule_b40_abc_against_abcd_scores_3_of_5)
{
    TempDir dir;
    const auto d = named_string("abc", "abcd").diff(dir, "$SG1");
    expect_differs(d, "\"abc\" against \"abcd\"");
    need(near(d.percent(), 60.0), "expected 60.00: " + d.describe());
}
TEST_CASE(rule_b40_a_floating_point_constant_under_two_spellings_is_matched)
{
    TempDir dir;
    const Bytes one = hex("00 00 00 00 00 00 F0 3F");
    Scene s;
    s.left.datum("__real@3ff0000000000000", Where::Rdata, 0x40, one);
    s.rdatum("__real@8@3fff8000000000000000", Where::Rdata, 0, one, {}, true);
    expect_same(s.diff(dir, "__real@3ff0000000000000", {"--base-symbol", "__real@8@3fff8000000000000000"}),
                "__real@3ff0000000000000 against __real@8@3fff8000000000000000");
}

namespace {
// _tbl in the original: a pointer to _tbl+8 and a number, at 0x100 in .data.
Scene internal_pointer(std::uint32_t right_at, const char* field, const char* field_target)
{
    Scene s;
    s.left.datum("_tbl", Where::Data, 0x100, hex("00 00 00 00 00 00 00 00 05 00 00 00"));
    s.left.ref(Where::Data, 0x100, "_tbl", 8);
    Bytes content;
    append(content, hex(field));
    append(content, hex("00 00 00 00 05 00 00 00"));
    s.rdatum("_tbl", Where::Data, right_at, content, {{0, field_target, reloc_dir32}});
    return s;
}
}  // namespace
TEST_CASE(rule_b42_a_pointer_into_its_own_object_is_the_same_when_the_offset_matches)
{
    TempDir dir;
    expect_same(internal_pointer(0x40, "08 00 00 00", "_tbl").diff(dir, "_tbl"), "_tbl+8 against _tbl+8");
}
TEST_CASE(rule_b42_a_pointer_through_the_section_symbol_that_lands_on_the_same_place_is_the_same)
{
    TempDir dir;
    expect_same(internal_pointer(0x40, "48 00 00 00", ".data").diff(dir, "_tbl"), ".data+0x48 where _tbl is at .data+0x40");
}
TEST_CASE(rule_b42_moving_the_object_in_its_section_changes_nothing)
{
    TempDir dir;
    expect_same(internal_pointer(0x80, "88 00 00 00", ".data").diff(dir, "_tbl"), "_tbl moved to .data+0x80");
}
TEST_CASE(rule_b42_a_pointer_to_another_place_in_the_object_differs)
{
    TempDir dir;
    expect_differs(internal_pointer(0x40, "04 00 00 00", "_tbl").diff(dir, "_tbl"), "_tbl+4 against _tbl+8");
}

// ===================================================================================== Part 4, pairing

namespace {
bool matched_state(const std::string& state) { return state == "matched" || state == "extent-unconfirmed" || state == "bytes-match"; }
int summary_count(const json& report, const char* key) { return report["summary"].value(key, -1); }
std::string lower(std::string text)
{
    for (auto& c : text) c = char(std::tolower(static_cast<unsigned char>(c)));
    return text;
}
const json* find_symbol_in(const json& report, const std::string& name, const std::string& module_id)
{
    for (const auto& x : report["symbols"])
        if (x.value("name", std::string()) == name && x.value("module_id", std::string()) == module_id) return &x;
    return nullptr;
}
}  // namespace

TEST_CASE(rule_b43_a_symbol_with_the_same_decorated_name_in_the_module_is_paired)
{
    TempDir dir;
    auto s = fixture_f();
    const auto report = s.image_report(dir);
    need(summary_count(report, "paired") == 1, "f should be paired with the object's f: " + report["summary"].dump());
    need(matched_state(state_of(report, f_name)), "f should be matched: " + state_of(report, f_name));
}

namespace {
// The left has `left_name`, the right has `right_name`; both are a single ret.
json unpaired_pair(const TempDir& dir, const char* left_name, const char* right_name)
{
    Scene s;
    s.left.fn(left_name, 0, hex("C3"));
    s.rfn(right_name, 0, hex("C3"));
    return s.image_report(dir);
}
}  // namespace
TEST_CASE(rule_b44_names_that_demangle_alike_are_not_paired_calling_convention)
{
    TempDir dir;
    const auto report = unpaired_pair(dir, "?f@@YAXH@Z", "?f@@YGXH@Z");
    need(summary_count(report, "paired") == 0, "?f@@YAXH@Z and ?f@@YGXH@Z were paired: " + report["summary"].dump());
}
TEST_CASE(rule_b44_names_that_demangle_alike_are_not_paired_const_member)
{
    TempDir dir;
    const auto report = unpaired_pair(dir, "?g@X@@QAEHXZ", "?g@X@@QBEHXZ");
    need(summary_count(report, "paired") == 0, "?g@X@@QAEHXZ and ?g@X@@QBEHXZ were paired: " + report["summary"].dump());
}
TEST_CASE(rule_b44_identical_bytes_do_not_pair_different_names)
{
    TempDir dir;
    const auto report = unpaired_pair(dir, "?a@@YAXXZ", "?b@@YAXXZ");
    need(summary_count(report, "paired") == 0, "?a@@YAXXZ and ?b@@YAXXZ were paired by their bytes: " + report["summary"].dump());
}
TEST_CASE(rule_b44_the_same_section_offset_does_not_pair_different_names)
{
    TempDir dir;
    Scene s;
    s.left.datum("_a", Where::Data, 0x10, hex("01 00 00 00"));
    s.rdatum("_b", Where::Data, 0x10, hex("01 00 00 00"));
    const auto report = s.image_report(dir);
    need(summary_count(report, "paired") == 0, "_a and _b were paired by their offset: " + report["summary"].dump());
}
TEST_CASE(rule_b44_the_same_position_in_the_file_does_not_pair_different_names)
{
    TempDir dir;
    Scene s;
    s.left.fn("?first@@YAXXZ", 0, hex("33 C0 C3"));
    s.left.fn("?second@@YAXXZ", 0x20, hex("33 C0 C3"));
    s.left.fn("?third@@YAXXZ", 0x40, hex("33 C0 C3"));
    s.rfn("?one@@YAXXZ", 0, hex("33 C0 C3"));
    s.rfn("?two@@YAXXZ", 0x20, hex("33 C0 C3"));
    s.rfn("?three@@YAXXZ", 0x40, hex("33 C0 C3"));
    const auto report = s.image_report(dir);
    need(summary_count(report, "paired") == 0, "functions with different names were paired by file order: " + report["summary"].dump());
}

TEST_CASE(rule_b47_a_static_of_the_same_name_in_two_modules_pairs_inside_its_own_module)
{
    TempDir dir;
    const char* helper = "?helper@@YAXXZ";
    Scene s;
    s.left.modules = {"a", "b"};
    // Not xor eax,eax; ret twice: Windows Defender quarantines that image, so the run cannot open it.
    s.left.fn(helper, 0, hex("B8 01 00 00 00 C3"), "a");
    s.left.fn(helper, 0x40, hex("B8 01 00 00 00 C3"), "b");
    s.rfn(helper, 0, hex("B8 01 00 00 00 C3"), {}, true);
    Scene b;
    b.rfn(helper, 0, hex("B8 02 00 00 00 C3"), {}, true);   // only b's body differs
    s.other_objects.push_back({"b", b.right});
    const auto report = s.image_report_root(dir);
    const auto* in_a = find_symbol_in(report, helper, "mod-a");
    const auto* in_b = find_symbol_in(report, helper, "mod-b");
    need(in_a && in_b, "both helper rows should be present: " + report["summary"].dump());
    need(matched_state((*in_a).value("state", std::string())), "a's helper should be matched, it is " + (*in_a).value("state", std::string()));
    need((*in_b).value("state", std::string()) == "differing", "b's helper should be differing, it is " + (*in_b).value("state", std::string()));
}

namespace {
Scene weak_alias_call(const char* left_target)
{
    Scene s;
    s.left.fn(f_name, 0, hex("E8 00 00 00 00 C3"));
    s.left.fn("_real", 0x100, hex("C3"));
    s.left.fn("_alias", 0x140, hex("C3"));
    s.left.fn("_other", 0x180, hex("C3"));
    s.left.ref(Where::Text, 1, left_target, 0, true);
    s.right.symbols.push_back({"_alias", 0, 0, 0, 105, "_real", 2});
    s.rfn(f_name, 0, hex("E8 00 00 00 00 C3"), {{1, "_alias", reloc_rel32}});
    return s;
}
}  // namespace
TEST_CASE(rule_b49_a_call_to_the_default_of_a_weak_alias_is_the_same_as_a_call_through_the_alias)
{
    TempDir dir;
    expect_same(weak_alias_call("_real").diff(dir, f_name), "the original calls _real, the rebuilt calls the weak _alias whose default is _real");
}
TEST_CASE(rule_b49_a_call_to_the_alias_itself_is_the_same)
{
    TempDir dir;
    expect_same(weak_alias_call("_alias").diff(dir, f_name), "the original calls _alias, the rebuilt calls _alias");
}
TEST_CASE(rule_b49_a_call_to_something_else_is_differing)
{
    TempDir dir;
    expect_differs(weak_alias_call("_other").diff(dir, f_name), "the original calls _other, the rebuilt calls the weak _alias");
}

namespace {
Scene initializers(const char* second_callee)
{
    Scene s;
    const char* e1 = "B9 00 00 00 00 E8 00 00 00 00 C3";
    s.left.fn("_$E1", 0, hex(e1));
    s.left.fn("_$E2", 0x20, hex(e1));
    s.left.fn("??0Foo@@QAE@XZ", 0x100, hex("C3"));
    s.left.datum("_a", Where::Data, 0x40, hex("00 00 00 00"));
    s.left.datum("_b", Where::Data, 0x44, hex("00 00 00 00"));
    s.left.ref(Where::Text, 1, "_a");
    s.left.ref(Where::Text, 6, "??0Foo@@QAE@XZ", 0, true);
    s.left.ref(Where::Text, 0x21, "_b");
    s.left.ref(Where::Text, 0x26, "??0Foo@@QAE@XZ", 0, true);
    s.rfn("_$E8", 0, hex(e1), {{1, "_b", reloc_dir32}, {6, second_callee, reloc_rel32}});
    s.rfn("_$E9", 0x20, hex(e1), {{1, "_a", reloc_dir32}, {6, "??0Foo@@QAE@XZ", reloc_rel32}});
    return s;
}
}  // namespace
TEST_CASE(rule_b50_static_initializers_pair_by_the_data_they_construct)
{
    TempDir dir;
    const auto report = initializers("??0Foo@@QAE@XZ").image_report(dir);
    need(matched_state(state_of(report, "_$E1")) && matched_state(state_of(report, "_$E2")),
         "_$E1 and _$E2 should both be matched with _$E9 and _$E8, but their states are " + state_of(report, "_$E1") + " and " +
             state_of(report, "_$E2") + " (absent: the symbol has no row of its own). rows: " + report["symbols"].dump().substr(0, 600));
}
TEST_CASE(rule_b50_an_initializer_that_calls_another_constructor_is_not_matched)
{
    TempDir dir;
    const auto report = initializers("??0Bar@@QAE@XZ").image_report(dir);
    need(!matched_state(state_of(report, "_$E2")), "_$E2, whose counterpart calls ??0Bar, was called " + state_of(report, "_$E2"));
}
TEST_CASE(rule_b50_the_initializer_table_in_the_other_order_is_differing_at_0)
{
    TempDir dir;
    Scene s;
    s.left.fn("init_a", 0x100, hex("C3"));
    s.left.fn("init_b", 0x110, hex("C3"));
    s.left.datum("_xcu", Where::Data, 0x40, Bytes(8, 0));
    s.left.ref(Where::Data, 0x40, "init_a");
    s.left.ref(Where::Data, 0x44, "init_b");
    s.rdatum("_xcu", Where::Data, 0, Bytes(8, 0), {{0, "init_b", reloc_dir32}, {4, "init_a", reloc_dir32}});
    const auto d = s.diff(dir, "_xcu");
    expect_differs(d, "dd init_a, dd init_b against dd init_b, dd init_a");
    need(near(d.percent(), 0.0), "expected 0%: " + d.describe());
}

namespace {
// The funclet chain of ?f@@YAXXZ: a function, funcinfo, unwind table and two funclets.
Scene unwind(const char* unwind_first, const char* unwind_second, const char* funcinfo_magic, const char* funclet1_callee)
{
    Scene s;
    s.left.fn("funclet$0", 0x100, hex("8D 4D F0 E9 00 00 00 00"));
    s.left.fn("funclet$1", 0x120, hex("8D 4D E0 E9 00 00 00 00"));
    s.left.ref(Where::Text, 0x104, "??1Foo@@QAE@XZ", 0, true);
    s.left.ref(Where::Text, 0x124, "??1Bar@@QAE@XZ", 0, true);
    s.left.fn("??1Foo@@QAE@XZ", 0x140, hex("C3"));
    s.left.fn("??1Bar@@QAE@XZ", 0x150, hex("C3"));
    s.left.datum("__unwindtable$?f@@YAXXZ", Where::Data, 0x40, hex("FF FF FF FF 00 00 00 00 00 00 00 00 00 00 00 00"));
    s.left.ref(Where::Data, 0x44, "funclet$0");
    s.left.ref(Where::Data, 0x4C, "funclet$1");
    s.left.datum("__ehfuncinfo$?f@@YAXXZ", Where::Data, 0x60, hex("20 05 93 19 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"));
    s.left.ref(Where::Data, 0x68, "__unwindtable$?f@@YAXXZ");
    s.rfn("funclet$0", 0x100, hex("8D 4D F0 E9 00 00 00 00"), {{4, "??1Foo@@QAE@XZ", reloc_rel32}});
    s.rfn("funclet$1", 0x120, hex("8D 4D E0 E9 00 00 00 00"), {{4, funclet1_callee, reloc_rel32}});
    s.rdatum("__unwindtable$?f@@YAXXZ", Where::Data, 0, hex("FF FF FF FF 00 00 00 00 00 00 00 00 00 00 00 00"),
             {{4, unwind_first, reloc_dir32}, {12, unwind_second, reloc_dir32}});
    Bytes info = hex(funcinfo_magic);
    append(info, hex("02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"));
    s.rdatum("__ehfuncinfo$?f@@YAXXZ", Where::Data, 0x10, info, {{8, "__unwindtable$?f@@YAXXZ", reloc_dir32}});
    return s;
}
}  // namespace
TEST_CASE(rule_b51_an_unwind_table_with_the_same_funclets_is_matched)
{
    TempDir dir;
    expect_same(unwind("funclet$0", "funclet$1", "20 05 93 19", "??1Bar@@QAE@XZ").diff(dir, "__unwindtable$?f@@YAXXZ"),
                "the unwind table with its two funclet pointers in place");
}
TEST_CASE(rule_b51_an_unwind_table_with_swapped_funclet_pointers_is_differing)
{
    TempDir dir;
    expect_differs(unwind("funclet$1", "funclet$0", "20 05 93 19", "??1Bar@@QAE@XZ").diff(dir, "__unwindtable$?f@@YAXXZ"),
                   "the unwind table with its funclet pointers swapped");
}
TEST_CASE(rule_b51_a_funcinfo_with_another_magic_number_is_differing)
{
    TempDir dir;
    expect_differs(unwind("funclet$0", "funclet$1", "21 05 93 19", "??1Bar@@QAE@XZ").diff(dir, "__ehfuncinfo$?f@@YAXXZ"),
                   "the funcinfo beginning 21 05 93 19 instead of 20 05 93 19");
}
TEST_CASE(rule_b51_a_funclet_that_destroys_another_object_is_differing)
{
    TempDir dir;
    expect_differs(unwind("funclet$0", "funclet$1", "20 05 93 19", "??1Foo@@QAE@XZ").diff(dir, "funclet$1"),
                   "funclet$1 destroying Foo instead of Bar");
}

TEST_CASE(rule_b52_a_compiler_adjustor_thunk_with_another_adjustment_is_differing)
{
    TempDir dir;
    auto make = [&](const char* right_code) {
        Scene s;
        s.left.fn("?f@Foo@@W3AEXXZ", 0, hex("83 E9 04 E9 00 00 00 00"));
        s.left.fn("?f@Foo@@UAEXXZ", 0x100, hex("C3"));
        s.left.ref(Where::Text, 4, "?f@Foo@@UAEXXZ", 0, true);
        s.rfn("?f@Foo@@W3AEXXZ", 0, hex(right_code), {{4, "?f@Foo@@UAEXXZ", reloc_rel32}});
        return s;
    };
    expect_same(make("83 E9 04 E9 00 00 00 00").diff(dir, "?f@Foo@@W3AEXXZ"), "the adjustor thunk, unchanged");
    expect_differs(make("83 E9 08 E9 00 00 00 00").diff(dir, "?f@Foo@@W3AEXXZ"), "the adjustor thunk with sub ecx,8");
}
TEST_CASE(rule_b52_an_indirect_call_through_the_import_slot_against_a_direct_call_is_differing)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, hex("FF 15 00 00 00 00 C3"));
    s.left.datum("__imp__Sleep@4", Where::Rdata, 0x40, hex("00 00 00 00"));
    s.left.ref(Where::Text, 2, "__imp__Sleep@4");
    s.rfn(f_name, 0, hex("E8 00 00 00 00 C3"), {{1, "_Sleep@4", reloc_rel32}});
    expect_differs(s.diff(dir, f_name), "call dword ptr [__imp__Sleep@4] against call _Sleep@4");
}

// ===================================================================================== Part 5, states and rollups

namespace {
// f matches, g differs, h is missing from the object, extra is only in the object, and module b has no object.
Scene all_states()
{
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    s.left.fn("?g@@YAXXZ", 0x20, hex("33 C0 C3"));
    s.left.fn("?h@@YAXXZ", 0x40, hex("33 C0 C3"));
    s.left.fn("?k1@@YAXXZ", 0x60, hex("33 C0 C3"), "b");
    s.left.fn("?k2@@YAXXZ", 0x80, hex("33 C0 C3"), "b");
    s.rfn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    s.rfn("?g@@YAXXZ", 0x20, hex("33 C1 C3"));
    s.rfn("?extra@@YAXXZ", 0x80, hex("90 C3"));
    return s;
}
}  // namespace
TEST_CASE(rule_b54_matched_differing_and_right_only_symbols_have_distinct_labels)
{
    TempDir dir;
    const auto report = all_states().image_report_root(dir);
    const auto f = state_of(report, "?f@@YAXXZ"), g = state_of(report, "?g@@YAXXZ"), extra = state_of(report, "?extra@@YAXXZ");
    need(matched_state(f), "f should be matched: " + f);
    need(g == "differing", "g should be differing: " + g);
    need(extra != f && extra != g && extra != "absent", "the right-only symbol needs a label of its own: " + extra);
}
TEST_CASE(rule_b54_a_mapped_symbol_missing_from_a_read_object_is_listed_as_left_only)
{
    TempDir dir;
    const auto report = all_states().image_report_root(dir);
    need(report.contains("not_built") && report["not_built"].dump().find("?h@@YAXXZ") != std::string::npos,
         "h is mapped, its object was read and does not define it; it should be listed: " + report["not_built"].dump());
}
TEST_CASE(rule_b54_a_module_whose_object_was_not_provided_is_not_compared)
{
    TempDir dir;
    const auto report = all_states().image_report_root(dir);
    const auto text = lower(report.dump());
    need(text.find("?k1@@yaxxz") != std::string::npos && text.find("?k2@@yaxxz") != std::string::npos,
         "the symbols of module b should be listed as not compared");
    need(text.find("not compared") != std::string::npos || text.find("not-compared") != std::string::npos,
         "the report should use the label 'not compared' for them");
}
TEST_CASE(rule_b55_only_matched_bytes_count_as_matching)
{
    TempDir dir;
    const auto report = all_states().image_report_root(dir);
    // f is the only matched symbol: 3 bytes. g (differing), h (left-only), extra (right-only), k1 and k2 (not compared) add none.
    const auto matched = report["summary"]["overview_bytes"].value("matched", -1);
    need(matched == 3, "matched bytes should be 3: " + report["summary"]["overview_bytes"].dump());
}
TEST_CASE(rule_b58_symbols_of_a_module_with_no_rebuilt_object_are_not_compared_with_the_reason)
{
    TempDir dir;
    const auto report = all_states().image_report_root(dir);
    const auto text = lower(report.dump());
    need(text.find("no rebuilt object") != std::string::npos, "the reason 'no rebuilt object' should appear");
    need(text.find("?k1@@yaxxz") != std::string::npos, "k1 should be listed");
    // They must not be shown as left-only: the object was never read.
    need(report["not_built"].dump().find("?k1@@YAXXZ") == std::string::npos, "k1 was listed as left-only although no object was read");
}

// ===================================================================================== masks (B29, B68)

namespace {
// f = push ebp / mov ebp,esp / add esp,N / pop ebp / ret; the rebuilt side has N = right_n. A mask may cover the immediate.
Scene add_esp(int left_n, int right_n, bool mask)
{
    Scene s;
    char left_code[64], right_code[64];
    std::snprintf(left_code, sizeof left_code, "55 8B EC 83 C4 %02X 5D C3", left_n);
    std::snprintf(right_code, sizeof right_code, "55 8B EC 83 C4 %02X 5D C3", right_n);
    s.left.fn(f_name, 0, hex(left_code));
    s.rfn(f_name, 0, hex(right_code));
    if (mask) s.left.masks.push_back({f_name, 5, 1});
    return s;
}
}  // namespace

TEST_CASE(rule_b29_a_masked_difference_is_reported_as_masked_and_never_as_matched)
{
    TempDir dir;
    const auto raw = add_esp(4, 8, false).diff(dir, f_name);
    const auto masked = add_esp(4, 8, true).diff(dir, f_name);
    expect_differs(raw, "add esp,8 against add esp,4 with no mask");
    need(masked.parsed(), "no result");
    need(masked.j["strict_percent"] == raw.j["strict_percent"], "the raw score changed under a mask: " + masked.describe());
    need(!masked.matched(), "a masked row was called matched: " + masked.describe());
    need(masked.j.contains("masked_measures") && !masked.j["masked_measures"].is_null(),
         "a score above the raw one needs the masked label, and there is none: " + masked.describe());
}
TEST_CASE(rule_b68_adding_a_mask_to_a_differing_row_leaves_the_raw_state_and_score)
{
    TempDir dir;
    const auto before = add_esp(4, 8, false).diff(dir, f_name);
    const auto after = add_esp(4, 8, true).diff(dir, f_name);
    need(before.parsed() && after.parsed(), "no result");
    need(before.percent() == after.percent() && before.flagged().size() == after.flagged().size() && before.complete() == after.complete(),
         "the raw result changed: " + before.describe() + " against " + after.describe());
}
TEST_CASE(rule_b68_adding_a_mask_to_a_matched_row_changes_nothing)
{
    TempDir dir;
    const auto before = add_esp(4, 4, false).diff(dir, f_name);
    const auto after = add_esp(4, 4, true).diff(dir, f_name);
    expect_same(before, "the row without a mask");
    need(signature(before) == signature(after), "a mask on a matched row changed its result: " + after.describe());
    need(after.j.value("effective_strict_percent", 0.0) == 100.0, "a mask on a matched row changed its effective score");
}
TEST_CASE(rule_b68_a_mask_changes_no_raw_column_of_the_image_report)
{
    TempDir dir;
    const auto before = add_esp(4, 8, false).image_report(dir), after = add_esp(4, 8, true).image_report(dir);
    const auto* a = find_symbol(before, f_name);
    const auto* b = find_symbol(after, f_name);
    need(a && b, "f is missing from a report");
    need((*a)["raw_strict_percent"] == (*b)["raw_strict_percent"], "the raw score of f changed under a mask: " + (*a)["raw_strict_percent"].dump() + " against " + (*b)["raw_strict_percent"].dump());
}

// ===================================================================================== more of Part 1, code comparison

namespace {
std::size_t count_rows(const SymbolDiff& d, int change)
{
    return d.count_change(change);
}
}  // namespace

TEST_CASE(rule_b3_one_inserted_instruction_costs_one_right_only_row)
{
    TempDir dir;
    auto s = fixture_f();
    // push ecx (51) inserted at +0C on the right; the store field moves to +11.
    s.right.sections[0].data = hex("55 8B EC 8B 45 08 50 E8 00 00 00 00 51 83 C4 04 A3 00 00 00 00 5D C3");
    s.right.sections[0].relocs = {{8, g_name, reloc_rel32}, {0x11, "_total", reloc_dir32}};
    const auto d = s.diff(dir, f_name);
    expect_differs(d, "F with push ecx inserted");
    need(d.rows() == 10, "expected 10 rows: " + d.describe());
    need(d.flagged().size() == 1 && d.right_only() == 1, "expected exactly one flagged row, right-only: " + d.describe());
    need(count_rows(d, 0) == 9, "the other 9 rows should be unflagged pairs: " + d.describe());
}

TEST_CASE(rule_b4_a_fully_equal_pair_wins_over_a_same_mnemonic_pair)
{
    TempDir dir;
    const auto d = plain("8B 45 08 8B 4D 0C 8B 55 10 C3", "8B 4D 0C 8B 55 10 C3").diff(dir, f_name);
    expect_differs(d, "mov eax deleted on the right");
    need(d.flagged().size() == 1 && d.left_only() == 1, "only one row should be flagged, left-only: " + d.describe());
    const auto removed = d.flagged().front();
    need(side(removed, "target").find("eax") != std::string::npos, "the removed instruction should be mov eax,[ebp+8]: " + d.describe());
}

TEST_CASE(rule_b26_adding_a_real_difference_never_raises_the_score)
{
    TempDir dir;
    const char* left = "8B 45 08 8B 4D 0C 8B 55 10 C3";
    const auto r1 = plain(left, "8B 4D 0C 8B 55 10 C3").diff(dir, f_name);
    const auto r2 = plain(left, "51 8B 4D 0C 8B 55 10 C3").diff(dir, f_name);
    need(r1.parsed() && r2.parsed(), "no result: " + r1.describe() + " / " + r2.describe());
    need(r2.percent() <= r1.percent(), "one more real difference (push ecx) raised the score from " + std::to_string(r1.percent()) +
                                           " to " + std::to_string(r2.percent()));
    // Applied one at a time to the full left, each step never rises.
    const std::vector<const char*> steps = {"8B 45 08 8B 4D 0C 8B 55 10 C3", "8B 45 08 8B 4D 0C 8B 55 14 C3",
                                            "8B 45 08 8B 4D 10 8B 55 14 C3", "8B 45 0C 8B 4D 10 8B 55 14 C3",
                                            "51 8B 45 0C 8B 4D 10 8B 55 14 C3"};
    double last = 101.0;
    std::string trace;
    for (const auto* step : steps) {
        const auto d = plain(left, step).diff(dir, f_name);
        trace += std::to_string(d.percent()) + " ";
        need(d.parsed() && d.percent() <= last, "the score rose as differences were added: " + trace);
        last = d.percent();
    }
}

TEST_CASE(rule_b27_one_change_costs_less_in_a_larger_function)
{
    TempDir dir;
    auto make = [](int count) {
        Bytes left;
        for (int i = 0; i < count - 1; ++i) append(left, hex("83 C0 01"));
        left.push_back(0xC3);
        Bytes right = left;
        right[2] = 0x02;   // add eax,2 for the first add eax,1
        Scene s;
        s.left.fn(f_name, 0, left);
        s.rfn(f_name, 0, right);
        return s;
    };
    const auto small = make(10).diff(dir, f_name), large = make(100).diff(dir, f_name);
    need(small.parsed() && large.parsed(), "no result");
    need(small.percent() < 100.0 && large.percent() > small.percent(),
         "one replaced immediate: 10 instructions " + std::to_string(small.percent()) + ", 100 instructions " + std::to_string(large.percent()));
}

TEST_CASE(rule_b30_trailing_int3_fill_after_the_code_is_not_part_of_the_score)
{
    TempDir dir;
    Bytes left = hex("55 8B EC 8B 45 08 83 C0 01 5D C3 CC CC CC CC CC");
    Scene s;
    s.left.fn(f_name, 0, left);   // mapped 16 bytes, the last 5 are fill
    s.left.fn(g_name, 0x10, hex("C3"));
    s.rfn(f_name, 0, hex("55 8B EC 8B 45 08 83 C0 01 5D C3"));
    const auto d = s.diff(dir, f_name);
    need(d.parsed(), "no result: " + d.describe());
    need(d.percent() == 100.0 && !d.differing(), "5 bytes of CC after the ret are fill and should leave the function at 100: " + d.describe());
}
TEST_CASE(rule_b30_int3_before_the_ret_is_not_fill)
{
    TempDir dir;
    const auto d = plain("55 8B EC CC 5D C3", "55 8B EC 5D C3").diff(dir, f_name);
    expect_differs(d, "CC before the ret, missing on the right");
}

TEST_CASE(rule_b31_every_flagged_row_states_a_reason)
{
    TempDir dir;
    std::string failures;
    // A flagged row must show where and both values; when both sides read the same, it must also say why.
    auto check_reasons = [&](const std::string& label, const SymbolDiff& d) {
        if (!d.parsed() || d.percent() >= 100.0) { failures += label + ": expected a score under 100: " + d.describe() + "\n"; return; }
        if (d.flagged().empty() && d.j["diagnostics"].empty()) failures += label + ": a score under 100 with no flagged row and no diagnostic\n";
        for (const auto& r : d.flagged()) {
            const auto text = [](std::string t) { const auto colon = t.find(": "); return colon == std::string::npos ? t : t.substr(colon + 2); };
            const bool values_differ = text(side(r, "target")) != text(side(r, "base"));
            // Owner (Q5): an encoding difference has its own note on the row, apart from mapping causes.
            const bool encoding = r.contains("encoding") && r["encoding"].is_string() && !r["encoding"].get<std::string>().empty();
            if (!values_differ && (!r.contains("causes") || r["causes"].empty()) && !encoding)
                failures += label + ": row " + side(r, "target") + " | " + side(r, "base") + " reads the same on both sides and gives no reason\n";
        }
    };
    check_reasons("add esp,8", plain("55 8B EC 83 C4 04 5D C3", "55 8B EC 83 C4 08 5D C3").diff(dir, f_name));
    {
        auto s = fixture_f();
        s.right.sections[0].relocs[0].symbol = "?g@@YGHH@Z";
        check_reasons("call target", s.diff(dir, f_name));
    }
    check_reasons("encoding", plain("33 C0 C3", "31 C0 C3").diff(dir, f_name));
    need(failures.empty(), "rows under 100 without a stated reason:\n" + failures);
}

TEST_CASE(rule_b53_an_undefined_rebuilt_target_is_the_same_by_name)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, hex("A1 00 00 00 00 C3"));
    s.left.datum("_g", Where::Data, 0x30, hex("05 00 00 00"));
    s.left.ref(Where::Text, 1, "_g");
    s.rfn(f_name, 0, hex("A1 00 00 00 00 C3"), {{1, "_g", reloc_dir32}});
    s.undefined("_g");
    expect_same(s.diff(dir, f_name), "mov eax,[_g] with _g undefined in the object");
}

// ===================================================================================== more of Part 3 and Part 4

TEST_CASE(rule_b37_the_row_states_how_much_was_compared)
{
    TempDir dir;
    // Left _a has no stated size and the next mapped symbol is 32 up; right _a is followed by another symbol 24 up.
    Scene s;
    auto& a = s.left.datum("_a", Where::Data, 0x40, seq(1, 32));
    a.size.reset();
    s.left.datum("_next", Where::Data, 0x60, hex("01 02 03 04"));
    s.rdatum("_a", Where::Data, 0x10, seq(1, 24));
    s.rdatum("_after", Where::Data, 0x28, hex("01 02 03 04"));
    const auto d = s.diff(dir, "_a");
    need(d.parsed(), "no result: " + d.describe());
    need(d.j.value("target_bytes", -1) == 32 && d.j.value("base_bytes", -1) == 24,
         "the row should say 24 of 32 left bytes were compared, it says target " + d.j["target_bytes"].dump() + ", base " + d.j["base_bytes"].dump());
    need(!d.matched(), "a comparison of 24 of 32 bytes with a non-zero tail was called matched: " + d.describe());
}

TEST_CASE(rule_b41_a_nonzero_gap_after_a_symbol_is_its_own_entry_and_not_part_of_the_symbol)
{
    TempDir dir;
    Scene s;
    s.left.datum("_a", Where::Data, 0x40, seq(1, 12));                 // hard 12
    s.left.put(Where::Data, 0x4C, hex("DE AD BE EF"));                  // claimed by nobody
    s.left.datum("_next", Where::Data, 0x50, hex("01 02 03 04"));
    s.rdatum("_a", Where::Data, 0, seq(1, 12));
    s.rdatum("_next", Where::Data, 0x0C, hex("01 02 03 04"));   // the rebuilt _a is exactly 12 bytes
    expect_same(s.diff(dir, "_a"), "_a, 12 equal bytes");
    const auto report = s.image_report(dir);
    // An entry of its own: exactly [+0x4C,+0x50), in no symbol's state and not counted as fill.
    bool gap = false;
    for (const auto& e : report["overview"]) {
        const auto state = e.value("state", std::string());
        if (e["rva"].get<std::uint64_t>() == data_rva + 0x4C && e["size"].get<std::uint64_t>() == 4)
            gap = state != "matched" && state != "matching" && state != "differing" && state != "fill" && state != "padding";
    }
    need(gap, "the 4 bytes DE AD BE EF should be a gap entry of their own: " + report["overview"].dump().substr(0, 600));
    const auto* a = find_symbol(report, "_a");
    need(a && matched_state(a->value("state", std::string())),
         "_a should be matched in the image report too: " + (a ? a->value("state", std::string()) + " " + (*a)["diagnostics"].dump() + " " +
                                                                    (*a)["annotations"].dump() : std::string("absent")));
}

TEST_CASE(rule_b45_numbered_constants_pair_by_content_not_by_spelling)
{
    TempDir dir;
    // Left 1.0 then 2.0; right $T5 holds 2.0 and $T6 holds 1.0, each used from the same row of f.
    const Bytes one = hex("00 00 00 00 00 00 F0 3F"), two = hex("00 00 00 00 00 00 00 40");
    Scene s;
    s.left.fn(f_name, 0, hex("DD 05 00 00 00 00 DC 05 00 00 00 00 C3"));
    s.left.datum("$T100", Where::Rdata, 0x40, one);
    s.left.datum("$T101", Where::Rdata, 0x48, two);
    s.left.ref(Where::Text, 2, "$T100");
    s.left.ref(Where::Text, 8, "$T101");
    s.rfn(f_name, 0, hex("DD 05 00 00 00 00 DC 05 00 00 00 00 C3"), {{2, "$T6", reloc_dir32}, {8, "$T5", reloc_dir32}});
    s.rdatum("$T5", Where::Rdata, 0, two, {}, true);
    s.rdatum("$T6", Where::Rdata, 8, one, {}, true);
    expect_same(s.diff(dir, f_name), "f loading 1.0 then adding 2.0 through renumbered constants");
    const auto report = s.image_report(dir);
    need(matched_state(state_of(report, "$T100")) && matched_state(state_of(report, "$T101")),
         "both numbered constants should pair by content and be matched: $T100 " + state_of(report, "$T100") + ", $T101 " + state_of(report, "$T101"));
}
TEST_CASE(rule_b45_constants_used_in_the_other_order_are_not_matched)
{
    TempDir dir;
    const Bytes one = hex("00 00 00 00 00 00 F0 3F"), two = hex("00 00 00 00 00 00 00 40");
    Scene s;
    s.left.fn(f_name, 0, hex("DD 05 00 00 00 00 DC 05 00 00 00 00 C3"));
    s.left.datum("$T100", Where::Rdata, 0x40, one);
    s.left.datum("$T101", Where::Rdata, 0x48, two);
    s.left.ref(Where::Text, 2, "$T100");
    s.left.ref(Where::Text, 8, "$T101");
    // The rebuilt f loads 2.0 and adds 1.0: each constant exists, but in the other row.
    s.rfn(f_name, 0, hex("DD 05 00 00 00 00 DC 05 00 00 00 00 C3"), {{2, "$T5", reloc_dir32}, {8, "$T6", reloc_dir32}});
    s.rdatum("$T5", Where::Rdata, 0, two, {}, true);
    s.rdatum("$T6", Where::Rdata, 8, one, {}, true);
    expect_differs(s.diff(dir, f_name), "f loading 2.0 then adding 1.0");
}

TEST_CASE(rule_b46_a_rebuilt_only_function_is_a_row_and_labels_and_section_symbols_are_not)
{
    TempDir dir;
    Scene s;
    s.left.fn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    s.rfn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    Bytes extra(200, 0x40);
    extra.back() = 0xC3;
    s.rfn("?extra@@YAXXZ", 0x10, extra);
    s.right.symbols.push_back({"$L47", 1, 0x12, 0, 6, "", 2});   // a label inside ?extra, storage class 6
    s.right.symbols.push_back({".file", -2, 0, 0, 103, "", 2});  // a debug record
    const auto report = s.image_report(dir);
    need(report["summary"].value("unpaired", -1) == 1, "expected exactly one rebuilt-only row (?extra): " + report["summary"].dump());
    need(state_of(report, "?extra@@YAXXZ") != "absent", "the rebuilt-only function should be listed");
    need(state_of(report, "$L47") == "absent" && state_of(report, ".file") == "absent" && state_of(report, ".text") == "absent",
         "labels, debug records and section symbols should not be rows");
}

namespace {
// An object whose only section is a COMDAT (selection ANY) holding ?get@Foo@@QBEHXZ.
CoffObject comdat_object(const char* code)
{
    CoffObject o;
    CoffSection text;
    text.name = ".text";
    text.flags = flag_code | flag_align16;
    text.data = hex(code);
    text.comdat_selection = 2;
    o.sections.push_back(text);
    o.symbols.push_back({"?get@Foo@@QBEHXZ", 1, 0, 0x20, 2, "", 2});
    return o;
}
}  // namespace
TEST_CASE(rule_b48_the_discarded_copy_of_a_comdat_is_not_a_rebuilt_only_row)
{
    TempDir dir;
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn("?get@Foo@@QBEHXZ", 0, hex("8B 01 C3"), "a");
    s.left.fn("?other@@YAXXZ", 0x20, hex("33 C0 C3"), "b");
    s.right = comdat_object("8B 01 C3");
    auto b = comdat_object("8B 01 C3");
    b.sections.push_back({".text", hex("33 C0 C3"), flag_code | flag_align16});
    b.symbols.push_back({"?other@@YAXXZ", 2, 0, 0x20, 2, "", 2});
    s.other_objects.push_back({"b", b});
    const auto report = s.image_report_root(dir);
    need(matched_state(state_of(report, "?get@Foo@@QBEHXZ")), "?get should be compared with a's copy and match: " + state_of(report, "?get@Foo@@QBEHXZ"));
    need(report["summary"].value("unpaired", -1) == 0, "b's discarded copy of the COMDAT became a rebuilt-only row: " + report["summary"].dump().substr(0, 400));
}

TEST_CASE(rule_b56_a_byte_under_two_rows_counts_once_in_the_worse_state)
{
    TempDir dir;
    // _a and _b share 16 bytes at one address; _a matches, _b differs everywhere. f matches, 3 bytes.
    Scene s;
    s.left.fn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    s.left.datum("_a", Where::Data, 0x40, seq(1, 16));
    s.left.datum("_b", Where::Data, 0x40, seq(1, 16));
    s.rfn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    s.rdatum("_a", Where::Data, 0, seq(1, 16));
    s.rdatum("_b", Where::Data, 0x10, seq(2, 16));
    const auto report = s.image_report(dir);
    const auto& bytes = report["summary"]["overview_bytes"];
    need(bytes.value("matched", -1) == 3, "only f's 3 bytes are matched; the shared 16 count as differing: " + bytes.dump());
    need(bytes.value("differing", -1) == 16, "the shared 16 bytes should count once, as differing: " + bytes.dump());
    std::int64_t total = 0;
    for (const auto& [k, v] : bytes.items()) total += v.get<std::int64_t>();
    need(total == 0x600, "the buckets should add up to the 0x600 section bytes, they add up to " + std::to_string(total));
}
TEST_CASE(rule_b56_a_differing_symbol_is_not_counted_in_a_matching_bucket_of_the_unit_report)
{
    TempDir dir;
    Scene s;
    s.left.fn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    s.left.fn("?g@@YAXXZ", 0x20, hex("33 C0 C3"));
    s.rfn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    s.rfn("?g@@YAXXZ", 0x20, hex("33 C1 C3"));   // a real difference
    const auto w = s.write(dir);
    const auto objects = w.directory / "objects";
    std::filesystem::create_directories(objects);
    std::filesystem::copy_file(w.object, objects / w.object.filename());
    const auto run = run_cli(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--all",
                                   "--rebuilt-root", objects.string(), "--format", "json"});
    json report;
    try { report = parse_json_output(run.output); } catch (const std::exception&) {}
    need(!report.is_null(), "no result: " + run.output.substr(0, 300));
    std::string g_state = "absent";
    for (const auto& x : report["symbols"]) if (x.value("name", std::string()) == "?g@@YAXXZ") g_state = x.value("state", std::string("?"));
    need(g_state != "exact" && g_state != "matched" && g_state != "extent-unconfirmed" && g_state != "bytes-match",
         "?g@@YAXXZ differs in a byte, yet its state is '" + g_state + "', a bucket that reads as matching");
    const auto& states = report["summary"]["states"];
    need(states.value("extent-unconfirmed", -1) + states.value("bytes-match", 0) + states.value("exact", -1) <= 1,
         "the differing g was counted with the matching rows: " + states.dump());
}

TEST_CASE(rule_b57_the_units_add_up_to_the_image)
{
    TempDir dir;
    auto s = all_states();
    s.left.fn("?m@@YAXXZ", 0xA0, hex("33 C0 C3"), "b");
    Scene b;
    b.rfn("?k1@@YAXXZ", 0, hex("33 C0 C3"));
    b.rfn("?k2@@YAXXZ", 0x20, hex("33 C2 C3"));
    b.rfn("?m@@YAXXZ", 0x40, hex("33 C0 C3"));
    s.other_objects.push_back({"b", b.right});
    const auto w = s.write(dir);
    const auto objects = w.directory / "objects";
    std::filesystem::create_directories(objects);
    std::filesystem::copy_file(w.object, objects / w.object.filename());
    std::filesystem::copy_file(w.directory / "b.obj", objects / "b.obj");
    const auto run = run_cli(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--all",
                                   "--rebuilt-root", objects.string(), "--format", "json"});
    json report;
    try { report = parse_json_output(run.output); } catch (const std::exception&) {}
    need(!report.is_null() && report["units"].size() == 2, "expected two units: " + run.output.substr(0, 300));
    double denominator = 0, weight = 0, matched = 0;
    for (const auto& u : report["units"]) {
        denominator += u["summary"]["denominator"].get<double>();
        weight += u["summary"]["code"]["strict_weight"].get<double>() + u["summary"]["data"]["strict_weight"].get<double>();
        matched += u["summary"]["code"]["fully_matched_bytes"].get<double>() + u["summary"]["data"]["fully_matched_bytes"].get<double>();
    }
    const auto& image = report["summary"];
    need(denominator == image["denominator"].get<double>(), "the units' denominators add up to " + std::to_string(denominator) + ", the image says " + image["denominator"].dump());
    need(std::fabs(weight - (image["code"]["strict_weight"].get<double>() + image["data"]["strict_weight"].get<double>())) < 1e-9,
         "the units' weights do not add up to the image's: " + std::to_string(weight) + " against " + image.dump().substr(0, 300));
    need(matched == image["code"]["fully_matched_bytes"].get<double>() + image["data"]["fully_matched_bytes"].get<double>(),
         "the units' matched bytes do not add up to the image's");
    need(image["strict_percent"].get<double>() < 100.0, "an image with differing and missing symbols shows 100");
}

TEST_CASE(rule_b59_a_relocation_of_an_unknown_type_fails_one_row_and_the_others_still_compare)
{
    TempDir dir;
    auto make = [](std::uint16_t type) {
        Scene s;
        s.left.fn("?bad@@YAXXZ", 0, hex("E8 00 00 00 00 C3"));
        s.left.fn("?good@@YAXXZ", 0x20, hex("33 C0 C3"));
        s.left.ref(Where::Text, 1, "?good@@YAXXZ", 0, true);
        s.rfn("?bad@@YAXXZ", 0, hex("E8 00 00 00 00 C3"), {{1, "?good@@YAXXZ", type}});
        s.rfn("?good@@YAXXZ", 0x20, hex("33 C0 C3"));
        return s;
    };
    const auto control = make(reloc_rel32).image_report(dir);
    need(matched_state(state_of(control, "?good@@YAXXZ")) && matched_state(state_of(control, "?bad@@YAXXZ")),
         "fixture: with a REL32 both should match: " + state_of(control, "?good@@YAXXZ") + ", " + state_of(control, "?bad@@YAXXZ"));
    json report;
    try { report = make(0x99).image_report(dir); } catch (const std::exception& e) { need(false, std::string("the run did not finish with a report: ") + e.what()); }
    need(matched_state(state_of(report, "?good@@YAXXZ")), "?good@@YAXXZ should still be compared and matched: " + state_of(report, "?good@@YAXXZ"));
    const auto bad = state_of(report, "?bad@@YAXXZ");
    need(bad != "absent" && !matched_state(bad), "?bad@@YAXXZ should have a row of its own that is not matched: " + bad);
    need(lower(report.dump()).find("0x99") != std::string::npos || lower(report.dump()).find("153") != std::string::npos,
         "the reason should name the unknown relocation type 0x99");
}

TEST_CASE(rule_b60_the_same_inputs_give_the_same_report)
{
    TempDir dir;
    const auto s = all_states();
    auto first = s.image_report_root(dir), second = s.image_report_root(dir);
    // Paths differ between the two scene folders; compare what the comparison found.
    need(first["summary"] == second["summary"] && first["symbols"] == second["symbols"] && first["overview"] == second["overview"],
         "two runs over the same inputs gave different results");
}

TEST_CASE(rule_b61_a_row_limit_does_not_change_the_totals)
{
    TempDir dir;
    const auto s = big_function(true);
    const auto full = s.diff(dir, f_name), limited = s.diff(dir, f_name, {"--row-limit", "5"});
    need(full.parsed() && limited.parsed(), "no result: " + limited.describe());
    need(limited.rows() <= 5, "the row limit was not applied: " + std::to_string(limited.rows()) + " rows");
    need(full.percent() == limited.percent() && full.complete() == limited.complete(),
         "the row limit changed the score: " + full.describe() + " against " + limited.describe());
    need(limited.j.value("row_count", -1) == full.j.value("row_count", -2), "the row limit changed the row count: " +
         limited.j["row_count"].dump() + " against " + full.j["row_count"].dump());
    need(!limited.j.value("rows_complete", true), "a limited row list should say it is not complete");
}

// ===================================================================================== batch 4

// ------------------------------------------------------------------------------------- B6: the exact operand

namespace {
// Keys on a flagged row that say which operand differs.
std::string operand_flags(const json& row)
{
    std::string out;
    for (const auto& [k, v] : row.items())
        if (k.find("operand") != std::string::npos && !v.is_null() && !(v.is_array() && v.empty())) out += k + "=" + v.dump() + " ";
    return out;
}
}  // namespace

TEST_CASE(rule_b6_operand_comparison_flags_the_exact_operand)
{
    TempDir dir;
    struct Line { const char* left; const char* right; const char* operand; };
    const Line lines[] = {
        {"8B 45 08", "8B 4D 08", "destination register"},
        {"83 C4 04", "83 C4 08", "immediate"},
        {"8B 45 08", "8B 45 0C", "displacement"},
        {"C7 45 FC 00 00 00 00", "66 C7 45 FC 00 00", "operand size"},
        {"8B 01", "8B 41 04", "addressing"},
    };
    std::string failures;
    for (const auto& l : lines) {
        const auto d = plain((std::string(l.left) + " C3").c_str(), (std::string(l.right) + " C3").c_str()).diff(dir, f_name);
        const auto flagged = d.flagged();
        if (flagged.size() != 1) { failures += std::string(l.left) + ": expected one flagged row: " + d.describe() + "\n"; continue; }
        if (operand_flags(flagged.front()).empty())
            failures += std::string(l.left) + " against " + l.right + ": the row is flagged as a whole; nothing says the " + l.operand +
                        " is the operand that differs: " + flagged.front().dump().substr(0, 200) + "\n";
    }
    need(failures.empty(), failures);
}

// ------------------------------------------------------------------------------------- B16: same thing, different spelling

TEST_CASE(rule_b16_a_double_constant_under_two_spellings_is_the_same)
{
    TempDir dir;
    const auto one = hex("00 00 00 00 00 00 F0 3F");
    Scene s;
    s.left.fn(f_name, 0, hex("DD 05 00 00 00 00 C3"));
    s.left.datum("__real@3ff0000000000000", Where::Rdata, 0x40, one);
    s.left.ref(Where::Text, 2, "__real@3ff0000000000000");
    s.rfn(f_name, 0, hex("DD 05 00 00 00 00 C3"), {{2, "__real@8@3fff8000000000000000", reloc_dir32}});
    s.rdatum("__real@8@3fff8000000000000000", Where::Rdata, 0, one, {}, true);
    const auto d = s.diff(dir, f_name);
    expect_same(d, "fld qword ptr through two spellings of 1.0");
    const auto text = d.j.dump();
    need(text.find("__real@3ff0000000000000") != std::string::npos && text.find("__real@8@3fff8000000000000000") != std::string::npos,
         "both spellings should be visible in the result");
}
TEST_CASE(rule_b16_a_string_constant_under_two_hashes_is_the_same)
{
    TempDir dir;
    const auto hello = text_bytes("hello");
    Scene s;
    s.left.fn(f_name, 0, hex("68 00 00 00 00 C3"));
    s.left.datum("??_C@_05AAAA@hello?$AA@", Where::Rdata, 0x40, hello);
    s.left.ref(Where::Text, 1, "??_C@_05AAAA@hello?$AA@");
    s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "??_C@_05BBBB@hello?$AA@", reloc_dir32}});
    s.rdatum("??_C@_05BBBB@hello?$AA@", Where::Rdata, 0, hello, {}, true);
    expect_same(s.diff(dir, f_name), "push of hello through two hashed names");
}
TEST_CASE(rule_b16_a_float_load_against_a_double_load_of_one_is_differing)
{
    TempDir dir;
    Scene s;
    s.left.fn(f_name, 0, hex("D9 05 00 00 00 00 C3"));
    s.left.datum("__real@3f800000", Where::Rdata, 0x40, hex("00 00 80 3F"));
    s.left.ref(Where::Text, 2, "__real@3f800000");
    s.rfn(f_name, 0, hex("DD 05 00 00 00 00 C3"), {{2, "__real@3ff0000000000000", reloc_dir32}});
    s.rdatum("__real@3ff0000000000000", Where::Rdata, 0, hex("00 00 00 00 00 00 F0 3F"));
    expect_differs(s.diff(dir, f_name), "fld dword 1.0f against fld qword 1.0");
}

// ------------------------------------------------------------------------------------- B62: warnings are never buried

namespace {
// B2's disagreement: the mapping says the call at +8 goes to h, the bytes reach g.
Scene disagreement(bool mask)
{
    Scene s;
    s.left.fn(f_name, 0, f_code);
    s.left.fn(g_name, 0x100, hex("C3"));
    s.left.fn(h_name, 0x200, hex("C3"));
    s.left.datum("_total", Where::Data, 0x30, hex("00 00 00 00"));
    s.left.ref(Where::Text, 8, h_name, 0, true, g_name);
    s.left.ref(Where::Text, 0x10, "_total");
    s.rfn(f_name, 0, f_code, {{8, h_name, reloc_rel32}, {0x10, "_total", reloc_dir32}});
    s.rfn(g_name, 0x100, hex("C3"));
    s.rfn(h_name, 0x200, hex("C3"));
    if (mask) s.left.masks.push_back({f_name, 8, 4});
    return s;
}
// Warning counts anywhere in a summary object: keys that name warnings or diagnostics.
std::int64_t warning_count(const json& summary)
{
    std::int64_t n = 0;
    if (!summary.is_object()) return 0;
    for (const auto& [k, v] : summary.items()) {
        const auto key = lower(k);
        if ((key.find("warning") != std::string::npos || key.find("diagnostic") != std::string::npos || key.find("attention") != std::string::npos) &&
            v.is_number_integer())
            n += v.get<std::int64_t>();
        else if (v.is_object()) n += warning_count(v);
    }
    return n;
}
}  // namespace

TEST_CASE(rule_b62_a_warning_shows_on_its_row_and_is_counted_at_module_and_image_level_under_a_mask)
{
    TempDir dir;
    std::string failures;
    for (const bool mask : {false, true}) {
        const auto s = disagreement(mask);
        const auto label = std::string(mask ? "with a mask over the field" : "with no mask");
        const auto d = s.diff(dir, f_name);
        if (!d.has_diagnostics()) failures += label + ": no warning on f's row: " + d.describe() + "\n";
        const auto w = s.write(dir);
        const auto objects = w.directory / "objects";
        std::filesystem::create_directories(objects);
        std::filesystem::copy_file(w.object, objects / "a.obj");
        const auto run = run_cli(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--all",
                                       "--rebuilt-root", objects.string(), "--format", "json"});
        json report;
        try { report = parse_json_output(run.output); } catch (const std::exception&) {}
        if (report.is_null()) { failures += label + ": no unit report: " + run.output.substr(0, 200) + "\n"; continue; }
        if (warning_count(report["summary"]) < 1) failures += label + ": the image summary counts no warning: " + report["summary"].dump().substr(0, 3000) + "\n";
        bool unit = false;
        for (const auto& u : report["units"]) unit = unit || warning_count(u["summary"]) >= 1;
        if (!unit) failures += label + ": the module's summary counts no warning\n";
    }
    need(failures.empty(), failures);
}
TEST_CASE(rule_b62_a_row_limit_does_not_hide_the_warning_count)
{
    TempDir dir;
    const auto s = disagreement(false);
    const auto full = s.diff(dir, f_name), limited = s.diff(dir, f_name, {"--row-limit", "1"});
    need(full.has_diagnostics(), "fixture: no warning on f: " + full.describe());
    need(limited.parsed() && limited.has_diagnostics() && limited.j["diagnostics"].size() == full.j["diagnostics"].size(),
         "with the rows cut to 1 the warning is gone or fewer: " + limited.describe());
}

// ------------------------------------------------------------------------------------- B28, B65, B70: both directions

namespace {
// The left side built from an object, as Part 6 allows: its sections at the left's section starts, its symbols as mapped
// symbols (each sized up to the next symbol or the section end), and its relocations as mapped references.
Left left_from(const CoffObject& o)
{
    Left left;
    std::vector<Where> where_of;
    for (const auto& sec : o.sections) {
        const auto base = sec.name.substr(0, sec.name.find('$'));
        where_of.push_back(base == ".text" ? Where::Text : base == ".rdata" ? Where::Rdata : base == ".bss" ? Where::Bss : Where::Data);
    }
    for (std::size_t i = 0; i < o.sections.size(); ++i)
        if (where_of[i] != Where::Bss) left.put(where_of[i], 0, o.sections[i].data);
    for (const auto& sym : o.symbols) {
        if (sym.section <= 0 || sym.storage == 6 || sym.storage == 103) continue;
        const auto& sec = o.sections[std::size_t(sym.section - 1)];
        std::uint32_t end = sec.bss_size ? sec.bss_size : std::uint32_t(sec.data.size());
        for (const auto& other : o.symbols)
            if (other.section == sym.section && other.value > sym.value && other.value < end) end = other.value;
        const auto w = where_of[std::size_t(sym.section - 1)];
        if (w == Where::Bss) {
            left.bss(sym.name, std::uint32_t(left.data.size()) + sym.value, end - sym.value);
            continue;
        }
        left.symbols.push_back({sym.name, w, sym.value, end - sym.value, sym.type == 0x20, "a", sym.storage == 3});
    }
    for (std::size_t i = 0; i < o.sections.size(); ++i)
        for (const auto& r : o.sections[i].relocs) {
            const auto& data = o.sections[i].data;
            std::int64_t addend = std::int32_t(std::uint32_t(data[r.offset]) | std::uint32_t(data[r.offset + 1]) << 8 |
                                               std::uint32_t(data[r.offset + 2]) << 16 | std::uint32_t(data[r.offset + 3]) << 24);
            left.ref(where_of[i], r.offset, r.symbol, addend, r.type == reloc_rel32);
        }
    return left;
}
// Fixture F as an object: f calls g and stores to _total, all three defined here. `insert` adds 51 (push ecx) at +0C.
// Symbols sit back to back, so "up to the next symbol" in left_from is each one's exact size.
CoffObject fixture_f_object(bool insert)
{
    Scene s;
    Bytes code = f_code;
    std::vector<CoffReloc> relocs{{8, g_name, reloc_rel32}, {0x10, "_total", reloc_dir32}};
    if (insert) {
        code.insert(code.begin() + 0x0C, 0x51);
        relocs[1].offset = 0x11;
    }
    s.rfn(f_name, 0, code, relocs);
    s.rfn(g_name, std::uint32_t(code.size()), hex("C3"));
    s.rdatum("_total", Where::Data, 0, hex("00 00 00 00"));
    return s.right;
}
SymbolDiff both_ways(const TempDir& dir, const CoffObject& left_object, const CoffObject& right_object, const std::string& symbol)
{
    Scene s;
    s.left = left_from(Scene::prune(left_object));
    s.right = right_object;
    return s.diff(dir, symbol);
}
std::vector<std::pair<int, int>> flagged_places(const SymbolDiff& d)
{
    std::vector<std::pair<int, int>> out;
    for (const auto& r : d.flagged())
        out.push_back({r["target_offset"].is_number() ? r["target_offset"].get<int>() : -1, r["base_offset"].is_number() ? r["base_offset"].get<int>() : -1});
    return out;
}
}  // namespace

TEST_CASE(rule_b70_an_object_compared_with_a_left_side_built_from_itself_is_matched_everywhere)
{
    TempDir dir;
    const auto object = fixture_f_object(false);
    std::string failures;
    for (const auto* name : {f_name, g_name, "_total"}) {
        const auto d = both_ways(dir, object, object, name);
        if (!d.matched() || d.percent() != 100.0) failures += std::string(name) + ": " + d.describe() + "\n";
    }
    need(failures.empty(), "self-comparison should be matched at 100 with no warnings:\n" + failures);
}
TEST_CASE(rule_b70_renumbering_shuffling_constants_and_inserting_unrelated_data_change_nothing)
{
    TempDir dir;
    auto make = [](const std::string& first, const std::string& second, bool swapped, bool padded) {
        Scene s;
        s.rfn(f_name, 0, hex("DD 05 00 00 00 00 DC 05 00 00 00 00 A3 00 00 00 00 C3"),
              {{2, first, reloc_dir32}, {8, second, reloc_dir32}, {0x0D, "_total", reloc_dir32}});
        s.rdatum(first, Where::Rdata, swapped ? 8 : 0, hex("00 00 00 00 00 00 F0 3F"), {}, true);
        s.rdatum(second, Where::Rdata, swapped ? 0 : 8, hex("00 00 00 00 00 00 00 40"), {}, true);
        if (padded) s.rdatum("_unrelated", Where::Data, 0, Bytes(16, 0x5A));
        s.rdatum("_total", Where::Data, padded ? 16 : 0, hex("00 00 00 00"));
        return s.right;
    };
    const auto base = make("$T1", "$T2", false, false);
    const auto self = both_ways(dir, base, base, f_name);
    need(self.matched(), "fixture: self-comparison of f is not matched: " + self.describe());
    std::string failures;
    const auto renumbered = both_ways(dir, base, make("$T1001", "$T1002", false, false), f_name);
    if (signature(renumbered) != signature(self)) failures += "adding 1000 to every number: " + renumbered.describe() + "\n";
    const auto shuffled = both_ways(dir, base, make("$T1", "$T2", true, false), f_name);
    if (signature(shuffled) != signature(self)) failures += "shuffling the constants in .rdata: " + shuffled.describe() + "\n";
    const auto padded = both_ways(dir, base, make("$T1", "$T2", false, true), f_name);
    if (signature(padded) != signature(self)) failures += "16 unrelated bytes at the start of .data: " + padded.describe() + "\n";
    need(failures.empty(), "these changes on the right changed f's result:\n" + failures);
}

TEST_CASE(rule_b65_swapping_sides_mirrors_rows_and_states)
{
    TempDir dir;
    const auto a = fixture_f_object(false), b = fixture_f_object(true);
    const auto ab = both_ways(dir, a, b, f_name), ba = both_ways(dir, b, a, f_name);
    need(ab.parsed() && ba.parsed(), "no result: " + ab.describe() + " / " + ba.describe());
    need(ab.differing() && ba.differing(), "both directions should be differing: " + ab.describe() + " / " + ba.describe());
    need(ab.right_only() == 1 && ab.left_only() == 0, "A against B: one right-only row: " + ab.describe());
    need(ba.left_only() == 1 && ba.right_only() == 0, "B against A: one left-only row: " + ba.describe());
    const auto pa = flagged_places(ab), pb = flagged_places(ba);
    need(pa.size() == 1 && pb.size() == 1 && pa[0].second == 0x0C && pb[0].first == 0x0C,
         "the inserted push ecx should be at +0C in both directions: " + ab.describe() + " / " + ba.describe());
}

TEST_CASE(rule_b28_swapping_sides_keeps_the_state_and_the_flagged_row)
{
    TempDir dir;
    auto object = [](bool relocated) {
        Scene s;
        if (relocated) s.rfn(f_name, 0, hex("68 00 00 00 00 C3"), {{1, "_g", reloc_dir32}});
        else s.rfn(f_name, 0, hex("68 05 00 00 00 C3"));
        s.rdatum("_g", Where::Data, 0, hex("07 00 00 00"));
        return s.right;
    };
    const auto number = object(false), pointer = object(true);
    const auto ab = both_ways(dir, number, pointer, f_name), ba = both_ways(dir, pointer, number, f_name);
    need(ab.differing() && ba.differing(), "push 5 against push OFFSET _g should differ both ways: " + ab.describe() + " / " + ba.describe());
    need(flagged_places(ab) == flagged_places(ba) && flagged_places(ab).size() == 1,
         "the same row (+0) should be flagged both ways: " + ab.describe() + " / " + ba.describe());
}

int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }
