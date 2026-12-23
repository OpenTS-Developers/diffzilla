#include "diff_image_layout.hpp"
#include "discovery_fixture.hpp"
#include <iostream>
#include <stdexcept>
#include <vector>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
// A .text section at 0x1000, whose file data starts at 0x200, filled with non-fill bytes.
struct Fixture {
    std::vector<std::byte> bytes = testing::switch_bytes();
    Fixture() { std::fill(bytes.begin() + 0x200, bytes.begin() + 0x400, std::byte{0x41}); }
    void set(std::uint32_t rva, std::uint32_t size, unsigned value)
    {
        std::fill_n(bytes.begin() + 0x200 + (rva - 0x1000), size, std::byte(value));
    }
    d::LayoutOutcome check(d::LayoutRow row, std::vector<d::LayoutStart> starts = {},
                           std::vector<d::LayoutRow> others = {}, bool interior = false) const
    {
        const auto image = parse_pe(bytes);
        std::vector<d::LayoutRow> rows{row};
        rows.insert(rows.end(), others.begin(), others.end());
        return d::image_layout_check(image, rows, starts, [&](const d::LayoutStart&) { return interior; }).front();
    }
};
d::LayoutRow code(std::uint32_t rva, std::uint32_t size)
{
    d::LayoutRow row;
    row.rva = rva;
    row.size = row.base_size = size;
    row.code = true;
    row.alignment = 16;
    row.symbol_id = "this";
    return row;
}
d::LayoutRow data(std::uint32_t rva, std::uint32_t size)
{
    auto row = code(rva, size);
    row.code = false;
    row.stated = true;
    return row;
}
void code_needs_a_real_last_byte_and_the_same_size()
{
    Fixture f;
    f.set(0x104c, 4, 0xcc);
    const auto next = d::LayoutStart{0x1050, "next", "next"};
    auto outcome = f.check(code(0x1000, 0x4c), {next});
    need(outcome.fit == d::LayoutFit::Fits && outcome.fill == 4 && outcome.settles, "Code with fill up to an aligned neighbour settles");
    need(outcome.next_rva == 0x1050u && outcome.next_name == "next", "The neighbour is named");
    // Any size down to the last real byte would fit: a fill last byte shows this one isn't it.
    f.set(0x104b, 1, 0xcc);
    outcome = f.check(code(0x1000, 0x4c), {next});
    need(outcome.fit == d::LayoutFit::Fits && !outcome.settles, "A last fill byte can't settle a size");
    f.set(0x104b, 1, 0xc3);
    auto other_size = code(0x1000, 0x4c);
    other_size.base_size = 0x48;
    need(!f.check(other_size, {next}).settles, "Sides that disagree can't settle a size");
    // Something other than fill in the gap isn't fill, and proves nothing.
    f.set(0x104e, 1, 0x55);
    need(f.check(code(0x1000, 0x4c), {next}).fit == d::LayoutFit::NotProved, "Real bytes in the gap aren't fill");
}
void the_last_instruction_decides_what_the_last_byte_is()
{
    Fixture f;
    const auto next = d::LayoutStart{0x1050, "next", "next"};
    f.set(0x104c, 4, 0x90);
    const auto ending = [&](std::vector<unsigned> tail) {
        // Single-byte instructions up to the tail, so the walk reaches it in step.
        f.set(0x1000, 0x4c, 0x41);
        auto at = std::uint32_t(0x104c - tail.size());
        for (const auto value : tail) f.set(at++, 1, value);
        return f.check(code(0x1000, 0x4c), {next});
    };
    need(ending({0x5e, 0xc2, 0x04, 0x00}).settles, "ret 4 ends in a zero that belongs to it");
    need(ending({0xe9, 0x10, 0x00, 0x00, 0x00}).settles, "A jump ends in a zero that belongs to it");
    need(ending({0x68, 0x00, 0x10, 0x40, 0x00}).settles, "A pushed address ends in a zero that belongs to it");
    need(!ending({0xc3, 0x00}).settles, "A zero after ret starts nothing that fits, so it's fill");
    need(!ending({0xc3, 0x00, 0x00}).settles, "Two zeros decode as an instruction, but they're still fill");
    need(!ending({0xc3, 0x90}).settles, "A nop after ret is fill");
    need(!ending({0xc3, 0xcc}).settles, "int3 after ret is fill");
    // An instruction running past the end says the walk isn't in step here, so nothing is settled.
    need(!ending({0xe8, 0x10, 0x00, 0x00}).settles, "A truncated call doesn't settle a size");
}
void a_watcom_gap_is_fill()
{
    Fixture f;
    const auto check = [&](std::initializer_list<unsigned> gap, std::string_view toolchain) {
        f.set(0x104b, 1, 0xc3);
        std::uint32_t at = 0x104c;
        for (const auto value : gap) f.set(at++, 1, value);
        const auto image = parse_pe(f.bytes);
        return d::image_layout_check(image, std::vector<d::LayoutRow>{code(0x1000, 0x4c)}, std::vector<d::LayoutStart>{{0x1050, "next", "next"}},
                                     [](const d::LayoutStart&) { return false; }, toolchain).front().fit == d::LayoutFit::Fits;
    };
    need(check({0x8d, 0x54, 0x22, 0x00}, "watcom10.6"), "Library fill up to a multiple of 16");
    need(!check({0x8d, 0x54, 0x22, 0x01}, "watcom10.6"), "An instruction that does something is no fill");
    need(!check({0x8d, 0x54, 0x22, 0x00}, "msvc6"), "A Microsoft project has other fill");
}
void data_needs_a_stated_size_and_zero_fill()
{
    Fixture f;
    f.set(0x1044, 12, 0);
    const auto next = d::LayoutStart{0x1050, "next", "next"};
    auto outcome = f.check(data(0x1000, 0x44), {next});
    need(outcome.fit == d::LayoutFit::Fits && outcome.fill == 12 && outcome.settles, "Stated data with zero fill settles");
    auto guessed = data(0x1000, 0x44);
    guessed.stated = false;
    outcome = f.check(guessed, {next});
    need(outcome.fit == d::LayoutFit::Fits && !outcome.settles, "Fitting alone doesn't settle data");
    f.set(0x1044, 1, 0xcc);
    need(f.check(data(0x1000, 0x44), {next}).fit == d::LayoutFit::NotProved, "CC isn't data fill");
}
void one_rebuilt_section_uses_the_compilers_gap_not_alignment()
{
    Fixture f;
    // A 4-byte symbol with the next at +4: 4 isn't a multiple of the section's 16, and it still fits.
    auto first = data(0x1000, 4);
    first.input = "o.obj";
    first.section = 3;
    auto second = data(0x1004, 4);
    second.symbol_id = "next";
    second.input = "o.obj";
    second.section = 3;
    second.value = 4;
    auto outcome = f.check(first, {{0x1004, "next", "next"}}, {second});
    need(outcome.fit == d::LayoutFit::Fits && outcome.fill == 0 && outcome.settles, "Neighbours in one section fit by their own gap");
    // The original leaves a gap the compiler didn't: that's mapping work.
    f.set(0x1004, 28, 0);
    outcome = f.check(first, {{0x1020, "next", "next"}}, {second});
    need(outcome.fit == d::LayoutFit::Hole && outcome.amount == 28 && outcome.expected_gap == 0u, "A wider gap than the compiler's is a hole");
}
void what_does_not_fit_is_a_finding()
{
    Fixture f;
    auto outcome = f.check(data(0x1000, 0x20), {{0x1010, "next", "next"}});
    need(outcome.fit == d::LayoutFit::Overlap && outcome.amount == 0x10 && outcome.next_name == "next" && !outcome.settles,
         "Something starting inside a known size is an overlap");
    // A declared view, or a label, is part of the symbol. So is something at the same address.
    need(f.check(data(0x1000, 0x20), {{0x1010, "view", "view"}}, {}, true).fit != d::LayoutFit::Overlap, "An interior start isn't an overlap");
    need(f.check(data(0x1000, 0x20), {{0x1000, "same", "same"}}).fit != d::LayoutFit::Overlap, "A shared address isn't an overlap");
    // A guess always reaches the next thing, so it can't overlap or leave a hole.
    auto guessed = code(0x1000, 0x20);
    need(f.check(guessed, {{0x1010, "next", "next"}}).fit == d::LayoutFit::NotProved, "A guessed size has no finding");
    f.set(0x1010, 0x30, 0);
    outcome = f.check(data(0x1000, 0x10), {{0x1040, "next", "next"}});
    need(outcome.fit == d::LayoutFit::Hole && outcome.amount == 0x30 && outcome.alignment == 16u, "A gap past the alignment is a hole");
    outcome = f.check(data(0x1000, 0x10), {{0x1018, "next", "next"}});
    need(outcome.fit == d::LayoutFit::NotProved, "A misaligned neighbour within the alignment proves nothing either way");
}
void the_end_of_a_section_and_bss()
{
    Fixture f;
    f.set(0x1100, 0x100, 0);
    auto outcome = f.check(data(0x1000, 0x100));
    need(outcome.fit == d::LayoutFit::Fits && outcome.fill == 0x100 && outcome.next_rva == std::nullopt && outcome.settles,
         "Nothing but fill to the section's end fits");
    // BSS has no bytes, so a stated size and position are all it can pass on.
    auto reserved = data(0x1000, 0x10);
    reserved.bss = true;
    outcome = f.check(reserved, {{0x1010, "next", "next"}});
    need(outcome.fit == d::LayoutFit::Fits && outcome.settles, "Stated BSS settles on position");
    reserved.stated = false;
    need(!f.check(reserved, {{0x1010, "next", "next"}}).settles, "Unstated BSS stays unsettled");
}
void a_link_row_places_its_neighbour_and_has_no_outcome()
{
    Fixture f;
    f.set(0x1000, 0x20, 0);
    // A 4-byte symbol, then a link row 4 bytes on, in a section aligned to 8: the gap is the next section's alignment.
    auto first = data(0x1000, 4);
    first.alignment = 4;
    auto linked = data(0x1008, 0x40);
    linked.symbol_id = "next";
    linked.alignment = 8;
    linked.neighbour_only = true;
    const auto image = parse_pe(f.bytes);
    const std::vector<d::LayoutRow> rows{first, linked};
    const std::vector<d::LayoutStart> starts{{0x1008, "next", "next"}};
    const auto outcomes = d::image_layout_check(image, rows, starts, [](const d::LayoutStart&) { return false; });
    need(outcomes[0].fit == d::LayoutFit::Fits && outcomes[0].fill == 4 && outcomes[0].settles && outcomes[0].alignment == 8u,
         "A link row's alignment places the row before it");
    need(outcomes[1].fit == d::LayoutFit::NotProved && !outcomes[1].settles, "A link row gets no outcome of its own");
    // Without it, the first row's own alignment reads the same gap as a hole.
    need(f.check(first, {{0x1008, "next", "next"}}).fit == d::LayoutFit::Hole, "The gap needs the link row to explain it");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"code_needs_a_real_last_byte_and_the_same_size", code_needs_a_real_last_byte_and_the_same_size},
        {"the_last_instruction_decides_what_the_last_byte_is", the_last_instruction_decides_what_the_last_byte_is},
        {"a_watcom_gap_is_fill", a_watcom_gap_is_fill},
        {"data_needs_a_stated_size_and_zero_fill", data_needs_a_stated_size_and_zero_fill},
        {"one_rebuilt_section_uses_the_compilers_gap_not_alignment", one_rebuilt_section_uses_the_compilers_gap_not_alignment},
        {"what_does_not_fit_is_a_finding", what_does_not_fit_is_a_finding},
        {"the_end_of_a_section_and_bss", the_end_of_a_section_and_bss},
        {"a_link_row_places_its_neighbour_and_has_no_outcome", a_link_row_places_its_neighbour_and_has_no_outcome},
    });
}
