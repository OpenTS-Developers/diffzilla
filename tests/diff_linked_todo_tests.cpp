#include "diff_link_objects_fixture.hpp"
#include "diff_linked_todo.hpp"
#include <iostream>
#include <source_location>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using testing::put32;
void need(bool value, const std::string& reason, std::source_location at = std::source_location::current())
{
    ::diffzilla::test::need(true, "Local check helper reached");
    if (!value)
        throw std::runtime_error(std::to_string(at.line()) + ": " + reason);
}
using Raw = std::vector<std::byte>;
Raw shell()
{
    testing::SyntheticPe shape;
    shape.imports = false;
    shape.declare_table = false;
    auto bytes = shape.build();
    for (std::size_t n = 0x200; n < 0xa00; ++n)
        bytes[n] = std::byte{0};
    return bytes;
}
void fill(Raw& bytes, std::uint32_t rva, std::uint32_t size, unsigned seed)
{
    const auto file = rva >= 0x3000 ? 0x800 + (rva - 0x3000) : 0x200 + (rva - 0x1000);
    for (std::uint32_t n = 0; n < size; ++n)
        bytes[file + n] = std::byte(static_cast<unsigned char>(seed + 31 * n + 1));
}
d::LinkedTodoRow row(std::string name, std::optional<std::uint32_t> target, std::uint32_t target_size,
                     std::optional<std::uint32_t> base, std::uint32_t base_size, std::string kind = "code", std::string unit = "unit")
{
    d::LinkedTodoRow value;
    value.id = "definition:" + name;
    value.name = std::move(name);
    value.unit = std::move(unit);
    value.kind = std::move(kind);
    value.state = "exact";
    value.input = "unit";
    value.target_rva = target;
    value.base_rva = base;
    value.target_bytes = target_size;
    value.base_bytes = base_size;
    return value;
}
struct Case {
    Raw left, right;
    std::vector<d::LinkedTodoRow> rows;
    d::LinkedTodoReport run(d::LinkedOptions options = {}, const d::LinkObjectEvidence* objects = nullptr,
                            const d::PeImportEvidence* imports = nullptr) const
    {
        const auto target = parse_pe(left), base = parse_pe(right);
        options.row_limit = 8192;
        const auto raw = d::compare_linked_images(target, base, options);
        d::LinkedTodoInput input;
        input.target = &target;
        input.base = &base;
        input.raw = &raw;
        input.rows = rows;
        input.objects = objects;
        input.imports = imports;
        auto report = d::linked_todo(std::move(input));
        // Rule: every differing byte has a class, and each is counted once.
        need(report.classified() == report.raw_difference_bytes,
             "classified " + std::to_string(report.classified()) + " of " + std::to_string(report.raw_difference_bytes));
        return report;
    }
};
const d::LinkedTodoItem* find(const d::LinkedTodoReport& report, std::string_view name)
{
    const auto at = std::ranges::find(report.items, name, &d::LinkedTodoItem::name);
    return at == report.items.end() ? nullptr : &*at;
}
std::uint64_t klass(const d::LinkedTodoReport& report, d::LinkedByteClass kind) { return report.bytes[static_cast<std::size_t>(kind)]; }
void tests()
{
    // Nothing differs: the verdict says so and the list is empty.
    {
        Case c{shell(), shell(), {}};
        const auto report = c.run();
        need(report.identical == true && report.items.empty() && !report.classified(), "identical files listed something");
        need(d::linked_todo_verdict(report) == "byte-identical", "identical verdict");
    }
    // A size change is one cause. What it pushes along is accounted for, not listed.
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1000, 0x20), row("_g", 0x1010, 0x20, 0x1020, 0x20), row("_h", 0x1030, 0x10, 0x1040, 0x10)}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1000, 0x10, 1);
        fill(c.right, 0x1010, 0x10, 9);
        fill(c.left, 0x1010, 0x20, 2);
        fill(c.right, 0x1020, 0x20, 2);
        fill(c.left, 0x1030, 0x10, 3);
        fill(c.right, 0x1040, 0x10, 3);
        const auto report = c.run();
        const auto* f = find(report, "_f");
        need(f && f->kind == d::LinkedTodoKind::SizeDiffers && f->delta == 0x10 && f->change == "+0x10", "size change was not the cause");
        need(!find(report, "_g") && !find(report, "_h"), "shifted functions were listed as causes");
        need(klass(report, d::LinkedByteClass::Shifted) && !report.unexplained(), "shifted bytes were not accounted for");
        need(report.shifted_functions == 2, "shifted functions");
        need(report.group_counts[0] == 1 && report.to_fix() == 1, "one cause expected");
        const auto text = d::linked_todo_text(report);
        need(text.find("not byte-identical: 1 to fix, 0 fields not proved, 0 bytes unexplained") != text.npos, "text verdict: " + text);
    }
    // Padding the score left out still moves what follows, and the list says so.
    {
        Case c{shell(), shell(), {row("_d", 0x3000, 4, 0x3000, 4, "data"), row("_e", 0x3004, 8, 0x3008, 8, "data")}};
        c.rows[0].padding = 4;
        c.rows[0].strict = 100;
        fill(c.left, 0x3000, 4, 1);
        fill(c.right, 0x3000, 4, 1);
        fill(c.left, 0x3004, 8, 2);
        fill(c.right, 0x3008, 8, 2);
        const auto report = c.run();
        const auto* moved = find(report, "_d");
        need(moved && moved->kind == d::LinkedTodoKind::SizeDiffers && moved->change == "+0x4", "padding that moved things wasn't listed: " + d::linked_todo_text(report));
        need(moved->detail == "padding or size differs, 100.00% match", "padding's detail: " + moved->detail);
    }
    // Padding that moves nothing isn't on the list at all.
    {
        Case c{shell(), shell(), {row("_d", 0x3000, 4, 0x3000, 4, "data"), row("_e", 0x3008, 8, 0x3008, 8, "data")}};
        c.rows[0].padding = 4;
        c.rows[0].strict = 100;
        fill(c.left, 0x3000, 4, 1);
        fill(c.right, 0x3000, 4, 1);
        fill(c.left, 0x3008, 8, 2);
        fill(c.right, 0x3008, 8, 2);
        const auto report = c.run();
        need(!find(report, "_d"), "padding that moved nothing was listed: " + d::linked_todo_text(report));
    }
    // A mapped size that disagrees but moves nothing isn't a move.
    {
        Case c{shell(), shell(), {row("_d", 0x3000, 0x10, 0x3000, 0xc, "data"), row("_e", 0x3010, 0x10, 0x3010, 0x10, "data")}};
        fill(c.left, 0x3000, 0xc, 1);
        fill(c.right, 0x3000, 0xc, 1);
        fill(c.left, 0x3010, 0x10, 2);
        fill(c.right, 0x3010, 0x10, 2);
        const auto report = c.run();
        need(report.identical == true && report.items.empty(), "a size difference that moved nothing was listed");
    }
    // Same size, different code.
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1000, 0x10)}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1000, 0x10, 1);
        c.right[0x204] = std::byte{0xee};
        c.right[0x205] = std::byte{0xee};
        c.rows[0].strict = 97.5;
        const auto report = c.run();
        const auto* f = find(report, "_f");
        need(f && f->group == d::LinkedTodoGroup::CodeDiffers && f->change == "2 B" && f->detail == "97.50% match", "code difference");
    }
    // Data the same way, and one in the wrong section.
    {
        Case c{shell(), shell(), {row("_x", 0x3000, 8, 0x3000, 8, "data"), row("_y", 0x3010, 8, 0x1100, 8, "data")}};
        fill(c.left, 0x3000, 8, 1);
        fill(c.right, 0x3000, 8, 4);
        fill(c.left, 0x3010, 8, 2);
        fill(c.right, 0x1100, 8, 2);
        const auto report = c.run();
        const auto* x = find(report, "_x");
        need(x && x->group == d::LinkedTodoGroup::DataDiffers, "data difference");
        const auto* y = find(report, "_y");
        need(y && y->kind == d::LinkedTodoKind::WrongSection && y->detail == "in .text, should be .data", "wrong section");
    }
    // Missing, and extra or not mapped.
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1000, 0x10), row("_gone", 0x1010, 0x10, std::nullopt, 0), row("_g", 0x1020, 0x10, 0x1010, 0x10)}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1000, 0x10, 1);
        fill(c.left, 0x1010, 0x10, 5);
        fill(c.left, 0x1020, 0x10, 2);
        fill(c.right, 0x1010, 0x10, 2);
        const auto report = c.run();
        const auto* gone = find(report, "_gone");
        need(gone && gone->kind == d::LinkedTodoKind::Missing && gone->delta == -0x10, "missing");
        need(report.group_counts[0] == 1, "only the missing one moves things");
    }
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1000, 0x10), row("_new", std::nullopt, 0, 0x1010, 0x10), row("_g", 0x1010, 0x10, 0x1020, 0x10)}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1000, 0x10, 1);
        fill(c.right, 0x1010, 0x10, 5);
        fill(c.left, 0x1010, 0x10, 2);
        fill(c.right, 0x1020, 0x10, 2);
        const auto report = c.run();
        const auto* extra = find(report, "_new");
        need(extra && extra->kind == d::LinkedTodoKind::ExtraOrNotMapped && extra->detail == "extra, or not mapped", "extra");
    }
    // Numbered names can't anchor: the same number on both sides says nothing.
    {
        Case c{shell(), shell(), {row("$T1", 0x3000, 8, 0x3020, 8, "data"), row("$T2", 0x3008, 8, 0x3000, 8, "data")}};
        fill(c.left, 0x3000, 8, 1);
        fill(c.right, 0x3000, 8, 1);
        fill(c.left, 0x3008, 8, 2);
        fill(c.right, 0x3008, 8, 2);
        const auto report = c.run();
        need(report.identical == true && report.items.empty(), "numbered names moved things");
    }
    // What links paired does anchor: these two swapped places, whatever the numbers are.
    {
        Case c{shell(), shell(), {row("$T1", 0x3000, 8, 0x3008, 8, "data"), row("$T2", 0x3008, 8, 0x3000, 8, "data")}};
        c.rows[0].linked = c.rows[1].linked = true;
        fill(c.left, 0x3000, 8, 1);
        fill(c.right, 0x3008, 8, 1);
        fill(c.left, 0x3008, 8, 2);
        fill(c.right, 0x3000, 8, 2);
        const auto report = c.run();
        need(find(report, "$T1") || find(report, "$T2"), "numbers that links paired didn't say they moved: " + d::linked_todo_text(report));
        need(!report.unexplained(), "linked numbers left bytes unexplained: " + d::linked_todo_text(report));
    }
    // A number whose row links paired stands in its place and owns its bytes.
    {
        Case c{shell(), shell(), {row("$T1", 0x3000, 8, 0x3000, 8, "data")}};
        c.rows[0].linked = true;
        fill(c.left, 0x3000, 8, 1);
        fill(c.right, 0x3000, 8, 1);
        need(c.run().identical == true, "a linked number in place was listed");
    }
    // Folded code: a second name for the same place isn't missing.
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1000, 0x10), row("_alias", 0x1000, 0x10, std::nullopt, 0), row("_g", 0x1020, 0x10, 0x1010, 0x10)}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1000, 0x10, 1);
        fill(c.left, 0x1020, 0x10, 2);
        fill(c.right, 0x1010, 0x10, 2);
        const auto report = c.run();
        need(!find(report, "_alias"), "a folded name read as missing");
    }
    // Out of order: the longest run keeps its place and the rest say where they belong.
    {
        Case c{shell(), shell(),
               {row("_a", 0x1000, 0x10, 0x1000, 0x10), row("_b", 0x1010, 0x10, 0x1030, 0x10), row("_c", 0x1020, 0x10, 0x1010, 0x10), row("_d", 0x1030, 0x10, 0x1020, 0x10)}};
        for (const auto [left, right, seed] : {std::tuple(0x1000u, 0x1000u, 1u), std::tuple(0x1010u, 0x1030u, 2u), std::tuple(0x1020u, 0x1010u, 3u), std::tuple(0x1030u, 0x1020u, 4u)}) {
            fill(c.left, left, 0x10, seed);
            fill(c.right, right, 0x10, seed);
        }
        const auto report = c.run();
        const auto* moved = find(report, "_b");
        need(moved && moved->kind == d::LinkedTodoKind::OutOfOrder && moved->delta == 0x20, "out of order");
        need(moved->detail.find("should come before") != moved->detail.npos, "out of order says where");
        need(!find(report, "_c") && !find(report, "_d"), "the kept run was listed");
        need(!report.unexplained(), "out of order left bytes unexplained");
    }
    // A shift nothing explains is a cause of its own.
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1000, 0x10), row("_g", 0x1010, 0x10, 0x1020, 0x10)}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1000, 0x10, 1);
        fill(c.left, 0x1010, 0x10, 2);
        fill(c.right, 0x1020, 0x10, 2);
        const auto report = c.run();
        const auto* gap = find(report, "after _f");
        need(gap && gap->kind == d::LinkedTodoKind::GapChanged && gap->delta == 0x10, "gap changed");
    }
    // Bytes with nothing to say about them are counted, and can't vanish.
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1000, 0x10)}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1000, 0x10, 1);
        c.left[0x220] = std::byte{0x12};
        c.right[0x220] = std::byte{0x34};
        const auto report = c.run();
        need(report.unexplained() == 1, "an unclaimed byte went unnoticed");
        need(std::ranges::any_of(report.file_ranges, [](const auto& range) { return range.kind == d::LinkedByteClass::Unexplained && range.offset == 0x220; }), "unexplained range");
        need(d::linked_todo_verdict(report).find("1 bytes unexplained") != std::string::npos, "verdict counts unexplained");
    }
    // Header fields are checked rather than assumed.
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1100, 0x10)}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1100, 0x10, 1);
        const auto entry = testing::SyntheticPe::optional + 16;
        put32(c.right, entry, 0x1100);
        const auto report = c.run();
        need(report.entry_accounted && !find(report, "entry point"), "an entry point that follows the pair was listed");
        put32(c.right, entry, 0x1104);
        const auto wrong = c.run();
        need(!wrong.entry_accounted && find(wrong, "entry point"), "a wrong entry point went unnoticed");
    }
    {
        Case c{shell(), shell(), {}};
        const auto timestamp = testing::SyntheticPe::pe + 8;
        put32(c.left, timestamp, 1);
        put32(c.right, timestamp, 2);
        const auto report = c.run();
        need(find(report, "timestamp") && find(report, "timestamp")->group == d::LinkedTodoGroup::LinkSettings, "timestamp is a link setting");
        d::LinkedOptions masked;
        masked.rules.enabled[static_cast<std::size_t>(DiffMaskRule::CoffTimestamp)] = true;
        masked.masks_enabled = true;
        const auto hidden = c.run(masked);
        need(!find(hidden, "timestamp") && !hidden.masked_names.empty() && klass(hidden, d::LinkedByteClass::Masked) == 1, "a masked timestamp stayed a to-do: " + d::linked_todo_text(hidden));
        need(d::linked_todo_accounted(hidden).find("masked by you") != std::string::npos, "masked names");
    }
    {
        Case c{shell(), shell(), {}};
        const auto checksum = testing::SyntheticPe::optional + 64;
        put32(c.right, checksum, 7);
        const auto report = c.run();
        const auto* item = find(report, "checksum");
        need(item && item->detail == "0 vs set: /RELEASE", "checksum set on one side");
        put32(c.left, checksum, 9);
        const auto both = c.run();
        need(!find(both, "checksum") && both.header_fields_accounted, "a checksum on both sides follows the file");
    }
    // Moved addresses: right if it names the pair, a cause if it names something else.
    {
        testing::LinkObjectsFixture f;
        const auto map = d::parse_link_map(f.map_text);
        auto input = f.input();
        const auto objects = d::analyze_linked_objects(map, f.image, std::span(&input, 1));
        Raw right(f.image.bytes().begin(), f.image.bytes().end());
        auto left = right;
        // The original keeps its data 0x20 further on.
        put32(left, 0x201, 0x403024);
        for (std::size_t n = 0; n < 8; ++n)
            left[0x820 + n] = right[0x800 + n];
        for (std::size_t n = 0; n < 8; ++n)
            left[0x800 + n] = std::byte{0};
        Case c{left, right, {row("Entry", 0x1000, 17, 0x1000, 17), row("Callee", 0x1100, 1, 0x1100, 1), row("Data", 0x3020, 8, 0x3000, 8, "data")}};
        const auto report = c.run({}, &objects);
        need(!find(report, "Entry") && report.moved_addresses == 1 && klass(report, d::LinkedByteClass::MovedAddress), "a moved address that names the pair was listed");
        put32(left, 0x201, 0x401100);
        Case wrong{left, right, c.rows};
        const auto bad = wrong.run({}, &objects);
        const auto* entry = find(bad, "Entry");
        need(entry && entry->group == d::LinkedTodoGroup::CodeDiffers, "an address naming something else went unnoticed: " + d::linked_todo_text(bad));
    }
    // A field nothing can place reads as not proved, listed apart from causes.
    {
        testing::LinkObjectsFixture f;
        auto text = f.map_text;
        const auto line = text.find(" 0003:00000000 Data 00403000 unit.obj\n");
        text.erase(line, 38);
        const auto map = d::parse_link_map(text);
        auto input = f.input();
        Raw right(f.image.bytes().begin(), f.image.bytes().end());
        right[0x800] ^= std::byte{1};
        const auto base = parse_pe(right);
        const auto objects = d::analyze_linked_objects(map, base, std::span(&input, 1));
        auto left = right;
        put32(left, 0x201, 0x403024);
        Case c{left, right, {row("Entry", 0x1000, 17, 0x1000, 17), row("Callee", 0x1100, 1, 0x1100, 1)}};
        const auto report = c.run({}, &objects);
        const auto* entry = find(report, "Entry");
        need(entry && entry->group == d::LinkedTodoGroup::NotProved && entry->fields == 1 && report.not_proved_fields == 1, "not proved");
        need(!report.to_fix(), "not proved counted as something to fix");
    }
    // Imports pair by what they import; their order is one cause.
    {
        d::PeImportEvidence imports;
        d::PeImportOrderComparison order;
        order.normal.dll_order_equal = false;
        imports.order = order;
        Case c{shell(), shell(), {}};
        const auto report = c.run({}, nullptr, &imports);
        need(find(report, "descriptor order") && find(report, "descriptor order")->group == d::LinkedTodoGroup::Imports, "descriptor order");
    }
    // Relocation tables compare the addresses they patch, through the pairs.
    {
        Case c{shell(), shell(), {row("_f", 0x1000, 0x10, 0x1010, 0x10), row("_d", 0x3020, 8, 0x3000, 8, "data")}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1010, 0x10, 1);
        fill(c.left, 0x3020, 8, 2);
        fill(c.right, 0x3000, 8, 2);
        put32(c.left, 0x204, 0x403020);
        put32(c.right, 0x214, 0x403000);
        const auto table = [](Raw& bytes, std::uint32_t page, std::uint16_t entry) {
            put32(bytes, testing::SyntheticPe::directories + 5 * 8, 0x2100);
            put32(bytes, testing::SyntheticPe::directories + 5 * 8 + 4, 12);
            const auto at = testing::SyntheticPe::at(0x2100);
            put32(bytes, at, page);
            put32(bytes, at + 4, 12);
            testing::put16(bytes, at + 8, static_cast<std::uint16_t>(0x3000 | entry));
        };
        table(c.left, 0x1000, 4);
        table(c.right, 0x1000, 0x14);
        const auto report = c.run();
        need(!find(report, "relocation table") && !find(report, "_f"), "a table that follows the pairs was listed: " + d::linked_todo_text(report));
        need(klass(report, d::LinkedByteClass::MovedAddress) && report.moved_addresses == 1, "a table slot didn't pair");
        table(c.right, 0x1000, 0x18);
        const auto wrong = c.run();
        const auto* item = find(wrong, "relocation table");
        need(item && item->detail.find("1 fixups missing, 1 extra") != std::string::npos, "a wrong table went unnoticed");
    }
    // The overlay compares by content, wherever it starts.
    {
        Case c{shell(), shell(), {}};
        c.left.insert(c.left.end(), 4, std::byte{9});
        c.right.insert(c.right.end(), 4, std::byte{9});
        need(c.run().identical == true, "equal overlays");
        c.right.back() = std::byte{8};
        const auto report = c.run();
        need(find(report, "overlay") && find(report, "overlay")->bytes == 1, "a differing overlay went unnoticed");
    }
    // No symbols still gives a page.
    {
        Case c{shell(), shell(), {}};
        fill(c.left, 0x1000, 0x10, 1);
        fill(c.right, 0x1000, 0x10, 2);
        const auto report = c.run();
        need(!report.have_symbols && report.unexplained() == 16, "without symbols the bytes stay unexplained");
        need(d::linked_todo_text(report).find("No mapped comparison") != std::string::npos, "the page says what's missing");
    }
    // Sections with no symbols realign by content.
    {
        Case c{shell(), shell(), {}};
        fill(c.left, 0x1000, 0x80, 1);
        fill(c.right, 0x1020, 0x80, 1);
        c.rows = {row("_a", 0x3000, 8, 0x3000, 8, "data")};
        const auto report = c.run();
        need(klass(report, d::LinkedByteClass::Shifted) && report.unexplained() < 0x40, "unmapped code did not realign: " + d::linked_todo_text(report));
    }
    // Between two symbols, a stretch nothing owns may only have moved, as a runtime does.
    {
        Case c{shell(), shell(), {row("_a", 0x1000, 0x10, 0x1000, 0x10), row("_z", 0x1090, 0x10, 0x10b0, 0x10)}};
        for (auto* side : {&c.left, &c.right}) fill(*side, 0x1000, 0x10, 1);
        fill(c.left, 0x1010, 0x80, 2);
        fill(c.right, 0x1030, 0x80, 2);
        fill(c.left, 0x1090, 0x10, 3);
        fill(c.right, 0x10b0, 0x10, 3);
        const auto report = c.run();
        need(!std::ranges::any_of(report.items, [](const auto& item) { return item.kind == d::LinkedTodoKind::GapChanged; }),
             "an unowned stretch that only moved read as a changed gap: " + d::linked_todo_text(report));
        need(klass(report, d::LinkedByteClass::Shifted) >= 0x60, "the moved stretch didn't count as shifted: " + d::linked_todo_text(report));
    }
    // Symbols in the report's JSON.
    {
        const auto symbols = d::linked_todo_symbols(R"({"units":[{"id":"u","name":"pathfind","linked_input_id":"unit"}],
            "linked_inputs":{"inputs":[{"id":"lib","archive_sha256":"ab"}]},
            "measured":{"match_percent":99.5,"exact_code_percent":70.25,"functions":4,"functions_at_100":2},
            "symbols":[{"id":"a","name":"_f","unit_id":"u","kind":"code","state":"exact","target_rva":4096,"base_rva":4112,"target_bytes":16,"base_bytes":16,"strict_percent":100.0},
                       {"id":"b","name":"_g","kind":"code","state":"target-only","linked_input_id":"lib","target_rva":8192,"target_bytes":8}]})");
        need(symbols.rows.size() == 2 && symbols.rows[0].unit == "pathfind" && symbols.rows[0].input == "unit" && symbols.rows[0].own, "row parsed");
        need(!symbols.rows[1].own && !symbols.rows[1].base_rva, "library row");
        need(symbols.code_percent == 99.5 && symbols.exact_percent == 70.25 && symbols.functions == 4 && symbols.functions_at_100 == 2, "measures");
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
