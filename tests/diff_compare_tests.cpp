#include "diffzilla/diff.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <random>
#include <ranges>
#include <string>
#include <string_view>
#include <vector>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::require;
d::SymbolInput code(std::initializer_list<unsigned> bytes)
{
    d::SymbolInput input;
    input.name = "fixture"; input.storage = d::Storage::Code; input.extent_source = d::ExtentSource::Mapping;
    for (auto b : bytes) input.bytes.push_back(std::byte(b));
    input.size = input.bytes.size();
    return input;
}
d::Reference reference(std::uint32_t offset, const char* name, std::int64_t addend = 0)
{
    d::Reference field;
    field.offset = offset; field.type = 6; field.target_name = name; field.addend = addend;
    return field;
}
void a_field_of_the_original_can_hold_a_weak_references_default()
{
    for (const auto storage : {d::Storage::Code, d::Storage::Data}) {
        auto original = code({0xb8, 0, 0, 0, 0, 0xc3});
        original.storage = storage;
        auto rebuilt = original;
        auto plain = reference(1, "G");
        plain.target_address = 0x401000;
        original.references = {plain};
        auto weak = reference(1, "E");
        weak.coff_target_location = d::Location::Undefined;
        weak.weak_target = d::WeakReferenceContract{};
        weak.weak_target->fallback_name = "G";
        rebuilt.references = {weak};
        const auto percent = [&] {
            const auto result = d::compare(original, rebuilt);
            require(result.complete, "Following a weak default left the comparison incomplete");
            return result.strict_percent;
        };
        require(percent() == 100, "The default a weak reference falls back to read as a difference");
        require(d::compare(rebuilt, original).strict_percent == 100, "The rule held on one side only");
        original.references[0].addend = 4;
        require(percent() < 100, "A weak default excused a different addend");
        original.references[0].addend = 0;
        original.references[0].target_name = "Other";
        require(percent() < 100, "A weak default matched a different name");
        // The original naming the weak primary itself is its link settling on that definition (B49).
        original.references[0].target_name = "E";
        require(percent() == 100, "The weak primary's own name, linked in the original, read as a difference");
        original.references[0].target_name = "G";
        // A reviewed decision that the original's reference is ordinary stays a real difference.
        original.references[0].native_ordinary_override = "ordinary";
        require(percent() < 100, "A weak default excused a reviewed ordinary reference");
        original.references[0].native_ordinary_override.clear();
        original.references[0].target_address.reset();
        require(d::compare(original, rebuilt).strict_percent < 100, "A side with no linked address was taken as resolved");
    }
}
void weak_comparison()
{
    auto a = code({0xb8, 0, 0, 0, 0, 0xc3});
    auto field = reference(1, "E");
    field.coff_target_location = d::Location::Undefined;
    field.weak_target = d::WeakReferenceContract{};
    field.weak_target->fallback_name = "G";
    a.references = {field};
    auto b = a;
    for (bool data : {false, true}) {
        if (data) a.storage = b.storage = d::Storage::Data;
        auto result = d::compare(a, b);
        require(result.complete && result.strict_percent == 100, "Same weak contracts differ");
        for (unsigned change = 0; change < 3; ++change) {
            b = a;
            if (change == 0) b.references[0].weak_target->search = 1;
            if (change == 1) b.references[0].weak_target->fallback_name = "OtherG";
            // A plain E would be the link settling on E itself (B49), so this one names neither E nor G.
            if (change == 2) { b.references[0].weak_target.reset(); b.references[0].target_name = "F"; }
            // Even a coincident known address cannot excuse a different resolver.
            a.references[0].target_address = b.references[0].target_address = 0x401000;
            result = d::compare(a, b);
            require(result.complete && result.strict_percent < 100 && result.code_only_percent < 100
                && result.established_causes == 0, "Weak contract changed through code-only/address relaxation");
        }
        b = a;
    }
    a.storage = b.storage = d::Storage::Code;
    b.references[0].weak_target->fallback_type = 0x20;
    require(d::compare(a, b).strict_percent == 100, "Fallback symbol type was bundled into relocation-type comparison");
    b = a; b.references[0].type = 20;
    require(d::compare(a, b).strict_percent < 100, "Selected relocation-type check was discarded");
    d::CompareOptions options; options.criteria.type = false;
    require(d::compare(a, b, options).strict_percent == 100, "Relocation type is not independently selectable");
    b = a; b.references[0].weak_target->fallback_storage = d::Storage::Data;
    b.references[0].weak_target->fallback_location = d::Location::Defined;
    require(d::compare(a, b).strict_percent == 100, "Default external relaxation ignored an undefined fallback");
    options = {}; options.criteria.relax_externals = false;
    require(d::compare(a, b, options).strict_percent < 100, "Extern relaxation was forced on a weak fallback");
    a.references[0].weak_target->fallback_storage = d::Storage::Bss;
    a.references[0].weak_target->fallback_location = d::Location::Defined;
    require(d::compare(a, b).strict_percent < 100, "Known fallback section differences were hidden");
    options.criteria.storage = false;
    require(d::compare(a, b, options).strict_percent == 100, "Fallback storage checkbox is ineffective");
    b = a; b.references[0].weak_target->search = 3;
    options.criteria = {false, false, false, false, false, false, true};
    require(d::compare(a, b, options).strict_percent < 100, "Disabled relocation checks erased a weak resolver contract");
    options = {}; options.criteria.name = false; options.criteria.data_value = true;
    require(!d::compare(a, a, options).complete, "Conditional fallback acquired unsupported value evidence");
    b = a; b.references[0].weak_target->fallback_storage_class = 3;
    require(!d::compare(b, b).complete && d::compare(a, b).strict_percent < 100,
        "A nonexternal weak fallback became a complete or equal dependency");
    for (unsigned change = 0; change < 5; ++change) {
        b = a;
        if (change == 0) b.references[0].weak_target->search = 0;
        if (change == 1) b.references[0].coff_undefined_external = true;
        if (change == 2) b.references[0].target_value_hash = "not-unconditional-value-evidence";
        if (change == 3) b.references[0].weak_target->fallback_name.assign(1024 * 1024 + 1, 'x');
        if (change == 4) b.references[0].weak_target->fallback_location = d::Location::Undefined;
        bool refused = false;
        try { (void)d::compare(b, b); } catch (const ValidationError&) { refused = true; }
        require(refused, "Conflicting or unbounded weak metadata was accepted");
    }
}

d::SymbolInput code_of(const std::vector<unsigned>& bytes)
{
    auto input = code({});
    for (auto b : bytes) input.bytes.push_back(std::byte(b));
    input.size = input.bytes.size();
    return input;
}
std::size_t rows_with(const d::Result& result, d::Change change)
{
    return static_cast<std::size_t>(std::ranges::count(result.rows, change, &d::Row::change));
}
std::string row_pairs(const d::Result& result)
{
    std::string pairs;
    for (const auto& row : result.rows) {
        if (!pairs.empty()) pairs += ',';
        pairs += row.target ? std::to_string(row.target->offset) : "-";
        pairs += ':';
        pairs += row.base ? std::to_string(row.base->offset) : "-";
    }
    return pairs;
}
// Each byte is a whole instruction with no operands, and none is a padding candidate.
constexpr std::array<unsigned, 13> opcodes{0x40, 0x48, 0x50, 0x58, 0xfc, 0xf8, 0xf9, 0xfa, 0xfb, 0xf5, 0xf4, 0x9e, 0x9f};
std::string aligned_pairs(const std::vector<unsigned>& left, const std::vector<unsigned>& right)
{
    std::vector<unsigned> a, b;
    for (auto n : left) a.push_back(opcodes[n]);
    for (auto n : right) b.push_back(opcodes[n]);
    d::CompareOptions options;
    options.row_limit = 100000;
    return row_pairs(d::compare(code_of(a), code_of(b), options));
}
void alignment_matches_the_reference()
{
    // Rows the similar crate (3.1.1, patience) gives for the same mnemonic sequences, as objdiff calls it.
    // These are the floor: a pairing that scores no worse may replace them.
    const struct { std::vector<unsigned> left, right; std::string_view rows; } cases[]{
        {{0,1,1,0,0,0,1,0,1}, {0,0,0,0,1,0,1,0,0,1,1,0,1,1,1}, "0:0,-:1,-:2,-:3,1:4,-:5,2:6,3:7,4:8,-:9,-:10,5:11,6:12,7:-,8:13,-:14"},
        {{0,1,0,0,2,0,2,1,0,1,1,0,2}, {1,0,2,0,2,2,0,1,1,0,2}, "0:-,1:0,2:1,-:2,3:3,4:4,5:-,6:5,7:-,8:6,9:7,10:8,11:9,12:10"},
        {{2,5,4,6,5,6}, {2,1,0,6,6,3,2,6,6,6,0,4,0}, "0:0,1:1,-:2,-:3,-:4,-:5,-:6,-:7,-:8,-:9,-:10,2:11,3:12,4:-,5:-"},
        {{0,5,6,11,4,2}, {10,4,10,1,10,12,9,0}, "0:0,1:-,2:-,3:-,4:1,5:2,-:3,-:4,-:5,-:6,-:7"},
        {{6,5,1,2,11,9,6,8,8}, {10,5,8,4,12}, "0:0,1:1,2:-,3:-,4:-,5:-,6:-,7:-,8:2,-:3,-:4"},
        {{4,0,11,2,9,9,11,9}, {9,8,10,10,9,12,5,1,3,8,4,0}, "-:0,-:1,-:2,-:3,-:4,-:5,-:6,-:7,-:8,-:9,0:10,1:11,2:-,3:-,4:-,5:-,6:-,7:-"},
        {{4,1,2,1,1,3,3,3,1,0,4,1,1,1,0}, {0,4}, "0:-,1:-,2:-,3:-,4:-,5:-,6:-,7:-,8:-,9:0,10:1,11:-,12:-,13:-,14:-"},
        {{5,5,1,4,3,2,5,6}, {4,3,4,4,3,4,5,3}, "0:-,1:-,2:-,3:0,4:1,5:2,-:3,-:4,-:5,6:6,7:7"},
        {{7,8,5,1,2,2}, {6,8,3,7,10}, "0:0,1:1,2:2,3:3,4:4,5:-"},
        {{12,6,1,3,12,1,10,7,2,7,8,10,12,5,1,3}, {3,7}, "0:-,1:-,2:-,3:0,4:-,5:-,6:-,7:-,8:-,9:1,10:-,11:-,12:-,13:-,14:-,15:-"},
        {{10,3,2,7,2,3,2,8,2,5,0,0}, {2,6,9,10,7,6,4,4,0,3}, "-:0,-:1,-:2,0:3,1:-,2:-,3:4,4:5,5:6,6:7,7:-,8:-,9:-,10:-,11:8,-:9"},
        {{1,0,0,1,1,0}, {1,1,1,1,0,0,0,1,0,1,0,0}, "0:0,-:1,-:2,-:3,-:4,1:5,2:6,3:7,-:8,4:9,5:10,-:11"},
    };
    for (const auto& c : cases) require(aligned_pairs(c.left, c.right) == c.rows, "Alignment differs from the reference");
    // One side short and the other long takes another path, and a run must stay one hunk through it.
    const std::vector<unsigned> short_side{2,5,10,6,9,10,3,7,4}, long_side{5,0,9,9,0,8,2,1,8,1,4,2,2,2,2,5,5,0,5,4,2,10,4,5,8,9,6,7,2,5,10,10,10,4,5,8,3,1,6,7,3,1,2,3,0,4,10,1,8,8,2,1,5,8,5,7,7,4,10,1,1,3,4,1,0,5,1,2,2,4,2,4,6,0,7,10,8,7,0,5,7,1,3,3,0,9,7,0,5,2,9,5,6,9,7,5,2,1,8,4,3,0,8,5,6,5,4,10,5,7,5,3,0,8,3,5,10,7,9,6,6,2,7,2,8,3,0,5,1,0,3,4,3,9,0,9,9,1,6,9,6,7,5,2,5,6,2,1,8,0,3,5,2,10,1,10,1,6,5,1,4,0,2,4,3,1,5,10,10,1,8,4,1,3,7,5,1,4,4,10,4,0,4,0,5,7,2,8,3,4,5,3,10,5,5,10,8,6,5,9,4,9,7,5,4,4,3,4,0,9,2,7,6,2,4,10,6,3,4,10,5,7,2,7,9,7,10,6,8,9,4,6,5,4,1,2,4,4,5,10,7,3,1,5,3,10,4,3,4,9,10,5,4,10,4,2,4,4,1,3,8,0,7,1,10,9,0,4,0,7,8,10,4,4,10,0,1,7,10,10,3,3,6,9,8,3,10,2,7,2,4,0,7,0,10,3,0,1,9,5,2,2,7,6,10,8,8,7,6,7,10,4,4,3,2,4,7,1,5,2,0,3,8,1,3,8,1,9,7,1,3,7,6,6,0,5,10,7,8,4,2,10,10,5,10,0,9,0,5,5,1,4,4,10,10,1,7,9,2,7,2,8,8,2,10,7,10,9,0,10,8,1,2,10,7,7,7,9,2,7,1,0,2,8,5,10,8,2,4,2,1,3,10,5,1,1,0,10,2,5,8,3,4,8,5,5,9,0,7,4,2,3,8,4,7,3,2,1,2,3,8,8,7,0,3,2,2,5,4,10,8,1,0,5,6,5,10,5,2,0,5,7,10,4,1,3,7,10,4,9,3,8,9,2,0,8,4,6,8,8,1,9,5,4,7,2,1,0,0,6,4,4,10,10,5,2,7,6,9,10,4,5,3,2,6,5,4,4,6,0,4,9,1,1,7,1,4,3,10,4,7,9,8,8,8,5,10,5,6,7,8,8,4,10,0,4,9,4};
    const auto pairs = aligned_pairs(short_side, long_side);
    std::string kept;
    for (const auto& row : std::string_view(pairs) | std::views::split(','))
        if (std::string_view text(row.begin(), row.end()); text.find('-') == text.npos) kept += std::string(text) + ' ';
    require(kept == "0:14 1:15 2:21 3:26 4:85 5:107 6:111 7:117 8:517 ", "Alignment of a short side against a long one differs from the reference");
}
void a_tie_goes_to_the_alignment_with_identical_rows()
{
    // mov al, n: the same opcode whatever n is, so any row pairs with any other at the same cost.
    const auto movs = [](std::initializer_list<unsigned> values) {
        std::vector<unsigned> bytes;
        for (const auto value : values) { bytes.push_back(0xb0); bytes.push_back(value); }
        return code_of(bytes);
    };
    d::CompareOptions options;
    options.row_limit = 100000;
    const auto pairs = [&](std::initializer_list<unsigned> left, std::initializer_list<unsigned> right) {
        return row_pairs(d::compare(movs(left), movs(right), options));
    };
    // Wherever the extra row is, the others stay with their twins.
    require(pairs({1, 2, 3, 4}, {2, 3, 4}) == "0:-,2:0,4:2,6:4", "The first row removed left the rest one off");
    require(pairs({1, 2, 3, 4}, {1, 3, 4}) == "0:0,2:-,4:2,6:4", "A middle row removed left the rest one off");
    require(pairs({1, 2, 3, 4}, {1, 2, 3}) == "0:0,2:2,4:4,6:-", "The last row removed moved the rest");
    require(pairs({2, 3, 4}, {1, 2, 3, 4}) == "-:0,0:2,2:4,4:6", "The first row added left the rest one off");
    // Every row pairs here, and leaving one out to reach its twin would cost more rows, so this is no tie.
    require(pairs({1, 2, 3, 4}, {2, 3, 4, 5}) == "0:0,2:2,4:4,6:6", "A row was given up for an identical one");
    // A removed row beside an added one reads as one replaced row, so keeping them together can cost less
    // than reaching a twin: this is one changed value and one replaced row, against two whole rows.
    auto with_other = movs({2});
    for (const auto byte : {0xfc}) with_other.bytes.push_back(std::byte(byte));
    with_other.size = with_other.bytes.size();
    const auto kept = d::compare(movs({1, 2}), with_other, options);
    require(kept.penalty <= 61, "A tie was broken in a way that cost more than it saved");
    // Too little work allowed: the alignment stands, and nothing is lost.
    options.alignment_cells = 1;
    const auto limited = d::compare(movs({1, 2, 3, 4}), movs({2, 3, 4}), options);
    require(rows_with(limited, d::Change::TargetOnly) == 1, "The row removed went missing when the tie went unbroken");
}
void large_stretches()
{
    // No opcode is unique, and it is far too large for a table. Two insertions must cost two rows.
    std::vector<unsigned> large, inserted;
    for (unsigned n = 0; n < 6000; ++n) {
        if (n == 1000 || n == 5000) inserted.push_back(0xfc);
        large.push_back(opcodes[n % 4]);
        inserted.push_back(opcodes[n % 4]);
    }
    d::CompareOptions options;
    options.row_limit = 100000;
    const auto two = d::compare(code_of(large), code_of(inserted), options);
    require(two.complete && two.diagnostics.empty(), "A large stretch with two insertions was not aligned");
    require(rows_with(two, d::Change::BaseOnly) == 2 && rows_with(two, d::Change::Equal) == large.size(), "Two insertions cost more than two rows");
    // Nothing in common: nothing to search for, however little work is allowed.
    const std::vector<unsigned> first(2000, 0x40), second(2000, 0x48);
    options.alignment_cells = 1;
    const auto disjoint = d::compare(code_of(first), code_of(second), options);
    require(disjoint.complete && disjoint.row_count == 2000 && rows_with(disjoint, d::Change::Equal) == 0, "Stretches with nothing in common were searched");
    // Unrelated stretches that do share opcodes stop at the limit, and say so.
    std::mt19937 random(0x4d796572);
    std::vector<unsigned> noise_left, noise_right;
    for (unsigned n = 0; n < 2000; ++n) {
        noise_left.push_back(opcodes[random() % 2]);
        noise_right.push_back(opcodes[random() % 2]);
    }
    const auto limited = d::compare(code_of(noise_left), code_of(noise_right), options);
    require(!limited.complete && !limited.diagnostics.empty(), "Exhausted alignment work was not reported");
}
d::SymbolInput inferred_code(const std::vector<unsigned>& bytes)
{
    auto input = code_of(bytes);
    input.extent_source = d::ExtentSource::Inferred;
    input.storage = d::Storage::Code;
    return input;
}
void keep_first(d::SymbolInput& input, std::size_t size)
{
    input.bytes.resize(size);
    input.size = size;
}
void trailing_padding()
{
    // Each side's own code decides where its fill starts.
    auto target = inferred_code({0x40, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc}), base = inferred_code({0x40, 0xc3, 0x90});
    require(d::trim_fill(target, base, true) && target.size == 2 && base.size == 2 && d::compare(target, base).strict_percent == 100,
        "Trailing padding was not left out on both sides");
    target = inferred_code({0xc3, 0xcc, 0xcc, 0xcc}), base = inferred_code({0x40, 0x48, 0xc3, 0xcc});
    require(d::trim_fill(target, base, true) && target.size == 1 && base.size == 3,
        "The other side's longer code kept this side's padding");
    // Longer code on the other side still counts against the score, but this side's padding doesn't.
    target = inferred_code({0x40, 0xc3, 0x90}), base = inferred_code({0x40, 0x48, 0xc3});
    require(d::trim_fill(target, base, true) && target.size == 2 && base.size == 3, "Padding was kept beside longer code");
    const auto longer = d::compare(target, base);
    require(longer.strict_percent < 100 && longer.rows.size() == 3, "Padding or the extra instruction changed how the rows pair");
    // The zero bytes of ret 0x10 are the instruction's, not fill.
    target = inferred_code({0xc2, 0x10, 0x00, 0x00}), base = inferred_code({0xc2, 0x10, 0x00});
    require(d::trim_fill(target, base, true) && target.size == 3, "A return's immediate was cut as padding");
    // A recorded size loses only its int3 after the last instruction, and isn't provisional for it.
    target = inferred_code({0xc3, 0xcc}), base = inferred_code({0xc3, 0xcc});
    target.extent_source = d::ExtentSource::Mapping;
    base.extent_source = d::ExtentSource::FunctionAuxiliary;
    require(!d::trim_fill(target, base, true) && target.size == 1 && base.size == 1, "int3 inside a recorded size was scored");
    require(!target.annotations.empty(), "Left-out int3 inside a recorded size wasn't noted");
    target = inferred_code({0xc3, 0x90}), base = inferred_code({0xc3, 0x90});
    target.extent_source = d::ExtentSource::Mapping;
    base.extent_source = d::ExtentSource::FunctionAuxiliary;
    require(!d::trim_fill(target, base, true) && target.size == 2 && base.size == 2, "nop inside a recorded size was trimmed");
    // A relocated jump holds no destination yet: `jmp _f` reads E9 00 00 00 00, which is not a jump to the next byte.
    target = inferred_code({0xe9, 0x00, 0x00, 0x00, 0x00, 0xcc, 0xcc}), base = inferred_code({0xe9, 0x00, 0x00, 0x00, 0x00});
    target.references = {{1, 20, 4, "_f", -4, d::Storage::Code}};
    require(d::trim_fill(target, base, true) && target.size == 5, "A relocated jump's zero displacement made fill code");
    // Nor is what a reference touches ever fill.
    target = inferred_code({0xc3, 0xcc, 0x00, 0x00, 0x00, 0x00, 0xcc}), base = inferred_code({0xc3});
    target.references = {{2, 6, 4, "_x", 0, d::Storage::Data}};
    require(d::trim_fill(target, base, true) && target.size == 6, "Padding was cut through a reference field");
    // Data has none.
    target = inferred_code({0x01, 0x00}), base = inferred_code({0x01});
    target.storage = base.storage = d::Storage::Data;
    require(!d::trim_fill(target, base, true) && target.size == 2, "Data with no stated size was trimmed");
    // The size the mapping states is what rebuilt data is measured against: its padding runs up to the alignment.
    const auto padded = [&](std::initializer_list<unsigned> tail, std::uint32_t alignment) {
        target = inferred_code({0x01, 0x02, 0x03, 0x04});
        target.storage = d::Storage::ReadOnlyData;
        target.extent_source = d::ExtentSource::Mapping;
        base = target;
        base.extent_source = d::ExtentSource::Inferred;
        base.end_alignment = alignment;
        for (const auto value : tail) base.bytes.push_back(std::byte(value));
        base.size = base.bytes.size();
    };
    padded({0, 0, 0, 0}, 8);
    require(!d::trim_fill(target, base, false) && base.size == 4 && target.size == 4 && d::compare(target, base).strict_percent == 100, "Padding counted against data");
    require(!base.annotations.empty(), "Left-out padding wasn't noted");
    padded({0, 0, 0, 1}, 8);
    require(!d::trim_data_fill(target, base) && base.size == 8, "A value was trimmed as padding");
    padded({0, 0, 0, 0}, 4);
    require(!d::trim_data_fill(target, base) && base.size == 8, "Bytes past the alignment were trimmed as padding");
    padded({0, 0, 0, 0}, 8);
    base.references = {{6, 6, 4, "_x", 0, d::Storage::Data}};
    require(!d::trim_data_fill(target, base) && base.size == 8, "A field was trimmed as padding");
    padded({0, 0, 0, 0}, 8);
    base.extent_source = d::ExtentSource::DebugType;
    require(!d::trim_data_fill(target, base) && base.size == 8, "A size the rebuilt side states was trimmed");
    padded({0, 0, 0, 0}, 8);
    target.extent_source = d::ExtentSource::Inferred;
    require(!d::trim_data_fill(target, base) && base.size == 8, "Data with no stated size to go by was trimmed");
    // BSS has no bytes to look at, so the size is all it has.
    padded({}, 8);
    base.bytes.clear();
    base.size = 8;
    target.storage = base.storage = d::Storage::Bss;
    require(d::trim_data_fill(target, base) == 4 && base.size == 4, "Padding in BSS counted against it");
    // The other way round: zeros in the original past the rebuilt bytes, inside the size the mapping states.
    const auto stated = [&](std::initializer_list<unsigned> tail, std::uint64_t address) {
        target = inferred_code({0x01, 0x02, 0x03, 0x04});
        target.storage = base.storage = d::Storage::Data;
        target.extent_source = d::ExtentSource::Mapping;
        target.address = address;
        base = target;
        for (const auto value : tail) target.bytes.push_back(std::byte(value));
        target.size = target.bytes.size();
        target.annotations.clear();
    };
    stated({0, 0, 0, 0}, 0x1008);
    require(!d::trim_fill(target, base, false) && target.size == 4 && d::compare(target, base).strict_percent == 100,
            "Zeros inside the stated size counted against data");
    require(!target.annotations.empty(), "Left-out zeros weren't noted");
    stated({0, 0, 1, 0}, 0x1008);
    require(!d::trim_target_data_fill(target, base) && target.size == 8, "A value in the original was trimmed as padding");
    stated({0, 0, 0, 0}, 0x1004);
    require(!d::trim_target_data_fill(target, base) && target.size == 8, "Zeros past the end's alignment were trimmed");
    stated(std::initializer_list<unsigned>(), 0x1000);
    for (int i = 0; i < 16; ++i) target.bytes.push_back(std::byte{});
    target.size = target.bytes.size();
    require(!d::trim_target_data_fill(target, base) && target.size == 20, "A zero tail of a whole alignment was trimmed");
    stated({0, 0, 0, 0}, 0x1008);
    target.references = {{4, 4, 4, "_x", 0, d::Storage::Data}};
    require(!d::trim_target_data_fill(target, base) && target.size == 8, "A field in the original was trimmed as padding");
    stated({0, 0, 0, 0}, 0x1008);
    target.extent_source = d::ExtentSource::Inferred;
    require(!d::trim_target_data_fill(target, base) && target.size == 8,
            "A guessed size was trimmed here instead of by the tail rule");
}
// A mapped BSS size that only reaches the next symbol isn't a statement, and the next symbol's alignment can leave a gap.
void a_guessed_bss_size_can_run_into_padding()
{
    const auto bss = [](std::uint64_t size, d::ExtentSource source) {
        d::SymbolInput input;
        input.name = "fixture"; input.storage = d::Storage::Bss; input.size = size; input.extent_source = source;
        return input;
    };
    const auto rebuilt = bss(4, d::ExtentSource::CommonDeclaration);
    const auto next_up = d::compare(bss(8, d::ExtentSource::Inferred), rebuilt);
    require(next_up.strict_percent == 100 && next_up.diagnostics.empty(), "Padding before an aligned neighbour counted against BSS");
    require(!next_up.extent_confirmed, "A guessed BSS size read as confirmed");
    // Past any alignment a compiler pads for, the sizes really differ.
    require(d::compare(bss(12, d::ExtentSource::Inferred), rebuilt).strict_percent < 100, "A long gap read as padding");
    // A size the mapping states means what it says.
    require(d::compare(bss(8, d::ExtentSource::Mapping), rebuilt).strict_percent < 100, "A stated BSS size was ignored");
    // A rebuilt size inferred in its object reaches that object's next symbol, so it bounds the gap too (model A50),
    // but neither side states an extent.
    const auto guesses = d::compare(bss(8, d::ExtentSource::Inferred), bss(4, d::ExtentSource::Inferred));
    require(guesses.strict_percent == 100 && !guesses.extent_confirmed, "Two guesses read as confirmed or differing");
    // Only the guessed side gives way.
    require(d::compare(bss(4, d::ExtentSource::CommonDeclaration), bss(8, d::ExtentSource::Inferred)).strict_percent < 100, "The original's size gave way");
}
// A size is confirmed when both sides record it, or when the sizes agree, every byte matches and one side records
// it: the original's recorded size against your object's guess, or the original's own end against your object's
// recorded size. Two ends that are not recorded never confirm each other.
void a_size_is_confirmed_when_the_sizes_and_every_byte_agree()
{
    using S = d::ExtentSource;
    const auto with = [](d::SymbolInput input, S source) {
        input.extent_source = source;
        return input;
    };
    // push ebp; mov ebp,esp; mov eax,[_x]; pop ebp; ret
    auto routine = code({0x55, 0x8b, 0xec, 0xa1, 0, 0, 0, 0, 0x5d, 0xc3});
    routine.references = {{4, 6, 4, "_x", 0, d::Storage::Data}};
    const auto confirmed = [](const d::SymbolInput& target, const d::SymbolInput& base, d::CompareOptions options = {}) {
        return d::compare(target, base, options).extent_confirmed;
    };
    const auto stated = with(routine, S::Mapping);
    const auto guessed = with(routine, S::Inferred);
    require(confirmed(stated, with(routine, S::FunctionAuxiliary)), "Two recorded sizes did not confirm the size");
    require(confirmed(stated, guessed), "Equal code against a recorded size of the same length stayed unconfirmed");
    require(d::compare(stated, guessed).extent_settled_by == "sizes-and-bytes" &&
                d::compare(stated, with(routine, S::FunctionAuxiliary)).extent_settled_by.empty(),
            "The result does not say what confirmed the size");
    // An end taken from your object never confirms your object's end, whatever it records.
    for (const auto source : {S::FunctionAuxiliary, S::Inferred, S::Unknown})
        require(!confirmed(with(routine, S::FromObject), with(routine, source)),
                "An original end taken from your object confirmed a size");
    auto changed = guessed;
    changed.bytes[1] = std::byte{0x89};
    require(!confirmed(stated, changed), "Code that differs in one byte confirmed its guessed size");
    auto renamed = guessed;
    renamed.references[0].target_name = "_y";
    require(!confirmed(stated, renamed), "Code that points elsewhere confirmed its guessed size");
    auto longer = code({0x55, 0x8b, 0xec, 0xa1, 0, 0, 0, 0, 0x5d, 0x40, 0x48, 0xc3});
    longer.references = routine.references;
    longer.extent_source = S::Inferred;
    require(!confirmed(stated, longer), "A guessed size longer than the recorded one was confirmed");
    require(confirmed(with(routine, S::Inferred), with(routine, S::FunctionAuxiliary)),
            "The original's own end against your object's recorded size of the same length stayed unconfirmed");
    require(!confirmed(with(routine, S::Inferred), guessed), "Two ends that nobody recorded confirmed each other");
    require(!confirmed(with(routine, S::Unknown), with(routine, S::FunctionAuxiliary)),
            "An original end of unknown source was confirmed");
    auto unfinished = guessed;
    unfinished.diagnostics = {"Not compared to the end"};
    require(!confirmed(stated, unfinished), "An unfinished comparison confirmed a size");

    // Data: the same, and the row reads exact.
    auto table = code({1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0});
    table.storage = d::Storage::Data;
    const auto data = d::compare(with(table, S::Mapping), with(table, S::Inferred));
    require(data.extent_confirmed && data.data_statistics && data.data_statistics->state == d::DataState::Exact,
            "Equal data against a recorded size of the same length did not read exact");
    auto other = with(table, S::Inferred);
    other.bytes[8] = std::byte{4};
    require(!confirmed(with(table, S::Mapping), other), "Data that differs confirmed its guessed size");
    // Zeros left out up to the recorded size make the sizes agree by construction, which proves nothing.
    auto recorded = with(table, S::Mapping), padded = with(table, S::Inferred);
    padded.bytes.resize(16);
    padded.size = 16;
    padded.end_alignment = 8;
    (void)d::trim_fill(recorded, padded, false);
    require(padded.size == 12 && !confirmed(recorded, padded), "A size cut to the recorded one confirmed it");
    // Masks change what is reported, never what confirms a size.
    d::CompareOptions masked;
    masked.base_masks = {{8, 1}};
    const auto masked_result = d::compare(with(table, S::Mapping), other, masked);
    require(masked_result.masked && masked_result.masked->strict_percent == 100 && !masked_result.extent_confirmed,
            "Bytes equal only under a mask confirmed a size");
    require(!confirmed(with(table, S::Inferred), with(table, S::Inferred)), "Two guessed data sizes confirmed each other");
    // Original int t[10] read to its own end against int t[8] that records its size: the sizes differ.
    auto ten = code({1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0,
                     9, 0, 0, 0, 10, 0, 0, 0});
    ten.storage = d::Storage::Data;
    auto eight = ten;
    eight.bytes.resize(32);
    eight.size = 32;
    require(!confirmed(with(ten, S::Inferred), with(eight, S::CoffDataAllocation)),
            "int t[10] against int t[8] confirmed a size");
    // The same with the original read only as far as your object's 32 bytes: every byte matches, but the size
    // came from your object, so the row must not read exact. All 32 object bytes were compared, so bytes match.
    const auto borrowed = d::compare(with(eight, S::FromObject), with(eight, S::CoffDataAllocation));
    require(!borrowed.extent_confirmed && borrowed.compared_bytes == eight.size &&
                borrowed.equal_bytes == eight.size && borrowed.bytes_match_size_unknown && borrowed.data_statistics &&
                borrowed.data_statistics->state == d::DataState::BytesMatch,
            "int t[10] against int t[8] read exact over the size of your object");

    auto truncated_eight = with(eight, S::CoffDataAllocation);
    truncated_eight.bytes.resize(24);
    const auto truncated = d::compare(with(eight, S::FromObject), truncated_eight);
    require(!truncated.bytes_match_size_unknown, "A truncated stated object read bytes match");

    // Uninitialized data has no bytes, so the reserved sizes have to agree.
    const auto bss = [](std::uint64_t size, S source) {
        d::SymbolInput input;
        input.name = "fixture"; input.storage = d::Storage::Bss; input.size = size; input.extent_source = source;
        return input;
    };
    require(confirmed(bss(8, S::Mapping), bss(8, S::Inferred)), "Equal reserved sizes did not confirm a recorded one");
    require(!confirmed(bss(8, S::Mapping), bss(4, S::Inferred)), "Different reserved sizes confirmed a size");
    require(!confirmed(bss(8, S::Inferred), bss(8, S::Inferred)), "Two guessed reserved sizes confirmed each other");
}
void bytes_match_requires_an_extent_from_your_object()
{
    using S = d::ExtentSource;
    auto original = code({1, 2, 3, 4});
    original.storage = d::Storage::Data; original.extent_source = S::FromObject;
    auto object = original; object.extent_source = S::CoffDataAllocation;
    require(d::compare(original, object).bytes_match_size_unknown, "A complete stated object should read bytes match");
    object.extent_source = S::Inferred;
    const auto bounded = d::compare(original, object);
    require(bounded.bytes_match_size_unknown && !bounded.extent_confirmed && bounded.extent_settled_by.empty(),
            "Equal bytes bounded by the object's own layout should match without confirming its size");
}
void bytes_match_rejects_extents_from_outside_the_object()
{
    using S = d::ExtentSource;
    auto original = code({1, 2, 3, 4});
    original.storage = d::Storage::Data; original.extent_source = S::FromObject;
    auto object = original;
    for (const auto source : {S::Unknown, S::Mapping, S::FromObject, S::PackageMetadata, S::ProfileRecord}) {
        object.extent_source = source;
        require(!d::compare(original, object).bytes_match_size_unknown,
                "An object extent from outside the object read bytes match");
    }
}
void bytes_match_rejects_an_object_longer_than_the_original_guess()
{
    auto original = code({1, 2, 3, 4});
    original.storage = d::Storage::Data; original.extent_source = d::ExtentSource::Inferred;
    auto object = code({1, 2, 3, 4, 5, 6, 7, 8});
    object.storage = d::Storage::Data; object.extent_source = d::ExtentSource::Inferred;
    const auto result = d::compare(original, object);
    require(result.complete && result.equal_bytes == original.size && result.equal_bytes < object.size,
            "The fixture must compare equal shared bytes but leave part of the object without original bytes");
    require(!result.extent_confirmed && !result.bytes_match_size_unknown && result.data_statistics &&
                result.data_statistics->state == d::DataState::ExtentUnconfirmed,
            "An original guess shorter than the object's own extent read bytes match");
}
void bytes_match_rejects_section_difference()
{
    auto original = code({1, 2, 3, 4});
    original.storage = d::Storage::ReadOnlyData; original.extent_source = d::ExtentSource::FromObject;
    auto object = original; object.storage = d::Storage::Data; object.extent_source = d::ExtentSource::CoffDataAllocation;
    const auto result = d::compare(original, object);
    require(!result.placement_matches && !result.bytes_match_size_unknown, "Different sections read bytes match");
}
void bytes_match_rejects_bss_masks_padding_and_truncation()
{
    using S = d::ExtentSource;
    auto original = code({1, 2, 3, 4}); original.storage = d::Storage::Data; original.extent_source = S::FromObject;
    auto object = original; object.extent_source = S::CoffDataAllocation;
    auto bss = original; bss.storage = d::Storage::Bss; bss.bytes.clear();
    auto bss_object = bss; bss_object.extent_source = S::CommonDeclaration;
    require(!d::compare(bss, bss_object).bytes_match_size_unknown, "BSS geometry read bytes match");
    object.bytes.back() = std::byte{5};
    d::CompareOptions masked; masked.base_masks = {{3, 1}};
    const auto result = d::compare(original, object, masked);
    require(result.masked && result.masked->strict_percent == 100 && !result.bytes_match_size_unknown,
            "A masked-only match read bytes match");
    auto padded = code({1, 2, 3, 4, 0, 0, 0, 0}); padded.storage = d::Storage::Data; padded.extent_source = S::FromObject;
    auto padded_object = padded; padded_object.extent_source = S::CoffDataAllocation;
    padded_object.size = 4; padded_object.bytes.resize(4);
    d::CompareOptions padding; padding.padding = d::PaddingPolicy::Ignore;
    const auto hidden = d::compare(padded, padded_object, padding);
    require(hidden.policy && hidden.policy->strict_percent == 100 && !hidden.bytes_match_size_unknown && !hidden.policy->bytes_match_size_unknown,
            "A difference hidden by padding read bytes match");
    object = original; object.extent_source = S::CoffDataAllocation; object.bytes.resize(3);
    require(!d::compare(original, object).bytes_match_size_unknown, "A truncated capture read bytes match");
}
// An original end taken from your object is a guess wherever the end decides what counts as fill.
void an_end_taken_from_your_object_is_a_guess()
{
    using S = d::ExtentSource;
    // push ebp; ret; then two nop bytes: past a guessed end they are fill, and the end is provisional.
    auto target = code({0x55, 0xc3, 0x90, 0x90});
    target.extent_source = S::FromObject;
    auto base = code({0x55, 0xc3, 0x90, 0x90});
    base.extent_source = S::Inferred;
    require(d::trim_fill(target, base, true) && target.size == 2, "Fill past an end taken from your object was scored");
    require(!target.annotations.empty() && target.annotations.back().starts_with("Provisional extent"),
            "Fill past an end taken from your object was called int3 fill");
    // Zeros inside an end taken from your object are never cut to your object's size.
    auto data = code({1, 2, 3, 4, 5, 6, 0, 0});
    data.storage = d::Storage::Data;
    data.address = 0x3000;
    data.extent_source = S::FromObject;
    auto shorter = code({1, 2, 3, 4, 5, 6});
    shorter.storage = d::Storage::Data;
    require(d::trim_target_data_fill(data, shorter) == 0 && data.size == 8,
            "An original end taken from your object was cut to your object's size");
    data.extent_source = S::Mapping;
    require(d::trim_target_data_fill(data, shorter) == 2, "A recorded original size was not cut to its data");
}
// A two-level switch whose last selectors are zero, with no size in the mapping: the zeros are the table's, not fill,
// when the original's own bounds check proves how long the table is.
void selector_tables_end_where_their_bounds_check_proves()
{
    const std::uint64_t va = 0x401000;
    const auto put = [](std::vector<unsigned>& bytes, std::uint64_t value) {
        for (unsigned n = 0; n < 4; ++n) bytes.push_back(static_cast<unsigned>((value >> (8 * n)) & 255));
    };
    // 00 mov eax,[esp+4]; 04 xor ecx,ecx; 06 dec eax; 07 cmp eax,5; 0a ja 1e; 0c nop nop;
    // 0e mov cl,[eax+28]; 14 jmp [ecx*4+20]; 1b xor eax,eax; ret; 1e inc eax; ret;
    // 20 jump table (1b, 1e); 28 six selectors, the last two zero; 2e two bytes of zero padding.
    struct Shape {
        std::vector<unsigned> start{0x8b, 0x44, 0x24, 0x04}, guard{0x83, 0xf8, 0x05, 0x77, 0x12}, after{0x90, 0x90};
        std::vector<unsigned> selectors{0x01, 0x00, 0x01, 0x01, 0x00, 0x00}, padding{0x00, 0x00};
    };
    const auto original = [&](const Shape& shape) {
        std::vector<unsigned> bytes = shape.start;
        bytes.insert(bytes.end(), {0x33, 0xc9, 0x48});
        bytes.insert(bytes.end(), shape.guard.begin(), shape.guard.end());
        bytes.insert(bytes.end(), shape.after.begin(), shape.after.end());
        bytes.insert(bytes.end(), {0x8a, 0x88});
        put(bytes, va + 0x28);
        bytes.insert(bytes.end(), {0xff, 0x24, 0x8d});
        put(bytes, va + 0x20);
        bytes.insert(bytes.end(), {0x33, 0xc0, 0xc3, 0x40, 0xc3});
        put(bytes, va + 0x1b);
        put(bytes, va + 0x1e);
        bytes.insert(bytes.end(), shape.selectors.begin(), shape.selectors.end());
        bytes.insert(bytes.end(), shape.padding.begin(), shape.padding.end());
        auto input = inferred_code(bytes);
        input.address = va;
        return input;
    };
    // Your object's copy states its tables, as its COFF analysis finds them.
    const auto rebuilt = [&](const Shape& shape) {
        auto input = original(shape);
        input.extent_source = d::ExtentSource::CoffControlFlow;
        keep_first(input, 0x2e);
        input.storage_ranges = {{0x20, 8, d::StorageRangeKind::Data}, {0x28, 6, d::StorageRangeKind::Data}};
        return input;
    };
    const auto noted = [](const d::SymbolInput& input, std::string_view text) {
        return std::ranges::any_of(input.annotations, [&](const std::string& note) { return note.find(text) != note.npos; });
    };
    Shape shape;
    auto target = original(shape), base = rebuilt(shape);
    require(d::trim_fill(target, base, true) && target.size == 0x2e && base.size == 0x2e,
            "Zero selectors at the end of a proved table were left out as fill");
    require(noted(target, "Switch selector table at +0x28 ends at +0x2e, proved by its bounds check"), "The proved table end wasn't noted");
    require(target.extent_source == d::ExtentSource::Inferred, "A proved table end made the extent stated");
    const auto same = d::compare(target, base);
    require(same.complete && same.strict_percent == 100, "Matching switch tables didn't read 100%");
    // Real padding after the proved end is still left out, whether zero or nop.
    shape.padding = {0x90, 0x90, 0x90, 0x00};
    target = original(shape), base = rebuilt(shape);
    require(d::trim_fill(target, base, true) && target.size == 0x2e, "Padding after a proved table end was scored");
    shape.padding = {0x00, 0x00};
    // A different final selector in your object still differs.
    target = original(shape), base = rebuilt(shape);
    base.bytes[0x2d] = std::byte{0x01};
    require(d::trim_fill(target, base, true) && target.size == 0x2e, "A proved table was cut");
    require(d::compare(target, base).strict_percent < 100, "A different final selector matched");
    // An unproved bound widens nothing and says why.
    const auto unproved = [&](const Shape& changed, std::string_view why, std::string_view message) {
        auto target = original(changed), base = rebuilt(changed);
        require(d::trim_fill(target, base, true) && target.size == 0x2c, message);
        require(noted(target, "Switch selector table at +0x28 not proved: ") && noted(target, why), "The reason the table end isn't proved is missing");
        require(!noted(target, "proved by its bounds check"), "An unproved table end was noted as proved");
    };
    Shape changed;
    changed.guard = {0x85, 0xc0, 0x90, 0x77, 0x12}; // test eax,eax: no bound
    unproved(changed, "index range not bounded on every path", "A table with no compare was widened");
    changed.guard = {0x83, 0xf8, 0x05, 0x7f, 0x12}; // jg: a signed bound
    unproved(changed, "index range not bounded on every path", "A table bounded by a signed compare was widened");
    changed = {};
    changed.after = {0x40, 0x90}; // inc eax after the guard
    unproved(changed, "index range not bounded on every path", "A table whose index changed after the guard was widened");
    // The table may not run past the next symbol.
    auto cut = original(shape);
    keep_first(cut, 0x2d);
    base = rebuilt(shape);
    require(d::trim_fill(cut, base, true) && cut.size == 0x2c, "A table end past the next symbol was used");
    require(noted(cut, "table would run past the next symbol or contribution end at +0x2d"), "A table past the next symbol wasn't noted");
    // An indirect call resets what is known, and the guard after it still bounds the index.
    shape.start = {0xff, 0x51, 0x2c, 0x90}; // call [ecx+0x2c]
    target = original(shape), base = rebuilt(shape);
    require(d::trim_fill(target, base, true) && target.size == 0x2e, "An indirect call before the dispatch stopped the proof");
    // A size the mapping states is never widened or narrowed by the proof.
    target = original(Shape{});
    target.extent_source = d::ExtentSource::Mapping;
    base = rebuilt(Shape{});
    require(!d::trim_fill(target, base, true) && target.size == 0x30 && !noted(target, "Switch selector"), "A stated size was changed by the table proof");
}
void numbered_names()
{
    const auto loading = [](std::string name, std::optional<std::string> data) {
        auto input = code_of({0xa1, 0, 0, 0, 0, 0xc3}); // mov eax,[name]
        d::Reference field{1, 6, 4, std::move(name), 0, d::Storage::Data};
        field.target_data = std::move(data);
        input.references = {std::move(field)};
        return input;
    };
    const auto score = [](const d::SymbolInput& a, const d::SymbolInput& b) { return d::compare(a, b).strict_percent; };
    const std::string one("\x01\x02\x03\x04", 4), other("\x01\x02\x03\x05", 4);
    require(score(loading("$T100", one), loading("$T200", one)) == 100, "Numbered names holding the same data differ");
    // A static local keeps its mangled name and only its number changes, with no data to read in BSS.
    const auto stat = std::string("_?_x@?6??f@@YAXXZ@4HA$S");
    require(score(loading(stat + "1", std::nullopt), loading(stat + "2", std::nullopt)) == 100, "A static local differed by its build's number");
    require(score(loading(stat + "1", std::nullopt), loading("_?_y@?6??f@@YAXXZ@4HA$S1", std::nullopt)) < 100, "Two static locals matched");
    require(score(loading("_$S1", std::nullopt), loading("_$S2", std::nullopt)) < 100, "Unreadable numbered helpers matched by number alone");
    require(score(loading("$T100", one), loading("$T200", other)) < 100, "Numbered names holding different data match");
    require(score(loading("$T100", one), loading("$T200", std::nullopt)) < 100, "Unreadable data matched");
    require(score(loading("$T100", std::nullopt), loading("$T200", std::nullopt)) < 100, "Two unreadable sides matched");
    require(score(loading("$T100", one), loading("??_C@_03ABCD@x?$AA@", one)) == 100, "A numbered name and a pooled string with the same data differ");
    // Only the width the instruction reads counts.
    require(score(loading("$T100", one + "x"), loading("$T200", one + "y")) == 100, "Bytes the instruction doesn't read were compared");
    // `lea` reads nothing, but Microsoft projects compare 4 bytes for it too.
    const auto address = [&](std::string name, std::string data) {
        auto input = loading(std::move(name), std::move(data));
        input.bytes = code_of({0x8d, 0x81, 0, 0, 0, 0, 0xc3}).bytes; // lea eax,[ecx+name]
        input.size = 7;
        input.references[0].offset = 2;
        return input;
    };
    require(score(address("$T100", one + "x"), address("$T200", one + "y")) == 100 && score(address("$T100", one), address("$T200", other)) < 100,
            "lea compares another number of bytes than before");
    // A name a source file chose is identity, whatever it holds.
    require(score(loading("_first", one), loading("_second", one)) < 100, "Chosen names matched by their data");
    require(score(loading("$T100", one), loading("_second", one)) < 100, "A chosen name matched a numbered one");
    // A relocated word is an address that varies by build, so it says nothing either way.
    auto left = loading("$T100", one), right = loading("$T200", other);
    left.references[0].target_data_relocated = right.references[0].target_data_relocated = {{std::uint8_t{3}, std::uint8_t{1}}};
    require(score(left, right) == 100, "A relocated data byte was compared");
}
void file_scope_numbered_static_relocations()
{
    auto original = code({0x20, 0x30, 0x40, 0});
    auto rebuilt = code({0, 0, 0, 0});
    original.storage = rebuilt.storage = d::Storage::Data;
    original.references = {reference(0, "_mission$S101")};
    rebuilt.references = {reference(0, "_mission$S93")};
    auto& mapped = original.references.front();
    auto& coff = rebuilt.references.front();
    mapped.target_storage = coff.target_storage = d::Storage::Data;
    mapped.mapped_own_static = true;
    coff.coff_target_own_static = true;
    const auto match = d::compare(original, rebuilt);
    require(match.complete && match.strict_percent == 100 && match.data_statistics->equal_relocation_bytes == 4,
            "A renumbered file-scope static lost its relocated word");
    require(d::compare(rebuilt, original).strict_percent == 100, "Static scope matching depends on side order");

    const auto different = [&] { return d::compare(original, rebuilt).data_statistics->equal_relocation_bytes == 0; };
    mapped.mapped_own_static = false;
    require(different(), "A stem without mapped local ownership matched");
    mapped.mapped_in_another_module = true;
    require(different(), "Same-stem statics in different modules matched");
    // An instruction reading the same bytes must also respect the known foreign module.
    auto load = code({0xa1, 0, 0, 0, 0, 0xc3});
    auto other = load;
    load.references = {mapped};
    other.references = {coff};
    load.references.front().offset = other.references.front().offset = 1;
    load.references.front().target_data = other.references.front().target_data = "same";
    require(d::compare(load, other).strict_percent < 100, "Numbered contents bypassed a known module mismatch");

    mapped.mapped_in_another_module = false;
    mapped.mapped_own_static = true;
    coff.coff_target_own_static = false;
    require(different(), "A rebuilt target without a static definition matched");
    coff.coff_target_own_static = true;
    coff.target_name = "_other$S93";
    require(different(), "Different file-scope variable names matched");
    coff.target_name = "_mission$S93x";
    require(different(), "A non-decimal static suffix matched");
    coff.target_name = "_mission$S93";
    coff.addend = 4;
    require(different(), "A numbered static hid a different addend");
    coff.addend = 0;
    coff.type = 20;
    require(different(), "A numbered static hid a different relocation type");
    coff.type = 6;
    coff.target_storage = d::Storage::Bss;
    require(different(), "A numbered static hid a different storage class");
    coff.target_storage = d::Storage::Data;
    mapped.target_name = "_$S101";
    coff.target_name = "_$S93";
    require(different(), "Bare compiler numbers established a static identity");
}
// The original calls _Helper of another module; your object calls its own static _Helper. The name is no mapping cause,
// for a relocated call and for one read from a call without a relocation.
void a_static_of_your_object_is_no_mapping_cause_for_another_modules_symbol()
{
    for (const bool assembled : {false, true}) {
        auto original = code({0xe8, 0, 0, 0, 0, 0xc3});
        auto rebuilt = original;
        auto mapped = reference(1, "_Helper");
        mapped.type = 20;
        mapped.target_storage = d::Storage::Code;
        mapped.target_address = 0x402000;
        auto yours = mapped;
        yours.coff_target_own_static = true;
        yours.coff_target_location = d::Location::Defined;
        yours.assembled_branch = assembled;
        original.references = {mapped};
        rebuilt.references = {yours};
        const auto same = d::compare(original, rebuilt);
        require(same.complete && same.strict_percent == 100 && same.code_only_percent == 100,
                "A static of your object did not match a mapped static of the same module");
        original.references[0].mapped_in_another_module = true;
        for (const auto& result : {d::compare(original, rebuilt), d::compare(rebuilt, original)})
            require(result.strict_percent < 100 && result.code_only_percent < 100 && result.established_causes == 0,
                    "A static of your object was a mapping cause for another module's symbol");
    }
}

// No row starts inside an instruction, so a jump there has no row to compare by.
void a_jump_into_an_instruction_compares_by_the_byte_it_lands_on()
{
    const auto original = code({0x74, 1, 0xb8, 1, 2, 3, 4, 0xc3}); // jz into the bytes of mov eax,0x4030201
    const auto equal = [&](const d::SymbolInput& a, const d::SymbolInput& b) {
        const auto result = d::compare(a, b);
        return result.rows.front().change == d::Change::Equal;
    };
    require(equal(original, original), "the same jump into the same instruction differs");
    require(equal(code({0x40, 0x74, 1, 0xb8, 1, 2, 3, 4, 0xc3}), code({0x40, 0x74, 1, 0xb8, 1, 2, 3, 4, 0xc3})), "one instruction later");
    require(!equal(original, code({0x74, 2, 0xb8, 1, 2, 3, 4, 0xc3})), "a jump to another byte of the instruction is equal");
    require(!equal(original, code({0x74, 1, 0xb8, 1, 2, 3, 5, 0xc3})), "a jump into an instruction with other bytes is equal");
    require(!equal(original, code({0x74, 0, 0xb8, 1, 2, 3, 4, 0xc3})), "a jump to the start of the instruction is equal");
    // A relocated field has other bytes on each side, so nothing says what the jump executes.
    auto relocated = original;
    relocated.references = {reference(3, "_value")};
    require(!equal(relocated, relocated), "a jump into a relocated field is equal");
    // The two rows read the same, so they say why they differ.
    const auto says = [&](const d::SymbolInput& a, const d::SymbolInput& b, std::string_view text) {
        const auto causes = d::compare(a, b).rows.front().causes;
        return causes.size() == 1 && causes.front().find(text) != std::string::npos;
    };
    require(says(relocated, relocated, "an address that the link fills in"), "a jump into a relocated field does not say why it differs");
    require(says(original, code({0x74, 1, 0xb8, 1, 2, 3, 5, 0xc3}), "with other bytes"), "a jump into other bytes does not say why it differs");
    auto table = original;
    table.storage_ranges = {{2, 5, d::StorageRangeKind::Data}};
    require(says(table, table, "not code"), "a jump into data does not say why it differs");
}
void a_call_into_its_own_function_compares_by_the_row_it_lands_on()
{
    // `yours` is at 0 of its section and the original is in the image.
    const auto original = [](const std::vector<unsigned>& bytes) {
        auto input = inferred_code(bytes);
        input.extent_source = d::ExtentSource::Mapping;
        input.name = "first";
        input.address = 0x401000;
        return input;
    };
    const auto yours = [](const std::vector<unsigned>& bytes) {
        auto input = inferred_code(bytes);
        input.extent_source = d::ExtentSource::Mapping;
        input.name = "first";
        return input;
    };
    const auto compared = [](const d::SymbolInput& a, const d::SymbolInput& b, std::size_t row = 1) { return d::compare(a, b).rows.at(row); };
    const auto equal = [&](const d::SymbolInput& a, const d::SymbolInput& b, std::size_t row = 1) { return compared(a, b, row).change == d::Change::Equal; };

    const std::vector<unsigned> recursive{0x40, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xc3}; // inc eax; call first; ret
    const auto same = compared(original(recursive), yours(recursive));
    require(same.change == d::Change::Equal, "a call to the start of its own function differs");
    require(same.target->tokens.back().text == "first" && same.base->tokens.back().text == "first" && !same.target->branch_row, "the call does not show the function");
    require(d::compare(original(recursive), yours(recursive)).strict_percent == 100, "the function is not at 100%");

    // A longer row in front of the call moves the offset of the place, but not the row.
    const auto shifted = compared(original({0x83, 0xc0, 0x01, 0x48, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xc3}), yours({0x05, 1, 0, 0, 0, 0x48, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xc3}), 2);
    require(shifted.change == d::Change::Equal && shifted.target->tokens.back().text == "first+0x3" && shifted.base->tokens.back().text == "first+0x5"
                && shifted.target->branch_row == 1u && shifted.base->branch_row == 1u, "a call to the same row differs");
    require(!equal(original({0x40, 0x48, 0xe8, 0xf9, 0xff, 0xff, 0xff, 0xc3}), yours({0x40, 0x48, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xc3}), 2), "a call to another row matches");
    require(equal(original({0xe8, 0, 0, 0, 0, 0x58, 0xc3}), yours({0xe8, 0, 0, 0, 0, 0x58, 0xc3}), 0), "a call that gets the address of the next instruction differs");

    // Into mov eax, 0x4030201.
    const std::vector<unsigned> inner{0xe8, 1, 0, 0, 0, 0xb8, 1, 2, 3, 4, 0xc3};
    require(equal(original(inner), yours(inner), 0), "a call to the same byte of an equal instruction differs");
    const auto other = compared(original(inner), yours({0xe8, 1, 0, 0, 0, 0xb8, 1, 2, 3, 5, 0xc3}), 0);
    require(other.change != d::Change::Equal && other.causes.size() == 1 && other.causes.front().starts_with("The call leads into an instruction"),
            "a call into other bytes matches, or does not say why it differs");
    require(!equal(original(inner), yours({0xe8, 2, 0, 0, 0, 0xb8, 1, 2, 3, 4, 0xc3}), 0), "a call to another byte of the instruction matches");

    // Only one side has a relocation.
    auto relocated = yours({0x40, 0xe8, 0, 0, 0, 0, 0xc3});
    relocated.references = {reference(2, "first")};
    relocated.references[0].type = 20;
    auto elsewhere = relocated;
    relocated.references[0].local_target_offset = 0;
    require(equal(original(recursive), relocated), "your relocation to the function itself does not match a call without one");
    require(!equal(original(recursive), elsewhere), "a relocation to another place matches because of its name");
    relocated.references[0].local_target_offset = 1;
    require(!equal(original(recursive), relocated), "a relocation to another row of the function matches");
    relocated.references[0].local_target_offset = 0;
    auto stored = original(recursive);
    stored.references = relocated.references;
    require(equal(stored, yours(recursive)), "a relocation in the mapping does not match your call without one");
    stored.references[0].target_name = "second";
    require(!equal(stored, relocated), "two relocations no longer compare by name");
    // One that is read from the bytes of the original.
    auto observed = original(recursive);
    observed.references = {reference(2, "alias")};
    observed.references[0].type = 20;
    observed.references[0].state = d::ReferenceState::Observed;
    observed.references[0].target_address = 0x401000;
    require(equal(observed, relocated), "a reference read from the bytes does not lead to the function");
    observed.references[0].target_address = 0x401100;
    require(!equal(observed, relocated), "a reference to another function leads to this one");
    // The mapping says that the field is no reference.
    auto number = original(recursive);
    number.references = {reference(2, "first")};
    number.references[0].type = 20;
    number.references[0].state = d::ReferenceState::Rejected;
    require(!equal(number, relocated), "a field that is no reference matches a relocation");
    const auto rejected = compared(number, yours(recursive));
    require(rejected.change == d::Change::Equal && rejected.target->tokens.back().text == "first", "a field that is no reference does not match your call without one");
    require(!equal(number, yours({0x40, 0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3})), "a field that is no reference matches a call to another place");

    // The guessed end of the original is behind the next function, and the call leads there. Yours calls that by name, or
    // leads out of the function.
    auto next = original({0x40, 0xe8, 2, 0, 0, 0, 0xc3, 0x90, 0x33, 0xc0, 0xc3});
    next.extent_source = d::ExtentSource::Inferred;
    auto named = yours({0x40, 0xe8, 0, 0, 0, 0, 0xc3});
    named.references = {reference(2, "second")};
    named.references[0].type = 20;
    require(!equal(next, named), "a call to the next function matches another function");
    require(!equal(next, yours({0x40, 0xe8, 2, 0, 0, 0, 0xc3})), "a call to the next function matches one out of your function");
    require(!equal(next, yours(recursive)), "a call to the next function matches a recursive one");
    // Two numbers that are the same by chance.
    auto high = yours({0x40, 0xe8, 0xfa, 0x0f, 0x40, 0x00, 0xc3});
    require(!equal(original(recursive), high), "a place in the original matches an offset in your section");
}
void watcom_fill_ends_at_an_alignment()
{
    // `ends`: whether the bytes from `code` on are fill. Both sides start at the address.
    const auto sizes = [](const std::vector<unsigned>& bytes, std::uint64_t address, std::string_view toolchain = "watcom10.6",
                          d::ExtentSource source = d::ExtentSource::Mapping) {
        auto target = inferred_code(bytes), base = inferred_code(bytes);
        target.address = base.address = address;
        target.extent_source = source;
        (void)d::trim_fill(target, base, true, toolchain);
        return std::pair{target.size, base.size};
    };
    using Sizes = std::pair<std::uint64_t, std::uint64_t>;
    require(sizes({0xc3, 0x8d, 0x40, 0x00}, 0x1000) == Sizes{1, 1}, "lea eax, [eax+0] up to a multiple of 4 is code");
    require(sizes({0x40, 0xc3, 0x8b, 0xc0}, 0x1000) == Sizes{2, 2}, "mov eax, eax up to a multiple of 4 is code");
    require(sizes({0x40, 0xc3, 0x8b, 0xc0}, 0x1001) == Sizes{4, 4}, "mov eax, eax that ends at no alignment is fill");
    require(sizes({0x40, 0x40, 0x8b, 0xc0}, 0x1000) == Sizes{4, 4}, "mov eax, eax that the code runs into is fill");
    require(sizes({0x74, 0x01, 0xc3, 0x90}, 0x1000) == Sizes{4, 4}, "nop that a jump leads to is fill");
    require(sizes({0xc3, 0x8b, 0xd2, 0x90}, 0x1000) == Sizes{4, 4}, "mov edx, edx up to a multiple of 4 only is fill");
    require(sizes({0xc3, 0x8d, 0x92, 0, 0, 0, 0, 0x8b, 0xd2}, 0x1007) == Sizes{1, 1}, "library fill up to a multiple of 16 is code");
    // Zeros after it are the linker's, so your object has none.
    require(sizes({0x40, 0x40, 0xc3, 0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 0x1000) == Sizes{3, 16}, "zeros of the linker after fill");
    require(sizes({0x40, 0x40, 0xc3, 0x90, 0, 0, 0, 0}, 0x1000) == Sizes{3, 8}, "zeros of the linker up to a multiple of 4");
    require(sizes({0x40, 0xc3, 0, 0}, 0x1000) == Sizes{2, 4}, "zeros of the linker without fill in front");
    require(sizes({0x40, 0xc3, 0}, 0x1000) == Sizes{3, 3}, "zeros that end at no alignment are fill");
    require(sizes({0x40, 0x40, 0, 0}, 0x1000) == Sizes{4, 4}, "zeros that the code runs into are fill");
    // Loop alignment in the middle and the fill at the end.
    require(sizes({0x40, 0x8b, 0xc0, 0x90, 0x48, 0x75, 0xfd, 0xc3, 0xc3, 0x8d, 0x40, 0x00}, 0x1000) == Sizes{9, 9}, "fill in front of a loop");
    require(sizes({0xc3, 0xcc, 0xcc, 0xcc}, 0x1000) == Sizes{4, 4}, "int3 is Watcom's fill");
    require(sizes({0xc3, 0x8b, 0xc0, 0x90}, 0x1000, "msvc6") == Sizes{4, 3}, "a Microsoft project has Watcom's fill"); // Only the inferred size loses its nop.
}
void a_branch_place_compares_by_name_and_distance()
{
    const auto placed = [](unsigned distance, std::vector<std::string> names, std::int64_t addend, std::uint64_t address = 0) {
        auto input = code({0x74, distance, 0xc3});
        input.address = address;
        input.branch_places = {{1, std::move(names), addend}};
        return input;
    };
    const auto equal = [](const d::SymbolInput& a, const d::SymbolInput& b) { return d::compare(a, b).strict_percent == 100; };
    const auto original = placed(0x20, {"first", "second"}, 4, 0x401000); // Its address is one in the image, as in an original.
    require(equal(original, placed(0x30, {"second"}, 4)), "one of the names of an address does not match");
    require(!equal(original, placed(0x20, {"second"}, 5)), "another distance from the same name matches");
    require(!equal(original, placed(0x20, {"third"}, 4)), "another name matches because the bytes do");
    require(!equal(original, code({0x74, 0x20, 0xc3})), "a place matches a side without one");
    const auto shown = d::compare(original, placed(0x30, {"second"}, 4)).rows.front();
    require(shown.target->tokens.back().text == "second+0x4" && shown.base->tokens.back().text == "second+0x4", "equal places are shown as numbers");

    // One side can have a reference, when only the other has two names there.
    auto call = code({0xe8, 0, 0, 0, 0, 0xc3});
    auto named = call;
    call.branch_places = {{1, {"first", "second"}, 0}};
    named.references = {reference(1, "second")};
    named.references[0].type = 20;
    require(equal(named, call) && equal(call, named), "a reference does not match a place with its name");
    auto elsewhere = code({0xe8, 8, 0, 0, 0, 0xc3});
    elsewhere.branch_places = call.branch_places;
    require(equal(elsewhere, call), "the same place at another distance differs");
    elsewhere.branch_places[0].other_module = true;
    require(equal(elsewhere, named) && !equal(elsewhere, call), "your own code matches a place in another module");
    named.references[0].coff_target_own_static = true;
    require(equal(call, named) && !equal(elsewhere, named), "a static matches the same name in another module");
    named.references[0].state = d::ReferenceState::Unresolved;
    require(!equal(named, call), "a reference that is not accepted matches a place");

    // The mapping's relocation leads to another module, or your object's to an external that the original has as a static.
    named.references[0] = reference(1, "second");
    named.references[0].type = 20;
    named.references[0].mapped_in_another_module = true;
    require(!equal(named, call), "your own code matches a reference to another module");
    named.references[0].mapped_in_another_module = false;
    named.references[0].coff_undefined_external = true;
    named.references[0].coff_target_location = d::Location::Undefined;
    require(equal(call, named), "an external at a place with its name differs");
    call.branch_places[0].static_names = {"first"};
    require(equal(call, named), "another name's static decides");
    call.branch_places[0].static_names = {"second"};
    require(!equal(call, named), "an undefined external matches a static of the original's module");
    call.branch_places[0].static_names.clear();
    call.branch_places[0].owned = {"id-second"};
    named.references[0].other_statics = std::make_shared<const std::vector<diffzilla::StableId>>(1, "id-third");
    require(equal(call, named), "a static at another place decides");
    named.references[0].other_statics = std::make_shared<const std::vector<diffzilla::StableId>>(1, "id-second");
    require(!equal(call, named), "an undefined external matches a static of another module");
}
void statics_that_a_name_can_mean()
{
    auto original = code({0xa1, 0, 0, 0, 0, 0xc3});
    original.references = {reference(1, "_value")};
    auto rebuilt = original;
    auto& mapped = original.references[0];
    auto& yours = rebuilt.references[0];
    mapped.native_target = "value";
    yours.other_statics = std::make_shared<const std::vector<diffzilla::StableId>>(1, "value");
    const auto differs = d::compare(original, rebuilt);
    require(differs.complete && differs.strict_percent < 100 && differs.rows[0].causes.size() == 1 && differs.rows[0].causes[0].find("says it is a static") != std::string::npos,
            "an external matches a static, or the row does not say why");
    require(differs.code_only_percent == 100, "a difference that the mapping can explain counts as one of the code");
    // A fold or a replica can make another definition of that name the target.
    mapped.native_target = "member";
    require(d::compare(original, rebuilt).strict_percent == 100, "a definition with the name of a static differs");
    mapped.native_target = "value";
    d::CompareOptions relaxed;
    relaxed.criteria.name = false;
    relaxed.criteria.mapped_address = true;
    require(d::compare(original, rebuilt, relaxed).strict_percent < 100, "addresses don't decide which symbol it is");
    relaxed.criteria.mapped_address = false;
    const auto unnamed = d::compare(original, rebuilt, relaxed);
    require(unnamed.strict_percent == 100 && unnamed.code_only_percent == 100, "a static differs although neither names nor addresses are compared");

    yours.other_statics.reset();
    yours.coff_target_own_static = true;
    yours.unproved_static = "No module owns _value";
    const auto open = d::compare(original, rebuilt);
    require(!open.complete && open.unproved_static && open.compared_to_end() && open.diagnostics.size() == 1
                && open.diagnostics[0].starts_with("No module owns _value"), "one of two statics is certain");
    auto shorter = rebuilt;
    shorter.bytes.back() = std::byte{0xcb};
    const auto elsewhere = d::compare(original, shorter);
    require(elsewhere.complete && !elsewhere.unproved_static && elsewhere.strict_percent < 100, "a certain difference is incomplete");
    require(d::compare(original, rebuilt, relaxed).complete, "names decide although they are not compared");
    mapped.target_name = "_another";
    require(d::compare(original, rebuilt).complete, "a static with another name is incomplete, not different");
    // The contents decide for a numbered name.
    mapped.target_name = yours.target_name = "$SG5";
    mapped.target_data = yours.target_data = "text";
    require(d::compare(original, rebuilt).complete && d::compare(original, rebuilt).strict_percent == 100, "equal contents of a numbered name are incomplete");
}

void reviewed_views()
{
    const auto loading = [](std::string name, std::int64_t addend) {
        auto input = code_of({0xa1, 0, 0, 0, 0, 0xc3}); // mov eax,[name+addend]
        input.references = {d::Reference{1, 6, 4, std::move(name), addend, d::Storage::Data}};
        return input;
    };
    auto view = loading("view", 0);
    view.references[0].target_view_owner = "owner";
    view.references[0].target_view_offset = 0x3c;
    require(d::compare(view, loading("owner", 0x3c)).strict_percent == 100, "A view differed from its place in its owner");
    require(d::compare(loading("owner", 0x3c), view).strict_percent == 100, "A view's owner differed from the view, sides swapped");
    require(d::compare(view, loading("owner", 0x40)).strict_percent < 100, "A view matched another place in its owner");
    require(d::compare(view, loading("other", 0x3c)).strict_percent < 100, "A view matched another object");
    require(d::compare(view, loading("view", 0)).strict_percent == 100, "A view differed from itself");
    view.references[0].addend = 4;
    require(d::compare(view, loading("owner", 0x40)).strict_percent == 100, "A view's addend was lost");
    d::CompareOptions addresses;
    addresses.criteria.name = false;
    addresses.criteria.mapped_address = true;
    require(d::compare(view, loading("owner", 0x40), addresses).strict_percent < 100, "A view stood in for an address it has no evidence of");
}
// A table entry names an instruction: code that shifted moves the offset, not the instruction it lands on.
void inline_addresses()
{
    const auto table = [](std::vector<std::uint32_t> bytes, std::uint32_t at, std::uint32_t destination) {
        auto input = code_of(bytes);
        input.storage_ranges = {{at, 4, d::StorageRangeKind::Data}};
        d::Reference field{at, 6, 4, "self", 0, d::Storage::Code};
        field.local_target_offset = destination;
        input.references = {std::move(field)};
        return input;
    };
    const auto entry = [](const d::SymbolInput& a, const d::SymbolInput& b) {
        for (const auto& row : d::compare(a, b).rows)
            if (row.target && row.target->kind == d::Line::Kind::Data) return row.change;
        throw std::runtime_error("no table row");
    };
    const auto left = table({0x90, 0xc3, 0, 0, 0, 0}, 2, 1);
    require(entry(left, table({0x90, 0x90, 0xc3, 0, 0, 0, 0}, 3, 2)) == d::Change::Equal, "A table entry differed only because code shifted");
    require(entry(left, table({0x90, 0x90, 0xc3, 0, 0, 0, 0}, 3, 0)) == d::Change::Arguments, "A table entry matched another instruction");
    require(entry(left, table({0x90, 0xc3, 0, 0, 0, 0}, 2, 0)) == d::Change::Arguments, "An entry for another instruction matched at the same size");
}
// The original's fields hold real addresses, so its jump tables can be read from its own bytes.
void original_tables_come_from_its_own_bytes()
{
    const std::uint64_t va = 0x401000;
    const auto put = [](std::vector<std::uint32_t>& bytes, std::uint64_t value) {
        for (unsigned n = 0; n < 4; ++n) bytes.push_back(static_cast<std::uint32_t>((value >> (8 * n)) & 255));
    };
    // cmp eax,1; ja 0x0d; jmp [eax*4+0x10]; 0c: ret; 0d: ret; 0e: nop nop; 10: two entries.
    const auto function = [&](std::uint64_t address, std::uint32_t first, std::uint32_t second) {
        std::vector<std::uint32_t> bytes{0x83, 0xf8, 0x01, 0x77, 0x08, 0xff, 0x24, 0x85};
        put(bytes, address + 0x10);
        bytes.insert(bytes.end(), {0xc3, 0xc3, 0x90, 0x90});
        put(bytes, address + first);
        put(bytes, address + second);
        return bytes;
    };
    const auto field = [](std::uint32_t at, std::optional<std::uint32_t> local) {
        d::Reference reference{at, 6, 4, "self", 0, d::Storage::Code};
        reference.local_target_offset = local;
        return reference;
    };
    const auto original = [&](std::uint32_t first, std::uint32_t second) {
        auto input = code_of(function(va, first, second));
        input.address = va;
        input.references = {field(8, std::nullopt), field(0x10, std::nullopt), field(0x14, std::nullopt)};
        input.references[0].target_address = va + 0x10;
        input.references[1].target_address = va + first;
        input.references[2].target_address = va + second;
        return input;
    };
    auto rebuilt = code_of(function(0, 0xc, 0xd));
    rebuilt.storage_ranges = {{0xe, 2, d::StorageRangeKind::Padding}, {0x10, 8, d::StorageRangeKind::Data}};
    rebuilt.references = {field(8, 0x10), field(0x10, 0xc), field(0x14, 0xd)};
    const auto same = d::compare(original(0xc, 0xd), rebuilt);
    require(same.complete && same.diagnostics.empty(), "The original's own table wasn't read");
    require(std::ranges::any_of(same.rows, [](const auto& row) { return row.target && row.target->kind == d::Line::Kind::Data; }),
            "The original's table was decoded as instructions");
    require(same.strict_percent == 100, "An identical switch didn't match");
    const auto swapped = d::compare(original(0xd, 0xc), rebuilt);
    require(swapped.complete && swapped.strict_percent < 100, "A table with its entries swapped matched");
    // Bytes that don't read as a table give no evidence, and the refusal stands.
    auto plain = code_of(std::vector<std::uint32_t>(0x18, 0x90));
    plain.bytes.back() = std::byte{0xc3};
    plain.address = va;
    const auto refused = d::compare(plain, rebuilt);
    require(!refused.complete && std::ranges::any_of(refused.diagnostics, [](const auto& text) { return text.find("Storage-range information must come from the code input itself") != text.npos; }),
            "Code with no table of its own took the rebuilt side's ranges");
    // A table reached through an address outside the function isn't this function's.
    auto elsewhere = original(0xc, 0xd);
    elsewhere.address = va + 0x1000;
    require(!d::compare(elsewhere, rebuilt).complete, "A table outside the function was read as its own");
}
void tests()
{
    weak_comparison();
    original_tables_come_from_its_own_bytes();
    a_guessed_bss_size_can_run_into_padding();
    a_field_of_the_original_can_hold_a_weak_references_default();
    inline_addresses();
    reviewed_views();
    trailing_padding();
    numbered_names();
    alignment_matches_the_reference();
    a_tie_goes_to_the_alignment_with_identical_rows();
    large_stretches();
    auto mixed = code({0xc3, 0x0f, 0x0f, 0x0f}); // ret followed by selector bytes, not instructions.
    mixed.storage_ranges = {{1, 3, d::StorageRangeKind::Data}};
    auto mixed_result = d::compare(mixed, mixed);
    require(mixed_result.complete && mixed_result.strict_percent == 100 && mixed_result.rows.size() == 4
        && mixed_result.rows[1].target->kind == d::Line::Kind::Data
        && mixed_result.rows[1].target->tokens.front().text == ".byte", "Declared selectors were decoded as instructions");
    auto declared = code({0xc3,0x90,0x90,0x90}), undecorated = declared;
    declared.storage_ranges = {{1,3,d::StorageRangeKind::Data}};
    require(!d::compare(declared,undecorated).complete && !d::compare(undecorated,declared).complete
        && undecorated.storage_ranges.empty(), "Missing independent storage-range evidence was accepted");
    auto altered_inline=mixed;altered_inline.bytes.back()=std::byte{0};
    const auto inline_change=d::compare(mixed,altered_inline);
    require(inline_change.strict_percent<100&&inline_change.code_statistics&&inline_change.code_statistics->strict_percent==100
        &&inline_change.code_statistics->target_bytes==1&&inline_change.code_statistics->target_instructions==1,
        "Inline data differences polluted executable-only measures");
    auto altered_code=mixed;altered_code.bytes[0]=std::byte{0xcc};
    require(d::compare(mixed,altered_code).code_statistics->strict_percent<100,"Executable-only measures hid a code change");
    auto missing_backing = mixed; missing_backing.bytes.resize(1);
    mixed_result = d::compare(missing_backing, missing_backing);
    require(!mixed_result.complete && mixed_result.rows.size() == 1,
        "Missing range backing was rejected or replaced with synthetic bytes");
    auto other_storage = mixed; other_storage.storage_ranges.clear(); other_storage.storage = d::Storage::Data;
    mixed_result = d::compare(mixed, other_storage);
    require(mixed_result.complete && !mixed_result.placement_matches && mixed_result.equal_bytes == 4,
        "Declared inline storage prevented a cross-storage finding");
    require(!d::compare(other_storage, mixed).placement_matches, "Cross-storage range comparison was asymmetric");
    auto moved = code({0x90, 0xc3, 0x0f, 0x0f, 0x0f});
    moved.storage_ranges = {{2, 3, d::StorageRangeKind::Data}};
    mixed_result = d::compare(mixed, moved);
    require(mixed_result.complete && mixed_result.penalty == 100, "Code insertion changed positional storage identity");
    for (const auto& row : mixed_result.rows) if (row.target && row.target->kind == d::Line::Kind::Data)
        require(row.change == d::Change::Equal && row.base->offset == row.target->offset + 1, "Moved data bytes were paired by absolute offset");
    auto positional = code({0xc3, 0, 1, 0}), extra = code({0xc3, 0, 0, 1, 0});
    positional.storage_ranges = {{1, 3, d::StorageRangeKind::Data}};
    extra.storage_ranges = {{1, 4, d::StorageRangeKind::Data}};
    mixed_result = d::compare(positional, extra);
    require(mixed_result.rows[2].change == d::Change::Arguments && mixed_result.rows[3].change == d::Change::Arguments
        && mixed_result.rows[2].base->offset == 2 && mixed_result.rows[3].base->offset == 3,
        "Inline data used byte LCS instead of positional comparison");
    auto padded = code({0xc3, 0x90, 0xff});
    padded.storage_ranges = {{2, 1, d::StorageRangeKind::Data}, {1, 1, d::StorageRangeKind::Padding}};
    auto more_padding = code({0xc3, 0x90, 0x90, 0xff});
    more_padding.storage_ranges = {{1, 2, d::StorageRangeKind::Padding}, {3, 1, d::StorageRangeKind::Data}};
    mixed_result = d::compare(padded, more_padding);
    require(mixed_result.complete && mixed_result.penalty == 100 && mixed_result.rows.back().change == d::Change::Equal,
        "Padding was masked or changed the following data range's identity");
    auto different_padding = padded; different_padding.bytes[1] = std::byte{0xcc};
    require(d::compare(padded, different_padding).strict_percent < 100, "Padding annotation silently hid differing bytes");
    auto word = code({0xc3, 0, 0, 0, 0});
    word.storage_ranges = {{1, 4, d::StorageRangeKind::Data}}; word.references = {reference(1, "table-entry")};
    mixed_result = d::compare(word, word);
    require(mixed_result.complete && mixed_result.rows.size() == 2 && mixed_result.rows[1].target->length == 4
        && mixed_result.rows[1].target->tokens.front().text == ".dword", "Inline pointer field was split or decoded as code");
    auto branch_data = code({0xeb, 0, 0xff});
    branch_data.storage_ranges = {{2, 1, d::StorageRangeKind::Data}};
    mixed_result = d::compare(branch_data, branch_data);
    require(!mixed_result.complete && !mixed_result.diagnostics.empty() && !mixed_result.rows[0].target->branch_row,
        "Declared data was exposed as an executable branch destination");
    auto split_instruction = code({0xb8, 1, 0, 0, 0});
    split_instruction.storage_ranges = {{2, 3, d::StorageRangeKind::Data}};
    require(!d::compare(split_instruction, split_instruction).complete, "A storage boundary truncated an instruction without a warning");
    const auto refuses = [](const d::SymbolInput& input) {
        bool refused = false;
        try { (void)d::compare(input, input); } catch (const ValidationError&) { refused = true; }
        require(refused, "Malformed inline storage annotation was accepted");
    };
    for (const auto& ranges : {std::vector<d::StorageRange>{{1,0}}, {{1,4}}, {{1,2},{2,1}},
        {{UINT32_MAX,2}}, {{1,1,static_cast<d::StorageRangeKind>(255)}}}) {
        auto invalid = mixed; invalid.storage_ranges = ranges; refuses(invalid);
    }
    auto crossing = word; crossing.storage_ranges = {{2,3}}; refuses(crossing);
    crossing.storage_ranges = {{1,3}}; refuses(crossing);
    crossing.storage_ranges = {{1,4,d::StorageRangeKind::Padding}}; refuses(crossing);
    crossing = mixed; crossing.storage = d::Storage::Data; refuses(crossing);
    crossing = mixed; crossing.storage_ranges.assign(65537, {1,1}); refuses(crossing);
    const auto a = code({0xb8, 1, 0, 0, 0, 0xc3}); // mov eax,1; ret
    auto annotated = a; annotated.annotations = {"Runtime property is not proved"};
    const auto annotated_result = d::compare(annotated,annotated);
    require(annotated_result.complete && annotated_result.annotations.size() == 2 && annotated_result.strict_percent == 100,
        "Informational evidence labels were dropped or treated as missing input");
    annotated.annotations.assign(1025,"note"); refuses(annotated);
    annotated.annotations = {std::string(4097,'x')}; refuses(annotated);
    auto b = code({0xb8, 2, 0, 0, 0, 0xc3});
    auto result = d::compare(a, a);
    require(result.complete && result.strict_percent == 100 && result.rows.size() == 2, "Identical code did not match");
    result = d::compare(a, b);
    require(result.penalty == 1 && result.rows[0].change == d::Change::Arguments, "Immediate penalty lost");
    b = code({0xb9, 1, 0, 0, 0, 0xc3}); // mov ecx,1
    require(d::compare(a, b).penalty == 5, "Register penalty lost");
    b = code({0x40, 0xc3}); // inc eax; ret
    require(d::compare(a, b).penalty == 60, "Replacement region was not coalesced");
    b = code({0xb8, 1, 0, 0, 0, 0x90, 0xc3});
    require(d::compare(a, b).penalty == 100, "Insertion penalty lost");
    require(d::compare(b, a).penalty == 100, "Deletion penalty lost");
    auto branch_a = code({0xeb, 1, 0x90, 0xc3});
    auto branch_b = code({0xeb, 2, 0x90, 0x90, 0xc3});
    result = d::compare(branch_a, branch_b);
    require(result.penalty == 100 && result.rows[0].change == d::Change::Equal,
        "Aligned internal branch was compared by its shifted offset");
    require(result.rows[0].target->branch_row == result.rows[0].base->branch_row, "Branch navigation rows disagree");
    require(d::compare(code({0xf3, 0xa4}), code({0xa4})).penalty > 0, "REP prefix disappeared");
    const auto far_return = d::compare(code({0xc3}), code({0xcb}));
    require(far_return.complete && far_return.penalty == 60 && far_return.code_only_percent < 100
        && far_return.rows.size() == 1 && far_return.rows[0].base
        && far_return.rows[0].base->tokens[0].text == "retf", "Far return collapsed into a near return");
    const auto return_width = d::compare(code({0x66, 0xc3}), code({0x67, 0xc3}));
    require(return_width.complete && return_width.penalty == 60 && return_width.code_only_percent < 100,
        "Operand/address prefixes hid different return widths at the same encoded length");
    require(d::compare(code({0xc2, 4, 0}), code({0xca, 4, 0})).penalty == 60,
        "Far return with stack adjustment collapsed into near return");


    auto left = code({0xa1, 0, 0, 0, 0, 0xc3});
    auto right = left;
    left.references.push_back(reference(1, "SomePtr", 0x30));
    right.references.push_back(reference(1, "SomePtr", 0x34));
    require(d::compare(left, right).strict_percent < 100, "Different addends matched");
    d::CompareOptions options;
    options.criteria.addend = false;
    require(d::compare(left, right, options).strict_percent == 100, "Addend checkbox not independent");
    right.references[0].addend = 0x30;
    left.references[0].target_storage = d::Storage::Bss;
    right.references[0].target_storage = d::Storage::Data;
    require(d::compare(left, right).strict_percent < 100, "Storage kinds collapsed by equal name");
    options = {}; options.criteria.storage = false;
    require(d::compare(left, right, options).strict_percent == 100, "Storage checkbox ignored");
    left.references[0].target_storage.reset();
    require(d::compare(left, right).strict_percent == 100, "Extern relaxation ignored");
    options = {}; options.criteria.relax_externals = false;
    require(d::compare(left, right, options).strict_percent < 100, "Extern relaxation forced");
    left.references[0].target_name = "Other";
    left.references[0].target_value_hash = right.references[0].target_value_hash = "equal-captured-payload";
    options = {}; options.criteria.name = false; options.criteria.data_value = true;
    require(d::compare(left, right, options).strict_percent == 100, "Data-value checkbox ignored");
    require(d::compare(left, right).strict_percent < 100, "Unrelated object offsets treated as same address");

    auto raw = code({0xa1, 0x34, 0x12, 0x40, 0, 0xc3});
    right.references[0].target_address = 0x401204;
    result = d::compare(raw, right);
    require(result.strict_percent < 100 && result.code_only_percent == 100 && result.established_causes == 1,
        "Arithmetic-compatible missing reference not explained");
    auto rejected = raw;
    rejected.references = {reference(1, "historical numeric hint")};
    rejected.references[0].state = d::ReferenceState::Rejected;
    require(d::compare(rejected, right).code_only_percent < 100, "Rejected numeric decision was excused as a missing relocation");
    raw = code({0xa1, 0x35, 0x12, 0x40, 0, 0xc3});
    require(d::compare(raw, right).code_only_percent < 100, "Real address difference excused");

    auto memory = d::compare(code({0x8b, 0x41, 4, 0xc3}), code({0x8b, 0x42, 4, 0xc3}));
    require(memory.penalty == 5, "Memory-register difference lost");
    bool changed_register = false;
    for (const auto& token : memory.rows[0].target->tokens) {
        if (token.kind == d::TokenKind::Register && token.text == "ecx") changed_register = token.differs;
        if (token.text == "0x4") require(!token.differs, "Unchanged memory displacement highlighted");
    }
    require(changed_register, "Changed memory register not highlighted");
    {
        std::string line;
        for (const auto& token : memory.rows[0].target->tokens) line += token.text;
        require(line.find("dword ptr [ecx+0x4]") != std::string::npos, "Memory operand size is not in the usual wording");
    }
    auto call_target = code({0xe8, 0xfb, 0x0f, 0, 0, 0xc3}); call_target.address = 0x401000;
    auto call_base = code({0xe8, 0, 0, 0, 0, 0xc3});
    auto call_reference = reference(1, "Callee"); call_reference.type = 20; call_reference.target_address = 0x402000;
    call_base.references.push_back(call_reference);
    auto call = d::compare(call_target, call_base);
    require(call.strict_percent < 100 && call.code_only_percent == 100 && call.established_causes == 1,
        "Missing REL32 call reference not resolved in original address space");

    auto data_a = code({0, 0, 0, 0, 1, 0, 0, 0}); data_a.storage = d::Storage::Data;
    auto data_b = data_a; data_b.bytes[4] = std::byte{2};
    result = d::compare(data_a, data_b);
    require(result.equal_bytes == 7 && result.compared_bytes == 8 && result.rows.size() == 1,
        "Data zeros were realigned instead of compared positionally");
    data_b.bytes.push_back(std::byte{0}); ++data_b.size;
    require(d::compare(data_a, data_b).strict_percent < 100, "Base-only tail scored 100%");
    data_a.references = {reference(0, "data")}; data_b = data_a;
    data_b.bytes[0] = std::byte{0xff};
    require(d::compare(data_a, data_b).strict_percent == 100, "Relocated bytes compared as raw values");
    data_b.references[0].target_name = "wrong";
    require(d::compare(data_a, data_b).equal_bytes == 4, "Relocation mismatch not counted once per byte");
    options = {}; options.row_limit = 0;
    result = d::compare(data_a, data_a, options);
    require(result.rows.empty() && result.complete && result.row_count == 1 && !result.rows_complete()
        && result.equal_bytes == 8, "Row budget lost full statistics or silently truncated");
    options = {}; options.alignment_cells = 0;
    result = d::compare(code({0x90, 0x90}), code({0x40, 0x40}), options);
    require(!result.complete && !result.diagnostics.empty(), "Alignment work budget not reported");
    auto evidence=code({0xc3,0x90,0x90});evidence.unreachable_filler={{1,2}};
    require(d::compare(evidence,evidence).strict_percent==100,"Valid filler evidence changed equality");
    auto changed_evidence=evidence;changed_evidence.bytes[2]=std::byte{0xcc};
    require(d::compare(evidence,changed_evidence).strict_percent<100,"Filler evidence masked changed bytes");
    for(const auto& ranges:std::vector<std::vector<d::FillerRange>>{{{1,0}},{{2,2}},{{1,2},{2,1}},{{2,1},{1,1}}}) {
        auto invalid=evidence;invalid.unreachable_filler=ranges;bool refused=false;
        try{(void)d::compare(invalid,invalid);}catch(const ValidationError&){refused=true;}
        require(refused,"Invalid filler evidence range was admitted");
    }
    // One symbol's bad fields are an input fault of that row, and the run goes on (model B36).
    data_a.references.push_back(reference(1, "overlap"));
    const auto overlapping = d::compare(data_a, data_a);
    require(!overlapping.complete && overlapping.strict_percent < 100, "Overlapping relocation fields accepted");
    require(std::ranges::any_of(overlapping.diagnostics, [](const std::string& text) { return text.find("overlap") != std::string::npos; }),
            "Overlapping relocation fields not named");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"bytes_match_requires_an_extent_from_your_object", bytes_match_requires_an_extent_from_your_object},
        {"bytes_match_rejects_extents_from_outside_the_object", bytes_match_rejects_extents_from_outside_the_object},
        {"bytes_match_rejects_an_object_longer_than_the_original_guess", bytes_match_rejects_an_object_longer_than_the_original_guess},
        {"bytes_match_rejects_section_difference", bytes_match_rejects_section_difference},
        {"bytes_match_rejects_bss_masks_padding_and_truncation", bytes_match_rejects_bss_masks_padding_and_truncation},
        {"tests", tests},
        {"file_scope_numbered_static_relocations", file_scope_numbered_static_relocations},
        {"a_static_of_your_object_is_no_mapping_cause_for_another_modules_symbol", a_static_of_your_object_is_no_mapping_cause_for_another_modules_symbol},
        {"a_call_into_its_own_function_compares_by_the_row_it_lands_on", a_call_into_its_own_function_compares_by_the_row_it_lands_on},
        {"a_jump_into_an_instruction_compares_by_the_byte_it_lands_on", a_jump_into_an_instruction_compares_by_the_byte_it_lands_on},
        {"watcom_fill_ends_at_an_alignment", watcom_fill_ends_at_an_alignment},
        {"a_branch_place_compares_by_name_and_distance", a_branch_place_compares_by_name_and_distance},
        {"statics_that_a_name_can_mean", statics_that_a_name_can_mean},
        {"a_size_is_confirmed_when_the_sizes_and_every_byte_agree", a_size_is_confirmed_when_the_sizes_and_every_byte_agree},
        {"an_end_taken_from_your_object_is_a_guess", an_end_taken_from_your_object_is_a_guess},
        {"selector_tables_end_where_their_bounds_check_proves", selector_tables_end_where_their_bounds_check_proves},
    });
}
