#include "diffzilla/diff.hpp"
#include "diffzilla/coff.hpp"

#include <algorithm>
#include <functional>
#include <iostream>
#include <random>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace diff = diffzilla::diff;
using ::diffzilla::test::require;
void refuses(const std::function<void()>& f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { f(); } catch (const ValidationError&) { return; }
    throw std::runtime_error("Malformed COFF was accepted");
}
std::uint32_t get(const std::vector<std::byte>& bytes, std::size_t at, unsigned width = 4)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < width; ++n) value |= std::to_integer<std::uint32_t>(bytes.at(at + n)) << (8 * n);
    return value;
}
void put(std::vector<std::byte>& bytes, std::size_t at, std::uint32_t value, unsigned width = 4)
{
    for (unsigned n = 0; n < width; ++n) bytes.at(at + n) = std::byte((value >> (8 * n)) & 255);
}
// Re-encodes an ordinary object in the /bigobj layout: a 56-byte header,
// 32-bit section numbers and 20-byte symbol and auxiliary records.
std::vector<std::byte> to_bigobj(const std::vector<std::byte>& raw)
{
    constexpr std::uint8_t id[16] = {0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b,
                                     0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8};
    constexpr std::uint32_t shift = 56 - 20;
    const auto sections = get(raw, 2, 2), table = get(raw, 8), count = get(raw, 12);
    const auto strings = table + count * 18;
    require(strings + get(raw, strings) == raw.size(), "bigobj fixture has data after its string table");
    std::vector<std::byte> out(56);
    put(out, 2, 0xffff, 2); put(out, 4, 2, 2); put(out, 6, get(raw, 0, 2), 2); put(out, 8, get(raw, 4));
    for (std::size_t n = 0; n < 16; ++n) out[12 + n] = std::byte{id[n]};
    put(out, 44, sections); put(out, 48, table + shift); put(out, 52, count);
    out.insert(out.end(), raw.begin() + 20, raw.begin() + table);
    for (std::uint32_t i = 0; i < sections; ++i)
        for (const std::size_t field : {20u, 24u, 28u}) {
            const auto at = 56 + i * 40 + field;
            if (const auto value = get(out, at)) {
                require(value < table, "bigobj fixture section data follows its symbol table");
                put(out, at, value + shift);
            }
        }
    for (std::uint32_t i = 0; i < count;) {
        const auto at = table + i * 18, auxiliaries = get(raw, at + 17, 1);
        std::vector<std::byte> primary(20);
        std::copy_n(raw.begin() + at, 12, primary.begin());
        put(primary, 12, static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>(get(raw, at + 12, 2)))));
        std::copy_n(raw.begin() + at + 14, 4, primary.begin() + 16);
        out.insert(out.end(), primary.begin(), primary.end());
        for (std::uint32_t n = 1; n <= auxiliaries; ++n) {
            out.insert(out.end(), raw.begin() + at + n * 18, raw.begin() + at + n * 18 + 18);
            out.insert(out.end(), 2, std::byte{0});
        }
        i += 1 + auxiliaries;
    }
    out.insert(out.end(), raw.begin() + strings, raw.end());
    return out;
}
// The reader's model of a bigobj must equal that of the same ordinary object.
void same_model(const diff::Object& ordinary, const diff::Object& big)
{
    require(!ordinary.bigobj() && big.bigobj() && big.symbol_record_bytes() == 20 && ordinary.symbol_record_bytes() == 18,
        "bigobj geometry was not reported");
    require(ordinary.sections().size() == big.sections().size() && ordinary.symbols().size() == big.symbols().size(),
        "bigobj changed section or symbol counts");
    for (std::size_t i = 0; i < ordinary.sections().size(); ++i) {
        const auto& a = ordinary.sections()[i]; const auto& b = big.sections()[i];
        require(a.name == b.name && a.storage == b.storage && a.characteristics == b.characteristics && a.size == b.size
            && a.alignment == b.alignment && a.selection == b.selection && a.associated_section == b.associated_section
            && std::ranges::equal(ordinary.bytes(a), big.bytes(b)) && a.relocations.size() == b.relocations.size(),
            ("bigobj changed section " + a.name).c_str());
        for (std::size_t r = 0; r < a.relocations.size(); ++r) {
            const auto& x = a.relocations[r]; const auto& y = b.relocations[r];
            require(x.offset == y.offset && x.target == y.target && x.raw_type == y.raw_type && x.width == y.width
                && x.addend == y.addend, "bigobj changed a relocation");
        }
    }
    for (std::size_t i = 0; i < ordinary.symbols().size(); ++i) {
        const auto& a = ordinary.symbols()[i]; const auto& b = big.symbols()[i];
        require(a.name == b.name && a.raw_index == b.raw_index && a.location == b.location && a.section == b.section
            && a.value == b.value && a.type == b.type && a.storage_class == b.storage_class && a.size == b.size
            && a.extent_source == b.extent_source && a.section_symbol == b.section_symbol
            && a.weak.has_value() == b.weak.has_value()
            && (!a.weak || (a.weak->fallback == b.weak->fallback && a.weak->search == b.weak->search)),
            "bigobj changed a symbol");
        if (a.location == diff::Location::Defined && !a.section_symbol && !a.marker()) {
            const auto x = diff::read_symbol(ordinary, i), y = diff::read_symbol(big, i);
            const auto result = diff::compare(x, y);
            require(result.complete && result.strict_percent == 100, "bigobj symbol does not compare equal");
        }
    }
}
std::vector<std::byte> fixture()
{
    Section text{"text", ".text", Rva{0x1000}, 16, SectionKind::Code,
        InitializedData{{std::byte{0xb8}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}}}};
    Section bss{"bss", ".data", Rva{0x2000}, 4, SectionKind::Bss, UninitializedData{8}};
    std::vector<Symbol> symbols{
        {"function", "long_function_name", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
        {"data", "value", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"bss", 0}, {}},
        {"external", "other", SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{}, {}}};
    return emit_coff(ExportPlan({text, bss}, symbols,
        {{"rel", "text", 1, RelocationKind::Dir32, "external", -4}})).bytes;
}
// An assembler procedure with an inline jump table: the static data label is
// not the function's end, and its entry compares by function-relative offset.
void inline_tables()
{
    std::vector<std::byte> bytes(24, std::byte{0x90});
    bytes[7] = std::byte{0xc3};
    Section text{"text", ".text", Rva{0x1000}, 4, SectionKind::Code, InitializedData{bytes}};
    std::vector<Symbol> symbols{
        {"proc", "_proc", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, {}},
        {"table", "dwTable", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"text", 8}, {}},
        {"next", "_next", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 16}, {}}};
    const auto object = diff::parse_coff(emit_coff(ExportPlan({text}, symbols,
        {{"entry", "text", 8, RelocationKind::Dir32, "proc", 2}})).bytes);
    const auto at = [&](std::string_view name) {
        for (std::size_t i = 0; i < object.symbols().size(); ++i)
            if (object.symbols()[i].name == name) return i;
        throw std::runtime_error("missing symbol");
    };
    auto input = diff::read_symbol(object, at("_proc"));
    require(input.size == 16, "An inline data label ended its assembler procedure");
    require(input.references.size() == 1 && input.references[0].local_target_offset == 2u,
            "An inline table entry lost its function-relative destination");
    require(diff::read_symbol(object, at("_next")).size == 8, "A following procedure was not a boundary");
    // A label naming the same destination is the same target.
    auto renamed = input;
    renamed.references[0].target_name = "??done";
    renamed.references[0].addend = 0;
    require(diff::compare(input, renamed).strict_percent == 100, "Equal internal destinations differ by label");
    renamed.references[0].local_target_offset = 3;
    require(diff::compare(input, renamed).strict_percent < 100, "Different internal destinations compared equal");
    // Plain data after a procedure's last instruction starts what follows it. Inside, it doesn't.
    const auto size_before_data = [](std::vector<unsigned char> code) {
        std::vector<std::byte> plain;
        for (const auto byte : code) plain.push_back(std::byte{byte});
        const auto label = plain.size();
        plain.resize(label + 8, std::byte{0x11});
        const auto parsed = diff::parse_coff(emit_coff(ExportPlan(
            {{"text", ".text", Rva{0x1000}, 4, SectionKind::Code, InitializedData{plain}}},
            {{"proc", "_proc", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, {}},
             {"table", "dwTable", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"text", label}, {}}}, {})).bytes);
        return diff::read_symbol(parsed, *diff::find_definition(parsed, "_proc")).size;
    };
    require(size_before_data({0x90, 0xc3}) == 2, "Plain data after a procedure stayed in its extent");
    require(size_before_data({0x90, 0x90}) == 10, "A procedure that runs into data lost the data");
    require(size_before_data({0x74, 0x02, 0x90, 0xc3}) == 12, "Data a procedure branches past ended it");
}

void weak_contracts()
{
    auto raw = fixture();
    const auto table = get(raw, 8), count = get(raw, 12);
    const auto parsed = diff::parse_coff(raw);
    const auto function = diff::find_definition(parsed, "long_function_name");
    require(function.has_value(), "Missing weak fixture function");
    const auto fallback = parsed.symbols()[*function].raw_index;
    const auto record = table + count * 18;
    raw.insert(raw.begin() + record, 36, std::byte{0});
    for (std::size_t i = 0; i < 4; ++i) raw[record + i] = std::byte("weak"[i]);
    put(raw, record + 14, 0x20, 2);
    put(raw, record + 16, 105, 1); put(raw, record + 17, 1, 1);
    put(raw, record + 18, fallback); put(raw, record + 22, 2);
    put(raw, 12, count + 2);
    const auto relocations = get(raw, 20 + 24);
    put(raw, relocations + 4, count);
    const auto captured = diff::parse_coff(raw);
    auto input = diff::read_symbol(captured, *diff::find_definition(captured, "long_function_name"));
    require(input.references.size() == 1 && input.references[0].weak_target
        && input.references[0].target_name == "weak" && !input.references[0].coff_undefined_external,
        "Weak declaration became an ordinary external");
    const auto& contract = *input.references[0].weak_target;
    require(contract.fallback_name == "long_function_name" && contract.search == 2
        && contract.fallback_type == 0x20 && contract.fallback_storage == diff::Storage::Code
        && contract.fallback_storage_class == 2 && contract.fallback_location == diff::Location::Defined,
        "Weak contract lost its raw-primary dependency");
    require(diff::compare(input, input).complete && diff::compare(input, input).strict_percent == 100,
        "Identical weak object contracts cannot compare");
    const auto display = diff::compare(input, input);
    require(std::ranges::any_of(display.rows.front().target->tokens, [](const auto& token) {
        return token.text == "long_function_name";
    }), "Weak fallback is absent from the rendered operand");
    auto changed = raw; put(changed, record + 22, 3);
    const auto other = diff::parse_coff(changed);
    const auto result = diff::compare(input, diff::read_symbol(other, *diff::find_definition(other, "long_function_name")));
    require(result.complete && result.strict_percent < 100 && result.code_only_percent < 100
        && result.established_causes == 0
        && std::ranges::any_of(result.rows, [](const auto& row) {
            return std::ranges::find(row.causes, "Weak external contract differs") != row.causes.end();
        }), "A search-mode change disappeared behind the same weak name");
    // A second edge remains visible but is not resolved as a complete link chain.
    const auto nested_at = table + (count + 2) * 18;
    changed = raw; changed.insert(changed.begin() + nested_at, 36, std::byte{0});
    for (std::size_t i = 0; i < 5; ++i) changed[nested_at + i] = std::byte("outer"[i]);
    put(changed, nested_at + 16, 105, 1); put(changed, nested_at + 17, 1, 1);
    put(changed, nested_at + 18, count); put(changed, nested_at + 22, 2);
    put(changed, 12, count + 4); put(changed, relocations + 4, count + 2);
    const auto nested = diff::parse_coff(changed);
    input = diff::read_symbol(nested, *diff::find_definition(nested, "long_function_name"));
    require(input.references[0].weak_target->fallback_weak && !diff::compare(input, input).complete,
        "Nested fallback was silently resolved without a link context");
    // The weak contract reads the same raw auxiliary in bigobj records.
    const auto big = diff::parse_coff(to_bigobj(raw));
    same_model(captured, big);
    const auto big_input = diff::read_symbol(big, *diff::find_definition(big, "long_function_name"));
    input = diff::read_symbol(captured, *diff::find_definition(captured, "long_function_name"));
    require(big_input.references.size() == 1 && big_input.references[0].weak_target
        && big_input.references[0].weak_target->search == 2 && diff::compare(input, big_input).strict_percent == 100,
        "bigobj weak contract differs from the ordinary object");
}

void bigobj_layout()
{
    const auto ordinary = fixture();
    const auto raw = to_bigobj(ordinary);
    same_model(diff::parse_coff(ordinary), diff::parse_coff(raw));
    auto bad = raw; put(bad, 4, 0, 2);
    refuses([&] { diff::parse_coff(bad); }); // Short import object header.
    bad = raw; put(bad, 4, 1, 2);
    refuses([&] { diff::parse_coff(bad); });
    bad = raw; bad[20] = std::byte{0};
    refuses([&] { diff::parse_coff(bad); }); // Other anonymous object class.
    bad = raw; put(bad, 6, 0x8664, 2);
    refuses([&] { diff::parse_coff(bad); });
    bad = raw; put(bad, 48, 56);
    refuses([&] { diff::parse_coff(bad); }); // Symbol table overlaps section headers.
    bad = raw; put(bad, 44, 0x10000);
    refuses([&] { diff::parse_coff(bad); });
    auto limits = diff::Limits{}; limits.sections = 1;
    refuses([&] { diff::parse_coff(raw, limits); });
    for (std::size_t size = 0; size < raw.size(); ++size)
        refuses([&] { diff::parse_coff(std::span(raw).first(size)); });
}

// The /Zd layout VC5 emits (tests/fixtures/diff-toolchain/vc5-lines.json): a
// line-0 entry naming the function's symbol index, then section offsets with
// lines relative to the .bf line held in the function's auxiliary tag.
std::vector<std::byte> line_object(std::uint32_t function_index = 2, std::uint32_t tag = 4)
{
    const std::uint8_t code[] = {0x33, 0xc0, 0x40, 0x40, 0x90, 0xc3};
    std::vector<std::byte> out(250);
    put(out, 0, 0x14c, 2); put(out, 2, 1, 2); put(out, 8, 84); put(out, 12, 9);
    const char name[] = ".text";
    for (std::size_t n = 0; n < 5; ++n) out[20 + n] = std::byte(name[n]);
    put(out, 36, 6); put(out, 40, 60); put(out, 48, 66); put(out, 54, 3, 2); put(out, 56, 0x60500020);
    for (std::size_t n = 0; n < 6; ++n) out[60 + n] = std::byte{code[n]};
    const std::uint32_t lines[][2] = {{function_index, 0}, {2, 1}, {5, 3}};
    for (std::size_t n = 0; n < 3; ++n) { put(out, 66 + n * 6, lines[n][0]); put(out, 70 + n * 6, lines[n][1], 2); }
    const auto symbol = [&](std::uint32_t index, const char* text, std::uint32_t value, std::uint16_t type,
                            std::uint8_t storage, std::uint8_t aux) {
        const auto at = 84 + index * 18;
        for (std::size_t n = 0; text[n]; ++n) out[at + n] = std::byte(text[n]);
        put(out, at + 8, value); put(out, at + 12, 1, 2); put(out, at + 14, type, 2);
        put(out, at + 16, storage, 1); put(out, at + 17, aux, 1);
        return at + 18;
    };
    const auto section = symbol(0, ".text", 0, 0, 3, 1);
    put(out, section, 6); put(out, section + 6, 3, 2);
    const auto function = symbol(2, "_f", 0, 0x20, 2, 1);
    put(out, function, tag); put(out, function + 4, 6); put(out, function + 8, 66);
    put(out, symbol(4, ".bf", 0, 0, 101, 1) + 4, 10, 2);
    symbol(6, ".lf", 3, 0, 101, 0);
    put(out, symbol(7, ".ef", 6, 0, 101, 1) + 4, 13, 2);
    put(out, 246, 4);
    return out;
}
void line_records()
{
    const auto object = diff::parse_coff(line_object());
    const auto& symbol = object.symbols()[1];
    require(symbol.name == "_f" && symbol.source_lines == std::vector<diff::SourceLine>{{0, 10}, {2, 11}, {5, 13}},
            "COFF line records were not read relative to the .bf line");
    const auto input = diff::read_symbol(object, 1);
    require(input.source_lines == symbol.source_lines, "A symbol input lost its source lines");
    const auto result = diff::compare(input, input);
    std::vector<std::uint32_t> lines;
    for (const auto& row : result.rows) {
        require(row.target && row.base && row.target->source_line == row.base->source_line, "Source lines differ per side");
        lines.push_back(row.target->source_line.value_or(0));
    }
    require(lines == std::vector<std::uint32_t>{10, 11, 11, 11, 13}, "Rows did not take their source lines");
    // Lines are display only: one side without them still scores as equal.
    auto bare = input;
    bare.source_lines.clear();
    const auto mixed = diff::compare(input, bare);
    require(mixed.strict_percent == 100 && !mixed.rows.front().base->source_line, "Source lines changed a score");
    // A group naming a non-function, or a function without its .bf, is skipped.
    for (const auto& skipped : {line_object(0), line_object(2, 6)}) {
        const auto other = diff::parse_coff(skipped);
        for (const auto& s : other.symbols()) require(s.source_lines.empty(), "Malformed line records were attributed");
    }
    same_model(diff::parse_coff(line_object()), diff::parse_coff(to_bigobj(line_object())));
    require(diff::parse_coff(to_bigobj(line_object())).symbols()[1].source_lines == symbol.source_lines,
            "A bigobj lost its line records");
}

void tests()
{
    weak_contracts();
    bigobj_layout();
    inline_tables();
    line_records();
    // A one-byte view inside an actual relocated word must retain that missing
    // symbolic context even when its raw byte happens to match the other side.
    for (const auto kind : {RelocationKind::Dir32,RelocationKind::Rel32}) {
        Section data{"data",".rdata",Rva{0x2000},4,SectionKind::ReadOnlyData,
            InitializedData{{std::byte{0},std::byte{0},std::byte{0},std::byte{0},std::byte{0x5a}}}};
        const std::vector<Symbol> labels{
            {"head","head",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",0},{}},
            {"slice","slice",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",1},{}},
            {"after","after",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",4},{}},
            {"external","external",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{}, {}}};
        const auto bytes = emit_coff(ExportPlan({data},labels,{{"field","data",0,kind,"external",0x2100}})).bytes;
        const auto partial_object = diff::parse_coff(bytes);
        const auto slice_index = diff::find_definition(partial_object,"slice");
        const auto head_index = diff::find_definition(partial_object,"head");
        const auto after_index = diff::find_definition(partial_object,"after");
        require(slice_index && head_index && after_index,"Missing relocation boundary fixture labels");
        const auto slice = diff::read_symbol(partial_object,*slice_index,nullptr,diff::SymbolExtent{1,diff::ExtentSource::Mapping});
        require(slice.bytes == std::vector<std::byte>{std::byte{0x21}} && slice.references.empty(),"Partial relocation bytes were rewritten or invented");
        require(!slice.diagnostics.empty() && !diff::compare(slice,slice).complete,
            "Relocation preceding the symbol was discarded, allowing a false complete byte match");
        const auto head = diff::read_symbol(partial_object,*head_index,nullptr,diff::SymbolExtent{1,diff::ExtentSource::Mapping});
        require(!head.diagnostics.empty() && !diff::compare(head,head).complete,"Relocation crossing symbol end was discarded");
        const auto after = diff::read_symbol(partial_object,*after_index,nullptr,diff::SymbolExtent{1,diff::ExtentSource::Mapping});
        require(after.bytes == std::vector<std::byte>{std::byte{0x5a}} && after.diagnostics.empty()
            && diff::compare(after,after).complete && diff::compare(after,after).strict_percent == 100,
            "A preceding non-overlapping relocation contaminated the next scalar");
        const auto empty = diff::read_symbol(partial_object,*slice_index,nullptr,diff::SymbolExtent{0,diff::ExtentSource::Mapping});
        require(empty.bytes.empty() && empty.references.empty() && empty.diagnostics.empty(),"An empty span acquired overlapping relocation evidence");
    }
    auto raw = fixture();
    const auto original = raw;
    const auto object = diff::parse_coff(raw);
    require(object.sections().size() == 2, "Section count changed");
    require(object.sections()[0].storage == diff::Storage::Code && object.sections()[0].alignment == 16u, "Code storage/alignment changed");
    require(object.sections()[1].storage == diff::Storage::Bss && object.bytes(object.sections()[1]).empty(), "BSS allocated fake bytes");
    require(object.sections()[0].relocations[0].addend == -4, "Signed addend lost");
    const auto symbol_table = get(raw, 8), count = get(raw, 12);
    std::uint32_t function_raw = 0;
    for (const auto& s : object.symbols()) {
        if (s.name == "long_function_name") {
            require(s.size == 6 && s.extent_source == diff::ExtentSource::FunctionAuxiliary, "Function auxiliary size lost");
            function_raw = s.raw_index;
        }
        if (s.name == "value") require(!s.size, "Invented data-symbol size");
    }
    require(function_raw != 0, "Long-name function missing");
    std::fill(raw.begin(), raw.end(), std::byte{0});
    require(object.sha256() == diff::parse_coff(original).sha256(), "Parsed input retained mutable caller alias");
    require(object.bytes(object.sections()[0])[0] == std::byte{0xb8}, "Caller mutation changed owned payload");
    auto copied = object;
    auto moved = std::move(copied);
    require(copied.sha256() == moved.sha256(), "Cheap handle transfer invalidated retained input");

    auto common_raw = original;
    const auto external = std::ranges::find(object.symbols(), std::string("other"), &diff::Symbol::name);
    require(external != object.symbols().end(), "Missing Common fixture symbol");
    put(common_raw, symbol_table + external->raw_index * 18 + 8, 0x1000000);
    put(common_raw, symbol_table + external->raw_index * 18 + 14, 0, 2);
    const auto common_object = diff::parse_coff(common_raw);
    const auto common_index = static_cast<std::size_t>(external - object.symbols().begin());
    require(common_object.symbols()[common_index].location == diff::Location::Common, "Common declaration lost");
    const auto common = diff::read_symbol(common_object, common_index);
    require(common.storage == diff::Storage::Bss && common.size == 0x1000000 && common.bytes.empty()
        && common.extent_source == diff::ExtentSource::CommonDeclaration, "Common geometry allocated bytes or guessed extent");
    auto mapped_bss = common; mapped_bss.extent_source = diff::ExtentSource::Mapping;
    const auto geometry = diff::compare(mapped_bss, common);
    require(geometry.complete && geometry.extent_confirmed && geometry.strict_percent == 100, "Common BSS geometry comparison failed");
    raw = original;
    // Add one weak primary and its auxiliary before the existing string table.
    const auto at = symbol_table + count * 18;
    raw.insert(raw.begin() + at, 36, std::byte{0});
    for (std::size_t i = 0; i < 4; ++i) raw[at + i] = std::byte("weak"[i]);
    put(raw, at + 16, 105, 1); put(raw, at + 17, 1, 1);
    put(raw, at + 18, function_raw); put(raw, at + 22, 2);
    put(raw, 12, count + 2);
    auto weak = diff::parse_coff(raw);
    require(weak.symbols().back().weak.has_value(), "Weak record lost");
    require(weak.symbols()[weak.symbols().back().weak->fallback].raw_index == function_raw,
        "Weak fallback used a raw auxiliary slot as a primary index");
    auto bad = raw; put(bad, at + 18, count);
    refuses([&] { diff::parse_coff(bad); }); // Self cycle.
    bad = raw; put(bad, at + 18, function_raw + 1);
    refuses([&] { diff::parse_coff(bad); }); // Auxiliary is not a primary.
    bad = raw; put(bad, at + 22, 0);
    refuses([&] { diff::parse_coff(bad); });

    const auto relocations = get(original, 20 + 24);
    bad = original; put(bad, relocations + 4, function_raw + 1);
    refuses([&] { diff::parse_coff(bad); });
    bad = original; put(bad, relocations, 5);
    refuses([&] { diff::parse_coff(bad); }); // Four-byte field crosses end.
    bad = original; put(bad, relocations + 8, 0x1234, 2);
    auto unknown = diff::parse_coff(bad);
    require(unknown.sections()[0].relocations[0].width == 0
        && !unknown.sections()[0].relocations[0].executable(), "Unknown relocation guessed");
    bad = original; put(bad, relocations + 8, 7, 2);
    auto metadata = diff::parse_coff(bad);
    require(metadata.sections()[0].relocations[0].width == 4
        && !metadata.sections()[0].relocations[0].executable(), "Metadata relocation rejected or treated as DIR32");

    bad = original; put(bad, 2, 65535, 2);
    refuses([&] { diff::parse_coff(bad); });
    bad = original; put(bad, 12, 0xffffffff);
    refuses([&] { diff::parse_coff(bad); });
    bad = original; put(bad, 8, 20);
    refuses([&] { diff::parse_coff(bad); });
    bad = original; bad.resize(19);
    refuses([&] { diff::parse_coff(bad); });
    bad = original; put(bad, 0, 0x8664, 2);
    refuses([&] { diff::parse_coff(bad); });
    bad = original; put(bad, symbol_table + function_raw * 18 + 4, 0xffffffff);
    refuses([&] { diff::parse_coff(bad); });
    auto limits = diff::Limits{}; limits.input_bytes = original.size() - 1;
    refuses([&] { diff::parse_coff(original, limits); });
    limits = {}; limits.retained_bytes = 0;
    refuses([&] { diff::parse_coff(original, limits); });
    limits = {}; limits.relocations = 0;
    refuses([&] { diff::parse_coff(original, limits); });
    for (std::size_t size = 0; size < original.size(); ++size)
        refuses([&] { diff::parse_coff(std::span(original).first(size)); });
    std::mt19937 random(0x434f4646);
    limits = {}; limits.retained_bytes = 1024 * 1024;
    for (unsigned attempt = 0; attempt < 1000; ++attempt) {
        bad = original;
        for (unsigned n = 0; n < 4; ++n) bad[random() % bad.size()] = std::byte(random() & 255);
        try { (void)diff::parse_coff(bad, limits); } catch (const ValidationError&) {}
    }
    raw = original;
    NativeTaskControl mutating;
    mutating.progress = [&](const NativeTaskProgress&) { raw.clear(); raw.shrink_to_fit(); };
    require(diff::parse_coff(raw, {}, &mutating).sha256() == object.sha256(), "Progress observer changed captured input");
    std::stop_source midway;
    NativeTaskControl mid_control{midway.get_token()};
    mid_control.progress = [&](const NativeTaskProgress& progress) { if (progress.phase == "diff-coff-symbols") midway.request_stop(); };
    bool interrupted = false;
    try { diff::parse_coff(original, {}, &mid_control); } catch (const TaskCancelled&) { interrupted = true; }
    require(interrupted, "Cancellation during parsing ignored");
    std::stop_source source; source.request_stop();
    NativeTaskControl control{source.get_token()};
    try { diff::parse_coff(original, {}, &control); }
    catch (const TaskCancelled&) { return; }
    throw std::runtime_error("Pre-cancellation ignored");
}
} // namespace
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 4 && std::string_view(argv[1]) == "--same") {
                same_model(diff::load_coff(argv[2]), diff::load_coff(argv[3]));
                std::cout << "diff_coff_tests: bigobj model equal\n";
                return 0;
            }
            if (argc == 3 && std::string_view(argv[1]) == "--lines") {
                const auto object = diff::load_coff(argv[2]);
                for (const auto& symbol : object.symbols())
                    if (!symbol.source_lines.empty()) {
                        std::cout << symbol.name;
                        for (const auto& line : symbol.source_lines) std::cout << ' ' << line.offset << ':' << line.line;
                        std::cout << '\n';
                    }
                return 0;
            }
            for (int i = 1; i < argc; ++i) {
                const auto object = diff::load_coff(argv[i]);
                std::cout << argv[i] << ": " << object.sha256() << " " << object.sections().size()
                    << " sections, " << object.symbols().size() << " primary symbols\n";
            }
            argc = 1; // then every case, as before
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
