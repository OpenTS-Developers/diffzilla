#include "../src/diff_report_capture.hpp"
#include "diffzilla/diff.hpp"
#include "omf_records.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <random>
#include <string>
#include <vector>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace diff = diffzilla::diff;
using Bytes = std::vector<std::uint8_t>;

using ::diffzilla::test::require;
void refused(const Bytes& bytes, const std::string& expected)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        diff::parse_coff(std::as_bytes(std::span(bytes)));
    } catch (const ValidationError& e) {
        require(std::string(e.what()).find(expected) != std::string::npos,
                "Refused for another reason: " + std::string(e.what()) + " (expected: " + expected + ")");
        return;
    }
    throw std::runtime_error("Accepted an object that needed refusing: " + expected);
}

void append(Bytes& out, std::uint32_t value, unsigned width)
{
    for (unsigned n = 0; n < width; ++n) out.push_back(static_cast<std::uint8_t>(value >> (n * 8)));
}
void name_field(Bytes& out, const std::string& text)
{
    out.push_back(static_cast<std::uint8_t>(text.size()));
    out.insert(out.end(), text.begin(), text.end());
}

struct PublicName {
    const char* text;
    std::uint16_t offset;
};

// Writes the records of a module the way an assembler does. Tests build their
// inputs from these so that no real object is needed.
struct Module {
    Bytes bytes;
    Module() { text_record(omf::record::theadr, "synthetic.asm"); }
    void record(std::uint8_t type, const Bytes& body)
    {
        bytes.push_back(type);
        append(bytes, static_cast<std::uint32_t>(body.size() + 1), 2);
        bytes.insert(bytes.end(), body.begin(), body.end());
        unsigned sum = 0;
        for (auto n = bytes.size() - body.size() - 3; n < bytes.size(); ++n) sum += bytes[n];
        bytes.push_back(static_cast<std::uint8_t>(0u - sum));
    }
    void text_record(std::uint8_t type, const std::string& text)
    {
        Bytes body;
        name_field(body, text);
        record(type, body);
    }
    void names(std::initializer_list<const char*> list)
    {
        Bytes body;
        for (const auto* text : list) name_field(body, text);
        record(omf::record::lnames, body);
    }
    // alignment 5 is a dword; the P bit marks a use32 segment.
    void segment(std::uint32_t length, std::uint8_t name, std::uint8_t class_name, std::uint8_t alignment = 5, bool use32 = true)
    {
        Bytes body{static_cast<std::uint8_t>(alignment << 5 | (use32 ? 1 : 0))};
        append(body, length, 2);
        body.insert(body.end(), {name, class_name, 1});
        record(omf::record::segdef, body);
    }
    void group(std::uint8_t name, std::initializer_list<std::uint8_t> segments = {})
    {
        Bytes body{name};
        for (const auto segment : segments) body.insert(body.end(), {0xff, segment});
        record(omf::record::grpdef, body);
    }
    void publics(std::uint8_t segment, std::initializer_list<PublicName> list)
    {
        Bytes body{0, segment};
        for (const auto& [text, offset] : list) {
            name_field(body, text);
            append(body, offset, 2);
            body.push_back(0);
        }
        record(omf::record::pubdef, body);
    }
    void externals(std::initializer_list<const char*> list)
    {
        Bytes body;
        for (const auto* text : list) {
            name_field(body, text);
            body.push_back(0);
        }
        record(omf::record::extdef, body);
    }
    void data(std::uint8_t segment, std::uint16_t offset, const Bytes& contents)
    {
        Bytes body{segment};
        append(body, offset, 2);
        body.insert(body.end(), contents.begin(), contents.end());
        record(omf::record::ledata, body);
    }
    void end() { record(omf::record::modend, {0}); }
};

// Absolute 32-bit field at `within`, framed by group 1 and targeting a segment
// (method 0) or an external (method 2), with no displacement.
Bytes fixup(std::uint16_t within, std::uint8_t method, std::uint8_t target, std::uint8_t location = omf::location::offset32,
            bool self_relative = false)
{
    return {static_cast<std::uint8_t>(0x80 | (self_relative ? 0 : 0x40) | location << 2 | within >> 8),
            static_cast<std::uint8_t>(within), static_cast<std::uint8_t>(0x10 | 0x04 | method), 1, target};
}

// Names: 2 _TEXT, 3 CODE, 4 _DATA, 5 DATA, 6 FLAT. Segments: 1 _TEXT, 2 _DATA.
Module flat_module(std::uint16_t text_size, std::uint16_t data_size)
{
    Module m;
    m.names({""});
    m.names({"_TEXT", "CODE", "_DATA", "DATA", "FLAT"});
    m.segment(text_size, 2, 3);
    m.segment(data_size, 4, 5);
    m.group(6);
    return m;
}
diff::Object parsed(const Bytes& bytes)
{
    return diff::parse_coff(std::as_bytes(std::span(bytes)));
}
std::size_t symbol_named(const diff::Object& object, const std::string& name)
{
    const auto symbols = object.symbols();
    const auto at = std::ranges::find(symbols, name, &diff::Symbol::name);
    require(at != symbols.end(), "No symbol " + name);
    return static_cast<std::size_t>(at - symbols.begin());
}
Bytes contents(const diff::Object& object, const diff::Section& section)
{
    Bytes out;
    for (const auto byte : object.bytes(section)) out.push_back(std::to_integer<std::uint8_t>(byte));
    return out;
}

void model_matches_what_a_coff_reader_would_see()
{
    auto m = flat_module(8, 16);
    m.publics(1, {{"_first", 0}, {"_second", 4}});
    m.publics(2, {{"_table", 8}});
    m.externals({"_imported"});
    m.data(1, 0, {0x90, 0x90, 0x90, 0xc3, 0xb8, 0, 0, 0});
    m.data(2, 8, {1, 2, 3, 4});
    m.end();
    const auto object = parsed(m.bytes);
    require(object.sections().size() == 2, "Each segment becomes a section");
    require(object.sections_in_file() == false, "OMF sections are not slices of the file");
    require(object.raw_bytes().size() == m.bytes.size(), "The exact input stays captured");
    const auto& text = object.sections()[0];
    const auto& table = object.sections()[1];
    require(text.name == "_TEXT" && text.storage == diff::Storage::Code && text.size == 8 && text.alignment == 4u, "Code section");
    require((text.characteristics & 0x60000020) == 0x60000020, "Code section flags");
    require(((text.characteristics >> 20) & 15) == 3, "Dword alignment in COFF's encoding");
    require(table.storage == diff::Storage::Data && table.size == 16, "Data section");
    require(contents(object, text) == Bytes({0x90, 0x90, 0x90, 0xc3, 0xb8, 0, 0, 0}), "Code contents");
    require(contents(object, table) == Bytes({0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0}), "Gaps read as zero");

    const auto& first = object.symbols()[symbol_named(object, "_first")];
    require(first.function() && first.location == diff::Location::Defined && first.value == 0 && !first.size,
            "A public in a code segment is a function of unknown size");
    require(!object.symbols()[symbol_named(object, "_table")].function(), "A public in a data segment is not a function");
    const auto& imported = object.symbols()[symbol_named(object, "_imported")];
    require(imported.location == diff::Location::Undefined && imported.storage_class == 2, "An external is undefined");
    require(object.symbols()[symbol_named(object, "_TEXT")].section_symbol, "A segment has an anchor symbol");

    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "_first"));
    require(input.size == 4 && input.extent_source == diff::ExtentSource::Inferred, "The next public ends a function, unconfirmed");
    require(input.section_name == "_TEXT", "The segment name stays visible");
}

void segment_references_take_the_public_name_at_that_place()
{
    auto m = flat_module(12, 16);
    m.publics(1, {{"_code", 0}});
    m.publics(2, {{"_table", 4}, {"_other", 8}});
    m.data(1, 0, {0xb8, 4, 0, 0, 0, 0xb8, 10, 0, 0, 0, 0x90, 0xc3});
    auto fixups = fixup(1, 0, 2);
    const auto second = fixup(6, 0, 2);
    fixups.insert(fixups.end(), second.begin(), second.end());
    m.record(omf::record::fixupp32, fixups);
    m.end();
    const auto object = parsed(m.bytes);
    const auto& relocations = object.sections()[0].relocations;
    require(relocations.size() == 2, "Both fixups became relocations");
    require(relocations[0].raw_type == 6 && relocations[0].width == 4 && relocations[0].offset == 1, "Fixup is DIR32");
    require(object.symbols()[relocations[0].target].name == "_table" && relocations[0].addend == 0, "_DATA+4 is _table");
    require(object.symbols()[relocations[1].target].name == "_other" && relocations[1].addend == 2, "_DATA+10 is _other+2");
    const auto bytes = contents(object, object.sections()[0]);
    require(bytes[1] == 0 && bytes[6] == 2, "The field holds the addend, as in COFF");
    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "_code"));
    require(input.references.size() == 2 && input.references[0].target_name == "_table" && input.references[1].target_name == "_other",
            "Comparisons see the names");
}

void reference_inside_a_routine_compares_by_destination()
{
    auto m = flat_module(8, 0);
    m.publics(1, {{"_code", 0}});
    m.data(1, 0, {0xa1, 6, 0, 0, 0, 0x90, 0x90, 0xc3});
    m.record(omf::record::fixupp32, fixup(1, 0, 1));
    m.end();
    const auto input = diff::read_rebuilt_symbol(parsed(m.bytes), 1 + 1);
    require(input.name == "_code" && input.references.size() == 1, "One reference");
    require(input.references[0].local_target_offset == 6u, "A local reference compares by its offset in the routine");
}

void a_reference_with_no_public_keeps_the_segment()
{
    auto m = flat_module(5, 16);
    m.publics(1, {{"_code", 0}});
    m.publics(2, {{"_table", 8}});
    m.data(1, 0, {0xb8, 4, 0, 0, 0});
    m.record(omf::record::fixupp32, fixup(1, 0, 2));
    m.end();
    const auto object = parsed(m.bytes);
    const auto& relocation = object.sections()[0].relocations[0];
    require(object.symbols()[relocation.target].section_symbol && relocation.addend == 4,
            "No public at or below the offset: the anchor stays");

    auto past = flat_module(5, 16);
    past.publics(1, {{"_code", 0}});
    past.publics(2, {{"_table", 8}});
    past.data(1, 0, {0xb8, 16, 0, 0, 0});
    past.record(omf::record::fixupp32, fixup(1, 0, 2));
    past.end();
    const auto end = parsed(past.bytes);
    const auto& limit = end.sections()[0].relocations[0];
    require(end.symbols()[limit.target].section_symbol && limit.addend == 16, "The end of a segment belongs to nobody");
}

void externals_and_displacements_add_up()
{
    auto m = flat_module(5, 0);
    m.publics(1, {{"_code", 0}});
    m.externals({"_table"});
    m.data(1, 0, {0xb8, 2, 0, 0, 0});
    Bytes field{0x80 | 0x40 | omf::location::offset32 << 2, 1, 0x10 | 0x02, 1, 1};
    append(field, 3, 4);
    m.record(omf::record::fixupp32, field);
    m.end();
    const auto object = parsed(m.bytes);
    const auto& relocation = object.sections()[0].relocations[0];
    require(object.symbols()[relocation.target].name == "_table" && relocation.addend == 5,
            "The stored value and explicit displacement both count");
    require(contents(object, object.sections()[0])[1] == 5, "The field holds their sum");
}

void threads_supply_the_frame_and_target()
{
    auto m = flat_module(5, 0);
    m.publics(1, {{"_code", 0}});
    m.externals({"_table"});
    m.data(1, 0, {0xb8, 0, 0, 0, 0});
    const Bytes body{
        0x40 | 1 << 2 | 0, 1,  // Frame thread 0: group 1.
        0x00 | 2 << 2 | 1, 1,  // Target thread 1: external 1.
        0x80 | 0x40 | omf::location::offset32 << 2, 1, 0x80 | 0x08 | 0x04 | 1,
    };
    m.record(omf::record::fixupp32, body);
    m.end();
    const auto object = parsed(m.bytes);
    require(object.symbols()[object.sections()[0].relocations[0].target].name == "_table", "A thread names the target");
}

// Storage analysis needs a bound, and in OMF the next public is the only one.
void storage_analysis_finds_jump_tables()
{
    // ja +7; jmp [eax*4+first]; jmp [ecx*4+second]; two returns; two filler
    // bytes; both tables side by side, as in Turbo Assembler's output.
    auto m = flat_module(38, 0);
    m.publics(1, {{"_code", 0}, {"_after", 36}});
    m.data(1, 0, {0x77, 0x07, 0xff, 0x24, 0x85, 20, 0, 0, 0, 0xff, 0x24, 0x8d, 28, 0, 0, 0, 0xc3, 0xc3, 0x90, 0x90,
                  16, 0, 0, 0, 17, 0, 0, 0, 17, 0, 0, 0, 16, 0, 0, 0, 0x90, 0xc3});
    Bytes fixups;
    for (const auto within : {5, 12, 20, 24, 28, 32}) {
        const auto entry = fixup(static_cast<std::uint16_t>(within), 0, 1);
        fixups.insert(fixups.end(), entry.begin(), entry.end());
    }
    m.record(omf::record::fixupp32, fixups);
    m.end();
    const auto object = parsed(m.bytes);
    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "_code"));
    require(input.extent_source == diff::ExtentSource::CoffControlFlow && input.size == 36 && input.diagnostics.empty(),
            "The tables were understood, up to the next public");
    require(input.storage_ranges.size() == 3 && input.storage_ranges[1].kind == diff::StorageRangeKind::Data
                && input.storage_ranges[1].offset == 20 && input.storage_ranges[1].size == 8
                && input.storage_ranges[2].kind == diff::StorageRangeKind::Data && input.storage_ranges[2].offset == 28
                && input.storage_ranges[2].size == 8, "Each table is data, in its own range");
    const auto result = diff::compare(input, input);
    require(result.complete && result.extent_confirmed && result.strict_percent == 100, "A routine with tables equals itself");

    // ja +3; jmp [eax*4+table]; an ALIGN gap of two NOPs; ret; ret; a one-byte
    // gap; the table. The ALIGN stays code; the gap before the table is storage.
    auto aligned = flat_module(24, 0);
    aligned.publics(1, {{"_code", 0}});
    aligned.data(1, 0, {0x77, 0x09, 0xff, 0x24, 0x85, 16, 0, 0, 0, 0x90, 0x90, 0xc3, 0xc3, 0x90, 0x90, 0x90, 11, 0, 0, 0, 12, 0, 0, 0});
    Bytes aligned_fixups;
    for (const auto within : {5, 16, 20}) {
        const auto entry = fixup(static_cast<std::uint16_t>(within), 0, 1);
        aligned_fixups.insert(aligned_fixups.end(), entry.begin(), entry.end());
    }
    aligned.record(omf::record::fixupp32, aligned_fixups);
    aligned.end();
    const auto gaps = parsed(aligned.bytes);
    const auto layout = diff::read_rebuilt_symbol(gaps, symbol_named(gaps, "_code"));
    require(layout.diagnostics.empty() && layout.storage_ranges.size() == 2, "Only the gap before the table and the table are storage");
    require(layout.storage_ranges[0].kind == diff::StorageRangeKind::Padding && layout.storage_ranges[0].offset == 13
                && layout.storage_ranges[0].size == 3, "The gap before the table is padding");
    require(layout.storage_ranges[1].kind == diff::StorageRangeKind::Data && layout.storage_ranges[1].offset == 16, "The table is data");
}

// Whatever control flow cannot account for stays unconfirmed, up to the bound.
void a_routine_without_tables_stays_unconfirmed()
{
    auto m = flat_module(8, 0);
    m.publics(1, {{"_code", 0}, {"_after", 4}});
    m.data(1, 0, {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3}); // Runs on into _after.
    m.end();
    const auto object = parsed(m.bytes);
    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "_code"));
    require(input.size == 4 && input.extent_source == diff::ExtentSource::Inferred && input.diagnostics.empty(),
            "Falling through proves no end, and is nothing to warn about");
}

// OMF records no function sizes, so a hand-written routine's end in its object is a guess. When it has the size the
// mapping records for the original and every byte matches, the routine counts as matched, and so does its object.
void an_assembler_routine_equal_to_a_recorded_size_counts_as_matched()
{
    // push edi; mov edi,[esp+8]; xor eax,eax; mov eax,[_buffer]; 102 times stosd; pop edi; ret: 116 bytes.
    Bytes routine{0x57, 0x8b, 0x7c, 0x24, 0x08, 0x33, 0xc0, 0xa1, 0, 0, 0, 0};
    routine.insert(routine.end(), 102, 0xab);
    routine.insert(routine.end(), {0x5f, 0xc3});
    require(routine.size() == 116, "The routine fixture is not 116 bytes");
    const auto assembled = [&](std::uint8_t last) {
        auto m = flat_module(116, 0);
        m.publics(1, {{"_Clear", 0}});
        m.externals({"_buffer"});
        auto bytes = routine;
        bytes[bytes.size() - 2] = last;
        m.data(1, 0, bytes);
        m.record(omf::record::fixupp32, fixup(8, 2, 1));
        m.end();
        return parsed(m.bytes);
    };
    const auto object = assembled(0x5f);
    auto base = diff::read_rebuilt_symbol(object, symbol_named(object, "_Clear"));
    require(base.size == 116 && base.extent_source == diff::ExtentSource::Inferred && base.diagnostics.empty(),
            "The routine's end in its object is not a guess at the end of its segment");
    auto original = base;
    original.address = 0x401000;
    original.native_symbol = "clear";
    original.extent_source = diff::ExtentSource::Mapping;
    const auto counted = [&](diff::SymbolInput target, diff::SymbolInput rebuilt) {
        (void)diff::trim_fill(target, rebuilt, true);
        using namespace diff::report_detail;
        Capture capture(sha256("assembler routine"), 0x400000, nullptr, nullptr);
        ComparisonUnit unit{"clear", "clear", "Clear", "clear.obj", {}, {}, {}};
        auto entry = capture.initial(unit, "definition:clear", "clear", "_Clear", "text", "clear", diff::ReportKind::Code);
        capture.measured(entry, target, rebuilt, diff::compare(target, rebuilt, capture.comparison));
        capture.append(std::move(entry));
        return capture.summarize();
    };
    const auto matched = counted(original, base);
    require(matched.totals.symbols == 1 && matched.totals.matched_symbols == 1 && matched.totals.fully_matched &&
                matched.totals.extent_confirmed,
            "An assembler routine equal to the recorded size did not count as matched");
    const auto other = assembled(0x5e);
    const auto differs = counted(original, diff::read_rebuilt_symbol(other, symbol_named(other, "_Clear")));
    require(differs.totals.matched_symbols == 0 && !differs.totals.extent_confirmed,
            "An assembler routine that differs in one byte confirmed its guessed size");
}

void repeated_data_expands()
{
    auto m = flat_module(2, 12);
    m.publics(2, {{"_table", 0}});
    Bytes body{2};
    append(body, 0, 2);
    // 2 x (3 x {0xaa, 0xbb}) = 12 bytes.
    append(body, 2, 2);
    append(body, 1, 2);
    append(body, 3, 2);
    append(body, 0, 2);
    body.insert(body.end(), {2, 0xaa, 0xbb});
    m.record(omf::record::lidata, body);
    m.end();
    const auto object = parsed(m.bytes);
    require(contents(object, object.sections()[1]) == Bytes({0xaa, 0xbb, 0xaa, 0xbb, 0xaa, 0xbb, 0xaa, 0xbb, 0xaa, 0xbb, 0xaa, 0xbb}),
            "Nested repeats expand in order");
}

void repeated_data_cannot_outgrow_its_segment()
{
    auto small = flat_module(2, 4);
    Bytes body{2};
    append(body, 0, 2);
    append(body, 0xffff, 2);
    append(body, 1, 2);
    append(body, 0xffff, 2);
    append(body, 0, 2);
    body.insert(body.end(), {1, 0xaa});
    small.record(omf::record::lidata, body);
    small.end();
    refused(small.bytes, "repeated data exceeds its segment");

    auto zero = flat_module(2, 4);
    Bytes none{2};
    append(none, 0, 2);
    append(none, 0, 2);
    append(none, 0, 2);
    none.push_back(1);
    none.push_back(0xaa);
    zero.record(omf::record::lidata, none);
    zero.end();
    refused(zero.bytes, "zero repeat count");

    // An empty block repeated many times writes nothing and must not spin.
    auto empty = flat_module(2, 4);
    Bytes nothing{2};
    append(nothing, 0, 2);
    append(nothing, 0xffff, 2);
    append(nothing, 0, 2);
    nothing.push_back(0);
    empty.record(omf::record::lidata, nothing);
    empty.end();
    parsed(empty.bytes);

    auto deep = flat_module(2, 64);
    Bytes nested{2};
    append(nested, 0, 2);
    for (int n = 0; n < 40; ++n) {
        append(nested, 1, 2);
        append(nested, 1, 2);
    }
    append(nested, 1, 2);
    append(nested, 0, 2);
    nested.insert(nested.end(), {1, 0xaa});
    deep.record(omf::record::lidata, nested);
    deep.end();
    refused(deep.bytes, "nested too deeply");
}

void limits_hold()
{
    auto m = flat_module(4, 0);
    m.data(1, 0, {0x90, 0x90, 0x90, 0xc3});
    m.end();
    diff::Limits limits;
    limits.input_bytes = 2;
    bool refused_input = false;
    try {
        diff::parse_coff(std::as_bytes(std::span(m.bytes)), limits);
    } catch (const ValidationError&) {
        refused_input = true;
    }
    require(refused_input, "Input-byte limit");
    limits = {};
    limits.retained_bytes = m.bytes.size() + 8;
    refused_input = false;
    try {
        diff::parse_coff(std::as_bytes(std::span(m.bytes)), limits);
    } catch (const ValidationError&) {
        refused_input = true;
    }
    require(refused_input, "Retained-byte limit");

    // A tiny file cannot allocate what its segment definition claims.
    Module big;
    big.names({"_TEXT", "CODE"});
    Bytes segment{5 << 5 | 1};
    append(segment, 0xffffffff, 4);
    segment.insert(segment.end(), {1, 2, 1});
    big.record(omf::record::segdef32, segment);
    big.data(1, 0, {0x90});
    big.end();
    refused(big.bytes, "image-byte limit");
}

void features_the_model_lacks_are_refused_by_name()
{
    const auto with = [](auto&& add) {
        auto m = flat_module(8, 4);
        m.publics(1, {{"_code", 0}});
        m.externals({"_x"});
        m.data(1, 0, {0xb8, 0, 0, 0, 0, 0x90, 0x90, 0xc3});
        add(m);
        m.end();
        return m.bytes;
    };
    refused(with([](Module& m) { m.record(omf::record::fixupp32, fixup(1, 2, 1, omf::location::offset32, true)); }), "self-relative fixups");
    refused(with([](Module& m) { m.record(omf::record::fixupp32, fixup(1, 2, 1, omf::location::offset16)); }), "fixups other than 32-bit offsets");
    refused(with([](Module& m) { m.record(omf::record::fixupp32, fixup(1, 1, 1)); }), "fixups that target a group");
    refused(with([](Module& m) { m.record(omf::record::fixupp32, Bytes{0x80 | 0x40 | omf::location::offset32 << 2, 1, 0x50 | 0x04 | 2, 1}); }), "without a FLAT frame");
    refused(with([](Module& m) { m.record(omf::record::comdat32, {0}); }), "COMDAT records");
    refused(with([](Module& m) { m.record(omf::record::comdef, {0}); }), "communal data");
    refused(with([](Module& m) { m.record(omf::record::lpubdef, {0, 1}); }), "local public");
    refused(with([](Module& m) { m.record(omf::record::lextdef, {}); }), "local external");
    refused(with([](Module& m) { m.record(omf::record::bakpat, {0}); }), "backpatch");
    refused(with([](Module& m) { m.record(omf::record::alias, {0}); }), "alias");
    refused(with([](Module& m) { m.record(omf::record::coment, {0, omf::comment::weak_external, 1, 1}); }), "weak externals");
    refused(with([](Module& m) { m.record(0xf2, {0}); }), "record type 0xf2");

    auto narrow = flat_module(4, 0);
    narrow.names({"_16", "CODE16"});
    narrow.segment(4, 7, 8);
    narrow.end();
    refused(narrow.bytes, "segment class CODE16");

    Module legacy;
    legacy.names({"_TEXT", "CODE"});
    legacy.segment(4, 1, 2, 5, false);
    legacy.end();
    refused(legacy.bytes, "16-bit segments");

    Module absolute;
    absolute.names({"_TEXT", "CODE"});
    Bytes at{1}; // Alignment field zero, use32.
    at.insert(at.end(), {0, 0, 0});
    append(at, 4, 2);
    at.insert(at.end(), {1, 2, 1});
    absolute.record(omf::record::segdef, at);
    absolute.end();
    refused(absolute.bytes, "segment alignment");

    auto repeated = flat_module(4, 0);
    Bytes body{1};
    append(body, 0, 2);
    append(body, 4, 2);
    append(body, 0, 2);
    body.insert(body.end(), {1, 0xaa});
    repeated.record(omf::record::lidata, body);
    repeated.record(omf::record::fixupp32, fixup(0, 0, 1));
    repeated.end();
    refused(repeated.bytes, "fixups on repeated data");

    // Line numbers cannot change a comparison, so they do not refuse an object.
    parsed(with([](Module& m) { m.record(omf::record::linnum, {0, 1, 1, 0, 0, 0}); }));
    // Nor does a comment class that only annotates, such as Borland's dependency list.
    parsed(with([](Module& m) { m.record(omf::record::coment, {0, 0xe9, 1, 2, 3}); }));
}

void malformed_input_is_refused()
{
    auto good = flat_module(4, 0);
    good.data(1, 0, {0x90, 0x90, 0x90, 0xc3});
    good.end();
    parsed(good.bytes);

    auto wrong_sum = good.bytes;
    wrong_sum[wrong_sum.size() - 1] ^= 1;
    refused(wrong_sum, "checksum");

    auto no_sum = good.bytes;
    no_sum.back() = 0;
    parsed(no_sum); // A zero checksum means none was computed.

    refused(Bytes(good.bytes.begin(), good.bytes.end() - 1), "past the end");
    auto trailing = good.bytes;
    trailing.push_back(0);
    refused(trailing, "after its module end");

    auto unterminated = flat_module(4, 0);
    refused(unterminated.bytes, "no module end");

    auto twice = flat_module(4, 0);
    twice.text_record(omf::record::theadr, "second.asm");
    twice.end();
    refused(twice.bytes, "more than one module");

    auto overrun = flat_module(4, 0);
    overrun.data(1, 2, {1, 2, 3});
    overrun.end();
    refused(overrun.bytes, "exceeds its segment");

    auto no_data = flat_module(4, 0);
    no_data.record(omf::record::fixupp32, fixup(0, 0, 1));
    no_data.end();
    refused(no_data.bytes, "no preceding data");

    auto past_record = flat_module(8, 0);
    past_record.data(1, 0, {1, 2, 3, 4, 5, 6});
    past_record.record(omf::record::fixupp32, fixup(4, 0, 1));
    past_record.end();
    refused(past_record.bytes, "exceeds its data record");

    auto overlap = flat_module(8, 0);
    overlap.data(1, 0, {1, 2, 3, 4, 5, 6, 7, 8});
    auto both = fixup(0, 0, 1);
    const auto next = fixup(2, 0, 1);
    both.insert(both.end(), next.begin(), next.end());
    overlap.record(omf::record::fixupp32, both);
    overlap.end();
    refused(overlap.bytes, "overlap");

    auto unknown = flat_module(8, 0);
    unknown.data(1, 0, {1, 2, 3, 4, 5, 6, 7, 8});
    unknown.record(omf::record::fixupp32, fixup(0, 2, 9));
    unknown.end();
    refused(unknown.bytes, "unknown external");

    auto outside = flat_module(8, 0);
    outside.publics(1, {{"_far", 9}});
    outside.end();
    refused(outside.bytes, "outside its segment");

    auto bss = flat_module(0, 0);
    bss.names({"_BSS", "BSS"});
    bss.segment(4, 7, 8);
    bss.data(3, 0, {1});
    bss.end();
    refused(bss.bytes, "contains bytes");
}

void bss_and_other_segments_read_as_their_class()
{
    auto m = flat_module(0, 0);
    m.names({"_BSS", "BSS", "CONST", "CONST"});
    m.segment(16, 7, 8);
    m.segment(4, 9, 10);
    m.publics(3, {{"_zeroes", 0}});
    m.data(4, 0, {1, 2, 3, 4});
    m.end();
    const auto object = parsed(m.bytes);
    require(object.sections()[2].storage == diff::Storage::Bss && object.sections()[2].size == 16 && object.bytes(object.sections()[2]).empty(), "BSS");
    require(object.sections()[3].storage == diff::Storage::ReadOnlyData && contents(object, object.sections()[3]) == Bytes({1, 2, 3, 4}), "CONST");
    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "_zeroes"));
    require(input.storage == diff::Storage::Bss && input.size == 16, "A BSS symbol has a size and no bytes");
}

void reads_from_a_file_and_hashes_the_exact_input()
{
    auto m = flat_module(4, 0);
    m.publics(1, {{"_code", 0}});
    m.data(1, 0, {0x90, 0x90, 0x90, 0xc3});
    m.end();
    const auto path = std::filesystem::temp_directory_path() / "diffzilla-omf-test.obj";
    {
        std::ofstream file(path, std::ios::binary);
        file.write(reinterpret_cast<const char*>(m.bytes.data()), static_cast<std::streamsize>(m.bytes.size()));
    }
    const auto loaded = diff::load_coff(path);
    std::filesystem::remove(path);
    const auto direct = parsed(m.bytes);
    require(loaded.sha256() == direct.sha256() && !loaded.sha256().empty(), "The hash covers the file");
    require(std::ranges::equal(loaded.raw_bytes(), std::as_bytes(std::span(m.bytes))), "The file stays captured");
    require(loaded.debug_types().source == diff::DebugTypeSource::None, "No debug types");
    auto changed = m;
    changed.bytes[changed.bytes.size() - 2] ^= 1; // MODEND's attribute byte.
    changed.bytes.back() = static_cast<std::uint8_t>(changed.bytes.back() - 1);
    require(parsed(changed.bytes).sha256() != direct.sha256(), "Any changed byte changes the identity");
}

void identical_modules_compare_equal()
{
    auto m = flat_module(12, 8);
    m.publics(1, {{"_code", 0}});
    m.publics(2, {{"_table", 0}});
    m.data(1, 0, {0xb8, 0, 0, 0, 0, 0xa1, 4, 0, 0, 0, 0x90, 0xc3});
    auto fixups = fixup(1, 0, 2);
    const auto second = fixup(6, 0, 2);
    fixups.insert(fixups.end(), second.begin(), second.end());
    m.record(omf::record::fixupp32, fixups);
    m.end();
    const auto object = parsed(m.bytes);
    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "_code"));
    const auto result = diff::compare(input, input);
    require(result.complete, "Compared completely");
    const auto score = diff::strict_score(result);
    require(score && *score == 100.0, "An object equals itself");
}

void arbitrary_changes_never_escape_as_anything_but_a_refusal()
{
    // The proof is that only a ValidationError ever leaves the reader; any other exception fails the case.
    ::diffzilla::test::no_checks_expected("only refusals escape");
    auto m = flat_module(16, 16);
    m.publics(1, {{"_code", 0}, {"_more", 8}});
    m.publics(2, {{"_table", 4}});
    m.externals({"_x"});
    m.data(1, 0, {0xb8, 4, 0, 0, 0, 0x90, 0x90, 0x90, 0xa1, 0, 0, 0, 0, 0x90, 0x90, 0xc3});
    auto fixups = fixup(1, 0, 2);
    const auto second = fixup(9, 2, 1);
    fixups.insert(fixups.end(), second.begin(), second.end());
    m.record(omf::record::fixupp32, fixups);
    Bytes repeated{2};
    append(repeated, 8, 2);
    append(repeated, 2, 2);
    append(repeated, 0, 2);
    repeated.insert(repeated.end(), {4, 1, 2, 3, 4});
    m.record(omf::record::lidata, repeated);
    m.end();
    parsed(m.bytes);
    std::mt19937 random(0x0a1f);
    for (int round = 0; round < 20000; ++round) {
        auto copy = m.bytes;
        for (int n = 0, count = 1 + static_cast<int>(random() % 3); n < count; ++n)
            copy[random() % copy.size()] = static_cast<std::uint8_t>(random());
        if (round & 1) copy.resize(random() % copy.size() + 1);
        // Nearly all of these fail on the checksum, so half have none to check.
        if (round & 2)
            for (std::size_t at = 0; at + 3 <= copy.size();) {
                const std::size_t length = copy[at + 1] | std::size_t{copy[at + 2]} << 8;
                if (!length || at + 3 + length > copy.size()) break;
                copy[at + 2 + length] = 0;
                at += 3 + length;
            }
        try {
            const auto object = parsed(copy);
            for (std::size_t i = 0; i < object.symbols().size(); ++i)
                if (object.symbols()[i].location == diff::Location::Defined && !object.symbols()[i].section_symbol)
                    diff::read_rebuilt_symbol(object, i);
        } catch (const ValidationError&) {
        }
    }
}
// Compares this reader's view of an OMF object with the COFF object Microsoft's
// tools make from it, section by section and by what each field points at.
struct Resolved {
    std::uint32_t offset;
    std::uint16_t type;
    std::string where;
    bool operator==(const Resolved&) const = default;
};
std::vector<Resolved> resolved_fields(const diff::Object& object, const diff::Section& section,
                                      const std::function<std::string(const std::string&)>& section_name)
{
    std::vector<Resolved> out;
    for (const auto& field : section.relocations) {
        const auto& target = object.symbols()[field.target];
        auto where = target.section ? section_name(object.sections()[*target.section].name) + "+"
                                          + std::to_string(std::int64_t(target.value) + field.addend)
                                    : target.name + "+" + std::to_string(field.addend);
        out.push_back({field.offset, field.raw_type, std::move(where)});
    }
    std::ranges::stable_sort(out, {}, &Resolved::offset); // Microsoft's conversion does not sort.
    return out;
}
int same_as_converted(const std::filesystem::path& omf_path, const std::filesystem::path& coff_path)
{
    const auto omf_object = diff::load_coff(omf_path);
    const auto coff_object = diff::load_coff(coff_path);
    const auto canonical = [](const std::string& name) -> std::string {
        if (name == "_TEXT") return ".text";
        if (name == "_DATA") return ".data";
        if (name == "_BSS") return ".bss";
        if (name == "CONST") return ".rdata";
        return name;
    };
    int differences = 0;
    const auto differ = [&](const std::string& what) {
        std::cout << omf_path.filename().string() << ": " << what << '\n';
        ++differences;
    };
    std::size_t fields = 0, publics = 0;
    for (const auto& section : omf_object.sections()) {
        if (!section.size) continue;
        const auto name = canonical(section.name);
        const auto others = coff_object.sections();
        const auto other = std::ranges::find(others, name, &diff::Section::name);
        if (other == others.end()) {
            differ("no converted section " + name);
            continue;
        }
        if (section.size != other->size) differ(name + " size " + std::to_string(section.size) + " vs " + std::to_string(other->size));
        if (section.storage != other->storage) differ(name + " storage differs");
        if (section.alignment != other->alignment) differ(name + " alignment differs");
        const auto mine = resolved_fields(omf_object, section, canonical);
        const auto theirs = resolved_fields(coff_object, *other, canonical);
        fields += mine.size();
        if (mine.size() != theirs.size()) differ(name + " relocations " + std::to_string(mine.size()) + " vs " + std::to_string(theirs.size()));
        else
            for (std::size_t n = 0; n < mine.size(); ++n)
                if (mine[n] != theirs[n])
                    differ(name + " field +" + std::to_string(mine[n].offset) + ": " + mine[n].where + " type " + std::to_string(mine[n].type)
                           + " vs " + theirs[n].where + " type " + std::to_string(theirs[n].type));
        auto a = contents(omf_object, section);
        auto b = contents(coff_object, *other);
        if (a.size() == b.size()) {
            for (const auto& field : section.relocations)
                std::fill_n(a.begin() + field.offset, field.width, std::uint8_t{0}), std::fill_n(b.begin() + field.offset, field.width, std::uint8_t{0});
            if (a != b) differ(name + " bytes differ outside relocated fields");
        }
    }
    for (const auto& symbol : omf_object.symbols()) {
        if (symbol.section_symbol) continue;
        const auto others = coff_object.symbols();
        const auto other = std::ranges::find_if(others, [&](const diff::Symbol& s) { return s.name == symbol.name && !s.section_symbol; });
        if (other == others.end()) {
            differ("no converted symbol " + symbol.name);
            continue;
        }
        ++publics;
        if (symbol.location != other->location) differ(symbol.name + " location differs");
        if (symbol.value != other->value) differ(symbol.name + " value differs");
        if (symbol.storage_class != other->storage_class) differ(symbol.name + " class differs");
    }
    std::cout << omf_path.filename().string() << ": " << publics << " symbols, " << fields << " fields, " << differences << " differences\n";
    return differences ? 1 : 0;
}
} // namespace

int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 4 && std::string_view(argv[1]) == "--same-as-converted")
                return same_as_converted(argv[2], argv[3]);
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"model_matches_what_a_coff_reader_would_see", model_matches_what_a_coff_reader_would_see},
        {"segment_references_take_the_public_name_at_that_place", segment_references_take_the_public_name_at_that_place},
        {"reference_inside_a_routine_compares_by_destination", reference_inside_a_routine_compares_by_destination},
        {"a_reference_with_no_public_keeps_the_segment", a_reference_with_no_public_keeps_the_segment},
        {"externals_and_displacements_add_up", externals_and_displacements_add_up},
        {"threads_supply_the_frame_and_target", threads_supply_the_frame_and_target},
        {"storage_analysis_finds_jump_tables", storage_analysis_finds_jump_tables},
        {"a_routine_without_tables_stays_unconfirmed", a_routine_without_tables_stays_unconfirmed},
        {"an_assembler_routine_equal_to_a_recorded_size_counts_as_matched",
         an_assembler_routine_equal_to_a_recorded_size_counts_as_matched},
        {"repeated_data_expands", repeated_data_expands},
        {"repeated_data_cannot_outgrow_its_segment", repeated_data_cannot_outgrow_its_segment},
        {"limits_hold", limits_hold},
        {"features_the_model_lacks_are_refused_by_name", features_the_model_lacks_are_refused_by_name},
        {"malformed_input_is_refused", malformed_input_is_refused},
        {"bss_and_other_segments_read_as_their_class", bss_and_other_segments_read_as_their_class},
        {"reads_from_a_file_and_hashes_the_exact_input", reads_from_a_file_and_hashes_the_exact_input},
        {"identical_modules_compare_equal", identical_modules_compare_equal},
        {"arbitrary_changes_never_escape_as_anything_but_a_refusal", arbitrary_changes_never_escape_as_anything_but_a_refusal},
    });
}
