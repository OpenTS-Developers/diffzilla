#include "../src/diff_report_capture.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_data_view.hpp"
#include "diffzilla/diff_weak_declarations.hpp"
#include "diff_weak_validation.hpp"
#include "omf_records.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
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
    // A record of the 32-bit form with the public names of one segment, visible to this module only.
    void locals(std::uint8_t segment, std::initializer_list<PublicName> list)
    {
        Bytes body{0, segment};
        for (const auto& [text, offset] : list) {
            name_field(body, text);
            append(body, offset, 4);
            body.push_back(0);
        }
        record(omf::record::lpubdef32, body);
    }
    void local_externals(std::initializer_list<const char*> list)
    {
        Bytes body;
        for (const auto* text : list) {
            name_field(body, text);
            body.push_back(0);
        }
        record(omf::record::lextdef, body);
    }
    // Contents of a COMDAT named by an index into the names. The linker may take any copy unless `selection` says otherwise.
    void comdat(std::uint8_t segment, std::uint8_t name, std::uint32_t offset, const Bytes& contents, std::uint8_t flags = 0,
                std::uint8_t selection = 1, std::uint8_t alignment = 0)
    {
        Bytes body{flags, static_cast<std::uint8_t>(selection << 4), alignment};
        append(body, offset, 4);
        body.insert(body.end(), {0, 0, segment, name});
        body.insert(body.end(), contents.begin(), contents.end());
        record(omf::record::comdat32, body);
    }
    void weak(std::uint8_t kind, std::uint8_t external, std::uint8_t fallback)
    {
        record(omf::record::coment, {0x80, kind, external, fallback});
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

// Watcom's fltused, seg386 and segdefns modules: a name for a number, and segments for the start of the data and the stack.
void a_name_for_a_number_is_an_absolute_symbol()
{
    const auto numbered = [](std::uint8_t frame) {
        auto m = flat_module(8, 0);
        m.externals({"_used"});
        m.publics(1, {{"_code", 0}});
        Bytes body{0, 0, frame, 0};
        name_field(body, "_used");
        append(body, 0x1234, 2);
        body.push_back(0);
        m.record(omf::record::pubdef, body);
        m.data(1, 0, {0xb8, 0, 0, 0, 0, 0x90, 0x90, 0xc3});
        m.record(omf::record::fixupp32, fixup(1, 2, 1));
        m.end();
        return m.bytes;
    };
    const auto object = parsed(numbered(0));
    const auto& symbol = object.symbols()[symbol_named(object, "_used")];
    require(symbol.location == diff::Location::Absolute && symbol.value == 0x1234 && symbol.storage_class == 2 && !symbol.section && !symbol.function(),
            "The name is not the number");
    require(object.sections()[0].relocations.size() == 1 && object.sections()[0].relocations[0].target == symbol_named(object, "_used"),
            "The module's own reference finds another symbol");
    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "_code"));
    require(input.references.size() == 1 && input.references[0].target_absolute_value == 0x1234, "A comparison does not see the number");
    refused(numbered(2), "public symbols in fixed frame 2 are not supported yet");

    // Communal data of the same name gives way to the number, as it does to a definition with a place.
    auto both = flat_module(8, 0);
    Bytes number{0, 0, 0, 0}, communal;
    name_field(number, "_both");
    append(number, 0x1234, 2);
    number.push_back(0);
    both.record(omf::record::pubdef, number);
    name_field(communal, "_both");
    communal.insert(communal.end(), {0, 0x62, 4});
    both.record(omf::record::comdef, communal);
    both.end();
    const auto defined = parsed(both.bytes);
    const auto& kept = defined.symbols()[symbol_named(defined, "_both")];
    require(kept.location == diff::Location::Absolute && kept.value == 0x1234, "Communal data replaces the number");
}

void the_first_data_and_the_stack_are_segments_like_others()
{
    const auto with = [](const char* name, bool filled) {
        auto m = flat_module(4, 0);
        m.names({"_OWN", name});
        m.segment(8, 7, 8);
        if (filled) {
            m.publics(3, {{"_area", 4}});
            m.data(3, 0, {1, 2, 3, 4, 5, 6, 7, 8});
        }
        m.end();
        return m.bytes;
    };
    const auto first = parsed(with("BEGDATA", true));
    require(first.sections()[2].storage == diff::Storage::Data && contents(first, first.sections()[2])[4] == 5
                && first.symbols()[symbol_named(first, "_area")].section == 2,
            "BEGDATA is not data");
    const auto stack = parsed(with("STACK", false));
    require(stack.sections()[2].storage == diff::Storage::Bss && stack.sections()[2].size == 8, "STACK does not have its length");
    refused(with("STACK", true), "STACK segment _OWN contains bytes");
    refused(with("FAR_DATA", true), "segment class FAR_DATA is not supported yet");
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

    // Records that fill the same bytes again and again add up.
    const auto refilled = [](unsigned times) {
        auto m = flat_module(0, 0x4000);
        for (unsigned n = 0; n < times; ++n) m.record(omf::record::lidata, {2, 0, 0, 0, 0x40, 0, 0, 1, 0xaa});
        m.end();
        diff::Limits tight;
        tight.input_bytes = 0x8000;
        diff::parse_coff(std::as_bytes(std::span(m.bytes)), tight);
    };
    refilled(2);
    try {
        refilled(3);
        require(false, "Repeated data was expanded without a limit");
    } catch (const ValidationError& e) {
        require(std::string(e.what()).find("repeated data exceeds the image-byte limit") != std::string::npos, std::string("Another limit: ") + e.what());
    }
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
    refused(with([](Module& m) { m.record(omf::record::fixupp32, fixup(1, 2, 1, omf::location::offset16)); }), "fixups other than 32-bit offsets");
    refused(with([](Module& m) { m.record(omf::record::fixupp32, fixup(1, 1, 1)); }), "fixups that target a group");
    refused(with([](Module& m) { m.record(omf::record::bakpat, {0}); }), "backpatch");
    refused(with([](Module& m) { m.record(omf::record::alias, {0}); }), "alias");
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
    refused(legacy.bytes, "this is a 16-bit module");

    auto mixed = flat_module(4, 0);
    mixed.segment(4, 2, 3, 5, false);
    mixed.end();
    refused(mixed.bytes, "16-bit segments");

    // Easy OMF-386: 32-bit fields in the 16-bit record types, so its lengths would be misread.
    Module easy;
    easy.record(omf::record::coment, {0x80, omf::comment::processor, '8', '0', '3', '8', '6'});
    easy.names({"_TEXT", "CODE"});
    easy.record(omf::record::segdef, {2 << 5 | 2 << 2, 4, 0, 0, 0, 1, 2, 1});
    easy.end();
    refused(easy.bytes, "Easy OMF-386");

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

Bytes joined(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const auto& part : parts) out.insert(out.end(), part.begin(), part.end());
    return out;
}

void a_comdat_is_a_section_of_its_own()
{
    auto m = flat_module(4, 0);
    m.names({"once", "twice", "vtable"});
    m.externals({"twice", "_other"});
    m.data(1, 0, {0x90, 0x90, 0x90, 0xc3});
    m.comdat(1, 7, 0, {0xe8, 0, 0, 0, 0});
    m.record(omf::record::fixupp32, fixup(1, 2, 2, omf::location::offset32, true));
    m.comdat(1, 8, 0, {0x90, 0xc3}, 0, 0, 2);
    // The rest of the first one comes after another COMDAT, and its fixup belongs to it.
    m.comdat(1, 7, 5, {0xa1, 0, 0, 0, 0, 0xc3}, 1);
    m.record(omf::record::fixupp32, fixup(1, 2, 1));
    m.comdat(2, 9, 0, {0, 0, 0, 0, 1, 2, 3, 4});
    m.record(omf::record::fixupp32, fixup(0, 2, 1));
    m.end();
    const auto object = parsed(m.bytes);
    require(object.sections().size() == 5, "Two segments and three COMDATs");
    const auto& once = object.sections()[2];
    require(once.name == "_TEXT" && once.storage == diff::Storage::Code && once.size == 11 && once.alignment == 4u,
            "A COMDAT takes its name, class and alignment from its segment");
    require((once.characteristics & 0x1000) && once.selection == 2, "Any copy will do");
    require(contents(object, once) == Bytes({0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0xc3}), "The records of a COMDAT join up");
    require(once.relocations.size() == 2 && once.relocations[0].offset == 1 && once.relocations[1].offset == 6,
            "A fixup counts from the start of its COMDAT");
    require(object.sections()[0].relocations.empty() && object.sections()[3].relocations.empty(), "No fixup went elsewhere");
    const auto& twice = object.sections()[3];
    require(twice.selection == 1 && twice.alignment == 2u, "No duplicates, with an alignment of its own");
    require(object.sections()[4].storage == diff::Storage::Data && object.sections()[4].relocations.size() == 1, "A data COMDAT");
    require(!object.sections()[0].selection && !(object.sections()[0].characteristics & 0x1000), "A segment is no COMDAT");

    const auto function = symbol_named(object, "once");
    const auto& symbol = object.symbols()[function];
    require(symbol.function() && symbol.section == 2u && symbol.value == 0 && symbol.storage_class == 2 && symbol.size == 11u,
            "The record is the whole function");
    const auto input = diff::read_rebuilt_symbol(object, function);
    require(input.size == 11 && diff::stated_extent(input.extent_source) && input.diagnostics.empty(), "The size is stated");
    require(input.references.size() == 2 && input.references[0].type == 20 && input.references[0].target_name == "_other"
                && input.references[1].target_name == "twice", "Both references read");
    const auto& vtable = object.symbols()[symbol_named(object, "vtable")];
    require(!vtable.function() && !vtable.size, "A data COMDAT is no function");
    require(diff::read_rebuilt_symbol(object, symbol_named(object, "vtable")).size == 8, "It ends with its section");
    require(object.symbols()[once.relocations[1].target].location == diff::Location::Defined, "An external finds the module's own COMDAT");

    auto local = flat_module(0, 0);
    local.names({"mine", "table"});
    local.record(omf::record::cextdef, {7, 0, 8, 0});
    local.comdat(1, 7, 0, {0xb8, 0, 0, 0, 0, 0xc3}, 4);
    local.record(omf::record::fixupp32, fixup(1, 2, 2));
    local.comdat(1, 8, 0, {1, 2, 3, 4}, 8);
    local.end();
    const auto own = parsed(local.bytes);
    require(own.symbols()[symbol_named(own, "mine")].storage_class == 3, "A local COMDAT is static");
    require(!own.symbols()[symbol_named(own, "table")].function(), "Data in a code segment is no function");
    require(own.symbols().size() == 6 && own.symbols()[own.sections()[2].relocations[0].target].name == "table",
            "A COMDAT external is the COMDAT itself");
}

void tables_in_a_comdat_of_their_own_are_named()
{
    // As Watcom 10.5 and 10.6 write an inline function with a switch.
    auto m = flat_module(0, 0);
    m.names({".PREFIX_DATA.inline_", "inline_"});
    m.record(omf::record::cextdef, {7, 0, 8, 0});
    m.comdat(1, 7, 0, {8, 0, 0, 0, 9, 0, 0, 0});
    m.record(omf::record::fixupp32, joined({fixup(0, 2, 2), fixup(4, 2, 2)}));
    m.comdat(1, 8, 0, {0x2e, 0xff, 0x24, 0x85, 0, 0, 0, 0, 0xc3, 0xc3});
    m.record(omf::record::fixupp32, fixup(4, 2, 1));
    m.end();
    const auto object = diff::parse_coff(std::as_bytes(std::span(m.bytes)), diff::object_limits("watcom10.6"));
    require(!object.symbols()[symbol_named(object, ".PREFIX_DATA.inline_")].function(), "The tables read as a function");
    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "inline_"));
    require(input.diagnostics.size() == 1 && input.diagnostics[0].find("COMDAT of their own, .PREFIX_DATA.inline_") != std::string::npos,
            "The function does not say where its tables are");
}

void self_relative_fixups_count_from_the_end_of_the_field()
{
    auto m = flat_module(12, 0);
    m.publics(1, {{"_code", 0}, {"_last", 11}});
    m.externals({"_far"});
    // call _far; jmp to offset 11 of the segment, stored in the field.
    m.data(1, 0, {0xe8, 0, 0, 0, 0, 0xe9, 11, 0, 0, 0, 0x90, 0xc3});
    m.record(omf::record::fixupp32, joined({fixup(1, 2, 1, omf::location::offset32, true), fixup(6, 0, 1, omf::location::offset32, true)}));
    m.end();
    const auto object = parsed(m.bytes);
    const auto& fields = object.sections()[0].relocations;
    require(fields.size() == 2 && fields[0].raw_type == 20 && fields[1].raw_type == 20, "Both are REL32");
    require(object.symbols()[fields[0].target].name == "_far" && fields[0].addend == 0, "A call to an external");
    require(object.symbols()[fields[1].target].name == "_last" && fields[1].addend == 0, "A jump to a public of the segment");
    require(contents(object, object.sections()[0])[6] == 0, "The field holds the addend, as in COFF");
}

// Watcom puts a function's jump table in front of it, without a name, and jumps through it with a segment prefix.
void a_table_before_its_function_can_be_traced_to_its_place()
{
    auto m = flat_module(28, 0);
    m.publics(1, {{"_before", 0}, {"_switch", 12}});
    m.data(1, 0, {0x33, 0xc0, 0xc3, 0x90, 20, 0, 0, 0, 21, 0, 0, 0, 0x2e, 0xff, 0x24, 0x85, 4, 0, 0, 0, 0xc3, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90});
    m.record(omf::record::fixupp32, joined({fixup(4, 0, 1), fixup(8, 0, 1), fixup(16, 0, 1)}));
    m.end();
    const auto object = parsed(m.bytes);
    const auto& fields = object.sections()[0].relocations;
    const std::vector<std::int64_t> stored{20, 21, 4};
    require(fields.size() == 3 && fields[2].offset == 16, "The field after the prefix is read");
    for (std::size_t n = 0; n < fields.size(); ++n) {
        const auto& target = object.symbols()[fields[n].target];
        require(target.section == 0u && target.value + fields[n].addend == stored[n], "The symbol and addend still give the stored place");
    }
}

void every_kind_of_external_shares_one_numbering()
{
    auto m = flat_module(36, 4);
    m.names({"shared"});
    m.publics(1, {{"_code", 0}});
    m.locals(1, {{"_helper", 32}});
    m.locals(2, {{"_table", 0}});
    m.externals({"_first"});                                                       // 1
    m.local_externals({"_helper"});                                                // 2
    m.record(omf::record::comdef, {4, 'b', 'u', 'f', 'f', 0, 0x62, 0x81, 0, 1});   // 3
    m.record(omf::record::cextdef, {7, 0});                                        // 4
    m.record(omf::record::lcomdef, {3, 'o', 'w', 'n', 0, 0x61, 3, 0x84, 4, 0, 0}); // 5
    m.externals({"_code", "_last"});                                               // 6 and 7
    m.record(omf::record::lextdef32, {6, '_', 't', 'a', 'b', 'l', 'e', 0});         // 8
    m.data(1, 0, Bytes(36, 0));
    Bytes fixups;
    for (std::uint8_t n = 0; n < 8; ++n) {
        const auto next = fixup(static_cast<std::uint16_t>(n * 4), 2, static_cast<std::uint8_t>(n + 1));
        fixups.insert(fixups.end(), next.begin(), next.end());
    }
    m.record(omf::record::fixupp32, fixups);
    m.end();
    const auto object = parsed(m.bytes);
    const auto& fields = object.sections()[0].relocations;
    const std::vector<std::string> expected{"_first", "_helper", "buff", "shared", "own", "_code", "_last", "_table"};
    for (std::size_t n = 0; n < expected.size(); ++n)
        require(object.symbols()[fields[n].target].name == expected[n], "External " + std::to_string(n + 1) + " is " + expected[n]);
    const auto& helper = object.symbols()[symbol_named(object, "_helper")];
    require(helper.storage_class == 3 && helper.function() && helper.location == diff::Location::Defined && helper.value == 32,
            "A local public is static");
    require(object.symbols()[symbol_named(object, "_table")].storage_class == 3, "So is a local public in data");
    require(object.symbols()[symbol_named(object, "_code")].storage_class == 2, "A public is not");
    require(std::ranges::count(object.symbols(), "_code", &diff::Symbol::name) == 1, "An external of the module's own public is that public");
    require(diff::find_definition(object, "_helper") == symbol_named(object, "_helper"), "A static can be paired by name");
}

void communal_data_is_a_common_symbol()
{
    auto m = flat_module(4, 4);
    m.publics(2, {{"defined", 0}});
    m.externals({"flag"});
    const auto communal = [&](const char* name, const Bytes& rest) {
        Bytes body;
        name_field(body, name);
        body.push_back(0);
        body.insert(body.end(), rest.begin(), rest.end());
        m.record(omf::record::comdef, body);
    };
    communal("near", {0x62, 0x80});
    communal("far", {0x61, 0x81, 0, 2, 4});
    communal("large", {0x62, 0x88, 0, 0, 1, 0});
    communal("flag", {0x62, 4});
    communal("flag", {0x62, 8});
    communal("shrinking", {0x62, 8});
    communal("shrinking", {0x62, 4});
    m.weak(omf::comment::weak_external, 1, 2); // A default for "flag", which communal data already provides.
    communal("defined", {0x62, 4});
    m.data(1, 0, {0, 0, 0, 0});
    m.record(omf::record::fixupp32, fixup(0, 2, 1));
    m.end();
    const auto object = parsed(m.bytes);
    const auto common = [&](const char* name, std::uint32_t size) {
        const auto index = symbol_named(object, name);
        const auto& symbol = object.symbols()[index];
        require(symbol.location == diff::Location::Common && symbol.value == size && symbol.storage_class == 2 && !symbol.section,
                std::string(name) + " is common");
        const auto input = diff::read_rebuilt_symbol(object, index);
        require(input.storage == diff::Storage::Bss && input.size == size && diff::stated_extent(input.extent_source),
                std::string(name) + " has a stated size");
        require(diff::find_definition(object, name) == index, std::string(name) + " can be compared");
    };
    common("near", 128);
    common("far", 2048);
    common("large", 65536);
    common("flag", 8);
    common("shrinking", 8);
    require(!object.symbols()[symbol_named(object, "flag")].weak, "Communal data takes the place of a weak default");
    require(object.symbols()[object.sections()[0].relocations[0].target].name == "flag", "An earlier external is the same symbol");
    require(object.symbols()[symbol_named(object, "defined")].location == diff::Location::Defined, "A definition wins");
    require(object.symbols().size() == 8, "One symbol for each name");
}

void weak_and_lazy_externals_have_a_default()
{
    auto m = flat_module(12, 0);
    m.publics(1, {{"_code", 0}});
    m.externals({"virtual", "_pure", "destructor", "_undefined", "_code"});
    m.data(1, 0, Bytes(12, 0));
    m.record(omf::record::fixupp32, joined({fixup(0, 2, 1), fixup(4, 2, 3), fixup(8, 2, 5)}));
    m.weak(omf::comment::weak_external, 1, 2);
    m.record(omf::record::coment, {0x80, omf::comment::lazy_external, 3, 4, 5, 4});
    m.weak(omf::comment::weak_external, 1, 2); // Repeating the same default changes nothing.
    m.end();
    const auto object = parsed(m.bytes);
    const auto& weak = object.symbols()[symbol_named(object, "virtual")];
    const auto& lazy = object.symbols()[symbol_named(object, "destructor")];
    require(weak.weak && weak.storage_class == 105 && weak.location == diff::Location::Undefined, "A weak external");
    require(weak.weak->fallback == symbol_named(object, "_pure") && weak.weak->search == 1, "Its default is used without a library search");
    require(lazy.weak && lazy.weak->fallback == symbol_named(object, "_undefined") && lazy.weak->search == 2, "A lazy one searches libraries");
    require(!object.symbols()[symbol_named(object, "_code")].weak, "A name that the module defines needs no default");
    const auto input = diff::read_rebuilt_symbol(object, symbol_named(object, "_code"));
    require(input.references.size() == 3 && input.references[0].weak_target && input.references[0].weak_target->fallback_name == "_pure"
                && !input.references[2].weak_target, "A reference shows its default");

    // These once came from raw COFF symbol records, which this format doesn't have.
    const auto declared = diff::object_weak_declarations(object);
    require(declared.size() == 2 && declared[0].name == "virtual" && declared[1].name == "destructor", "Both declarations");
    require(declared[0].diagnostics.empty() && declared[1].diagnostics.empty(), "Nothing about them is unknown");
    require(declared[0].contract.fallback_name == "_pure" && declared[1].contract.search == 2, "With their defaults");
    require(declared[0].raw_symbol_index == weak.raw_index, "By symbol");
    require(diff::compare_weak_declarations(declared, declared).all_contracts_match, "They equal themselves");
    // A mapping cites the COFF record that a weak external came from.
    try {
        diff::capture_weak_record(object, symbol_named(object, "virtual"));
        require(false, "A weak external without a COFF record was taken for the mapping");
    } catch (const ValidationError& e) {
        require(std::string(e.what()).find("OMF object cannot be recorded") != std::string::npos, std::string("Refused by name: ") + e.what());
    }
}

// The link fills a table slot with the default when nothing defines the weak name. Watcom does this for pure virtual functions.
void a_slot_with_the_default_of_a_weak_external_matches_it()
{
    auto m = flat_module(0, 12);
    m.publics(2, {{"table", 0}});
    m.externals({"first", "second", "third", "pure", "other"});
    m.data(2, 0, Bytes(12, 0));
    m.record(omf::record::fixupp32, joined({fixup(0, 2, 1), fixup(4, 2, 2), fixup(8, 2, 3)}));
    m.weak(omf::comment::weak_external, 1, 4);
    m.weak(omf::comment::weak_external, 2, 4);
    m.end();
    const auto object = parsed(m.bytes);
    const auto rebuilt = diff::read_rebuilt_symbol(object, symbol_named(object, "table"));
    auto original = rebuilt;
    const auto linked = [&](std::size_t slot, const char* name) {
        diff::Reference field;
        field.offset = static_cast<std::uint32_t>(slot * 4);
        field.type = 6;
        field.width = 4;
        field.target_name = name;
        field.target_address = 0x401000;
        original.references[slot] = field;
    };
    linked(0, "pure");
    linked(1, "pure");
    linked(2, "third");
    // A row for each slot, as the comparison view shows a table.
    const auto slots = [&](const diff::Result& result) {
        diff::DataViewOptions options;
        options.mode = diff::DataViewMode::Words;
        auto rows = diff::render_data_view(original, rebuilt, result, options).rows;
        require(rows.size() == 3 && std::ranges::all_of(rows, [](const auto& row) { return row.target && row.base; }), "Each slot has a row");
        return rows;
    };
    const auto same = diff::compare(original, rebuilt);
    require(same.complete && same.strict_percent == 100, "Two weak functions with one default both match it");
    const auto rows = slots(same);
    for (const auto& [slot, name] : {std::pair{0u, "first"}, std::pair{1u, "second"}}) {
        const auto left = diff::line_tokens_text(*rows[slot].target), right = diff::line_tokens_text(*rows[slot].base);
        require(rows[slot].change == diff::Change::Equal && left.find("pure") != std::string::npos && left.find(name) == std::string::npos,
                "The original shows the default, not the function: " + left);
        require(right.find(std::string(name) + " {weak -> pure}") != std::string::npos, "The object shows its own reference and why it matches: " + right);
    }
    require(diff::line_tokens_text(*rows[2].base).find("weak") == std::string::npos, "A slot with the same name needs no reason");
    // The default is all that a slot can match besides its own function.
    linked(1, "first");
    const auto wrong = diff::compare(original, rebuilt);
    require(wrong.strict_percent < 100 && slots(wrong)[1].change != diff::Change::Equal && slots(wrong)[0].change == diff::Change::Equal,
            "Another function with the same default is a difference");
    linked(1, "second");
    const auto own = diff::compare(original, rebuilt);
    require(own.strict_percent == 100, "The link can also define the function itself");
    require(diff::line_tokens_text(*slots(own)[1].base).find("weak") == std::string::npos, "Its own name needs no reason either");
    linked(2, "pure");
    require(diff::compare(original, rebuilt).strict_percent < 100, "An ordinary external has no default");

    // One more slot at the front of the original: the slots after it still pair by the default.
    const auto realigned = [&](std::vector<const char*> names) {
        original.references.clear();
        for (std::size_t slot = 0; slot < names.size(); ++slot) {
            original.references.emplace_back();
            linked(slot, names[slot]);
        }
        original.bytes.assign(names.size() * 4, std::byte{0});
        original.size = original.bytes.size();
        diff::DataViewOptions options;
        options.mode = diff::DataViewMode::Words;
        options.realign = true;
        const auto view = diff::render_data_view(original, rebuilt, diff::compare(original, rebuilt), options);
        require(view.realigned_bytes == 4 && view.rows.size() == 4 && view.rows[0].change == diff::Change::TargetOnly, "The new slot has a row of its own");
        return view.rows;
    };
    const auto moved = realigned({"new", "pure", "pure", "third"});
    for (const auto& [slot, name] : {std::pair{1u, "first"}, std::pair{2u, "second"}}) {
        const auto right = diff::line_tokens_text(*moved[slot].base);
        require(moved[slot].change == diff::Change::Equal && right.find(std::string(name) + " {weak -> pure}") != std::string::npos,
                "A moved slot matches its default: " + right);
    }
    require(moved[3].change == diff::Change::Equal, "An ordinary slot after them");
    const auto mixed = realigned({"new", "pure", "second", "third"});
    require(std::ranges::all_of(mixed.begin() + 1, mixed.end(), [](const auto& row) { return row.change == diff::Change::Equal; })
                && diff::line_tokens_text(*mixed[2].base).find("weak") == std::string::npos, "One by its default and one by its own name");
    const auto unlike = realigned({"new", "pure", "other", "third"});
    require(unlike[1].change == diff::Change::Equal && unlike[2].change != diff::Change::Equal && unlike[3].change == diff::Change::Equal,
            "A moved slot with another function is a difference");

    // In code, the row of the object also says what the default is.
    auto code = flat_module(6, 0);
    code.publics(1, {{"_code", 0}});
    code.externals({"first", "pure"});
    code.data(1, 0, {0xb8, 0, 0, 0, 0, 0xc3});
    code.record(omf::record::fixupp32, fixup(1, 2, 1));
    code.weak(omf::comment::weak_external, 1, 2);
    code.end();
    const auto other = parsed(code.bytes);
    const auto loads = diff::read_rebuilt_symbol(other, symbol_named(other, "_code"));
    auto linked_code = loads;
    linked_code.references[0] = original.references[1]; // "pure"
    linked_code.references[0].offset = 1;
    const auto result = diff::compare(linked_code, loads);
    require(result.strict_percent == 100 && result.rows.at(0).change == diff::Change::Equal, "Code matches the default too");
    const auto left = diff::line_tokens_text(*result.rows[0].target), right = diff::line_tokens_text(*result.rows[0].base);
    require(left.find("pure") != std::string::npos && left.find("first") == std::string::npos
                && right.find("first {weak -> pure, search 1}") != std::string::npos, "The row shows the default: " + left + " / " + right);
}

void debug_segments_are_set_aside()
{
    auto m = flat_module(4, 0);
    m.names({"$$BSYMS", "DEBSYM", "$$TYPES", "DEBTYP", "$$BNAMES", "DEBNAM", ".debug_info", "DWARF"});
    m.publics(1, {{"_code", 0}});
    m.segment(8, 7, 8, 1, false); // Watcom writes 16-bit debug segments in 32-bit modules.
    m.segment(4, 9, 10, 1);
    m.segment(0, 11, 12, 1);
    m.segment(4, 13, 14, 1);
    m.data(1, 0, {0x90, 0x90, 0x90, 0xc3});
    m.data(3, 0, {1, 2, 3, 4, 5, 6, 7, 8});
    m.record(omf::record::fixupp32, fixup(0, 0, 1, omf::location::pointer48));
    m.data(6, 0, {1, 2, 3, 4});
    m.record(omf::record::fixupp32, fixup(0, 0, 3));
    m.end();
    const auto object = parsed(m.bytes);
    for (std::size_t n = 2; n < 6; ++n)
        require(object.sections()[n].storage == diff::Storage::Metadata && object.sections()[n].relocations.empty(), "A debug segment");
    require(object.symbols()[symbol_named(object, "_code")].function(), "The code still reads");

    auto elsewhere = flat_module(8, 0);
    elsewhere.data(1, 0, {1, 2, 3, 4, 5, 6, 7, 8});
    elsewhere.record(omf::record::fixupp32, fixup(0, 0, 1, omf::location::pointer48));
    elsewhere.end();
    refused(elsewhere.bytes, "fixups other than 32-bit offsets");
}

void frames_that_are_flat_in_a_win32_image_read_alike()
{
    auto m = flat_module(12, 8);
    m.names({"DGROUP", "OTHER"});
    m.group(7, {2});
    m.group(8, {2});
    m.publics(1, {{"_code", 0}});
    m.publics(2, {{"_table", 4}});
    m.data(1, 0, {0, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0});
    constexpr std::uint8_t absolute = 0x80 | 0x40 | omf::location::offset32 << 2;
    m.record(omf::record::fixupp32, joined({{absolute, 0, 0x50 | 0x04, 2}, {absolute, 4, 0x10 | 0x04, 2, 2}, fixup(8, 0, 2)}));
    m.end();
    const auto object = parsed(m.bytes);
    const auto& fields = object.sections()[0].relocations;
    require(fields.size() == 3 && object.symbols()[fields[0].target].section_symbol && fields[0].addend == 0, "The frame of the target");
    require(object.symbols()[fields[1].target].name == "_table" && fields[1].addend == 0, "The frame of DGROUP");
    require(object.symbols()[fields[2].target].name == "_table" && fields[2].addend == 1, "The frame of FLAT");

    const auto framed = [&](const Bytes& field) {
        auto other = flat_module(4, 8);
        other.names({"OTHER"});
        other.group(7, {2});
        other.externals({"_x"});
        other.data(1, 0, {0, 0, 0, 0});
        other.record(omf::record::fixupp32, field);
        other.end();
        return other.bytes;
    };
    refused(framed({absolute, 0, 0x10 | 0x04, 2, 2}), "fixups framed by group OTHER");
    refused(framed({absolute, 0, 0x00 | 0x04, 2, 2}), "without a FLAT frame");
    refused(framed({absolute, 0, 0x20 | 0x04, 1, 2}), "without a FLAT frame");
    refused(framed({absolute, 0, 0x40 | 0x04, 2}), "without a FLAT frame");
}

void line_records_fill_the_source_lines()
{
    auto m = flat_module(16, 4);
    m.names({"inline"});
    m.publics(1, {{"_first", 4}, {"_second", 8}});
    m.publics(2, {{"_table", 0}});
    m.data(1, 0, Bytes(16, 0x90));
    m.comdat(1, 7, 0, {0x90, 0x90, 0xc3});
    // A record can end with bytes that are too few for an entry.
    // Lines 20 and 10 of _first out of order, one before any function, one with no line, one past the end.
    m.record(omf::record::linnum, {0, 1, 20, 0, 6, 0, 10, 0, 4, 0, 30, 0, 9, 0, 5, 0, 0, 0, 0, 0, 5, 0, 40, 0, 16, 0, 7});
    m.record(omf::record::linnum, {0, 2, 50, 0, 0, 0});
    m.record(omf::record::linnum, {0, 9, 60, 0, 0, 0});
    m.record(omf::record::linsym32, {0, 7, 0x2c, 1, 0, 0, 0, 0, 0x2d, 1, 2, 0, 0, 0, 1, 2, 3});
    m.record(omf::record::linsym, {0, 2, 70, 0, 0, 0});
    m.end();
    const auto object = parsed(m.bytes);
    using Lines = std::vector<diff::SourceLine>;
    const auto lines = [&](const char* name) { return object.symbols()[symbol_named(object, name)].source_lines; };
    require(lines("_first") == Lines({{0, 10}, {2, 20}}), "Lines count from their function");
    require(lines("_second") == Lines({{1, 30}}), "Each line belongs to the function that contains it");
    require(lines("inline") == Lines({{0, 300}, {2, 301}}), "A COMDAT has its own lines");
    require(lines("_table").empty(), "Data has none");
    require(diff::read_rebuilt_symbol(object, symbol_named(object, "_first")).source_lines.size() == 2, "Comparisons see them");
}

void comments_that_change_nothing_are_accepted()
{
    auto m = flat_module(4, 0);
    m.publics(1, {{"_code", 0}});
    m.data(1, 0, {0x90, 0x90, 0x90, 0xc3});
    for (const auto directive : {'V', 'R', 'P', 'D', 'O'})
        m.record(omf::record::coment, {0x80, 0xfe, static_cast<std::uint8_t>(directive), 1, 1});
    m.record(omf::record::coment, {0, omf::comment::extension, 2, 0, 5, '_', 'c', 'o', 'd', 'e', 0}); // An export.
    m.record(omf::record::coment, {0x80, omf::comment::processor, '8', '0', '3', '8', '6'});
    m.end();
    require(parsed(m.bytes).symbols().size() == 3, "Only the segments and the public");

    auto import = flat_module(4, 0);
    import.record(omf::record::coment, {0, omf::comment::extension, 1, 0, 1, 'f', 1, 'd', 0});
    import.end();
    refused(import.bytes, "OMF extension comments");
}

void malformed_new_records_are_refused()
{
    const auto with = [](auto&& add) {
        auto m = flat_module(8, 4);
        m.names({"_BSS", "BSS", "one", "two"});
        m.segment(0, 7, 8);
        m.externals({"_x", "_y", "_z"});
        add(m);
        m.end();
        return m.bytes;
    };
    refused(with([](Module& m) { m.record(omf::record::comdat32, {0, 0x10}); }), "truncated record");
    refused(with([](Module& m) { m.comdat(1, 40, 0, {1}); }), "name index is out of range");
    refused(with([](Module& m) { m.comdat(9, 9, 0, {1}); }), "segment index is out of range");
    refused(with([](Module& m) { m.record(omf::record::comdat32, {0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 1}); }), "fixed frame");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1}, 1); }), "no first record");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1}); m.comdat(1, 9, 1, {1}); }), "defined twice");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1}); m.comdat(2, 9, 1, {1}, 1); }), "changes its segment");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1}, 2); }), "repeated data in a COMDAT");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1}, 0, 5); }), "COMDAT selection");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1}, 0, 1, 9); }), "segment alignment");
    refused(with([](Module& m) { m.comdat(3, 9, 0, {1}); }), "contains bytes");
    refused(with([](Module& m) { m.record(omf::record::comdat32, {0, 0x13, 0, 0, 0, 0, 0, 0, 9, 1}); }), "without a segment");
    refused(with([](Module& m) { m.comdat(1, 9, 0xfffffff0, {1}); }), "does not follow the data before it");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1, 2}); m.comdat(1, 9, 3, {1}, 1); }), "does not follow the data before it");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1, 2}); m.comdat(1, 9, 1, {1}, 1); }), "does not follow the data before it");
    refused(with([](Module& m) { m.comdat(1, 9, 0, {1, 2, 3}); m.record(omf::record::fixupp32, fixup(0, 2, 1)); }), "exceeds its data record");
    refused(with([](Module& m) { m.record(omf::record::cextdef, {40, 0}); }), "name index is out of range");
    refused(with([](Module& m) { m.local_externals({"_nowhere"}); }), "local external _nowhere is not defined");
    refused(with([](Module& m) { m.locals(1, {{"_far", 9}}); }), "outside its segment");
    refused(with([](Module& m) { m.record(omf::record::comdef, {1, 'c', 0, 0x62, 0x83, 1}); }), "invalid communal length");
    refused(with([](Module& m) { m.record(omf::record::comdef, {1, 'c', 0, 0x62, 0x88, 1}); }), "truncated record");
    refused(with([](Module& m) { m.record(omf::record::comdef, {1, 'c', 0, 0x62, 0}); }), "invalid size");
    refused(with([](Module& m) { m.record(omf::record::comdef, {1, 'c', 0, 0x61, 0x88, 0, 0, 1, 0, 0x88, 0, 0, 1, 0}); }), "invalid size");
    refused(with([](Module& m) { m.record(omf::record::comdef, {1, 'c', 0, 5, 1}); }), "communal data type");
    refused(with([](Module& m) { m.weak(omf::comment::weak_external, 1, 9); }), "unknown external");
    refused(with([](Module& m) { m.weak(omf::comment::weak_external, 9, 1); }), "unknown external");
    refused(with([](Module& m) { m.weak(omf::comment::weak_external, 0, 1); }), "has no index");
    refused(with([](Module& m) { m.record(omf::record::coment, {0, omf::comment::lazy_external, 1}); }), "truncated record");
    refused(with([](Module& m) { m.weak(omf::comment::weak_external, 1, 1); }), "cyclic weak externals");
    refused(with([](Module& m) { m.weak(omf::comment::weak_external, 1, 2); m.weak(omf::comment::lazy_external, 2, 1); }), "cyclic weak externals");
    refused(with([](Module& m) { m.weak(omf::comment::weak_external, 1, 2); m.weak(omf::comment::weak_external, 1, 3); }), "two defaults");
    // Nothing says whether a linker applies the fixup before or after the newer data.
    const auto rewritten = [&](std::uint16_t offset, std::size_t size) {
        return with([&](Module& m) {
            m.data(1, 0, Bytes(8, 0));
            m.record(omf::record::fixupp32, fixup(2, 2, 1));
            m.data(1, offset, Bytes(size, 1));
        });
    };
    refused(rewritten(0, 3), "segment _TEXT has data written again over a field with a fixup");
    refused(rewritten(5, 3), "segment _TEXT has data written again over a field with a fixup");
    parsed(rewritten(0, 2));
    parsed(rewritten(6, 2));
    parsed(rewritten(3, 0));
    // A far pointer is 6 bytes, a selector 2 and a byte field 1.
    const auto field = [&](std::uint8_t location, std::uint16_t offset, std::size_t size) {
        return with([&](Module& m) {
            m.data(1, 0, Bytes(8, 0));
            m.record(omf::record::fixupp32, fixup(2, 2, 1, location));
            m.data(1, offset, Bytes(size, 1));
        });
    };
    refused(field(omf::location::pointer48, 7, 1), "segment _TEXT has data written again over a field with a fixup");
    refused(field(omf::location::base16, 3, 1), "segment _TEXT has data written again over a field with a fixup");
    // The records are valid, and only the comparison cannot use such a field.
    refused(field(omf::location::base16, 4, 1), "fixups other than 32-bit offsets");
    refused(field(omf::location::low8, 3, 1), "fixups other than 32-bit offsets");
    refused(with([](Module& m) {
        m.data(2, 0, Bytes(4, 0));
        m.record(omf::record::fixupp32, fixup(0, 2, 1));
        m.record(omf::record::lidata, {2, 0, 0, 4, 0, 0, 0, 1, 1});
    }), "segment _DATA has data written again over a field with a fixup");
}

void a_name_defined_twice_cannot_be_referred_to()
{
    const auto with = [](auto&& add) {
        auto m = flat_module(8, 4);
        m.names({"both"}); // 7
        add(m);
        m.end();
        return m.bytes;
    };
    const auto local_twice = [](Module& m) { m.locals(1, {{"both", 0}, {"both", 4}}); };
    const auto global_twice = [](Module& m) { m.publics(1, {{"both", 0}, {"both", 4}}); };
    const auto public_and_comdat = [](Module& m) { m.publics(1, {{"both", 0}}); m.comdat(1, 7, 0, {0xc3}); };
    const std::string message = "both is defined twice in this module";
    require(std::ranges::count(parsed(with(local_twice)).symbols(), "both", &diff::Symbol::name) == 2, "Both are read while nothing refers to them");
    parsed(with(global_twice));
    parsed(with(public_and_comdat));
    refused(with([&](Module& m) { local_twice(m); m.local_externals({"both"}); }), message);
    refused(with([&](Module& m) { local_twice(m); m.record(omf::record::cextdef, {7, 0}); }), message);
    refused(with([&](Module& m) { global_twice(m); m.externals({"both"}); }), message);
    refused(with([&](Module& m) { public_and_comdat(m); m.externals({"both"}); }), message);

    // A global and a local name are two names, and each kind of external finds its own.
    const auto object = parsed(with([](Module& m) {
        m.locals(1, {{"both", 4}});
        m.publics(1, {{"both", 0}});
        m.externals({"both"});
        m.local_externals({"both"});
        m.record(omf::record::cextdef, {7, 0});
        m.data(1, 0, Bytes(8, 0));
        m.record(omf::record::fixupp32, joined({fixup(0, 2, 1), fixup(4, 2, 2)}));
        m.data(2, 0, Bytes(4, 0));
        m.record(omf::record::fixupp32, fixup(0, 2, 3));
    }));
    const auto target = [&](std::size_t section, std::size_t n) { return object.symbols()[object.sections()[section].relocations[n].target]; };
    require(target(0, 0).storage_class == 2 && target(0, 0).value == 0, "EXTDEF finds the global one");
    require(target(0, 1).storage_class == 3 && target(0, 1).value == 4, "LEXTDEF finds the local one");
    require(target(1, 0).storage_class == 2, "CEXTDEF prefers the global one");
}

void a_global_name_wins_over_a_local_one_at_the_same_place()
{
    const auto target = [](auto&& add) {
        auto m = flat_module(4, 4);
        add(m);
        m.data(1, 0, Bytes(4, 0));
        m.record(omf::record::fixupp32, fixup(0, 0, 2));
        m.end();
        const auto object = parsed(m.bytes);
        return object.symbols()[object.sections()[0].relocations.at(0).target].name;
    };
    require(target([](Module& m) { m.locals(2, {{"local", 0}}); m.publics(2, {{"global", 0}, {"later", 0}}); }) == "global", "The global one");
    require(target([](Module& m) { m.publics(2, {{"global", 0}}); m.locals(2, {{"local", 0}}); }) == "global", "In either order");
    require(target([](Module& m) { m.locals(2, {{"local", 0}, {"later", 0}}); }) == "local", "The first of two local ones");
}

void many_comdats_and_externals_stay_within_the_limits()
{
    const auto build = [](unsigned comdats, unsigned externals) {
        auto m = flat_module(0, 0);
        for (unsigned n = 0; n < comdats; ++n) {
            const auto name = "c" + std::to_string(n);
            m.names({name.c_str()});
        }
        for (unsigned n = 0; n < externals; ++n) {
            const auto name = "e" + std::to_string(n);
            m.externals({name.c_str()});
        }
        for (unsigned n = 0; n < comdats; ++n) m.comdat(1, static_cast<std::uint8_t>(7 + n), 0, Bytes(100, 0x90));
        m.end();
        return m.bytes;
    };
    const auto bytes = build(20, 20);
    const auto limited = [&](auto&& change, const std::string& expected) {
        diff::Limits limits;
        change(limits);
        try {
            diff::parse_coff(std::as_bytes(std::span(bytes)), limits);
        } catch (const ValidationError& e) {
            require(std::string(e.what()).find(expected) != std::string::npos, std::string("Another limit: ") + e.what());
            return;
        }
        throw std::runtime_error("A limit was not applied: " + expected);
    };
    require(parsed(bytes).sections().size() == 22, "The whole module reads");
    limited([](auto& l) { l.sections = 21; }, "segment limit");
    limited([](auto& l) { l.symbols = 19; }, "symbol limit");
    limited([&](auto& l) { l.input_bytes = std::max<std::size_t>(bytes.size(), 1); l.retained_bytes = bytes.size() + 1500; }, "memory limit");
}

void arbitrary_changes_never_escape_as_anything_but_a_refusal()
{
    // The proof is that only a ValidationError ever leaves the reader; any other exception fails the case.
    ::diffzilla::test::no_checks_expected("only refusals escape");
    auto m = flat_module(16, 16);
    m.publics(1, {{"_code", 0}, {"_more", 8}});
    m.publics(2, {{"_table", 4}});
    m.externals({"_x", "_more", "_default"});
    m.names({"inline", "$$SYMBOLS", "DEBSYM"});
    m.segment(8, 8, 9, 1, false);
    m.locals(1, {{"_local", 12}});
    m.local_externals({"_local"});
    m.record(omf::record::cextdef, {7, 0});
    m.record(omf::record::comdef, {2, 'c', '1', 0, 0x62, 0x81, 0, 1, 2, 'c', '2', 0, 0x61, 3, 4});
    m.record(omf::record::lcomdef, {2, 'c', '3', 0, 0x62, 0x84, 4, 0, 0});
    m.weak(omf::comment::weak_external, 1, 3);
    m.record(omf::record::coment, {0, omf::comment::extension, 2, 0, 1, 'x', 0});
    m.comdat(1, 7, 0, {0xe8, 0, 0, 0, 0, 0x90});
    m.record(omf::record::fixupp32, fixup(1, 2, 4, omf::location::offset32, true));
    m.comdat(1, 7, 6, {0xa1, 0, 0, 0, 0, 0xc3}, 1);
    m.record(omf::record::fixupp32, fixup(1, 2, 6));
    m.record(omf::record::linsym32, {0, 7, 9, 0, 0, 0, 0, 0, 10, 0, 6, 0, 0, 0});
    m.record(omf::record::linnum, {0, 1, 3, 0, 0, 0, 4, 0, 9, 0});
    m.data(3, 0, {1, 2, 3, 4, 5, 6, 7, 8});
    m.record(omf::record::fixupp32, fixup(1, 0, 1, omf::location::pointer48));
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
            diff::object_weak_declarations(object);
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
std::string canonical_section(const std::string& name)
{
    if (name == "_TEXT") return ".text";
    if (name == "_DATA") return ".data";
    if (name == "_BSS") return ".bss";
    if (name == "CONST") return ".rdata";
    return name;
}
// The definition of each name. For an external that follows its own public, LIB writes a second symbol at offset 0
// and points fields at it (its warning LNK4006), so the definition with the larger offset is the real one.
using Definitions = std::map<std::string, std::size_t>;
Definitions definitions(const diff::Object& object)
{
    Definitions out;
    for (std::size_t n = 0; n < object.symbols().size(); ++n) {
        const auto& symbol = object.symbols()[n];
        if (symbol.section_symbol || symbol.location != diff::Location::Defined) continue;
        const auto [at, added] = out.emplace(symbol.name, n);
        if (!added && object.symbols()[at->second].value < symbol.value) at->second = n;
    }
    return out;
}
// COMDAT sections share their names, so the symbol in each one tells them apart.
std::map<std::string, std::size_t> sections_by_place(const diff::Object& object)
{
    std::vector<std::string> comdats(object.sections().size());
    for (const auto& symbol : object.symbols())
        if (symbol.section && !symbol.section_symbol && object.sections()[*symbol.section].selection) comdats[*symbol.section] = symbol.name;
    std::map<std::string, std::size_t> out;
    for (std::size_t n = 0; n < object.sections().size(); ++n)
        out.emplace(object.sections()[n].selection ? "COMDAT " + comdats[n] : canonical_section(object.sections()[n].name), n);
    return out;
}
std::vector<Resolved> resolved_fields(const diff::Object& object, const diff::Section& section, const Definitions& defined)
{
    std::vector<Resolved> out;
    for (const auto& field : section.relocations) {
        auto index = field.target;
        if (const auto at = defined.find(object.symbols()[index].name); at != defined.end() && !object.symbols()[index].section_symbol)
            index = at->second;
        const auto& target = object.symbols()[index];
        const bool plain = target.section && !object.sections()[*target.section].selection;
        auto where = plain ? canonical_section(object.sections()[*target.section].name) + "+"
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
    int differences = 0;
    const auto differ = [&](const std::string& what) {
        std::cout << omf_path.filename().string() << ": " << what << '\n';
        ++differences;
    };
    std::size_t fields = 0, compared = 0, comdats = 0, weak = 0, common = 0;
    const auto my_names = definitions(omf_object), their_names = definitions(coff_object);
    const auto their_sections = sections_by_place(coff_object);
    for (const auto& [name, index] : sections_by_place(omf_object)) {
        const auto& section = omf_object.sections()[index];
        if (!section.size || section.storage == diff::Storage::Metadata) continue;
        const auto found = their_sections.find(name);
        if (found == their_sections.end()) {
            differ("no converted section " + name);
            continue;
        }
        const auto& other = coff_object.sections()[found->second];
        comdats += section.selection != 0;
        if (section.size != other.size) differ(name + " size " + std::to_string(section.size) + " vs " + std::to_string(other.size));
        if (section.storage != other.storage) differ(name + " storage differs");
        if (section.alignment != other.alignment) differ(name + " alignment differs");
        if (section.selection != other.selection) differ(name + " selection differs");
        const auto mine = resolved_fields(omf_object, section, my_names);
        const auto theirs = resolved_fields(coff_object, other, their_names);
        fields += mine.size();
        if (mine.size() != theirs.size()) differ(name + " relocations " + std::to_string(mine.size()) + " vs " + std::to_string(theirs.size()));
        else
            for (std::size_t n = 0; n < mine.size(); ++n)
                if (mine[n] != theirs[n])
                    differ(name + " field +" + std::to_string(mine[n].offset) + ": " + mine[n].where + " type " + std::to_string(mine[n].type)
                           + " vs " + theirs[n].where + " type " + std::to_string(theirs[n].type));
        auto a = contents(omf_object, section);
        auto b = contents(coff_object, other);
        if (a.size() == b.size()) {
            for (const auto& field : section.relocations)
                std::fill_n(a.begin() + field.offset, field.width, std::uint8_t{0}), std::fill_n(b.begin() + field.offset, field.width, std::uint8_t{0});
            if (a != b) differ(name + " bytes differ outside relocated fields");
        }
    }
    std::map<std::string, std::size_t> others;
    for (std::size_t n = 0; n < coff_object.symbols().size(); ++n)
        if (!coff_object.symbols()[n].section_symbol) others.emplace(coff_object.symbols()[n].name, n);
    for (const auto& [name, index] : their_names) others[name] = index;
    for (const auto& symbol : omf_object.symbols()) {
        if (symbol.section_symbol) continue;
        const auto found = others.find(symbol.name);
        if (found == others.end()) {
            differ("no converted symbol " + symbol.name);
            continue;
        }
        const auto& other = coff_object.symbols()[found->second];
        ++compared;
        common += symbol.location == diff::Location::Common;
        if (symbol.location != other.location) differ(symbol.name + " location differs");
        if (symbol.value != other.value) differ(symbol.name + " value differs");
        if (symbol.storage_class != other.storage_class) differ(symbol.name + " class differs");
        if (symbol.weak.has_value() != other.weak.has_value()) differ(symbol.name + " is weak on one side only");
        else if (symbol.weak) {
            ++weak;
            if (symbol.weak->search != other.weak->search
                || omf_object.symbols()[symbol.weak->fallback].name != coff_object.symbols()[other.weak->fallback].name)
                differ(symbol.name + " has another weak default");
        }
    }
    std::cout << omf_path.filename().string() << ": " << compared << " symbols (" << weak << " weak, " << common << " common), " << comdats
              << " COMDATs, " << fields << " fields, " << differences << " differences\n";
    return differences ? 1 : 0;
}
// Writes everything a comparison reads from each object, as tab-separated text, for
// checks against real objects and linked images that can't be in the repository.
int dump(int count, char** paths)
{
    constexpr char digits[] = "0123456789abcdef";
    for (int n = 0; n < count; ++n) {
        std::cout << "object\t" << paths[n] << '\n';
        std::optional<diff::Object> loaded;
        try {
            loaded = diff::load_coff(paths[n]);
        } catch (const ValidationError& e) {
            std::cout << "refused\t" << e.what() << '\n';
            continue;
        }
        const auto& object = *loaded;
        for (std::size_t i = 0; i < object.sections().size(); ++i) {
            const auto& s = object.sections()[i];
            std::cout << "section\t" << i << '\t' << s.name << '\t' << static_cast<int>(s.storage) << '\t' << s.characteristics
                      << '\t' << s.size << '\t' << s.alignment.value_or(0) << '\t' << int(s.selection) << "\t";
            for (const auto byte : contents(object, s)) std::cout << digits[byte >> 4] << digits[byte & 15];
            std::cout << '\n';
            for (const auto& r : s.relocations)
                std::cout << "field\t" << i << '\t' << r.offset << '\t' << r.raw_type << '\t' << r.target << '\t' << r.addend << '\n';
        }
        for (std::size_t i = 0; i < object.symbols().size(); ++i) {
            const auto& s = object.symbols()[i];
            std::cout << "symbol\t" << i << '\t' << s.name << '\t' << static_cast<int>(s.location) << '\t'
                      << (s.section ? std::to_string(*s.section) : "-") << '\t' << s.value << '\t' << s.type << '\t'
                      << int(s.storage_class) << '\t' << s.section_symbol << '\t' << (s.size ? std::to_string(*s.size) : "-") << '\t'
                      << (s.weak ? std::to_string(s.weak->fallback) + ":" + std::to_string(s.weak->search) : "-") << '\t';
            for (const auto& line : s.source_lines) std::cout << line.offset << ':' << line.line << ' ';
            std::cout << '\n';
        }
    }
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 4 && std::string_view(argv[1]) == "--same-as-converted")
                return same_as_converted(argv[2], argv[3]);
            if (argc > 2 && std::string_view(argv[1]) == "--dump") return dump(argc - 2, argv + 2);
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"model_matches_what_a_coff_reader_would_see", model_matches_what_a_coff_reader_would_see},
        {"segment_references_take_the_public_name_at_that_place", segment_references_take_the_public_name_at_that_place},
        {"a_name_for_a_number_is_an_absolute_symbol", a_name_for_a_number_is_an_absolute_symbol},
        {"the_first_data_and_the_stack_are_segments_like_others", the_first_data_and_the_stack_are_segments_like_others},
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
        {"a_comdat_is_a_section_of_its_own", a_comdat_is_a_section_of_its_own},
        {"tables_in_a_comdat_of_their_own_are_named", tables_in_a_comdat_of_their_own_are_named},
        {"self_relative_fixups_count_from_the_end_of_the_field", self_relative_fixups_count_from_the_end_of_the_field},
        {"a_table_before_its_function_can_be_traced_to_its_place", a_table_before_its_function_can_be_traced_to_its_place},
        {"every_kind_of_external_shares_one_numbering", every_kind_of_external_shares_one_numbering},
        {"communal_data_is_a_common_symbol", communal_data_is_a_common_symbol},
        {"weak_and_lazy_externals_have_a_default", weak_and_lazy_externals_have_a_default},
        {"a_slot_with_the_default_of_a_weak_external_matches_it", a_slot_with_the_default_of_a_weak_external_matches_it},
        {"debug_segments_are_set_aside", debug_segments_are_set_aside},
        {"frames_that_are_flat_in_a_win32_image_read_alike", frames_that_are_flat_in_a_win32_image_read_alike},
        {"line_records_fill_the_source_lines", line_records_fill_the_source_lines},
        {"comments_that_change_nothing_are_accepted", comments_that_change_nothing_are_accepted},
        {"malformed_new_records_are_refused", malformed_new_records_are_refused},
        {"a_name_defined_twice_cannot_be_referred_to", a_name_defined_twice_cannot_be_referred_to},
        {"a_global_name_wins_over_a_local_one_at_the_same_place", a_global_name_wins_over_a_local_one_at_the_same_place},
        {"many_comdats_and_externals_stay_within_the_limits", many_comdats_and_externals_stay_within_the_limits},
        {"arbitrary_changes_never_escape_as_anything_but_a_refusal", arbitrary_changes_never_escape_as_anything_but_a_refusal},
    });
}
