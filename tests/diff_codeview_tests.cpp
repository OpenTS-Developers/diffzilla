// CodeView 5 type evidence in rebuilt objects (plan 4.12, P6). Objects are
// authored here byte by byte in the record layout that the P0 probe observed
// for VC5/VC6 /Z7 and /Zi (tests/fixtures/diff-toolchain/*-codeview.json).
// `--dump OBJ` prints what the reader finds in a real object for comparison
// with those facts.
#include "../src/diff_codeview.hpp"
#include "codeview_fixture.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_pdb.hpp"
#include <fstream>
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#include "allocation_counter.hpp"
#endif

#include <array>
#include <cstring>
#include <iostream>
#include <string>
#include <tuple>
#include <vector>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
namespace diff = diffzilla::diff;
using ::diffzilla::test::require;
using namespace diffzilla::testing::codeview;
constexpr std::uint32_t data_flags = 0xC0300040, debug_flags = 0x42100040;
// Symbols: 0 _record @0, 1 _value @16, 2 _tail @24, all in .data (32 bytes).
std::vector<RawSymbol> data_symbols() { return {{"_record", 0, 1, 2}, {"_value", 16, 1, 2}, {"_tail", 24, 1, 3}}; }
Bytes data_record(std::uint32_t type, std::string_view name)
{
    Bytes body;
    body.u(type, 4);
    body.u(0, 4); // SECREL offset
    body.u(0, 2); // SECTION
    body.pascal(name);
    return body;
}
RawSection symbols_section(std::uint32_t record_type)
{
    RawSection section{".debug$S", {}, debug_flags, {}};
    section.data.u(2, 4);
    for (const auto& [type, name, symbol, kind] : {std::tuple{record_type, "record", 0u, std::uint16_t{0x1008}},
                                                   {0x74u, "value", 1u, std::uint16_t{0x1008}},
                                                   {0x1002u, "tail", 2u, std::uint16_t{0x1007}}}) {
        const auto at = record(section.data, kind, data_record(type, name));
        section.relocations.push_back({static_cast<std::uint32_t>(at + 8), symbol, 0x0B});
        section.relocations.push_back({static_cast<std::uint32_t>(at + 12), symbol, 0x0A});
    }
    return section;
}
Bytes aggregate(std::uint16_t property, std::uint32_t size, std::string_view name)
{
    Bytes body;
    body.u(0, 2);
    body.u(property, 2);
    body.u(0, 4);
    body.u(0, 4);
    body.u(0, 4);
    body.u(size, 2);
    body.pascal(name);
    return body;
}
diff::Object local_types(const char* section = ".debug$T", bool in_code = false)
{
    RawSection types{section, {}, debug_flags, {}};
    types.data.u(2, 4);
    record(types.data, 0x1005, aggregate(0x80, 0, "Rec")); // 0x1000: forward reference
    record(types.data, 0x1005, aggregate(0, 12, "Rec"));   // 0x1001: definition
    Bytes array;
    array.u(0x74, 4);
    array.u(0x75, 4);
    array.u(8, 2);
    array.pascal("");
    record(types.data, 0x1003, array); // 0x1002: int[2]
    Bytes data;
    data.resize(32);
    if (in_code) {
        // _record's first bytes read as a call to _tail.
        data[0] = std::byte{0xe8};
        data[1] = std::byte{19};
    }
    return diff::parse_coff(coff({{in_code ? ".text" : ".data", data, in_code ? 0x60500020u : data_flags, {}},
                                  symbols_section(0x1000), types},
                                 data_symbols()));
}
std::size_t index_of(const diff::Object& object, std::string_view name)
{
    for (std::size_t i = 0; i < object.symbols().size(); ++i)
        if (object.symbols()[i].name == name)
            return i;
    throw std::runtime_error("missing symbol");
}
void object_local()
{
    const auto object = local_types();
    const auto& types = object.debug_types();
    require(types.source == diff::DebugTypeSource::ObjectLocal, "Object-local types were not recognized");
    const auto& record = types.data.at(index_of(object, "_record"));
    require(record.size == 12u && record.type_name == "Rec", "A forward reference did not resolve to its definition");
    require(types.data.at(index_of(object, "_tail")).type_name == "int[2]", "Array type name");
    auto input = diff::read_rebuilt_symbol(object, index_of(object, "_record"));
    require(input.size == 12 && input.extent_source == diff::ExtentSource::DebugType,
            "Type size did not set the extent");
    require(input.annotations.back().find("CodeView type Rec (12 bytes)") != std::string::npos, "Extent annotation");
    require(diff::read_rebuilt_symbol(object, index_of(object, "_value")).size == 4, "Primitive int extent");
    require(diff::read_rebuilt_symbol(object, index_of(object, "_tail")).size == 8, "Array extent");
    // A /Yc /Z7 object keeps the same records in .debug$P.
    const auto precompiled = local_types(".debug$P");
    require(precompiled.debug_types().source == diff::DebugTypeSource::ObjectLocal &&
                precompiled.debug_types().data.at(index_of(precompiled, "_record")).type_name == "Rec",
            "Precompiled-header types were not read from .debug$P");
}
void typed_data_in_a_code_section_has_no_calls()
{
    const auto object = local_types(".debug$T", true);
    require(object.debug_types().data.contains(index_of(object, "_record")), "The type of data in a code section was not read");
    const auto input = diff::read_rebuilt_symbol(object, index_of(object, "_record"));
    require(input.storage == diff::Storage::Code && input.extent_source == diff::ExtentSource::DebugType &&
                input.references.empty(),
            "Bytes of typed data in a code section were read as a call");
}
// _record (Rec, 12 bytes) and _value (int) in a code section, then _Caller at 32, which calls _record+8, _record+14
// and _value+2. A call reads as the data before it only inside the size its CodeView type gives.
void calls_into_typed_data_stay_inside_its_type()
{
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    record(types.data, 0x1005, aggregate(0x80, 0, "Rec"));
    record(types.data, 0x1005, aggregate(0, 12, "Rec"));
    Bytes array;
    array.u(0x74, 4);
    array.u(0x75, 4);
    array.u(8, 2);
    array.pascal("");
    record(types.data, 0x1003, array);
    Bytes text;
    text.resize(32);
    for (const unsigned b : {0xe8u, 0xe3u, 0xffu, 0xffu, 0xffu, 0xe8u, 0xe4u, 0xffu, 0xffu, 0xffu, 0xe8u, 0xe3u, 0xffu,
                             0xffu, 0xffu, 0xc3u})
        text.u(b, 1);
    auto symbols = data_symbols();
    symbols.push_back({"_Caller", 32, 1, 2, 0x20});
    const auto object =
        diff::parse_coff(coff({{".text", text, 0x60500020u, {}}, symbols_section(0x1000), types}, symbols));
    require(object.debug_types().data.at(index_of(object, "_record")).size == 12u, "The fixture's type size was not read");
    const auto input = diff::read_rebuilt_symbol(object, index_of(object, "_Caller"));
    std::string read;
    for (const auto& r : input.references)
        read += " +" + std::to_string(r.offset) + " " + r.target_name + "+" + std::to_string(r.addend);
    require(input.references.size() == 2 && input.references[0].offset == 1 && input.references[0].target_name == "_record" &&
                input.references[0].addend == 8 && input.references[1].offset == 11 &&
                input.references[1].target_name == "_value" && input.references[1].addend == 2,
            "Calls into typed data were not read only inside its type:" + read);
}
Bytes type_pdb(std::uint32_t signature, std::uint32_t age, std::uint32_t first = 0x1000, unsigned padding = 0)
{
    // Eight 4096-byte pages, one current directory and separate Info/TPI.
    Bytes pdb;
    pdb.resize(8 * 4096);
    const auto put = [&](std::size_t at, std::uint32_t v, unsigned width = 4) {
        for (unsigned n = 0; n < width; ++n)
            pdb.at(at + n) = std::byte((v >> (8 * n)) & 255);
    };
    constexpr std::string_view magic{"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0", 44};
    for (std::size_t n = 0; n < magic.size(); ++n)
        pdb[n] = std::byte(magic[n]);
    put(44, 4096);
    put(48, 1, 2);
    put(50, 8, 2);
    put(52, 32);
    put(60, 3, 2);
    put(3 * 4096, 3, 2);
    put(3 * 4096 + 4, 0xffffffff);
    put(3 * 4096 + 12, 12);
    Bytes records;
    record(records, 0x1005, aggregate(0, 12, "ServerRecord"));
    Bytes array;
    array.u(0x74, 4);
    array.u(0x75, 4);
    array.u(8, 2);
    array.pascal("");
    record(records, 0x1003, array);
    record(records, 0x1003, array);
    for (unsigned n = 0; n < padding; ++n) // Unrelated definitions after the used types.
        record(records, 0x1005, aggregate(0, 4, "P" + std::to_string(n)));
    if (56 + records.size() > 4096)
        throw std::runtime_error("PDB fixture records exceed one page");
    put(3 * 4096 + 20, 56 + unsigned(records.size()));
    put(3 * 4096 + 28, 4, 2);
    put(3 * 4096 + 30, 5, 2);
    put(4 * 4096, 19970604);
    put(4 * 4096 + 4, signature);
    put(4 * 4096 + 8, age);
    put(5 * 4096, 19961031);
    put(5 * 4096 + 4, 56);
    put(5 * 4096 + 8, first);
    put(5 * 4096 + 12, first + 3 + padding);
    put(5 * 4096 + 16, unsigned(records.size()));
    std::copy(records.begin(), records.end(), pdb.begin() + 5 * 4096 + 56);
    return pdb;
}
void emit_pdb_fixture(const std::filesystem::path& root)
{
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    Bytes ref;
    ref.u(0x6ad81982, 4);
    ref.u(1, 4);
    ref.pascal("c:\\build\\not-the-selected-name.pdb");
    record(types.data, 0x16, ref);
    Bytes data;
    data.assign(32, std::byte{0x5a});
    const auto object = coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols());
    const auto write = [&](const char* name, const auto& bytes) {
        const auto file = root / name;
        require(!std::filesystem::exists(file), "PDB fixture output already exists");
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    };
    write("server.obj", object);
    RawSection one_symbol{".debug$S",{},debug_flags,{}};
    one_symbol.data.u(2,4);
    const auto entry=record(one_symbol.data,0x1008,data_record(0x1000,"record"));
    one_symbol.relocations={{static_cast<std::uint32_t>(entry+8),0,0x0b},{static_cast<std::uint32_t>(entry+12),0,0x0a}};
    write("comdat.obj", unique_data_comdat(coff({{".data",data,data_flags,{}},one_symbol,types},
        {{"_record",0,1,2},{"_tail",16,1,2}})));
    write("selected.pdb", type_pdb(0x6ad81982, 2));
    write("equal.pdb", type_pdb(0x6ad81982, 1));
    write("older.pdb", type_pdb(0x6ad81982, 0));
    write("wrong.pdb", type_pdb(7, 2));
}
void type_server()
{
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    Bytes server;
    server.u(0x6ad81982, 4);
    server.u(0, 4);
    server.pascal("c:\\build\\vc60.pdb");
    record(types.data, 0x0016, server);
    Bytes data;
    data.resize(32);
    const auto object =
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
    const auto& found = object.debug_types();
    require(found.source == diff::DebugTypeSource::TypeServer && found.type_server == "c:\\build\\vc60.pdb",
            "A type server reference was not recognized");
    require(!found.data.at(index_of(object, "_record")).size, "A PDB type was given a size");
    require(found.type_server_signature == 0x6ad81982u && found.type_server_age == 0u, "Reference identity not captured");
    const auto pdb_server = diff::parse_pdb_types(type_pdb(0x6ad81982, 0));
    const auto resolved = diff::read_type_server_debug_types(object, pdb_server);
    require(resolved.source == diff::DebugTypeSource::ResolvedTypeServer && resolved.data.at(0).size == 12 &&
                resolved.data.at(0).type_name == "ServerRecord" && resolved.type_server_sha256 == pdb_server.sha256(),
            "Type server not resolved");
    require(!object.debug_types().data.at(0).size, "Resolution mutated raw object evidence");
    const auto enriched = diff::with_type_server(object, pdb_server);
    require(enriched.raw_bytes().data() == object.raw_bytes().data() && enriched.sha256() == object.sha256(),
            "Type attachment copied or replaced raw COFF identity");
    require(object.comparison_identity() == object.sha256() &&
                enriched.comparison_identity() != object.comparison_identity(),
            "PDB did not participate in comparison identity");
    require(enriched.retained_bytes() > object.retained_bytes(), "Attached type evidence was not charged");
    const auto cleared=diff::without_type_server(enriched);
    require(cleared.raw_bytes().data()==object.raw_bytes().data()&&cleared.comparison_identity()==object.sha256()&&
        cleared.debug_types().source==diff::DebugTypeSource::TypeServer&&!cleared.debug_types().data.at(0).size,
        "Clearing external types did not restore the immutable raw view");
    require(enriched.debug_types().data.at(0).size==12,"Clearing types changed a retained enriched view");
    const auto bounded = diff::with_type_server(object, pdb_server, nullptr, 1024 * 1024);
    require(bounded.debug_types().data.at(0).size == enriched.debug_types().data.at(0).size &&
                bounded.comparison_identity() != enriched.comparison_identity(),
            "Decoder budget was missing from comparison identity");
    {
        // The same object bytes, PDB bytes and allowance reuse the types read before while they are alive.
        const auto passes = diff::type_server_read_passes();
        const auto again = diff::with_type_server(object, pdb_server);
        require(diff::type_server_read_passes() == passes, "The same object and PDB read the types again");
        require(again.comparison_identity() == enriched.comparison_identity() &&
                    again.debug_types().data.at(0).size == 12 && again.raw_bytes().data() == object.raw_bytes().data(),
                "Reused types differ from the types read before");
        (void)diff::with_type_server(object, diff::parse_pdb_types(type_pdb(0x6ad81982, 2)));
        require(diff::type_server_read_passes() == passes + 1, "Different PDB bytes reused the types of another PDB");
    }
#if defined(DIFFZILLA_ENABLE_ALLOCATION_FAILURES) && !defined(_DEBUG)
    {
        using namespace diffzilla::benchmark;
        begin_allocations();
        (void)diff::with_type_server(object, pdb_server);
        const auto count = end_allocations().calls;
        require(count > 0, "Type attachment did not allocate");
        for (std::uint64_t n = 0; n < count; ++n) {
            fail_allocation_after(n);
            bool failed = false;
            try {
                (void)diff::with_type_server(object, pdb_server);
            } catch (const std::bad_alloc&) {
                failed = true;
            }
            const auto triggered = end_allocation_failure();
            require(triggered && failed, "Type attachment hid an allocation refusal");
            require(!object.debug_types().data.at(0).size && enriched.debug_types().data.at(0).size == 12,
                    "Allocation refusal changed retained object/type evidence");
        }
        std::cout << "PDB attachment allocation positions: " << count << '\n';
    }
#endif
    const auto sized = diff::read_rebuilt_symbol(enriched, index_of(enriched, "_record"));
    require(sized.size == 12 && sized.extent_source == diff::ExtentSource::DebugType && sized.debug_type &&
                sized.debug_type->type_name == "ServerRecord",
            "Resolved types did not reach rebuilt symbol extents/layouts");
    auto copy = enriched;
    auto rvalue = std::move(copy);
    require(copy.comparison_identity() == enriched.comparison_identity() &&
                rvalue.raw_bytes().data() == object.raw_bytes().data(),
            "Immutable enriched handle copy lost evidence");
    const auto newer = diff::with_type_server(object, diff::parse_pdb_types(type_pdb(0x6ad81982, 2)));
    require(newer.debug_types().data.at(0).size == 12 && newer.comparison_identity() != enriched.comparison_identity(),
            "Different PDB bytes reused a comparison identity");
    try {
        (void)diff::with_type_server(object, diff::parse_pdb_types(type_pdb(7, 0)));
        require(false, "Attachment accepted wrong PDB");
    } catch (const ValidationError&) {
    }
    try {
        (void)diff::with_type_server(object, pdb_server, nullptr, enriched.retained_bytes() - 1);
        require(false, "Attachment exceeded total budget");
    } catch (const ValidationError&) {
    }
    require(!object.debug_types().data.at(0).size && enriched.debug_types().data.at(0).size == 12,
            "Attachment refusal changed earlier immutable evidence");

    require(
        diff::read_type_server_debug_types(object, diff::parse_pdb_types(type_pdb(0x6ad81982, 2))).data.at(0).size ==
            12,
        "Newer type-server age refused");
    require(diff::read_type_server_debug_types(object, diff::parse_pdb_types(type_pdb(7, 0))).source ==
                diff::DebugTypeSource::Unsupported,
            "Signature mismatch accepted");
    const auto rebased =
        diff::read_type_server_debug_types(object, diff::parse_pdb_types(type_pdb(0x6ad81982, 0, 0x1001)));
    require(!rebased.data.at(0).size && rebased.data.at(2).size == 8, "PDB type index base ignored");
    auto old_bytes = coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols());
    // Find the typeserver age through its section header, rather than name text.
    const auto type_at = 20 + 2 * 40;
    std::uint32_t offset = 0;
    for (unsigned n = 0; n < 4; ++n)
        offset |= std::to_integer<unsigned>(old_bytes[type_at + 20 + n]) << (8 * n);
    old_bytes[offset + 12] = std::byte{3};
    const auto old_object = diff::parse_coff(old_bytes);
    require(diff::read_type_server_debug_types(old_object, pdb_server).source == diff::DebugTypeSource::Unsupported,
            "Older PDB accepted");
    require(diff::read_type_server_debug_types(local_types(), pdb_server).source == diff::DebugTypeSource::Unsupported,
            "Local types replaced by unrelated server");
    require(diff::read_type_server_debug_types(object, pdb_server, nullptr, 0).source ==
                diff::DebugTypeSource::Unsupported,
            "Resolver memory limit ignored");
    const auto input = diff::read_rebuilt_symbol(object, index_of(object, "_record"));
    require(input.size == 16 && input.extent_source == diff::ExtentSource::Inferred, "Unknown type changed the extent");
    require(diff::read_rebuilt_symbol(object, index_of(object, "_value")).extent_source ==
                diff::ExtentSource::DebugType,
            "A primitive type needs no PDB");
}

void member_layouts()
{
    const auto object = [](unsigned mode) {
        RawSection types{".debug$T", {}, debug_flags, {}};
        types.data.u(2, 4);
        auto definition = aggregate(0, 16, "Members");
        definition[0] = std::byte(mode == 6 ? 4 : 3);
        definition[4] = std::byte{1};
        definition[5] = std::byte{0x10};
        record(types.data, 0x1005, definition); // 1000: fields 1001.
        Bytes fields;
        const auto member = [&](std::string_view name, std::uint32_t type, unsigned offset) {
            fields.u(0x1405, 2);
            fields.u(3, 2);
            fields.u(type, 4);
            fields.u(offset, 2);
            fields.pascal(name);
            const auto n = (4 - fields.size() % 4) % 4;
            for (std::size_t i = 0; i < n; ++i)
                fields.u(static_cast<std::uint32_t>(0xF0 + n - i), 1);
        };
        member("tag", 0x70, 0);
        member("count", 0x74, mode == 1 ? 15 : 4);
        if (mode == 2 || mode == 4) {
            fields.u(0x1404, 2);
            fields.u(0, 2);
            fields.u(mode == 2 ? 0x1001 : 0x1003, 4);
        } else if (mode == 5)
            fields.u(0x1407, 2);
        else
            member("flags", 0x1002, 8);

        record(types.data, 0x1203, fields);
        Bytes bits;
        bits.u(0x75, 4);
        bits.u(mode == 3 ? 33 : 3, 1);
        bits.u(5, 1);
        record(types.data, 0x1205, bits);
        if (mode == 4) {
            fields.clear();
            member("flags", 0x1002, 8);
            record(types.data, 0x1203, fields);
        }
        Bytes data;
        data.resize(32);
        return diff::parse_coff(
            coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
    };
    const auto good = object(0);
    const auto& type = good.debug_types().data.at(0);
    require(type.layout_complete && type.aggregate && type.fields.size() == 3, "Members were not captured");
    require(type.fields[1].name == "count" && type.fields[1].offset == 4 && type.fields[1].size == 4,
            "Member geometry");
    require(type.fields[2].bit_offset == 5 && type.fields[2].bit_size == 3 && type.fields[2].size == 4 &&
                type.fields[2].value_kind == diff::DebugValueKind::UnsignedInteger,
            "Bitfield geometry");
    require(diff::read_rebuilt_symbol(good, 0).debug_type->fields.size() == 3, "Rebuilt input lost its type");
    require(good.debug_types().retained_bytes && good.retained_bytes() > good.raw_bytes().size(),
            "Debug budget not retained");
    for (unsigned mode = 1; mode < 4; ++mode) {
        const auto bad = object(mode);
        const auto& layout = bad.debug_types().data.at(0);
        require(layout.size == 16 && !layout.layout_complete && layout.fields.empty() &&
                    !layout.layout_diagnostic.empty(),
                "Invalid layout was promoted or lost independent extent evidence");
    }
    const auto continued = object(4);
    require(continued.debug_types().data.at(0).layout_complete && continued.debug_types().data.at(0).fields.size() == 3,
            "Field-list continuation lost members");
    for (unsigned mode : {5u, 6u}) {
        const auto partial = object(mode);
        const auto& known = partial.debug_types().data.at(0);
        require(known.size == 16 && !known.layout_complete && !known.layout_diagnostic.empty(),
                "Unknown subfields or member counts became complete layouts");
    }
    diff::Limits tight;
    tight.retained_bytes = good.retained_bytes() - good.debug_types().retained_bytes;
    const auto bounded = diff::parse_coff(good.raw_bytes(), tight);
    require(bounded.debug_types().source == diff::DebugTypeSource::Unsupported &&
                !bounded.debug_types().diagnostic.empty() && good.debug_types().data.at(0).layout_complete,
            "Optional debug capture escaped its budget or changed original capture");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool interrupted = false;
    try {
        (void)diff::read_object_debug_types(good, &cancelled);
    } catch (const TaskCancelled&) {
        interrupted = true;
    }
    require(interrupted, "CodeView cancellation was swallowed as malformed metadata");
    // Same spelling cannot select arbitrarily among multiple complete records.
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    record(types.data, 0x1005, aggregate(0x80, 0, "Duplicate"));
    record(types.data, 0x1005, aggregate(0, 8, "Duplicate"));
    record(types.data, 0x1005, aggregate(0, 12, "Duplicate"));
    Bytes data;
    data.resize(32);
    const auto ambiguous =
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
    require(!ambiguous.debug_types().data.at(0).size, "Ambiguous forward reference used record order");
}

void nested_member_layouts()
{
    const auto object = [](unsigned mode, bool server) {
        RawSection types{".debug$T", {}, debug_flags, {}};
        types.data.u(2, 4);
        const auto define = [&](std::string_view name, unsigned size, unsigned count, unsigned fields) {
            auto body = aggregate(0, size, name);
            body[0] = std::byte(count);
            body[1] = std::byte(count >> 8);
            for (unsigned n = 0; n < 4; ++n)
                body[4 + n] = std::byte((fields >> (n * 8)) & 255);
            record(types.data, 0x1005, body);
        };
        const auto member = [](Bytes& fields, std::string_view name, unsigned type, unsigned offset) {
            fields.u(0x1405, 2);
            fields.u(3, 2);
            fields.u(type, 4);
            fields.u(offset, 2);
            fields.pascal(name);
            const auto padding = (4 - fields.size() % 4) % 4;
            for (std::size_t n = 0; n < padding; ++n)
                fields.u(static_cast<unsigned>(0xF0 + padding - n), 1);
        };
        define("Outer", 32, 4, 0x1001); // 1000
        Bytes fields;
        member(fields, "inner", mode == 2 ? 0x1000 : mode == 1 ? 0x1008 : 0x1002, mode == 2 ? 0 : 4);
        member(fields, "choice", 0x1004, 16);
        member(fields, "pointer", 0x1006, 24);
        member(fields, "array", 0x1007, 28);
        record(types.data, 0x1203, fields); // 1001
        define("Inner", 8, 2, 0x1003);      // 1002
        fields.clear();
        member(fields, "value", 0x74, mode == 3 ? 7 : 0);
        if (mode == 4)
            fields.u(0x1401, 2); // A virtual base is not laid out: keep partial.
        else
            member(fields, "tag", 0x70, 4);
        record(types.data, 0x1203, fields); // 1003
        Bytes choice;
        choice.u(2, 2);
        choice.u(0, 2);
        choice.u(0x1005, 4);
        choice.u(4, 2);
        choice.pascal("Choice");
        record(types.data, 0x1006, choice); // 1004
        fields.clear();
        member(fields, "integer", 0x74, 0);
        member(fields, "real", 0x40, 0);
        record(types.data, 0x1203, fields); // 1005
        Bytes pointer;
        pointer.u(0x1000, 4);
        pointer.u(0x0a, 4);
        record(types.data, 0x1002, pointer); // 1006: self pointer must not recurse.
        Bytes array;
        array.u(0x70, 4);
        array.u(0x75, 4);
        array.u(4, 2);
        array.pascal("");
        record(types.data, 0x1003, array); // 1007
        Bytes modifier;
        modifier.u(0x1002, 4);
        modifier.u(1, 2);
        record(types.data, 0x1001, modifier); // 1008
        auto pdb_bytes = type_pdb(0x6ad81982, 2);
        const auto put = [&](std::size_t at, unsigned value) {
            for (unsigned n = 0; n < 4; ++n)
                pdb_bytes.at(at + n) = std::byte((value >> (n * 8)) & 255);
        };
        if (server) {
            const auto stream = std::span(types.data).subspan(4);
            put(3 * 4096 + 20, static_cast<unsigned>(56 + stream.size()));
            put(5 * 4096 + 12, 0x1009);
            put(5 * 4096 + 16, static_cast<unsigned>(stream.size()));
            std::copy(stream.begin(), stream.end(), pdb_bytes.begin() + 5 * 4096 + 56);
            types.data.clear();
            types.data.u(2, 4);
            Bytes reference;
            reference.u(0x6ad81982, 4);
            reference.u(1, 4);
            reference.pascal("unopened.pdb");
            record(types.data, 0x16, reference);
        }
        Bytes data;
        data.resize(32);
        auto captured =
            diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
        return server ? diff::with_type_server(captured, diff::parse_pdb_types(pdb_bytes)) : captured;
    };
#if defined(DIFFZILLA_ENABLE_ALLOCATION_FAILURES) && !defined(_DEBUG)
    {
        using namespace diffzilla::benchmark;
        const auto retained = object(0, false);
        begin_allocations();
        (void)diff::parse_coff(retained.raw_bytes());
        const auto count = end_allocations().calls;
        for (std::uint64_t n = 0; n < count; ++n) {
            fail_allocation_after(n);
            bool failed = false;
            try {
                (void)diff::parse_coff(retained.raw_bytes());
            } catch (const std::bad_alloc&) {
                failed = true;
            }
            const auto triggered = end_allocation_failure();
            require(triggered && failed, "Nested type capture hid an allocation refusal");
            require(retained.debug_types().data.at(0).nested_fields.size() == 4,
                    "Allocation refusal changed retained nested evidence");
        }
        std::cout << "Nested type allocation positions: " << count << '\n';
    }
#endif
    for (bool server : {false, true}) {
        for (unsigned mode : {0u, 1u}) {
            const auto captured = object(mode, server);
            const auto& type = captured.debug_types().data.at(0);
            require(type.layout_complete && type.fields.size() == 4 && type.nested_layout_complete &&
                        type.nested_fields.size() == 4,
                    "Nested aggregate fields were not resolved");
            require(type.nested_fields[0].name == "inner.value" && type.nested_fields[0].offset == 4 &&
                        type.nested_fields[1].name == "inner.tag" && type.nested_fields[1].offset == 8 &&
                        type.nested_fields[0].value_kind == diff::DebugValueKind::SignedInteger &&
                        type.nested_fields[1].value_kind == diff::DebugValueKind::Character8,
                    "Nested member offsets were not root-relative");
            require(type.nested_fields[2].name == "choice.integer" && type.nested_fields[3].name == "choice.real" &&
                        type.nested_fields[2].offset == 16 && type.nested_fields[3].offset == 16,
                    "Nested union alternatives lost overlapping geometry");
            require(diff::read_rebuilt_symbol(captured, 0).debug_type->nested_fields.size() == 4,
                    "Rebuilt symbol lost nested labels");
        }
        for (unsigned mode : {2u, 3u}) {
            const auto captured = object(mode, server);
            const auto& type = captured.debug_types().data.at(0);
            require(type.size == 32 && type.layout_complete && type.fields.size() == 4 && type.nested_fields.empty() &&
                        !type.nested_layout_complete && !type.nested_layout_diagnostic.empty(),
                    "Invalid nested geometry erased independent top-level evidence or became complete");
        }
        const auto captured = object(4, server);
        const auto& type = captured.debug_types().data.at(0);
        require(type.layout_complete && !type.nested_layout_complete && !type.nested_layout_diagnostic.empty() &&
                    type.nested_fields.size() == 3,
                "Partial nested layout invented missing fields");
    }
}

// Inheritance as VC6 /Z7 writes it: LF_BCLASS with its offset, LF_VFUNCTAB
// without one (the pointer a class introduces is at 0), and methods, static
// members and nested types that count as entries but occupy no storage. An
// LF_METHOD counts once per overload.
void inheritance_layouts()
{
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    const auto define = [&](std::uint16_t kind, std::string_view name, unsigned size, unsigned count, unsigned fields) {
        auto body = aggregate(0, size, name);
        body[0] = std::byte(count);
        body[1] = std::byte(count >> 8);
        for (unsigned n = 0; n < 4; ++n)
            body[4 + n] = std::byte((fields >> (n * 8)) & 255);
        record(types.data, kind, body);
    };
    const auto pad = [](Bytes& fields) {
        const auto padding = (4 - fields.size() % 4) % 4;
        for (std::size_t n = 0; n < padding; ++n)
            fields.u(static_cast<unsigned>(0xF0 + padding - n), 1);
    };
    const auto member = [&](Bytes& fields, std::string_view name, unsigned type, unsigned offset) {
        fields.u(0x1405, 2);
        fields.u(3, 2);
        fields.u(type, 4);
        fields.u(offset, 2);
        fields.pascal(name);
        pad(fields);
    };
    const auto base = [&](Bytes& fields, unsigned type, unsigned offset) {
        fields.u(0x1400, 2);
        fields.u(3, 2);
        fields.u(type, 4);
        fields.u(offset, 2);
        pad(fields);
    };
    const auto vfunctab = [&](Bytes& fields, unsigned type) {
        fields.u(0x1409, 2);
        fields.u(0, 2);
        fields.u(type, 4);
    };
    const auto named = [&](Bytes& fields, unsigned leaf, unsigned first, unsigned type, std::string_view name) {
        fields.u(leaf, 2);
        fields.u(first, 2);
        fields.u(type, 4);
        fields.pascal(name);
        pad(fields);
    };
    define(0x1005, "Base", 8, 2, 0x1001); // 1000
    Bytes fields;
    member(fields, "a", 0x74, 0);
    member(fields, "b", 0x11, 4);
    record(types.data, 0x1203, fields); // 1001
    define(0x1005, "Derived", 16, 3, 0x1003); // 1002
    fields.clear();
    base(fields, 0x1000, 0);
    member(fields, "c", 0x70, 8);
    member(fields, "d", 0x74, 12);
    record(types.data, 0x1203, fields); // 1003
    Bytes shape;
    shape.u(1, 2);
    shape.u(0x55, 1);
    record(types.data, 0x000a, shape); // 1004: LF_VTSHAPE
    Bytes pointer;
    pointer.u(0x1004, 4);
    pointer.u(0x0a, 4);
    record(types.data, 0x1002, pointer); // 1005
    define(0x1004, "Poly", 8, 7, 0x1007); // 1006
    fields.clear();
    vfunctab(fields, 0x1005);
    fields.u(0x140b, 2); // LF_ONEMETHOD introducing a virtual: attribute, type, vtable offset, name
    fields.u(0x13, 2);
    fields.u(0, 4);
    fields.u(0, 4);
    fields.pascal("f");
    pad(fields);
    member(fields, "p", 0x74, 4);
    named(fields, 0x1406, 3, 0x74, "shared"); // LF_STMEMBER
    named(fields, 0x1407, 2, 0, "g");         // LF_METHOD with two overloads
    named(fields, 0x1408, 0, 0x1000, "Inner"); // LF_NESTTYPE
    record(types.data, 0x1203, fields); // 1007
    define(0x1004, "PolyDerived", 12, 3, 0x1009); // 1008
    fields.clear();
    base(fields, 0x1006, 0);
    named(fields, 0x140b, 0x7, 0, "f"); // An overriding virtual has no vtable offset.
    member(fields, "q", 0x74, 8);
    record(types.data, 0x1203, fields); // 1009
    define(0x1005, "Overlap", 8, 2, 0x100b); // 100a
    fields.clear();
    vfunctab(fields, 0x1005);
    member(fields, "x", 0x74, 0);
    record(types.data, 0x1203, fields); // 100b
    define(0x1004, "Miscounted", 8, 6, 0x1007); // 100c: Poly's list with one entry too few
    Bytes data;
    data.resize(32);
    const auto layout = [&](std::uint32_t root) {
        return diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(root), types}, data_symbols()))
            .debug_types()
            .data.at(0);
    };
    const auto derived = layout(0x1002);
    require(derived.layout_complete && derived.fields.size() == 3 && derived.fields[0].name == "Base" &&
                derived.fields[0].offset == 0 && derived.fields[0].size == 8u,
            "A base class did not become a member at its offset");
    require(derived.nested_layout_complete && derived.nested_fields.size() == 2 &&
                derived.nested_fields[0].name == "Base.a" && derived.nested_fields[1].name == "Base.b" &&
                derived.nested_fields[1].offset == 4,
            "A base class's members were not expanded");
    const auto poly = layout(0x1006);
    require(poly.layout_complete && poly.fields.size() == 2 && poly.fields[0].name == "__vfptr" &&
                poly.fields[0].offset == 0 && poly.fields[0].size == 4u &&
                poly.fields[0].value_kind == diff::DebugValueKind::Pointer32 && poly.fields[1].name == "p",
            "The virtual table pointer or storage-free entries were misread");
    const auto derived_poly = layout(0x1008);
    require(derived_poly.layout_complete && derived_poly.fields.size() == 2 && derived_poly.nested_layout_complete &&
                derived_poly.nested_fields.size() == 2 && derived_poly.nested_fields[0].name == "Poly.__vfptr" &&
                derived_poly.nested_fields[1].name == "Poly.p" && derived_poly.nested_fields[1].offset == 4,
            "A polymorphic base did not supply the shared virtual table pointer");
    const auto overlap = layout(0x100a);
    require(!overlap.layout_complete && overlap.layout_diagnostic.find("overlaps") != std::string::npos,
            "A virtual table pointer overlapping a member was accepted");
    const auto miscounted = layout(0x100c);
    require(!miscounted.layout_complete && miscounted.layout_diagnostic.find("Member count") != std::string::npos,
            "Method overloads were not counted against the declared member count");
}
void scalar_kinds()
{
    const auto object = [](std::uint32_t index) {
        RawSection types{".debug$T", {}, debug_flags, {}};
        types.data.u(2, 4);
        Bytes modifier;
        modifier.u(0x74, 4);
        modifier.u(1, 2);
        record(types.data, 0x1001, modifier); // 1000: const int
        Bytes enumeration;
        enumeration.u(0, 2);
        enumeration.u(0, 2);
        enumeration.u(0x74, 4);
        enumeration.u(0, 4);
        enumeration.pascal("UnsignedLooking");
        record(types.data, 0x1007, enumeration); // 1001: signed enum, irrespective of its name.
        Bytes bitfield;
        bitfield.u(0x75, 4);
        bitfield.u(3, 1);
        bitfield.u(5, 1);
        record(types.data, 0x1205, bitfield); // 1002
        Bytes pointer;
        pointer.u(0x74, 4);
        pointer.u(0x0a | (3 << 5), 4);
        record(types.data, 0x1002, pointer); // 1003: member-function pointer, unsupported representation.
        Bytes data;
        data.resize(32);
        return diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(index), types}, data_symbols()));
    };
    using K = diff::DebugValueKind;
    for (const auto& [index, expected] : std::vector<std::pair<std::uint32_t, K>>{{0x10, K::SignedInteger},
                                                                                  {0x20, K::UnsignedInteger},
                                                                                  {0x30, K::Boolean},
                                                                                  {0x70, K::Character8},
                                                                                  {0x71, K::Character16},
                                                                                  {0x40, K::Float32},
                                                                                  {0x41, K::Float64},
                                                                                  {0x42, K::Float80},
                                                                                  {0x474, K::Pointer32},
                                                                                  {0x874, K::Unknown},
                                                                                  {0x1000, K::SignedInteger},
                                                                                  {0x1001, K::SignedInteger},
                                                                                  {0x1003, K::Unknown}}) {
        const auto captured = object(index);
        require(captured.debug_types().data.at(0).value_kind == expected,
                "Scalar interpretation was not derived from its CodeView record");
        require(diff::read_rebuilt_symbol(captured, 0).debug_type->value_kind == expected,
                "Rebuilt input lost scalar interpretation metadata");
    }
}

// VC5 /Z7 enum layout: LF_ENUMERATE_ST entries with plain, LF_CHAR, LF_ULONG and
// LF_LONG values, padded to four bytes, under an LF_ENUM naming the list.
void enumerator_names()
{
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    Bytes fields;
    const auto enumerate = [&](std::initializer_list<unsigned> value, std::string_view name) {
        fields.u(0x0403, 2);
        fields.u(3, 2);
        for (const auto byte : value)
            fields.u(byte, 1);
        fields.pascal(std::string(name));
        const auto pad = (4 - fields.size() % 4) % 4;
        for (std::size_t i = 0; i < pad; ++i)
            fields.u(static_cast<unsigned>(0xF0 + pad - i), 1);
    };
    enumerate({0, 0}, "Red");
    enumerate({2, 0}, "Green");
    enumerate({0x00, 0x80, 0xff}, "Neg");
    enumerate({0x04, 0x80, 0x70, 0x11, 0x01, 0x00}, "Big");
    enumerate({0x03, 0x80, 0x60, 0x79, 0xfe, 0xff}, "Huge");
    record(types.data, 0x1203, fields); // 1000
    Bytes enumeration;
    enumeration.u(5, 2);
    enumeration.u(0, 2);
    enumeration.u(0x74, 4);
    enumeration.u(0x1000, 4);
    enumeration.pascal("Color");
    record(types.data, 0x1007, enumeration); // 1001
    Bytes data;
    data.resize(32);
    const auto captured =
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1001), types}, data_symbols()));
    const auto& type = captured.debug_types().data.at(0);
    const diff::DebugEnumerators expected{{0, "Red"}, {2, "Green"}, {-1, "Neg"}, {70000, "Big"}, {-100000, "Huge"}};
    require(type.type_name == "Color" && type.value_kind == diff::DebugValueKind::SignedInteger &&
                type.enumerators == expected,
            "Enumerator names or signed values were not read");
    // A root Color[3] lists its elements with their enumerators; a 300-element
    // array stays one field.
    const auto array_of = [&](unsigned element, unsigned bytes) {
        auto copy = types;
        Bytes array;
        array.u(element, 4);
        array.u(0x75, 4);
        array.u(0x8004, 2);
        array.u(bytes, 4);
        array.pascal("");
        record(copy.data, 0x1003, array); // 1002
        Bytes storage;
        storage.resize(std::max(32u, bytes));
        return diff::parse_coff(coff({{".data", storage, data_flags, {}}, symbols_section(0x1002), copy}, data_symbols()));
    };
    const auto colors = array_of(0x1001, 12);
    const auto& listed = colors.debug_types().data.at(0);
    require(listed.nested_fields.size() == 3 && listed.nested_fields[2].name == "[2]" &&
                listed.nested_fields[2].offset == 8 && listed.nested_fields[2].size == 4u &&
                listed.nested_fields[2].enumerators == expected && listed.nested_layout_complete,
            "Array elements were not listed");
    require(array_of(0x74, 1200).debug_types().data.at(0).nested_fields.empty(), "A 300-element array was expanded");
    require(array_of(0x70, 16).debug_types().data.at(0).nested_fields.empty(), "A character array was expanded");
}

void nested_layout_limits()
{
    const auto make = [](unsigned chain, unsigned width) {
        RawSection types{".debug$T", {}, debug_flags, {}};
        types.data.u(2, 4);
        for (unsigned level = 0; level < chain; ++level) {
            const auto count = level ? 1u : width;
            auto body = aggregate(0, count * 4, "Level" + std::to_string(level));
            body[0] = std::byte(count & 255);
            body[1] = std::byte(count >> 8);
            const auto list = 0x1001 + level * 2;
            for (unsigned n = 0; n < 4; ++n)
                body[4 + n] = std::byte((list >> (n * 8)) & 255);
            record(types.data, 0x1005, body);
            Bytes fields;
            for (unsigned n = 0; n < count; ++n) {
                fields.u(0x1405, 2);
                fields.u(3, 2);
                fields.u(level + 1 < chain ? 0x1002 + level * 2 : 0x74, 4);
                fields.u(n * 4, 2);
                fields.pascal("value" + std::to_string(n));
                const auto pad = (4 - fields.size() % 4) % 4;
                for (std::size_t i = 0; i < pad; ++i)
                    fields.u(static_cast<unsigned>(0xF0 + pad - i), 1);
            }
            record(types.data, 0x1203, fields);
        }
        Bytes data;
        data.resize(std::max(32u, width * 4));
        return diff::parse_coff(
            coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
    };
    const auto within = make(4, 1);
    require(within.debug_types().data.at(0).nested_fields.size() == 3 &&
                within.debug_types().data.at(0).nested_layout_complete,
            "Deep nested path was not captured");
    for (const auto& object : {make(18, 1), make(3, 2049)}) {
        const auto& type = object.debug_types().data.at(0);
        require(type.layout_complete && type.size && type.nested_fields.empty() && !type.nested_layout_complete &&
                    type.nested_layout_diagnostic.find("limit") != std::string::npos,
                "Nested depth/member budget erased known root geometry or returned an unmarked prefix");
    }
}

void unknown_primitive_modes()
{
    Bytes data;
    data.resize(32);
    const auto object =
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x870)}, data_symbols()));
    require(!object.debug_types().data.at(0).size, "Reserved primitive mode inherited a scalar size");
    require(diff::read_rebuilt_symbol(object, 0).extent_source == diff::ExtentSource::Inferred,
            "Reserved primitive mode established an extent");
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    Bytes pointer;
    pointer.u(0x74, 4);
    pointer.u(0x0A | (3 << 5), 4); // ABI-specific member-function pointer.
    record(types.data, 0x1002, pointer);
    const auto member_pointer =
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
    require(!member_pointer.debug_types().data.at(0).size, "Member-function pointer assumed ordinary pointer width");
}

void malformed_type_is_local()
{
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    record(types.data, 0x1001, {}); // 0x1000: LF_MODIFIER without its body
    record(types.data, 0x1005, aggregate(0, 12, "Rec"));
    Bytes array;
    array.u(0x74, 4);
    array.u(0x75, 4);
    array.u(8, 2);
    array.pascal("");
    record(types.data, 0x1003, array); // 0x1002: int[2]
    Bytes data;
    data.resize(32);
    const auto object =
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
    const auto& found = object.debug_types();
    require(found.source == diff::DebugTypeSource::ObjectLocal, "One malformed type discarded the object's types");
    const auto& bad = found.data.at(index_of(object, "_record"));
    require(!bad.size && !bad.layout_complete && !bad.layout_diagnostic.empty(),
            "A malformed type was sized or lost its diagnostic");
    require(found.data.at(index_of(object, "_tail")).size == 8u && found.data.at(index_of(object, "_value")).size == 4u,
            "A malformed type affected unrelated declarations");
    require(diff::read_rebuilt_symbol(object, index_of(object, "_record")).extent_source == diff::ExtentSource::Inferred,
            "A malformed type sized its symbol");
}
void shared_pdb_charge()
{
    // The definition index over a shared PDB is scratch: the retained charge is
    // the same whether the PDB holds one record or hundreds.
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    Bytes server;
    server.u(0x6ad81982, 4);
    server.u(0, 4);
    server.pascal("c:\\build\\vc60.pdb");
    record(types.data, 0x0016, server);
    Bytes data;
    data.resize(32);
    const auto object =
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
    const auto small = diff::read_type_server_debug_types(object, diff::parse_pdb_types(type_pdb(0x6ad81982, 0)));
    const auto large =
        diff::read_type_server_debug_types(object, diff::parse_pdb_types(type_pdb(0x6ad81982, 0, 0x1000, 100)));
    require(small.source == diff::DebugTypeSource::ResolvedTypeServer &&
                large.source == diff::DebugTypeSource::ResolvedTypeServer && large.data.at(0).size == 12,
            "Padded PDB did not resolve");
    require(small.retained_bytes && small.retained_bytes == large.retained_bytes,
            "Shared PDB index was charged as retained object evidence");
}
void malformed()
{
    RawSection types{".debug$T", {}, debug_flags, {}};
    types.data.u(2, 4);
    types.data.u(40, 2); // Claims more bytes than follow.
    types.data.u(0x1005, 2);
    Bytes data;
    data.resize(32);
    const auto object =
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1000), types}, data_symbols()));
    require(object.debug_types().source == diff::DebugTypeSource::Unsupported && object.debug_types().data.empty(),
            "Malformed debug types were used");
    require(diff::read_rebuilt_symbol(object, index_of(object, "_value")).extent_source == diff::ExtentSource::Inferred,
            "Malformed debug types sized a symbol");
    RawSection signature{".debug$T", {}, debug_flags, {}};
    signature.data.u(1, 4);
    require(
        diff::parse_coff(coff({{".data", data, data_flags, {}}, symbols_section(0x1000), signature}, data_symbols()))
                .debug_types()
                .source == diff::DebugTypeSource::Unsupported,
        "An unobserved signature was accepted");
}
} // namespace

int main(int argc, char** argv)
{
#if defined(DIFFZILLA_ENABLE_ALLOCATION_FAILURES) && defined(_DEBUG)
    return 77;
#endif
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 3 && std::strcmp(argv[1], "--emit-pdb-fixture") == 0) {
                emit_pdb_fixture(argv[2]);
                return 0;
            }
            if ((argc == 3 || argc == 4) && std::strcmp(argv[1], "--dump") == 0) {
                const auto object = diff::load_coff(argv[2]);
                const auto types = [&] {
                    if (argc == 3)
                        return object.debug_types();
                    const auto pdb_server = diff::load_pdb_types(argv[3]);
                    std::cout << "PDB\t" << pdb_server.signature() << '\t' << pdb_server.age() << '\t' << pdb_server.sha256()
                              << '\n';
                    const auto enriched = diff::with_type_server(object, pdb_server);
                    std::cout << "INPUT\t" << enriched.comparison_identity() << '\n';
                    return enriched.debug_types();
                }();
                std::cout << diff::debug_type_source_name(types.source) << ' ' << types.type_server << types.diagnostic
                          << '\n';
                for (const auto& [index, type] : types.data) {
                    std::cout << object.symbols()[index].name << ' ' << (type.size ? std::to_string(*type.size) : "-")
                              << ' ' << type.type_name << '\n';
                    for (const auto& f : type.fields)
                        std::cout << "FIELD\t" << object.symbols()[index].name << '\t' << f.offset << '\t'
                                  << (f.size ? std::to_string(*f.size) : "-") << '\t' << f.name << '\n';
                    for (const auto& f : type.nested_fields)
                        std::cout << "NESTED\t" << object.symbols()[index].name << '\t' << f.offset << '\t'
                                  << (f.size ? std::to_string(*f.size) : "-") << '\t' << f.name << '\n';
                }
                return 0;
            }
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"unknown_primitive_modes", unknown_primitive_modes},
        {"member_layouts", member_layouts},
        {"nested_member_layouts", nested_member_layouts},
        {"inheritance_layouts", inheritance_layouts},
        {"scalar_kinds", scalar_kinds},
        {"enumerator_names", enumerator_names},
        {"nested_layout_limits", nested_layout_limits},
        {"object_local", object_local},
        {"typed_data_in_a_code_section_has_no_calls", typed_data_in_a_code_section_has_no_calls},
        {"calls_into_typed_data_stay_inside_its_type", calls_into_typed_data_stay_inside_its_type},
        {"type_server", type_server},
        {"malformed", malformed},
        {"malformed_type_is_local", malformed_type_is_local},
        {"shared_pdb_charge", shared_pdb_charge},
    });
}
