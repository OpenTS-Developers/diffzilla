#include "diff_archive_fixture.hpp"
#include "diffzilla/diff_archive.hpp"
#include "diffzilla/import_names.hpp"
#include "diffzilla/link_aliases.hpp"
#include "diffzilla/seed.hpp"
#include "omf_library_fixture.hpp"
#include "synthetic_pe.hpp"
#include "../src/diff_project.hpp"
#include "../src/diff_rebuilt_input.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace diff = diffzilla::diff;
using ::diffzilla::test::require;
using testing::OmfLibrary;
using testing::OmfModule;
using Kind = diff::ArchiveMemberKind;

OmfModule function(std::string_view module, std::string_view name)
{
    return OmfModule(module).code("\x33\xc0\xc3", {name}).end();
}
diff::Archive parse(const OmfLibrary& library, diff::ArchiveLimits limits = {}) { return diff::parse_archive(library.bytes, limits); }
template <class F> std::string refusal(F&& f)
{
    try {
        f();
    } catch (const ValidationError& error) {
        return error.what();
    }
    return {};
}
void refused(const OmfLibrary& library, std::string_view expected)
{
    const auto message = refusal([&] { (void)parse(library); });
    require(message.find(expected) != message.npos, "Expected \"" + std::string(expected) + "\", got \"" + message + "\"");
}

void modules_are_members()
{
    for (const std::size_t page : {16, 128, 512, 4096}) {
        OmfLibrary library(page);
        library.add(function("first", "first_")).add(function("C:\\src\\SECOND.C", "_second")).finish();
        const auto archive = parse(library);
        const auto members = archive.members();
        require(archive.omf() && members.size() == 2, "The modules of a library were not all found");
        for (std::size_t n = 0; n < 2; ++n) {
            require(members[n].header_offset == library.starts[n] && members[n].data_offset == library.starts[n] &&
                        members[n].kind == Kind::CoffObject &&
                        members[n].identity == archive.sha256() + ":" + std::to_string(library.starts[n]),
                    "A module has the wrong place or kind");
            // The filler up to the next page is not part of the module.
            const auto object = archive.object(n);
            require(object.sha256() == members[n].sha256 && object.sections().size() == 1, "A module did not read as an object");
        }
        require(members[0].name == "first" && members[1].name == "C:\\src\\SECOND.C", "A module lost its header name");
        require(archive.select("first") == 0 && archive.select("second.c") == 1 &&
                    archive.select("id:" + members[1].identity) == 1,
                "A module was not found by its name or identity");
        require(archive.catalog("SECOND").members == std::vector<std::size_t>{1}, "The catalog doesn't list a module");
    }
    require(parse(OmfLibrary().finish()).members().empty(), "An empty library is not empty");
}

void one_bad_module_leaves_the_others()
{
    // A 16-bit segment, which the object reader refuses, and a record with a wrong checksum.
    OmfModule narrow("narrow");
    narrow.record(0x96, OmfModule::text("") + OmfModule::text("CODE")).record(0x98, std::string("\x28\x01\x00\x02\x02\x01", 6));
    narrow.record(0x90, std::string("\0\1", 2) + OmfModule::text("_narrow") + std::string("\0\0\0", 3)).end();
    auto damaged = function("damaged", "_damaged");
    damaged.bytes[20] ^= std::byte{1};
    OmfLibrary library;
    library.add(narrow).add(damaged).add(function("good", "_good")).finish();
    const auto archive = parse(library);
    require(archive.members().size() == 3 && archive.object(2).symbols().size() >= 1, "A bad module hides a good one");
    require(refusal([&] { (void)archive.object(0); }).starts_with("module narrow: OMF diff input: this is a 16-bit module"), "A 16-bit module was not refused by name");
    require(refusal([&] { (void)archive.object(1); }).starts_with("module damaged: OMF input: "), "A damaged module was not refused by name");
    const auto found = archive.defining_members("_good");
    require(found.indexed && found.usable && found.members == std::vector<std::size_t>{2} && found.unread == std::vector<std::size_t>{1},
            "A damaged module stops the search for a symbol");
    require(archive.defining_members("_narrow").members == std::vector<std::size_t>{0}, "A 16-bit module defines nothing");
}

void repeated_names_need_a_symbol()
{
    OmfLibrary library;
    library.add(function("same", "_a")).add(function("same", "_b")).add(function("same", "_b")).finish();
    const auto archive = parse(library);
    require(archive.select("same", nullptr, "_a") == 0, "The symbol did not choose between modules of one name");
    require(refusal([&] { (void)archive.select("same"); }).starts_with("OMF library input: ambiguous member name; 3 members match"),
            "A repeated name was not refused");
    require(refusal([&] { (void)archive.select("same", nullptr, "_b"); }).find("2 of them define _b") != std::string::npos,
            "Two modules with the symbol were not refused");
    require(refusal([&] { (void)archive.select("other"); }) == "OMF library input: member name is missing from this archive",
            "A missing name was not refused");
}

void a_symbol_is_found_in_every_form()
{
    const auto text = OmfModule::text;
    OmfLibrary library;
    // Name 3 of the module is a COMDAT. A continuation, a local COMDAT, a local public and an external are not definitions.
    OmfModule comdat("comdat");
    comdat.record(0x96, text("") + text("CODE") + text("W?shared$n()v") + text("W?hidden$n()v"));
    comdat.record(0x99, "\xa9" + OmfModule::number(0, 4) + "\x02\x02\x01");
    comdat.record(0xc3, std::string("\x00\x10\x00", 3) + OmfModule::number(0, 4) + std::string("\0\0\1\3", 4) + "\xc3");
    comdat.record(0xc3, std::string("\x04\x10\x00", 3) + OmfModule::number(0, 4) + std::string("\0\0\1\4", 4) + "\xc3");
    comdat.record(0xb7, std::string("\0\1", 2) + text("local_") + OmfModule::number(0, 4) + std::string(1, '\0'));
    comdat.record(0x8c, text("outside_") + std::string(1, '\0')).end();
    // Easy OMF-386: 32-bit fields in the 16-bit record types.
    OmfModule easy("easy");
    easy.record(0x88, std::string("\x80\xaa") + "80386").record(0x96, text("") + text("CODE"));
    easy.record(0x98, "\x28" + OmfModule::number(1, 4) + "\x02\x02\x01");
    easy.record(0x90, std::string("\0\1", 2) + text("easy1") + OmfModule::number(0, 4) + std::string(1, '\0') + text("easy2") +
                          OmfModule::number(0, 4) + std::string(1, '\0')).end();
    OmfModule others("others");
    others.record(0xb0, text("near") + std::string("\0\x62\x81\x00\x01", 5) + text("far") + std::string("\0\x61\x02\x04", 4) + text("last") +
                            std::string("\0\x62\x04", 3));
    others.record(0xc6, text("alias_") + text("target_"));
    others.record(0x91, std::string("\0\0\x40\0", 4) + text("fixed_") + OmfModule::number(8, 4) + std::string(1, '\0')).end();
    library.add(comdat).add(easy).add(others).add(OmfModule("_Import@4").import("_Import@4", "a.dll", "Import").end()).finish();
    const auto archive = parse(library);
    const auto in = [&](std::string_view symbol) {
        const auto found = archive.defining_members(symbol);
        require(found.unread.empty(), "A module was not read");
        return found.members;
    };
    using List = std::vector<std::size_t>;
    require(in("W?shared$n()v") == List{0}, "A COMDAT is not a definition");
    for (const auto* symbol : {"W?hidden$n()v", "local_", "outside_", "target_", "CODE", ""})
        require(in(symbol).empty(), std::string("Not a definition: ") + symbol);
    for (const auto* symbol : {"easy1", "easy2"}) require(in(symbol) == List{1}, std::string("Not found: ") + symbol);
    for (const auto* symbol : {"near", "far", "last", "alias_", "fixed_"}) require(in(symbol) == List{2}, std::string("Not found: ") + symbol);
    for (const auto* symbol : {"_Import@4", "__imp__Import@4"}) require(in(symbol) == List{3}, std::string("Not found: ") + symbol);
    require(in("Import").empty(), "The DLL's own name is not a linkage name");
}

void a_dictionary_is_not_trusted()
{
    OmfLibrary library;
    library.add(function("one", "_one")).add(function("two", "_two")).finish();
    const auto plain = parse(library);
    // A full block of entries that lead out of the block and to pages without a module.
    const auto dictionary = library.bytes.size() - 512;
    for (std::size_t n = dictionary; n < library.bytes.size(); ++n) library.bytes[n] = std::byte{0xff};
    const auto lying = parse(library);
    require(lying.members().size() == plain.members().size() && lying.defining_members("_two").members == std::vector<std::size_t>{1},
            "The dictionary changed what the library has");
    library.put(7, 0, 2);
    library.put(3, 0xffffffff, 4);
    require(parse(library).members().size() == 2, "A library without a dictionary was refused");
}

void damaged_libraries_are_refused()
{
    const auto good = [] {
        OmfLibrary library;
        library.add(function("one", "_one")).add(function("two", "_two")).finish();
        return library;
    };
    auto library = good();
    library.put(1, 14, 2);
    refused(library, "OMF library input: invalid page size");
    library.put(1, 5, 2);
    refused(library, "invalid page size");
    library.put(1, 0xfffd, 2);
    refused(library, "invalid page size");
    library.put(1, 0x7ffd, 2);
    refused(library, "truncated library header");
    library = good();
    library.bytes.resize(8);
    refused(library, "truncated library header");
    library = good();
    library.bytes.pop_back();
    refused(library, "the dictionary is not inside the file");
    library = good();
    library.put(3, 0xfffffff0, 4);
    refused(library, "the dictionary is not inside the file");
    // A dictionary inside the modules cuts them off.
    library = good();
    library.put(3, library.starts[1], 4);
    refused(library, "the library has no end record");
    library = good();
    library.put(library.starts[0] + 1, 0xffff, 2);
    refused(library, "module without a name at 0x10 has a damaged record at 0x10");
    library = good();
    library.put(library.starts[1] + 7, 0, 3); // The record after the header.
    refused(library, "module two at");
    // The first module without its end record runs into the second.
    library = OmfLibrary();
    auto open = function("open", "_open");
    open.bytes.resize(open.bytes.size() - 5);
    open.record(0x88, std::string("\0\0", 2) + std::string((16 - (open.bytes.size() + 6) % 16) % 16, 'x'));
    library.add(open).add(function("next", "_next")).finish();
    refused(library, "module open at 0x10 has no end record");
    library = good();
    library.put(library.starts[1], 0x96, 1);
    refused(library, "no module starts at");
    // A smaller page size than the real one leads to filler.
    library = good();
    OmfLibrary wide(512);
    wide.add(function("one", "_one")).add(function("two", "_two")).finish();
    wide.put(1, 13, 2);
    refused(wide, "no module starts at 0x10");
}

void limits_hold()
{
    OmfLibrary library;
    for (int n = 0; n < 20; ++n) library.add(function("m" + std::to_string(n), "_f"));
    library.finish();
    diff::ArchiveLimits limits;
    limits.members = 19;
    require(refusal([&] { (void)parse(library, limits); }) == "OMF library input: member-count limit exceeded", "The member limit doesn't hold");
    limits = {};
    limits.input_bytes = library.bytes.size() - 1;
    require(!refusal([&] { (void)parse(library, limits); }).empty(), "The input limit doesn't hold");
    limits = {};
    limits.retained_bytes = library.bytes.size() + 4096;
    require(refusal([&] { (void)parse(library, limits); }).starts_with("OMF library input: memory limit exceeded"), "The memory limit doesn't hold");
    NativeTaskControl control;
    std::stop_source stop;
    control.stop_token = stop.get_token();
    stop.request_stop();
    bool cancelled = false;
    try {
        (void)diff::parse_archive(library.bytes, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Reading a library can't be cancelled");
}

void large_libraries_take_linear_time()
{
    // 60,000 modules, and one module with 200,000 records. Work that grows with the square takes minutes here.
    const auto start = std::chrono::steady_clock::now();
    OmfLibrary library;
    for (int n = 0; n < 60000; ++n) library.add(OmfModule("m").import("_f" + std::to_string(n), "a.dll", "").end());
    OmfModule large("large");
    for (int n = 0; n < 200000; ++n) large.record(0x96, OmfModule::text("n"));
    library.add(large.end()).finish();
    const auto archive = parse(library);
    require(archive.members().size() == 60001 && archive.defining_members("_f59999").members == std::vector<std::size_t>{59999},
            "A large library was not read");
    require(!refusal([&] { (void)archive.select("m", nullptr, "none"); }).empty(), "A repeated name was accepted");
    require(std::chrono::steady_clock::now() - start < std::chrono::seconds(60), "A large library takes too long");
}

void import_definitions_are_import_records()
{
    OmfLibrary library;
    library.add(OmfModule("_ExitProcess@4").import("_ExitProcess@4", "KERNEL32.DLL", "ExitProcess").end());
    library.add(OmfModule("same_").import("same_", "a.dll", "").end());
    library.add(OmfModule("byNumber").import("_Number@4", "a.dll", std::uint16_t{513}).end());
    // Watcom 11 leaves two stray bytes in the record and adds a linker directive.
    library.add(OmfModule("stray").record(0x88, std::string("\x80\xa0\x01\0", 4) + OmfModule::text("stray") + OmfModule::text("b.dll") +
                                                    std::string("\0\0a", 3)).record(0x88, "\xc0\xfeT").end());
    library.add(OmfModule("two").import("_a", "a.dll", "").import("_b", "a.dll", "").end());
    library.add(OmfModule("mixed").code("\xc3", {"_c"}).import("_d", "a.dll", "").end());
    library.add(OmfModule("cut").record(0x88, std::string("\x80\xa0\x01\0\x05_a", 7)).end());
    library.finish();
    const auto archive = parse(library);
    const auto members = archive.members();
    require(members.size() == 7, "An import library was not read");
    for (std::size_t n = 0; n < 4; ++n)
        require(members[n].kind == Kind::ShortImport && members[n].import && members[n].import->omf && !members[n].import->machine,
                "An import definition is not an import record");
    const auto& named = *members[0].import;
    require(named.symbol == "_ExitProcess@4" && named.dll == "KERNEL32.DLL" && named.import_name == "ExitProcess" && !named.by_ordinal(),
            "A decorated import has the wrong names");
    require(members[1].import->import_name == "same_", "An empty import name is the symbol's");
    require(members[2].import->by_ordinal() && members[2].import->ordinal_or_hint == 513 && members[2].import->import_name.empty(),
            "An import by ordinal has the wrong number");
    require(members[3].import->import_name == "stray" && members[3].import->dll == "b.dll", "Stray bytes changed an import");
    for (std::size_t n = 4; n < 7; ++n) {
        require(members[n].kind == Kind::Unsupported && !members[n].import, "A module that is more than one import was accepted as one");
        require(refusal([&] { (void)archive.object(n); }).starts_with("OMF library input: module " + members[n].name + ": "),
                "An unsupported module was not refused by name");
    }
    require(diff::import_record_text(members[0]) ==
                    "_ExitProcess@4 is an import record for ExitProcess of KERNEL32.DLL. The linker makes its thunk and IAT slot." &&
                diff::import_record_text(members[2]) ==
                    "byNumber is an import record for ordinal 513 of a.dll. The linker makes its thunk and IAT slot.",
            "An import record is described wrongly");
}

void import_names_reads_import_definitions()
{
    const auto image = parse_pe(testing::SyntheticPe{}.build());
    const auto mapping = [&] {
        auto out = create_project(image, "OMF import names", "synthetic.exe");
        seed_imports(out, image);
        return out;
    };
    auto project = mapping();
    OmfLibrary library;
    library.add(OmfModule("_ExitProcess@4").import("_ExitProcess@4", "KERNEL32.dll", "ExitProcess").end());
    // WLINK writes the library's spelling, so an import with another one came from another library.
    library.add(OmfModule("_GetStdHandle@4").import("_GetStdHandle@4", "KERNEL32.DLL", "GetStdHandle").end());
    library.add(OmfModule("other").import("_GetStdHandle@4", "OTHER.DLL", "GetStdHandle").end());
    library.finish();
    const auto summary = rename_imports(project, image, parse(library), "nt.lib");
    std::size_t renamed = 0;
    for (const auto& row : summary.imports)
        if (row.status == ImportNameStatus::Renamed) {
            ++renamed;
            require(row.imported == "ExitProcess" && row.after == "__imp__ExitProcess@4", "An import got the wrong name");
        }
    require(renamed == 1 && summary.unmatched == summary.imports.size() - 1, "A name was taken from another DLL's import");
    // Two spellings of one import are not evidence for either.
    library = OmfLibrary();
    library.add(OmfModule("a").import("_ExitProcess@4", "KERNEL32.dll", "ExitProcess").end());
    library.add(OmfModule("b").import("ExitProcess_", "KERNEL32.dll", "ExitProcess").end()).finish();
    project = mapping();
    require(rename_imports(project, image, parse(library), "nt.lib").ambiguous == 1, "Two names for one import were not ambiguous");
    for (const std::string name : {"\x1b[31mred", " ", "a\x7f", "f\xdc_"}) {
        library = OmfLibrary();
        library.add(OmfModule("a").import(name, "KERNEL32.dll", "ExitProcess").end()).finish();
        project = mapping();
        bool refused = false;
        try {
            (void)rename_imports(project, image, parse(library), "nt.lib");
        } catch (const ValidationError& error) {
            const std::string message = error.what();
            refused = message.find("ExitProcess") != message.npos && std::ranges::all_of(message, [](unsigned char c) { return c >= 32 && c < 127; });
        }
        require(refused, "A name that is no text is recorded");
    }
}

void link_aliases_reads_weak_modules()
{
    const auto image = parse_pe(testing::SyntheticPe{}.build());
    auto project = create_project(image, "OMF aliases", "synthetic.exe");
    // The module declares _open with the default __open and defines nothing.
    OmfModule alias("open");
    alias.record(0x8c, OmfModule::text("_open") + std::string(1, '\0') + OmfModule::text("__open") + std::string(1, '\0'));
    alias.record(0x88, std::string("\x80\xa8\x01\x02")).end();
    OmfLibrary library;
    library.add(function("code", "_code")).add(alias).finish();
    const auto plan = plan_link_aliases(project, image, parse(library), "C:\\lib\\names.lib", nullptr);
    require(plan.members == 1 && plan.rows.size() == 1 && plan.rows[0].alias == "_open" && plan.rows[0].fallback == "__open" &&
                plan.rows[0].module_name == "names/open" && plan.rows[0].status == LinkAliasStatus::Unresolved,
            "The alias of an OMF module was not read");
}

void link_aliases_takes_one_of_two_members_with_one_name()
{
    const auto image = parse_pe(testing::SyntheticPe{}.build());
    auto project = create_project(image, "OMF aliases", "synthetic.exe");
    project.symbols.push_back({"d", "__open", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function});
    derive_format_state(project);
    const auto alias = [](std::string_view name) {
        OmfModule module("open");
        module.record(0x8c, OmfModule::text(name) + std::string(1, '\0') + OmfModule::text("__open") + std::string(1, '\0'));
        module.record(0x88, std::string("\x80\xa8\x01\x02")).end();
        return module;
    };
    OmfLibrary library;
    library.add(alias("_open")).add(alias("_open2")).finish();
    const auto plan = plan_link_aliases(project, image, parse(library), "names.lib", nullptr);
    require(plan.rows.size() == 2 && plan.rows[0].status == LinkAliasStatus::Add && plan.rows[1].status == LinkAliasStatus::Conflict &&
                plan.rows[1].reason.find("another member of the library has the same name") != std::string::npos,
            "Two members with one name are both recorded");
    require(plan.operations.size() == 4, // The source, the module, the library record and the alias.
            "The plan adds two modules with one object path, which can't be saved");
}

void link_aliases_reads_names_of_one_place()
{
    const auto image = parse_pe(testing::SyntheticPe{}.build());
    const auto text = image.read(Rva{0x1000}, 8);
    const std::string here(reinterpret_cast<const char*>(text.data()), text.size());
    const auto plan = [&](std::string_view contents, std::vector<std::pair<std::string, std::uint32_t>> mapped,
                          const std::set<std::string, std::less<>>* referenced = nullptr) {
        auto project = create_project(image, "OMF names", "synthetic.exe");
        for (const auto& [name, at] : mapped)
            project.symbols.push_back({name, name, {}, {}, Rva{at}, SymbolBinding::External, SymbolKind::Function});
        derive_format_state(project);
        OmfLibrary library;
        library.add(OmfModule("nfree").code(contents, {"_nfree_", "free_"}).end()).add(function("one", "_one")).finish();
        return plan_link_aliases(project, image, parse(library), "clib3r.lib", referenced);
    };
    const auto one = [](const LinkAliasPlan& found, LinkAliasStatus status, std::string_view reason, const char* message) {
        require(found.sharing_members == 1 && !found.members && found.rows.size() == 1 && found.rows[0].status == status &&
                    found.rows[0].reason.find(reason) != std::string::npos, message);
        require((status == LinkAliasStatus::Add) == !found.operations.empty(), "Something is recorded for a name without evidence");
    };
    const auto added = plan(here, {{"_nfree_", 0x1000}});
    one(added, LinkAliasStatus::Add, "", "The second name of a place is not an alias");
    require(added.rows[0].alias == "free_" && added.rows[0].fallback == "_nfree_" && added.rows[0].module_name == "clib3r/nfree",
            "The name in the mapping is not the default");
    const auto other = plan(here, {{"free_", 0x1000}});
    require(other.rows.size() == 1 && other.rows[0].alias == "_nfree_" && other.rows[0].fallback == "free_", "The first name is always the default");
    auto changed = here;
    changed[5] = static_cast<char>(changed[5] ^ 1);
    one(plan(changed, {{"_nfree_", 0x1000}}), LinkAliasStatus::Conflict, "other bytes", "A name of another library's code got an alias");
    one(plan(here, {}), LinkAliasStatus::Unresolved, "no external mapping symbol", "A place without a mapped name got an alias");
    one(plan(here, {{"_nfree_", 0x1000}, {"free_", 0x1004}}), LinkAliasStatus::Conflict, "different addresses", "Two mapped addresses are no conflict");
    require(plan(here, {{"_nfree_", 0x1000}, {"free_", 0x1000}}).rows.empty(), "Two names that the mapping already has at one address need an alias");
    const std::set<std::string, std::less<>> referenced{"malloc_"};
    const auto unasked = plan(here, {{"_nfree_", 0x1000}}, &referenced);
    require(unasked.rows.empty() && unasked.unreferenced == 1, "A name that nothing refers to is listed");

    for (const auto& mapped : {std::vector<std::pair<std::string, std::uint32_t>>{{"a_", 0x1000}, {"b_", 0x1004}}, {{"a_", 0x1000}, {"c_", 0x1004}}, {{"b_", 0x1000}, {"c_", 0x1004}}}) {
        auto project = create_project(image, "OMF names", "synthetic.exe");
        for (const auto& [name, at] : mapped)
            project.symbols.push_back({name, name, {}, {}, Rva{at}, SymbolBinding::External, SymbolKind::Function});
        derive_format_state(project);
        OmfLibrary library;
        library.add(OmfModule("three").code(here, {"a_", "b_", "c_"}).end()).finish();
        const auto found = plan_link_aliases(project, image, parse(library), "clib3r.lib", nullptr);
        require(found.rows.size() == 2 && found.operations.empty() &&
                    std::ranges::all_of(found.rows, [](const auto& row) { return row.status == LinkAliasStatus::Conflict; }),
                "A third name is recorded although the mapping has the first two at different addresses");
    }
    const auto of = [&](const PeImage& original, const OmfModule& module, const char* name) {
        auto project = create_project(original, "OMF names", "synthetic.exe");
        project.symbols.push_back({name, name, {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function});
        derive_format_state(project);
        OmfLibrary library;
        library.add(module).finish();
        return plan_link_aliases(project, original, parse(library), "clib3r.lib", nullptr);
    };
    const auto evidence = [&](const OmfModule& module, const char* name) { return of(image, module, name); };
    one(evidence(OmfModule("low").uninitialized(4, {"stricmp_", "_newbss2"}).end(), "stricmp_"), LinkAliasStatus::Unresolved, "no bytes for stricmp_",
        "Data without bytes is evidence for a second name");
    one(evidence(OmfModule("link").pointer({"handler_", "_handler"}).end(), "handler_"), LinkAliasStatus::Unresolved, "that could be compared",
        "Data that is only an address has other bytes");
    one(evidence(OmfModule("ret").code(here.substr(0, 1), {"nothing_", "_nothing"}).end(), "nothing_"), LinkAliasStatus::Unresolved, "too few",
        "One byte is evidence for a second name");
    // Fill and zeros at the end of the code, and data of zeros, are in every program.
    const auto placed = [&](std::string_view contents) {
        auto bytes = testing::SyntheticPe{}.build();
        std::ranges::transform(contents, bytes.begin() + static_cast<std::ptrdiff_t>(*image.file_offset(Rva{0x1000}, 1)), [](char c) { return static_cast<std::byte>(c); });
        return parse_pe(std::move(bytes));
    };
    using namespace std::string_view_literals;
    for (const auto code : {"\xc3\x8d\x40\x00"sv, "\xc3\x90\x90\x90"sv, "\x33\xc0\xc3\x90"sv, "\xc3\x00\x00\x00\x00"sv})
        one(of(placed(code), OmfModule("ret").code(code, {"nothing_", "_nothing"}).end(), "nothing_"), LinkAliasStatus::Unresolved, "too few",
            "Fill after the code is evidence for a second name");
    constexpr auto short_function = "\x33\xc0\x40\xc3\x8d\x40\x00\x90"sv;
    one(of(placed(short_function), OmfModule("one").code(short_function, {"one_", "_one"}).end(), "one_"), LinkAliasStatus::Add, "",
        "Fill after four bytes of code hides them");
    one(of(placed("\0\0\0\0"sv), OmfModule("argc").data("\0\0\0\0"sv, {"__argc", "___argc"}).end(), "__argc"), LinkAliasStatus::Unresolved, "only zeros",
        "Data of zeros is evidence for a second name");
    one(evidence(OmfModule("four").code(here.substr(0, 4), {"four_", "_four"}).end(), "four_"), LinkAliasStatus::Add, "", "Four bytes are too few");

    const auto object = diff::parse_coff(OmfModule("nfree").code(here, {"_nfree_", "free_"}).end().bytes);
    require(!diff::defines_apart_from(object, "free_", "_nfree_") && diff::defines_apart_from(object, "free_", "_other_") &&
                !diff::defines_apart_from(object, "_other_", "free_"), "An object that has both names at one place hides the alias");
}

void files_are_told_apart_by_content()
{
    const auto root = std::filesystem::temp_directory_path() / ("diffzilla-omf-library-" + std::to_string(std::random_device{}()));
    std::filesystem::create_directories(root);
    const auto write = [&](const char* name, std::span<const std::byte> bytes) {
        std::ofstream(root / name, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        return root / name;
    };
    OmfLibrary library;
    library.add(function("one", "_one")).add(OmfModule("_I@0").import("_I@0", "a.dll", "I").end()).finish();
    const auto file = write("library.dat", library.bytes);
    require(std::holds_alternative<diff::Archive>(diff::load_object_or_archive(file)), "An OMF library was read as an object");
    require(std::holds_alternative<diff::Object>(diff::load_object_or_archive(write("one.obj", function("one", "_one").bytes))),
            "An OMF object was read as a library");
    // A PowerPC object starts with F0 01. It is still refused as an object.
    std::vector<std::byte> powerpc(64);
    powerpc[0] = std::byte{0xf0};
    powerpc[1] = std::byte{1};
    require(refusal([&] { (void)diff::load_object_or_archive(write("ppc.obj", powerpc)); }).starts_with("COFF diff input: "),
            "A PowerPC object was read as a library");
    const auto captured = diff::capture_rebuilt_input(file, "one");
    require(captured.archive && captured.member == 0, "A module of a library was not captured");
    bool import = false;
    try {
        (void)diff::capture_rebuilt_input(file, "_I@0");
    } catch (const diff::ImportRecordSelected& selected) {
        import = selected.member == 1;
    }
    require(import, "An import definition was captured as an object");
    std::filesystem::remove_all(root);
}

void arbitrary_changes_never_escape_as_anything_but_a_refusal()
{
    OmfLibrary library;
    library.add(function("one", "_one")).add(OmfModule("_I@0").import("_I@0", "a.dll", "I").end());
    library.add(OmfModule("others").record(0xb0, OmfModule::text("near") + std::string("\0\x61\x02\x04", 4)).end()).finish();
    std::mt19937 random(5);
    const auto used = library.starts.back() + 64;
    for (int round = 0; round < 20000; ++round) {
        auto bytes = library.bytes;
        for (int n = 0; n < 1 + round % 4; ++n) bytes[random() % used] = static_cast<std::byte>(random());
        if (round % 5 == 0) bytes.resize(random() % bytes.size());
        try {
            const auto archive = diff::parse_archive(bytes);
            (void)archive.defining_members("_one");
            for (std::size_t n = 0; n < archive.members().size(); ++n) {
                require(archive.bytes(n).size() == archive.members()[n].size, "A member leaves the library");
                try {
                    (void)archive.object(n);
                } catch (const ValidationError&) {
                }
            }
        } catch (const ValidationError&) {
        }
    }
}

std::string escaped(std::string_view text)
{
    std::string out;
    for (const unsigned char c : text)
        if (c < 32 || c > 126) out += "\\x" + std::string(1, "0123456789abcdef"[c >> 4]) + "0123456789abcdef"[c & 15];
        else out += static_cast<char>(c);
    return out;
}
// Every member as tab-separated text, for a check against another reader: offset, size, kind, name and import or refusal.
int list(int count, char** files)
{
    for (int f = 0; f < count; ++f) {
        const auto archive = diff::load_archive(files[f]);
        std::cout << "library\t" << files[f] << '\t' << archive.members().size() << '\n';
        for (std::size_t n = 0; n < archive.members().size(); ++n) {
            const auto& member = archive.members()[n];
            std::cout << member.header_offset << '\t' << member.size << '\t';
            if (const auto& import = member.import)
                std::cout << "import\t" << escaped(member.name) << '\t' << escaped(import->symbol) << '\t' << escaped(import->dll) << '\t'
                          << (import->by_ordinal() ? "#" + std::to_string(import->ordinal_or_hint) : escaped(import->import_name));
            else {
                const auto why = refusal([&] { (void)archive.object(n); });
                std::cout << (why.empty() ? "object" : "refused") << '\t' << escaped(member.name) << '\t' << escaped(why);
            }
            std::cout << '\n';
        }
    }
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv) && argc > 2 && std::string_view(argv[1]) == "--members") {
        try {
            return list(argc - 2, argv + 2);
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"modules_are_members", modules_are_members},
        {"one_bad_module_leaves_the_others", one_bad_module_leaves_the_others},
        {"repeated_names_need_a_symbol", repeated_names_need_a_symbol},
        {"a_symbol_is_found_in_every_form", a_symbol_is_found_in_every_form},
        {"a_dictionary_is_not_trusted", a_dictionary_is_not_trusted},
        {"damaged_libraries_are_refused", damaged_libraries_are_refused},
        {"limits_hold", limits_hold},
        {"large_libraries_take_linear_time", large_libraries_take_linear_time},
        {"import_definitions_are_import_records", import_definitions_are_import_records},
        {"import_names_reads_import_definitions", import_names_reads_import_definitions},
        {"link_aliases_reads_weak_modules", link_aliases_reads_weak_modules},
        {"link_aliases_takes_one_of_two_members_with_one_name", link_aliases_takes_one_of_two_members_with_one_name},
        {"link_aliases_reads_names_of_one_place", link_aliases_reads_names_of_one_place},
        {"files_are_told_apart_by_content", files_are_told_apart_by_content},
        {"arbitrary_changes_never_escape_as_anything_but_a_refusal", arbitrary_changes_never_escape_as_anything_but_a_refusal},
    });
}
