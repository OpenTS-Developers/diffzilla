#include "diffzilla/coff.hpp"
#include "diffzilla/diff.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F action, std::string_view expected = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError& e) {
        if (!expected.empty() && std::string_view(e.what()).find(expected) == std::string_view::npos)
            throw std::runtime_error("Expected refusal containing '" + std::string(expected) + "', got: " + e.what());
        return;
    }
    throw std::runtime_error("Expected weak writer refusal");
}
struct Input {
    std::vector<Section> sections;
    std::vector<Symbol> symbols;
    std::vector<Relocation> fields;
    ExportPlan plan() const { return ExportPlan(sections, symbols, fields); }
};
Input fixture(unsigned search, bool function, bool defined)
{
    Input out;
    const auto bytes = function ? std::vector<std::byte>{std::byte{0xe8}, std::byte{1}, std::byte{0},
                                                         std::byte{0},    std::byte{0}, std::byte{0xc3}}
                                : std::vector<std::byte>{std::byte{0xa1}, std::byte{0}, std::byte{0x20},
                                                         std::byte{0x40}, std::byte{0}, std::byte{0xc3}};
    out.sections.push_back({"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{bytes}});
    out.symbols.push_back(
        {"entry", "_entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6});
    const auto kind = function ? SymbolKind::Function : SymbolKind::Data;
    const auto weak_name = function ? "??_EBase@@UAEPAXI@Z" : "_WeakData";
    const auto fallback_name = function ? "??_GBase@@UAEPAXI@Z" : "_GlobalData";
    // IDs deliberately put an unknown-address weak primary before its later
    // undefined fallback. Defined fallbacks sort first by their original RVA.
    out.symbols.push_back(
        {"a-weak", weak_name, SymbolBinding::External, kind, WeakUndefinedSymbol{"z-fallback", search}, {}});
    if (defined) {
        if (function) {
            auto& body = std::get<InitializedData>(out.sections[0].storage).bytes;
            body.insert(body.end(),
                        {std::byte{0xb8}, std::byte{0x11}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}});
            out.symbols.push_back(
                {"z-fallback", fallback_name, SymbolBinding::External, kind, DefinedSymbol{"text", 6}, 6});
        } else {
            out.sections.push_back(
                {"data", ".data", Rva{0x2000}, 4, SectionKind::Data,
                 InitializedData{{std::byte{0x88}, std::byte{0x77}, std::byte{0x66}, std::byte{0x55}}}});
            out.symbols.push_back(
                {"z-fallback", fallback_name, SymbolBinding::External, kind, DefinedSymbol{"data", 0}, {}});
        }
    } else
        out.symbols.push_back({"z-fallback", fallback_name, SymbolBinding::External, kind, UndefinedSymbol{}, {}});
    out.fields.push_back({"field", "text", 1, function ? RelocationKind::Rel32 : RelocationKind::Dir32, "a-weak", 0});
    return out;
}
std::uint32_t word(const std::vector<std::byte>& bytes, std::size_t at, unsigned width = 4)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < width; ++n)
        value |= std::to_integer<std::uint32_t>(bytes.at(at + n)) << (8 * n);
    return value;
}
void cases()
{
    for (const auto search : {1u, 2u, 3u})
        for (bool function : {false, true})
            for (bool defined : {false, true}) {
                auto in = fixture(search, function, defined);
                const auto plan = in.plan();
                validate_plan(plan);
                const auto artifact = emit_coff(plan);
                need(artifact.writer_version == weak_coff_writer_version && weak_coff_writer_version == 9,
                     "Weak artifact lost profile 9");
                const auto object = d::parse_coff(artifact.bytes);
                const auto weak =
                    std::ranges::find_if(object.symbols(), [](const auto& s) { return s.weak.has_value(); });
                need(weak != object.symbols().end() && weak->storage_class == 105 &&
                         weak->location == d::Location::Undefined && weak->type == (function ? 0x20 : 0) &&
                         weak->weak->search == search,
                     "Weak primary shape/search changed");
                const auto& fallback = object.symbols()[weak->weak->fallback];
                need(fallback.name == in.symbols[2].name && fallback.storage_class == 2 &&
                         fallback.location == (defined ? d::Location::Defined : d::Location::Undefined),
                     "Weak fallback identity/binding changed");
                const auto primary = std::ranges::find(artifact.symbols, StableId{"a-weak"}, &CoffSymbolRecord::id);
                const auto dependency =
                    std::ranges::find(artifact.symbols, StableId{"z-fallback"}, &CoffSymbolRecord::id);
                need(primary != artifact.symbols.end() && dependency != artifact.symbols.end() &&
                         primary->index == weak->raw_index && dependency->index == fallback.raw_index &&
                         primary->section_index == 0 && primary->offset == 0,
                     "Raw primary joins disagree");
                need(defined ? fallback.raw_index < weak->raw_index : fallback.raw_index == weak->raw_index + 2,
                     "Weak aux did not preserve forward/backward fallback indices");
                const auto table = word(artifact.bytes, 8), record = table + weak->raw_index * 18;
                need(word(artifact.bytes, record + 17, 1) == 1 &&
                         word(artifact.bytes, record + 18) == fallback.raw_index &&
                         word(artifact.bytes, record + 22) == search,
                     "Weak auxiliary bytes changed");
                for (unsigned n = 26; n < 36; ++n)
                    need(artifact.bytes.at(record + n) == std::byte{0}, "Weak auxiliary reserved bytes are nonzero");
                const auto entry = d::find_definition(object, "_entry");
                need(entry.has_value(), "Missing entry definition");
                const auto input = d::read_symbol(object, *entry);
                need(input.size == 6 && input.references.size() == 1 && input.references[0].weak_target &&
                         input.references[0].weak_target->search == search &&
                         input.references[0].weak_target->fallback_name == fallback.name,
                     "Writer/reader lost weak expression");
                need(object.sections()[0].relocations[0].target ==
                             static_cast<std::size_t>(weak - object.symbols().begin()) &&
                         object.sections()[0].relocations[0].addend == 0,
                     "Relocation targeted an aux/fallback slot");
                need(emit_coff(plan).bytes == artifact.bytes, "Weak emission is nondeterministic");
                auto reversed = in;
                std::ranges::reverse(reversed.symbols);
                need(emit_coff(reversed.plan()).bytes == artifact.bytes, "Input row order changed weak output");
                refuses([&] { (void)symbol_rva(plan, "a-weak"); }, "no intrinsic");
                refuses([&] { (void)symbol_target(plan, "a-weak"); }, "no intrinsic");
                refuses([&] { (void)rebind_reference(plan, "field", "a-weak"); },
                        defined ? "no intrinsic" : "unavailable");
                if (defined) {
                    need(intended_target(plan, "field").value == (function ? 0x1006u : 0x2000u),
                         "Original weak projection changed arithmetic");
                    need(intended_target(rebind_reference(plan, "field", "z-fallback"), "field").value ==
                             (function ? 0x1006u : 0x2000u),
                         "Explicit ordinary rebind lost original intent");
                } else
                    refuses([&] { (void)intended_target(plan, "field"); }, "unavailable");
                auto unused = in;
                unused.fields.clear();
                const auto standalone = d::parse_coff(emit_coff(unused.plan()).bytes);
                need(standalone.symbols().size() == object.symbols().size(),
                     "Unreferenced weak declaration lost its fallback dependency");
                refuses([&] { (void)emit_coff(plan, artifact.bytes.size() - 1); }, "byte limit");
            }
    auto normal = fixture(2, true, true);
    normal.fields[0].target_symbol_id = "z-fallback";
    normal.symbols.erase(normal.symbols.begin() + 1);
    need(emit_coff(normal.plan()).writer_version == coff_writer_version && coff_writer_version == 8,
         "Ordinary artifact profile changed");
}
void invalid()
{
    const auto good = fixture(2, true, true);
    for (unsigned n = 0; n < 10; ++n) {
        auto input = good;
        auto& weak = input.symbols[1];
        auto& location = std::get<WeakUndefinedSymbol>(weak.location);
        switch (n) {
        case 0:
            location.search = 0;
            break;
        case 1:
            location.search = 4;
            break;
        case 2:
            location.fallback_symbol_id = "missing";
            break;
        case 3:
            location.fallback_symbol_id = weak.id;
            break;
        case 4:
            weak.binding = SymbolBinding::Local;
            break;
        case 5:
            weak.size = 0;
            break;
        case 6:
            input.symbols[2].binding = SymbolBinding::Local;
            break;
        case 7:
            input.symbols[2].name = weak.name;
            break;
        case 8:
            input.symbols[2].location = UndefinedSymbol{{}, 0u};
            break;
        case 9: {
            auto second = weak;
            second.id = "second-weak";
            input.symbols.push_back(second);
            break;
        }
        }
        refuses([&] { (void)emit_coff(input.plan()); });
    }
    auto chain = good;
    chain.symbols[2].location = WeakUndefinedSymbol{"entry", 2};
    chain.symbols[2].size.reset();
    refuses([&] { (void)emit_coff(chain.plan()); }, "nested");
    auto missing = good;
    missing.symbols.erase(missing.symbols.begin() + 2);
    refuses([&] { (void)emit_coff(missing.plan()); }, "missing weak fallback");
    auto data = fixture(2, false, true);
    data.symbols.push_back(
        {"view", "view", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2001}}, {}});
    CoffDataView view{"evidence", "a-weak", "view", Rva{0x2000}, Rva{0x2001}, 4, 1, 1, std::string(64, 'a')};
    refuses([&] { (void)emit_coff(data.plan(), UINT32_MAX, {&view, 1}); }, "conditional weak");
}
void emit(const fs::path& directory)
{
    need(fs::create_directory(directory), "Fixture directory must be new");
    std::ofstream manifest(directory / "objects.csv", std::ios::binary);
    manifest.exceptions(std::ios::badbit | std::ios::failbit);
    manifest << "case,search,function,defined,writer\n";
    for (unsigned search : {1u, 2u, 3u})
        for (bool function : {false, true})
            for (bool defined : {false, true}) {
                const auto name =
                    std::to_string(search) + (function ? "-function" : "-data") + (defined ? "-defined" : "-external");
                const auto object = emit_coff(fixture(search, function, defined).plan());
                std::ofstream file(directory / (name + ".obj"), std::ios::binary);
                file.exceptions(std::ios::badbit | std::ios::failbit);
                file.write(reinterpret_cast<const char*>(object.bytes.data()),
                           static_cast<std::streamsize>(object.bytes.size()));
                file.close();
                manifest << name << ',' << search << ',' << function << ',' << defined << ',' << object.writer_version
                         << '\n';
            }
    manifest.close();
}
} // namespace
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            need(argc == 3 && std::string_view(argv[1]) == "--emit-fixtures", "Unknown argument");
            emit(fs::absolute(argv[2]));
            argc = 1; // then every case, as before
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"cases", cases},
        {"invalid", invalid},
    });
}
