#pragma once
#include "create_module_fixture.hpp"
#include "diff_image_mode.hpp"
namespace workspace_figures_testing
{
using namespace diffzilla;
namespace fs = std::filesystem;
namespace d = diffzilla::diff;
struct Fixture
{
    diffzilla::test::TempDir temp;
    create_module_testing::Original original{temp.path()};
    fs::path objects = temp.path() / "objects", root = temp.path() / "mapping";
    PeImage image = parse_pe(original.bytes);
    ProjectReadView model;
    Fixture()
    {
        auto &p = original.project;
        p.symbols.clear();
        p.modules.clear();
        p.contributions.clear();
        const std::vector<std::string> names{"A", "B", "C", "D", "S", "E", "LibraryFn", "LinkerFn"};
        for (std::size_t n = 0; n < names.size(); ++n)
        {
            original.put(0x1000 + static_cast<std::uint32_t>(n) * 16,
                         {0xb8, static_cast<unsigned>(n + 1), 0, 0, 0, 0xc3});
            p.symbols.push_back({names[n],
                                 names[n],
                                 {},
                                 {},
                                 Rva{0x1000 + static_cast<std::uint32_t>(n) * 16},
                                 SymbolBinding::External,
                                 SymbolKind::Function,
                                 6});
        }
        original.put(0x3000, {1, 2, 3, 4});
        original.put(0x3010, {5, 6, 7, 8});
        for (auto [name, rva] :
             {std::pair{"Q", 0x3000u}, {"R", 0x3010u}, {"MissingData", 0x3020u}, {"AdjacentData", 0x3024u}})
            p.symbols.push_back({name, name, {}, {}, Rva{rva}, SymbolBinding::External, SymbolKind::Data, 4});
        const auto text = p.sections.front().id;
        const auto data = std::ranges::find_if(p.sections, [](const auto &s) { return s.start.value == 0x3000; })->id;
        p.modules = {{"first", "First", "first.obj", "modules/first.toml"},
                     {"second", "Second", "second.obj", "modules/second.toml"},
                     {"library", "Library", "library.obj", "modules/library.toml"},
                     {"linker", "Linker", "linker.obj", "modules/linker.toml"}};
        p.modules[2].origin = ModuleOrigin::Library;
        p.modules[3].origin = ModuleOrigin::Linker;
        for (auto [name, owner] : {std::pair{"A", "first"},
                                   {"B", "first"},
                                   {"S", "first"},
                                   {"C", "second"},
                                   {"Q", "first"},
                                   {"R", "second"},
                                   {"LibraryFn", "library"},
                                   {"LinkerFn", "linker"}})
        {
            auto &symbol = *std::ranges::find(p.symbols, std::string(name), &ProjectSymbol::id);
            const auto code = symbol.kind == SymbolKind::Function;
            const auto id = std::string(name) + "-bytes";
            p.contributions.push_back({id, owner, code ? text : data, *symbol.rva, code ? 6u : 4u,
                                       code ? SectionKind::Code : SectionKind::Data, 1});
            symbol.contribution_id = id;
        }
        image = parse_pe(original.bytes);
        p.image.sha256 = image.sha256();
        p.diff_configuration = with_diff_build_paths({}, DiffBuildPaths{{}, "../objects"});
        p.diff_configuration = with_diff_own(p.diff_configuration, "object:third.obj", "Helper", "Added helper");
        fs::create_directories(objects);
        save_project_new(p, root);
        model = load_project_read_view(root);
        write("first.obj", {{"A", 0x1000, false, false}, {"B", 0x1010, false, false}, {"S", 0x1040, true, false}}, "Q",
              0x3000, false);
        write("second.obj", {{"C", 0x1020, false, true}, {"S", 0x1040, true, true}}, "R", 0x3010, true);
        write("third.obj", {{"D", 0x1030, false, false}, {"Helper", 0x1080, false, false}}, "ExtraData", 0x3040, false);
    }
    struct Code
    {
        std::string name;
        std::uint32_t rva;
        bool comdat, changed;
    };
    void write(std::string path, std::vector<Code> code, std::string data_name, std::uint32_t data_rva, bool changed)
    {
        std::vector<Section> sections;
        std::vector<Symbol> symbols;
        for (const auto &c : code)
        {
            auto body = c.name == "Helper" ? std::vector<std::byte>{std::byte{0xc3}} : image.read(Rva{c.rva}, 6);
            if (c.changed)
                body = {std::byte{0xc3}};
            Section section{c.name, ".text$" + c.name, Rva{c.rva}, 1, SectionKind::Code, InitializedData{body}};
            section.comdat = c.comdat;
            sections.push_back(std::move(section));
            symbols.push_back(
                {c.name, c.name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{c.name, 0}, body.size()});
        }
        auto data = image.read(Rva{data_rva}, 4);
        if (changed)
            data[2] = data[3] = std::byte{0};
        sections.push_back({"data", ".data", Rva{data_rva}, 4, SectionKind::Data, InitializedData{data}});
        symbols.push_back(
            {data_name, data_name, SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}});
        testing::PdbDiffFixture::write(objects / path,
                                       emit_coff(ExportPlan(std::move(sections), std::move(symbols), {})).bytes);
    }
    d::ImageModeOptions options()
    {
        d::ImageModeOptions o;
        o.rebuilt_root = objects;
        o.dependency_proofs = true;
        return o;
    }
};

struct RichFixture : Fixture
{
    fs::path image_path = temp.path() / "original.exe";
    RichFixture()
    {
        testing::PdbDiffFixture::write(image_path, original.bytes);
        auto bytes = read_binary(objects / "first.obj");
        const auto object = d::parse_coff(bytes);
        const auto &b = *std::ranges::find(object.symbols(), std::string("B"), &d::Symbol::name);
        bytes[object.sections()[*b.section].raw_offset + b.value + 1] = std::byte{99};
        testing::PdbDiffFixture::write(objects / "first.obj", bytes);
        write("library.obj", {{"LibraryFn", 0x1060, false, false}}, "LibraryData", 0x3000, false);
        write("unused.obj", {{"NeverUsed", 0x1000, false, false}}, "NeverUsedData", 0x3000, false);
        std::vector<std::byte> archive;
        for (char c : std::string_view("!<arch>\n"))
            archive.push_back(std::byte(c));
        for (const auto *member : {"library.obj", "unused.obj"})
            testing::archive_append(archive, std::string(member) + "/", read_binary(objects / member));
        testing::PdbDiffFixture::write(objects / "engine.lib", archive);
        fs::remove(objects / "library.obj");
        fs::remove(objects / "unused.obj");
        write("linker.obj", {{"LinkerFn", 0x1070, false, false}}, "LinkerData", 0x3000, false);
        auto p=original.project;p.schema_version=3;p.required_features["library-modules"]=1;
        p.extra_tables={
            {"sources.csv",{"id","label","sha256","records"},
             {{"library-source","Synthetic library",image.sha256(),"1"}}},
            {"evidence/idrange-00000000-100000000.csv",
             {"id","kind","entity","source","record","detail"},
             {{"library-binding","library-module-v1","library","library-source","1",
               R"({"version":1,"archive":"engine.lib","member":"name:library.obj"})"}}}};
        p.diff_configuration=with_diff_pair(p.diff_configuration,"library","LibraryFn","LibraryFn");
        original.project=p;root=temp.path()/"rich-mapping";
        save_project_new(p,root);model=load_project_read_view(root);
    }
};
} // namespace workspace_figures_testing
