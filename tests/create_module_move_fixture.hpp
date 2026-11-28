#pragma once
#include "create_module.hpp"
#include "create_module_fixture.hpp"
#include "output_reads.hpp"
#include "revision_editor.hpp"
namespace owner_move_testing
{
using namespace diffzilla;
namespace d = diffzilla::diff;
struct Fixture
{
    diffzilla::test::TempDir temp;
    std::filesystem::path base = temp.path(), objects = base / "objects", root = base / "project";
    create_module_testing::Original original{base};
    PeImage image = parse_pe(original.bytes);
    std::unique_ptr<ProjectEditor> editor;
    Fixture(bool renamed = false, bool data = false, std::filesystem::path destination = {})
    {
        if (!destination.empty())
        {
            base = destination;
            objects = base / "objects";
            root = base / "project";
        }
        auto &p = original.project;
        p.symbols.clear();
        p.contributions.clear();
        p.modules = {{"old", "Old", "old.obj", "modules/old.toml"},
                     {"new", "New", "yours.obj", "modules/new.toml"},
                     {"other-module", "Other module", "other.obj", "modules/other.toml"}};
        const auto start = data ? 0x3000u : 0x1000u;
        const auto size = data ? 4u : 6u;
        const auto section =
            std::ranges::find_if(p.sections, [&](const auto &value) { return value.start.value == start; })->id;
        p.contributions.push_back(
            {"whole", "old", section, Rva{start}, 32, data ? SectionKind::Data : SectionKind::Code, 1});
        p.contributions.push_back(
            {"other", "other-module", section, Rva{start + 64}, size, data ? SectionKind::Data : SectionKind::Code, 1});
        const auto name = renamed ? "Shared" : "Function";
        p.symbols.push_back({"chosen",
                             name,
                             {},
                             "whole",
                             Rva{start},
                             renamed ? SymbolBinding::Local : SymbolBinding::External,
                             data ? SymbolKind::Data : SymbolKind::Function,
                             size});
        p.symbols.push_back({"neighbor",
                             "Neighbor",
                             {},
                             "whole",
                             Rva{start + 16},
                             SymbolBinding::External,
                             data ? SymbolKind::Data : SymbolKind::Function,
                             size});
        p.symbols.push_back({"duplicate",
                             renamed ? name : "Other",
                             {},
                             "other",
                             Rva{start + 64},
                             renamed ? SymbolBinding::Local : SymbolBinding::External,
                             data ? SymbolKind::Data : SymbolKind::Function,
                             size});
        if (!data)
        {
            original.put(start, {0xb8, 1, 0, 0, 0, 0xc3});
            original.put(start + 16, {0xb8, 2, 0, 0, 0, 0xc3});
            original.put(start + 64, {0xb8, 3, 0, 0, 0, 0xc3});
        }
        if (renamed)
            p.diff_configuration = with_diff_pair(p.diff_configuration, "new", "chosen", "Renamed");
        image = parse_pe(original.bytes);
        p.image.sha256 = image.sha256();
        if (!destination.empty()) {
            DiffMask mask;
            mask.id = "reviewed-byte";
            mask.image_sha256 = image.sha256();
            mask.unit = "old";
            mask.symbol = "chosen";
            mask.size = 1;
            mask.note = "Synthetic reviewed byte";
            p.diff_configuration = with_diff_mask(p.diff_configuration, mask);
        }
        p.diff_configuration = with_diff_build_paths(p.diff_configuration, DiffBuildPaths{{}, "../objects"});
        std::filesystem::create_directories(objects);
        create_module_testing::Bytes body;
        for (const auto byte : image.read(Rva{start}, size))
            body.u(std::to_integer<unsigned>(byte), 1);
        testing::PdbDiffFixture::write(
            objects / "yours.obj",
            create_module_testing::coff(
                {{data ? ".data" : ".text",
                  body,
                  data ? create_module_testing::data_flags : create_module_testing::text_flags,
                  {}}},
                {{renamed ? "Renamed" : name, 0, 1, 2, data ? std::uint16_t{0} : std::uint16_t{0x20}}}));
        save_project_new(p, root);
        testing::PdbDiffFixture::write(base / "original.exe", original.bytes);
        editor = std::make_unique<ProjectEditor>(load_project_snapshot(root));
    }
    d::ImageInputSnapshot collect()
    {
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        return d::collect_create_module(ProjectReadView::retain(editor->retain_revision()), image, options).inputs;
    }
    std::string owner(std::string_view symbol)
    {
        const auto &p = editor->draft();
        const auto id = std::ranges::find(p.symbols, symbol, &ProjectSymbol::id)->contribution_id;
        return std::ranges::find(p.contributions, id, &Contribution::id)->module_id;
    }
};
} // namespace owner_move_testing
