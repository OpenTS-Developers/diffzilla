#pragma once
#include "diff_fixture.hpp"
#include <fstream>
namespace diffzilla::testing
{
namespace fs = std::filesystem;
struct OwnershipRangeFixture {
    fs::path root, image_path;
    Project project;
    std::shared_ptr<const PeImage> image;
    explicit OwnershipRangeFixture(const fs::path& directory, bool with_one_past = false)
        : root(directory / "mapping"), image_path(directory / "original.exe")
    {
        fs::create_directories(directory);
        testing::SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto bytes = builder.build();
        for (unsigned n = 0; n < 3; ++n) {
            const auto at = 0x200 + 8 * n;
            bytes[at] = std::byte{0xb8};
            testing::put32(bytes, at + 1, 1 + n);
            bytes[at + 5] = std::byte{0xc3};
        }
        testing::put32(bytes, 0x209, 0x401000); // B has an ordinary accepted field to A.
        for (unsigned n = 0; n < 6; ++n)
            testing::put32(bytes, 0x400 + 4 * n, n == 2 ? 0x401000 : n == 3 ? 0x401010 : 0x40100a);
        if (with_one_past)
            testing::put32(bytes, 0x418, 0x401008);
        image = std::make_shared<const PeImage>(parse_pe(bytes));
        project = create_project(*image, "Ownership ranges", "original.exe");
        const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; });
        const auto data = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x2000; });
        if (text == project.sections.end() || data == project.sections.end())
            throw std::runtime_error("Missing sections");
        project.modules = {{"source", "Source", "source.obj", "modules/source.toml"},
                           {"destination", "Destination", "dest.obj", "modules/dest.toml"}};
        project.contributions = {{"group", "source", text->id, Rva{0x1000}, 0x20, SectionKind::Code, 1},
                                 {"pointers", "source", data->id, Rva{0x2000}, 0x20, SectionKind::ReadOnlyData, 4}};
        project.symbols = {{"a", "A", {}, "group", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
                           {"b", "B", {}, "group", Rva{0x1008}, SymbolBinding::External, SymbolKind::Function, 6},
                           {"c", "C", {}, "group", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6},
                           {"label", "BLabel", {}, "group", Rva{0x100d}, SymbolBinding::Local, SymbolKind::Data}};
        project.references = {
            {"to-middle", "pointers", Rva{0x2000}, RelocationKind::Dir32, anchor_id("group"), 10, Rva{0x100a}},
            {"named-forward", "pointers", Rva{0x2004}, RelocationKind::Dir32, "a", 10, Rva{0x100a}},
            {"named-backward", "pointers", Rva{0x2008}, RelocationKind::Dir32, "b", -8, Rva{0x1000}},
            {"to-tail", "pointers", Rva{0x200c}, RelocationKind::Dir32, anchor_id("group"), 16, Rva{0x1010}},
            {"rejected", "pointers", Rva{0x2010}, RelocationKind::Dir32, anchor_id("group"), 10, Rva{0x100a},
             ReferenceState::Rejected},
            {"unresolved", "pointers", Rva{0x2014}, RelocationKind::Dir32, anchor_id("group"), 10, Rva{0x100a},
             ReferenceState::Unresolved},
            {"from-middle", "group", Rva{0x1009}, RelocationKind::Dir32, "a", 0, Rva{0x1000}}};
        if (with_one_past) {
            project.symbols.front().size = 8;
            project.references.push_back(
                {"one-past", "pointers", Rva{0x2018}, RelocationKind::Dir32, "a", 8, Rva{0x1008}});
        }
        save_project_new(project, root);
        std::ofstream out(image_path, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
};
} // namespace diffzilla::testing
