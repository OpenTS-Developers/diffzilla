#pragma once

#include "synthetic_pe.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/seed.hpp"
#include <algorithm>
#include <fstream>

namespace diffzilla::testing {
struct DiffFixture {
    std::filesystem::path root, image_path, object_path;
    Project project;
    explicit DiffFixture(const std::filesystem::path& directory, bool with_reference = false)
        : root(directory / "project"), image_path(directory / "original.exe"), object_path(directory / "rebuilt.obj")
    {
        SyntheticPe builder; builder.imports = false; builder.declare_table = false;
        auto bytes = builder.build();
        const std::vector<std::byte> body = with_reference
            ? std::vector<std::byte>{std::byte{0xa1}, std::byte{0}, std::byte{0x20}, std::byte{0x40}, std::byte{0}, std::byte{0xc3}}
            : std::vector<std::byte>{std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
        std::copy(body.begin(), body.end(), bytes.begin() + 0x200);
        const auto image = parse_pe(bytes);
        project = create_project(image, "Synthetic live diff", "original.exe");
        const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; });
        if (text == project.sections.end()) throw std::runtime_error("Missing fixture text section");
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", text->id, Rva{0x1000}, 6, SectionKind::Code, 1}};
        project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6}};
        if (with_reference) {
            project.symbols.push_back({"external", "_External", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
            project.references.push_back({"field", "code", Rva{0x1001}, RelocationKind::Dir32, "external", 0, Rva{0x2000}});
        }
        save_project_new(project, root);
        const auto write = [](const auto& path, const auto& data) {
            std::ofstream output(path, std::ios::binary); output.exceptions(std::ios::badbit | std::ios::failbit);
            output.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        };
        write(image_path, bytes);
        Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
        std::vector<Symbol> symbols{{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}};
        std::vector<Relocation> references;
        if (with_reference) {
            symbols.push_back({"external", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}});
            references.push_back({"field", "text", 1, RelocationKind::Dir32, "external", 0});
        }
        write(object_path, emit_coff(ExportPlan({section}, std::move(symbols), std::move(references))).bytes);
    }
};
} // namespace diffzilla::testing
