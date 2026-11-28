#pragma once
#include "diffzilla/coff.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/seed.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <fstream>
namespace diffzilla::testing
{
// A mapped 16-byte inferred extent and a real 13-byte independent COMDAT.
// Embedded NULs in the logical bytes are intentional. Generated PE is data only.
struct DiffPaddingFixture {
    std::filesystem::path root, image_path, object_path;
    explicit DiffPaddingFixture(const std::filesystem::path& directory)
        : root(directory / "project"), image_path(directory / "original.exe"), object_path(directory / "rebuilt.obj")
    {
        SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto raw = builder.build();
        std::fill(raw.begin() + SyntheticPe::at(0x2100), raw.begin() + SyntheticPe::at(0x2110), std::byte{0});
        raw[SyntheticPe::at(0x2100)] = std::byte{'a'};
        raw[SyntheticPe::at(0x2102)] = std::byte{'b'};
        const auto image = parse_pe(raw);
        auto project = create_project(image, "Synthetic padding tail", "original.exe");
        const auto section =
            std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x2000; });
        if (section == project.sections.end())
            throw std::runtime_error("Missing generated data section");
        project.modules = {{"unit", "Characters", "chars.obj", "modules/unit.toml"}};
        project.contributions = {{"allocation", "unit", section->id, Rva{0x2100}, 16, SectionKind::ReadOnlyData, 1}};
        project.symbols = {
            {"chars", "_chars", {}, "allocation", Rva{0x2100}, SymbolBinding::External, SymbolKind::Data, {}}};
        save_project_new(project, root);
        const auto write = [](const auto& path, const auto& bytes) {
            std::ofstream out(path, std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        };
        write(image_path, raw);
        Section data{
            "data", ".rdata", Rva{0x2100}, 1, SectionKind::ReadOnlyData, InitializedData{image.read(Rva{0x2100}, 13)}};
        auto artifact = emit_coff(ExportPlan(
            {data}, {{"chars", "_chars", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}}},
            {}));
        // The ordinary writer refuses native COMDAT proof claims. Only this
        // reader fixture adds an ordinary COFF COMDAT flag/selection record.
        const auto plain = diff::parse_coff(artifact.bytes);
        const auto record =
            std::ranges::find_if(plain.symbols(), [](const auto& symbol) { return symbol.section_symbol; });
        if (record == plain.symbols().end())
            throw std::runtime_error("Missing generated section symbol");
        std::uint32_t table = 0;
        for (unsigned n = 0; n < 4; ++n)
            table |= std::uint32_t(std::to_integer<unsigned>(artifact.bytes[8 + n])) << (8 * n);
        artifact.bytes[20 + 36 + 1] |= std::byte{0x10};
        artifact.bytes[table + record->raw_index * 18 + 18 + 14] = std::byte{2};
        write(object_path, artifact.bytes);
    }
};
} // namespace diffzilla::testing
