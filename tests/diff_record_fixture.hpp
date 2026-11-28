#pragma once
#include "diffzilla/coff.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/seed.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <fstream>
namespace diffzilla::testing
{
// Source-generated data and COFF only. Neither image nor object is executed.
struct DiffRecordFixture {
    std::filesystem::path root, image_path, object_path, wide_path, package_path;
    explicit DiffRecordFixture(const std::filesystem::path& directory, std::uint32_t rebuilt_prefix = 0)
    {
        std::filesystem::create_directories(directory);
        root = directory / "project";
        image_path = directory / "original.exe";
        object_path = directory / "rebuilt.obj";
        wide_path = directory / "wide.obj";
        package_path = directory / "package";
        SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto raw = builder.build();
        std::fill(raw.begin() + SyntheticPe::at(0x2100), raw.begin() + SyntheticPe::at(0x2120), std::byte{0});
        raw[SyntheticPe::at(0x2108)] = std::byte{1};
        for (unsigned n = 0; n < 4; ++n)
            raw[SyntheticPe::at(0x210c) + n] = std::byte((0x402180u >> (8 * n)) & 255);
        const auto image = parse_pe(raw);
        auto project = create_project(image, "Synthetic RTTI record scope", "original.exe");
        const auto section =
            std::ranges::find_if(project.sections, [](const auto& value) { return value.start.value == 0x2000; });
        if (section == project.sections.end())
            throw std::runtime_error("Missing synthetic record section");
        project.schema_version = 3;
        project.toolchain = "msvc6";
        project.required_features["toolchain"] = 1;
        project.modules = {{"unit", "Records", "record.obj", "modules/unit.toml"}};
        project.contributions = {{"allocation", "unit", section->id, Rva{0x2100}, 32, SectionKind::ReadOnlyData, 4}};
        project.symbols = {
            {"record", "??_R3Base@@8", {}, "allocation", Rva{0x2100}, SymbolBinding::External, SymbolKind::Data, {}},
            {"array", "??_R2Base@@8", {}, {}, Rva{0x2180}, SymbolBinding::External, SymbolKind::Data, {}}};
        project.references = {
            {"array-field", "allocation", Rva{0x210c}, RelocationKind::Dir32, "array", 0, Rva{0x2180}}};
        save_project_new(project, root);
        const auto write = [](const auto& path, const auto& bytes) {
            std::ofstream out(path, std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        };
        write(image_path, raw);
        const auto object = [&](std::uint32_t size) {
            auto body = image.read(Rva{0x2100}, size);
            if (size > 16)
                std::fill(body.begin() + 16, body.end(), std::byte{0xd7});
            body.insert(body.begin(), rebuilt_prefix, std::byte{0x19});
            auto artifact =
                emit_coff(
                    ExportPlan({{"data", ".rdata", Rva{0x2100}, 4, SectionKind::ReadOnlyData, InitializedData{body}}},
                               {{"record",
                                 "??_R3Base@@8",
                                 SymbolBinding::External,
                                 SymbolKind::Data,
                                 DefinedSymbol{"data", rebuilt_prefix},
                                 {}},
                                {"array",
                                 "??_R2Base@@8",
                                 SymbolBinding::External,
                                 SymbolKind::Data,
                                 UndefinedSymbol{Rva{0x2180}},
                                 {}}},
                               {{"field", "data", 12 + rebuilt_prefix, RelocationKind::Dir32, "array", 0}}))
                    .bytes;
            const auto plain = diff::parse_coff(artifact);
            const auto row =
                std::ranges::find_if(plain.symbols(), [](const auto& symbol) { return symbol.section_symbol; });
            if (row == plain.symbols().end())
                throw std::runtime_error("Missing generated record section symbol");
            std::uint32_t table = 0;
            for (unsigned n = 0; n < 4; ++n)
                table |= std::to_integer<std::uint32_t>(artifact[8 + n]) << (8 * n);
            artifact[20 + 36 + 1] |= std::byte{0x10};
            artifact[table + row->raw_index * 18 + 18 + 14] = std::byte{2};
            return artifact;
        };
        write(object_path, object(16));
        write(wide_path, object(24));
        export_project(load_project_snapshot(root), image, package_path);
    }
};
} // namespace diffzilla::testing
