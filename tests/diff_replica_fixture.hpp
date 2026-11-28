#pragma once
#include "diffzilla/coff.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/seed.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <fstream>
#include "json.hpp"
namespace diffzilla::testing
{
struct DiffReplicaFixture {
    static constexpr std::string_view linkage = "?ONE_RAD@@3MB";
    std::filesystem::path root, image_path, object_path;
    PeImage image;
    Project project;
    static std::vector<std::byte> image_bytes()
    {
        SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto bytes = builder.build();
        bytes[0x200] = std::byte{0xd9};
        bytes[0x201] = std::byte{0x05};
        put32(bytes, 0x202, 0x402120);
        bytes[0x206] = std::byte{0xc3};
        put32(bytes, SyntheticPe::at(0x2100), 0x3fa00000);
        put32(bytes, SyntheticPe::at(0x2120), 0x3fa00000);
        return bytes;
    }
    static Project mapping(const PeImage& image)
    {
        auto p = create_project(image, "Replicated named constants", "original.exe");
        const auto text = std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
        const auto data = std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x2000; })->id;
        p.modules = {{"a", "Home", "a.obj", "modules/a.toml"}, {"b", "Copy", "b.obj", "modules/b.toml"}};
        p.contributions = {{"code", "b", text, Rva{0x1000}, 7, SectionKind::Code, 1},
                           {"data-a", "a", data, Rva{0x2100}, 4, SectionKind::ReadOnlyData, 4},
                           {"data-b", "b", data, Rva{0x2120}, 4, SectionKind::ReadOnlyData, 4}};
        p.types = {{"f32", "float", 4, 4, {}}};
        p.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 7},
                     {"copy-a",
                      std::string(linkage),
                      {},
                      "data-a",
                      Rva{0x2100},
                      SymbolBinding::Local,
                      SymbolKind::Data,
                      4,
                      "f32"},
                     {"copy-b",
                      std::string(linkage),
                      {},
                      "data-b",
                      Rva{0x2120},
                      SymbolBinding::Local,
                      SymbolKind::Data,
                      4,
                      "f32"}};
        p.references = {{"load", "code", Rva{0x1002}, RelocationKind::Dir32, "copy-b", 0, Rva{0x2120}}};
        return p;
    }
    // Records copy-a and copy-b as one replicated group, home a, with no policy adopted yet.
    static void group(Project& p, bool single = true)
    {
        p.schema_version = 3;
        p.required_features["replicated-definitions"] = 1;
        for (auto& symbol : p.symbols)
            if (symbol.id == "copy-a" || symbol.id == "copy-b")
                symbol.name = symbol.id == "copy-a" ? "_PrivateA" : "_PrivateB";
        p.extra_tables = {{"sources.csv",
                           metadata_schema(MetadataKind::Source).header,
                           {{"source", "Synthetic object declarations", sha256("data declarations"), "1"}}},
                          {"evidence/group.csv",
                           metadata_schema(MetadataKind::Evidence).header,
                           {{"group", "replicated-definition-v1", "copy-a", "source", "1",
                             nlohmann::json{{"version", 1},
                                            {"linkage", std::string(linkage)},
                                            {"home", "member-a"},
                                            {"policy", single ? "single" : "per-unit"},
                                            {"verification_digest", ""}}
                                 .dump()},
                            {"member-a", "replicated-copy-v1", "copy-a", "source", "1",
                             R"({"version":1,"group":"group","unit_kind":"module","unit":"a"})"},
                            {"member-b", "replicated-copy-v1", "copy-b", "source", "1",
                             R"({"version":1,"group":"group","unit_kind":"module","unit":"b"})"}}}};
    }
    static void write(const std::filesystem::path& path, const auto& bytes)
    {
        std::ofstream out(path, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    explicit DiffReplicaFixture(const std::filesystem::path& directory, bool grouped = false)
        : root(directory / "project"), image_path(directory / "original.exe"), object_path(directory / "b.obj"),
          image(parse_pe(image_bytes())), project(mapping(image))
    {
        if (grouped)
            group(project);
        std::filesystem::create_directories(directory);
        save_project_new(project, root);
        write(image_path, image.bytes());
        auto code = image.read(Rva{0x1000}, 7);
        write(object_path,
              emit_coff(ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{code}}},
                                   {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function,
                                     DefinedSymbol{"code", 0}, 7},
                                    {"copy",
                                     std::string(linkage),
                                     SymbolBinding::External,
                                     SymbolKind::Data,
                                     UndefinedSymbol{Rva{0x2120}},
                                     {}}},
                                   {{"load", "code", 2, RelocationKind::Dir32, "copy", 0}}))
                  .bytes);
    }
};
} // namespace diffzilla::testing
