#pragma once
#include "diff_fixture.hpp"
#include "diffzilla/export.hpp"
namespace diffzilla::testing
{
// Names deliberately exercise recognition only; generated PE/COFF is never run.
struct DiffGeneratedFixture {
    std::filesystem::path root, image_path, object_path, package_path;
    std::string linkage;
    explicit DiffGeneratedFixture(const std::filesystem::path& directory, std::string name = "??__Eglobal@@YAXXZ")
        : linkage(std::move(name))
    {
        std::filesystem::create_directories(directory);
        DiffFixture ordinary(directory);
        root = directory / "generated-project";
        image_path = ordinary.image_path;
        object_path = directory / "generated.obj";
        package_path = directory / "generated-package";
        auto project = ordinary.project;
        project.schema_version = 3;
        project.toolchain = "msvc6";
        project.required_features["toolchain"] = 1;
        project.symbols.front().name = linkage;
        save_project_new(project, root);
        const auto image = load_pe(image_path);
        const auto artifact = emit_coff(ExportPlan(
            {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}}},
            {{"entry", linkage, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6}}, {}));
        std::ofstream out(object_path, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(artifact.bytes.data()),
                  static_cast<std::streamsize>(artifact.bytes.size()));
        out.close();
        export_project(load_project_snapshot(root), image, package_path);
    }
};
} // namespace diffzilla::testing
