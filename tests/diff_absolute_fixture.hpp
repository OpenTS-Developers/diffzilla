#pragma once
#include "diff_fixture.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/export.hpp"
namespace diffzilla::testing
{
inline std::vector<std::byte> absolute_object(const std::vector<std::byte>& body, std::uint32_t offset,
                                              std::optional<std::uint32_t> value = {},
                                              std::string name = "__except_list")
{
    auto bytes =
        emit_coff(ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
                             {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function,
                               DefinedSymbol{"code", 0}, static_cast<std::uint32_t>(body.size())},
                              {"absolute", name, SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}}},
                             {{"field", "code", offset, RelocationKind::Dir32, "absolute", 0}}))
            .bytes;
    if (value) {
        // Reader-only ABS fixture. The native writer still emits the undefined external.
        const auto object = diff::parse_coff(bytes);
        const auto field = std::ranges::find(object.symbols(), name, &diff::Symbol::name);
        if (field == object.symbols().end())
            throw std::runtime_error("Missing absolute fixture symbol");
        std::uint32_t table = 0;
        for (unsigned n = 0; n < 4; ++n)
            table |= std::to_integer<std::uint32_t>(bytes.at(8 + n)) << (8 * n);
        const auto at = table + 18 * field->raw_index;
        for (unsigned n = 0; n < 4; ++n)
            bytes.at(at + 8 + n) = std::byte((*value >> (8 * n)) & 255);
        bytes.at(at + 12) = bytes.at(at + 13) = std::byte{0xff};
    }
    return bytes;
}
struct DiffAbsoluteFixture {
    std::filesystem::path root, image_path, object_path, absolute_path, package_path;
    explicit DiffAbsoluteFixture(const std::filesystem::path& directory)
    {
        std::filesystem::create_directories(directory);
        DiffFixture ordinary(directory);
        root = directory / "absolute-project";
        image_path = ordinary.image_path;
        object_path = directory / "absolute.obj";
        absolute_path = directory / "defined-absolute.obj";
        package_path = directory / "absolute-package";
        const std::vector<std::byte> body{std::byte{0x64}, std::byte{0xa1}, std::byte{0},   std::byte{0},
                                          std::byte{0},    std::byte{0},    std::byte{0xc3}};
        const auto original_image = load_pe(image_path);
        const auto image_bytes = original_image.bytes();
        std::vector<std::byte> bytes(image_bytes.begin(), image_bytes.end());
        std::copy(body.begin(), body.end(), bytes.begin() + 0x200);
        const auto write = [](const auto& path, const auto& data) {
            std::ofstream output(path, std::ios::binary);
            output.exceptions(std::ios::badbit | std::ios::failbit);
            output.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        };
        write(image_path, bytes);
        const auto image = parse_pe(bytes);
        auto project = create_project(image, "Synthetic absolute diff", "original.exe");
        const auto section =
            std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; });
        if (section == project.sections.end())
            throw std::runtime_error("Missing absolute fixture section");
        project.schema_version = 3;
        project.toolchain = "msvc6";
        project.required_features["toolchain"] = 1;
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", section->id, Rva{0x1000}, 7, SectionKind::Code, 1}};
        project.symbols = {
            {"entry", "Entry", {}, {"code"}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 7}};
        save_project_new(project, root);
        write(object_path, absolute_object(body, 2));
        write(absolute_path, absolute_object(body, 2, 0));
        export_project(load_project_snapshot(root), image, package_path);
    }
};
} // namespace diffzilla::testing
