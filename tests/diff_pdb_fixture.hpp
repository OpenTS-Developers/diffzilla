#pragma once
#include "codeview_fixture.hpp"
#include "diff_archive_fixture.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/export.hpp"

namespace diffzilla::testing
{
struct PdbDiffFixture {
    std::filesystem::path root, image_path, object_path, pdb_path, newer_path, wrong_path, library_path, package_path;
    std::filesystem::path comdat_path, local_comdat_path;
    std::vector<std::byte> object_bytes;
    static codeview::Bytes pdb(std::uint32_t signature = 0x6ad81982, std::uint32_t age = 2,
                               std::string_view field = "tag")
    {
        using namespace codeview;
        Bytes records, structure, fields;
        structure.u(2, 2);
        structure.u(0, 2);
        structure.u(0x1001, 4);
        structure.u(0, 4);
        structure.u(0, 4);
        structure.u(12, 2);
        structure.pascal("Record");
        while ((structure.size() + 4) % 4)
            structure.u(0xf1, 1);
        record(records, 0x1005, structure);
        const auto member = [&](std::uint32_t type, std::uint16_t offset, std::string_view name) {
            fields.u(0x1405, 2);
            fields.u(0, 2);
            fields.u(type, 4);
            fields.u(offset, 2);
            fields.pascal(name);
            const auto pad = (4 - fields.size() % 4) % 4;
            for (std::size_t n = pad; n; --n)
                fields.u(static_cast<std::uint32_t>(0xf0 + n), 1);
        };
        member(0x70, 0, field);
        member(0x74, 4, "value");
        record(records, 0x1203, fields);
        Bytes bytes;
        bytes.resize(8 * 4096);
        const auto put = [&](std::size_t at, std::uint32_t value, unsigned width = 4) {
            for (unsigned n = 0; n < width; ++n)
                bytes.at(at + n) = std::byte((value >> (8 * n)) & 255);
        };
        constexpr std::string_view magic{"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0", 44};
        for (std::size_t n = 0; n < magic.size(); ++n)
            bytes[n] = std::byte(magic[n]);
        put(44, 4096);
        put(48, 1, 2);
        put(50, 8, 2);
        put(52, 32);
        put(60, 3, 2);
        put(3 * 4096, 3, 2);
        put(3 * 4096 + 4, 0xffffffff);
        put(3 * 4096 + 12, 12);
        put(3 * 4096 + 20, 56 + static_cast<unsigned>(records.size()));
        put(3 * 4096 + 28, 4, 2);
        put(3 * 4096 + 30, 5, 2);
        put(4 * 4096, 19970604);
        put(4 * 4096 + 4, signature);
        put(4 * 4096 + 8, age);
        put(5 * 4096, 19961031);
        put(5 * 4096 + 4, 56);
        put(5 * 4096 + 8, 0x1000);
        put(5 * 4096 + 12, 0x1002);
        put(5 * 4096 + 16, static_cast<unsigned>(records.size()));
        std::copy(records.begin(), records.end(), bytes.begin() + 5 * 4096 + 56);
        return bytes;
    }
    static void write(const std::filesystem::path& path, std::span<const std::byte> bytes)
    {
        std::ofstream out(path, std::ios::binary);
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    explicit PdbDiffFixture(const std::filesystem::path& directory)
    {
        DiffFixture original(directory);
        image_path = original.image_path;
        root = directory / "data-project";
        object_path = directory / "server.obj";
        pdb_path = directory / "selected.pdb";
        newer_path = directory / "newer.pdb";
        wrong_path = directory / "wrong.pdb";
        library_path = directory / "types.lib";
        package_path = directory / "package";
        const auto image = load_pe(image_path);
        auto project = create_project(image, "Synthetic PDB GUI", "original.exe");
        const auto section =
            std::ranges::find_if(project.sections, [](const auto& v) { return v.start.value == 0x3000; });
        if (section == project.sections.end())
            throw std::runtime_error("Missing PDB fixture data section");
        project.modules = {{"unit", "Unit", "server.obj", "modules/unit.toml"}};
        project.contributions = {{"data", "unit", section->id, Rva{0x3080}, 12, SectionKind::Data, 4}};
        project.symbols = {
            {"record", "_record", {}, "data", Rva{0x3080}, SymbolBinding::External, SymbolKind::Data, {}}};
        save_project_new(project, root);
        using namespace codeview;
        RawSection types{".debug$T", {}, 0x42100040, {}};
        types.data.u(2, 4);
        Bytes reference;
        reference.u(0x6ad81982, 4);
        reference.u(1, 4);
        reference.pascal("c:\\missing\\embedded.pdb");
        record(types.data, 0x16, reference);
        RawSection symbols{".debug$S", {}, 0x42100040, {}};
        symbols.data.u(2, 4);
        Bytes declaration;
        declaration.u(0x1000, 4);
        declaration.u(0, 4);
        declaration.u(0, 2);
        declaration.pascal("record");
        const auto at = record(symbols.data, 0x1008, declaration);
        symbols.relocations = {{static_cast<std::uint32_t>(at + 8), 0, 0x0b},
                               {static_cast<std::uint32_t>(at + 12), 0, 0x0a}};
        Bytes data;
        data.assign(32, std::byte{0x5a});
        object_bytes =
            coff({{".data", data, 0xc0300040, {}}, symbols, types}, {{"_record", 0, 1, 2}, {"_tail", 16, 1, 2}});
        write(object_path, object_bytes);
        comdat_path = directory / "comdat.obj";
        write(comdat_path, unique_data_comdat(object_bytes));
        local_comdat_path = directory / "local-comdat.obj";
        auto local_types = types;
        local_types.data.clear();
        local_types.data.u(2, 4);
        const auto server = pdb();
        std::uint32_t record_bytes = 0;
        for (unsigned n = 0; n < 4; ++n)
            record_bytes |= std::to_integer<std::uint32_t>(server.at(5 * 4096 + 16 + n)) << (8 * n);
        local_types.data.insert(local_types.data.end(), server.begin() + 5 * 4096 + 56,
                                server.begin() + 5 * 4096 + 56 + record_bytes);
        write(local_comdat_path, unique_data_comdat(coff({{".data", data, 0xc0300040, {}}, symbols, local_types},
                                                         {{"_record", 0, 1, 2}, {"_tail", 16, 1, 2}})));

        write(pdb_path, pdb());
        write(newer_path, pdb(0x6ad81982, 3, "flag"));
        write(wrong_path, pdb(7));
        std::vector<std::byte> library;
        for (const char c : std::string_view("!<arch>\n"))
            library.push_back(std::byte(c));
        archive_append(library, "unit.obj/", object_bytes);
        write(library_path, library);
        (void)export_project(load_project_snapshot(root), image, package_path);
    }
};
} // namespace diffzilla::testing
