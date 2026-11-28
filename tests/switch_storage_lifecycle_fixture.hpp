#pragma once

#include "diffzilla/operations.hpp"
#include "synthetic_pe.hpp"

// Synthetic data only. Shared by operations/service lifecycle tests, not native
// instruction-proof tests or independent export verification.
namespace diffzilla::testing {
inline std::vector<std::byte> lifecycle_switch_bytes()
{
    SyntheticPe shape; shape.imports = false;
    auto bytes = shape.build();
    const unsigned char code[] = {
        0x8b,0x44,0x24,0x04,0x83,0xf8,0x01,0x77,0x13,0xff,0x24,0x85,0x24,0x10,0x40,0x00,
        0xb8,0x0a,0,0,0,0xc3,0xb8,0x14,0,0,0,0xc3,0xb8,0x1e,0,0,0,0xc3,0x90,0x90};
    for (std::size_t i = 0; i < sizeof(code); ++i) bytes.at(0x200 + i) = std::byte{code[i]};
    put32(bytes, 0x224, 0x401010); put32(bytes, 0x228, 0x401016);
    return bytes;
}
inline Project lifecycle_switch_project(const PeImage& image)
{
    Project project; project.id = "project"; project.name = "Synthetic v2 lifecycle";
    project.image = {"image", "synthetic.exe", image.sha256(), image.image_base(), image.image_size()};
    project.sections = {{"text", ".text", Rva{0x1000}, 0x1200}};
    project.modules = {{"module", "Module", "module.obj", "modules/module.toml"}};
    project.contributions = {{"allocation", "module", "text", Rva{0x1000}, 44, SectionKind::Code, 1}};
    project.symbols = {
        {"function", "_switch", {}, "allocation", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 34},
        {"table", "opaque-switch", {}, "allocation", Rva{0x1024}, SymbolBinding::Local, SymbolKind::Data, 8}};
    project.references = {
        {"dispatch", "allocation", Rva{0x100c}, RelocationKind::Dir32, "table", 0, Rva{0x1024}, ReferenceState::Accepted},
        {"entry0", "allocation", Rva{0x1024}, RelocationKind::Dir32, "function", 16, Rva{0x1010}, ReferenceState::Accepted},
        {"entry1", "allocation", Rva{0x1028}, RelocationKind::Dir32, "function", 22, Rva{0x1016}, ReferenceState::Accepted}};
    project.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"},
        {{"proof-source", "Synthetic reviewed native layout", sha256("lifecycle layout"), "1"}}}};
    return project;
}
inline std::string lifecycle_switch_detail(const PeImage& image)
{
    return "{\"version\":2,\"image_sha256\":\"" + image.sha256()
        + "\",\"owner_rva\":\"0x1000\",\"owner_size\":\"34\",\"executable_size\":\"34\",\"storage_end\":\"0x102c\","
          "\"code\":[{\"rva\":\"0x1000\",\"size\":\"34\"}],"
          "\"tables\":[{\"symbol\":\"table\",\"rva\":\"0x1024\",\"size\":\"8\",\"dispatches\":[\"dispatch\"],\"selectors\":[]}],"
          "\"aliases\":[],\"dependency_digest\":\"\"}";
}
// The lifecycle project with its strict v2 proof already adopted.
inline Project lifecycle_proved_switch_project(const PeImage& image)
{
    auto project = lifecycle_switch_project(image);
    project.schema_version = 3;
    project.required_features["function-owned-switch-storage"] = 2;
    auto proof = prepare_function_switch_storage_v2(project, image, "function", lifecycle_switch_detail(image));
    project.extra_tables.push_back({"evidence/idrange-00000000-100000000.csv",
        {"id","kind","entity","source","record","detail"},
        {{"switch-proof","function-owned-switch-storage-v2","function","proof-source","1",std::move(proof)}}});
    return project;
}
// Prepares an adopted proof again after its project changed. A refused
// preparation leaves the row as it was and rethrows.
inline void reprove_switch_storage(Project& project, const PeImage& image, std::string_view evidence = "switch-proof")
{
    for (auto& doc : project.extra_tables)
        for (std::size_t at = 0; at < doc.rows.size(); ++at) {
            if (doc.rows[at].size() != 6 || doc.rows[at][0] != evidence) continue;
            auto saved = std::move(doc.rows[at]);
            doc.rows.erase(doc.rows.begin() + static_cast<std::ptrdiff_t>(at));
            auto detail = saved[5];
            const std::string key = "\"dependency_digest\":\"";
            if (const auto digest = detail.find(key); digest != std::string::npos) {
                const auto end = detail.find('"', digest + key.size());
                detail.erase(digest + key.size(), end - digest - key.size());
            }
            try {
                saved[5] = prepare_function_switch_storage_v2(project, image, saved[2], detail);
            } catch (...) {
                doc.rows.insert(doc.rows.begin() + static_cast<std::ptrdiff_t>(at), std::move(saved));
                throw;
            }
            doc.rows.insert(doc.rows.begin() + static_cast<std::ptrdiff_t>(at), std::move(saved));
            return;
        }
    throw ValidationError("Missing switch proof to prepare again");
}
inline std::vector<Operation> lifecycle_switch_adoption(std::string detail)
{
    return {MetadataOperation{MetadataKind::Evidence, "switch-proof", EditMode::Add,
        {{"kind", "function-owned-switch-storage-v2"}, {"entity", "function"}, {"source", "proof-source"},
         {"record", "1"}, {"detail", std::move(detail)}}}};
}
} // namespace diffzilla::testing
