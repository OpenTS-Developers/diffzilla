#pragma once

#include "diff_fixture.hpp"
#include "diffzilla/export.hpp"

namespace diffzilla::testing {
struct DiffEmissionFixture {
    DiffFixture physical;
    std::filesystem::path root, package;
    explicit DiffEmissionFixture(const std::filesystem::path& directory, bool with_reference = false)
        : physical(directory, with_reference), root(directory / "emission-project"), package(directory / "emission-package")
    {
        const auto image = load_pe(physical.image_path);
        auto project = physical.project; project.schema_version = 2;
        project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
        project.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"},
            {{"declarations", "Synthetic logical declarations", sha256("Synthetic declarations"), "2"}}},
            {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
                {{"proof-a", "fold-correspondence", "entry", "declarations", "1", "Reviewed declaration A and complete six-byte source"},
                 {"proof-b", "fold-correspondence", "entry", "declarations", "2", "Reviewed declaration B and distinct source role"}}}};
        project.fold_groups = {{"group", "entry", "code", Rva{0x1000}, 6, "proof-a", "declarations:1", {}}};
        project.fold_members = {
            {"member-a", "group", "decl:A", "_A", {}, SymbolBinding::External, 6, NameEvidence::Documented,
                DeclarationStatus::Reviewed, "proof-a", "declarations:1"},
            {"member-b", "group", "decl:B", "_B", {}, SymbolBinding::External, 6, NameEvidence::Documented,
                DeclarationStatus::Reviewed, "proof-b", "declarations:2"}};
        project.comparison_units = {
            {"unit-a", "unit", "A unit", "unit.obj", "src/a.cpp", {}, "declarations:1"},
            {"unit-b", "other", "B unit", "other.obj", "src/b.cpp", {}, "declarations:2"}};
        project.fold_emissions = {
            {"copy-a", "member-a", "unit-a", {}, true, true, "declarations:1"},
            {"copy-a-other", "member-a", "unit-b", {}, true, true, "declarations:1"},
            {"copy-b", "member-b", "unit-b", {}, true, true, "declarations:2"}};
        project.diff_configuration = parse_diff_configuration({{"diff.toml",
            "schema_version=1\nrebuilt_root='../emission-package/objects'\n"
            "[units.unit-a]\nobject_path='unit.obj'\n[units.unit-b]\nobject_path='other.obj'\n"}});
        const auto proof = preview_fold_verification(project, image, "group");
        if (!proof.valid) throw std::runtime_error("Synthetic emission fixture failed its source proof");
        verify_fold(project, image, "group", proof.dependency_digest);
        save_project_new(project, root);
        const auto exported = export_project(load_project_snapshot(root), image, package);
        if (exported.exported != 2 || exported.blocked) throw std::runtime_error("Synthetic emission export was blocked");
    }
};

// Four independent physical bodies exercise per-occurrence call roles, a local
// non-call branch, and a data dependency defined only in the owning unit.
struct DiffRoutingFixture {
    std::filesystem::path root, image_path, package;
    Project project;
    explicit DiffRoutingFixture(const std::filesystem::path& directory)
        : root(directory / "routing-project"), image_path(directory / "routing.exe"), package(directory / "routing-package")
    {
        SyntheticPe builder; builder.imports = false; builder.declare_table = false;
        auto bytes = builder.build();
        for (const auto at : {0x200u, 0x220u}) {
            bytes[at] = std::byte{0xe8}; put32(bytes, at + 1, static_cast<std::uint32_t>(0x1020 - (0x1000 + at - 0x200 + 5)));
            bytes[at + 5] = std::byte{0xc3};
        }
        bytes[0x240] = std::byte{0xe9}; put32(bytes, 0x241, 0); bytes[0x245] = std::byte{0xc3};
        bytes[0x260] = std::byte{0xa1}; put32(bytes, 0x261, 0x402001); bytes[0x265] = std::byte{0xc3};
        bytes[0x280] = std::byte{0xe8}; put32(bytes, 0x281, static_cast<std::uint32_t>(0x1020 - 0x1085)); bytes[0x285] = std::byte{0xc3};
        put32(bytes, 0x400, 0x401021);
        const auto image = parse_pe(bytes);
        project = create_project(image, "Synthetic occurrence routing", "routing.exe"); project.schema_version = 2;
        const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
        const auto data = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x2000; })->id;
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}, {"other", "Other", "other.obj", "modules/other.toml"}};
        project.contributions = {
            {"caller-code", "unit", text, Rva{0x1000}, 6, SectionKind::Code, 1},
            {"target-code", "unit", text, Rva{0x1020}, 6, SectionKind::Code, 1},
            {"branch-code", "unit", text, Rva{0x1040}, 6, SectionKind::Code, 1},
            {"load-code", "unit", text, Rva{0x1060}, 6, SectionKind::Code, 1},
            {"incoming-code", "unit", text, Rva{0x1080}, 6, SectionKind::Code, 1},
            {"data", "unit", data, Rva{0x2000}, 8, SectionKind::ReadOnlyData, 4}};
        project.symbols = {
            {"caller", "_PhysicalCaller", {}, "caller-code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
            {"target", "_PhysicalTarget", {}, "target-code", Rva{0x1020}, SymbolBinding::External, SymbolKind::Function, 6},
            {"branch", "_PhysicalBranch", {}, "branch-code", Rva{0x1040}, SymbolBinding::External, SymbolKind::Function, 6},
            {"load", "_PhysicalLoad", {}, "load-code", Rva{0x1060}, SymbolBinding::External, SymbolKind::Function, 6},
            {"incoming", "_Incoming", {}, "incoming-code", Rva{0x1080}, SymbolBinding::External, SymbolKind::Function, 6},
            {"data-symbol", "_Data", {}, "data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data}};
        project.references = {
            {"call", "caller-code", Rva{0x1001}, RelocationKind::Rel32, "target", 0, Rva{0x1020}},
            {"recursion", "target-code", Rva{0x1021}, RelocationKind::Rel32, "target", 0, Rva{0x1020}},
            {"jump", "branch-code", Rva{0x1041}, RelocationKind::Rel32, "branch", 5, Rva{0x1045}},
            {"load-field", "load-code", Rva{0x1061}, RelocationKind::Dir32, "data-symbol", 1, Rva{0x2001}},
            {"incoming-call", "incoming-code", Rva{0x1081}, RelocationKind::Rel32, "target", 0, Rva{0x1020}},
            {"slot", "data", Rva{0x2000}, RelocationKind::Dir32, "target", 1, Rva{0x1021}}};
        project.extra_tables = {
            {"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "Synthetic roles", sha256("Synthetic roles"), "1"}}},
            {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
                {{"proof", "fold-correspondence", "caller", "source", "1", "Synthetic declarations and measured original bodies"}}}};
        project.comparison_units = {
            {"unit-a", "unit", "A unit", "unit.obj", "src/a.cpp", {}, "source:1"},
            {"unit-b", "other", "B unit", "other.obj", "src/b.cpp", {}, "source:1"}};
        project.fold_groups = {
            {"callers", "caller", "caller-code", Rva{0x1000}, 6, "proof", "source:1", {}},
            {"targets", "target", "target-code", Rva{0x1020}, 6, "proof", "source:1", {}},
            {"branches", "branch", "branch-code", Rva{0x1040}, 6, "proof", "source:1", {}},
            {"loads", "load", "load-code", Rva{0x1060}, 6, "proof", "source:1", {}}};
        for (const auto& group : project.fold_groups) for (const auto* side : {"a", "b"}) {
            const auto member = group.body_symbol_id + "-" + side;
            project.fold_members.push_back({member, group.id, "decl:" + member, "_" + member, {}, SymbolBinding::External, 6,
                NameEvidence::Documented, DeclarationStatus::Reviewed, "proof", "source:1"});
            project.fold_emissions.push_back({member + "-copy", member, std::string("unit-") + side, {}, true, true, "source:1"});
        }
        project.fold_choices = {
            {"caller-a-route", "call", "unit-a", FoldSourceContext::Member, "caller-a", "target-a", "proof", "source:1"},
            {"caller-b-default", "call", "unit-b", FoldSourceContext::Member, "caller-b", "target-a", "proof", "source:1"},
            {"caller-b-override", "call", "unit-b", FoldSourceContext::Emission, "caller-b-copy", "target-b", "proof", "source:1"},
            {"recursive-a", "recursion", "unit-a", FoldSourceContext::Member, "target-a", "target-a", "proof", "source:1"},
            {"recursive-b", "recursion", "unit-b", FoldSourceContext::Member, "target-b", "target-b", "proof", "source:1"},
            {"incoming-route", "incoming-call", "unit-a", FoldSourceContext::Canonical, {}, "target-a", "proof", "source:1"},
            {"slot-route", "slot", "unit-a", FoldSourceContext::Canonical, {}, "target-b", "proof", "source:1"}};
        project.diff_configuration = parse_diff_configuration({{"diff.toml",
            "schema_version=1\nrebuilt_root='../routing-package/objects'\n[criteria]\nrelax_externals=false\n"}});
        reverify(project, image);
        save_project_new(project, root);
        { std::ofstream output(image_path, std::ios::binary); output.exceptions(std::ios::badbit | std::ios::failbit);
          output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
        const auto exported = export_project(load_project_snapshot(root), image, package);
        if (exported.exported != 2 || exported.blocked) throw std::runtime_error("Synthetic routed export was blocked");
    }
    static void reverify(Project& project, const PeImage& image)
    {
        invalidate_fold_verification(project);
        for (const auto& group : project.fold_groups) {
            const auto proof = preview_fold_verification(project, image, group.id);
            if (!proof.valid) throw std::runtime_error("Synthetic routed source proof failed");
            verify_fold(project, image, group.id, proof.dependency_digest);
        }
    }
};
} // namespace diffzilla::testing
