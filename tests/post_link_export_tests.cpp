#include "diff_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/export.hpp"
#include "diff_emission_fixture.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F action, std::string_view code)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError& error) {
        need(std::string_view(error.what()).find(code) != std::string_view::npos, error.what());
        return;
    }
    throw std::runtime_error("Compiler export accepted an invalid byte basis");
}
std::vector<std::byte> word(std::uint32_t value)
{
    std::vector<std::byte> result(4);
    for (unsigned i = 0; i < 4; ++i)
        result[i] = std::byte(value >> (8 * i));
    return result;
}
void patch(Project& p, std::uint32_t rva, std::uint64_t size, std::optional<std::vector<std::byte>> bytes)
{
    testing::add_post_link_fixture(p);
    auto& table = p.extra_tables.back();
    table.path = "evidence/post-link.csv";
    auto& rows = table.rows;
    rows.clear();
    rows.push_back({"stamp", "post-link-patch-v1", p.image.id, "patch-source", "1",
                    "{\"version\":1,\"location\":\"rva\",\"offset\":" + std::to_string(rva) +
                        ",\"size\":" + std::to_string(size) + ",\"preimage_sha256\":" +
                        (bytes ? "\"" + sha256(*bytes) + "\"" : "null") + ",\"note\":\"Synthetic compiler bytes\"}"});
    if (bytes) {
        std::string hex;
        for (auto b : *bytes) {
            const auto value = std::to_integer<unsigned>(b);
            hex += "0123456789abcdef"[value >> 4];
            hex += "0123456789abcdef"[value & 15];
        }
        rows.push_back({"preimage", "post-link-preimage-v1", "stamp", "patch-source", "2",
                        "{\"version\":1,\"offset\":0,\"bytes\":\"" + hex + "\"}"});
    }
}
void publish_case(const Project& p, const PeImage& image, const std::filesystem::path& root, std::string_view name)
{
    const auto project = root / (std::string(name) + "-project");
    save_project_new(p, project);
    const auto summary =
        export_module(load_project_snapshot(project), image, "unit", root / (std::string(name) + "-package"));
    need(summary.exported == 1 && summary.blocked == 0, "Compiler reference/BSS case did not export");
}
void code_and_package(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create fixture parent");
    testing::DiffFixture fixture(root);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    testing::add_post_link_fixture(p);             // Unknown header checksum is outside the module.
    p.required_features["ordinary-data-view"] = 1; // Empty retained flags are not proofs.
    const auto prepared = prepare_module_export(p, "unit", image);
    need(prepared.plan.sections().size() == 1, "Missing prepared code section");
    const auto& bytes = std::get<InitializedData>(prepared.plan.sections().front().storage).bytes;
    need(bytes == std::vector<std::byte>(
                      {std::byte{0xb8}, std::byte{2}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}}),
         "Prepared code did not use its compiler preimage");
    need(image.read(Rva{0x1001}, 4) == word(1), "Export mutated the original PE bytes");
    const auto project_root = root / "compiler-project";
    save_project_new(p, project_root);
    const auto snapshot = load_project_snapshot(project_root);
    const auto destination = root / "package";
    const auto summary = export_module(snapshot, image, "unit", destination);
    need(summary.exported == 1 && summary.blocked == 0, "Compiler package did not export");
    const auto package = diff::load_package(destination);
    need(package.identity().post_link_patches &&
             package.identity().post_link_patch_set_sha256.size() == 64 &&
             package.identity().image_sha256 == image.sha256(),
         "Package lost its byte-basis identities");
    const auto input = package.input(package.select("unit", "entry", true));
    need(input.bytes == bytes &&
             std::any_of(input.annotations.begin(), input.annotations.end(),
                         [](const auto& text) { return text.find("Compiler-preimage package bytes") != text.npos; }),
         "Package reader lost compiler bytes or their annotation");
    {
        auto held = emit_coff(prepared.plan).bytes;
        held.resize(12000);
        std::ofstream output(root / "held.obj", std::ios::binary);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output.write(reinterpret_cast<const char*>(held.data()), static_cast<std::streamsize>(held.size()));
        output.close();
        ExportOptions constrained;
        constrained.staging_bytes = 100000;
        bool model_captured = false;
        NativeTaskControl observed;
        observed.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == "post-link-mapping-owned")
                model_captured = true;
        };
        refuses(
            [&] {
                (void)export_module(snapshot, image, "unit", root / "held-refusal", root / "held.obj", &observed,
                                    constrained);
            },
            "admission");
        need(!model_captured && !std::filesystem::exists(root / "held-refusal"),
             "Held rebuilt input was not admitted before preimage validation/capture");
    }
    ExportOptions small;
    small.staging_bytes = 1024;
    refuses([&] { (void)prepare_module_export(p, "unit", image, nullptr, small); }, "admission");
    auto unknown = fixture.project;
    patch(unknown, 0x1001, 4, {});
    refuses([&] { (void)prepare_module_export(unknown, "unit", image); }, "post-link-code-basis");
    auto edge = fixture.project;
    patch(edge, 0x1000, 6,
          std::vector<std::byte>{std::byte{0xeb}, std::byte{0x7f}, std::byte{0x90}, std::byte{0x90}, std::byte{0x90},
                                 std::byte{0xc3}});
    refuses([&] { (void)prepare_module_export(edge, "unit", image); }, "code-short-edge");
}
void references(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create fixture parent");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    patch(p, 0x1001, 4, word(0x402010));
    p.symbols[1].rva = Rva{0x2010};
    (void)prepare_module_export(p, "unit", image);
    publish_case(p, image, root, "dir");
    p.references[0].observed_target = Rva{0x2010};
    refuses([&] { (void)prepare_module_export(p, "unit", image); }, "observation-mismatch");
    p.references[0].observed_target = Rva{0x2000};
    p.symbols[1].rva = Rva{0x2014};
    refuses([&] { (void)prepare_module_export(p, "unit", image); }, "post-link-reference-intent");
    p.references[0].state = ReferenceState::Rejected;
    const auto numeric = prepare_module_export(p, "unit", image);
    need(numeric.plan.relocations().empty(), "Rejected numeric field was reopened");

    auto raw = std::vector<std::byte>(image.bytes().begin(), image.bytes().end());
    raw[0x200] = std::byte{0xe8};
    testing::put32(raw, 0x201, 0xffb); // Original call to RVA 0x2000.
    const auto relative_image = parse_pe(std::move(raw));
    p = fixture.project;
    p.image.sha256 = relative_image.sha256();
    p.references[0].kind = RelocationKind::Rel32;
    p.symbols[1].rva = Rva{0x2010};
    patch(p, 0x1001, 4, word(0x100b));
    const auto relative = prepare_module_export(p, "unit", relative_image);
    need(relative.plan.relocations().size() == 1 && relative.plan.relocations().front().kind == RelocationKind::Rel32,
         "Compiler REL32 field was lost");

    std::filesystem::create_directory(root / "absolute");
    {
        std::ofstream output(root / "relative.exe", std::ios::binary);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output.write(reinterpret_cast<const char*>(relative_image.bytes().data()),
                     static_cast<std::streamsize>(relative_image.bytes().size()));
    }
    publish_case(p, relative_image, root, "rel");
    auto unpatched = fixture.project;
    testing::add_post_link_fixture(unpatched);
    auto& declarations = testing::patch_evidence(unpatched).rows;
    std::erase_if(declarations, [](const auto& row) { return row[0] != "checksum"; });
    unpatched.symbols[1].rva = Rva{0x2010};
    publish_case(unpatched, image, root, "unpatched");
    testing::DiffFixture absolute_fixture(root / "absolute");
    const auto absolute_image = load_pe(absolute_fixture.image_path);
    p = absolute_fixture.project;
    patch(p, 0x1001, 4, word(0));
    p.required_features["absolute-references"] = 1;
    ProjectSymbol target;
    target.id = "absolute-zero";
    target.name = "__except_list";
    target.binding = SymbolBinding::External;
    target.kind = SymbolKind::Data;
    target.absolute_value = 0;
    p.symbols.push_back(target);
    ProjectReference reference;
    reference.id = "absolute-field";
    reference.contribution_id = "code";
    reference.source = Rva{0x1001};
    reference.kind = RelocationKind::Dir32;
    reference.target_id = target.id;
    reference.state = ReferenceState::Accepted;
    reference.observed_absolute_value = 1;
    p.references.push_back(reference);
    const auto fixed = prepare_module_export(p, "unit", absolute_image);
    need(fixed.plan.relocations().size() == 1, "Absolute-zero compiler field was lost");
    const auto project_root = root / "absolute-project";
    save_project_new(p, project_root);
    const auto destination = root / "absolute-package";
    (void)export_module(load_project_snapshot(project_root), absolute_image, "unit", destination);
    const auto package = diff::load_package(destination);
    need(package.input(package.select("unit", "entry", true)).references.size() == 1,
         "Package reader compared raw absolute observation with compiler intent");
}
void bss_and_proofs(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create fixture parent");
    testing::DiffFixture fixture(root);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    const auto section = std::ranges::find_if(p.sections, [](const auto& s) { return s.start == Rva{0x3000}; });
    need(section != p.sections.end(), "Missing initialized BSS fixture backing");
    p.contributions.push_back({"bss", "unit", section->id, Rva{0x3000}, 4, SectionKind::Bss, 1});
    p.symbols.push_back({"reserved", "_Reserved", {}, "bss", Rva{0x3000}, SymbolBinding::External, SymbolKind::Data});
    auto zero = p;
    patch(zero, 0x3000, 4, word(0));
    const auto prepared = prepare_module_export(zero, "unit", image);
    need(std::any_of(prepared.plan.sections().begin(), prepared.plan.sections().end(),
                     [](const auto& s) {
                         return s.kind == SectionKind::Bss && std::get<UninitializedData>(s.storage).size == 4;
                     }),
         "Known zero compiler bytes were not accepted as BSS reserve");
    publish_case(zero, image, root, "compiler");
    auto raw = std::vector<std::byte>(image.bytes().begin(), image.bytes().end());
    testing::put32(raw, 0x800, 0);
    const auto zero_image = parse_pe(std::move(raw));
    p.image.sha256 = zero_image.sha256();
    auto nonzero = p;
    patch(nonzero, 0x3000, 4, word(1));
    refuses([&] { (void)prepare_module_export(nonzero, "unit", zero_image); }, "nonzero-bss-backing");
    patch(p, 0x3000, 4, {});
    refuses([&] { (void)prepare_module_export(p, "unit", zero_image); }, "post-link-bss-basis");

    std::filesystem::create_directory(root / "folds");
    testing::DiffEmissionFixture folded(root / "folds");
    const auto folded_image = load_pe(folded.physical.image_path);
    const auto reviewed = [&](std::optional<std::vector<std::byte>> bytes) {
        auto project = load_project(folded.root);
        patch(project, 0x1001, 4, std::move(bytes));
        // Compiler-byte proofs use their own dependency domain and replay.
        const auto preview = preview_fold_verification(project, folded_image, "group");
        need(preview.valid, "Fold fixture lost its compiler-byte proof");
        verify_fold(project, folded_image, "group", preview.dependency_digest);
        return project;
    };
    const auto same = reviewed(word(1));
    const auto unchanged = prepare_unit_export(same, "unit-a", folded_image);
    need(unchanged.plan.fold_sources().size() == 1, "Unchanged preimage did not reach real folded export");
    publish_case(same, folded_image, root, "proof");
    const auto changed = reviewed(word(2));
    const auto restored = prepare_unit_export(changed, "unit-a", folded_image);
    need(restored.plan.fold_sources()[0].original_bytes[1] == std::byte{2}, "Compiler fold reused raw bytes");
    publish_case(changed, folded_image, root, "proof-changed");
    auto missing = load_project(folded.root);patch(missing, 0x1001, 4, {});
    const auto unavailable = preview_fold_verification(missing, folded_image, "group");
    need(!unavailable.valid, "Unknown fold body gained a compiler proof");
    missing.fold_groups[0].verification_digest = unavailable.dependency_digest;
    refuses([&] { (void)prepare_unit_export(missing, "unit-a", folded_image); }, "post-link");
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
    try {
        const bool retained = argc == 3 && std::string_view(argv[1]) == "--work-dir";
        need(argc == 1 || retained, "Expected --work-dir NEW_DIRECTORY");
        const auto root = retained ? std::filesystem::path(argv[2])
                                   : std::filesystem::temp_directory_path() /
                                         ("diffzilla-post-link-export-" +
                                          std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(std::filesystem::create_directory(root), "Cannot create export fixture directory");
        struct Cleanup {
            std::filesystem::path path;
            ~Cleanup()
            {
                if (!path.empty()) {
                    std::error_code error;
                    std::filesystem::remove_all(path, error);
                }
            }
        } cleanup{retained ? std::filesystem::path{} : root};
        code_and_package(root / "code");
        references(root / "references");
        bss_and_proofs(root / "bss");
        std::cout << "Compiler-preimage export and package tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"code_and_package", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); code_and_package(root / "code"); }},
        {"references", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); references(root / "references"); }},
        {"bss_and_proofs", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); bss_and_proofs(root / "bss"); }},
    });
}
