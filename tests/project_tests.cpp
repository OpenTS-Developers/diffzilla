#include "diffzilla/export.hpp"

#include <algorithm>
#include <random>
#include <chrono>
#include <filesystem>
#include <functional>
#include <type_traits>
#include <iostream>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
static_assert(!std::is_invocable_v<decltype(&export_module), const Project&, const PeImage&,
              std::string_view, const std::filesystem::path&, const std::optional<std::filesystem::path>&>);

using ::diffzilla::test::require;
template<class Function> void rejects(Function action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { action(); } catch (const ValidationError&) { return; }
    throw std::runtime_error("Expected validation rejection");
}
Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Synthetic";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x4000};
    p.sections = {{"logical", ".data", {0x1000}, 0x4000}};
    p.modules = {{"m", "main", "main.obj", "modules/m.toml"}, {"n", "neighbor", "neighbor.obj", "modules/n.toml"}};
    p.contributions = {
        {"array-c", "m", "logical", {0x1000}, 0x40, SectionKind::Data, {}, false, {}},
        {"bss-c", "m", "logical", {0x1100}, 16, SectionKind::Bss, 4, false, {}},
        {"code-c", "m", "logical", {0x2000}, 4, SectionKind::Code, 1, false, {}},
        {"next-c", "n", "logical", {0x1040}, 16, SectionKind::Data, 1, false, {}}
    };
    p.symbols = {
        {"array", "_array", {}, "array-c", Rva{0x1000}},
        {"next", "_next", {}, "next-c", Rva{0x1040}},
        {"entry", "_entry", {}, "code-c", Rva{0x2000}},
        {"bss", "_bss", {}, "bss-c", Rva{0x1107}}
    };
    p.references = {{"ref", "code-c", {0x2000}, RelocationKind::Dir32, "next", 0, Rva{0x1040}, ReferenceState::Accepted, {}, {}, 0}};
    return p;
}
PeImage image_for(Project& p, bool nonzero_bss = false, bool unbacked_code = false)
{
    std::vector<std::byte> bytes(0x2200, std::byte{0x44});
    std::fill(bytes.begin(), bytes.begin() + 0x200, std::byte{0});
    const auto put = [&](std::size_t offset, std::uint32_t value, unsigned width = 4) {
        for (unsigned i = 0; i < width; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (i * 8));
    };
    constexpr std::size_t pe = 0x80;
    constexpr std::size_t optional = pe + 24;
    constexpr std::size_t section = optional + 224;
    put(0, 0x5a4d, 2); put(0x3c, pe); put(pe, 0x00004550);
    put(pe + 4, 0x014c, 2); put(pe + 6, 1, 2); put(pe + 20, 224, 2); put(pe + 22, 0x0102, 2);
    put(optional, 0x010b, 2); put(optional + 28, p.image.image_base);
    put(optional + 32, 0x1000); put(optional + 36, 0x200);
    put(optional + 56, p.image.image_size); put(optional + 60, 0x200); put(optional + 92, 16);
    constexpr std::string_view name = ".data";
    for (std::size_t i = 0; i < name.size(); ++i) bytes[section + i] = static_cast<std::byte>(name[i]);
    put(section + 8, 0x2000); put(section + 12, 0x1000);
    put(section + 16, unbacked_code ? 0x1000 : 0x2000); put(section + 20, 0x200);
    put(section + 36, 0xc0000040);
    std::fill(bytes.begin() + 0x300, bytes.begin() + 0x310, std::byte{0});
    if (nonzero_bss) bytes[0x300] = std::byte{1};
    put(0x1200, 0x401040);
    auto image = parse_pe(std::move(bytes));
    p.image.sha256 = image.sha256();
    return image;
}
bool errors(const std::vector<Diagnostic>& values)
{
    return std::ranges::any_of(values, [](const auto& d) { return d.severity == Severity::Error; });
}
void structure_and_names()
{
    auto p = fixture(); validate_structure(p);
    require(resolve_module(p, "m").name == "main", "ID resolution");
    p.modules[1].name = "main";
    rejects([&] { resolve_module(p, "main"); });
    require(resolve_module(p, "n").id == "n", "ID remains unambiguous");
    p.symbols[1].id = p.symbols[0].id;
    rejects([&] { validate_structure(p); });
    p = fixture(); p.references[0].target_id = "missing";
    validate_structure(p);
    require(errors(check_project(p)), "A dangling relocation did not block export");
    p = fixture(); p.modules[0].object_path = "../escape.obj";
    rejects([&] { validate_structure(p); });
    p = fixture(); p.modules[0].object_path = "dir/NuL.obj";
    rejects([&] { validate_structure(p); });
#ifdef _WIN32
    p = fixture(); p.modules[0].object_path = "Тип.obj"; p.modules[1].object_path = "тип.obj";
    rejects([&] { validate_structure(p); });
#endif
    p = fixture(); p.symbols[0].type_id = "missing";
    rejects([&] { validate_structure(p); });
}
void scoped_errors()
{
    auto p = fixture();
    p.contributions.push_back({"bad1", "n", "logical", {0x3000}, 16, SectionKind::Data, 1});
    p.contributions.push_back({"bad2", "n", "logical", {0x3008}, 16, SectionKind::Data, 1});
    validate_structure(p);
    require(errors(check_project(p)), "global overlap was hidden");
    require(!errors(check_project(p, "m")), "unrelated overlap blocked selected module");
    p.contributions.back().rva = {0x1048};
    require(errors(check_project(p, "m")), "referenced external owner overlap was hidden");
    p = fixture(); p.references[0].state = ReferenceState::Unresolved; p.references[0].target_id.clear();
    validate_structure(p);
    require(errors(check_project(p, "m")), "unresolved knowledge must block export");
    p.references[0].state = ReferenceState::Rejected;
    require(!errors(check_project(p, "m")), "rejected reference should not emit");
}
void current_target_rebinding()
{
    auto p = fixture();
    auto changed = rebind_project_reference(p, "ref", "array");
    require(changed.target_id == "array" && changed.addend == 0x40, "array end binding");
    require(p.references[0].target_id == "next", "rebinding mutated snapshot");
    p.references[0] = changed;
    changed = rebind_project_reference(p, "ref", "bss-c");
    require(changed.target_id == "anchor:bss-c" && changed.addend == -0xc0, "negative contribution binding");
    p.references[0] = changed;
    changed = rebind_project_reference(p, "ref", "next");
    require(changed.addend == 0 && changed.observed_target == Rva{0x1040}, "rebind back changed observation");
    p.references[0].target_id = "next"; p.references[0].addend = 6;
    changed = rebind_project_reference(p, "ref", "array");
    require(changed.addend == 0x46, "rebind used observed target instead of current intent");
    p.symbols[1].rva.reset();
    rejects([&] { rebind_project_reference(p, "ref", "array"); });
}
void planning_and_backing()
{
    auto p = fixture(); auto image = image_for(p);
    require(!errors(check_project(p, "m", &image)), "valid image rejected");
    auto prepared = prepare_module_export(p, "m", image);
    require(prepared.diagnostics.size() == 1 && prepared.diagnostics.front().code == "unknown-alignment"
        && prepared.diagnostics.front().entity_id == "array-c", "preparation lost its checked diagnostics");
    auto plan = std::move(prepared.plan);
    require(plan.sections().size() == 3 && plan.symbols().size() == 4, "wrong module selection");
    const auto external = std::ranges::find(plan.symbols(), "next", &Symbol::id);
    require(external != plan.symbols().end() && std::holds_alternative<UndefinedSymbol>(external->location), "external emitted as definition");
    const auto bss = std::ranges::find(plan.sections(), "bss-c", &Section::id);
    require(std::get<UninitializedData>(bss->storage).size == 16, "BSS payload fabricated");
    p.references[0] = rebind_project_reference(p, "ref", "array-c");
    plan = build_export_plan(p, "m", image);
    require(std::ranges::find(plan.symbols(), "anchor:array-c", &Symbol::id) != plan.symbols().end(), "anchor missing");
    p.image.sha256[0] = p.image.sha256[0] == 'b' ? 'a' : 'b';
    require(errors(check_project(p, "m", &image)), "wrong hash accepted");
    rejects([&] { build_export_plan(p, "m", image); });
    image = image_for(p, true);
    require(errors(check_project(p, "m", &image)), "nonzero BSS backing was discarded");
    image = image_for(p); p.references[0].observed_target = Rva{0x1041};
    require(errors(check_project(p, "m", &image)), "wrong stored observation was accepted");
    p.references[0].observed_target = Rva{0x1040};
    image = image_for(p, false, true);
    require(errors(check_project(p, "m", &image)), "unbacked field accepted");
    p = fixture(); p.references[0].source = {0x2001};
    require(errors(check_project(p, "m")), "truncated source field accepted");
}
void export_snapshot_identity()
{
    namespace fs = std::filesystem;
    const auto root = fs::temp_directory_path() / ("diffzilla-export-snapshot-" + std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
    require(fs::create_directory(root), "temporary directory collision");
    struct Cleanup {
        fs::path path;
        ~Cleanup() { std::error_code ignored; fs::remove_all(path, ignored); }
    } cleanup{root};
    auto draft = fixture();
    const auto image = image_for(draft);
    save_project_new(draft, root / "original");
    const auto original = load_project_snapshot(root / "original");
    draft = original.project();
    std::ranges::find(draft.symbols, "array", &ProjectSymbol::id)->name = "_edited_array";
    draft.digest = std::string(64, 'f');
    export_module(original, image, "m", root / "first");
    save_project_new(draft, root / "edited");
    const auto edited = load_project_snapshot(root / "edited");
    require(original.project().digest != edited.project().digest, "saved edit retained old snapshot digest");
    export_module(edited, image, "m", root / "second");
    require(read_binary(root / "first/objects/main.obj") != read_binary(root / "second/objects/main.obj"),
            "saved symbol edit did not change emitted definition");
    for (const auto& [name, digest] : std::vector<std::pair<std::string, std::string>>{
            {"first", original.project().digest}, {"second", edited.project().digest}}) {
        const auto bytes = read_binary(root / name / "export.toml");
        const std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        require(text.find("mapping_digest = \"" + digest + "\"") != std::string::npos,
                "export did not name its own immutable mapping snapshot");
    }
    std::error_code error;
    fs::create_directory_symlink(root / "missing", root / "dangling", error);
    if (!error) {
        rejects([&] { export_module(original, image, "m", root / "dangling"); });
        require(fs::is_symlink(root / "dangling") && !fs::exists(root / "missing"),
                "export replaced or followed a dangling output link");
    } else {
        std::cout << "SKIP: output symlink regression (creation unavailable)\n";
    }
}
} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"structure_and_names", structure_and_names},
        {"scoped_errors", scoped_errors},
        {"current_target_rebinding", current_target_rebinding},
        {"planning_and_backing", planning_and_backing},
        {"export_snapshot_identity", export_snapshot_identity},
    });
}
