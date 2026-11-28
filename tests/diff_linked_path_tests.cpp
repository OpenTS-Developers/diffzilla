#include "diff_linked_workbench.hpp"
#include "diff_fixture.hpp"
#include "diff_image_mode.hpp"
#include "diffzilla/edit.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace fs = std::filesystem;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
ProjectReadView configure(const fs::path& project, std::string root, std::string image)
{
    ProjectEditor editor(load_project_snapshot(project));
    editor.apply("Linked path defaults", [&](Project& p) {
        p.diff_configuration = with_diff_build_paths(p.diff_configuration, {{}, root, {}, {}, {}});
        p.diff_configuration = with_diff_linked_paths(p.diff_configuration, {image, {}, {}});
    });
    return ProjectReadView::retain(editor.retain_revision());
}
void cases(const fs::path& root)
{
    testing::DiffFixture fixture(root);
    auto model = configure(fixture.root, "../future", "../original.exe");
    const auto selected = d::configured_linked_paths(model);
    need(selected.image == fixture.root / "../future/../original.exe",
         "Pure default lookup collapsed parent components");
    auto resource_paths = selected;
    resource_paths.resource_inputs = fixture.root / "../future/../resources.json";
    const auto resource_stored = d::linked_path_defaults(model, resource_paths);
    need(resource_stored.resource_inputs_path == (fixture.root / "../future/../resources.json").generic_string(),
         "RES manifest default was dropped or rebased incorrectly");
    ProjectEditor defaults_editor(load_project_snapshot(fixture.root));
    defaults_editor.apply("All linked defaults", [&](Project& p) {
        p.diff_configuration = with_diff_build_paths(p.diff_configuration, {{}, "../future", {}, {}, {}});
        p.diff_configuration = with_diff_linked_paths(p.diff_configuration, resource_stored, DiffSettingsFile::ThisMachine);
    });
    const auto resource_model = ProjectReadView::retain(defaults_editor.retain_revision());
    need(d::configured_linked_paths(resource_model).resource_inputs == fixture.root / "../future/../resources.json",
         "Configured RES path lost ordered parent traversal");
    const auto inside_project = configure(fixture.root, "objects", {});
    const auto resource = fixture.root / "resources.json";
    const auto project_defaults = d::linked_path_defaults(inside_project, {{}, {}, {}, resource});
    need(project_defaults.resource_inputs_path == resource.generic_string(),
         "A file inside the project but outside the objects folder must use its absolute local path");
    const auto local_defaults = with_diff_linked_paths(inside_project.diff_configuration(), project_defaults, DiffSettingsFile::ThisMachine);
    need(local_defaults.origin("linked.resource_inputs_path") == DiffSettingsFile::ThisMachine &&
         local_defaults.files() == inside_project.diff_configuration().files(), "Linked path default wrote a machine path to Shared");
    bool refused_shared = false;
    try { (void)with_diff_linked_paths({}, project_defaults); }
    catch (const ValidationError&) { refused_shared = true; }
    need(refused_shared, "Shared linked writer accepted an absolute machine path");
    auto public_paths = selected;
    auto public_model = model;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress&) {
        public_paths = {};
        public_model = {};
    };
    const auto stored = d::linked_path_defaults(public_model, public_paths, &control);
    need(public_paths.image.empty() && !public_model.valid() && stored.image_path == selected.image.generic_string(),
         "Path storage borrowed public inputs");
    need(model.work_stats().legacy_materializations == 0, "Path defaults materialized mapping");
    std::stop_source stop;
    stop.request_stop();
    control = {stop.get_token()};
    bool cancelled = false;
    try {
        (void)d::linked_path_defaults(model, selected, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Path storage ignored cancellation");
    fs::create_directories(root / "elsewhere/deep");
    std::error_code error;
    fs::create_directory_symlink(root / "elsewhere/deep", root / "hop", error);
    if (error) {
        std::cout << "Directory-link path controls unavailable: " << error.message() << '\n';
        return;
    }
    const auto bytes = read_binary(fixture.image_path);
    const auto write = [&](const fs::path& file, const auto& data) {
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    };
    write(root / "elsewhere/choice.exe", bytes);
    auto decoy = bytes;
    decoy.at(0x201) ^= std::byte{1};
    write(root / "choice.exe", decoy);
    model = configure(fixture.root, "", "../hop/../choice.exe");
    const auto paths = d::configured_linked_paths(model);
    need(d::load_linked_image(paths.image).sha256() == sha256(bytes),
         "Default lookup selected lexical decoy through link/parent");
    const auto relative = d::linked_path_defaults(model, paths);
    need(relative.image_path == paths.image.generic_string(), "Stored path erased link/parent traversal");
    need(d::linked_path_defaults(model, {root / "hop/../choice.exe", {}, {}}).image_path == (root / "hop/../choice.exe").generic_string(),
         "Explicit output storage erased link/parent traversal");
    model = configure(fixture.root, "../hop/..", "choice.exe");
    const auto rooted = d::configured_linked_paths(model);
    need(d::load_linked_image(rooted.image).sha256() == sha256(bytes), "Rebuilt root selected lexical decoy");
    need(d::linked_path_defaults(model, {root / "elsewhere/choice.exe", {}, {}}).image_path == "choice.exe",
         "Canonical selection could not retain rebuilt-root relationship");
    const auto object_bytes = read_binary(fixture.object_path);
    write(root / "elsewhere/choice.obj", object_bytes);
    auto other_object = object_bytes;
    const auto parsed = d::parse_coff(object_bytes);
    const auto entry = d::find_definition(parsed, "Entry");
    need(entry.has_value(), "Missing object definition");
    const auto& symbol = parsed.symbols()[*entry];
    need(symbol.section.has_value(), "Missing object section");
    other_object.at(parsed.sections()[*symbol.section].raw_offset + symbol.value + 1) ^= std::byte{1};
    write(root / "choice.obj", other_object);
    const auto image = load_pe(fixture.image_path);
    d::ImageModeOptions options;
    options.rebuilt_object = root / "hop/../choice.obj";
    options.input_unit = "unit";
    options.input_cache_bytes = 4 * 1024 * 1024;
    const auto original = d::image_mode_report(model, image, options);
    need(original.inputs.valid() && original.json.find(sha256(object_bytes)) != std::string::npos,
         "Single-object image mode selected the lexical decoy");
    options.previous_inputs = original.inputs;
    options.reuse_inputs = true;
    options.rebuilt_object = root / "choice.obj";
    const auto recaptured = d::image_mode_report(model, image, options);
    need(!recaptured.inputs_reused && recaptured.json.find(sha256(other_object)) != std::string::npos,
         "Image input context reused a different link/parent selection");
    options.previous_inputs = {};
    options.reuse_inputs = false;
    const auto other = d::image_mode_report(model, image, options);
    need(other.json.find(sha256(other_object)) != std::string::npos,
         "Fresh image mode did not capture the selected decoy");
    options.rebuilt_object.reset();
    options.input_unit.reset();
    options.rebuilt_root = root / "hop/..";
    const auto tree = d::image_mode_report(model, image, options);
    need(tree.inputs.input_count() == 1 && tree.json.find(sha256(object_bytes)) != std::string::npos &&
             tree.json.find(sha256(other_object)) == std::string::npos,
         "Tree image mode traversed the lexical decoy root");
    need(read_binary(root / "elsewhere/choice.exe") == bytes && read_binary(root / "choice.exe") == decoy,
         "Path default checks changed images");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"cases", [] { ::diffzilla::test::TempDir root; cases(root.path()); }},
    });
}
