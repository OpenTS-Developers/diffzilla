#include "../src/build_settings.hpp"
#include "../src/input_path.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif

namespace
{
using namespace diffzilla;
namespace fs = std::filesystem;
void require(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
using namespace diffzilla::build;
void simple_command_contract(const std::filesystem::path &root)
{
    const auto proposal = simple_command_proposal("echo built", "", root);
    const auto &process = proposal.specification().process;
    require(process.executable.filename() == "cmd.exe", "Simple build did not use cmd.exe");
    require(process.environment.inherit && process.arguments.empty(),
            "Simple build changed the environment or split arguments");
    require(process.command_line.has_value(), "Simple build needs a verbatim command line");
#ifdef _WIN32
    wchar_t system[32768];
    const auto size = GetSystemDirectoryW(system, 32768);
    require(size > 0 && size < 32768, "Cannot read system directory");
    const auto expected = fs::path(system) / L"cmd.exe";
    require(process.executable == expected, "Simple build searched for cmd.exe outside the system directory");
    require(*process.command_line == L"\"" + expected.native() + L"\" /d /s /c \"echo built\"",
            "Simple build rewrote the command line");
#endif
}
template <class F> void refuses(F function)
{
    try {
        function();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("An invalid value was accepted");
}
void test(const fs::path& root)
{
    fs::create_directories(root / "metadata");
    fs::create_directories(root / "source/tools");
    fs::create_directories(root / "objects");
    fs::create_directories(root / "source/work");
    const auto config = parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nsource_root='../source'\nrebuilt_root='../objects'\n"
                       "[units.u]\nobject_path='real object.obj'\nsource_path='real source.cpp'\n"}});
    // The object's settings come before the mapping's paths.
    const auto unit = build::resolve_build_unit(config, root / "metadata", {"u", "wrong.obj", "wrong.cpp"});
    require(unit.source == root / "source/real source.cpp" && unit.object == root / "objects/real object.obj",
            "Object settings did not decide the object's paths");
    const auto mapped = build::resolve_build_unit(config, root / "metadata", {"other", "dir/other.obj", "dir/other.cpp"});
    require(mapped.source == root / "source/dir/other.cpp" && mapped.object == root / "objects/dir/other.obj",
            "Mapping paths did not resolve from the source and objects folders");
    refuses([&] { (void)build::resolve_build_unit(config, root / "metadata", {"other", "/absolute.obj", {}}); });
    refuses([&] { (void)build::resolve_build_unit(config, "relative", {"u"}); });
    const auto no_objects = build::resolve_build_unit({}, root / "metadata", {"u", "export-name.obj", {}});
    require(!no_objects.object, "An export file name became an object path without an objects folder");
    std::stop_source stop;
    stop.request_stop();
    bool cancelled = false;
    try {
        (void)build::resolve_build_unit(config, root / "metadata", {"u"}, stop.get_token());
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Object path resolution ignored cancellation");
    const build::SharedBuildUnit selected{"u", "wrong.obj", "wrong.cpp"};
    const auto identity = build::unit_command_input_key(config, selected);
    auto prefs = config.preferences();
    prefs.storage = !prefs.storage;
    require(build::unit_command_input_key(with_diff_preferences(config, prefs), selected) == identity,
            "Display preferences changed an object's inputs");
    require(build::unit_command_input_key(config, {"other", "a.obj", "a.cpp"}) != identity,
            "Another object had the same inputs");
    require(detail::ordered_input_path(root / "future/a/../out.obj") == root / "future/out.obj",
            "Missing output parents changed path resolution");
    std::ofstream(root / "regular-file").put('x');
    bool rejected_file_parent = false;
    try {
        (void)detail::ordered_input_path(root / "regular-file/../out.obj");
    } catch (const ValidationError&) {
        rejected_file_parent = true;
    }
    require(rejected_file_parent, "Parent traversal through a regular file was accepted");
    {
        // Within one step a path is resolved once; the next step reads the folders again.
        fs::create_directories(root / "memo-folder");
        const auto through = root / "memo-folder/../memo.obj";
        const auto expected = detail::ordered_input_path(through);
        {
            const detail::InputPathMemo memo;
            require(detail::ordered_input_path(through) == expected, "The first resolution in a step differs");
            fs::remove(root / "memo-folder");
            std::ofstream(root / "memo-folder").put('x');
            require(detail::ordered_input_path(through) == expected, "A step resolved the same path twice");
        }
        bool reread = false;
        try {
            (void)detail::ordered_input_path(through);
        } catch (const ValidationError&) {
            reread = true;
        }
        require(reread, "The next step used a path resolved by the step before");
        const detail::InputPathMemo memo;
        reread = false;
        try {
            (void)detail::ordered_input_path(through);
        } catch (const ValidationError&) {
            reread = true;
        }
        require(reread, "A new step used a path resolved by the step before");
        fs::remove(root / "memo-folder");
    }
    bool path_cancelled = false;
    try {
        (void)detail::ordered_input_path(root / "future/a/out.obj", stop.get_token());
    } catch (const TaskCancelled&) {
        path_cancelled = true;
    }
    require(path_cancelled, "Input path resolution ignored cancellation");
    // Existing directory symlinks must resolve before '..', where supported.
    fs::create_directories(root / "outside/deep");
    std::error_code ec;
    fs::create_directory_symlink(root / "outside/deep", root / "source/link", ec);
    if (!ec)
        require(detail::ordered_input_path(root / "source/link/../compiler") == root / "outside/compiler",
                "Input resolution did not follow a link before parent traversal");
}
} // namespace
int main()
{
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-build-settings-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path p;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(p, ec);
        }
    } cleanup{root};
    try {
        fs::create_directory(root);
        test(fs::canonical(root));
        simple_command_contract(fs::canonical(root));
        for (const auto &value : {std::string("echo \xe2\x80\xae"), std::string("echo \xe2\x80\x8b"),
                                  std::string("echo \xef\xbb\xbf"), std::string("echo\tbad"),
                                  std::string("echo\nno"), std::string("echo\xc2\xa0no")})
        {
            bool refused = false;
            try
            {
                build::validate_simple_command_text(value);
            }
            catch (const std::invalid_argument &error)
            {
                refused = true;
                require(std::string(error.what()).find("position ") != std::string::npos,
                        "Invisible command character had no position");
            }
            require(refused, "Invisible command character accepted");
        }
        build::validate_simple_command_text(std::string(8000, 'x'));
        refuses([&] { build::validate_simple_command_text(std::string(8001, 'x')); });
        fs::create_directory(root / "run");
        for (const auto &run : {std::string("run"), (root / "run").generic_string()})
        {
            const auto proposal = build::simple_command_proposal("echo renamed.obj renamed.cpp & echo % ^ \\",
                                                                 run, fs::canonical(root));
            require(*proposal.specification().process.working_directory == fs::canonical(root / "run"),
                    "Run in resolved against the wrong folder");
            require(proposal.specification().process.command_line->find(L"renamed.obj renamed.cpp") !=
                        std::wstring::npos,
                    "Simple command renamed its inputs");
        }
        std::cout << "build settings passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
