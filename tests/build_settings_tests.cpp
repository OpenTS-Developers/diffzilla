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
template <class Configuration>
void simple_command_contract(const Configuration &config, const std::filesystem::path &root)
{
    if constexpr (requires { simple_command_proposal(config, root).specification(); })
    {
        const auto proposal = simple_command_proposal(config, root);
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
        require(process.executable == expected,
                "Simple build searched for cmd.exe outside the system directory");
        require(*process.command_line == L"\"" + expected.native() + L"\" /d /s /c \"echo built\"",
                "Simple build rewrote the command line");
#endif
    }
    else
        require(false, "B-15 requires simple_command_proposal");
}
template <class F> void refuses(F function)
{
    try {
        function();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Invalid shared build proposal accepted");
}
void simple_placeholders(const fs::path& root)
{
    const auto config = parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nsource_root='../source'\nrebuilt_root='../objects'\n"
                       "[units.u]\nobject_path='real object.obj'\nsource_path='real source.cpp'\n"}});
    const auto project = root / "metadata";
    const build::SharedBuildUnit unit{"u", "wrong.obj", "wrong.cpp", "First"};
    const auto expand = [&](std::string_view command, const build::SharedBuildUnit* selected) {
        return build::expand_simple_command(command, config, project, selected);
    };
    const auto refused = [&](std::string_view command, const build::SharedBuildUnit* selected,
                             std::string_view expected) {
        try {
            (void)expand(command, selected);
        } catch (const std::invalid_argument& error) {
            require(std::string_view(error.what()).find(expected) != std::string_view::npos,
                    "Command line placeholder refusal does not say why");
            return;
        }
        throw std::runtime_error("Command line placeholder accepted");
    };
    require(expand("echo built", nullptr) == "echo built", "A command without placeholders changed");
    require(expand("echo {{x}}", nullptr) == "echo {x}", "Escaped braces need no object");
    require(expand("ws unit {object_id} {unit} --name {object_name} {unit_name} {{x}}", &unit) ==
                "ws unit u u --name First First {x}",
            "Command line placeholders did not expand like shared ones");
    const auto u8 = [](const fs::path& path) {
        const auto bytes = path.u8string();
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    };
    require(expand("cl \"{source}\" \"/Fo{object}\"", &unit) ==
                "cl \"" + u8((root / "source" / "real source.cpp").lexically_normal()) + "\" \"/Fo" +
                    u8((root / "objects" / "real object.obj").lexically_normal()) + "\"",
            "Command line paths did not resolve from the source and objects folders");
    refused("ws unit {object_id}", nullptr, "No object is open");
    refused("ws unit {object_name}", nullptr, "{object_name}");
    refused("echo {foo}", &unit, "{foo}");
    refused("echo }", &unit, "{{");
    refused("echo {object_id", &unit, "{{");
    for (const char c : std::string_view("\"%!^&|<>()")) {
        auto named = unit;
        named.name = std::string("a") + c + "b";
        refused("echo {object_name}", &named, std::string("'") + c + "'");
    }
    auto controlled = unit;
    controlled.name = "a\x01" "b";
    refused("echo {object_name}", &controlled, "control character");
    const auto no_objects = parse_diff_configuration({{"diff.toml", "schema_version=1\n"}});
    try {
        (void)build::expand_simple_command("echo {object}", no_objects, project, &unit);
        throw std::runtime_error("{object} expanded without an objects folder");
    } catch (const std::invalid_argument&) {
    }
    require(build::placeholder_in("tool --unit {object_id}") == std::optional<std::string>("{object_id}") &&
                build::placeholder_in("tool {source}") == std::optional<std::string>("{source}") &&
                !build::placeholder_in("tool {other} {{x}}"),
            "Placeholder search is wrong");
}
void test(const fs::path& root)
{
    fs::create_directories(root / "metadata");
    fs::create_directories(root / "source/tools");
    fs::create_directories(root / "objects");
    fs::create_directories(root / "source/work");
    auto config = parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nsource_root='../source'\nrebuilt_root='../objects'\n"
                       "[units.u]\nobject_path='real object.obj'\nsource_path='real source.cpp'\n"}});
    config = with_diff_build_command(
        config, "unit",
        {"tools/compiler", {"/c", "{source}", "/Fo{object}", "", "{unit}", "{{unit}}", "a;b&c"}, "work"});
    const auto p =
        build::shared_command_proposal(config, "unit", root / "metadata", {"u", "wrong.obj", "wrong.cpp"}, {false, {}});
    const auto& c = p.specification().process;
    require(c.executable == root / "source/tools/compiler" && *c.working_directory == root / "source/work",
            "Source-relative resolution wrong");
    require(c.arguments.size() == 7 && c.arguments[1] == root / "source/real source.cpp" &&
                c.arguments[2] == fs::path("/Fo" + (root / "objects/real object.obj").string()) &&
                c.arguments[3].empty() && c.arguments[4] == "u" && c.arguments[5] == "{unit}" &&
                c.arguments[6] == "a;b&c",
            "Templates changed argument boundaries or precedence");
    require(!c.environment.inherit && c.environment.variables.empty(), "Local environment overwritten");
    build::LocalCommandApprovals approvals;
    require(!approvals.approved(p, nullptr), "Shared proposal approved on import");
    const auto grant = approvals.approve(p);
    const auto other = build::shared_command_proposal(config, "unit", root / "metadata",
                                                      {"other", "other.obj", "other.cpp"}, {false, {}});
    require(!approvals.approved(other, &grant), "Resolved unit change retained approval");
    // A build script can take the unit's name. Its ID still decides which unit this is.
    const auto named = with_diff_build_command(config, "unit", {"tools/compiler", {"--module={unit_name}"}, "work"});
    const auto by_name = build::shared_command_proposal(named, "unit", root / "metadata", {"u", {}, {}, "code/model"}, {false, {}});
    require(by_name.specification().process.arguments.at(0) == "--module=code/model", "{unit_name} did not expand to the name");
    const DiffBuildCommand aliases{"tools/compiler", {"{object_id}", "{object_name}", "{unit}", "{unit_name}"}, "work"};
    for (const auto file : {DiffSettingsFile::Shared, DiffSettingsFile::ThisMachine}) {
        const auto applied = with_diff_build_command(config, "unit", aliases, file);
        const auto loaded = parse_diff_configuration(applied.files(), applied.local_text());
        require(loaded.build_commands().at("unit") == aliases, "Saving and loading changed the placeholder spellings");
        const auto expansion = build::shared_command_proposal(loaded, "unit", root / "metadata",
                                                               {"u", {}, {}, "code/model"}, {false, {}});
        const auto& arguments = expansion.specification().process.arguments;
        require(arguments.size() == 4 && arguments[0] == "u" && arguments[1] == "code/model" &&
                arguments[2] == arguments[0] && arguments[3] == arguments[1],
                "Old and new placeholders expanded differently");
    }
    require(build::shared_command_input_key(named, "unit", {"u", {}, {}, "code/model"})
                != build::shared_command_input_key(named, "unit", {"u", {}, {}, "code/other"}),
            "A renamed unit kept the review of its old command");
    require(build::shared_command_input_key(config, "unit", {"u", {}, {}, "code/model"})
                == build::shared_command_input_key(config, "unit", {"u", {}, {}, "code/other"}),
            "A name no argument uses changed the command's inputs");
    refuses([&] { (void)build::shared_command_proposal(named, "unit", root / "metadata", {"u"}, {false, {}}); });
    auto bare = with_diff_build_command(config, "all", {"compiler", {"", "/DABC=\"a b\""}, "."});
    refuses([&] { (void)build::shared_command_proposal(bare, "all", root / "metadata", {}, {}); });
    auto explicit_program =
        build::shared_command_proposal(bare, "all", root / "metadata", {}, {}, root / "local/compiler.exe");
    require(explicit_program.specification().process.executable == root / "local/compiler.exe",
            "Local program resolution ignored");
    refuses([&] { (void)build::shared_command_proposal(bare, "unit", root / "metadata", {}, {}); });
    refuses([&] { (void)build::shared_command_proposal(bare, "bad", root / "metadata", {}, {}); });
    refuses([&] { (void)build::shared_command_proposal(bare, "all", "relative", {}, {}); });
    refuses([&] { (void)build::shared_command_proposal(bare, "all", root / "metadata", {}, {}, "relative.exe"); });
    auto missing = with_diff_build_command(config, "all", {"tools/compiler", {"{source}"}, "."});
    refuses([&] { (void)build::shared_command_proposal(missing, "all", root / "metadata", {}, {}); });
    refuses([&] {
        (void)build::shared_command_proposal(missing, "all", root / "metadata", {"other", "", "/absolute.cpp"}, {});
    });
    const auto no_output_root = with_diff_build_command({}, "all", {"tools/compiler", {"{object}"}, "."});
    refuses([&] {
        (void)build::shared_command_proposal(no_output_root, "all", root / "metadata", {"u", "export-name.obj", {}},
                                             {});
    });
    const auto absolute = with_diff_build_paths(config, {(root / "source").generic_string(),
        (root / "objects").generic_string(), "u", (root / "objects/real object.obj").generic_string(),
        (root / "source/real source.cpp").generic_string()}, DiffSettingsFile::ThisMachine);
    const auto absolute_command = build::shared_command_proposal(absolute, "unit", root / "metadata", {"u"}, {false, {}});
    require(absolute_command.specification().process.arguments[1] == root / "source/real source.cpp" &&
        absolute_command.specification().process.arguments[2] == c.arguments[2], "Absolute settings did not expand placeholders");
    const auto before = config.files();
    std::stop_source stop;
    stop.request_stop();
    bool cancelled = false;
    try {
        (void)build::shared_command_proposal(config, "unit", root / "metadata", {"u"}, {}, {}, stop.get_token());
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled && config.files() == before, "Cancellation changed shared metadata");
    const build::SharedBuildUnit selected{"u", "wrong.obj", "wrong.cpp"};
    const auto identity = build::shared_command_input_key(config, "unit", selected);
    auto prefs = config.preferences();
    prefs.storage = !prefs.storage;
    require(build::shared_command_input_key(with_diff_preferences(config, prefs), "unit", selected) == identity,
            "Display preferences invalidated shared command review");
    require(build::shared_command_input_key(config, "unit", {"other", "a.obj", "a.cpp"}) != identity,
            "A unit change kept the previous review identity");
    require(build::shared_command_input_key(bare, "all", {}) ==
                build::shared_command_input_key(bare, "all", {"ignored", "unused.obj", "unused.cpp"}),
            "Full build without placeholders depended on selected unit");
    const auto escaped = with_diff_build_command(config, "all", {"tools/build", {"{{unit}}"}, "."});
    require(!build::shared_command_requires_unit(escaped.build_commands().at("all")),
            "Escaped template acquired a unit dependency");
    require(build::shared_command_requires_unit(config.build_commands().at("unit")),
            "Unit placeholders lost their dependencies");
    const auto bound = build::shared_command_path_key(p, true);
    auto environment_only = p.specification();
    environment_only.process.environment.inherit = true;
    require(build::shared_command_path_key(build::propose_command(environment_only), true) == bound,
            "Path binding accidentally captured environment policy");
    auto program_only = p.specification();
    program_only.process.executable = root / "other/compiler";
    const auto other_program = build::propose_command(program_only);
    require(build::shared_command_path_key(other_program, true) != bound &&
                build::shared_command_path_key(other_program, false) == build::shared_command_path_key(p, false),
            "Default/explicit program path dependencies were confused");
    auto argument_only = p.specification();
    argument_only.process.arguments.push_back("");
    require(build::shared_command_path_key(build::propose_command(argument_only), true) != bound,
            "Resolved argument boundaries disappeared");
    fs::create_directories(root / "source/first");
    fs::create_directories(root / "source/second");
    std::error_code alias_error;
    const auto alias = root / "source/current";
    fs::create_directory_symlink(root / "source/first", alias, alias_error);
    if (!alias_error) {
        const auto aliased = with_diff_build_command(config, "all", {"tools/compiler", {}, "current"});
        const auto metadata = build::shared_command_input_key(aliased, "all", {});
        const auto first = build::shared_command_proposal(aliased, "all", root / "metadata", {}, {false, {}});
        fs::remove(alias);
        fs::create_directory_symlink(root / "source/second", alias);
        const auto second = build::shared_command_proposal(aliased, "all", root / "metadata", {}, {false, {}});
        require(metadata == build::shared_command_input_key(aliased, "all", {}) &&
                    build::shared_command_path_key(first, true) != build::shared_command_path_key(second, true),
                "Directory-link retargeting was hidden by unchanged metadata");
    }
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
    if (!ec) {
        auto link = with_diff_build_command(config, "all", {"link/../compiler", {}, "."});
        const auto resolved = build::shared_command_proposal(link, "all", root / "metadata", {}, {});
        require(resolved.specification().process.executable == root / "outside/compiler" &&
                    detail::ordered_input_path(root / "source/link/../compiler") == root / "outside/compiler",
                "Build and input resolution disagree about a link followed by parent traversal");
    }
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
        simple_placeholders(fs::canonical(root));
        simple_command_contract(
            parse_diff_configuration({{"diff.toml", "[build]\ncommand=\"echo built\"\n"}}),
            fs::canonical(root));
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
