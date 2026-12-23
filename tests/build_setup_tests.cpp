#include "../src/build_setup.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "test_case.hpp"
#include <algorithm>
#include <cctype>
#include <fstream>
#include <map>
#include <set>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace
{
namespace fs = std::filesystem;
using namespace diffzilla;
using namespace diffzilla::build;
using ::diffzilla::test::need;

DiffConfiguration settings(std::string shared, std::string local = {})
{
    DiffConfiguration::Files files;
    if (!shared.empty())
        files["diff.toml"] = std::move(shared);
    return parse_diff_configuration(files, local);
}
const fs::path project = fs::path("D:/w/project");
bool same_file(const fs::path& found, std::string_view expected)
{
    auto a = found.lexically_normal().generic_string();
    auto b = fs::path(expected).lexically_normal().generic_string();
    const auto lower = [](std::string& text) {
        std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    };
    lower(a);
    lower(b);
    return a == b;
}
const std::string folders = "schema_version=1\nsource_root='../games/ra2'\nrebuilt_root='../objects'\n";
SharedBuildUnit auddev()
{
    return SharedBuildUnit{"7c1e5f0a", "code/auddev.obj", "code/auddev.cpp", "auddev"};
}
std::string line(std::string_view text, const DiffConfiguration& configuration, const SharedBuildUnit* object,
                 BuildCommandSlot slot = BuildCommandSlot::OneObject)
{
    const auto values = placeholder_values(configuration, project, object);
    const auto expanded =
        expand_build_command(text, values, object ? build_object_label(*object, configuration) : std::string{}, slot);
    return expanded.line ? *expanded.line : "PROBLEM: " + expanded.problem;
}
template <class F> std::string refusal(F action)
{
    try {
        action();
    } catch (const std::exception& error) {
        return error.what();
    }
    return {};
}
struct FakeStore final : BuildApprovalStore {
    std::map<std::string, std::string> values;
    bool fail = false;
    std::optional<std::string> value(const std::string& key) const override
    {
        const auto found = values.find(key);
        return found == values.end() ? std::nullopt : std::optional(found->second);
    }
    void set(const std::string& key, const std::string& value) override { values[key] = value; }
    void remove(const std::string& key) override
    {
        std::erase_if(values, [&](const auto& entry) { return entry.first == key || entry.first.starts_with(key + "/"); });
    }
    std::vector<std::string> child_keys(const std::string& group) const override
    {
        std::vector<std::string> result;
        for (const auto& [key, value] : values)
            if (key.starts_with(group + "/") && key.find('/', group.size() + 1) == std::string::npos)
                result.push_back(key.substr(group.size() + 1));
        return result;
    }
    bool sync() override { return !fail; }
};
// A disk with only the listed files, and an environment with only the listed variables.
BuildFileSystem fake_disk(std::set<std::string> files, std::map<std::string, std::string> variables)
{
    BuildFileSystem result;
    // Windows file names ignore case.
    const auto key = [](const fs::path& path) {
        auto text = path.lexically_normal().generic_string();
        std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        while (text.size() > 1 && text.back() == '/')
            text.pop_back();
        return text;
    };
    auto shared_files = std::make_shared<std::set<std::string>>();
    for (const auto& file : files)
        shared_files->insert(key(fs::path(file)));
    result.is_file = [shared_files, key](const fs::path& path) { return shared_files->contains(key(path)); };
    result.is_directory = [shared_files, key](const fs::path& path) {
        const auto folder = key(path) + "/";
        // key() drops the separator of a drive root such as D:/.
        return std::ranges::any_of(*shared_files, [&](const auto& file) { return file.starts_with(folder); });
    };
    result.variable = [variables](std::string_view name) -> std::optional<std::string> {
        const auto found = variables.find(std::string(name));
        return found == variables.end() ? std::nullopt : std::optional(found->second);
    };
    result.remote_drive = [](const fs::path& path) { return path.generic_string().starts_with("R:"); };
    return result;
}
} // namespace

// --- Settings ---

TEST_CASE(new_keys_are_read_from_both_files)
{
    const auto config = settings(folders + "[build]\nrun_in='../..'\nobject_command='ws unit ra2 {object_id}'\n"
                                           "command='ws build ra2'\ntimeout_minutes=45\n"
                                           "[units.7c1e5f0a]\nbuild_command='ws unit ra2 {object_id} --debug'\n",
                                 "[build.environment]\ntoolchain='msvc6'\nroot='C:/Program Files/Microsoft Visual Studio'\n");
    need(config.object_command() == "ws unit ra2 {object_id}" && config.command() == "ws build ra2" &&
             config.run_in() == "../.." && config.build_timeout_minutes() == std::optional(45),
         "The new [build] keys were not read");
    need(config.units().at("7c1e5f0a").build_command == "ws unit ra2 {object_id} --debug", "build_command was not read");
    need(config.build_environment() ==
             std::optional(DiffBuildEnvironment{"msvc6", "C:/Program Files/Microsoft Visual Studio"}),
         "[build.environment] was not read from This machine");
    need(diff_build_setup_file(config) == DiffSettingsFile::Shared, "The commands are in Shared");
}
TEST_CASE(a_shared_environment_is_set_aside_with_a_problem)
{
    const auto config = settings(folders + "[build]\ncommand='nmake'\n[build.environment]\ntoolchain='msvc6'\nroot='C:/VS'\n");
    need(!config.build_environment(), "A Shared toolchain root was used");
    need(config.command() == "nmake", "A Shared toolchain root refused the build commands");
    need(std::ranges::any_of(config.problems(), [](const auto& problem) {
             return problem.message.find("build.environment") != std::string::npos;
         }),
         "A Shared toolchain root was set aside without a problem");
}
TEST_CASE(bad_values_refuse_the_build_settings)
{
    for (const auto* bad : {"timeout_minutes=0\n", "timeout_minutes=1441\n", "timeout_minutes='30'\n", "object_command=''\n"}) {
        const auto config = settings(folders + "[build]\ncommand='nmake'\n" + bad);
        need(config.command().empty() && config.object_command().empty() && !config.problems().empty(), bad);
    }
    const auto toolchain = settings(folders, "[build]\ncommand='nmake'\n[build.environment]\ntoolchain='msvc7'\nroot='C:/VS'\n");
    need(!toolchain.build_environment() && toolchain.command().empty(), "An unknown toolchain was accepted");
    for (const std::string compiler : {"watcom10.5", "watcom10.6"}) {
        const auto watcom = settings(folders, "[build]\ncommand='wmake'\n[build.environment]\ntoolchain='" + compiler + "'\nroot='C:/WATCOM'\n");
        need(watcom.build_environment() == std::optional(DiffBuildEnvironment{compiler, "C:/WATCOM"}) && watcom.problems().empty(),
             "A Watcom build environment was not read");
    }
    const auto unknown = settings(folders, "[build]\ncommand='wmake'\n[build.environment]\ntoolchain='watcom11.0'\nroot='C:/WATCOM'\n");
    need(!unknown.build_environment() && unknown.command().empty(), "An unknown Watcom toolchain was accepted");
    need(std::ranges::any_of(unknown.problems(), [](const auto& problem) {
             return problem.message.find("build.environment.toolchain must be msvc6, msvc5, watcom10.6 or watcom10.5") != std::string::npos;
         }), "The problem does not list the toolchains");
}
TEST_CASE(this_machine_commands_and_run_in_travel_together)
{
    const std::string shared = folders + "[build]\nrun_in='../..'\nobject_command='ws unit {object_id}'\ncommand='ws build'\n"
                                         "timeout_minutes=20\n[units.u]\nbuild_command='shared override'\n";
    const auto local_command = settings(shared, "[build]\ncommand='nmake'\n");
    need(local_command.command() == "nmake" && local_command.object_command().empty() && local_command.run_in().empty(),
         "A This machine command mixed with the Shared object command or Run in");
    need(local_command.origin("build.object_command") == DiffSettingsFile::ThisMachine &&
             local_command.origin("build.run_in") == DiffSettingsFile::ThisMachine &&
             diff_build_setup_file(local_command) == DiffSettingsFile::ThisMachine,
         "The command group did not come from This machine");
    need(local_command.build_timeout_minutes() == std::optional(20), "The timeout is not its own setting");
    const auto local_run_in = settings(shared, "[build]\nrun_in='elsewhere'\n");
    need(local_run_in.run_in() == "../.." && local_run_in.object_command() == "ws unit {object_id}",
         "Run in alone on This machine changed the Shared commands");
    const auto local_override = settings(shared, "[units.u]\nbuild_command='mine'\n");
    need(local_override.units().at("u").build_command == "mine" && local_override.command() == "ws build",
         "This machine's object command did not win, or it changed the others");
    const auto unreadable = with_local_text(settings(shared), "", "Cannot read .local/diff.toml");
    need(unreadable.object_command().empty() && unreadable.command().empty() &&
             unreadable.units().at("u").build_command.empty(),
         "An unreadable This machine file left build commands in use");
}
TEST_CASE(reading_old_tables_changes_nothing_and_the_first_save_rewrites_them)
{
    const std::string shared = folders + "[build.unit]\nprogram='tools/cl.exe'\narguments=['{source}']\n";
    const std::string local = "[build.all]\nprogram='nmake'\narguments=[]\n";
    const auto config = settings(shared, local);
    need(config.files().at("diff.toml") == shared && config.local_text() == local, "Reading rewrote a settings file");
    need(config.build_commands().size() == 2, "The old tables were not read");
    DiffBuildSetup setup{"../..", "ws unit ra2 {object_id}", "ws build ra2", 25, {{"u", "special {object_id}"}},
                         DiffBuildEnvironment{"msvc6", "C:/VS"}};
    const auto local_save = with_diff_build_setup(config, setup, DiffSettingsFile::ThisMachine);
    need(local_save.files().at("diff.toml") == shared, "Saving on This machine changed the Shared file");
    need(local_save.local_text().find("[build.all]") == std::string::npos &&
             local_save.local_text().find("object_command") != std::string::npos,
         "The This machine save did not replace the old table with the new keys");
    need(local_save.object_command() == setup.object_command && local_save.command() == setup.command &&
             local_save.run_in() == "../.." && local_save.build_timeout_minutes() == std::optional(25) &&
             local_save.units().at("u").build_command == "special {object_id}" &&
             local_save.build_environment() == setup.environment,
         "The This machine save did not take effect");
    const auto reread = settings(local_save.files().at("diff.toml"), local_save.local_text());
    need(reread.object_command() == setup.object_command && reread.units().at("u").build_command == "special {object_id}",
         "The saved text did not read back");
    setup.environment.reset();
    const auto shared_save = with_diff_build_setup(local_save, setup, DiffSettingsFile::Shared);
    const auto& written = shared_save.files().at("diff.toml");
    need(written.find("[build.unit]") == std::string::npos && written.find("object_command") != std::string::npos &&
             written.find("build_command") != std::string::npos,
         "The Shared save did not write the new keys or remove the old table");
    need(shared_save.local_text().find("object_command") == std::string::npos &&
             shared_save.local_text().find("build_command") == std::string::npos && !shared_save.build_environment(),
         "The Shared save left This machine values that hide it");
    need(shared_save.origin("build.object_command") == DiffSettingsFile::Shared &&
             diff_build_setup_file(shared_save) == DiffSettingsFile::Shared,
         "The Shared values are not the ones in use");
    need(!refusal([&] { (void)with_diff_build_setup(config, {{}, {}, {}, 0, {}, {}}, DiffSettingsFile::Shared); }).empty(),
         "A timeout of 0 was saved");
}
TEST_CASE(the_service_guard_sees_the_new_build_keys)
{
    const auto base = settings(folders + "[build]\nobject_command='a'\n[units.u]\nbuild_command='x'\n");
    need(same_diff_build_settings(base, settings(folders + "[build]\nobject_command='a'\n[units.u]\nbuild_command='x'\n")),
         "Equal settings differ");
    need(!same_diff_build_settings(base, settings(folders + "[build]\nobject_command='b'\n[units.u]\nbuild_command='x'\n")),
         "A changed object_command passed the guard");
    need(!same_diff_build_settings(base, settings(folders + "[build]\nobject_command='a'\n[units.u]\nbuild_command='y'\n")),
         "A changed This object only command passed the guard");
    need(!same_diff_build_settings(base, settings(folders + "[build]\nobject_command='a'\n")),
         "A removed This object only command passed the guard");
}

// --- Which command ---

TEST_CASE(selection_prefers_the_object_override_then_one_object_then_everything)
{
    BuildCommands all;
    all.object_only = BuildCommandText{"special", BuildCommandSource::Shared};
    all.object_only_key = "u";
    all.one_object = BuildCommandText{"one {object_id}", BuildCommandSource::ThisMachine};
    all.everything = BuildCommandText{"everything", BuildCommandSource::Shared};
    const auto pick = [](const BuildCommands& commands, bool open, BuildAction action) {
        return select_build_command(commands, open, action);
    };
    auto choice = pick(all, true, BuildAction::OpenObject);
    need(choice.selected && choice.selected->slot == BuildCommandSlot::ObjectOnly &&
             choice.selected->approval_slot == "unit:u" && choice.selected->uses_object,
         "This object only did not come first");
    auto commands = all;
    commands.object_only.reset();
    choice = pick(commands, true, BuildAction::OpenObject);
    need(choice.selected && choice.selected->slot == BuildCommandSlot::OneObject &&
             choice.selected->command.source == BuildCommandSource::ThisMachine,
         "Build one object did not come second");
    commands.one_object.reset();
    choice = pick(commands, true, BuildAction::OpenObject);
    need(choice.selected && choice.selected->slot == BuildCommandSlot::Everything && choice.selected->uses_object,
         "Build everything did not build the open object");
    choice = pick(all, true, BuildAction::Everything);
    need(choice.selected && choice.selected->slot == BuildCommandSlot::Everything && !choice.selected->uses_object,
         "Build everything used the open object");
    choice = pick(all, false, BuildAction::OpenObject);
    need(choice.selected && choice.selected->slot == BuildCommandSlot::Everything && !choice.selected->uses_object,
         "Build with no object open did not run Build everything");
    commands.everything.reset();
    need(!pick(commands, true, BuildAction::OpenObject).selected &&
             !pick(commands, true, BuildAction::OpenObject).problem.empty(),
         "No command gave no reason");
    commands.one_object = all.one_object;
    need(pick(commands, false, BuildAction::OpenObject).problem.starts_with("No object is open."), "Wrong reason");
}
TEST_CASE(build_commands_say_where_each_text_came_from)
{
    const auto config = settings(folders + "[build]\ncommand='ws build'\n[units.7c1e5f0a]\nbuild_command='special'\n",
                                 "[units.7c1e5f0a]\nbuild_command='mine'\n");
    const auto object = auddev();
    const auto commands = build_commands(config, &object);
    need(commands.everything && commands.everything->source == BuildCommandSource::Shared && !commands.one_object,
         "Build everything was not read from Shared");
    need(commands.object_only && commands.object_only->text == "mine" &&
             commands.object_only->source == BuildCommandSource::ThisMachine && commands.object_only_key == "7c1e5f0a",
         "This object only was not read from This machine");
    need(!build_commands(config, nullptr).object_only, "An override applied with no object open");
}

// --- Placeholders ---

TEST_CASE(placeholders_have_a_value_for_each_name_and_alias)
{
    const auto config = settings(folders);
    const auto object = auddev();
    need(line("ws unit ra2 {object_id} {unit}", config, &object) == "ws unit ra2 7c1e5f0a 7c1e5f0a", "{object_id}");
    need(line("x {object_name} {unit_name}", config, &object) == "x auddev auddev", "{object_name}");
    need(line("x {object}", config, &object) == "x " + (fs::path("D:/w/objects/code/auddev.obj").lexically_normal()).string(),
         "{object}");
    need(line("x {object_rel} {source_rel} {source_noext}", config, &object) == "x code/auddev.obj code/auddev.cpp code/auddev",
         "relative placeholders");
    need(line("x {source}", config, &object) == "x " + fs::path("D:/w/games/ra2/code/auddev.cpp").lexically_normal().string(),
         "{source}");
    need(line("echo {{literal}} }}", config, &object) == "echo {literal} }", "Escaped braces");
    need(line("ws build", config, nullptr, BuildCommandSlot::Everything) == "ws build", "A line without placeholders changed");
}
TEST_CASE(values_with_spaces_are_quoted_unless_already_inside_quotes)
{
    const auto config = settings(folders);
    auto object = auddev();
    object.name = "code/my file";
    need(line("x {object_name}", config, &object) == "x \"code/my file\"", "A value with a space was not quoted");
    need(line("x \"--n={object_name}\"", config, &object) == "x \"--n=code/my file\"", "A value inside quotes was quoted again");
    need(line("x /Fo{object_name}", config, &object) == "x /Fo\"code/my file\"", "A value inside a word was not quoted");
    object.name = "name(1)";
    need(line("x {object_name}", config, &object) == "x \"name(1)\"", "A value with a parenthesis was not quoted");
    object.name = "a b\\";
    need(line("x {object_name}", config, &object) == "x \"a b\\\\\"", "A trailing backslash would escape the quote");
    need(line("x \"{object_name}\"", config, &object) == "x \"a b\\\\\"", "A trailing backslash before a closing quote");
    object.name = "plain\\";
    need(line("x {object_name}", config, &object) == "x plain\\", "A value without a space changed");
}
TEST_CASE(values_cmd_reads_as_syntax_are_refused)
{
    const auto config = settings(folders);
    for (const char c : std::string("\"%!^&|<>")) {
        auto object = auddev();
        object.name = std::string("a") + c + "b";
        const auto result = line("x {object_name}", config, &object);
        need(result.starts_with("PROBLEM: Can't build auddev.obj: its name has '" + std::string(1, c) + "', which cmd.exe "),
             result.c_str());
    }
    auto object = auddev();
    object.source_path = "code/a&b.cpp";
    need(line("x {source_rel}", config, &object) ==
             "PROBLEM: Can't build auddev.obj: its source path has '&', which cmd.exe treats as a command separator.",
         "The refusal does not follow the agreed message");
    object = auddev();
    object.name = "a\tb";
    need(line("x {object_name}", config, &object).find("control character") != std::string::npos,
         "A control character was not refused");
    need(line("x {object_id}", config, &object) == "x 7c1e5f0a", "An unused refused value stopped the build");
}
TEST_CASE(placeholders_the_object_cannot_fill_say_why)
{
    auto object = auddev();
    object.source_path.clear();
    object.name.clear();
    const auto config = settings(folders);
    need(line("x {source}", config, &object) == "PROBLEM: Can't build auddev.obj: {source} is not set (no source path for this object).",
         "Missing source path");
    need(line("x {object_name}", config, &object).find("no name in the mapping") != std::string::npos, "Missing name");
    object = auddev();
    object.object_path = "../elsewhere/auddev.obj";
    need(line("x {object_rel}", config, &object).find("outside the objects folder") != std::string::npos,
         "An object outside the objects folder");
    need(line("x {object}", settings("schema_version=1\n"), &object).find("objects folder is not set") != std::string::npos,
         "No objects folder");
    need(line("ws {object_id}", config, nullptr, BuildCommandSlot::Everything) ==
             "PROBLEM: Build everything can't use {object_id}: no object is open.",
         "Build everything with no object did not refuse an object placeholder");
    const auto values = placeholder_values(config, project, nullptr);
    need(values.size() == 7 && std::ranges::all_of(values, [](const auto& v) { return !v.value && !v.reason.empty(); }),
         "Every placeholder needs a reason with no object");
}
TEST_CASE(template_errors_are_refused)
{
    const auto config = settings(folders);
    const auto object = auddev();
    need(line("x {other}", config, &object) == "PROBLEM: The command has an unknown placeholder {other}. Write {{ and }} for a literal brace.",
         "Unknown placeholder");
    need(line("x {object_id", config, &object).find("without a closing }") != std::string::npos, "Unterminated");
    need(line("x }", config, &object).find("without an opening {") != std::string::npos, "Stray close");
    need(line("", config, &object).starts_with("PROBLEM: Enter a Command"), "Empty command");
}

// --- Preview ---

TEST_CASE(the_program_is_found_the_way_cmd_finds_it)
{
    const fs::path run_in = "D:/ws";
    const auto disk = fake_disk({"D:/ws/ws.cmd", "D:/py/python.exe", "D:/py/tool.bat", "D:/ws/tools/x.exe",
                                 "D:/ws/both", "D:/ws/both.exe", "D:/ws/plain.txt", "D:/Program Files/VC/vcvars32.bat",
                                 "D:/ws/lib/make.cmd"},
                                {{"PATH", "D:/missing;\"D:/py\";lib"}, {"PATHEXT", ".EXE;.BAT;.CMD"}});
    const auto find = [&](std::string_view line) { return find_build_program(line, run_in, disk); };
    auto found = find("ws unit ra2 7c1e --worker diffzilla");
    need(found.place == ProgramPlace::RunIn && found.word == "ws" && same_file(found.file, "D:/ws/ws.cmd"),
         "ws was not found in Run in");
    found = find("python -B toolkit/ws.py");
    need(found.place == ProgramPlace::Path && same_file(found.file, "D:/py/python.exe"), "python on PATH");
    need(find("make all").place == ProgramPlace::Path, "A relative PATH folder starts at Run in");
    need(find("missing.exe").place == ProgramPlace::NotFound, "A missing program was found");
    need(same_file(find("both").file, "D:/ws/both.exe"), "A name without an extension needs PATHEXT");
    need(find("plain.txt").place == ProgramPlace::RunIn, "A name with an extension is tried as written");
    need(find("echo built").place == ProgramPlace::BuiltIn && find("@ECHO off").place == ProgramPlace::BuiltIn,
         "A cmd.exe command was looked up");
    found = find("call \"D:/Program Files/VC/vcvars32.bat\" && nmake");
    need(found.place == ProgramPlace::Given && found.word == "D:/Program Files/VC/vcvars32.bat", "call x was not looked up");
    need(find("tools\\x --a").place == ProgramPlace::Given, "A relative path starts at Run in");
    need(find("tools\\python").place == ProgramPlace::NotFound, "A path was looked up on PATH");
    need(find("tool&&x").word == "tool" && find("tool&&x").place == ProgramPlace::Path, "The first word stops at &");
    auto no_current = fake_disk({"D:/ws/ws.cmd"}, {{"PATH", ""}, {"NoDefaultCurrentDirectoryInExePath", "1"}});
    need(find_build_program("ws", run_in, no_current).place == ProgramPlace::NotFound,
         "NoDefaultCurrentDirectoryInExePath was not followed");
}
TEST_CASE(the_preview_shows_the_line_run_in_program_and_values)
{
    const auto config = settings(folders + "[build]\nrun_in='../..'\n");
    const auto object = auddev();
    const auto disk = fake_disk({"D:/ws.cmd"}, {{"PATH", ""}});
    const auto preview = preview_build_command("ws unit ra2 {object_id}", BuildCommandSlot::OneObject, "../..", config,
                                               project, &object, disk);
    need(preview.expanded.line == std::optional<std::string>("ws unit ra2 7c1e5f0a"), "Preview line");
    need(preview.run_in == fs::path("D:/").lexically_normal() && preview.run_in_exists && preview.run_in_problem.empty(),
         "Preview Run in");
    need(preview.program.place == ProgramPlace::RunIn, "Preview program");
    need(preview.placeholders.size() == 7 && preview.placeholders[0].value == std::optional<std::string>("7c1e5f0a"),
         "Preview values");
    const auto missing = preview_build_command("ws", BuildCommandSlot::Everything, "nowhere", config, project, nullptr, disk);
    need(!missing.run_in_exists && !missing.run_in_problem.empty(), "A missing Run in folder was not reported");
    const auto network = preview_build_command("ws", BuildCommandSlot::Everything, "R:/share", config, project, nullptr, disk);
    need(network.run_in_problem == "Network folders are not supported for Run in.", "A network Run in was not refused");
    const auto broken = preview_build_command("ws {source}", BuildCommandSlot::Everything, "", config, project, nullptr, disk);
    need(!broken.expanded.line && broken.program.place == ProgramPlace::None, "A line that cannot be made was looked up");
}

// --- Approval on this machine ---

TEST_CASE(an_approval_covers_the_text_run_in_and_project_on_this_machine)
{
    FakeStore store;
    BuildApprovals approvals(store, "D:/w/project", "machine-a");
    need(!approvals.approved("ws unit {object_id}", "../.."), "A command was approved before approval");
    approvals.approve("object_command", "ws unit {object_id}", "../..");
    need(approvals.approved("ws unit {object_id}", "../.."), "The approval did not hold");
    need(!approvals.approved("ws unit {object_id} ", "../..") && !approvals.approved("ws unit {object_id}", "../../.."),
         "A changed text or Run in kept the approval");
    need(!BuildApprovals(store, "D:/w/other", "machine-a").approved("ws unit {object_id}", "../.."),
         "Another project folder kept the approval");
    need(!BuildApprovals(store, "D:/w/project", "machine-b").approved("ws unit {object_id}", "../.."),
         "Another machine kept the approval");
    need(std::ranges::all_of(store.values, [](const auto& entry) { return entry.first.starts_with("localBuild/v2/"); }),
         "An approval was stored outside its group");
    SelectedBuildCommand selected{BuildCommandSlot::OneObject, {"ws unit {object_id}", BuildCommandSource::Shared}, "object_command", true};
    need(approvals.approved(selected, "../..").has_value() && !approvals.approved(selected, "x").has_value(),
         "The approved command was not made for the approved Run in only");
    store.fail = true;
    need(!refusal([&] { approvals.approve("command", "nmake", ""); }).empty(), "A failed write was not reported");
}
TEST_CASE(an_earlier_command_line_approval_counts_while_valid)
{
    FakeStore store;
    const std::string root = "D:/w/project";
    const auto group = BuildApprovals::earlier_group(root);
    need(group.starts_with("localBuild/v1/") && group.size() == 14 + 64, "The earlier group is not the panel's");
    store.values = {{group + "/simple/approved", "KEY(nmake|run)"}, {group + "/simple/revoked", "false"},
                    {group + "/simple/authority", "machine-a"}, {group + "/simple/approved_epoch", "E1"},
                    {group + "/revocation_epoch", "E1"}};
    const auto key = [](std::string_view text, std::string_view run_in) -> std::optional<std::string> {
        return "KEY(" + std::string(text) + "|" + std::string(run_in) + ")";
    };
    BuildApprovals approvals(store, root, "machine-a", key);
    need(approvals.approved("nmake", "run"), "The earlier approval of the same text and Run in did not count");
    need(!approvals.approved("nmake all", "run"), "The earlier approval covered other text");
    need(!BuildApprovals(store, root, "machine-b", key).approved("nmake", "run"), "Another machine used it");
    for (const auto& [field, value] : std::map<std::string, std::string>{{"/simple/revoked", "true"},
                                                                          {"/revocation_epoch", "E2"}}) {
        auto copy = store;
        copy.values[group + field] = value;
        need(!BuildApprovals(copy, root, "machine-a", key).approved("nmake", "run"), field.c_str());
    }
    approvals.forget_all("E2");
    need(!approvals.approved("nmake", "run"), "Forgetting approvals left the earlier approval");
}
TEST_CASE(changed_text_and_unapproved_file_commands)
{
    FakeStore store;
    BuildApprovals approvals(store, "D:/w/project", "machine-a");
    approvals.approve("object_command", "ws unit {object_id}", "");
    approvals.approve("command", "ws build", "");
    need(approvals.earlier_text("object_command", "ws unit {object_id} --debug") ==
             std::optional<std::string>("ws unit {object_id}"),
         "The earlier text was not offered for comparison");
    need(!approvals.earlier_text("object_command", "ws unit {object_id}"), "The approved text compared with itself");
    approvals.approve("object_command", "ws unit {object_id} --debug", "");
    need(approvals.earlier_text("object_command", "third") == std::optional<std::string>("ws unit {object_id} --debug"),
         "The latest approved text was not the one offered");
    const auto config = settings(folders + "[build]\nobject_command='ws unit {object_id}'\ncommand='ws build ra2'\n"
                                           "[units.u]\nbuild_command='special'\n");
    const auto files = file_build_commands(config);
    need(files.size() == 3, "Not every command in the files was listed");
    const auto open = approvals.unapproved(files, "");
    need(open.size() == 2 && open[0].text == "ws build ra2" && open[1].approval_slot == "unit:u", "Unapproved list");
    approvals.forget_all("new-epoch");
    need(!approvals.approved("ws build", "") && approvals.unapproved(files, "").size() == 3,
         "Forgetting approvals left one");
}

// --- From the earlier command settings ---

TEST_CASE(arguments_are_joined_with_windows_quoting)
{
    const std::vector<std::string> words{"C:/Program Files/py/python.exe", "-B", "", "a b", "dir\\", "dir two\\", "x&y", "{source}"};
    need(windows_command_line(words) ==
             "\"C:/Program Files/py/python.exe\" -B \"\" \"a b\" dir\\ \"dir two\\\\\" \"x&y\" {source}",
         windows_command_line(words).c_str());
    for (const auto* bad : {"a\"b", "50%", "x!", "a\tb"})
        need(!refusal([&] { (void)windows_command_line(std::vector<std::string>{"tool", bad}); }).empty(), bad);
}
TEST_CASE(shared_tables_become_lines_relative_to_the_project_folder)
{
    const auto config = settings(folders + "[build.unit]\nprogram='tools/cl.exe'\narguments=['/c', '{source}', '/Fo{object}', 'a b']\n"
                                           "directory='work'\n[build.all]\nprogram='nmake'\narguments=['all']\n");
    const auto moved = move_shared_build_commands(config);
    need(moved.problems.empty(), "Moving refused a valid table");
    need(moved.run_in == "../games/ra2/work", moved.run_in.c_str());
    need(moved.object_command == "..\\tools\\cl.exe /c {source} /Fo{object} \"a b\"", moved.object_command.c_str());
    need(moved.command == "cd /d .. && nmake all", moved.command.c_str());
    const auto same = move_shared_build_commands(settings(folders + "[build.all]\nprogram='tools/make.exe'\narguments=[]\n"));
    need(same.command == ".\\tools\\make.exe" || same.command == "tools\\make.exe", same.command.c_str());
    need(same.run_in == "../games/ra2", same.run_in.c_str());
    const auto bad = move_shared_build_commands(settings(folders + "[build.unit]\nprogram='cl'\narguments=['/DA=\"x\"']\n"));
    need(bad.object_command.empty() && bad.problems.size() == 1 && bad.problems[0].starts_with("[build.unit]: "),
         "An argument a line cannot carry was not reported");
}
TEST_CASE(earlier_local_commands_become_offers)
{
    EarlierLocalCommand command;
    command.program = fs::path("C:/Users/T/py/python.exe");
    command.working_directory = fs::path("D:/w/project/../..");
    command.arguments = {"-B", "toolkit/ws.py", "unit", "ra2", "b4f10ba5", "--worker", "diffzilla", "{x}",
                         fs::path("D:/w/objects/code/auddev.obj").lexically_normal().string()};
    command.object_id = "b4f10ba5";
    EarlierObjectFacts facts{"b4f10ba5", "code/building", fs::path("D:/w/objects/code/auddev.obj"), {}};
    const auto offer = offer_earlier_command(command, project, &facts);
    need(offer.problem.empty() && offer.object_id == "b4f10ba5", offer.problem.c_str());
    need(offer.line == fs::path("C:/Users/T/py/python.exe").lexically_normal().string() +
                           " -B toolkit/ws.py unit ra2 {object_id} --worker diffzilla {{x}} {object}",
         offer.line.c_str());
    need(offer.run_in == "../..", offer.run_in.c_str());
    command.arguments = {"code/building"};
    need(offer_earlier_command(command, project, &facts).line.ends_with(" {object_name}"), "A name argument");
    need(offer_earlier_command(command, project, nullptr).line.ends_with(" code/building"),
         "The project command used object placeholders");
}
TEST_CASE(environment_of_earlier_commands_moves_or_is_reported)
{
    EarlierLocalCommand command;
    command.program = fs::path("D:/tools/nmake.exe");
    command.working_directory = project;
    const auto vs = fs::path("C:/VS");
    const auto layout = detail::toolchain_environment_layout(detail::ToolchainEnvironmentProfile::Msvc6, vs);
    for (const auto& variable : layout.variables) {
        if (variable.removed) {
            command.variables.emplace_back(variable.name, std::nullopt);
            continue;
        }
        std::string value;
        for (const auto& entry : variable.entries)
            value += (value.empty() ? "" : ";") + entry.path.string();
        if (variable.append_inherited)
            value += ";C:/Windows";
        command.variables.emplace_back(variable.name, value);
    }
    command.variables.emplace_back("MODE", "fast");
    auto offer = offer_earlier_command(command, project, nullptr);
    need(offer.environment && offer.environment->toolchain == "msvc6" && offer.environment->root == "C:/VS",
         "The derived toolchain was not found");
    need(offer.line.starts_with("set \"MODE=fast\" && ") && offer.line.find("MSVCDir") == std::string::npos,
         offer.line.c_str());
    need(offer.dropped.empty() && offer.run_in.empty(), "Nothing should be dropped");
    command.frozen_environment = true;
    command.setup_script = fs::path("D:/vc/vcvars32.bat");
    command.variables.emplace_back("BAD", "50%");
    offer = offer_earlier_command(command, project, nullptr);
    need(offer.dropped.size() == 2 && offer.line.find("set ") == std::string::npos, "A frozen environment and a setup script");
    command.setup_script.clear();
    offer = offer_earlier_command(command, project, nullptr);
    need(std::ranges::any_of(offer.dropped, [](const auto& text) { return text.starts_with("The variable BAD"); }),
         "An unsafe variable was not reported");
}

// --- Launch ---

TEST_CASE(launch_runs_the_line_through_cmd_in_run_in)
{
#ifdef _WIN32
    const auto root = fs::temp_directory_path() / ("diffzilla-build-setup-" + std::to_string(GetCurrentProcessId()));
    fs::remove_all(root);
    fs::create_directories(root / "project");
    fs::create_directories(root / "objects/code");
    fs::create_directories(root / "VS/VC98/BIN");
    std::ofstream(root / "VS/VC98/BIN/CL.EXE") << "x";
    struct Clean {
        fs::path path;
        ~Clean() { fs::remove_all(path); }
    } clean{root};
    const auto vs = (root / "VS").generic_string();
    const auto config = settings("schema_version=1\nrebuilt_root='../objects'\n[build]\nobject_command='echo {object_rel}'\n"
                                 "timeout_minutes=7\n",
                                 "[build.environment]\ntoolchain='msvc6'\nroot='" + vs + "'\n");
    FakeStore store;
    BuildApprovals approvals(store, (root / "project").string(), "machine");
    auto object = auddev();
    const auto choice = select_build_command(build_commands(config, &object), true, BuildAction::OpenObject);
    need(choice.selected.has_value(), choice.problem.c_str());
    need(!approvals.approved(*choice.selected, ".."), "Approved before approval");
    const auto approved = approvals.approve(*choice.selected, "..");
    const auto launch = prepare_build_launch(approved, config, root / "project", &object,
                                             [](const auto&) { return std::optional<detail::ProcessString>(L"C:\\Windows"); });
    const auto& process = launch.proposal.specification().process;
    need(launch.line == "echo code/auddev.obj" && launch.timeout == std::chrono::minutes(7), "Launch line or timeout");
    need(process.executable.filename() == "cmd.exe" && process.command_line &&
             process.command_line->ends_with(L" /d /s /c \"echo code/auddev.obj\""),
         "The line was not run through cmd.exe");
    need(*process.working_directory == root.lexically_normal() || fs::equivalent(*process.working_directory, root),
         "The line did not run in Run in");
    need(process.environment.inherit &&
             std::ranges::any_of(process.environment.variables,
                                 [](const auto& variable) {
                                     return variable.name == L"PATH" && variable.value && variable.value->ends_with(L";C:\\Windows");
                                 }),
         "The derived toolchain was not set over the inherited environment");
    need(!refusal([&] { (void)prepare_build_launch(approved, config, root / "project", nullptr); }).empty(),
         "An object command ran with no object");
    need(build_timeout(settings(folders)) == std::chrono::minutes(30), "The default timeout");
    const auto missing = settings("schema_version=1\n[build]\ncommand='nmake'\n", "[build.environment]\ntoolchain='msvc6'\nroot='" +
                                                                              (root / "nothing").generic_string() + "'\n");
    const auto everything = approvals.approve(*select_build_command(build_commands(missing, nullptr), false,
                                                                    BuildAction::Everything).selected, "");
    need(refusal([&] { (void)prepare_build_launch(everything, missing, root / "project", nullptr); })
             .starts_with("The toolchain in [build.environment] cannot be used"),
         "An unusable toolchain was not refused");
#else
    throw ::diffzilla::test::Skip("cmd.exe builds need Windows");
#endif
}

// --- After the build ---

TEST_CASE(a_successful_build_that_left_the_object_says_so)
{
    const auto object = fs::path("D:/w/objects/auddev.obj");
    ObjectFileState before{true, 10, fs::file_time_type{} + std::chrono::seconds(5)};
    auto after = before;
    const auto message = unchanged_object_message(true, before, after, object);
    need(message && *message == "Build succeeded, but auddev.obj in " + object.parent_path().lexically_normal().string() +
                                    " did not change. Check the Objects folder in Settings.",
         "The unchanged object message");
    need(!unchanged_object_message(false, before, after, object), "A failed build reported an unchanged object");
    after.written += std::chrono::seconds(1);
    need(!unchanged_object_message(true, before, after, object), "A rewritten object was reported as unchanged");
    need(unchanged_object_message(true, {}, {}, object).has_value(), "A missing object was not reported");
    need(!object_file_state(fs::path("D:/surely/not/here.obj")).exists, "A missing file exists");
}

int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }
