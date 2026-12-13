#pragma once
// The build command model of the setup window: which command a build runs, its placeholders, the preview,
// the approvals on this machine, the move from the older command settings, and the launch.
// No part of it runs a command, shows a window or reads application settings by itself.
#include "build_settings.hpp"
#include "toolchain_environment.hpp"
#include <chrono>
#include <functional>
#include <span>

namespace diffzilla::build
{
// --- Which command ---

// F7 or Build on the open object, or Build everything (Ctrl+F7). With no object open, Build is Everything.
enum class BuildAction { OpenObject, Everything };
// This object only ([units."<key>"] build_command), Build one object ([build] object_command),
// Build everything ([build] command).
enum class BuildCommandSlot { ObjectOnly, OneObject, Everything };
// Where the text came from: diff.toml, .local/diff.toml, or the setup window before it was saved.
enum class BuildCommandSource { Shared, ThisMachine, Typed };

struct BuildCommandText {
    std::string text;
    BuildCommandSource source = BuildCommandSource::Shared;
};
// The commands for one object, as written. Placeholders are not replaced.
struct BuildCommands {
    std::optional<BuildCommandText> object_only, one_object, everything;
    // Relative to the project folder; empty is the project folder.
    std::string run_in;
    BuildCommandSource run_in_source = BuildCommandSource::Shared;
    // The [units] key of the object's This object only command.
    std::string object_only_key;
};
// object is the object open in the workspace, or null.
BuildCommands build_commands(const DiffConfiguration&, const SharedBuildUnit* object);

struct SelectedBuildCommand {
    BuildCommandSlot slot = BuildCommandSlot::Everything;
    BuildCommandText command;
    // Which setting asks again when its text changes: "object_command", "command" or "unit:<key>".
    std::string approval_slot;
    // True when the open object fills the placeholders. Build everything (Ctrl+F7) has no object.
    bool uses_object = false;
};
struct BuildCommandChoice {
    std::optional<SelectedBuildCommand> selected;
    std::string problem; // why nothing was selected
};
// Build on an object: This object only, else Build one object, else Build everything.
// Build everything, or Build with no object open: Build everything only.
BuildCommandChoice select_build_command(const BuildCommands&, bool object_open, BuildAction);
std::string_view build_command_slot_label(BuildCommandSlot);

// --- Placeholders ---

struct PlaceholderValue {
    std::string name;  // "{object_id}"
    std::string alias; // "{unit}", or empty
    std::optional<std::string> value;
    std::string reason; // why value is not set
};
// Every placeholder, with its value for the object or the reason it has none. Paths are resolved
// from the folders in the settings without reading the disk.
std::vector<PlaceholderValue> placeholder_values(const DiffConfiguration&, const std::filesystem::path& project_root,
                                                 const SharedBuildUnit* object);
struct ExpandedBuildCommand {
    std::optional<std::string> line;
    std::string problem;
};
// The line cmd.exe gets. A value with a space or a parenthesis is put in quotes, unless the placeholder
// is already inside quotes. A value with " % ! ^ & | < > or a control character is refused, as is a
// placeholder the object cannot fill. object_label is the object's file name for messages; empty
// when the command has no object.
ExpandedBuildCommand expand_build_command(std::string_view text, std::span<const PlaceholderValue>,
                                          std::string_view object_label, BuildCommandSlot);
// The object's file name, else its name, else its ID.
std::string build_object_label(const SharedBuildUnit&, const DiffConfiguration&);

// --- Preview ---

// File and environment reads for the preview, so a test can supply its own.
struct BuildFileSystem {
    std::function<bool(const std::filesystem::path&)> is_file, is_directory;
    // A variable of the environment the command gets, in UTF-8.
    std::function<std::optional<std::string>(std::string_view)> variable;
    std::function<bool(const std::filesystem::path&)> remote_drive;
};
// The disk and this process's environment, with the derived toolchain variables over it when set.
BuildFileSystem live_build_file_system(const std::optional<DiffBuildEnvironment>&,
                                       const std::filesystem::path& project_root);

enum class ProgramPlace { RunIn, Path, Given, BuiltIn, NotFound, None };
struct ProgramLookup {
    std::string word;
    ProgramPlace place = ProgramPlace::None;
    std::filesystem::path file;
};
// The first word of the line, found the way cmd.exe finds it: a cmd.exe command, a path as written,
// or in Run in and then each PATH folder, with each PATHEXT extension. "call x" looks up x.
ProgramLookup find_build_program(std::string_view line, const std::filesystem::path& run_in, const BuildFileSystem&);

struct BuildPreview {
    ExpandedBuildCommand expanded;
    std::filesystem::path run_in;
    bool run_in_exists = false;
    std::string run_in_problem;
    ProgramLookup program;
    std::vector<PlaceholderValue> placeholders;
};
BuildPreview preview_build_command(std::string_view text, BuildCommandSlot, std::string_view run_in,
                                   const DiffConfiguration&, const std::filesystem::path& project_root,
                                   const SharedBuildUnit* object, const BuildFileSystem&);

// --- Approval on this machine ---

// Application settings (gui.ini), outside the project folder. Values are bytes.
class BuildApprovalStore
{
  public:
    virtual ~BuildApprovalStore() = default;
    virtual std::optional<std::string> value(const std::string& key) const = 0;
    virtual void set(const std::string& key, const std::string& value) = 0;
    // Removes the key and every key below it.
    virtual void remove(const std::string& key) = 0;
    virtual std::vector<std::string> child_keys(const std::string& group) const = 0;
    // False when the settings could not be written.
    virtual bool sync() = 0;
};
// A command from a settings file.
struct FileBuildCommand {
    std::string approval_slot;
    BuildCommandSlot slot = BuildCommandSlot::Everything;
    std::string text;
    BuildCommandSource source = BuildCommandSource::Shared;
};
// Build one object, Build everything and every This object only command in the files.
std::vector<FileBuildCommand> file_build_commands(const DiffConfiguration&);

class BuildApprovals;
// A command this machine approved. Only BuildApprovals makes one; the launch needs one.
class ApprovedBuildCommand
{
  public:
    const SelectedBuildCommand& command() const noexcept { return command_; }
    const std::string& run_in() const noexcept { return run_in_; }

  private:
    SelectedBuildCommand command_;
    std::string run_in_;
    ApprovedBuildCommand(SelectedBuildCommand command, std::string run_in)
        : command_(std::move(command)), run_in_(std::move(run_in))
    {
    }
    friend class BuildApprovals;
};
// The key is the exact command text, the Run in text and the project folder, on this machine.
// One approval covers every object. A Command line approval of the earlier panel for the same text and
// Run in counts as well, while it is valid there.
class BuildApprovals
{
  public:
    // The configuration key of the earlier panel's Command line proposal for this text and Run in, or none.
    using EarlierKey = std::function<std::optional<std::string>(std::string_view text, std::string_view run_in)>;
    // project_root is the folder text the panel uses. authority binds approvals to this machine and user.
    BuildApprovals(BuildApprovalStore&, std::string project_root, std::string authority, EarlierKey = {});
    bool approved(std::string_view text, std::string_view run_in) const;
    std::optional<ApprovedBuildCommand> approved(const SelectedBuildCommand&, std::string_view run_in) const;
    // Typing or saving a command, or Run in the approval popup. Throws when the settings cannot be written.
    ApprovedBuildCommand approve(const SelectedBuildCommand&, std::string_view run_in);
    void approve(std::string_view approval_slot, std::string_view text, std::string_view run_in);
    // The text this machine last approved for the slot, when it differs from text.
    std::optional<std::string> earlier_text(std::string_view approval_slot, std::string_view text) const;
    std::vector<FileBuildCommand> unapproved(std::span<const FileBuildCommand>, std::string_view run_in) const;
    // Forget approvals on this machine. Earlier panel approvals of this project stop counting as well.
    // new_epoch must differ from every earlier one. Throws when the settings cannot be written.
    void forget_all(std::string_view new_epoch);
    // The group of this project's earlier approvals: "localBuild/v1/<SHA-256 of the folder text>".
    static std::string earlier_group(std::string_view project_root);
    std::string group() const;

  private:
    BuildApprovalStore& store_;
    std::string root_, authority_;
    EarlierKey earlier_key_;
    bool earlier_approved(std::string_view text, std::string_view run_in) const;
};

// --- From the earlier command settings ---

// One line from a program and its arguments, quoted by the rules programs use to split a command line.
// A word that cmd.exe would read as syntax is put in quotes. A word with " % ! or a control character
// cannot be written safely and is refused.
std::string windows_command_line(std::span<const std::string> words);
struct MovedBuildCommands {
    std::string object_command, command, run_in;
    std::vector<std::string> problems;
};
// [build.unit] and [build.all] as lines. Run in, relative to the project folder, is [build.unit]'s
// folder; a [build.all] that ran elsewhere starts with cd /d.
MovedBuildCommands move_shared_build_commands(const DiffConfiguration&);
// A command the earlier panel saved in the application settings.
struct EarlierLocalCommand {
    std::filesystem::path program, working_directory;
    std::vector<std::string> arguments; // UTF-8
    bool inherit = true;
    std::vector<std::pair<std::string, std::optional<std::string>>> variables; // UTF-8
    bool frozen_environment = false;
    std::filesystem::path setup_script;
    // The object of an object command; empty for the project command.
    std::string object_id;
};
// What the object's ID, name and paths were, so an argument equal to one becomes its placeholder.
struct EarlierObjectFacts {
    std::string id, name;
    std::filesystem::path object, source;
};
struct BuildCommandOffer {
    std::string line, run_in;
    std::string object_id; // a This object only command for this object; empty for Build one object
    std::optional<DiffBuildEnvironment> environment;
    std::vector<std::string> dropped; // what the line cannot carry, in words for the user
    std::string problem;              // set when no line could be made
};
BuildCommandOffer offer_earlier_command(const EarlierLocalCommand&, const std::filesystem::path& project_root,
                                        const EarlierObjectFacts* object);

// --- Launch ---

struct BuildLaunch {
    CommandProposal proposal;
    std::string line;
    std::chrono::minutes timeout{30};
};
// The approved command with its placeholders replaced now, run as cmd.exe /d /s /c "<line>" in Run in,
// with the inherited environment and the derived toolchain variables when they are set. The runner
// needs a local grant for the proposal as before.
BuildLaunch prepare_build_launch(const ApprovedBuildCommand&, const DiffConfiguration&,
                                 const std::filesystem::path& project_root, const SharedBuildUnit* object,
                                 const detail::InheritedEnvironment& inherited = detail::current_process_variable);
std::chrono::minutes build_timeout(const DiffConfiguration&);

// --- After the build ---

struct ObjectFileState {
    bool exists = false;
    std::uintmax_t size = 0;
    std::filesystem::file_time_type written{};
    friend bool operator==(const ObjectFileState&, const ObjectFileState&) = default;
};
ObjectFileState object_file_state(const std::filesystem::path&);
// "Build succeeded, but x.obj in <folder> did not change. ..." when a successful build left the file as it was.
std::optional<std::string> unchanged_object_message(bool succeeded, const ObjectFileState& before,
                                                    const ObjectFileState& after,
                                                    const std::filesystem::path& object_file);
} // namespace diffzilla::build
