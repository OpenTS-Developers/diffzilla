#pragma once

#include "diffzilla/model.hpp"
#include "diffzilla/diff_mask.hpp"
#include "diffzilla/diff_mask_rules.hpp"
#include "diffzilla/task.hpp"
#include <map>
#include <filesystem>
#include <memory>
#include <optional>
#include <variant>

namespace diffzilla {
struct DiffUnitSettings {
    std::string object_path, source_path;
    bool complete = false;
    std::string type_pdb_path;
    // This object only: the build command line used for this object in place of [build] object_command.
    std::string build_command;
};
struct DiffLinkedSettings {
    std::string image_path, map_path, inputs_path, resource_inputs_path{};
    bool operator==(const DiffLinkedSettings&) const = default;
};
struct DiffPreferences {
    bool name = true, mapped_address = false, data_value = false;
    bool addend = true, storage = true, type = true, relax_externals = true;
    std::string padding = "ignore";
    bool operator==(const DiffPreferences&) const = default;
};
struct DiffPair {
    StableId id, unit, target;
    std::string base_symbol;
};
struct DiffOwn {
    StableId id;
    std::string object, symbol, note;
};
struct DiffIgnore {
    StableId id, unit, target;
    std::string note;
};
// Shared data only: no environment, executable resolution or approval.
struct DiffBuildCommand {
    std::string program;
    std::vector<std::string> arguments;
    std::string directory = ".";
    friend bool operator==(const DiffBuildCommand&, const DiffBuildCommand&) = default;
};
// Argument templates support {object_id}, {object_name}, {object}, and {source}.
// The former {unit} and {unit_name} spellings are aliases. Double braces escape braces.
// Validation is independent of execution and does not read any filesystem path.
void validate_diff_build_command(const DiffBuildCommand&);
enum class DiffSettingsFile { Shared, ThisMachine };
// [build.environment]: derive VC5 or VC6 variables from an install root at each build. Read from .local/diff.toml only.
struct DiffBuildEnvironment {
    std::string toolchain, root;
    friend bool operator==(const DiffBuildEnvironment&, const DiffBuildEnvironment&) = default;
};
// Syntax only. Neither validation nor joining probes the filesystem.
std::string settings_path(std::string_view value, DiffSettingsFile file);
std::filesystem::path resolve_settings_path(const std::filesystem::path& base, std::string_view value);
enum class DiffSettingsProblemCode { Other, MalformedToml, InvalidPadding, CommentsRemoved };
struct DiffSettingsProblem {
    std::string file;
    std::size_t line = 1;
    std::string message;
    DiffSettingsProblemCode code = DiffSettingsProblemCode::Other;
    std::size_t column = 0;
    std::string object_key;
};
struct DiffConfigurationData;
class DiffConfiguration {
public:
    using Files = std::map<std::string, std::string>;
    DiffConfiguration() noexcept = default;
    bool empty() const noexcept { return !data_; }
    const Files& files() const;
    bool has_shared_files() const noexcept;
    const std::string& local_text() const;
    const std::string& local_problem() const;
    const std::string& local_read_problem() const;
    const std::string& problem() const;
    std::span<const DiffSettingsProblem> problems() const noexcept;
    DiffSettingsFile origin(std::string_view key) const;
    const std::string& digest() const;
    const std::string& comparison_digest() const;
    std::span<const std::string> library_paths() const noexcept;
    std::span<const DiffSettingsProblem> library_path_sources() const noexcept;
    const std::string& command() const;
    const std::string& run_in() const;
    // [build] object_command: Build one object. command() is Build everything.
    const std::string& object_command() const;
    // [build] timeout_minutes, 1 to 1440, when set.
    std::optional<int> build_timeout_minutes() const;
    const std::optional<DiffBuildEnvironment>& build_environment() const;
    const std::map<StableId, DiffUnitSettings>& units() const;
    const std::string& original() const;
    const std::string& source_root() const;
    const std::string& rebuilt_root() const;
    const DiffLinkedSettings& linked() const noexcept;
    const DiffPreferences& preferences() const;
    const std::map<std::string, DiffBuildCommand>& build_commands() const;
    std::span<const DiffPair> pairs() const noexcept;
    std::span<const DiffIgnore> ignored() const noexcept;
    std::span<const DiffOwn> own() const noexcept;
    std::span<const DiffMask> masks() const noexcept;
    const DiffMaskPolicy& mask_policy() const noexcept;
    const DiffMaskRules& mask_rules() const noexcept;
    std::size_t retained_bytes() const noexcept;
    friend bool operator==(const DiffConfiguration& a, const DiffConfiguration& b);
private:
    explicit DiffConfiguration(std::shared_ptr<const DiffConfigurationData> data) : data_(std::move(data)) {}
    std::shared_ptr<const DiffConfigurationData> data_;
    friend DiffConfiguration parse_diff_configuration_core(const Files&, const NativeTaskControl*, DiffSettingsFile);
    friend DiffConfiguration parse_diff_configuration(const Files&, std::string_view, const NativeTaskControl*, const DiffConfiguration*, bool);
    friend DiffConfiguration with_local_text(const DiffConfiguration&, std::string_view, std::string_view);
    friend DiffConfiguration with_effective_preferences(const DiffConfiguration&, const DiffPreferences&);
};

// Accepted filenames only. This does not accept arbitrary files beneath diff/.
bool is_diff_configuration_path(std::string_view path) noexcept;
// Always copies public inputs before validation/progress callbacks. Opaque
// target IDs may dangle: they are stale diff decisions, not mapping corruption.
DiffConfiguration parse_diff_configuration(const DiffConfiguration::Files& files,
    const NativeTaskControl* control = nullptr);

DiffConfiguration parse_diff_configuration(const DiffConfiguration::Files& shared, std::string_view local,
    const NativeTaskControl* control = nullptr);
// Reuse parsed layers only when their raw bytes match the previous configuration.
DiffConfiguration parse_diff_configuration(const DiffConfiguration::Files& shared, std::string_view local,
    const NativeTaskControl* control, const DiffConfiguration* previous, bool from_writer = false);
DiffConfiguration with_local_text(const DiffConfiguration&, std::string_view local);
DiffConfiguration with_local_text(const DiffConfiguration&, std::string_view local, std::string_view problem);
// Comparison-only overrides leave both files and their provenance unchanged.
DiffConfiguration with_effective_preferences(const DiffConfiguration&, const DiffPreferences&);
DiffConfiguration without_local_setting(const DiffConfiguration&, std::string_view key);
// Explicit Settings edits. Components keep object paths containing dots intact.
using DiffSettingValue = std::variant<std::monostate, std::string, bool, std::vector<std::string>>;
DiffConfiguration with_diff_setting(const DiffConfiguration&, const std::vector<std::string>& key,
    const DiffSettingValue&, DiffSettingsFile);
// Return sealed replacements; these do not save files or alter mapping records.
DiffConfiguration with_diff_preferences(const DiffConfiguration& configuration, const DiffPreferences& preferences);
DiffConfiguration with_diff_preferences(const DiffConfiguration& configuration, const DiffPreferences& preferences, DiffSettingsFile target);
DiffConfiguration with_diff_pair(const DiffConfiguration& configuration, std::string_view unit,
    std::string_view target, std::string_view base_symbol);
DiffConfiguration with_diff_pair(const DiffConfiguration& configuration, std::string_view unit,
    std::string_view target, std::string_view base_symbol, DiffSettingsFile destination);

struct DiffBuildPaths {
    std::string source_root, rebuilt_root;
    StableId unit;
    std::string object_path, source_path;
};
DiffConfiguration with_diff_build_paths(const DiffConfiguration&, const DiffBuildPaths&);
DiffConfiguration with_diff_build_paths(const DiffConfiguration&, const DiffBuildPaths&, DiffSettingsFile target);
DiffConfiguration with_diff_linked_paths(const DiffConfiguration&, const DiffLinkedSettings&);
DiffConfiguration with_diff_linked_paths(const DiffConfiguration&, const DiffLinkedSettings&, DiffSettingsFile target);
// Own marks use exact object keys and linkage names, independently of mapping names.
DiffConfiguration with_diff_own(const DiffConfiguration&, std::string_view object, std::string_view symbol, std::string_view note = {});
DiffConfiguration without_diff_own(const DiffConfiguration&, std::string_view object, std::string_view symbol);
// Call only for a reviewed path change. Refuses colliding decisions.
DiffConfiguration rekey_object_decisions(const DiffConfiguration&, std::string_view old_key, std::string_view new_key);
// Change the unit on specific reviewed pairs or masks while preserving their IDs.
DiffConfiguration rekey_reviewed_decisions(const DiffConfiguration&, const std::map<StableId, StableId>& units);

// The unit's declaration that nothing is left to do in it. Reports carry it; it doesn't change a comparison.
DiffConfiguration with_diff_unit_complete(const DiffConfiguration&, const StableId& unit, bool complete);
DiffConfiguration with_diff_unit_complete(const DiffConfiguration&, const StableId& unit, bool complete, DiffSettingsFile target);

DiffConfiguration with_diff_build_command(const DiffConfiguration&, std::string_view scope,
    const DiffBuildCommand&);
DiffConfiguration with_diff_build_command(const DiffConfiguration&, std::string_view scope,
    const DiffBuildCommand&, DiffSettingsFile target);
DiffConfiguration without_diff_build_command(const DiffConfiguration&, std::string_view scope);
DiffConfiguration without_diff_build_command(const DiffConfiguration&, std::string_view scope, DiffSettingsFile target);
// The build command settings the setup window saves together. run_in, object_command and command come
// from one file: This machine when its [build] has command or object_command, else Shared.
struct DiffBuildSetup {
    std::string run_in, object_command, command;
    std::optional<int> timeout_minutes;
    // This object only, by the key of the object's [units] entry. An empty command removes it.
    std::map<std::string, std::string> unit_commands;
    // Always written to .local/diff.toml. Empty removes it.
    std::optional<DiffBuildEnvironment> environment;
};
// Writes the values to the target file and removes [build.all] and [build.unit] there. Saving in Shared
// also removes This machine's run_in, command, object_command, timeout_minutes, the listed objects'
// build_command and its old tables, so the Shared values apply. Empty values are removed.
DiffConfiguration with_diff_build_setup(const DiffConfiguration&, const DiffBuildSetup&, DiffSettingsFile target);
// Where the build command settings come from now; This machine when neither file sets a command.
DiffSettingsFile diff_build_setup_file(const DiffConfiguration&);
// The service may retain shared proposals, but must not change their definition
// or source-root resolution. Formatting and unrelated diff settings may change.
bool same_diff_build_settings(const DiffConfiguration&, const DiffConfiguration&);

DiffConfiguration with_diff_mask(const DiffConfiguration&, DiffMask);
DiffConfiguration with_diff_mask(const DiffConfiguration&, DiffMask, DiffSettingsFile target);
DiffConfiguration without_diff_mask(const DiffConfiguration&, std::string_view id);
DiffConfiguration without_diff_mask(const DiffConfiguration&, std::string_view id, DiffSettingsFile target);
DiffConfiguration with_diff_mask_policy(const DiffConfiguration&, const DiffMaskPolicy&);
DiffConfiguration with_diff_mask_policy(const DiffConfiguration&, const DiffMaskPolicy&, DiffSettingsFile target);
DiffConfiguration with_diff_mask_rules(const DiffConfiguration&, const DiffMaskRules&);
DiffConfiguration with_diff_mask_rules(const DiffConfiguration&, const DiffMaskRules&, DiffSettingsFile target);

} // namespace diffzilla
