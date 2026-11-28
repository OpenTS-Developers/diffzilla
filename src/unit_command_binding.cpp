#include "unit_command_binding.hpp"
#include "compile_record_encoding.hpp"
#include "diffzilla/metadata.hpp"
#include "input_path.hpp"
#include "sha256.hpp"
#include <algorithm>
namespace diffzilla::build
{
struct UnitCommandBindingData {
    UnitCommandPaths paths;
    std::string inputs, command, bytes, fingerprint;
};
namespace
{
namespace fs = std::filesystem;
constexpr std::size_t record_limit = 1024 * 1024;
#ifdef _WIN32
constexpr std::string_view prefix = "unit-command-binding/windows/v1";
#else
constexpr std::string_view prefix = "unit-command-binding/posix/v1";
#endif
void need(bool value, const char* message)
{
    if (!value)
        throw std::invalid_argument(message);
}
bool hash_string(std::string_view value)
{
    return value.size() == 64 &&
           std::ranges::all_of(value, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
void frozen(const CommandProposal& command)
{
    const auto& env = command.specification().process.environment;
    need(!env.inherit && env.snapshot != nullptr, "Freeze the complete environment before saving a unit command");
}
void valid_path(const fs::path& path)
{
    need(path.is_absolute() && path.native().size() <= 65536 &&
             path.native().find(fs::path::value_type{}) == path.native().npos,
         "Invalid bound unit-command path");
    for (const auto& part : path)
        need(part != "." && part != "..", "Bound unit-command paths must be resolved");
}
std::string encode(const UnitCommandBindingData& data, std::stop_token stop)
{
    const auto& paths = data.paths;
    validate_metadata_text(paths.unit.id);
    need(!paths.unit.id.empty() && paths.unit.id.size() <= 4096 &&
             std::ranges::none_of(paths.unit.id, [](unsigned char c) { return c < 32 || c == 127; }),
         "Invalid bound unit identity");
    need(hash_string(data.inputs) && hash_string(data.command), "Invalid unit-command input identity");
    need(paths.unit.object.has_value(), "Configure a known unit object path before saving a unit command");
    record_detail::Writer out(prefix, record_limit - 64, stop);
    out.blob(paths.unit.id);
    out.blob(data.inputs);
    out.blob(data.command);
    for (const auto* path : {&paths.project_root, &paths.program, &paths.working_directory}) {
        valid_path(*path);
        out.native(path->native());
    }
    out.integer(paths.unit.source.has_value());
    if (paths.unit.source) {
        valid_path(*paths.unit.source);
        out.native(paths.unit.source->native());
    }
    valid_path(*paths.unit.object);
    out.native(paths.unit.object->native());
    return out.finish();
}
void seal(UnitCommandBindingData& data, std::stop_token stop)
{
    data.bytes = encode(data, stop);
    detail::Sha256 hash;
    for (std::size_t at = 0; at < data.bytes.size(); at += 65536) {
        if (stop.stop_requested())
            throw TaskCancelled{};
        hash.update(std::string_view(data.bytes).substr(at, 65536));
    }
    data.fingerprint = hash.finish();
    data.bytes += data.fingerprint;
}
} // namespace
UnitCommandBinding::UnitCommandBinding(std::shared_ptr<const UnitCommandBindingData> data) : data_(std::move(data)) {}
const UnitCommandPaths& UnitCommandBinding::paths() const noexcept { return data_->paths; }
const std::string& UnitCommandBinding::input_key() const noexcept { return data_->inputs; }
const std::string& UnitCommandBinding::command_fingerprint() const noexcept { return data_->command; }
const std::string& UnitCommandBinding::fingerprint() const noexcept { return data_->fingerprint; }
const std::string& UnitCommandBinding::encoded() const noexcept { return data_->bytes; }
UnitCommandBinding bind_unit_command(const DiffConfiguration& cfg, fs::path root, SharedBuildUnit unit,
                                     const CommandProposal& input, const NativeTaskControl* control)
{
    const auto command = input;
    const auto configuration = cfg;
    detail::task_checkpoint(control);
    frozen(command);
    need(root.native() == command.specification().project_root.native(),
         "Unit command belongs to another project root");
    const auto stop = control ? control->stop_token : std::stop_token{};
    auto data = std::make_shared<UnitCommandBindingData>();
    data->inputs = unit_command_input_key(configuration, unit);
    data->command = command.fingerprint();
    detail::task_progress(control, "unit-command-binding", 0, 4);
    data->paths.unit = resolve_build_unit(configuration, root, std::move(unit), stop);
    need(data->paths.unit.object.has_value(),
         "Choose the objects folder or the path to this object before saving its command");
    detail::task_progress(control, "unit-command-binding", 1, 4);
    data->paths.project_root = detail::ordered_input_path(root, stop);
    detail::task_progress(control, "unit-command-binding", 2, 4);
    data->paths.program = detail::ordered_input_path(command.specification().process.executable, stop);
    detail::task_progress(control, "unit-command-binding", 3, 4);
    data->paths.working_directory =
        detail::ordered_input_path(*command.specification().process.working_directory, stop);
    seal(*data, stop);
    detail::task_progress(control, "unit-command-binding", 4, 4);
    return UnitCommandBinding(std::move(data));
}
UnitCommandBinding restore_unit_command_binding(std::string_view bytes, const CommandProposal& input,
                                                const NativeTaskControl* control)
{
    const auto command = input;
    detail::task_checkpoint(control);
    need(bytes.size() <= record_limit, "Unit-command binding exceeds its byte budget");
    const std::string owned(bytes);
    frozen(command);
    detail::task_progress(control, "unit-command-restore", 0, 1);
    const auto stop = control ? control->stop_token : std::stop_token{};
    need(owned.size() >= 64, "Stored unit binding is truncated");
    const auto payload = std::string_view(owned).substr(0, owned.size() - 64);
    detail::Sha256 checksum;
    for (std::size_t at = 0; at < payload.size(); at += 65536) {
        detail::task_checkpoint(control);
        checksum.update(payload.substr(at, 65536));
    }
    need(checksum.finish() == std::string_view(owned).substr(owned.size() - 64),
         "Stored unit binding checksum differs");
    record_detail::Reader reader(payload, stop);
    reader.prefix(prefix);
    auto data = std::make_shared<UnitCommandBindingData>();
    data->paths.unit.id = reader.blob(4096);
    data->inputs = reader.blob(64);
    data->command = reader.blob(64);
    need(data->command == command.fingerprint(), "Stored unit binding belongs to a different command");
    data->paths.project_root = reader.path(65536);
    data->paths.program = reader.path(65536);
    data->paths.working_directory = reader.path(65536);
    if (reader.integer(1))
        data->paths.unit.source = reader.path(65536);
    data->paths.unit.object = reader.path(65536);
    reader.end();
    seal(*data, stop);
    need(data->bytes == owned, "The saved object command binding is out of its expected form");
    detail::task_progress(control, "unit-command-restore", 1, 1);
    return UnitCommandBinding(std::move(data));
}
void validate_unit_command_binding(const UnitCommandBinding& input, const DiffConfiguration& cfg, fs::path root,
                                   SharedBuildUnit unit, const CommandProposal& command,
                                   const NativeTaskControl* control)
{
    const auto binding = input;
    need(binding.command_fingerprint() == command.fingerprint(), "Unit command changed; review it again");
    need(binding.paths().unit.id == unit.id && binding.input_key() == unit_command_input_key(cfg, unit),
         "Unit build inputs changed; review the unit command again");
    const auto current = bind_unit_command(cfg, std::move(root), std::move(unit), command, control);
    need(current.fingerprint() == binding.fingerprint(),
         "Bound unit command paths changed; review the unit command again");
}
} // namespace diffzilla::build
