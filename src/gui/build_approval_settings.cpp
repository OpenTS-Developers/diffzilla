#include "build_approval_settings.hpp"
#include "process_environment.hpp"
#include "unit_command_binding.hpp"
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>
#include <QSysInfo>
#include <QUuid>
#include <stdexcept>

namespace diffzilla::gui
{
namespace
{
namespace fs = std::filesystem;
void need(bool good, const char* message)
{
    if (!good)
        throw std::invalid_argument(message);
}
// The JSON record the earlier panel saved for each command. Read only to offer it as a command line.
fs::path local_record_path(const QString& text)
{
#ifdef _WIN32
    return fs::path(text.toStdWString());
#else
    const auto raw = text.toUtf8();
    return fs::path(std::string(raw.constData(), static_cast<std::size_t>(raw.size())));
#endif
}
detail::ProcessEnvironment local_record_environment(bool inherit, const QJsonArray& values)
{
    need(values.size() <= 4096, "Too many environment variables");
    detail::ProcessEnvironment result;
    result.inherit = inherit;
    for (const auto& item : values) {
        need(item.isArray(), "Environment entries must be [name, value] arrays");
        const auto row = item.toArray();
        need(row.size() == 2 && row[0].isString() && (row[1].isNull() || row[1].isString()),
             "Environment entry needs a name and string or null value");
        result.variables.push_back(
            {local_record_path(row[0].toString()).native(),
             row[1].isNull() ? std::nullopt : std::optional{local_record_path(row[1].toString()).native()}});
    }
    return result;
}
std::vector<fs::path> local_record_arguments(const QJsonArray& values)
{
    need(values.size() <= 4096, "Too many command arguments");
    std::vector<fs::path> out;
    for (const auto& value : values) {
        need(value.isString(), "Every argument must be a string");
        out.push_back(local_record_path(value.toString()));
    }
    return out;
}
build::CommandProposal decode_local_record(const QString& root, const QByteArray& raw, std::string& scope, std::string& inputs,
                              std::string& paths, bool& program_override)
{
    const auto require = [](bool valid, const char* detail) {
        if (!valid)
            throw std::invalid_argument(std::string(detail));
    };
    require(raw.size() <= 16 * 1024 * 1024, "The stored build command is too large.");
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(raw, &error);
    require(error.error == QJsonParseError::NoError && document.isObject(), "The stored build command could not be read.");
    const auto row = document.object();
    // The three shapes encode() writes: 1 plain, 3 shared with bound paths, 4 with a captured environment.
    require(row["version"].isDouble() &&
             (row["version"].toDouble() == 1 || row["version"].toDouble() == 3 || row["version"].toDouble() == 4),
         "Invalid stored build version");
    const auto version = row["version"].toInt();
    const bool captured = version >= 4;
    const bool shared = version == 3 || (version == 4 && row.contains("shared_scope"));
    const bool bound_paths = version == 3 || (captured && shared);
    QStringList expected = {"version", "root",      "program",      "cwd",          "arguments",
                            "inherit", "variables", "stdout_limit", "stderr_limit", "tail"};
    if (captured)
        expected += QStringList{"environment_snapshot"};
    if (shared)
        expected += QStringList{"shared_scope", "shared_inputs"};
    if (bound_paths)
        expected += QStringList{"shared_paths", "shared_program_override"};
    require(row.size() == expected.size(), "Invalid stored build fields");
    for (const auto& field : expected)
        require(row.contains(field), "Missing stored build field");
    require(row["root"].isString() && row["root"].toString() == root && row["program"].isString() &&
             row["cwd"].isString() && row["arguments"].isArray() && row["inherit"].isBool() &&
             row["variables"].isArray() && row["tail"].isBool(),
         "Invalid stored build configuration");
    scope.clear();
    inputs.clear();
    paths.clear();
    program_override = false;
    if (shared) {
        require(row["shared_scope"].isString() && row["shared_inputs"].isString(), "Missing shared command binding");
        scope = row["shared_scope"].toString().toUtf8().toStdString();
        inputs = row["shared_inputs"].toString().toUtf8().toStdString();
        require((scope == "all" || scope == "unit") && !inputs.empty() && inputs.size() <= 128 * 1024,
             "Invalid shared command binding");
    }
    if (bound_paths) {
        require(row["shared_paths"].isString() && row["shared_program_override"].isBool(),
             "Missing resolved path binding");
        const auto encoded = row["shared_paths"].toString().toLatin1();
        require(!encoded.isEmpty() && encoded.size() <= 512 * 1024, "Invalid resolved path binding size");
        const auto decoded = QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
        require(!decoded.isEmpty() && decoded.size() <= 256 * 1024 && decoded.toBase64() == encoded,
             "Invalid resolved path binding");
        paths = decoded.toStdString();
        program_override = row["shared_program_override"].toBool();
    }
    build::CommandSpecification specification;
    specification.project_root = local_record_path(root);
    auto& command = specification.process;
    command.executable = local_record_path(row["program"].toString());
    command.working_directory = local_record_path(row["cwd"].toString());
    command.arguments = local_record_arguments(row["arguments"].toArray());
    command.environment = local_record_environment(row["inherit"].toBool(), row["variables"].toArray());
    if (captured) {
        require(!command.environment.inherit && row["environment_snapshot"].isString(),
             "Invalid frozen environment policy");
        const auto encoded = row["environment_snapshot"].toString().toLatin1();
        require(!encoded.isEmpty() && encoded.size() <= 4 * 1024 * 1024, "Invalid frozen environment size");
        const auto decoded = QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
        require(!decoded.isEmpty() && decoded.toBase64() == encoded, "Invalid frozen environment encoding");
        if (const auto failed = detail::read_process_environment_snapshot(
                std::string_view(decoded.constData(), static_cast<std::size_t>(decoded.size())),
                command.environment.snapshot))
            throw std::invalid_argument(failed->message);
    }
    const auto limit = [&](const char* name) {
        const auto value = row[name].toDouble(-1);
        require(row[name].isDouble() && value >= 0 && value <= 16 * 1024 * 1024 && value == static_cast<qint64>(value),
             "Invalid stored output limit");
        return static_cast<std::size_t>(value);
    };
    command.stdout_limit = limit("stdout_limit");
    command.stderr_limit = limit("stderr_limit");
    command.output_policy =
        row["tail"].toBool() ? detail::ProcessOutputPolicy::RetainTail : detail::ProcessOutputPolicy::HardLimit;
    return build::propose_command(std::move(specification));
}
QString key_text(const std::string& key) { return QString::fromUtf8(key.data(), static_cast<qsizetype>(key.size())); }
std::string utf8(const fs::path& path)
{
    const auto bytes = path.u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
build::EarlierLocalCommand earlier_command(const build::CommandProposal& proposal, const QSettings& settings,
                                           const QString& group)
{
    const auto& process = proposal.specification().process;
    build::EarlierLocalCommand command;
    command.program = process.executable;
    command.working_directory = process.working_directory.value_or(fs::path{});
    for (const auto& argument : process.arguments)
        command.arguments.push_back(utf8(argument));
    command.inherit = process.environment.inherit;
    command.frozen_environment = process.environment.snapshot != nullptr;
    for (const auto& variable : process.environment.variables)
        command.variables.emplace_back(utf8(fs::path(variable.name)),
                                       variable.value ? std::optional(utf8(fs::path(*variable.value))) : std::nullopt);
    // A setup script's variables are stored with the command they were captured for.
    const auto script = QJsonDocument::fromJson(settings.value(group + "/setup_script").toByteArray()).object();
    if (!script.isEmpty() && script.value("fingerprint").toString() == QString::fromStdString(proposal.fingerprint()))
        command.setup_script = local_record_path(script.value("script").toString());
    return command;
}
} // namespace
QByteArray build_approval_authority()
{
    static const auto authority = [] {
        auto machine = QSysInfo::machineUniqueId();
        // No persistent identity means no cross-restart approval restoration.
        if (machine.isEmpty())
            machine = QUuid::createUuid().toRfc4122();
        QByteArray input("diffzilla/local-build-approval/v1");
        input.append('\0');
        input.append(machine);
        input.append('\0');
        // Approvals follow the user profile across launches with different build-lock locations.
        input.append(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation).toUtf8());
        return QCryptographicHash::hash(input, QCryptographicHash::Sha256);
    }();
    return authority;
}
QString earlier_build_group(const QString& project_root)
{
    return "localBuild/v1/" +
           QString::fromLatin1(QCryptographicHash::hash(project_root.toUtf8(), QCryptographicHash::Sha256).toHex());
}
std::optional<std::string> SettingsApprovalStore::value(const std::string& key) const
{
    const auto stored = settings_.value(key_text(key));
    if (!stored.isValid())
        return std::nullopt;
    const auto bytes = stored.toByteArray();
    return std::string(bytes.constData(), static_cast<std::size_t>(bytes.size()));
}
void SettingsApprovalStore::set(const std::string& key, const std::string& value)
{
    settings_.setValue(key_text(key), QByteArray(value.data(), static_cast<qsizetype>(value.size())));
}
void SettingsApprovalStore::remove(const std::string& key) { settings_.remove(key_text(key)); }
std::vector<std::string> SettingsApprovalStore::child_keys(const std::string& group) const
{
    settings_.beginGroup(key_text(group));
    const auto keys = settings_.childKeys();
    settings_.endGroup();
    std::vector<std::string> result;
    for (const auto& key : keys)
        result.push_back(key.toUtf8().toStdString());
    return result;
}
bool SettingsApprovalStore::sync()
{
    settings_.sync();
    return settings_.status() == QSettings::NoError;
}
build::BuildApprovals build_approvals(build::BuildApprovalStore& store, const QString& project_root)
{
    const auto authority = build_approval_authority();
    const auto root = project_root.toUtf8().toStdString();
    auto earlier = [project_root](std::string_view text, std::string_view run_in) -> std::optional<std::string> {
        try {
            return build::simple_command_proposal(text, run_in, local_record_path(project_root)).configuration_key();
        } catch (const std::exception&) {
            return std::nullopt;
        }
    };
    return build::BuildApprovals(store, root, std::string(authority.constData(), static_cast<std::size_t>(authority.size())),
                                 std::move(earlier));
}
EarlierBuildCommands read_earlier_build_commands(const QString& project_root)
{
    EarlierBuildCommands result;
    QSettings settings;
    const auto group = earlier_build_group(project_root);
    const auto read = [&](const QString& at) -> std::optional<build::CommandProposal> {
        const auto raw = settings.value(at + "/proposal").toByteArray();
        if (raw.isEmpty())
            return std::nullopt;
        try {
            std::string scope, inputs, paths;
            bool program_override = false;
            auto proposal = decode_local_record(project_root, raw, scope, inputs, paths, program_override);
            // A reviewed shared command comes from [build.all] or [build.unit], which move on their own.
            if (!scope.empty())
                return std::nullopt;
            return proposal;
        } catch (const std::exception& error) {
            result.problems.push_back("A saved build command could not be read: " + QString::fromUtf8(error.what()).left(512));
            return std::nullopt;
        }
    };
    if (const auto proposal = read(group))
        result.project = earlier_command(*proposal, settings, group);
    settings.beginGroup(group + "/unitCommands/v1");
    const auto saved = settings.childGroups();
    settings.endGroup();
    for (const auto& slot : saved) {
        const auto at = group + "/unitCommands/v1/" + slot;
        const auto proposal = read(at);
        if (!proposal)
            continue;
        try {
            // The slot is a hash of the object ID; the binding has the ID itself.
            const auto binding = settings.value(at + "/unit_binding").toByteArray();
            const auto bound = build::restore_unit_command_binding(
                std::string_view(binding.constData(), static_cast<std::size_t>(binding.size())), *proposal);
            auto command = earlier_command(*proposal, settings, at);
            command.object_id = bound.paths().unit.id;
            result.objects.push_back(std::move(command));
        } catch (const std::exception& error) {
            result.problems.push_back("A saved object command could not be read: " +
                                      QString::fromUtf8(error.what()).left(512));
        }
    }
    return result;
}
} // namespace diffzilla::gui
