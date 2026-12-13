#include "build_approval_settings.hpp"
#include "build_local_records.hpp"
#include "unit_command_binding.hpp"
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>
#include <QSysInfo>
#include <QUuid>

namespace diffzilla::gui
{
namespace
{
namespace fs = std::filesystem;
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
