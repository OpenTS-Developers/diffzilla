#include "image_locations.hpp"

#include <QDir>
#include <QFileInfo>
#include <QSettings>
#include <QCryptographicHash>
#include <mutex>
#include <map>
#include <atomic>
#ifdef Q_OS_WIN
#include <windows.h>
#endif

#include <stdexcept>

namespace diffzilla::gui {
namespace {

QString normalized_path(const QString& path, bool explain = false)
{
    if (path.trimmed().isEmpty() || path.contains(QChar::Null)) return {};
    try {
        const auto base = std::filesystem::path(QDir::currentPath().toStdU16String());
        const auto resolved = resolve_settings_path(base, path.toUtf8().toStdString());
        return QDir::cleanPath(QString::fromStdU16String(resolved.u16string()));
    } catch (const ValidationError& error) {
        if (explain) throw std::invalid_argument(std::string("Image path you supplied: ") + error.what());
        return {};
    }
}

QString image_key(const QString& digest)
{
    const auto normalized = digest.toLower();
    if (normalized.size() != 64) return {};
    for (const auto c : normalized)
        if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f'))) return {};
    return "images/by-sha256/" + normalized;
}

bool safe_basename(const QString& name)
{
    if (name.isEmpty() || name == "." || name == ".." || name.endsWith('.') || name.endsWith(' ')) return false;
    for (const auto c : name)
        if (c == QChar::Null || c == u'/' || c == u'\\' || c == u':' || c == u'\n' || c == u'\r') return false;
    return true;
}

} // namespace

namespace {
std::atomic<std::uint64_t> network_consent_epoch{0};
QString network_key(const QString& root)
{
    const auto path = QDir::cleanPath(QDir::fromNativeSeparators(root));
    return "networkPaths/v1/" + QCryptographicHash::hash(path.toUtf8(), QCryptographicHash::Sha256).toHex();
}
}
bool network_path(const QString& path)
{
    const auto value = QDir::fromNativeSeparators(path);
    if (value.startsWith("//")) return true;
#ifdef Q_OS_WIN
    if (value.size() >= 3 && value[1] == ':' && value[2] == '/') {
        const auto drive = QDir::toNativeSeparators(value.left(3)).toStdWString();
        return GetDriveTypeW(drive.c_str()) == DRIVE_REMOTE;
    }
#endif
    return false;
}
bool may_probe_network_path(const QSettings& settings, const QString& root, const QString& path)
{
    if(!network_path(path))return true;
    try {
        const auto value=QString::fromUtf8(settings_path(path.toUtf8().toStdString(),DiffSettingsFile::ThisMachine));
        return settings.value(network_key(root)).toStringList().contains(value);
    }catch(const ValidationError&){return false;}
}
void remember_network_path(QSettings& settings, const QString& root, const QString& path)
{
    if (!network_path(path)) return;
    // Syntax is checked before a choice can authorize a probe.
    const auto normalized = QString::fromUtf8(settings_path(path.toUtf8().toStdString(), DiffSettingsFile::ThisMachine));
    auto paths = settings.value(network_key(root)).toStringList();
    if (!paths.contains(normalized)) {
        paths.push_back(normalized);
        settings.setValue(network_key(root), paths);
        ++network_consent_epoch;
    }
}
QStringList blocked_network_paths(const DiffConfiguration& config, const QString& root)
{
    // Keep one entry per project. A settings edit or new consent invalidates it.
    struct Entry { std::string digest; std::uint64_t epoch = ~std::uint64_t{}; QStringList blocked; };
    static std::mutex mutex;
    static std::map<QString, Entry> cache;
    const std::lock_guard lock(mutex);
    auto& entry = cache[root];
    const auto epoch = network_consent_epoch.load();
    if (entry.digest == config.digest() && entry.epoch == epoch) return entry.blocked;
    QSettings settings;
    const auto remembered = settings.value(network_key(root)).toStringList();
    entry = {config.digest(), epoch, {}};
    const auto check = [&](const std::string& value) {
        const auto path = QString::fromUtf8(value);
        if (network_path(path) && !remembered.contains(path) && !entry.blocked.contains(path)) entry.blocked.push_back(path);
    };
    for(const auto& library:config.library_paths())check(library);
    check(config.original()); check(config.rebuilt_root()); check(config.source_root()); check(config.run_in());
    for (const auto& [id, unit] : config.units()) {
        (void)id; check(unit.object_path); check(unit.source_path); check(unit.type_pdb_path);
    }
    const auto& linked = config.linked();
    check(linked.image_path); check(linked.map_path); check(linked.inputs_path); check(linked.resource_inputs_path);
    for (const auto& [scope, command] : config.build_commands()) {
        (void)scope; check(command.program); check(command.directory);
    }
    return entry.blocked;
}
void use_network_path(const DiffConfiguration& config, const QString& root)
{
    QSettings settings;
    const auto paths = blocked_network_paths(config, root);
    if (!paths.isEmpty()) remember_network_path(settings, root, paths.front());
}

QStringList image_location_candidates(const QSettings& settings, const QString& project_root,
                                      const QString& image_name, const QString& image_sha256,
                                      const QString& explicit_path, const QString& environment_path)
{
    if (!explicit_path.isEmpty()) {
        const auto path = normalized_path(explicit_path, true);
        if (path.isEmpty()) throw std::invalid_argument("The supplied image path is empty or contains NUL");
        return {path};
    }
    QStringList result;
    const auto append = [&](const QString& value) {
        const auto path = normalized_path(value);
        if (path.isEmpty()) return;
#ifdef Q_OS_WIN
        constexpr auto sensitivity = Qt::CaseInsensitive;
#else
        constexpr auto sensitivity = Qt::CaseSensitive;
#endif
        if (!result.contains(path, sensitivity)) result.push_back(path);
    };
    const auto identity = image_key(image_sha256);
    if (!identity.isEmpty()) append(settings.value(identity).toString());
    if (!project_root.isEmpty() && safe_basename(image_name)) append(QDir(project_root).filePath(image_name));
    append(environment_path);
    return result;
}

void remember_verified_image_location(QSettings& settings, const QString& image_sha256, const QString& verified_path)
{
    const auto identity = image_key(image_sha256);
    const auto path = normalized_path(verified_path);
    if (identity.isEmpty() || path.isEmpty())
        throw std::invalid_argument("Remembering an image requires its SHA-256 and verified path");
    settings.setValue(identity, path);
}

} // namespace diffzilla::gui
