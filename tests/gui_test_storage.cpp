#include <QCoreApplication>
#include <QDir>
#include <QSettings>
#include <QTemporaryDir>
#include <QVariant>

namespace {
void initialize_test_storage()
{
    // The test and all its fixtures finish before this directory is removed.
    static const QTemporaryDir storage(QDir::tempPath() + "/diffzilla-gui-XXXXXX");
    if (!storage.isValid())
        qFatal("Cannot create private GUI test storage");
    const auto redirect = [&](const char* variable, const QString& path) {
        if (!qputenv(variable, QDir::toNativeSeparators(path).toLocal8Bit()))
            qFatal("Cannot redirect GUI test storage");
    };
    redirect("TEMP", storage.path());
    redirect("TMP", storage.path());
    redirect("TMPDIR", storage.path());
    redirect("APPDATA", storage.filePath("roaming"));
    redirect("LOCALAPPDATA", storage.filePath("local"));
    redirect("XDG_DATA_HOME", storage.filePath("local"));
    redirect("XDG_CONFIG_HOME", storage.filePath("roaming"));
    redirect("XDG_CACHE_HOME", storage.filePath("cache"));
    redirect("XDG_STATE_HOME", storage.filePath("state"));
    qApp->setProperty("_diffzillaBuildCoordinationLocation", storage.filePath("build-coordination"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, storage.filePath("settings"));
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, storage.filePath("system-settings"));
}
}

Q_COREAPP_STARTUP_FUNCTION(initialize_test_storage)
