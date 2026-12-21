#include "build_version.hpp"
#include "window.hpp"
#include "icons.hpp"
#include "theme.hpp"

#include <QApplication>
#include <QCommandLineParser>
#include <QSettings>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTimer>
#include <QVariant>
#include <iostream>

namespace {
// The per-user folder that holds diffzilla's own files is <root>/diffzilla; diffzilla-mcp uses the same rule.
QString user_config_root()
{
#if defined(Q_OS_WIN)
    return qEnvironmentVariable("APPDATA");
#elif defined(Q_OS_MACOS)
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
#else
    return QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
#endif
}
}

int main(int argc, char** argv)
{
    QApplication application(argc, argv);
    // Settings live in <root>/diffzilla/gui.ini, so the organization is "diffzilla" and the application "gui".
    QCoreApplication::setOrganizationName("diffzilla");
    QCoreApplication::setApplicationName("gui");
    QGuiApplication::setApplicationDisplayName("diffzilla");
    QCoreApplication::setApplicationVersion(QString::fromLatin1(diffzilla::build_version()));
    application.setProperty("buildCommit", QString::fromLatin1(diffzilla::build_commit()));
    application.setProperty("buildDate", QString::fromLatin1(diffzilla::build_date()));
    application.setWindowIcon(diffzilla::gui::application_icon());
    QCommandLineParser parser;
    parser.setApplicationDescription("Maps an executable and compares your objects with it");
    parser.addHelpOption(); parser.addVersionOption();
    parser.addPositionalArgument("PROJECT", "Project folder", "[PROJECT]");
    QCommandLineOption image("image", "The original executable (PE32)", "EXE");
    QCommandLineOption smoke("smoke-test", "Verify the deployed GUI starts");
    smoke.setFlags(QCommandLineOption::HiddenFromHelp);
    parser.addOption(image); parser.addOption(smoke); parser.process(application);
    const auto projects = parser.positionalArguments();
    if (projects.size() > 1 || (projects.isEmpty() && parser.isSet(image)) || (parser.isSet(smoke) && !projects.isEmpty())) {
        std::cerr << "Usage: diffzilla-gui [PROJECT] [--image EXE]\n"; return 2;
    }
    QTemporaryDir smoke_settings;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    const auto root = parser.isSet(smoke) ? smoke_settings.path() : user_config_root();
    if (root.isEmpty()) { std::cerr << "Cannot find the per-user settings folder\n"; return 1; }
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, root);
    diffzilla::gui::apply_saved_theme();
    diffzilla::gui::MainWindow window;
    window.show();
    if (!projects.isEmpty()) window.open_project(projects.front(), parser.value(image));
    if (parser.isSet(smoke)) QTimer::singleShot(250, &application, &QCoreApplication::quit);
    return application.exec();
}
