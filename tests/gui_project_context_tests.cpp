#include "gui/window.hpp"

#include <QApplication>
#include <QPointer>
#include <QSettings>
#include <QtTest>

using namespace diffzilla::gui;

class ProjectContextTests final : public QObject {
    Q_OBJECT
private slots:
    void retained_context_outlives_window()
    {
        auto window = std::make_unique<MainWindow>();
        auto context = window->project_context();
        QPointer<Session> session = &window->session();
        QCOMPARE(session.data(), &context->session());
        QVERIFY(!session->parent());
        window.reset();
        QVERIFY(session);
        QVERIFY(!context->session().info().loaded);
        context.reset();
        QVERIFY(!session);
    }

    void independent_windows_have_independent_projects()
    {
        MainWindow first, second;
        QVERIFY(first.project_context() != second.project_context());
        QVERIFY(&first.session() != &second.session());
    }
};

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("project-context");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    ProjectContextTests tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "gui_project_context_tests.moc"
