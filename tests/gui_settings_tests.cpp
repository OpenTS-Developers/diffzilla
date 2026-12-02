#include "gui_saved_project.hpp"
#include "diff_fixture.hpp"
#include "gui/symbol_page.hpp"
#include "gui/diff_workspace.hpp"
#include "gui/build_panel.hpp"
#include "gui/build_input_history.hpp"
#include "gui/project_page.hpp"
#include "gui/image_locations.hpp"
#include "gui/linked_exe_page.hpp"
#include "gui/original_pair_window.hpp"
#include "gui/session.hpp"
#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "gui_compare_access.hpp"
#include "path_probe.hpp"
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCompleter>
#include <QDropEvent>
#include <QDir>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QGroupBox>
#include <QScrollArea>
#include <QScrollBar>
#include <QScopeGuard>
#include <QSemaphore>
#include <QSignalBlocker>
#include <QSignalSpy>
#include <QTimer>
#if __has_include("gui/settings_window.hpp")
#include "gui/settings_window.hpp"
#define HAS_SETTINGS 1
#endif
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QMimeData>
#include <QPushButton>
#include <QSettings>
#include <QStandardPaths>
#include <QStatusBar>
#include <QTemporaryDir>
#include <QToolButton>
#include <QtTest>
#include <fstream>
#include <iterator>
using namespace diffzilla;
using namespace diffzilla::gui;
QString path_text(const std::filesystem::path &p)
{
    return QDir::fromNativeSeparators(QString::fromStdU16String(p.u16string()));
}
std::string file_bytes(const std::filesystem::path &path)
{
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
// Every value set twice: Shared in diff.toml and This machine in .local/diff.toml.
DiffConfiguration layered_settings()
{
    return parse_diff_configuration(
        {{"diff.toml", "objects_folder='shared-objects'\nlibrary_paths=['shared.lib']\npadding='report'\n"
                       "[criteria]\ntype=true\n[build]\ncommand='echo shared'\nrun_in='.'\n"
                       "[units.unit]\nobject_path='shared.obj'\n"}},
        "objects_folder='mine'\nlibrary_paths=['mine.lib']\npadding='ignore'\n[criteria]\ntype=false\n"
        "[build]\ncommand='echo mine'\nrun_in='mine'\n[units.unit]\nobject_path='mine.obj'\n");
}
struct PathFixture
{
    QTemporaryDir directory;
    testing::DiffFixture data{native_path(directory.path())};
    Session session;
    std::unique_ptr<SettingsWindow> page;
    explicit PathFixture(DiffConfiguration c = {})
    {
        data.project.diff_configuration = std::move(c);
        data.root = native_path(directory.path()) / "configured";
        save_project_new(data.project, data.root);
        if (!data.project.diff_configuration.local_text().empty())
        {
            std::filesystem::create_directories(data.root / ".local");
            std::ofstream local(data.root / ".local/diff.toml", std::ios::binary);
            local << data.project.diff_configuration.local_text();
        }
        session.open(path_text(data.root), path_text(data.image_path));
        settle();
        page = std::make_unique<SettingsWindow>(session);
        page->show();
    }
    void settle()
    {
        if (!QTest::qWaitFor([&] { return session.info().loaded && !session.busy(); }, 15000))
            throw std::runtime_error("Settings fixture did not settle");
    }
    QLineEdit *field(const QString &name)
    {
        return page->findChild<QLineEdit *>("settings_" + name);
    }
    void file(const QString &name, DiffSettingsFile file)
    {
        page->findChild<QComboBox *>("settingsFile_" + name)
            ->setCurrentIndex(file == DiffSettingsFile::Shared ? 1 : 0);
    }
    void apply(const QString &name)
    {
        page->findChild<QPushButton *>("settingsApply_" + name)->click();
        settle();
    }
    const DiffConfiguration &config()
    {
        return session.info().diff_configuration;
    }
};
// Every Settings page in the application, whichever window it belongs to.
QList<SettingsWindow *> settings_pages()
{
    QList<SettingsWindow *> pages;
    for (auto *widget : QApplication::allWidgets())
        if (auto *page = qobject_cast<SettingsWindow *>(widget))
            pages << page;
    return pages;
}
// The open question Escape or the close button asked about changes that were not applied, if any.
QMessageBox *discard_question(QWidget &page)
{
    for (auto *question : page.findChildren<QMessageBox *>("settingsDiscardQuestion"))
        if (question->isVisible())
            return question;
    return nullptr;
}
// Presses one of the question's buttons; the question is open without a modal loop, so nothing waits here.
void answer_discard_question(QWidget &page, const char *button)
{
    auto *question = discard_question(page);
    if (!question)
        throw std::runtime_error("Settings did not ask about the changes that were not applied");
    question->findChild<QPushButton *>(button)->click();
}
class GuiSettingsTests : public QObject
{
    Q_OBJECT
  private slots:
    void escape_with_a_pending_change_asks_before_discarding()
    {
        PathFixture f;
        const auto before = f.config();
        f.field("source_folder")->setText("typed-source");
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        auto *question = discard_question(*f.page);
        QVERIFY(question);
        QVERIFY(f.page->isVisible());
        QCOMPARE(question->text(), QString("Discard the changes that were not applied?"));
        QCOMPARE(question->windowModality(), Qt::WindowModal);
        QCOMPARE(question->parentWidget(), static_cast<QWidget *>(f.page.get()));
        auto *keep = question->findChild<QPushButton *>("settingsKeepEditing");
        auto *discard = question->findChild<QPushButton *>("settingsDiscardChanges");
        QVERIFY(keep && discard);
        QCOMPARE(keep->text(), QString("Keep editing"));
        QCOMPARE(discard->text(), QString("Discard"));
        QCOMPARE(question->defaultButton(), keep);
        QCOMPARE(question->escapeButton(), static_cast<QAbstractButton *>(keep));
        // A second Escape answers Keep editing, so a stray one does not discard.
        QTest::keyClick(question, Qt::Key_Escape);
        QVERIFY(!discard_question(*f.page));
        QVERIFY(f.page->isVisible());
        QCOMPARE(f.field("source_folder")->text(), QString("typed-source"));
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        answer_discard_question(*f.page, "settingsKeepEditing");
        QVERIFY(f.page->isVisible());
        QCOMPARE(f.field("source_folder")->text(), QString("typed-source"));
        QVERIFY(f.config() == before);
        // The change still waits for OK.
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        answer_discard_question(*f.page, "settingsDiscardChanges");
        QVERIFY(!f.page->isVisible());
        QTest::qWait(20);
        QVERIFY(f.config() == before && !f.session.info().dirty);
        f.page->show();
        QVERIFY(f.field("source_folder")->text().isEmpty());
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        QVERIFY(!discard_question(*f.page));
        QVERIFY(!f.page->isVisible());
    }
    void the_close_button_with_a_pending_change_asks_before_discarding()
    {
        PathFixture f;
        const auto before = f.config();
        f.page->findChild<QCheckBox *>("settingsCriterion_type")->click();
        QVERIFY(!f.page->close());
        QVERIFY(discard_question(*f.page));
        QVERIFY(f.page->isVisible());
        answer_discard_question(*f.page, "settingsKeepEditing");
        QVERIFY(f.page->isVisible());
        QCOMPARE(f.page->findChild<QCheckBox *>("settingsCriterion_type")->isChecked(), !before.preferences().type);
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QTRY_VERIFY(!f.page->isVisible());
        f.settle();
        QCOMPARE(f.config().preferences().type, !before.preferences().type);
        f.page->show();
        f.page->findChild<QCheckBox *>("settingsCriterion_type")->click();
        const auto applied = f.config();
        QVERIFY(!f.page->close());
        answer_discard_question(*f.page, "settingsDiscardChanges");
        QVERIFY(!f.page->isVisible());
        QTest::qWait(20);
        QVERIFY(f.config() == applied);
        f.page->show();
        QCOMPARE(f.page->findChild<QCheckBox *>("settingsCriterion_type")->isChecked(), applied.preferences().type);
    }
    // Another mapping change that runs, such as Save or a Create module apply, does not let Escape discard typed
    // changes without the question; only OK's own change closes at once.
    void escape_while_another_change_runs_still_asks()
    {
        PathFixture f;
        f.field("source_folder")->setText("typed-source");
        const auto other = with_diff_setting(f.config(), {"criteria", "type"}, true, DiffSettingsFile::Shared);
        f.session.update_diff_configuration(other, f.session.info().generation);
        QVERIFY(f.session.busy());
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        QVERIFY(discard_question(*f.page));
        QVERIFY(f.page->isVisible());
        answer_discard_question(*f.page, "settingsKeepEditing");
        f.settle();
        QVERIFY(f.config().preferences().type);
        QCOMPARE(f.field("source_folder")->text(), QString("typed-source"));
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QVERIFY(f.session.busy());
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        QVERIFY(!discard_question(*f.page));
        QVERIFY(!f.page->isVisible());
        f.settle();
    }
    // While This machine's file changed on disk and is not reloaded, its rows cannot be set, and the problems area
    // has the mapper's Reload.
    void a_changed_local_file_offers_reload_and_blocks_this_machine_rows()
    {
        const auto configuration = with_diff_setting(DiffConfiguration{}, {"source_folder"}, std::string("."),
                                                     DiffSettingsFile::ThisMachine);
        PathFixture f(configuration);
        auto *reload = f.page->findChild<QPushButton *>("settingsReload");
        auto *apply = f.page->findChild<QPushButton *>("settingsApply_objects_folder");
        QVERIFY(reload && apply);
        QVERIFY(!reload->isVisible());
        QVERIFY(apply->isEnabled());
        QCOMPARE(f.page->findChild<QPushButton *>("settingsRefresh")->text(), QString("Check paths again"));
        {
            std::ofstream local(f.data.root / ".local/diff.toml", std::ios::binary);
            local << "source_folder='changed'\n";
        }
        f.session.check_external_changes(true);
        QTRY_VERIFY_WITH_TIMEOUT(f.session.info().local_stale && !f.session.busy(), 15000);
        QTRY_VERIFY(reload->isVisible());
        QCOMPARE(reload->text(), QString("Reload them"));
        QVERIFY(f.page->findChild<QLabel *>("settingsProblems")->text().contains("changed on disk"));
        QVERIFY(!apply->isEnabled());
        QCOMPARE(f.page->findChild<QLabel *>("settingsSaved_objects_folder")->text(),
                 QString("Changed on disk (.local/diff.toml); reload first."));
        f.field("objects_folder")->setText("typed-objects");
        QVERIFY(!apply->isEnabled());
        QVERIFY(apply->toolTip().contains("Reload them"));
        f.field("objects_folder")->clear();
        QTimer::singleShot(0, f.page.get(), [&f] {
            if (auto *question = f.page->findChild<QMessageBox *>("reloadProjectConfirmation"))
                question->done(QMessageBox::Discard);
        });
        reload->click();
        QTRY_VERIFY_WITH_TIMEOUT(!f.session.info().local_stale && !f.session.busy(), 15000);
        QCOMPARE(f.config().source_root(), std::string("changed"));
        QTRY_VERIFY(!reload->isVisible());
        QTRY_VERIFY(apply->isEnabled());
    }
    // The problems box is as tall as its text for a few problems, grows up to the cap, then scrolls. The Reload
    // button stays at the top of the row.
    void the_problems_box_fits_its_text_up_to_the_cap()
    {
        PathFixture f(with_diff_setting(DiffConfiguration{}, {"source_folder"}, std::string("."),
                                        DiffSettingsFile::ThisMachine));
        auto *area = f.page->findChild<QScrollArea *>("settingsProblemsArea");
        auto *problems = f.page->findChild<QLabel *>("settingsProblems");
        auto *reload = f.page->findChild<QPushButton *>("settingsReload");
        QVERIFY(area && problems && reload);
        const auto fitted = [&] {
            const int frame = 2 * area->frameWidth();
            return problems->heightForWidth(area->width() - frame) + frame;
        };
        f.page->set_project_problems("The project changed on disk. Reload the saved project before saving.");
        QTRY_VERIFY(area->isVisible());
        QTRY_COMPARE(area->height(), fitted());
        QVERIFY(area->height() < ui::text_panel_height);
        QVERIFY(!area->verticalScrollBar()->isVisible());
        QStringList many;
        for (int n = 0; n < 40; ++n)
            many << QString("Problem %1 in the settings file.").arg(n + 1);
        f.page->set_project_problems(many.join('\n'));
        QTRY_COMPARE(area->height(), ui::text_panel_height);
        QTRY_VERIFY(area->verticalScrollBar()->isVisible());
        f.page->set_project_problems("One problem.");
        QTRY_COMPARE(area->height(), fitted());
        QVERIFY(area->height() < ui::text_panel_height);
        // This machine's file changed on disk: Reload shows, at the top of the row beside the one line.
        f.page->set_project_problems({});
        {
            std::ofstream local(f.data.root / ".local/diff.toml", std::ios::binary);
            local << "source_folder='changed'\n";
        }
        f.session.check_external_changes(true);
        QTRY_VERIFY_WITH_TIMEOUT(f.session.info().local_stale && !f.session.busy(), 15000);
        QTRY_VERIFY(reload->isVisible());
        QCOMPARE(problems->text().count('\n'), 0);
        QTRY_COMPARE(area->height(), fitted());
        QVERIFY(area->height() < ui::text_panel_height);
        QCOMPARE(reload->geometry().top(), area->geometry().top());
    }
    // The object choice is filled again only when the objects change, not on every mapping edit while Settings is open.
    void the_object_choice_is_filled_again_only_when_the_objects_change()
    {
        PathFixture f;
        auto *choice = f.page->findChild<QComboBox *>("settingsObjectChoice");
        QVERIFY(choice && choice->count() > 0);
        QSignalSpy removed(choice->model(), &QAbstractItemModel::rowsRemoved);
        QSignalSpy inserted(choice->model(), &QAbstractItemModel::rowsInserted);
        const auto other = with_diff_setting(f.config(), {"criteria", "type"}, true, DiffSettingsFile::Shared);
        f.session.update_diff_configuration(other, f.session.info().generation);
        f.settle();
        QVERIFY(f.config().preferences().type);
        QCOMPARE(removed.count(), 0);
        QCOMPARE(inserted.count(), 0);
        const auto id = f.session.info().module_summaries.front().id;
        f.session.rename_module(id, "Renamed", "renamed.obj");
        f.settle();
        QTRY_VERIFY(choice->findText("renamed.obj") >= 0);
        QVERIFY(removed.count() > 0);
    }
    void closing_with_nothing_pending_does_not_ask()
    {
        PathFixture f;
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        QVERIFY(!discard_question(*f.page));
        QVERIFY(!f.page->isVisible());
        f.page->show();
        QVERIFY(f.page->close());
        QVERIFY(!discard_question(*f.page));
        QVERIFY(!f.page->isVisible());
    }
    void cancel_and_ok_never_ask()
    {
        PathFixture f;
        const auto before = f.config();
        f.field("source_folder")->setText("typed-source");
        f.page->findChild<QPushButton *>("settingsCancel")->click();
        QVERIFY(!discard_question(*f.page));
        QVERIFY(!f.page->isVisible());
        QTest::qWait(20);
        QVERIFY(f.config() == before);
        f.page->show();
        QVERIFY(f.field("source_folder")->text().isEmpty());
        f.field("source_folder")->setText("typed-source");
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QVERIFY(!discard_question(*f.page));
        QTRY_VERIFY(!f.page->isVisible());
        f.settle();
        QVERIFY(!discard_question(*f.page));
        QCOMPARE(f.config().source_root(), std::string("typed-source"));
    }
    // Choosing an original on a network path approves the path only when the image is attached.
    void a_refused_original_leaves_its_network_path_unapproved()
    {
        QSettings settings;
        // main() sends the settings to the test's own folder.
        QCOMPARE(settings.format(), QSettings::IniFormat);
        PathFixture f;
        const QString network = "//synthetic.invalid/share/refused-original.exe";
        QVERIFY(network_path(network));
        QVERIFY(!may_probe_network_path(settings, f.session.info().root, network));
        bool done = false;
        QString error;
        f.session.attach_image(network, [&](const QString &result) {
            error = result;
            done = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(done, 60000);
        f.settle();
        QVERIFY(!error.isEmpty());
        QVERIFY(!may_probe_network_path(settings, f.session.info().root, network));
        // A local image that is accepted still attaches.
        done = false;
        error.clear();
        f.session.attach_image(path_text(f.data.image_path), [&](const QString &result) {
            error = result;
            done = true;
        });
        QTRY_VERIFY(done);
        QVERIFY2(error.isEmpty(), qPrintable(error));
    }
    void invalid_path_edits_cannot_be_applied()
    {
        PathFixture fixture;
        const auto configuration = fixture.config();
        const QString invalid = "?:/missing<path>";
        for (const auto* key : {"original", "objects_folder", "source_folder"}) {
            const QString field_name = key;
            auto* field = fixture.field(field_name);
            auto* apply = fixture.page->findChild<QPushButton*>("settingsApply_" + field_name);
            auto* message = fixture.page->findChild<QLabel*>("settingsResolved_" + field_name);
            field->setText(invalid);
            QVERIFY(field->property("invalidInput").toBool());
            QVERIFY(!apply->isEnabled());
            QVERIFY(message->text().contains("Choose another path."));
            QVERIFY(fixture.config() == configuration);
            field->setText("corrected");
            QVERIFY(!field->property("invalidInput").toBool());
            QVERIFY(apply->isEnabled());
        }
        auto* library = fixture.page->findChild<QLineEdit*>("settingsLibraryPath");
        library->setText(invalid);
        QVERIFY(library->property("invalidInput").toBool());
        QVERIFY(!fixture.page->findChild<QPushButton*>("settingsLibraryAdd")->isEnabled());
        auto* run_in = fixture.page->findChild<QLineEdit*>("settingsBuildRunIn");
        run_in->setText(invalid);
        QVERIFY(run_in->property("invalidInput").toBool());
        QVERIFY(!fixture.page->findChild<QPushButton*>("settingsBuildApply")->isEnabled());
        QVERIFY(fixture.config() == configuration);
    }
    void file_history_is_project_scoped_and_ends_when_the_project_closes()
    {
        QString root;
        const QString line = "echo unique-project-file-history";
        {
            PathFixture first(with_diff_setting({}, {"build", "command"}, line.toStdString(), DiffSettingsFile::Shared));
            root = first.session.info().root;
            QVERIFY(build_input_history(root).commands.contains(line));
            PathFixture other;
            auto *field = other.page->findChild<QLineEdit *>("settingsBuildCommand");
            QTest::keyClicks(field, line);
            QCOMPARE(field->property("chosenHere").toString(), line);
            QVERIFY(build_input_history(root).commands.contains(line));
        }
        QVERIFY(!build_input_history(root).commands.contains(line));
    }
    void explicit_empty_run_in_shows_its_saved_location()
    {
        for (const auto file : {DiffSettingsFile::Shared, DiffSettingsFile::ThisMachine}) {
            auto config = with_diff_setting({}, {"build", "command"}, std::string("echo harmless"), file);
            config = with_diff_setting(config, {"build", "run_in"}, std::string{}, file);
            PathFixture f(config);
            const auto label = f.page->findChild<QLabel *>("settingsBuildSaved")->text();
            QVERIFY(label.contains(file == DiffSettingsFile::Shared ? "Run in: Set in Shared"
                                                                    : "Run in: Set on This machine"));
        }
    }
    // OK and Apply change the project and Save writes the files, so no row claims a file write. "Apply or OK sets it"
    // shows only while a draft waits for that row.
    void unset_values_do_not_claim_a_saved_file()
    {
        PathFixture f;
        auto *path = f.page->findChild<QLabel *>("settingsSaved_objects_folder");
        QCOMPARE(path->text(), QString("Not set"));
        QCOMPARE(f.page->findChild<QLabel *>("settingsResolved_objects_folder")->text(), QString("Not set"));
        QCOMPARE(f.page->findChild<QPushButton *>("settingsShared_objects_folder")->toolTip(),
                 QString("No value is set."));
        f.field("objects_folder")->setText("typed-objects");
        QCOMPARE(path->text(), QString("Not set; Apply or OK sets it in This machine (.local/diff.toml)"));
        f.field("objects_folder")->clear();
        QCOMPARE(path->text(), QString("Not set"));
        auto *build = f.page->findChild<QLabel *>("settingsBuildSaved");
        QCOMPARE(build->text(), QString("Command: Not set\nRun in: Not set"));
        f.page->findChild<QLineEdit *>("settingsBuildCommand")->setText("echo typed");
        QCOMPARE(build->text(), QString("Command: Not set; Apply or OK sets it in This machine (.local/diff.toml)\nRun in: Not set"));
        f.page->findChild<QLineEdit *>("settingsBuildRunIn")->setText("typed-folder");
        QVERIFY2(build->text().endsWith("Run in: Not set; Apply or OK sets it in This machine (.local/diff.toml)"),
                 qPrintable(build->text()));
        auto *library = f.page->findChild<QLabel *>("settingsLibraryStatus");
        QCOMPARE(library->text(), QString("Not set"));
        f.page->findChild<QLineEdit *>("settingsLibraryPath")->setText("typed.lib");
        f.page->findChild<QPushButton *>("settingsLibraryAdd")->click();
        QVERIFY2(library->text().startsWith("Not set; Apply or OK sets it in "), qPrintable(library->text()));
        for (auto *label : f.page->findChildren<QLabel *>())
            QVERIFY2(!label->text().contains("Saved") && !label->text().contains("saves"), qPrintable(label->text()));
        for (const auto file : {DiffSettingsFile::Shared, DiffSettingsFile::ThisMachine})
        {
            auto c = with_diff_setting({}, {"library_paths"}, std::vector<std::string>{}, file);
            PathFixture empty(c);
            const auto saved = empty.page->findChild<QLabel *>("settingsLibraryStatus")->text();
            QCOMPARE(saved, file == DiffSettingsFile::Shared ? QString("Set in Shared (diff.toml)")
                                                             : QString("Set on This machine (.local/diff.toml)"));
        }
    }
    void settings_build_undo_cannot_restore_program_supplied_text()
    {
        auto config = with_diff_setting({}, {"build", "command"}, std::string("echo harmless & echo suffix"),
                                        DiffSettingsFile::ThisMachine);
        config = with_diff_setting(config, {"build", "run_in"}, std::string("from-file"),
                                   DiffSettingsFile::ThisMachine);
        PathFixture f(config);
        for (const auto *name : {"settingsBuildCommand", "settingsBuildRunIn"})
        {
            auto *field = f.page->findChild<QLineEdit *>(name);
            field->selectAll();
            QTest::keyClick(field, Qt::Key_Delete);
            QTest::keyClick(field, Qt::Key_Z, Qt::ControlModifier);
            QVERIFY2(field->text().isEmpty(), name);
            QVERIFY(!field->isUndoAvailable() && !field->isRedoAvailable());
        }
        PathFixture empty(
            parse_diff_configuration({{"diff.toml", "[build]\ncommand='echo harmless'\nrun_in=''\n"}}));
        auto *field = empty.page->findChild<QLineEdit *>("settingsBuildRunIn");
        QTest::keyClicks(field, "discard");
        field->selectAll();
        QTest::keyClick(field, Qt::Key_Delete);
        const QString new_path = "//synthetic.invalid/share/new-typed";
        QTest::keyClicks(field, new_path);
        QCOMPARE(field->property("chosenHere").toString(), new_path);
        QSettings settings;
        QVERIFY(!may_probe_network_path(settings, path_text(empty.data.root), new_path));
        empty.page->findChild<QComboBox *>("settingsBuildFile")->setCurrentIndex(0);
        empty.page->findChild<QPushButton *>("settingsBuildApply")->click();
        empty.settle();
        QCOMPARE(empty.config().run_in(), new_path.toStdString());
        QVERIFY(may_probe_network_path(settings, path_text(empty.data.root), new_path));
    }
    void settings_run_in_file_routes_never_authorize_network()
    {
        for (const auto *route :
             {"undo", "paste", "drop", "input-method", "autocomplete", "menu-undo", "menu-redo"})
        {
            const QString network = "//synthetic.invalid/share/settings-run";
            auto config = with_diff_setting({}, {"build", "command"}, std::string("echo harmless"),
                                            DiffSettingsFile::ThisMachine);
            config = with_diff_setting(config, {"build", "run_in"}, network.toStdString(),
                                       DiffSettingsFile::ThisMachine);
            PathFixture f(config);
            auto *field = f.page->findChild<QLineEdit *>("settingsBuildRunIn");
            field->setFocus();
            field->selectAll();
            QTest::keyClick(field, Qt::Key_Delete);
            if (QString(route) == "undo")
            {
                QTest::keyClick(field, Qt::Key_Z, Qt::ControlModifier);
                if (field->text().isEmpty())
                    QTest::keyClicks(field, network);
            }
            else if (QString(route) == "paste")
            {
                QApplication::clipboard()->setText(network);
                field->paste();
            }
            else if (QString(route) == "input-method")
            {
                QInputMethodEvent event;
                event.setCommitString(network);
                QApplication::sendEvent(field, &event);
            }
            else if (QString(route) == "drop")
            {
                QMimeData data;
                data.setText(network);
                QDragEnterEvent enter(QPoint(2, 2), Qt::CopyAction, &data, Qt::LeftButton, Qt::NoModifier);
                QApplication::sendEvent(field, &enter);
                QDropEvent drop(QPointF(2, 2), Qt::CopyAction, &data, Qt::LeftButton, Qt::NoModifier);
                QApplication::sendEvent(field, &drop);
            }
            else if (QString(route) == "autocomplete")
            {
                auto *completer = new QCompleter(QStringList{network}, field);
                field->setCompleter(completer);
                QApplication::processEvents();
                QMetaObject::invokeMethod(completer, "activated", Qt::DirectConnection,
                                          Q_ARG(QString, network));
                field->setCompleter(nullptr);
            }
            else
            {
                QTest::keyClicks(field, network);
                if (QString(route) == "menu-redo")
                    field->undo();
                auto menu = std::unique_ptr<QMenu>(field->createStandardContextMenu());
                for (auto *action : menu->actions())
                    if (action->text().contains(QString(route) == "menu-redo" ? "Redo" : "Undo"))
                    {
                        action->trigger();
                        break;
                    }
                if (field->text().isEmpty())
                    QTest::keyClicks(field, network);
            }
            QCOMPARE(field->text(), network);
            f.page->findChild<QPushButton *>("settingsBuildApply")->click();
            f.settle();
            QSettings settings;
            QVERIFY2(!may_probe_network_path(settings, f.session.info().root, network), route);
        }
    }
    void a_file_value_seen_before_the_build_panel_still_requires_review()
    {
        const auto original = with_diff_setting({}, {"build", "command"}, std::string("echo earlier-file"),
                                                DiffSettingsFile::Shared);
        PathFixture f(original);
        const auto changed = with_diff_setting(f.config(), {"build", "command"},
                                               std::string("echo later-settings"), DiffSettingsFile::Shared);
        f.session.update_diff_configuration(changed, f.session.info().generation);
        f.settle();
        f.session.undo();
        f.settle();
        f.session.redo();
        f.settle();
        BuildPanel panel(path_text(f.data.root), [] { return false; });
        BuildProjectContext context;
        context.configuration = f.config();
        context.settings_unsaved = true;
        panel.set_project_context(context);
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        command->clear();
        QTest::keyClicks(command, "echo earlier-file");
        bool asked = false;
        QTimer::singleShot(0, &panel, [&] {
            if (auto *review = panel.findChild<QDialog *>("simpleBuildReview"))
            {
                asked = true;
                QCOMPARE(review->findChild<QLabel *>("simpleBuildOrigin")->text(),
                         QString("Shared settings"));
                review->reject();
            }
        });
        panel.run();
        QVERIFY(asked);
        QVERIFY(!panel.running());
    }
    void refused_async_apply_preserves_each_pending_editor()
    {
        for (const auto *kind : {"path", "library", "build"})
        {
            PathFixture f;
            QPushButton *apply = nullptr;
            if (QString(kind) == "path")
            {
                f.field("objects_folder")->setText("pending-objects");
                apply = f.page->findChild<QPushButton *>("settingsApply_objects_folder");
            }
            else if (QString(kind) == "library")
            {
                f.page->findChild<QLineEdit *>("settingsLibraryPath")->setText("pending.lib");
                f.page->findChild<QPushButton *>("settingsLibraryAdd")->click();
                apply = f.page->findChild<QPushButton *>("settingsLibraryApply");
            }
            else
            {
                f.page->findChild<QLineEdit *>("settingsBuildCommand")->setText("echo pending");
                f.page->findChild<QLineEdit *>("settingsBuildRunIn")->setText("pending-run");
                apply = f.page->findChild<QPushButton *>("settingsBuildApply");
            }
            bool submit = true;
            connect(&f.session, &Session::busyChanged, f.page.get(), [&](bool busy) {
                if (!busy && std::exchange(submit, false))
                    apply->click();
            });
            QSignalSpy errors(&f.session, &Session::errorOccurred);
            f.session.rename_module("unit", "Renamed", "renamed.obj");
            QTRY_VERIFY(!errors.isEmpty() && !f.session.busy());
            QVERIFY(f.page->findChild<QLabel *>("settingsMessage")->text().contains("changed on an out-of-date project"));
            QVERIFY(f.config().rebuilt_root().empty() && f.config().library_paths().empty() &&
                    f.config().command().empty());
            if (QString(kind) == "path")
                QCOMPARE(f.field("objects_folder")->text(), QString("pending-objects"));
            else if (QString(kind) == "library")
            {
                auto *list = f.page->findChild<QListWidget *>("settingsLibraries");
                QCOMPARE(list->count(), 1);
                QCOMPARE(list->item(0)->data(Qt::UserRole).toString(), QString("pending.lib"));
            }
            else
            {
                QCOMPARE(f.page->findChild<QLineEdit *>("settingsBuildCommand")->text(),
                         QString("echo pending"));
                QCOMPARE(f.page->findChild<QLineEdit *>("settingsBuildRunIn")->text(),
                         QString("pending-run"));
            }
            f.session.undo();
            f.settle();
            QCOMPARE(f.session.info().module_summaries[0].object_path, QString("unit.obj"));
        }
    }
    void apply_retains_draft_until_the_session_acknowledges_it()
    {
        PathFixture f;
        f.field("objects_folder")->setText("pending-objects");
        f.page->findChild<QPushButton *>("settingsApply_objects_folder")->click();
        QCOMPARE(f.field("objects_folder")->text(), QString("pending-objects"));
        f.settle();
        QCOMPARE(f.config().rebuilt_root(), std::string("pending-objects"));
        QCOMPARE(f.field("objects_folder")->text(), QString("pending-objects"));
        auto *command = f.page->findChild<QLineEdit *>("settingsBuildCommand");
        command->setText("echo pending");
        f.page->findChild<QPushButton *>("settingsBuildApply")->click();
        QCOMPARE(command->text(), QString("echo pending"));
        f.settle();
        QCOMPARE(f.config().command(), std::string("echo pending"));
    }
    void hidden_page_does_no_refresh_or_path_probe()
    {
        PathFixture f(
            with_diff_setting({}, {"rebuilt_root"}, std::string("objects"), DiffSettingsFile::Shared));
        f.page->hide();
        static unsigned probes;
        probes = 0;
        detail::path_probe_observer = +[](const std::filesystem::path &) { ++probes; };
        struct Reset
        {
            ~Reset()
            {
                detail::path_probe_observer = nullptr;
            }
        } reset;
        f.session.rename_module("unit", "Renamed", "renamed.obj");
        f.settle();
        QCOMPARE(probes, 0u);
        f.field("objects_folder")->setText("another");
        QCOMPARE(probes, 0u);
        f.page->show();
        QTRY_VERIFY(probes > 0);
        probes = 0;
        f.field("objects_folder")->setText("typing");
        f.page->findChild<QLineEdit *>("settingsBuildRunIn")->setText("typing");
        QCOMPARE(probes, 0u);
    }
    void child_entry_points_reuse_the_project_window_page()
    {
        PathFixture f;
        QWidget host;
        QWidget child(&host);
        auto *first = open_settings(f.session, &host);
        auto *second = open_settings(f.session, &child);
        QCOMPARE(first, second);
        QCOMPARE(host.findChildren<SettingsWindow *>().size(), 1);
    }
    void settings_fix_buttons_only_accompany_their_problem()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        auto *fix = mapper.findChild<QPushButton *>("matchOpenSettings");
        QVERIFY(fix && !fix->isVisible());
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        mapper.findChild<QAction *>("refreshMatchScoresAction")->trigger();
        QTRY_VERIFY(fix->isVisible());
        QVERIFY(mapper.findChild<QLabel *>("matchScoreStatus")->text().contains("Choose the objects folder"));
        QTest::mouseClick(fix, Qt::LeftButton);
        auto *page = mapper.findChild<SettingsWindow *>("settingsWindow");
        QVERIFY(page && page->isVisible());
        page->hide();
        for (const auto *entry : {"showDiffAction", "showImageDiffAction", "showLinkedDiffAction"})
            mapper.findChild<QAction *>(entry)->trigger();
        auto *image = mapper.comparison_workspace()->findChild<QPushButton *>("imageDiffBannerSettings");
        auto *linked = mapper.comparison_workspace()->findChild<QPushButton *>("linkedDiffBannerSettings");
        mapper.findChild<QAction *>("showImageDiffAction")->trigger();
        QTRY_VERIFY(image->isVisible());
        mapper.findChild<QAction *>("showLinkedDiffAction")->trigger();
        QVERIFY(!linked->isVisible());
    }
    void build_fields_show_both_saved_files()
    {
        auto c =
            with_diff_setting({}, {"build", "command"}, std::string("echo shared"), DiffSettingsFile::Shared);
        c = with_diff_setting(c, {"build", "run_in"}, std::string("mine"), DiffSettingsFile::ThisMachine);
        PathFixture f(c);
        const auto label = f.page->findChild<QLabel *>("settingsBuildSaved")->text();
        QVERIFY(label.contains("Command: Set in Shared (diff.toml)"));
        QVERIFY2(label.endsWith("Run in: Not set"), qPrintable(label));
        QVERIFY(f.config().run_in().empty());
        QCOMPARE(f.config().local_text(),c.local_text());
    }
    void original_browse_checks_the_image_without_saving_a_setting()
    {
        PathFixture f;
        const auto wrong = path_text(f.data.root / "wrong.exe");
        QVERIFY(QFile::copy(path_text(f.data.image_path), wrong));
        {
            QFile file(wrong);
            QVERIFY(file.open(QIODevice::Append));
            file.write("different bytes");
        }
        QSignalSpy errors(&f.session, &Session::errorOccurred);
        QTimer::singleShot(0, f.page.get(), [&] {
            if (auto *chooser = f.page->findChild<QFileDialog *>())
            {
                chooser->selectFile(wrong);
                QMetaObject::invokeMethod(chooser, "accept", Qt::DirectConnection);
            }
        });
        f.page->findChild<QPushButton *>("settingsBrowse_original")->click();
        QTRY_VERIFY(!errors.isEmpty());
        QVERIFY2(!f.page->findChild<QLabel *>("settingsMessage")->text().isEmpty(),
                 "The image refusal must stay visible on Settings.");
        QVERIFY(f.config().original().empty());
        QVERIFY(!f.session.info().dirty);
        QVERIFY(!std::filesystem::exists(f.data.root / ".local/diff.toml"));
    }
    void explicit_units_keep_their_own_paths_and_pending_edits()
    {
        QTemporaryDir directory;
        testing::DiffFixture fixture(native_path(directory.path()));
        fixture.project.schema_version = 2;
        fixture.project.comparison_units = {{"tu-main", "unit", "Main", "unit.obj", {}, {}, {}},
                                            {"tu-other", "unit", "Other", "other.obj", {}, {}, {}}};
        fixture.project.diff_configuration =
            parse_diff_configuration({{"diff.toml", "[units.tu-main]\nobject_path='shared-main.obj'\n[units."
                                                    "tu-other]\nsource_path='other.cpp'\n"}});
        fixture.root = native_path(directory.path()) / "explicit-units";
        save_project_new(fixture.project, fixture.root);
        std::filesystem::create_directories(fixture.root / ".local");
        {
            std::ofstream local(fixture.root / ".local/diff.toml");
            local << "[units.tu-main]\nobject_path='mine.obj'\n";
        }
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        SettingsWindow page(session);
        page.show();
        auto *field = page.findChild<QLineEdit *>("settings_tu-main_object_path");
        QVERIFY(field);
        QCOMPARE(field->text(), QString("mine.obj"));
        auto *other = page.findChild<QLineEdit *>("settings_tu-other_source_path");
        QVERIFY(other);
        QCOMPARE(other->text(), QString("other.cpp"));
        field->setText("pending.obj");
        session.rename_module("unit", "Renamed", "renamed.obj");
        QTRY_VERIFY(!session.busy());
        QCOMPARE(field->text(), QString("pending.obj"));
        page.findChild<QPushButton *>("settingsApply_tu-main_object_path")->click();
        QTRY_VERIFY(!session.busy());
        QCOMPARE(session.info().object_settings->units.at("tu-main").object_path, std::string("pending.obj"));
        QCOMPARE(session.info().object_settings->units.at("tu-other").source_path, std::string("other.cpp"));
        session.undo();
        QTRY_VERIFY(!session.busy());
        QCOMPARE(session.info().object_settings->units.at("tu-main").object_path, std::string("mine.obj"));
        QCOMPARE(session.info().module_summaries[0].object_path, QString("renamed.obj"));
    }
    void an_existing_absolute_shared_path_is_shown_and_kept()
    {
        const auto c = parse_diff_configuration(
            {{"diff.toml", "schema_version=1\nobjects_folder='Q:/shared-objects'\n"}});
        PathFixture f(c);
        const auto before = f.config();
        QVERIFY(f.page->findChild<QLabel *>("settingsResolved_objects_folder")
                    ->text()
                    .contains("Other people may not have this path."));
        f.page->refresh();
        f.apply("objects_folder");
        QCOMPARE(f.config(), before);
        QCOMPARE(f.config().files(), c.files());
    }
    void build_pair_apply_save_shared_reset_and_undo_never_approve()
    {
        auto shared =
            with_diff_setting({}, {"build", "command"}, std::string("echo shared"), DiffSettingsFile::Shared);
        shared = with_diff_setting(shared, {"build", "run_in"}, std::string("."), DiffSettingsFile::Shared);
        PathFixture f(shared);
        const auto before = QSettings().allKeys();
        auto *command = f.page->findChild<QLineEdit *>("settingsBuildCommand");
        auto *run = f.page->findChild<QLineEdit *>("settingsBuildRunIn");
        QVERIFY(command && run);
        std::filesystem::create_directory(f.data.root / "run");
        bool browsed = false;
        QTimer::singleShot(0, f.page.get(), [&] {
            auto *chooser = f.page->findChild<QFileDialog *>();
            QVERIFY(chooser);
            chooser->selectFile(path_text(f.data.root / "run"));
            browsed = QMetaObject::invokeMethod(chooser, "accept", Qt::DirectConnection);
        });
        f.page->findChild<QPushButton *>("settingsBuildBrowse")->click();
        QVERIFY(browsed);
        QCOMPARE(QDir::fromNativeSeparators(run->text()),
                 QDir::fromNativeSeparators(path_text(f.data.root / "run")));
        std::string line = " echo ";
        line += std::string(7950, 'x');
        line += " % ^ & \"tail\\\"";
        line.resize(8000, ' ');
        command->setText(QString::fromStdString(line));
        run->setText(".\\run");
        f.page->findChild<QComboBox *>("settingsBuildFile")->setCurrentIndex(0);
        f.page->findChild<QPushButton *>("settingsBuildApply")->click();
        f.settle();
        QCOMPARE(f.config().command(), line);
        QCOMPARE(f.config().run_in(), std::string("./run"));
        QCOMPARE(f.config().origin("build.command"), DiffSettingsFile::ThisMachine);
        QCOMPARE(QSettings().allKeys(), before);
        f.page->findChild<QPushButton *>("settingsSave")->click();
        f.settle();
        const auto saved = diffzilla::testing::read_saved_project(f.data.root).project().diff_configuration;
        QCOMPARE(saved.command(), line);
        QCOMPARE(saved.run_in(), std::string("./run"));
        for (const auto &physical : QString::fromStdString(saved.local_text()).split('\n'))
            QVERIFY(physical.toUtf8().size() <= 4096);
        f.page->findChild<QPushButton *>("settingsBuildShared")->click();
        QCOMPARE(f.config().command(), line);
        f.page->findChild<QPushButton *>("settingsBuildApply")->click();
        f.settle();
        QCOMPARE(f.config().command(), std::string("echo shared"));
        QCOMPARE(f.config().run_in(), std::string("."));
        f.session.undo();
        f.settle();
        QCOMPARE(f.config().command(), line);
        QCOMPARE(f.config().run_in(), std::string("./run"));
    }
    void library_file_folder_remove_and_reorder_controls_have_specific_effects()
    {
        PathFixture f;
        std::filesystem::create_directory(f.data.root / "libraries");
        {
            std::ofstream file(f.data.root / "synthetic.lib");
            file << "synthetic";
        }
        auto *input = f.page->findChild<QLineEdit *>("settingsLibraryPath");
        auto *list = f.page->findChild<QListWidget *>("settingsLibraries");
        for (bool folder : {false, true})
        {
            const auto chosen = f.data.root / (folder ? "libraries" : "synthetic.lib");
            bool browsed = false;
            QTimer::singleShot(0, f.page.get(), [&] {
                if (auto *chooser = f.page->findChild<QFileDialog *>())
                {
                    browsed = true;
                    if (folder)
                        chooser->setDirectory(path_text(chosen));
                    else
                        chooser->selectFile(path_text(chosen));
                    QMetaObject::invokeMethod(chooser, "accept", Qt::DirectConnection);
                }
            });
            f.page
                ->findChild<QPushButton *>(folder ? "settingsLibraryBrowseFolder"
                                                  : "settingsLibraryBrowseFile")
                ->click();
            QVERIFY(browsed);
            QCOMPARE(input->text(), path_text(chosen));
            f.page->findChild<QPushButton *>("settingsLibraryAdd")->click();
        }
        QCOMPARE(list->count(), 2);
        list->setCurrentRow(0);
        f.page->findChild<QPushButton *>("settingsLibraryDown")->click();
        QVERIFY(list->item(0)->text().contains("libraries"));
        f.page->findChild<QPushButton *>("settingsLibraryRemove")->click();
        QCOMPARE(list->count(), 1);
        f.page->findChild<QPushButton *>("settingsLibraryApply")->click();
        f.settle();
        QCOMPARE(f.config().library_paths().size(), std::size_t(1));
        QVERIFY(f.config().library_paths()[0].ends_with("libraries"));
        QCOMPARE(f.config().origin("library_paths"), DiffSettingsFile::Shared);
        const auto kept = f.config();
        f.page->findChild<QLineEdit *>("settingsLibraryPath")->setText("discarded.lib");
        f.page->findChild<QPushButton *>("settingsLibraryAdd")->click();
        QCOMPARE(list->count(), 2);
        f.page->findChild<QPushButton *>("settingsLibraryReload")->click();
        QCOMPARE(list->count(), 1);
        QCOMPARE(f.config(), kept);
    }
    void comparison_and_object_controls_have_specific_effects()
    {
        PathFixture f;
        auto *type = f.page->findChild<QCheckBox *>("settingsCriterion_type");
        QVERIFY(type);
        type->click();
        f.page->findChild<QPushButton *>("settingsCriterionApply_type")->click();
        f.settle();
        QVERIFY(!f.config().preferences().type);
        QCOMPARE(f.config().origin("criteria.type"), DiffSettingsFile::Shared);
        f.page->findChild<QComboBox *>("settingsCriterionFile_type")->setCurrentIndex(0);
        type->click();
        f.page->findChild<QPushButton *>("settingsCriterionApply_type")->click();
        f.settle();
        QVERIFY(f.config().preferences().type);
        QCOMPARE(f.config().origin("criteria.type"), DiffSettingsFile::ThisMachine);
        f.page->findChild<QPushButton *>("settingsCriterionShared_type")->click();
        QVERIFY(f.config().preferences().type);
        f.page->findChild<QPushButton *>("settingsCriterionApply_type")->click();
        f.settle();
        QVERIFY(!f.config().preferences().type);
        const auto criteria = [&] {
            const auto &p = f.config().preferences();
            return std::map<std::string, bool>{{"name", p.name},
                                               {"mapped_address", p.mapped_address},
                                               {"data_value", p.data_value},
                                               {"addend", p.addend},
                                               {"storage", p.storage},
                                               {"type", p.type},
                                               {"relax_externals", p.relax_externals},
                                               {"enabled", f.config().mask_policy().enabled}};
        };
        for (const auto &key : {"name", "mapped_address", "data_value", "addend", "storage", "type",
                                "relax_externals", "enabled"})
        {
            const auto before = criteria();
            auto expected = before;
            expected[key] = !before.at(key);
            f.page->findChild<QCheckBox *>(QString("settingsCriterion_%1").arg(key))->click();
            f.page->findChild<QComboBox *>(QString("settingsCriterionFile_%1").arg(key))->setCurrentIndex(0);
            f.page->findChild<QPushButton *>(QString("settingsCriterionApply_%1").arg(key))->click();
            f.settle();
            QVERIFY2(criteria() == expected, key);
            f.page->findChild<QPushButton *>(QString("settingsCriterionShared_%1").arg(key))->click();
            QVERIFY2(criteria() == expected, key);
            f.page->findChild<QPushButton *>(QString("settingsCriterionApply_%1").arg(key))->click();
            f.settle();
            QVERIFY2(criteria() == before, key);
            f.session.undo();
            f.settle();
            QVERIFY2(criteria() == expected, key);
            f.session.undo();
            f.settle();
            QVERIFY2(criteria() == before, key);
        }
        auto *padding = f.page->findChild<QComboBox *>("settingsPadding");
        padding->setCurrentIndex(padding->findData("report"));
        f.page->findChild<QComboBox *>("settingsPaddingFile")->setCurrentIndex(0);
        f.page->findChild<QPushButton *>("settingsPaddingApply")->click();
        f.settle();
        QCOMPARE(f.config().preferences().padding, std::string("report"));
        QCOMPARE(f.config().origin("padding"), DiffSettingsFile::ThisMachine);
        f.page->findChild<QPushButton *>("settingsPaddingShared")->click();
        QCOMPARE(f.config().preferences().padding, std::string("report"));
        f.page->findChild<QPushButton *>("settingsPaddingApply")->click();
        f.settle();
        QCOMPARE(f.config().preferences().padding, std::string("ignore"));
        f.page->findChild<QToolButton *>("settingsObjectsDisclosure")->setChecked(true);
        f.page->findChild<QPushButton *>("settingsObjectAdd")->click();
        QVERIFY(!f.config().units().contains("unit"));
        f.field("unit_object_path")->setText("elsewhere.obj");
        f.apply("unit_object_path");
        QCOMPARE(f.config().units().at("unit").object_path, std::string("elsewhere.obj"));
        f.page->findChild<QPushButton *>("settingsRemove_unit_object_path")->click();
        QVERIFY(f.config().units().contains("unit"));
        QVERIFY(f.field("unit_object_path")->text().isEmpty());
        f.apply("unit_object_path");
        QVERIFY(!f.config().units().contains("unit"));
    }
    void every_path_field_round_trips_to_this_machine()
    {
        PathFixture f;
        for (const auto &name :
             {"original", "objects_folder", "source_folder", "image_path", "map_path", "inputs_path",
              "resource_inputs_path", "unit_object_path", "unit_source_path", "unit_type_pdb_path"})
        {
            const QString field = name;
            const auto value =
                field == "original" ? QString("..\\original.exe") : QString("chosen\\") + field;
            f.field(field)->setText(value);
            f.apply(field);
            QCOMPARE(f.field(field)->text(), QDir::fromNativeSeparators(value));
            QVERIFY2(f.page->findChild<QLabel *>("settingsMessage")->text().isEmpty(),
                     qPrintable(f.page->findChild<QLabel *>("settingsMessage")->text()));
        }
        QVERIFY(f.config().files().empty());
        QVERIFY(!f.config().local_text().empty());
        f.page->findChild<QPushButton *>("settingsSave")->click();
        f.settle();
        const auto c = diffzilla::testing::read_saved_project(f.data.root).project().diff_configuration;
        QCOMPARE(c.original(), std::string("../original.exe"));
        QCOMPARE(c.linked().map_path, std::string("chosen/map_path"));
        QCOMPARE(c.units().at("unit").type_pdb_path, std::string("chosen/unit_type_pdb_path"));
        f.page->findChild<QPushButton *>("settingsRefresh")->click();
        const auto original = f.page->findChild<QLabel *>("settingsResolved_original")->text();
        QVERIFY(original.contains("found") && !original.contains("not found"));
    }
    void changing_objects_folder_keeps_shared_source_and_unit_paths()
    {
        const auto c =
            parse_diff_configuration({{"diff.toml", "source_root='src'\nrebuilt_root='obj'\n[units.unit]"
                                                    "\nobject_path='unit.obj'\nsource_path='unit.cpp'\n"}});
        PathFixture f(c);
        f.field("objects_folder")->setText("mine");
        f.file("objects_folder", DiffSettingsFile::ThisMachine);
        f.apply("objects_folder");
        QCOMPARE(f.config().origin("source_root"), DiffSettingsFile::Shared);
        QCOMPARE(f.config().origin("units.unit.object_path"), DiffSettingsFile::Shared);
        QCOMPARE(f.config().files(), c.files());
        f.field("unit_object_path")->setText("new.obj");
        f.apply("unit_object_path");
        QCOMPARE(f.config().origin("units.unit.object_path"), DiffSettingsFile::Shared);
        QCOMPARE(parse_diff_configuration(f.config().files()).units().at("unit").object_path,
                 std::string("new.obj"));
    }
    void shared_browse_stores_relative_inside_project_and_refuses_outside()
    {
        PathFixture f;
        std::filesystem::create_directory(f.data.root / "objects");
        f.file("objects_folder", DiffSettingsFile::Shared);
        bool chose = false;
        QTimer::singleShot(0, f.page.get(), [&] {
            if (auto *chooser = f.page->findChild<QFileDialog *>())
            {
                chose = true;
                chooser->setDirectory(path_text(f.data.root / "objects"));
                QMetaObject::invokeMethod(chooser, "accept", Qt::DirectConnection);
            }
        });
        f.page->findChild<QPushButton *>("settingsBrowse_objects_folder")->click();
        QVERIFY(chose);
        f.apply("objects_folder");
        QCOMPARE(f.config().rebuilt_root(), std::string("objects"));
        QCOMPARE(f.config().origin("rebuilt_root"), DiffSettingsFile::Shared);
        QVERIFY(f.config().local_text().empty());
        f.field("objects_folder")->setText("E:/outside");
        f.apply("objects_folder");
        QCOMPARE(f.config().rebuilt_root(), std::string("objects"));
        QVERIFY(
            f.page->findChild<QLabel *>("settingsMessage")->text().contains("only be saved on This machine"));
        f.field("objects_folder")->setText("//host/outside");
        f.apply("objects_folder");
        QCOMPARE(f.config().rebuilt_root(), std::string("objects"));
        QVERIFY(!f.page->findChild<QLabel *>("settingsMessage")->text().isEmpty());
    }
    void paths_default_to_this_machine()
    {
        PathFixture f;
        const auto before = diffzilla::testing::read_saved_project(f.data.root).project();
        const auto absolute = path_text(f.data.root / "absolute-objects");
        f.field("objects_folder")->setText(absolute);
        f.apply("objects_folder");
        QCOMPARE(f.config().origin("rebuilt_root"), DiffSettingsFile::ThisMachine);
        QVERIFY(f.config().files().empty());
        QCOMPARE(QString::fromUtf8(f.config().rebuilt_root()), absolute);
        f.page->findChild<QPushButton *>("settingsSave")->click();
        f.settle();
        const auto reopened = diffzilla::testing::read_saved_project(f.data.root).project();
        QCOMPARE(QString::fromUtf8(reopened.diff_configuration.rebuilt_root()), absolute);
        QCOMPARE(reopened.digest, before.digest);
        QCOMPARE(reopened.mapping_digest, before.mapping_digest);
        QVERIFY(std::filesystem::is_regular_file(f.data.root / ".local/diff.toml"));
        Session second;
        second.open(path_text(f.data.root), path_text(f.data.image_path));
        QTRY_VERIFY(second.info().loaded && !second.busy());
        SettingsWindow page(second);
        page.show();
        QCOMPARE(page.findChild<QLineEdit *>("settings_objects_folder")->text(), absolute);
    }
    void path_destination_switch_keeps_unchanged_paths()
    {
        const auto c =
            with_diff_build_paths({}, {"../source", "../objects", {}, {}, {}}, DiffSettingsFile::ThisMachine);
        PathFixture f(c);
        f.file("objects_folder", DiffSettingsFile::Shared);
        f.page->refresh();
        QCOMPARE(f.config(), c);
        QCOMPARE(f.config().origin("rebuilt_root"), DiffSettingsFile::ThisMachine);
        QCOMPARE(f.config().local_text(), c.local_text());
        f.apply("objects_folder");
        QCOMPARE(f.config().rebuilt_root(), std::string("../objects"));
        QCOMPARE(f.config().source_root(), std::string("../source"));
        QCOMPARE(f.config().origin("source_root"), DiffSettingsFile::ThisMachine);
        QCOMPARE(f.config().origin("rebuilt_root"), DiffSettingsFile::Shared);
        QVERIFY(parse_diff_configuration(f.config().files()).source_root().empty());
    }
    void shared_folder_edit_keeps_other_machine_folder_and_utf8()
    {
        const auto c = with_diff_build_paths({}, {"E:/synthetic-source", "old", {}, {}, {}},
                                             DiffSettingsFile::ThisMachine);
        PathFixture f(c);
        const auto folder = f.data.root / std::filesystem::path(std::u8string(u8"objects-漢"));
        f.field("objects_folder")->setText(path_text(folder));
        f.file("objects_folder", DiffSettingsFile::Shared);
        f.apply("objects_folder");
        QCOMPARE(f.config().source_root(), std::string("E:/synthetic-source"));
        QCOMPARE(f.config().origin("source_root"), DiffSettingsFile::ThisMachine);
        QCOMPARE(f.config().rebuilt_root(), std::string("objects-\xe6\xbc\xa2"));
        QCOMPARE(f.config().origin("rebuilt_root"), DiffSettingsFile::Shared);
    }
    void existing_machine_unit_path_stays_on_this_machine()
    {
        const auto c = parse_diff_configuration(
            {{"diff.toml", "[units.unit]\nobject_path='shared.obj'\nsource_path='shared.cpp'\n"}},
            "[units.unit]\nobject_path='mine.obj'\n");
        PathFixture f(c);
        f.field("unit_object_path")->setText("changed.obj");
        f.apply("unit_object_path");
        QCOMPARE(f.config().units().at("unit").object_path, std::string("changed.obj"));
        QCOMPARE(f.config().origin("units.unit.object_path"), DiffSettingsFile::ThisMachine);
        QCOMPARE(f.config().files(), c.files());
        QCOMPARE(f.config().units().at("unit").source_path, std::string("shared.cpp"));
        f.field("objects_folder")->setText("other-objects");
        f.apply("objects_folder");
        QCOMPARE(f.config().units().at("unit").object_path, std::string("changed.obj"));
        QCOMPARE(f.config().units().at("unit").source_path, std::string("shared.cpp"));
        QCOMPARE(f.config().files(), c.files());
    }
    void shared_editor_names_the_objects_folder_and_browses_for_folders()
    {
        PathFixture f;
        QVERIFY(f.field("objects_folder")->text().isEmpty());
        QCOMPARE(f.field("objects_folder")->placeholderText(), QString("Not set"));
        QCOMPARE(f.field("source_folder")->placeholderText(), QString("Project folder"));
        QStringList titles;
        for (auto *box : f.page->findChildren<QGroupBox *>())
            titles << box->title();
        QVERIFY(titles.contains("Objects folder") && titles.contains("Source folder"));
        for (const auto &name : {QString("objects_folder"), QString("source_folder")})
        {
            const auto folder = f.data.root / name.toStdString();
            std::filesystem::create_directory(folder);
            bool chose = false;
            QTimer::singleShot(0, f.page.get(), [&] {
                if (auto *chooser = f.page->findChild<QFileDialog *>())
                {
                    chose = true;
                    chooser->setDirectory(path_text(folder));
                    QMetaObject::invokeMethod(chooser, "accept", Qt::DirectConnection);
                }
            });
            f.page->findChild<QPushButton *>("settingsBrowse_" + name)->click();
            QVERIFY(chose);
            QCOMPARE(f.field(name)->text(), path_text(folder));
            f.apply(name);
            const auto expected = path_text(folder).toStdString();
            QCOMPARE(name == "objects_folder" ? f.config().rebuilt_root() : f.config().source_root(),
                     expected);
        }
        QCOMPARE(f.config().origin("rebuilt_root"), DiffSettingsFile::ThisMachine);
        QCOMPARE(f.config().origin("source_root"), DiffSettingsFile::ThisMachine);
        QVERIFY(f.config().files().empty());
    }
    void browse_keeps_the_chosen_folder_as_chosen_and_names_another_drive()
    {
        PathFixture f;
        f.field("objects_folder")->setText("E:\\out");
        f.apply("objects_folder");
        f.field("source_folder")->setText("E:/code");
        f.apply("source_folder");
        QCOMPARE(f.config().rebuilt_root(), std::string("E:/out"));
        QCOMPARE(f.config().source_root(), std::string("E:/code"));
        QCOMPARE(f.config().origin("rebuilt_root"), DiffSettingsFile::ThisMachine);
        QCOMPARE(f.page->findChild<QLabel *>("settingsSaved_objects_folder")->text(),
                 QString("Set on This machine (.local/diff.toml)"));
    }
    void refresh_after_disk_rename_never_rewrites()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        const auto objects = fixture.root / "objects";
        std::filesystem::create_directory(objects);
        {
            std::ofstream library(fixture.root / "synthetic.lib");
            library << "synthetic";
        }
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        auto c = with_diff_setting(session.info().diff_configuration, {"rebuilt_root"},
                                   std::string("objects"), DiffSettingsFile::ThisMachine);
        c = with_diff_setting(c, {"library_paths"}, std::vector<std::string>{"synthetic.lib"},
                              DiffSettingsFile::Shared);
        session.update_diff_configuration(c, session.info().generation);
        QTRY_VERIFY(!session.busy());
        SettingsWindow page(session);
        page.show();
        auto *status = page.findChild<QLabel *>("settingsResolved_objects_folder");
        QVERIFY(status->text().contains("found"));
        QVERIFY(!status->text().contains("does not exist"));
        const auto before = session.info().diff_configuration;
        std::filesystem::rename(objects, fixture.root / "moved");
        std::filesystem::rename(fixture.root / "synthetic.lib", fixture.root / "moved.lib");
        page.findChild<QPushButton *>("settingsRefresh")->click();
        QVERIFY(status->text().contains("does not exist"));
        QVERIFY(page.findChild<QListWidget *>("settingsLibraries")->item(0)->text().contains("not found"));
        std::filesystem::rename(fixture.root / "moved", objects);
        QEvent focus(QEvent::WindowActivate);
        QApplication::sendEvent(&page, &focus);
        QVERIFY(!status->text().contains("does not exist"));
        QCOMPARE(session.info().diff_configuration, before);
    }
    void rename_preserves_pending_object_edit_and_two_undo_steps()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        auto entry = with_diff_object_entry(session.info().diff_configuration, "unit.obj",
                                            DiffSettingsFile::ThisMachine);
        entry = with_diff_setting(entry, {"units", "unit", "object_path"}, std::string("old.obj"),
                                  DiffSettingsFile::ThisMachine);
        entry = with_diff_setting(entry, {"build", "command"}, std::string("echo unit.obj unit.cpp"),
                                  DiffSettingsFile::ThisMachine);
        session.update_diff_configuration(entry, session.info().generation);
        QTRY_VERIFY(!session.busy());
        SettingsWindow page(session);
        page.show();
        auto *field = page.findChild<QLineEdit *>("settings_unit_object_path");
        QVERIFY(field);
        field->setText("pending.obj");
        session.rename_module("unit", "Renamed", "renamed.obj");
        QTRY_VERIFY(!session.busy() && session.info().module_summaries[0].object_path == "renamed.obj");
        QCOMPARE(field->text(), QString("pending.obj"));
        bool new_path_shown = false;
        for (auto *label : page.findChildren<QLabel *>())
            new_path_shown |= label->text() == "renamed.obj \u00b7 Object file";
        QVERIFY(new_path_shown);
        QCOMPARE(session.info().object_settings->keys.at("unit"), std::string("renamed"));
        QCOMPARE(session.info().diff_configuration.command(), std::string("echo unit.obj unit.cpp"));
        page.findChild<QPushButton *>("settingsApply_unit_object_path")->click();
        QTRY_VERIFY(!session.busy());
        QVERIFY(session.info().object_settings);
        QCOMPARE(session.info().object_settings->units.at("unit").object_path, std::string("pending.obj"));
        session.undo();
        QTRY_VERIFY(!session.busy());
        QCOMPARE(session.info().module_summaries[0].object_path, QString("renamed.obj"));
        QVERIFY(session.info().object_settings->units.at("unit").object_path != "pending.obj");
        session.undo();
        QTRY_VERIFY(!session.busy());
        QCOMPARE(session.info().module_summaries[0].object_path, QString("unit.obj"));
    }
    void externally_malformed_local_settings_show_a_banner_before_reload()
    {
        const auto configuration = with_diff_setting(DiffConfiguration{}, {"source_folder"}, std::string("."),
                                                     DiffSettingsFile::ThisMachine);
        PathFixture fixture(configuration);
        auto* banner = fixture.page->findChild<QWidget*>("settingsMalformedFile");
        auto* problems = fixture.page->findChild<QLabel*>("settingsProblems");
        QVERIFY(banner && problems);
        QVERIFY(!banner->isVisible());
        {
            std::ofstream local(fixture.data.root / ".local/diff.toml", std::ios::binary);
            local << "source_folder='.'\n[criteria\n";
        }
        fixture.session.check_external_changes(true);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.session.info().local_stale && !fixture.session.busy(), 15000);
        QCOMPARE(fixture.config().local_text(), configuration.local_text());
        const auto& external = fixture.session.info().local_settings_configuration.problems();
        const auto malformed = std::ranges::find(external, DiffSettingsProblemCode::MalformedToml,
                                                 &DiffSettingsProblem::code);
        QVERIFY(malformed != external.end());
        QCOMPARE(malformed->line, std::size_t{2});
        QVERIFY(malformed->column > 0);
        QVERIFY(banner->isVisible());
        const auto detail = QString(".local/diff.toml could not be read. Line 2, column %1 is invalid TOML.")
                                .arg(malformed->column);
        QVERIFY(std::ranges::any_of(banner->findChildren<QLabel*>(),
                                   [&](const auto* label) { return label->text().contains(detail); }));
        QVERIFY(problems->text().contains("changed on disk"));
        QVERIFY(!problems->text().contains("malformed TOML"));
    }
    void network_and_device_paths_are_not_probed_A10_A11()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        {
            std::ofstream f(fixture.root / "diff.toml");
            f << "objects_folder='//host/x'\noriginal='//host/a.exe'\n";
        }
        std::filesystem::create_directory(fixture.root / ".local");
        {
            std::ofstream f(fixture.root / ".local/diff.toml");
            f << "library_paths=['//host/lib']\nobjects_folder='//host/objects'\n[build]\ncommand='echo "
                 "harmless > "
                 "must-not-run.txt'\nrun_in='//host/work'\n";
        }
        static unsigned probes = 0;
        probes = 0;
        detail::path_probe_observer = +[](const auto &p) {
            if (network_path(path_text(p)))
            {
                ++probes;
                throw ValidationError("Network probe refused by test");
            }
        };
        struct Reset
        {
            ~Reset()
            {
                detail::path_probe_observer = nullptr;
            }
        } reset;
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        SettingsWindow page(session);
        page.show();
        page.refresh();
        QEvent focus(QEvent::WindowActivate);
        QApplication::sendEvent(&page, &focus);
        QCOMPARE(probes, 0u);
        QVERIFY(session.info().diff_configuration.original().empty());
        QVERIFY(!page.findChild<QLabel *>("settingsProblems")->text().isEmpty());
        QVERIFY(page.findChild<QLabel *>("settingsResolved_objects_folder")->text().contains("Network path"));
        QVERIFY(page.findChild<QLabel *>("settingsBuildResolved")->text().contains("Network path"));
        QVERIFY(!std::filesystem::exists(fixture.root / "must-not-run.txt"));
        for (int file : {0, 1})
            for (const auto &value : {"//./COM1", "//?/GLOBALROOT/x"})
            {
                page.findChild<QComboBox *>("settingsFile_objects_folder")->setCurrentIndex(file);
                page.findChild<QLineEdit *>("settings_objects_folder")->setText(value);
                page.findChild<QPushButton *>("settingsApply_objects_folder")->click();
                QVERIFY(!page.findChild<QLabel *>("settingsMessage")->text().isEmpty());
                QCOMPARE(probes, 0u);
            }
        // The observer throws before any actual network I/O, even after explicit consent.
        page.findChild<QComboBox *>("settingsFile_objects_folder")->setCurrentIndex(0);
        page.findChild<QLineEdit *>("settings_objects_folder")->setText("//host/objects");
        auto before = probes;
        page.findChild<QPushButton *>("settingsUse_objects_folder")->click();
        QVERIFY(probes > before);
        page.findChild<QListWidget *>("settingsLibraries")->setCurrentRow(0);
        before = probes;
        page.findChild<QPushButton *>("settingsLibraryUse")->click();
        QVERIFY(probes > before);
        before = probes;
        page.findChild<QPushButton *>("settingsBuildUse")->click();
        QVERIFY(probes > before);
        QSettings settings;
        QVERIFY(!may_probe_network_path(settings, session.info().root, "//host/unapproved"));
    }
    void layers_shared_reset_libraries_and_save_round_trip()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        {
            std::ofstream f(fixture.root / "diff.toml");
            f << "objects_folder='shared'\nlibrary_paths=['one.lib','two.lib']\n";
        }
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        SettingsWindow page(session);
        page.show();
        auto *file = page.findChild<QComboBox *>("settingsFile_objects_folder");
        QCOMPARE(file->currentIndex(), 1);
        file->setCurrentIndex(0);
        page.findChild<QLineEdit *>("settings_objects_folder")->setText("mine");
        page.findChild<QPushButton *>("settingsApply_objects_folder")->click();
        QTRY_VERIFY(!session.busy());
        QCOMPARE(session.info().diff_configuration.rebuilt_root(), std::string("mine"));
        QCOMPARE(parse_diff_configuration(session.info().diff_configuration.files()).rebuilt_root(),
                 std::string("shared"));
        page.findChild<QPushButton *>("settingsShared_objects_folder")->click();
        QCOMPARE(session.info().diff_configuration.rebuilt_root(), std::string("mine"));
        page.findChild<QPushButton *>("settingsApply_objects_folder")->click();
        QTRY_COMPARE(session.info().diff_configuration.rebuilt_root(), std::string("shared"));
        auto *libraries = page.findChild<QListWidget *>("settingsLibraries");
        libraries->setCurrentRow(1);
        page.findChild<QPushButton *>("settingsLibraryUp")->click();
        page.findChild<QComboBox *>("settingsLibraryFile")->setCurrentIndex(0);
        page.findChild<QLineEdit *>("settingsLibraryPath")->setText("three.lib");
        page.findChild<QPushButton *>("settingsLibraryAdd")->click();
        page.findChild<QPushButton *>("settingsLibraryApply")->click();
        QTRY_VERIFY(!session.busy());
        QCOMPARE(session.info().diff_configuration.library_paths().size(), std::size_t(3));
        QCOMPARE(session.info().diff_configuration.library_paths()[0], std::string("two.lib"));
        QCOMPARE(session.info().diff_configuration.origin("library_paths"), DiffSettingsFile::ThisMachine);
        session.save();
        QTRY_VERIFY(!session.busy() && !session.info().dirty);
        const auto saved = diffzilla::testing::read_saved_project(fixture.root).project().diff_configuration;
        QCOMPARE(saved.library_paths()[2], std::string("three.lib"));
        page.findChild<QPushButton *>("settingsLibraryShared")->click();
        QCOMPARE(session.info().diff_configuration.library_paths().size(), std::size_t(3));
        page.findChild<QPushButton *>("settingsLibraryApply")->click();
        QTRY_COMPARE(session.info().diff_configuration.library_paths().size(), std::size_t(2));
        session.undo();
        QTRY_COMPARE(session.info().diff_configuration.library_paths().size(), std::size_t(3));
    }
    void captures_both_themes()
    {
        const auto folder = qEnvironmentVariable("DIFFZILLA_BATCH24_CAPTURE");
        if (folder.isEmpty())
            QSKIP("Capture destination is opt-in");
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        std::filesystem::create_directory(fixture.root / "objects");
        {
            std::ofstream library(fixture.root / "synthetic.lib");
            library << "synthetic capture fixture";
        }
        auto c = with_diff_setting(session.info().diff_configuration, {"original"},
                                   std::string("../original.exe"), DiffSettingsFile::ThisMachine);
        c = with_diff_setting(c, {"rebuilt_root"}, std::string("objects"), DiffSettingsFile::ThisMachine);
        c = with_diff_setting(c, {"library_paths"},
                              std::vector<std::string>{"synthetic.lib", "missing-library"},
                              DiffSettingsFile::Shared);
        c = with_diff_setting(c, {"build", "command"}, std::string("echo built > built.txt"),
                              DiffSettingsFile::Shared);
        c = with_diff_setting(c, {"build", "run_in"}, std::string("."), DiffSettingsFile::ThisMachine);
        session.update_diff_configuration(c, session.info().generation);
        QTRY_VERIFY(!session.busy());
        SettingsWindow page(session);
        page.show();
        for (const auto *theme : {"dark-grey", "white"})
        {
            apply_theme(theme);
            QTest::qWait(60);
            auto *scroll = page.findChild<QScrollArea *>("settingsBody");
            QVERIFY(scroll);
            scroll->verticalScrollBar()->setValue(0);
            QApplication::processEvents();
            QVERIFY(page.grab().save(folder + "/settings-" + theme + ".png"));
            scroll->ensureWidgetVisible(page.findChild<QListWidget *>("settingsLibraries")->parentWidget());
            QApplication::processEvents();
            QVERIFY(page.grab().save(folder + "/settings-libraries-" + theme + ".png"));
            scroll->ensureWidgetVisible(page.findChild<QLineEdit *>("settingsBuildCommand")->parentWidget());
            QApplication::processEvents();
            QVERIFY(page.grab().save(folder + "/settings-build-" + theme + ".png"));
        }
    }
    void every_window_and_fix_entry_opens_one_nonmodal_page()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        mapper.findChild<QAction *>("mapperSettingsAction")->trigger();
        auto *page = mapper.findChild<SettingsWindow *>("settingsWindow");
        QVERIFY(page && page->isVisible() && !page->isModal());
        page->hide();
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        mapper.findChild<QAction *>("refreshMatchScoresAction")->trigger();
        auto *match_fix = mapper.findChild<QPushButton *>("matchOpenSettings");
        QTRY_VERIFY(match_fix->isVisible());
        QTest::mouseClick(match_fix, Qt::LeftButton);
        QCOMPARE(mapper.findChildren<SettingsWindow *>().size(), 1);
        for (const auto *action : {"showDiffAction", "showImageDiffAction", "showLinkedDiffAction"})
        {
            auto *a = mapper.findChild<QAction *>(action);
            QVERIFY(a);
            a->trigger();
        }
        auto* workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        for (const auto *action :
             {"diffSettingsAction", "imageDiffSettingsAction", "linkedDiffSettingsAction"})
        {
            auto *a = workspace->findChild<QAction *>(action);
            QVERIFY(a);
            a->trigger();
            QVERIFY(!QApplication::activeModalWidget());
        }
        QTRY_VERIFY(testing::compare::WorkerProbe::idle(*workspace->symbol_page()));
        QTRY_VERIFY(testing::compare::WorkerProbe::idle(*workspace->project_page()));
        QTRY_VERIFY(testing::compare::WorkerProbe::idle(*workspace->linked_page()));
        for (const auto *name :
             {"diffOpenSettings", "diffBannerSettings", "buildSettings", "imageDiffInputsSettings",
              "imageDiffOpenSettings", "imageDiffBannerSettings", "linkedDiffInputsSettings",
              "linkedDiffOpenSettings", "linkedDiffBannerSettings"})
        {
            const QString control = QString::fromLatin1(name);
            if (control.startsWith("image"))
                mapper.findChild<QAction *>("showImageDiffAction")->trigger();
            else if (control.startsWith("linked"))
                mapper.findChild<QAction *>("showLinkedDiffAction")->trigger();
            else
            {
                mapper.activate_symbol("entry", Rva{0x1000});
                mapper.findChild<QAction *>("showDiffAction")->trigger();
            }
            if (QString(name) == "diffBannerSettings")
            {
                auto *diff = workspace->symbol_page();
                QVERIFY(diff);
                QTRY_VERIFY(testing::compare::WorkerProbe::idle(*diff));
                auto *objects = diff->findChild<QListWidget *>("diffUnits");
                QVERIFY(objects);
                QListWidgetItem object("unit.obj");
                object.setData(Qt::UserRole, "unit");
                objects->itemClicked(&object);
                auto *fix = diff->findChild<QPushButton *>(name);
                QVERIFY(fix);
                QTRY_VERIFY(!fix->isHidden());
            }
            if (QString(name) == "linkedDiffBannerSettings")
            {
                auto c = with_diff_setting(
                    mapper.session().info().diff_configuration, {"linked", "image_path"},
                    std::string("//synthetic.invalid/share/linked.exe"), DiffSettingsFile::ThisMachine);
                mapper.session().update_diff_configuration(c, mapper.session().info().generation);
                QTRY_VERIFY(!mapper.session().busy());
                QTRY_VERIFY(workspace->findChild<QPushButton *>(name)->isVisible());
            }
            for (auto *settings : mapper.findChildren<SettingsWindow *>())
                settings->hide();
            auto *button = workspace->findChild<QPushButton *>(name);
            QVERIFY2(button, name);
            for (auto *parent = button->parentWidget(); parent; parent = parent->parentWidget())
            {
                parent->show();
                if (parent == button->window())
                    break;
            }
            QTRY_VERIFY2(button->isVisible(), name);
            QTest::mouseClick(button, Qt::LeftButton);
            const auto pages = mapper.findChildren<SettingsWindow *>();
            QVERIFY2(std::ranges::any_of(pages, [](const auto *page) { return page->isVisible(); }), name);
            QVERIFY(!QApplication::activeModalWidget());
        }
        mapper.compare_original_range(Rva{0x1000}, 6, "1010+6");
        QTRY_VERIFY(mapper.findChild<OriginalPairWindow *>());
        auto *pair = mapper.findChild<OriginalPairWindow *>();
        auto *settings = pair->findChild<QPushButton *>("originalPairSettings");
        QVERIFY(settings);
        QVERIFY(settings->isVisible());
        for (auto *shown : settings_pages())
            shown->hide();
        QTest::mouseClick(settings, Qt::LeftButton);
        // One page for the session in every window: the original pair window shows the same page.
        const auto pages = settings_pages();
        QCOMPARE(pages.size(), 1);
        QVERIFY(pages.front()->isVisible() && !pages.front()->isModal());
        QVERIFY(!pair->findChild<SettingsWindow *>("settingsWindow"));
    }
    // A value typed in the Settings page the mapper opened is still there when the workspace opens Settings: the
    // same page comes up, so OK in one place does not leave another page's changes waiting.
    void every_window_opens_the_same_page_with_its_changes()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        mapper.findChild<QAction *>("mapperSettingsAction")->trigger();
        QCOMPARE(settings_pages().size(), 1);
        auto *page = settings_pages().front();
        auto *run_in = page->findChild<QLineEdit *>("settingsBuildRunIn");
        run_in->setText("typed-run-in");
        mapper.findChild<QAction *>("showImageDiffAction")->trigger();
        auto *workspace = mapper.comparison_workspace();
        QVERIFY(workspace && workspace->window() != mapper.window());
        // The workspace's own File > Settings entry.
        auto *entry = workspace->findChild<QAction *>("imageDiffSettingsAction");
        QVERIFY(entry);
        entry->trigger();
        QCOMPARE(settings_pages().size(), 1);
        QCOMPARE(settings_pages().front(), page);
        QVERIFY(page->isVisible());
        QCOMPARE(run_in->text(), QString("typed-run-in"));
    }
    // Closing the mapper while Settings has a change that was not applied asks the page's question before the mapper
    // closes. Keep editing leaves the mapper open and brings the page up with the change; Discard closes the mapper.
    // With nothing pending, the mapper closes without the question.
    void closing_the_mapper_asks_about_settings_changes()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        {
            MainWindow mapper;
            mapper.show();
            mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
            QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
            mapper.findChild<QAction *>("mapperSettingsAction")->trigger();
            QCOMPARE(settings_pages().size(), 1);
            QPointer<SettingsWindow> page = settings_pages().front();
            page->findChild<QLineEdit *>("settingsBuildRunIn")->setText("typed-run-in");
            page->showMinimized();
            QVERIFY(!mapper.close());
            QVERIFY(mapper.isVisible());
            auto *question = discard_question(*page);
            QVERIFY(question);
            QCOMPARE(question->text(), QString("Discard the changes that were not applied?"));
            QVERIFY(page->isVisible() && !page->isMinimized());
            answer_discard_question(*page, "settingsKeepEditing");
            QTest::qWait(20);
            QVERIFY(mapper.isVisible() && page && page->isVisible());
            QVERIFY(!discard_question(*page));
            QCOMPARE(page->findChild<QLineEdit *>("settingsBuildRunIn")->text(), QString("typed-run-in"));
            QVERIFY(!mapper.session().info().dirty);
            // Discard discards the change, then the mapper, whose mapping has no unsaved changes, closes.
            QVERIFY(!mapper.close());
            answer_discard_question(*page, "settingsDiscardChanges");
            QTRY_VERIFY(!mapper.isVisible());
            QVERIFY(page && !discard_question(*page));
            QVERIFY(page->findChild<QLineEdit *>("settingsBuildRunIn")->text() != QString("typed-run-in"));
            QVERIFY(!mapper.session().info().dirty);
        }
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        mapper.findChild<QAction *>("mapperSettingsAction")->trigger();
        QCOMPARE(settings_pages().size(), 1);
        auto *page = settings_pages().front();
        QVERIFY(page->isVisible());
        QVERIFY(mapper.close());
        QVERIFY(!discard_question(*page));
        QVERIFY(!mapper.isVisible());
    }
    // Settings opened from the workspace belongs to the mapper: closing the workspace leaves the page with its typed
    // value, and the mapper's Settings shows it.
    void closing_the_workspace_that_opened_settings_keeps_its_changes()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        mapper.findChild<QAction *>("showImageDiffAction")->trigger();
        QPointer<DiffWorkspace> workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        auto *entry = workspace->findChild<QAction *>("imageDiffSettingsAction");
        QVERIFY(entry);
        entry->trigger();
        QCOMPARE(settings_pages().size(), 1);
        QPointer<SettingsWindow> page = settings_pages().front();
        page->findChild<QLineEdit *>("settingsBuildRunIn")->setText("typed-run-in");
        workspace->close();
        QTRY_VERIFY(!workspace);
        QVERIFY(page && page->isVisible());
        mapper.findChild<QAction *>("mapperSettingsAction")->trigger();
        QCOMPARE(settings_pages().size(), 1);
        QCOMPARE(settings_pages().front(), page.data());
        QCOMPARE(page->findChild<QLineEdit *>("settingsBuildRunIn")->text(), QString("typed-run-in"));
    }
    void last_comparison_close_checks_settings_first_then_the_dirty_mapping()
    {
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        QPointer<DiffWorkspace> workspace = mapper.comparison_workspace();
        QVERIFY(workspace && workspace->isVisible() && mapper.isVisible());
        workspace->findChild<QAction*>("workspaceSettingsAction")->trigger();
        QCOMPARE(settings_pages().size(), 1);
        auto* page = settings_pages().front();
        QCOMPARE(page->parentWidget(), &mapper);
        auto* run_in = page->findChild<QLineEdit*>("settingsBuildRunIn");
        run_in->setText("typed-run-in");
        mapper.session().rename_module("unit", "Edited unit");
        QVERIFY(mapper.session().busy());
        // Dismissal is not shutdown, even while an edit is in flight.
        QVERIFY(mapper.close());
        QVERIFY(!mapper.isVisible() && workspace->isVisible());
        QVERIFY(!discard_question(*page));
        QCOMPARE(workspace->size(), DiffWorkspace::LinkedExe);
        QTRY_VERIFY(mapper.session().info().dirty && !mapper.session().busy());

        QVERIFY(!workspace->close());
        QVERIFY(discard_question(*page));
        answer_discard_question(*page, "settingsKeepEditing");
        QVERIFY(workspace->isVisible() && !mapper.isVisible());
        QCOMPARE(run_in->text(), QString("typed-run-in"));
        QVERIFY(mapper.session().info().dirty);

        QVERIFY(!workspace->close());
        answer_discard_question(*page, "settingsDiscardChanges");
        bool asked_mapping = false;
        QTimer timer;
        connect(&timer, &QTimer::timeout, &mapper, [&] {
            auto* prompt = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if (prompt && prompt->windowTitle() == "Unsaved mapping") {
                asked_mapping = true;
                QCOMPARE(prompt->parentWidget(), workspace.data());
                prompt->button(QMessageBox::Cancel)->click();
                timer.stop();
            }
        });
        timer.start(1);
        QTRY_VERIFY(asked_mapping);
        QVERIFY(workspace->isVisible() && !mapper.isVisible());
        QVERIFY(mapper.session().info().dirty);
        QCOMPARE(workspace->size(), DiffWorkspace::LinkedExe);
        QTimer::singleShot(0, workspace.data(), [&] {
            auto* prompt = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            QVERIFY(prompt);
            prompt->button(QMessageBox::Discard)->click();
        });
        QVERIFY(workspace->close());
        QTRY_VERIFY(!workspace && !mapper.isVisible());
    }
    void quit_from_either_peer_waits_for_mapping_work_data()
    {
        QTest::addColumn<bool>("from_mapper");
        QTest::newRow("mapper") << true;
        QTest::newRow("comparison") << false;
    }
    void quit_from_either_peer_waits_for_mapping_work()
    {
        QFETCH(bool, from_mapper);
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        QPointer<DiffWorkspace> workspace = mapper.comparison_workspace();
        QVERIFY(workspace && workspace->isVisible() && mapper.isVisible());
        QWidget* source = from_mapper ? static_cast<QWidget*>(&mapper) : workspace.data();
        auto* action = source->findChild<QAction*>(from_mapper ? "mapperQuitAction" : "workspaceQuit");
        QVERIFY(action);
        QCOMPARE(action->shortcut().toString(QKeySequence::PortableText), QString("Ctrl+Q"));
        source->raise();
        source->activateWindow();
        QTRY_VERIFY(source->isActiveWindow());
        const auto gate = std::make_shared<QSemaphore>();
        auto release = qScopeGuard([gate] { gate->release(); });
        mapper.session().enqueue([gate] { gate->acquire(); });
        mapper.session().rename_module("unit", "Save on Quit");
        QVERIFY(mapper.session().busy());
        QTest::keyClick(source, Qt::Key_Q, Qt::ControlModifier);
        QVERIFY(workspace && workspace->isVisible() && mapper.isVisible());
        auto* bar = qobject_cast<QMainWindow*>(source)->statusBar();
        QVERIFY(bar->currentMessage().contains("Waiting for the active operation"));
        gate->release();
        release.dismiss();
        QTimer timer;
        int asked_mapping = 0;
        connect(&timer, &QTimer::timeout, &mapper, [&] {
            auto* prompt = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if (prompt && prompt->windowTitle() == "Unsaved mapping") {
                ++asked_mapping;
                QCOMPARE(prompt->parentWidget(), source);
                prompt->button(asked_mapping == 1 ? QMessageBox::Cancel : QMessageBox::Save)->click();
                if (asked_mapping > 1) timer.stop();
            }
        });
        timer.start(1);
        QTRY_COMPARE(asked_mapping, 1);
        QVERIFY(bar->currentMessage().isEmpty());
        QVERIFY(workspace && workspace->isVisible() && mapper.isVisible());
        action->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(asked_mapping == 2 && !workspace && !mapper.isVisible(), 15000);
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(text(diffzilla::testing::read_saved_project(fixture.root).project().modules.front().name), QString("Save on Quit"));
    }
    void shutdown_joins_the_existing_settings_question_data()
    {
        QTest::addColumn<int>("route");
        QTest::newRow("last-close") << 0;
        QTest::newRow("quit-from-comparison") << 1;
        QTest::newRow("quit-peer-closed") << 2;
    }
    void shutdown_joins_the_existing_settings_question()
    {
        QFETCH(int, route);
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        const auto other = native_path(temporary.path()) / "another";
        save_project_new(fixture.project, other);
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        QPointer<DiffWorkspace> workspace = mapper.comparison_workspace();
        QVERIFY(workspace && workspace->isVisible());
        if (route == 0) QVERIFY(mapper.close());
        workspace->findChild<QAction*>("workspaceSettingsAction")->trigger();
        QCOMPARE(settings_pages().size(), 1);
        auto* page = settings_pages().front();
        auto* field = page->findChild<QLineEdit*>("settingsBuildRunIn");
        QVERIFY(field);
        field->setText("typed-run-in");
        const auto request = [&] {
            if (route == 0) QVERIFY(!workspace->close());
            else workspace->findChild<QAction*>("workspaceQuit")->trigger();
        };
        const auto gate = std::make_shared<QSemaphore>();
        auto release = qScopeGuard([gate] { gate->release(); });
        mapper.session().enqueue([gate] { gate->acquire(); });
        mapper.session().rename_module("unit", "Saved once");
        QVERIFY(mapper.session().busy());
        page->close(); // Settings X, not a shutdown prompt.
        QPointer<QMessageBox> question = discard_question(*page);
        QVERIFY(question);
        request();
        QCOMPARE(discard_question(*page), question.data());
        answer_discard_question(*page, "settingsKeepEditing");
        gate->release();
        release.dismiss();
        QTRY_VERIFY(!mapper.session().busy());
        QVERIFY(workspace && workspace->isVisible());
        QVERIFY(!discard_question(*page));
        QCOMPARE(field->text(), QString("typed-run-in"));

        page->close();
        question = discard_question(*page);
        QVERIFY(question);
        request();
        QCOMPARE(discard_question(*page), question.data());
        mapper.open_project(path_text(other), path_text(fixture.image_path));
        QVERIFY(!mapper.session().busy()); // Do not replace the project the pending Quit is for.
        if (route == 2) {
            QVERIFY(workspace->close());
            QTRY_VERIFY(!workspace);
            QVERIFY(mapper.isVisible());
        }
        QSignalSpy saved(&mapper.session(), &Session::saved);
        QTimer prompts;
        int mapping_questions = 0;
        connect(&prompts, &QTimer::timeout, &mapper, [&] {
            auto* prompt = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if (!prompt || prompt->windowTitle() != "Unsaved mapping") return;
            ++mapping_questions;
            prompt->button(QMessageBox::Save)->click();
        });
        prompts.start(1);
        answer_discard_question(*page, "settingsDiscardChanges");
        QTRY_VERIFY(!mapper.isVisible() && !workspace);
        QCOMPARE(mapping_questions, 1);
        QCOMPARE(saved.count(), 1);
        QCOMPARE(text(diffzilla::testing::read_saved_project(fixture.root).project().modules.front().name), QString("Saved once"));
        QCOMPARE(text(load_project(other).modules.front().name), QString("Unit"));
    }
    void project_replacement_discards_only_the_old_settings_draft_data()
    {
        QTest::addColumn<bool>("create");
        QTest::newRow("open") << false;
        QTest::newRow("new") << true;
    }
    void project_replacement_discards_only_the_old_settings_draft()
    {
        QFETCH(bool, create);
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        const auto other = native_path(temporary.path()) / "another";
        if (!create) save_project_new(fixture.project, other);
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(mapper.session().info().loaded && !mapper.session().busy());
        const auto epoch = mapper.session().revision_epoch();
        mapper.findChild<QAction*>("mapperSettingsAction")->trigger();
        QCOMPARE(settings_pages().size(), 1);
        auto* page = settings_pages().front();
        auto* field = page->findChild<QLineEdit*>("settingsBuildRunIn");
        field->setText("draft-from-project-A");
        const auto replace = [&] {
            if (!create) { mapper.open_project(path_text(other), path_text(fixture.image_path)); return; }
            bool entered = false;
            QTimer::singleShot(0, &mapper, [&] {
                auto* dialog = mapper.findChild<QDialog*>("newProjectDialog");
                if (!dialog) return;
                dialog->findChild<QLineEdit*>("newProjectImage")->setText(path_text(fixture.image_path));
                dialog->findChild<QLineEdit*>("newProjectDestination")->setText(path_text(other));
                dialog->findChild<QLineEdit*>("newProjectName")->setText("Project B");
                dialog->findChild<QCheckBox*>("seedImportsCheck")->setChecked(false);
                auto* yes = dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok);
                entered = yes->isEnabled();
                if (entered) yes->click();
                else dialog->reject();
            });
            mapper.findChild<QAction*>("newProjectAction")->trigger();
            QVERIFY(entered);
        };
        replace();
        QVERIFY(discard_question(*page));
        answer_discard_question(*page, "settingsKeepEditing");
        QCOMPARE(mapper.session().revision_epoch(), epoch);
        QCOMPARE(field->text(), QString("draft-from-project-A"));
        replace();
        QVERIFY(discard_question(*page));
        answer_discard_question(*page, "settingsDiscardChanges");
        QTRY_VERIFY(mapper.session().revision_epoch() != epoch && !mapper.session().busy());
        QCOMPARE(QDir::fromNativeSeparators(mapper.session().info().root), QDir::fromNativeSeparators(path_text(other)));
        mapper.findChild<QAction*>("mapperSettingsAction")->trigger();
        QCOMPARE(settings_pages().front(), page);
        QCOMPARE(field->text(), QString{});
        QVERIFY(!mapper.session().info().dirty);
    }
    // Without a mapper the page belongs to the window that opened it. Closing that window leaves the page open with
    // its changes, which still wait for OK or the discard question.
    void without_a_mapper_closing_the_opener_keeps_the_page()
    {
        PathFixture f;
        f.page->hide();
        auto *host = new QWidget;
        host->setAttribute(Qt::WA_DeleteOnClose);
        host->show();
        QPointer<QWidget> opener = host;
        QPointer<SettingsWindow> page = open_settings(f.session, host);
        QCOMPARE(page->parentWidget(), host);
        page->findChild<QLineEdit *>("settings_source_folder")->setText("typed-source");
        host->close();
        QTRY_VERIFY(!opener);
        QVERIFY(page && page->isVisible() && !page->parentWidget());
        QCOMPARE(page->findChild<QLineEdit *>("settings_source_folder")->text(), QString("typed-source"));
        QTest::keyClick(page.data(), Qt::Key_Escape);
        QVERIFY(discard_question(*page));
        answer_discard_question(*page, "settingsDiscardChanges");
        QVERIFY(!page->isVisible());
    }
    // OK's change waits only while the project works on it. When the answer does not accept it, as when the project
    // stored something other than what OK sent, Escape asks again instead of discarding at once.
    void an_unanswered_ok_does_not_let_escape_discard()
    {
        PathFixture f;
        f.field("source_folder")->setText("typed-source");
        {
            // The page hears nothing of the project's answer.
            const QSignalBlocker blocker(&f.session);
            f.page->findChild<QPushButton *>("settingsOk")->click();
            QVERIFY(f.session.busy());
            QTRY_VERIFY(!f.session.busy());
        }
        QVERIFY(f.page->isVisible());
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        QVERIFY(discard_question(*f.page));
        QVERIFY(f.page->isVisible());
        answer_discard_question(*f.page, "settingsKeepEditing");
    }
    // Reload discards the changes that wait on this page, as its question says, since the files read again may differ.
    void reload_discards_the_changes_that_wait()
    {
        PathFixture f;
        const auto saved = f.field("source_folder")->text();
        f.field("source_folder")->setText("typed-source");
        QSignalSpy reloaded(&f.session, &Session::reloaded);
        QTimer::singleShot(0, f.page.get(), [&f] {
            if (auto *question = f.page->findChild<QMessageBox *>("reloadProjectConfirmation"))
                question->done(QMessageBox::Discard);
        });
        reload_saved_project(f.session, f.page.get());
        QTRY_COMPARE(reloaded.count(), 1);
        f.settle();
        QCOMPARE(f.field("source_folder")->text(), saved);
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        QVERIFY(!discard_question(*f.page));
        QVERIFY(!f.page->isVisible());
    }
    void controls_that_acted_at_once_now_wait_for_ok()
    {
        struct Case
        {
            const char *name;
            std::function<void(PathFixture &)> press;
            std::function<bool(PathFixture &)> pending_shown;
            std::function<bool(const DiffConfiguration &)> applied;
        };
        const auto button = [](const char *name) {
            return [name](PathFixture &f) { f.page->findChild<QPushButton *>(name)->click(); };
        };
        const auto label = [](PathFixture &f, const char *name) {
            return f.page->findChild<QLabel *>(name)->text();
        };
        const std::vector<Case> cases{
            {"path Use the Shared value", button("settingsShared_objects_folder"),
             [label](PathFixture &f) {
                 return f.field("objects_folder")->text() == "shared-objects" &&
                        f.page->findChild<QComboBox *>("settingsFile_objects_folder")->currentIndex() == 1 &&
                        label(f, "settingsSaved_objects_folder") == "Apply or OK removes this machine's value.";
             },
             [](const DiffConfiguration &c) {
                 return c.rebuilt_root() == "shared-objects" && c.origin("rebuilt_root") == DiffSettingsFile::Shared;
             }},
            {"object path Remove", button("settingsRemove_unit_object_path"),
             [label](PathFixture &f) {
                 return f.field("unit_object_path")->text() == "shared.obj" &&
                        label(f, "settingsSaved_unit_object_path") == "Apply or OK removes this machine's value.";
             },
             [](const DiffConfiguration &c) {
                 return c.units().at("unit").object_path == "shared.obj" &&
                        c.origin("units.unit.object_path") == DiffSettingsFile::Shared;
             }},
            {"build Use the Shared value", button("settingsBuildShared"),
             [label](PathFixture &f) {
                 return f.page->findChild<QLineEdit *>("settingsBuildCommand")->text() == "echo shared" &&
                        f.page->findChild<QLineEdit *>("settingsBuildRunIn")->text() == "." &&
                        f.page->findChild<QComboBox *>("settingsBuildFile")->currentIndex() == 1 &&
                        label(f, "settingsBuildSaved") == "Apply or OK removes this machine's command and Run in.";
             },
             [](const DiffConfiguration &c) { return c.command() == "echo shared" && c.run_in() == "."; }},
            {"library Use the Shared value", button("settingsLibraryShared"),
             [label](PathFixture &f) {
                 auto *list = f.page->findChild<QListWidget *>("settingsLibraries");
                 return list->count() == 1 && list->item(0)->data(Qt::UserRole).toString() == "shared.lib" &&
                        f.page->findChild<QComboBox *>("settingsLibraryFile")->currentIndex() == 1 &&
                        label(f, "settingsLibraryStatus") == "Apply or OK removes this machine's list.";
             },
             [](const DiffConfiguration &c) {
                 return c.library_paths().size() == 1 && c.library_paths()[0] == "shared.lib";
             }},
            {"criterion Use the Shared value", button("settingsCriterionShared_type"),
             [label](PathFixture &f) {
                 return f.page->findChild<QCheckBox *>("settingsCriterion_type")->isChecked() &&
                        f.page->findChild<QComboBox *>("settingsCriterionFile_type")->currentIndex() == 1 &&
                        f.page->findChild<QLabel *>("settingsCriterionPending_type")->isVisible() &&
                        label(f, "settingsCriterionPending_type") == "Apply or OK removes this machine's value.";
             },
             [](const DiffConfiguration &c) { return c.preferences().type; }},
            {"padding Use the Shared value", button("settingsPaddingShared"),
             [label](PathFixture &f) {
                 return f.page->findChild<QComboBox *>("settingsPadding")->currentData().toString() == "report" &&
                        f.page->findChild<QComboBox *>("settingsPaddingFile")->currentIndex() == 1 &&
                        f.page->findChild<QLabel *>("settingsPaddingPending")->isVisible() &&
                        label(f, "settingsPaddingPending") == "Apply or OK removes this machine's value.";
             },
             [](const DiffConfiguration &c) { return c.preferences().padding == "report"; }}};
        for (const auto &test : cases)
        {
            PathFixture f(layered_settings());
            const auto before = f.config();
            const auto generation = f.session.info().generation;
            const auto shared_file = file_bytes(f.data.root / "diff.toml");
            const auto local_file = file_bytes(f.data.root / ".local/diff.toml");
            QVERIFY2(!local_file.empty(), test.name);
            QVERIFY2(!test.pending_shown(f), test.name);
            test.press(f);
            QTest::qWait(20);
            QVERIFY2(test.pending_shown(f), test.name);
            QVERIFY2(f.config() == before && f.session.info().generation == generation, test.name);
            QVERIFY2(!f.session.info().dirty && !f.session.info().can_undo, test.name);
            QVERIFY2(file_bytes(f.data.root / ".local/diff.toml") == local_file, test.name);
            f.page->findChild<QPushButton *>("settingsCancel")->click();
            QVERIFY2(!f.page->isVisible(), test.name);
            QTest::qWait(20);
            QVERIFY2(f.config() == before && f.session.info().generation == generation, test.name);
            f.page->show();
            QVERIFY2(!test.pending_shown(f), test.name);
            test.press(f);
            QVERIFY2(test.pending_shown(f), test.name);
            QVERIFY2(f.config() == before, test.name);
            f.page->findChild<QPushButton *>("settingsOk")->click();
            QTRY_VERIFY2(!f.page->isVisible(), test.name);
            f.settle();
            QVERIFY2(test.applied(f.config()), test.name);
            QVERIFY2(f.session.info().generation == generation + 1, test.name);
            QVERIFY2(f.session.info().dirty, test.name);
            // OK changes the project only; the files change when the project is saved.
            QVERIFY2(file_bytes(f.data.root / ".local/diff.toml") == local_file, test.name);
            QVERIFY2(file_bytes(f.data.root / "diff.toml") == shared_file, test.name);
            f.page->show();
            QVERIFY2(!test.pending_shown(f) || test.applied(f.config()), test.name);
            f.page->findChild<QPushButton *>("settingsOk")->click();
            QTRY_VERIFY2(!f.page->isVisible(), test.name);
            QTest::qWait(20);
            QVERIFY2(f.session.info().generation == generation + 1, test.name);
            f.session.undo();
            f.settle();
            QVERIFY2(f.config() == before, test.name);
        }
    }
    void adding_object_paths_waits_for_ok()
    {
        QTemporaryDir directory;
        testing::DiffFixture fixture(native_path(directory.path()));
        fixture.project.schema_version = 2;
        fixture.project.comparison_units = {{"tu-main", "unit", "Main", "unit.obj", {}, {}, {}},
                                            {"tu-other", "unit", "Other", "other.obj", {}, {}, {}}};
        fixture.root = native_path(directory.path()) / "add-object";
        save_project_new(fixture.project, fixture.root);
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        SettingsWindow page(session);
        page.show();
        const auto before = session.info().diff_configuration;
        const auto generation = session.info().generation;
        const auto has_entry = [&] {
            return session.info().object_settings && session.info().object_settings->keys.contains("tu-other");
        };
        QVERIFY(!has_entry());
        QVERIFY(!page.findChild<QLineEdit *>("settings_tu-other_object_path"));
        auto *choice = page.findChild<QComboBox *>("settingsObjectChoice");
        choice->setCurrentIndex(choice->findData("tu-other"));
        QVERIFY(choice->currentIndex() >= 0);
        auto *add = page.findChild<QPushButton *>("settingsObjectAdd");
        add->click();
        QTest::qWait(20);
        QVERIFY(page.findChild<QLineEdit *>("settings_tu-other_object_path"));
        QCOMPARE(page.findChild<QLabel *>("settingsSaved_tu-other_object_path")->text(), QString("Not set"));
        QVERIFY(!has_entry() && session.info().generation == generation && !session.info().dirty);
        QVERIFY(session.info().diff_configuration == before);
        QVERIFY(!std::filesystem::exists(fixture.root / ".local/diff.toml"));
        page.close();
        QVERIFY(page.isVisible());
        answer_discard_question(page, "settingsDiscardChanges");
        QVERIFY(!page.isVisible());
        QVERIFY(!page.findChild<QLineEdit *>("settings_tu-other_object_path"));
        QVERIFY(!has_entry() && session.info().generation == generation);
        page.show();
        QVERIFY(!page.findChild<QLineEdit *>("settings_tu-other_object_path"));
        choice->setCurrentIndex(choice->findData("tu-other"));
        add->click();
        page.findChild<QLineEdit *>("settings_tu-other_source_path")->setText("other-source.cpp");
        page.findChild<QPushButton *>("settingsOk")->click();
        QTRY_VERIFY(!page.isVisible() && !session.busy());
        QVERIFY(has_entry());
        QCOMPARE(session.info().object_settings->units.at("tu-other").source_path, std::string("other-source.cpp"));
        QCOMPARE(session.info().generation, generation + 1);
        page.show();
        QCOMPARE(page.findChild<QLineEdit *>("settings_tu-other_source_path")->text(), QString("other-source.cpp"));
        session.undo();
        QTRY_VERIFY(!session.busy());
        QVERIFY(!has_entry());
    }
    void one_ok_applies_several_pending_changes_once()
    {
        PathFixture f(layered_settings());
        const auto before = f.config();
        const auto generation = f.session.info().generation;
        const auto stage = [&] {
            f.page->findChild<QPushButton *>("settingsShared_objects_folder")->click();
            f.field("source_folder")->setText("typed-source");
            f.page->findChild<QCheckBox *>("settingsCriterion_name")->click();
            f.page->findChild<QPushButton *>("settingsPaddingShared")->click();
            f.page->findChild<QPushButton *>("settingsLibraryShared")->click();
            f.page->findChild<QLineEdit *>("settingsBuildCommand")->setText("echo typed");
        };
        stage();
        QVERIFY(f.config() == before);
        // Escape asks first; Discard then closes the window like Cancel.
        QTest::keyClick(f.page.get(), Qt::Key_Escape);
        answer_discard_question(*f.page, "settingsDiscardChanges");
        QVERIFY(!f.page->isVisible());
        QVERIFY(f.config() == before && f.session.info().generation == generation);
        f.page->show();
        QCOMPARE(f.field("objects_folder")->text(), QString("mine"));
        QVERIFY(f.field("source_folder")->text().isEmpty());
        QCOMPARE(f.page->findChild<QCheckBox *>("settingsCriterion_name")->isChecked(), before.preferences().name);
        QCOMPARE(f.page->findChild<QComboBox *>("settingsPadding")->currentData().toString(), QString("ignore"));
        QCOMPARE(f.page->findChild<QListWidget *>("settingsLibraries")->item(0)->data(Qt::UserRole).toString(),
                 QString("mine.lib"));
        QCOMPARE(f.page->findChild<QLineEdit *>("settingsBuildCommand")->text(), QString("echo mine"));
        stage();
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QTRY_VERIFY(!f.page->isVisible());
        f.settle();
        QCOMPARE(f.session.info().generation, generation + 1);
        QCOMPARE(f.config().rebuilt_root(), std::string("shared-objects"));
        QCOMPARE(f.config().source_root(), std::string("typed-source"));
        QCOMPARE(f.config().preferences().name, !before.preferences().name);
        QCOMPARE(f.config().preferences().padding, std::string("report"));
        QVERIFY(f.config().library_paths().size() == 1 && f.config().library_paths()[0] == "shared.lib");
        QCOMPARE(f.config().command(), std::string("echo typed"));
        f.page->show();
        QCOMPARE(f.field("objects_folder")->text(), QString("shared-objects"));
        QCOMPARE(f.field("source_folder")->text(), QString("typed-source"));
        QCOMPARE(f.page->findChild<QComboBox *>("settingsPadding")->currentData().toString(), QString("report"));
        QCOMPARE(f.page->findChild<QLineEdit *>("settingsBuildCommand")->text(), QString("echo typed"));
        f.session.undo();
        f.settle();
        QVERIFY(f.config() == before);
    }
    void ok_applies_nothing_while_a_change_has_a_problem()
    {
        PathFixture f;
        const auto before = f.config();
        f.page->findChild<QCheckBox *>("settingsCriterion_type")->click();
        f.field("objects_folder")->setText("?:/missing<path>");
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QTest::qWait(20);
        QVERIFY(f.page->isVisible());
        QVERIFY(f.config() == before && !f.session.info().dirty);
        QCOMPARE(f.page->findChild<QLabel *>("settingsMessage")->text(), QString("Check the path in Objects folder."));
        f.page->findChild<QComboBox *>("settingsBuildFile")->setCurrentIndex(1);
        f.page->findChild<QLineEdit *>("settingsBuildCommand")->setText("echo shared");
        f.page->findChild<QLineEdit *>("settingsBuildRunIn")->setText("E:/outside");
        f.field("objects_folder")->setText("fixed-objects");
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QTest::qWait(20);
        QVERIFY(f.page->isVisible());
        QVERIFY(f.config() == before && !f.session.info().dirty);
        QVERIFY(f.page->findChild<QLabel *>("settingsMessage")->text().contains("only be saved on This machine"));
        f.page->findChild<QLineEdit *>("settingsBuildRunIn")->setText("inside");
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QTRY_VERIFY(!f.page->isVisible());
        f.settle();
        QCOMPARE(f.config().rebuilt_root(), std::string("fixed-objects"));
        QCOMPARE(f.config().preferences().type, !before.preferences().type);
        QCOMPARE(f.config().run_in(), std::string("inside"));
    }
    void ok_shows_which_path_has_a_problem()
    {
        QTemporaryDir directory;
        testing::DiffFixture fixture(native_path(directory.path()));
        fixture.project.schema_version = 2;
        fixture.project.comparison_units = {{"tu-main", "unit", "Main", "unit.obj", {}, {}, {}},
                                            {"tu-other", "unit", "Other", "other.obj", {}, {}, {}}};
        fixture.root = native_path(directory.path()) / "object-problem";
        save_project_new(fixture.project, fixture.root);
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        SettingsWindow page(session);
        page.show();
        const auto before = session.info().diff_configuration;
        auto *choice = page.findChild<QComboBox *>("settingsObjectChoice");
        auto *add = page.findChild<QPushButton *>("settingsObjectAdd");
        for (const auto *id : {"tu-main", "tu-other"})
        {
            choice->setCurrentIndex(choice->findData(id));
            QVERIFY(choice->currentIndex() >= 0);
            add->click();
        }
        auto *message = page.findChild<QLabel *>("settingsMessage");
        auto *ok = page.findChild<QPushButton *>("settingsOk");
        page.findChild<QLineEdit *>("settings_tu-main_object_path")->setText("main.obj");
        auto *other = page.findChild<QLineEdit *>("settings_tu-other_object_path");
        other->setText("?:/missing<path>");
        // Clear the message that typing showed, so the text read below is the one OK shows.
        message->clear();
        ok->click();
        QTest::qWait(20);
        QVERIFY(page.isVisible());
        QVERIFY(session.info().diff_configuration == before && !session.info().dirty);
        QVERIFY2(message->text().startsWith("Check the path in Object file for ") && message->text().contains("other.obj"),
                 qPrintable(message->text()));
        // The message belongs to that row, so correcting the path clears it.
        other->setText("fixed.obj");
        QVERIFY(message->text().isEmpty());
        page.findChild<QLineEdit *>("settingsBuildCommand")->setText("echo build");
        page.findChild<QLineEdit *>("settingsBuildRunIn")->setText("?:/missing<path>");
        ok->click();
        QTest::qWait(20);
        QVERIFY(page.isVisible());
        QCOMPARE(message->text(), QString("Check the Run in folder."));
        page.findChild<QLineEdit *>("settingsBuildRunIn")->setText("inside");
        ok->click();
        QTRY_VERIFY(!page.isVisible() && !session.busy());
        QCOMPARE(session.info().object_settings->units.at("tu-other").object_path, std::string("fixed.obj"));
        QCOMPARE(session.info().object_settings->units.at("tu-main").object_path, std::string("main.obj"));
        QCOMPARE(session.info().diff_configuration.run_in(), std::string("inside"));
    }
    void a_removed_path_says_what_is_left()
    {
        const auto label = [](PathFixture &f, const QString &name) {
            return f.page->findChild<QLabel *>("settingsSaved_" + name)->text();
        };
        {
            PathFixture f(parse_diff_configuration({{"diff.toml", ""}}, "[units.unit]\nobject_path='mine.obj'\n"));
            f.page->findChild<QPushButton *>("settingsRemove_unit_object_path")->click();
            QCOMPARE(label(f, "unit_object_path"), QString("Apply or OK clears the saved value."));
            f.page->findChild<QPushButton *>("settingsOk")->click();
            QTRY_VERIFY(!f.page->isVisible());
            f.settle();
            QVERIFY(!f.config().units().contains("unit"));
        }
        PathFixture f(layered_settings());
        f.page->findChild<QPushButton *>("settingsRemove_unit_object_path")->click();
        QCOMPARE(label(f, "unit_object_path"), QString("Apply or OK removes this machine's value."));
        // Clearing a path that This machine and Shared both set: This machine's value goes, or both do for Shared.
        f.field("objects_folder")->clear();
        QCOMPARE(label(f, "objects_folder"), QString("Apply or OK removes this machine's value."));
        f.file("objects_folder", DiffSettingsFile::Shared);
        QCOMPARE(label(f, "objects_folder"), QString("Apply or OK clears the saved value."));
    }
    // A path chosen for Original whose image is refused is not left waiting for OK; one whose image is attached is.
    void original_choose_waits_for_ok_only_when_the_image_is_attached()
    {
        PathFixture f;
        const auto choose = [&](const std::string &name) {
            QTimer::singleShot(0, f.page.get(), [&, name] {
                if (auto *chooser = f.page->findChild<QFileDialog *>())
                {
                    chooser->selectFile(path_text(f.data.root / name));
                    QMetaObject::invokeMethod(chooser, "accept", Qt::DirectConnection);
                }
            });
            f.page->findChild<QPushButton *>("settingsBrowse_original")->click();
        };
        const auto wrong = path_text(f.data.root / "wrong.exe");
        QVERIFY(QFile::copy(path_text(f.data.image_path), wrong));
        {
            QFile file(wrong);
            QVERIFY(file.open(QIODevice::Append));
            file.write("different bytes");
        }
        QVERIFY(QFile::copy(path_text(f.data.image_path), path_text(f.data.root / "right.exe")));
        QSignalSpy errors(&f.session, &Session::errorOccurred);
        choose("wrong.exe");
        QTRY_VERIFY(!errors.isEmpty() && !f.session.busy());
        QVERIFY(f.field("original")->text().isEmpty());
        QVERIFY(!f.page->findChild<QLabel *>("settingsMessage")->text().isEmpty());
        const auto refused = f.session.info().generation;
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QTRY_VERIFY(!f.page->isVisible());
        QTest::qWait(20);
        QVERIFY(f.config().original().empty());
        QCOMPARE(f.session.info().generation, refused);
        QVERIFY(!f.session.info().dirty);
        f.page->show();
        errors.clear();
        choose("right.exe");
        QTRY_VERIFY(!f.session.busy());
        QTest::qWait(20);
        QVERIFY(errors.isEmpty());
        QVERIFY(f.field("original")->text().endsWith("right.exe"));
        const auto generation = f.session.info().generation;
        f.page->findChild<QPushButton *>("settingsOk")->click();
        QTRY_VERIFY(!f.page->isVisible());
        f.settle();
        QVERIFY2(QString::fromStdString(f.config().original()).endsWith("right.exe"), f.config().original().c_str());
        QCOMPARE(f.session.info().generation, generation + 1);
    }
    // The network path chosen for Run in is approved only when the project accepts OK's change.
    void a_refused_ok_approves_no_network_path()
    {
        QSettings settings;
        // main() sends the settings to the test's own folder.
        QCOMPARE(settings.format(), QSettings::IniFormat);
        PathFixture f;
        const QString network = "//synthetic.invalid/share/refused-ok";
        f.page->findChild<QLineEdit *>("settingsBuildCommand")->setText("echo pending");
        auto *run_in = f.page->findChild<QLineEdit *>("settingsBuildRunIn");
        QTest::keyClicks(run_in, network);
        QCOMPARE(run_in->property("chosenHere").toString(), network);
        f.page->findChild<QComboBox *>("settingsBuildFile")->setCurrentIndex(0);
        auto *ok = f.page->findChild<QPushButton *>("settingsOk");
        bool submit = true;
        connect(&f.session, &Session::busyChanged, f.page.get(), [&](bool busy) {
            if (!busy && std::exchange(submit, false))
                ok->click();
        });
        QSignalSpy errors(&f.session, &Session::errorOccurred);
        f.session.rename_module("unit", "Renamed", "renamed.obj");
        QTRY_VERIFY(!errors.isEmpty() && !f.session.busy());
        QVERIFY(f.page->findChild<QLabel *>("settingsMessage")->text().contains("changed on an out-of-date project"));
        QVERIFY(f.page->isVisible());
        QVERIFY(f.config().run_in().empty());
        QVERIFY(!may_probe_network_path(settings, f.session.info().root, network));
        ok->click();
        QTRY_VERIFY(!f.page->isVisible());
        f.settle();
        QCOMPARE(f.config().run_in(), network.toStdString());
        QVERIFY(may_probe_network_path(settings, f.session.info().root, network));
    }
    void paths_apply_and_undo()
    {
#ifndef HAS_SETTINGS
        QFAIL("B-14 requires the Settings page");
#else
        QTemporaryDir temporary;
        testing::DiffFixture fixture(native_path(temporary.path()));
        Session session;
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        SettingsWindow page(session);
        page.show();
        auto *field = page.findChild<QLineEdit *>("settings_objects_folder");
        QVERIFY(field);
        field->setText("..\\objects");
        page.findChild<QPushButton *>("settingsApply_objects_folder")->click();
        QTRY_COMPARE(session.info().diff_configuration.rebuilt_root(), std::string("../objects"));
        QCOMPARE(session.info().diff_configuration.origin("rebuilt_root"), DiffSettingsFile::ThisMachine);
        session.undo();
        QTRY_VERIFY(session.info().diff_configuration.rebuilt_root().empty());
#endif
    }
};
int main(int argc, char **argv)
{
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("gui-settings");
    QStandardPaths::setTestModeEnabled(true);
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QTemporaryDir settings;
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    GuiSettingsTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_settings_tests.moc"
