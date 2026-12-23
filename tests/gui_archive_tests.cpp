#include "diff_archive_fixture.hpp"
#include "diff_fixture.hpp"
#include "omf_library_fixture.hpp"
#include "diffzilla/export.hpp"
#include "gui/archive_member_dialog.hpp"
#include "gui/window.hpp"
#include <QAction>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QFileDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QTableView>
#include <QTreeView>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>
#include <chrono>
#include <fstream>
#include <thread>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;

using namespace diffzilla;
using namespace diffzilla::gui;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
ProjectSnapshot saved(const fs::path& root)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;)
        try {
            return load_project_snapshot(root);
        } catch (const ProjectBusyError&) {
            if (std::chrono::steady_clock::now() >= deadline)
                throw;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
}
std::vector<std::byte> empty_library()
{
    const std::string magic = "!<arch>\n";
    const auto b = std::as_bytes(std::span(magic.data(), magic.size()));
    return {b.begin(), b.end()};
}
void write(const fs::path& path, const std::vector<std::byte>& bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
std::vector<std::byte> changed(const std::vector<std::byte>& source)
{
    auto bytes = source;
    const auto object = d::parse_coff(bytes);
    bytes[object.sections()[0].raw_offset + 1] = std::byte{2};
    return bytes;
}
ArchiveMemberDialog* visible_picker(QWidget* owner)
{
    for (auto* picker : owner->findChildren<ArchiveMemberDialog*>())
        if (picker->isVisible())
            return picker;
    return nullptr;
}
class Choice
{
  public:
    Choice(QWidget* owner, QString query = {}, QString selector = {}, bool cancel = false)
        : owner_(owner), query_(std::move(query)), selector_(std::move(selector)), cancel_(cancel)
    {
        timer_.setInterval(10);
        QObject::connect(&timer_, &QTimer::timeout, &timer_, [this] {
            if (!owner_)
                return;
            auto* picker = visible_picker(owner_);
            if (!picker)
                return;
            if (cancel_) {
                acted = true;
                timer_.stop();
                picker->reject();
                return;
            }
            auto* filter = picker->findChild<QLineEdit*>("archiveMemberFilter");
            if (filter->text() != query_) {
                filter->setText(query_);
                return;
            }
            auto* table = picker->findChild<QTableView*>("archiveMembers");
            if (!table->isEnabled())
                return;
            auto* button = picker->findChild<QPushButton*>("openArchiveMember");
            if (!selector_.isEmpty())
                picker->findChild<QLineEdit*>("archiveMemberSelector")->setText(selector_);
            else if (table->model()->rowCount()) {
                table->setCurrentIndex(table->model()->index(0, 0));
                table->selectRow(0);
            }
            if (button->isEnabled()) {
                acted = true;
                timer_.stop();
                button->click();
            }
        });
        timer_.start();
    }
    bool acted = false;

  private:
    QTimer timer_;
    QPointer<QWidget> owner_;
    QString query_, selector_;
    bool cancel_;
};
} // namespace
class ArchiveGuiTests final : public QObject
{
    Q_OBJECT
  private slots:
    void paged_catalog_and_latest_filter()
    {
        QTemporaryDir root;
        QVERIFY(root.isValid());
        testing::DiffFixture fixture(native_path(root.path()));
        const auto object = read_binary(fixture.object_path);
        auto bytes = empty_library();
        for (unsigned i = 0; i < 600; ++i)
            testing::archive_append(bytes, "member" + std::to_string(i) + ".obj/", object);
        ArchiveMemberDialog picker(d::parse_archive(bytes));
        picker.show();
        auto* table = picker.findChild<QTableView*>("archiveMembers");
        auto* count = picker.findChild<QLabel*>("archiveMemberCount");
        auto* next = picker.findChild<QPushButton*>("archiveNext");
        auto* previous = picker.findChild<QPushButton*>("archivePrevious");
        QTRY_VERIFY_WITH_TIMEOUT(
            table->isEnabled() && table->model()->rowCount() == 256 && count->text().contains("of 600"), 10000);
        const auto capture = qEnvironmentVariable("DIFFZILLA_ARCHIVE_DIALOG_CAPTURE");
        if (!capture.isEmpty())
            QVERIFY(picker.grab().save(capture));
        QVERIFY(next->isEnabled() && !previous->isEnabled());
        next->click();
        QTRY_VERIFY_WITH_TIMEOUT(
            table->isEnabled() && table->model()->index(0, 0).data(Qt::UserRole).toULongLong() == 256, 10000);
        QVERIFY(previous->isEnabled());
        auto* filter = picker.findChild<QLineEdit*>("archiveMemberFilter");
        filter->setText("member1");
        filter->setText("member599");
        QTRY_VERIFY_WITH_TIMEOUT(table->isEnabled() && table->model()->rowCount() == 1 &&
                                     table->model()->index(0, 0).data(Qt::UserRole).toULongLong() == 599,
                                 10000);
        QTest::qWait(30);
        QCOMPARE(table->model()->rowCount(), 1);
        picker.findChild<QPushButton*>("openArchiveMember")->click();
        QTRY_COMPARE_WITH_TIMEOUT(picker.result(), int(QDialog::Accepted), 10000);
        QVERIFY(picker.selected() == 599);
    }
    void ambiguous_names_and_metadata()
    {
        QTemporaryDir root;
        QVERIFY(root.isValid());
        testing::DiffFixture fixture(native_path(root.path()));
        const auto object = read_binary(fixture.object_path);
        auto bytes = empty_library();
        testing::archive_append(bytes, "same.obj/", object);
        testing::archive_append(bytes, "same.obj/", object);
        testing::archive_append(bytes, "import.obj/", testing::archive_import());
        const auto archive = d::parse_archive(bytes);
        ArchiveMemberDialog picker(archive);
        picker.show();
        auto* table = picker.findChild<QTableView*>("archiveMembers");
        auto* open = picker.findChild<QPushButton*>("openArchiveMember");
        auto* selector = picker.findChild<QLineEdit*>("archiveMemberSelector");
        auto* message = picker.findChild<QLabel*>("archiveMemberMessage");
        QTRY_VERIFY_WITH_TIMEOUT(table->isEnabled() && table->model()->rowCount() == 2, 10000);
        selector->setText("same.obj");
        open->click();
        QTRY_VERIFY_WITH_TIMEOUT(message->text().contains("ambiguous") && open->isEnabled(), 10000);
        QVERIFY(!picker.selected());
        picker.findChild<QCheckBox*>("archiveOtherMembers")->setChecked(true);
        picker.findChild<QLineEdit*>("archiveMemberFilter")->setText("import");
        QTRY_VERIFY_WITH_TIMEOUT(table->isEnabled() && table->model()->rowCount() == 1, 10000);
        table->setCurrentIndex(table->model()->index(0, 0));
        // An import record can be chosen, and the message says that LINK makes its code.
        QTRY_VERIFY_WITH_TIMEOUT(open->isEnabled(), 10000);
        const auto tooltip = table->model()->index(0, 0).data(Qt::ToolTipRole).toString();
        QVERIFY(tooltip.contains("fixture.dll") && tooltip.contains("_Function@8") && tooltip.contains("Hint: 42"));
        selector->setText("name:import.obj");
        open->click();
        QTRY_VERIFY_WITH_TIMEOUT(message->text().contains("import record for Function (by name, hint 42)") &&
                                     message->text().contains("Imports tab") && picker.isVisible(),
                                 10000);
        // Case is ignored, and two objects of one name are still ambiguous.
        selector->setText("SAME.OBJ");
        open->click();
        QTRY_VERIFY_WITH_TIMEOUT(message->text().contains("ambiguous") && open->isEnabled(), 10000);
        selector->setText(text("id:" + archive.members()[1].identity));
        open->click();
        QTRY_COMPARE_WITH_TIMEOUT(picker.result(), int(QDialog::Accepted), 10000);
        QVERIFY(picker.selected() == 1);
    }
    void cancel_pending_catalog()
    {
        const auto archive = d::parse_archive(empty_library());
        QPointer<ArchiveMemberDialog> picker = new ArchiveMemberDialog(archive);
        picker->show();
        picker->reject();
        delete picker.data();
        QVERIFY(!picker);
        QTest::qWait(30);
        QVERIFY(archive.members().empty());
        QCOMPARE(archive_member_label("<b>name\n\t"), QString("<b>name\\n\\t"));
    }
    void mapped_library_masks_and_unique_refresh()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        testing::DiffFixture fixture(root);
        const auto original = read_binary(fixture.object_path), different = changed(original);
        auto bytes = empty_library();
        testing::archive_append(bytes, "decoy.obj/", original);
        testing::archive_append(bytes, "chosen.obj/", different);
        const auto captured = d::parse_archive(bytes);
        const auto selected = captured.object(1);
        const auto file = root / "compiled.lib";
        write(file, bytes);
        auto project = fixture.project;
        DiffMask mask;
        mask.id = "field";
        mask.image_sha256 = project.image.sha256;
        mask.unit = "unit";
        mask.location = DiffMaskLocation::File;
        mask.side = DiffMaskSide::Base;
        mask.offset = captured.members()[1].data_offset + selected.sections()[0].raw_offset + 1;
        mask.size = 1;
        mask.note = "Reviewed library field";
        project.diff_configuration = with_diff_mask({}, mask);
        const auto mapping = root / "masked-project";
        save_project_new(project, mapping);
        const auto before = load_project_snapshot(mapping).project().digest;
        MainWindow mapper;
        mapper.open_project(text(mapping.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        compare::Access window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit");
        Choice choice(window, "chosen");
        window.open_archive(text(file.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* member = window->findChild<QLabel*>("diffArchiveMember");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("your object 1 B") &&
                                      status->text().contains("effective 100.00%"),
                                  qPrintable(status->text()), 15000);
        QVERIFY(choice.acted);
        QVERIFY(member->text().contains("chosen.obj") && member->toolTip().contains(text(captured.sha256())));
        const auto capture = qEnvironmentVariable("DIFFZILLA_ARCHIVE_WINDOW_CAPTURE");
        if (!capture.isEmpty())
            QVERIFY(window->grab().save(capture));
        QVERIFY(fs::remove(file));
        const auto generation = mapper.session().info().generation;
        mapper.session().rename_module("unit", "Changed module");
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().generation > generation && !mapper.session().busy() &&
                                     window->findChild<QAction*>("diffRenameSymbol")->isEnabled(),
                                 15000);
        QVERIFY(status->text().contains("your object 1 B"));
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty &&
                                     window->findChild<QAction*>("diffRenameSymbol")->isEnabled(),
                                 15000);
        auto reordered = empty_library();
        testing::archive_append(reordered, "chosen.obj/", different);
        testing::archive_append(reordered, "decoy.obj/", original);
        write(file, reordered);
        const auto fresh = d::parse_archive(reordered);
        bool unexpected = false;
        QTimer guard;
        guard.setInterval(10);
        connect(&guard, &QTimer::timeout, &guard, [&] {
            if (auto* picker = visible_picker(window)) {
                unexpected = true;
                picker->reject();
            }
        });
        guard.start();
        window->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY2_WITH_TIMEOUT(member->toolTip().contains(text(fresh.sha256())) &&
                                      status->text().contains("your object 0 B") &&
                                      window->findChild<QAction*>("diffRenameSymbol")->isEnabled(),
                                  qPrintable(status->text()), 15000);
        guard.stop();
        QVERIFY(!unexpected);
        QVERIFY(!status->text().contains("effective 100.00%"));
        QVERIFY(read_binary(fixture.object_path) == original);
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(!window, 10000);
        QCOMPARE(saved(mapping).project().digest, before);
    }
    void duplicate_refresh_requires_choice()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        testing::DiffFixture fixture(root);
        const auto object = read_binary(fixture.object_path);
        auto bytes = empty_library();
        testing::archive_append(bytes, "same.obj/", object);
        testing::archive_append(bytes, "same.obj/", changed(object));
        const auto archive = d::parse_archive(bytes);
        const auto file = root / "duplicate.lib";
        write(file, bytes);
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        compare::Access window = compare::object(mapper);
        window.follow_symbol("entry", "unit");
        Choice choice(window, "same", text("id:" + archive.members()[1].identity));
        window.open_archive(text(file.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* member = window->findChild<QLabel*>("diffArchiveMember");
        QTRY_VERIFY_WITH_TIMEOUT(choice.acted &&
                                     member->text().contains(QString::number(archive.members()[1].header_offset, 16)) &&
                                     window->findChild<QAction*>("diffRenameSymbol")->isEnabled(),
                                 15000);
        bytes[archive.members()[0].header_offset + 16] = std::byte{'0'};
        write(file, bytes);
        window->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("identity is missing") &&
                                      window->findChild<QPushButton*>("chooseDiffArchiveMember")->isEnabled(),
                                  qPrintable(status->text()), 15000);
        QVERIFY(!window->findChild<QAction*>("diffRenameSymbol")->isEnabled());
        QVERIFY(!visible_picker(window));
        QVERIFY(!mapper.session().info().dirty);
        const auto refreshed=d::parse_archive(bytes);
        Choice new_choice(window,"same",text("id:"+refreshed.members()[1].identity));
        auto* choose_action=window->findChild<QAction*>("chooseDiffArchiveMemberAction");QVERIFY(choose_action && choose_action->isEnabled());
        testing::reachability::EffectReceipt member_menu_effect(choose_action);
        choose_action->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(new_choice.acted && window->findChild<QAction*>("diffRenameSymbol")->isEnabled(),15000);
        QVERIFY(member->text().contains(QString::number(refreshed.members()[1].header_offset,16)));
        member_menu_effect.write("Selected the second library object by its exact member identity.");
        Choice first_choice(window,"same",text("id:"+refreshed.members()[0].identity));
        auto* choose_button=window->findChild<QPushButton*>("chooseDiffArchiveMember");QVERIFY(choose_button && choose_button->isEnabled());
        testing::reachability::EffectReceipt member_button_effect(choose_button);
        choose_button->click();
        QTRY_VERIFY_WITH_TIMEOUT(first_choice.acted && status->text().contains("100.00% strict"),15000);
        QVERIFY(member->text().contains(QString::number(refreshed.members()[0].header_offset,16)));
        member_button_effect.write("Selected the first library object and compared it at 100.00% strict.");
    }
    void cancel_library_selection()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto bytes = empty_library();
        testing::archive_append(bytes, "unit.obj/", read_binary(fixture.object_path));
        const auto file = native_path(directory.path()) / "library.lib";
        write(file, bytes);
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        window.follow_symbol("entry", "unit");
        Choice choice(window, {}, {}, true);
        window.open_archive(text(file.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(
            choice.acted && window->findChild<QPushButton*>("chooseDiffArchiveMember")->isEnabled(), 15000);
        QVERIFY(!window->findChild<QAction*>("diffRenameSymbol")->isEnabled());
        QVERIFY(!mapper.session().info().dirty);
    }
    void focus_defers_file_refresh_until_picker_closes()
    {
        struct Resume {
            ~Resume()
            {
                QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                          Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
            }
        } resume;
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto bytes = empty_library();
        testing::archive_append(bytes, "unit.obj/", read_binary(fixture.object_path));
        const auto file = native_path(directory.path()) / "library.lib";
        write(file, bytes);
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        compare::Access window = compare::object(mapper);
        bool removed = false, read_during_picker = false;
        window.follow_symbol("entry", "unit");
        int phase = 0;
        QElapsedTimer elapsed;
        QTimer driver;
        driver.setInterval(10);
        connect(&driver, &QTimer::timeout, &driver, [&] {
            if (!window)
                return;
            auto* picker = visible_picker(window);
            if (!picker)
                return;
            if (phase == 0) {
                removed = fs::remove(file);
                phase = 1;
                elapsed.start();
                QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                          Q_ARG(Qt::ApplicationState, Qt::ApplicationInactive));
                QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                          Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
            } else if (phase == 1 && elapsed.elapsed() > 150) {
                const auto status = window->findChild<QLabel*>("diffStatus")->text();
                read_during_picker = status.contains("Loading library") || status.contains("cannot open archive");
                phase = 2;
                driver.stop();
                picker->reject();
            }
        });
        driver.start();
        window.open_archive(text(file.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(phase == 2 && status->text().contains("cannot open archive"),
                                  qPrintable(status->text()), 15000);
        QVERIFY(removed && !read_during_picker);
        QVERIFY(!mapper.session().info().dirty);
    }
    void close_parent_during_picker()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto bytes = empty_library();
        testing::archive_append(bytes, "unit.obj/", read_binary(fixture.object_path));
        const auto file = native_path(directory.path()) / "library.lib";
        write(file, bytes);
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        compare::Access window = compare::object(mapper);
        bool closed = false;
        window.follow_symbol("entry", "unit");
        QTimer closer;
        closer.setInterval(10);
        connect(&closer, &QTimer::timeout, &closer, [&] {
            if (window && visible_picker(window)) {
                closed = true;
                closer.stop();
                window->close();
            }
        });
        closer.start();
        window.open_archive(text(file.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(!window, 15000);
        QVERIFY(closed);
        QVERIFY(!mapper.session().info().dirty);
    }
    // The Modules panel records a module's library from a chosen member (a
    // repeated name is kept by identity) after review, and removes it again.
    void modules_panel_records_library()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        const auto object = read_binary(fixture.object_path);
        auto bytes = empty_library();
        testing::archive_append(bytes, "same.obj/", object);
        testing::archive_append(bytes, "same.obj/", changed(object));
        const auto selector = text("id:" + d::parse_archive(bytes).members()[1].identity);
        record_library(bytes, selector, selector);
    }
    // A module of an OMF library is often called after the full path of its source. Another build folder
    // changes that path, so only the file name is recorded, unless another module has it too.
    void modules_panel_records_omf_file_name()
    {
        testing::OmfLibrary library;
        for (const auto* name : {"C:\\build\\unit.c", "C:\\build\\a\\same.c", "C:\\build\\b\\same.c"})
            library.add(testing::OmfModule(name).code("\xc3", {"entry"}).end());
        library.finish();
        record_library(library.bytes, "C:\\build\\unit.c", "unit.c");
        record_library(library.bytes, "C:\\build\\b\\same.c", "C:\\build\\b\\same.c");
    }

  private:
    void record_library(const std::vector<std::byte>& bytes, const QString& selector, const QString& recorded)
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        testing::DiffFixture fixture(root);
        const auto file = root / "LIBFIX.LIB";
        write(file, bytes);
        QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* modules = mapper.findChild<QTreeView*>("modulesView");
        auto* button = mapper.findChild<QPushButton*>("libraryModuleButton");
        QVERIFY(modules && button && modules->model()->rowCount() > 0);
        modules->setCurrentIndex(modules->model()->index(0, 0));
        emit modules->clicked(modules->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 5000);
        const auto module = mapper.session().info().module_summaries.front().id;
        const auto library = [&] {
            for (const auto& summary : mapper.session().info().module_summaries)
                if (summary.id == module) return summary.library;
            return QString{};
        };
        QStringList seen;
        bool remove = false;
        QTimer driver;
        connect(&driver, &QTimer::timeout, this, [&] {
            auto* modal = QApplication::activeModalWidget();
            if (!modal) return;
            if (auto* files = qobject_cast<QFileDialog*>(modal)) {
                seen << "file";
                files->selectFile(text(file.generic_string()));
                static_cast<QDialog*>(files)->accept();
            } else if (auto* picker = qobject_cast<ArchiveMemberDialog*>(modal)) {
                picker->findChild<QLineEdit*>("archiveMemberSelector")->setText(selector);
                auto* open = picker->findChild<QPushButton*>("openArchiveMember");
                if (open->isEnabled()) { seen << "member"; open->click(); }
            } else if (modal->objectName() == "libraryModuleReview") {
                seen << "review";
                qobject_cast<QMessageBox*>(modal)->button(QMessageBox::Ok)->click();
            } else if (modal->objectName() == "libraryModuleChoice") {
                seen << "choice";
                for (auto* choice : qobject_cast<QMessageBox*>(modal)->buttons())
                    if (choice->text() == (remove ? "Remove library record" : "Choose another member…")) choice->click();
            }
        });
        driver.start(20);
        button->click();
        QCOMPARE(seen, (QStringList{"file", "member", "review"}));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && library() == "LIBFIX.LIB: " + recorded, 15000);
        QVERIFY(mapper.session().info().dirty);
        QTRY_VERIFY_WITH_TIMEOUT(modules->model()->index(0, 0).data().toString().endsWith("[LIBFIX.LIB]"), 5000);
        seen.clear();
        remove = true;
        modules->setCurrentIndex(modules->model()->index(0, 0));
        emit modules->clicked(modules->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 5000);
        button->click();
        driver.stop();
        QCOMPARE(seen, QStringList{"choice"});
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && library().isEmpty(), 15000);
    }

  private slots:
    void package_library_without_mapper()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        testing::DiffFixture fixture(root);
        const auto image = load_pe(fixture.image_path);
        const auto packet = root / "package";
        export_project(load_project_snapshot(fixture.root), image, packet);
        auto bytes = empty_library();
        testing::archive_append(bytes, "unit.obj/", read_binary(fixture.object_path));
        const auto file = root / "library.lib";
        write(file, bytes);
        auto context = std::make_shared<ProjectContext>();
        compare::Access window = compare::new_object(context, {});
        window->show();
        window.open_package(text(packet.generic_string()));
        Choice choice(window, "unit.obj");
        window.open_archive(text(file.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(choice.acted && status->text().contains("100.00% strict"), qPrintable(status->text()),
                                  15000);
        QVERIFY(!window->findChild<QAction*>("diffRenameSymbol")->isEnabled());
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(!window, 10000);
    }
};
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("archive-diff");
    QTemporaryDir settings;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    ArchiveGuiTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_archive_tests.moc"
