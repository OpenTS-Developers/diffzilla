#include "diff_fixture.hpp"
#include "diffzilla/export.hpp"
#include "gui/theme.hpp"
#include "gui/diff_mask_editor.hpp"
#include "gui/window.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QTableView>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>
#include <chrono>
#include <thread>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;


using namespace diffzilla;
using namespace diffzilla::gui;
namespace
{
ProjectSnapshot saved(const std::filesystem::path& root)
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
DiffMask seed()
{
    DiffMask mask;
    mask.image_sha256 = std::string(64, 'a');
    mask.symbol = "entry";
    mask.offset = 1;
    mask.size = 1;
    return mask;
}
void change_object(const testing::DiffFixture& fixture)
{
    auto bytes = read_binary(fixture.object_path);
    const auto object = diff::parse_coff(bytes);
    const auto& symbol = object.symbols()[*diff::find_definition(object, "Entry")];
    bytes[object.sections()[*symbol.section].raw_offset + 1] = std::byte{2};
    std::ofstream out(fixture.object_path, std::ios::binary | std::ios::trunc);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
} // namespace
class MaskEditorTests final : public QObject
{
    Q_OBJECT
  private slots:
    void strict_fields_large_confirmation_and_noop()
    {
        const auto original = parse_diff_configuration(
            {{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[masks]\nconfirmation_bytes=4\n"}});
        const auto files = original.files();
        DiffMaskEditor dialog(original, seed());
        auto* apply = dialog.findChild<QPushButton*>("diffMaskApply");
        auto* note = dialog.findChild<QLineEdit*>("diffMaskNote");
        auto* offset = dialog.findChild<QLineEdit*>("diffMaskOffset");
        auto* size = dialog.findChild<QLineEdit*>("diffMaskSize");
        auto* confirmed = dialog.findChild<QCheckBox*>("diffMaskConfirmLarge");
        auto* error = dialog.findChild<QLabel*>("diffMaskError");
        QVERIFY(apply && note && offset && size && confirmed && error);
        auto* technical = dialog.findChild<QLabel*>("diffMaskTechnical");
        QVERIFY(technical && technical->isHidden() && technical->text().contains(QString(64, 'a')));
        QVERIFY(confirmed->isHidden());
        apply->click();
        QVERIFY(!dialog.configuration());
        QVERIFY(!error->text().isEmpty());
        note->setText(QString(3000, QChar(0x00e9)));
        apply->click();
        QVERIFY(!dialog.configuration());
        note->setText("Reviewed exact range");
        for (const auto value : {"-1", "+1", "1x", "18446744073709551616", "0x"}) {
            offset->setText(value);
            apply->click();
            QVERIFY(!dialog.configuration());
            QVERIFY(!error->text().isEmpty());
        }
        offset->setText("18446744073709551615");
        apply->click();
        QVERIFY(!dialog.configuration());
        offset->setText("0x2");
        size->setText("0");
        apply->click();
        QVERIFY(!dialog.configuration());
        size->setText("5");
        QVERIFY(confirmed->isEnabled());
        QVERIFY(!confirmed->isHidden());
        apply->click();
        QVERIFY(!dialog.configuration());
        QVERIFY(error->text().contains("Confirm the large range"));
        confirmed->setChecked(true);
        offset->setText("0x3");
        QVERIFY(!confirmed->isChecked());
        confirmed->setChecked(true);
        apply->click();
        QVERIFY(dialog.configuration());
        const auto configured = *dialog.configuration();
        QCOMPARE(configured.masks().size(), std::size_t{1});
        QCOMPARE(configured.masks()[0].offset, std::uint64_t{3});
        QCOMPARE(configured.masks()[0].size, std::uint64_t{5});
        QVERIFY(configured.masks()[0].confirmed_large);
        QVERIFY(original.files() == files);
        DiffMaskEditor unchanged(configured, configured.masks()[0]);
        unchanged.findChild<QPushButton*>("diffMaskApply")->click();
        QVERIFY(unchanged.configuration());
        QVERIFY(*unchanged.configuration() == configured);
        DiffMaskEditor patch(original, seed());
        patch.findChild<QLineEdit*>("diffMaskNote")->setText("Reviewed patch reference");
        auto* location = patch.findChild<QComboBox*>("diffMaskLocation");
        location->setCurrentIndex(location->findData(static_cast<int>(DiffMaskLocation::Rva)));
        QVERIFY(!patch.findChild<QLineEdit*>("diffMaskSymbol")->isEnabled());
        auto* kind = patch.findChild<QComboBox*>("diffMaskKind");
        kind->setCurrentIndex(kind->findData(static_cast<int>(DiffMaskKind::PostLinkPatch)));
        patch.findChild<QPushButton*>("diffMaskApply")->click();
        QVERIFY(!patch.configuration());
        patch.findChild<QLineEdit*>("diffMaskPatch")->setText("patch-record");
        patch.findChild<QPushButton*>("diffMaskApply")->click();
        QVERIFY(patch.configuration());
        QVERIFY(patch.configuration()->masks()[0].symbol.empty());
        QCOMPARE(patch.configuration()->masks()[0].patch, std::string("patch-record"));
    }
    void picker_keeps_stale_decisions_and_filters()
    {
        auto mask = seed();
        mask.id = "stale";
        mask.note = "Old <b>image</b> decision";
        mask.unit = "missing-unit";
        const auto configuration = with_diff_mask({}, mask);
        DiffMaskPicker dialog(configuration);
        auto* rows = dialog.findChild<QTableView*>("diffMaskList");
        auto* filter = dialog.findChild<QLineEdit*>("diffMaskFilter");
        auto* edit = dialog.findChild<QPushButton*>("diffMaskEditSelected");
        auto* remove = dialog.findChild<QPushButton*>("diffMaskRemoveSelected");
        QVERIFY(rows && filter && edit && remove);
        QCOMPARE(rows->model()->rowCount(), 1);
        QCOMPARE(rows->model()->index(0, 0).data(Qt::UserRole).toString(), QString("stale"));
        QCOMPARE(rows->model()->index(0, 6).data().toString(), QString("Old <b>image</b> decision"));
        QVERIFY(rows->model()->index(0, 6).data(Qt::ToolTipRole).toString().contains("&lt;b&gt;image&lt;/b&gt;"));
        filter->setText("not-present");
        QTRY_COMPARE(rows->model()->rowCount(), 0);
        QVERIFY(!edit->isEnabled() && !remove->isEnabled());
        filter->clear();
        QTRY_COMPARE(rows->model()->rowCount(), 1);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QVERIFY(remove->isEnabled());
        remove->click();
        QVERIFY(dialog.removal());
        QCOMPARE(dialog.selected(), std::string("stale"));
        QCOMPARE(configuration.masks().size(), std::size_t{1});
    }
    void add_edit_remove_save_and_shared_history()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        change_object(fixture);
        const auto baseline = saved(fixture.root);
        const auto image = load_pe(fixture.image_path);
        const auto packet = export_project(baseline, image, native_path(directory.path()) / "before-package");
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* rows = window->findChild<QTableView*>("diffRows");
        auto* add = window->findChild<QAction*>("diffMaskBytes");
        auto* manage = window->findChild<QPushButton*>("diffManageMasks");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("99.50% strict"), 15000);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QVERIFY(add->isEnabled());
        bool suggested = false;
        QTimer::singleShot(0, &mapper, [&] {
            auto* dialog = window->findChild<QDialog*>("diffMaskEditor");
            if (!dialog) {
                window->close();
                return;
            }
            suggested = dialog->findChild<QLineEdit*>("diffMaskOffset")->text() == "1" &&
                        dialog->findChild<QLineEdit*>("diffMaskSize")->text() == "1";
            dialog->findChild<QLineEdit*>("diffMaskNote")->setText("Reviewed immediate difference");
            const auto screenshot = qEnvironmentVariable("DIFFZILLA_DIFF_MASK_EDITOR_CAPTURE");
            if (!screenshot.isEmpty()) {
                diffzilla::gui::apply_saved_theme();
                QTest::qWait(80);
                dialog->grab().save(screenshot);
            }
            dialog->findChild<QPushButton*>("diffMaskApply")->click();
        });
        add->trigger();
        QVERIFY(suggested);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty &&
                                     status->text().contains("effective 100.00% strict"),
                                 15000);
        QVERIFY(saved(fixture.root).project().diff_configuration.masks().empty());
        QTRY_VERIFY_WITH_TIMEOUT(manage->isEnabled(), 15000);
        QTimer::singleShot(0, &mapper, [&] {
            auto* picker = window->findChild<QDialog*>("diffMaskPicker");
            if (!picker) {
                window->close();
                return;
            }
            QTimer::singleShot(0, &mapper, [&] {
                auto* editor = window->findChild<QDialog*>("diffMaskEditor");
                if (!editor) {
                    window->close();
                    return;
                }
                editor->findChild<QLineEdit*>("diffMaskNote")->setText("Revised explanation");
                editor->findChild<QPushButton*>("diffMaskApply")->click();
            });
            picker->findChild<QPushButton*>("diffMaskEditSelected")->click();
        });
        auto generation = mapper.session().info().generation;
        manage->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && status->text().contains("effective 100.00% strict"),
                                 15000);
        mapper.session().save("Save one added mask");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        auto snapshot = saved(fixture.root);
        QCOMPARE(snapshot.project().diff_configuration.masks()[0].note, std::string("Reviewed immediate difference"));
        QCOMPARE(snapshot.project().mapping_digest, baseline.project().mapping_digest);
        const auto same_packet = export_project(snapshot, image, native_path(directory.path()) / "after-package");
        QCOMPARE(packet.export_id, same_packet.export_id);
        mapper.session().redo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        mapper.session().save("Save edited mask");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QCOMPARE(saved(fixture.root).project().diff_configuration.masks()[0].note, std::string("Revised explanation"));
        QTRY_VERIFY_WITH_TIMEOUT(manage->isEnabled(), 15000);
        QTimer::singleShot(0, &mapper, [&] {
            auto* picker = window->findChild<QDialog*>("diffMaskPicker");
            if (!picker) {
                window->close();
                return;
            }
            picker->findChild<QPushButton*>("diffMaskRemoveSelected")->click();
        });
        generation = mapper.session().info().generation;
        manage->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation &&
                                     !status->text().contains("effective"),
                                 15000);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && status->text().contains("effective 100.00% strict"),
                                 15000);
        mapper.session().redo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !status->text().contains("effective"), 15000);
        mapper.session().save("Save removed mask");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        snapshot = saved(fixture.root);
        QVERIFY(snapshot.project().diff_configuration.masks().empty());
        QCOMPARE(snapshot.project().digest, baseline.project().digest);
        window->findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("saved snapshot"), 15000);
        QVERIFY(!manage->isEnabled() && !add->isEnabled());
    }
    void data_range_seed_and_cancel_data()
    {
        QTest::addColumn<int>("mode");
        QTest::addColumn<bool>("base");
        for (int mode = 0; mode < 3; ++mode)
            for (bool base : {false, true})
                QTest::newRow(qPrintable(QString("mode-%1-side-%2").arg(mode).arg(base))) << mode << base;
    }
    void data_range_seed_and_cancel()
    {
        QFETCH(int, mode);
        QFETCH(bool, base);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        const auto image = load_pe(fixture.image_path);
        auto project = fixture.project;
        project.sections.push_back({"data", ".rdata", Rva{0x2000}, 0x2200});
        project.contributions[0].section_id = "data";
        project.contributions[0].rva = Rva{0x2000};
        project.contributions[0].size = 4;
        project.contributions[0].kind = SectionKind::ReadOnlyData;
        project.symbols[0].rva = Rva{0x2000};
        project.symbols[0].kind = SymbolKind::Data;
        project.symbols[0].size = 4;
        const auto root = native_path(directory.path()) / "data-project";
        save_project_new(project, root);
        const auto original = image.bytes().subspan(testing::SyntheticPe::at(0x2000), 4);
        std::vector<std::byte> body(original.begin(), original.end());
        body[1] ^= std::byte{1};
        Section section{"data", ".rdata", Rva{0x2000}, 1, SectionKind::ReadOnlyData, InitializedData{body}};
        const auto object = emit_coff(ExportPlan(
            {section}, {{"entry", "Entry", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}}},
            {}));
        {
            std::ofstream out(fixture.object_path, std::ios::binary | std::ios::trunc);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<const char*>(object.bytes.data()),
                      static_cast<std::streamsize>(object.bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* view_status = window->findChild<QLabel*>("diffDataViewStatus");
        auto* view_mode = window->findChild<QComboBox*>("diffDataMode");
        QTRY_VERIFY_WITH_TIMEOUT(view_mode->isEnabled() && view_status->text().contains("Showing 1/1"), 15000);
        view_mode->setCurrentIndex(mode);
        QTRY_VERIFY_WITH_TIMEOUT(view_status->text().contains("Showing 1/1"), 15000);
        auto* rows = window->findChild<QTableView*>("diffRows");
        rows->setCurrentIndex(rows->model()->index(0, base ? 1 : 0));
        auto* add = window->findChild<QAction*>("diffMaskBytes");
        QVERIFY(add->isEnabled());
        bool exact = false;
        QTimer::singleShot(0, &mapper, [&] {
            auto* editor = window->findChild<QDialog*>("diffMaskEditor");
            if (!editor) {
                window->close();
                return;
            }
            exact = editor->findChild<QLineEdit*>("diffMaskOffset")->text() == "1" &&
                    editor->findChild<QLineEdit*>("diffMaskSize")->text() == "1" &&
                    editor->findChild<QComboBox*>("diffMaskSide")->currentData().toInt() ==
                        static_cast<int>(base ? DiffMaskSide::Base : DiffMaskSide::Target) &&
                    editor->findChild<QLineEdit*>("diffMaskSymbol")->text() == "entry";
            editor->reject();
        });
        add->trigger();
        QVERIFY(exact);
        QVERIFY(!mapper.session().info().dirty);
        QVERIFY(saved(root).project().diff_configuration.masks().empty());
    }
    void close_during_modal_data()
    {
        QTest::addColumn<bool>("picker");
        QTest::newRow("editor") << false;
        QTest::newRow("picker") << true;
    }
    void close_during_modal()
    {
        QFETCH(bool, picker);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        compare::Access window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        auto* rows = window->findChild<QTableView*>("diffRows");
        rows->setCurrentIndex(rows->model()->index(0, 0));
        auto* manage = window->findChild<QPushButton*>("diffManageMasks");
        auto* mask = window->findChild<QAction*>("diffMaskBytes");
        QVERIFY(picker ? manage->isEnabled() : mask->isEnabled());
        QTimer::singleShot(0, &mapper, [window] {
            if (window)
                window->close();
        });
        if (picker) manage->click(); else mask->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!window, 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void superseded_dialog_does_not_adopt()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        auto* rows = window->findChild<QTableView*>("diffRows");
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QTimer::singleShot(0, &mapper, [&] {
            auto* editor = window->findChild<QDialog*>("diffMaskEditor");
            if (!editor) {
                window->close();
                return;
            }
            editor->findChild<QLineEdit*>("diffMaskNote")->setText("Superseded review");
            window.follow_symbol("entry", "unit");
            editor->findChild<QPushButton*>("diffMaskApply")->click();
        });
        window->findChild<QAction*>("diffMaskBytes")->trigger();
        QVERIFY(!mapper.session().info().dirty);
        QVERIFY(window->findChild<QPlainTextEdit*>("diffExplain")->toPlainText().contains("discarded"));
        QVERIFY(saved(fixture.root).project().diff_configuration.masks().empty());
    }
};
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("mask-editor");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    MaskEditorTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_mask_editor_tests.moc"
