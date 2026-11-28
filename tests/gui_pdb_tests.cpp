#include "diff_pdb_fixture.hpp"
#include "diffzilla/diff_pdb.hpp"
#include "gui/archive_member_dialog.hpp"
#include "gui/build_panel.hpp"
#include "gui/window.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QTableView>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>
#include <chrono>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;

using namespace diffzilla;
using namespace diffzilla::gui;
namespace
{
std::string saved_digest(const std::filesystem::path& path)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        try {
            return load_project_snapshot(path).project().digest;
        } catch (const ProjectBusyError&) {
            if (std::chrono::steady_clock::now() >= deadline)
                throw;
            QTest::qWait(5);
        }
    }
}
bool load(MainWindow& mapper, const testing::PdbDiffFixture& f)
{
    mapper.open_project(text(f.root.generic_string()), text(f.image_path.generic_string()));
    return QTest::qWaitFor([&] { return mapper.session().info().loaded && !mapper.session().busy(); }, 15000);
}
compare::Access open(MainWindow& mapper, const testing::PdbDiffFixture& f, bool explicit_input = true)
{
    auto window = compare::new_object(mapper.project_context(), [](Rva) {}, &mapper);
    window->show();
    window.follow_symbol("record", "unit");
    if (explicit_input)
        window.open_object(text(f.object_path.generic_string()));
    return window;
}
QString shown(compare::Access window)
{
    auto* rows = window->findChild<QTableView*>("diffRows");
    QString result;
    for (int row = 0; row < rows->model()->rowCount(); ++row)
        result += rows->model()->index(row, 1).data().toString() + "\n";
    return result;
}
void active(Qt::ApplicationState state)
{
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, state));
}
} // namespace
class GuiPdbTests final : public QObject
{
    Q_OBJECT
  private slots:
    void nested_labels_preserve_scores_and_mapping()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        using namespace testing::codeview;
        Bytes records;
        const auto structure = [&](unsigned count, unsigned field_list, unsigned size, const char* name) {
            Bytes body;
            body.u(count, 2);
            body.u(0, 2);
            body.u(field_list, 4);
            body.u(0, 4);
            body.u(0, 4);
            body.u(size, 2);
            body.pascal(name);
            record(records, 0x1005, body);
        };
        const auto member = [](Bytes& fields, unsigned type, unsigned offset, const char* name) {
            fields.u(0x1405, 2);
            fields.u(0, 2);
            fields.u(type, 4);
            fields.u(offset, 2);
            fields.pascal(name);
            const auto pad = (4 - fields.size() % 4) % 4;
            for (std::size_t n = pad; n; --n)
                fields.u(static_cast<unsigned>(0xf0 + n), 1);
        };
        structure(1, 0x1001, 12, "Record");
        Bytes fields;
        member(fields, 0x1002, 4, "inner");
        record(records, 0x1203, fields);
        structure(2, 0x1003, 8, "Inner");
        fields.clear();
        member(fields, 0x70, 0, "tag");
        member(fields, 0x74, 4, "value");
        record(records, 0x1203, fields);
        auto pdb = testing::PdbDiffFixture::pdb();
        const auto put = [&](std::size_t offset, unsigned value) {
            for (unsigned n = 0; n < 4; ++n)
                pdb.at(offset + n) = std::byte((value >> (8 * n)) & 255);
        };
        put(3 * 4096 + 20, static_cast<unsigned>(56 + records.size()));
        put(5 * 4096 + 12, 0x1004);
        put(5 * 4096 + 16, static_cast<unsigned>(records.size()));
        std::copy(records.begin(), records.end(), pdb.begin() + 5 * 4096 + 56);
        testing::PdbDiffFixture::write(f.pdb_path, pdb);
        const auto before = saved_digest(f.root);
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        const auto generation = mapper.session().info().generation;
        auto* mode = w->findChild<QComboBox*>("diffDataMode");
        mode->setCurrentIndex(3);
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("inner.tag") && shown(w).contains("inner.value"), 15000);
        QVERIFY(shown(w).contains("inner.tag: char @+04 = 'Z'"));
        QVERIFY(shown(w).contains("inner.value: int @+08 = 1515870810"));
        auto* rows = w->findChild<QTableView*>("diffRows");
        QString target;
        for (int row = 0; row < rows->model()->rowCount(); ++row)
            target += rows->model()->index(row, 0).data().toString();
        QVERIFY(target.contains("inner.tag") && target.contains("inner.value"));
        QVERIFY(status->text().contains("100.00% strict"));
        mode->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(!shown(w).contains("inner.tag"), 10000);
        QCOMPARE(mapper.session().info().generation, generation);
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(saved_digest(f.root), before);
    }
    void unit_defaults_clear_restore_and_package_isolation()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        {
            std::ofstream out(f.root / "diff.toml", std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out << "schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='server.obj'\ntype_pdb_path='"
                   "selected.pdb'\n";
        }
        const auto digest = saved_digest(f.root);
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f, false);
        auto* status = w->findChild<QLabel*>("diffStatus");
        auto* label = w->findChild<QLabel*>("diffTypePdb");
        auto* restore = w->findChild<QPushButton*>("useDiffUnitTypePdb");
        QVERIFY(restore);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(label->text().contains("the object's default"));
        QVERIFY(restore->isHidden());
        w->findChild<QPushButton*>("clearDiffTypePdb")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        QVERIFY(!restore->isHidden());
        w->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict") && !status->property("outOfDate").toBool(), 15000);
        QVERIFY(label->text().contains("No external PDB"));
        restore->click();
        QVERIFY(label->text().contains("Finding the object's default PDB"));
        QVERIFY(!label->toolTip().contains("selected.pdb"));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        QVERIFY(label->text().contains("the object's default"));
        // Keep the explicit raw object across source changes; its PDB default must not leak.
        w.open_object(text(f.object_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        w.open_package(text(f.package_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("package") && status->text().contains("75.00% strict"), 15000);
        QVERIFY(label->text().contains("No external PDB"));
        auto* source = w->findChild<QComboBox*>("diffTargetSource");
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Applied)));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict") && label->text().contains("the object's default"),
                                 15000);
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(saved_digest(f.root), digest);
    }
    void defaults_follow_draft_saved_and_undo()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        {
            std::ofstream out(f.root / "diff.toml", std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out << "schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='server.obj'\ntype_pdb_path='wrong."
                   "pdb'\n";
        }
        const auto digest = saved_digest(f.root);
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f, false);
        auto* status = w->findChild<QLabel*>("diffStatus");
        auto* mode = w->findChild<QComboBox*>("diffDataMode");
        auto* label = w->findChild<QLabel*>("diffTypePdb");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("signature"), 15000);
        QVERIFY(!w->findChild<QPushButton*>("diffRememberPair")->isEnabled());
        const auto set_pdb = [&](std::string_view name) {
            auto files = mapper.session().info().diff_configuration.files();
            files["diff.toml"] =
                "schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='server.obj'\ntype_pdb_path='" +
                std::string(name) + "'\n";
            mapper.session().update_diff_configuration(parse_diff_configuration(files),
                                                       mapper.session().info().generation);
        };
        set_pdb("selected.pdb");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        mode->setCurrentIndex(3);
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("tag"), 10000);
        auto* source = w->findChild<QComboBox*>("diffTargetSource");
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Saved)));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("signature"), 15000);
        source->setCurrentIndex(source->findData(static_cast<int>(DiffTargetSource::Applied)));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict") && shown(w).contains("tag"), 15000);
        set_pdb("newer.pdb");
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("flag") && !shown(w).contains("tag"), 15000);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("tag") && !shown(w).contains("flag"), 15000);
        mapper.session().redo();
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("flag") && label->text().contains("newer.pdb"), 15000);
        // An explicit window choice survives subsequent default changes.
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("tag") && !shown(w).contains("flag"), 15000);
        const auto generation = mapper.session().info().generation;
        set_pdb("wrong.pdb");
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().generation > generation && !mapper.session().busy(), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict") && !status->property("outOfDate").toBool(),
                                 15000);
        QVERIFY(!label->text().contains("the object's default"));
        w->findChild<QPushButton*>("useDiffUnitTypePdb")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("signature"), 15000);
        QCOMPARE(saved_digest(f.root), digest);
    }
    void default_capture_waits_for_focus_and_build()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        {
            std::ofstream out(f.root / "diff.toml", std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out << "schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='server.obj'\ntype_pdb_path='"
                   "selected.pdb'\n";
        }
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f, false);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        struct Resume {
            ~Resume() { active(Qt::ApplicationActive); }
        } resume;
        active(Qt::ApplicationInactive);
        testing::PdbDiffFixture::write(f.pdb_path, testing::PdbDiffFixture::pdb(7));
        w->findChild<QPushButton*>("diffRefresh")->click();
        QTest::qWait(60);
        QVERIFY(!status->text().contains("signature"));
        auto* build = w->findChild<BuildPanel*>();
        QVERIFY(QMetaObject::invokeMethod(build, "activeChanged", Qt::DirectConnection, Q_ARG(bool, true)));
        active(Qt::ApplicationActive);
        QTest::qWait(60);
        QVERIFY(!status->text().contains("signature"));
        QVERIFY(QMetaObject::invokeMethod(build, "activeChanged", Qt::DirectConnection, Q_ARG(bool, false)));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("signature"), 15000);
        testing::PdbDiffFixture::write(f.pdb_path, testing::PdbDiffFixture::pdb());
        w->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void cached_types_and_clear_without_file_reads()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        const auto before = saved_digest(f.root);
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        auto* label = w->findChild<QLabel*>("diffTypePdb");
        auto* mode = w->findChild<QComboBox*>("diffDataMode");
        auto* view = w->findChild<QLabel*>("diffDataViewStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        const auto generation = mapper.session().info().generation;
        const auto held_object = f.object_path.parent_path() / "held.obj";
        const auto held_pdb = f.pdb_path.parent_path() / "held.pdb";
        std::filesystem::rename(f.object_path, held_object);
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(label->text().contains("matching type server"));
        QVERIFY(label->toolTip().contains(diff::parse_pdb_types(testing::PdbDiffFixture::pdb()).sha256().c_str()));
        mode->setCurrentIndex(3);
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("tag") && shown(w).contains("value"), 10000);
        QVERIFY(view->text().contains("Both sides use this layout for display."));
        const auto capture = qEnvironmentVariable("DIFFZILLA_PDB_DIFF_CAPTURE");
        if (!capture.isEmpty()) {
            w->resize(1600, 1000);
            QTest::qWait(30);
            QVERIFY(w->grab().save(capture));
        }
        std::filesystem::rename(f.pdb_path, held_pdb);
        w->findChild<QPushButton*>("clearDiffTypePdb")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(view->text().contains("Your object has no CodeView type") ||
                                 view->text().contains("Your object has no resolved CodeView layout"), 10000);
        QVERIFY(label->text().contains("No external PDB"));
        QCOMPARE(mapper.session().info().generation, generation);
        QVERIFY(!mapper.session().info().dirty);
        std::filesystem::rename(held_object, f.object_path);
        std::filesystem::rename(held_pdb, f.pdb_path);
        QCOMPARE(saved_digest(f.root), before);
    }
    // Find PDB selects the file the object names, next to the object, and the
    // ordinary explicit-selection check still refuses a mismatched one.
    void find_pdb_uses_the_named_file_beside_the_object()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        auto* label = w->findChild<QLabel*>("diffTypePdb");
        auto* find = w->findChild<QPushButton*>("findDiffTypePdb");
        QVERIFY(find);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict") && find->isEnabled(), 15000);
        find->click();
        QVERIFY2(status->text().contains("No PDB found") && status->text().contains("embedded.pdb"),
                 qPrintable(status->text()));
        const auto beside = f.object_path.parent_path() / "embedded.pdb";
        testing::PdbDiffFixture::write(beside, read_binary(f.wrong_path));
        find->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->property("outOfDate").toBool() && status->text().contains("signature"), 15000);
        testing::PdbDiffFixture::write(beside, read_binary(f.pdb_path));
        QTRY_VERIFY_WITH_TIMEOUT(find->isEnabled(), 15000);
        testing::reachability::EffectReceipt find_effect(find);
        find->click();
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        find_effect.write("Found embedded.pdb next to the object and typed the comparison at 100.00% strict.");
        QVERIFY(label->text().startsWith("embedded.pdb") && label->text().contains("matching type server"));
        QVERIFY(!mapper.session().info().dirty);
        auto* clear = w->findChild<QPushButton*>("clearDiffTypePdb");
        testing::reachability::EffectReceipt clear_effect(clear);
        clear->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"),15000);
        clear_effect.write("Cleared the PDB override; the untyped comparison returned to 75.00% strict.");
        auto* find_action=w->findChild<QAction*>("findDiffTypePdbAction");QVERIFY(find_action && find_action->isEnabled());
        testing::reachability::EffectReceipt find_menu_effect(find_action);
        find_action->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"),15000);
        find_menu_effect.write("Selected embedded.pdb and restored the typed 100.00% comparison.");
        QVERIFY(label->text().startsWith("embedded.pdb") && label->text().contains("matching type server"));
    }
    void changed_pdb_identity_and_failed_selection()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        auto* mode = w->findChild<QComboBox*>("diffDataMode");
        mode->setCurrentIndex(3);
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("tag"), 10000);
        const auto first = w->findChild<QLabel*>("diffTypePdb")->toolTip();
        w.open_type_pdb(text(f.newer_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("flag") && !shown(w).contains("tag"), 15000);
        QVERIFY(first != w->findChild<QLabel*>("diffTypePdb")->toolTip());
        w.open_type_pdb(text(f.wrong_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->property("outOfDate").toBool() && status->text().contains("signature"), 15000);
        QVERIFY(!mode->isEnabled());
        QVERIFY(!w->findChild<QPushButton*>("diffRememberPair")->isEnabled());
        auto* names = w->findChild<QCheckBox*>("diffCompareName");
        QVERIFY(names);
        names->toggle();
        QTest::qWait(40);
        QVERIFY(status->text().contains("signature"));
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("tag") && !shown(w).contains("flag"), 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void latest_selection_and_close_pending()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        compare::Access w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        w.open_type_pdb(text(f.wrong_path.generic_string()));
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        w.open_type_pdb({});
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        QTest::qWait(80);
        QVERIFY(status->text().contains("75.00% strict"));
        QVERIFY(w->findChild<QLabel*>("diffTypePdb")->text().contains("No external PDB"));
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        w->close();
        QTRY_VERIFY_WITH_TIMEOUT(!w, 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void focus_and_refresh_use_current_pdb_bytes()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        struct Resume {
            ~Resume() { active(Qt::ApplicationActive); }
        } resume;
        active(Qt::ApplicationInactive);
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTest::qWait(60);
        QVERIFY(w->findChild<QLabel*>("diffTypePdb")->text().contains("waiting for inputs"));
        testing::PdbDiffFixture::write(f.pdb_path, testing::PdbDiffFixture::pdb(0x6ad81982, 3, "flag"));
        active(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        w->findChild<QComboBox*>("diffDataMode")->setCurrentIndex(3);
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("flag"), 10000);
        testing::PdbDiffFixture::write(f.pdb_path, testing::PdbDiffFixture::pdb());
        w->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("tag") && !shown(w).contains("flag"), 15000);
        w.open_type_pdb(text(f.newer_path.generic_string()));
        active(Qt::ApplicationInactive);
        QTest::qWait(40);
        auto* type = w->findChild<QLabel*>("diffTypePdb");
        QVERIFY(type->text().contains("newer.pdb") && type->text().contains("waiting for inputs"));
        QVERIFY(!type->text().contains("matching type server"));
        active(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("flag") && !shown(w).contains("tag"), 15000);
        QVERIFY(type->text().contains("matching type server"));
        QVERIFY(!mapper.session().info().dirty);
    }
    void selection_before_object_capture_can_be_cleared()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = compare::new_object(mapper.project_context(), [](Rva) {}, &mapper);
        w->show();
        w.follow_symbol("record", "unit");
        auto* status = w->findChild<QLabel*>("diffStatus");
        w.open_type_pdb(text(f.wrong_path.generic_string()));
        QTest::qWait(30);
        QVERIFY(w->findChild<QLabel*>("diffTypePdb")->text().contains("waiting for inputs"));
        w.open_object(text(f.object_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("signature"), 15000);
        w->findChild<QPushButton*>("clearDiffTypePdb")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void configured_input_recovers_after_pdb_failure()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        {
            std::ofstream out(f.root / "diff.toml", std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out << "schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='server.obj'\n";
        }
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f, false);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        w.open_type_pdb(text(f.wrong_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("signature"), 15000);
        testing::PdbDiffFixture::write(f.wrong_path, testing::PdbDiffFixture::pdb());
        w->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void build_state_defers_type_capture()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        auto* build = w->findChild<BuildPanel*>();
        QVERIFY(build);
        QVERIFY(QMetaObject::invokeMethod(build, "activeChanged", Qt::DirectConnection, Q_ARG(bool, true)));
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTest::qWait(50);
        QVERIFY(w->findChild<QLabel*>("diffTypePdb")->text().contains("waiting for inputs"));
        QVERIFY(!w->findChild<QPushButton*>("chooseDiffTypePdb")->isEnabled());
        QVERIFY(!w->findChild<QPushButton*>("clearDiffTypePdb")->isEnabled());
        QVERIFY(QMetaObject::invokeMethod(build, "activeChanged", Qt::DirectConnection, Q_ARG(bool, false)));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        QVERIFY(w->findChild<QPushButton*>("clearDiffTypePdb")->isEnabled());
        QVERIFY(!mapper.session().info().dirty);
    }
    void comdat_type_keeps_allocation_available()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        w.open_object(text(f.comdat_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("37.50% strict"), 15000);
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        auto* scope = w->findChild<QComboBox*>("diffDataScope");
        QVERIFY(scope);
        auto* geometry = w->findChild<QLabel*>("diffRecordScopeStatus");
        QVERIFY(geometry);
        QVERIFY(geometry->text().contains("12/12 bytes"));
        QVERIFY(geometry->text().contains("0/20 bytes"));
        // The original's end, found without the object, equals the record's size and every byte matches.
        QVERIFY2(!status->text().contains("size unconfirmed"), qPrintable(status->text()));
        scope->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("37.50% strict") && geometry->text().contains("12/32 bytes"),
                                 15000);
        scope->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        w->findChild<QComboBox*>("diffDataMode")->setCurrentIndex(3);
        QTRY_VERIFY_WITH_TIMEOUT(shown(w).contains("tag") && shown(w).contains("value"), 10000);
        w.open_package(text(f.package_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("package") && status->text().contains("100.00% strict"),
                                 15000);
        QVERIFY(geometry->text().contains("12/12 bytes"));
        scope->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("37.50% strict") && geometry->text().contains("12/32 bytes"),
                                 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void archive_and_package_keep_type_selection()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        QVERIFY(load(mapper, f));
        auto w = open(mapper, f);
        auto* status = w->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("75.00% strict"), 15000);
        QTimer picker;
        picker.setInterval(10);
        connect(&picker, &QTimer::timeout, w, [&] {
            for (auto* dialog : w->findChildren<ArchiveMemberDialog*>())
                if (dialog->isVisible()) {
                    auto* table = dialog->findChild<QTableView*>("archiveMembers");
                    if (!table->isEnabled() || !table->model()->rowCount())
                        continue;
                    table->setCurrentIndex(table->model()->index(0, 0));
                    table->selectRow(0);
                    auto* button = dialog->findChild<QPushButton*>("openArchiveMember");
                    if (button->isEnabled()) {
                        picker.stop();
                        button->click();
                    }
                }
        });
        picker.start();
        w.open_archive(text(f.library_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(!picker.isActive() && status->text().contains("75.00% strict"), 15000);
        w.open_type_pdb(text(f.pdb_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        w.open_package(text(f.package_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("package") && status->text().contains("100.00% strict"),
                                 15000);
        QVERIFY(w->findChild<QLabel*>("diffTypePdb")->text().contains("matching type server"));
        w->findChild<QPushButton*>("clearDiffTypePdb")->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("package") && status->text().contains("75.00% strict"), 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
};
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("pdb-diff");
    QTemporaryDir settings;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    GuiPdbTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_pdb_tests.moc"
