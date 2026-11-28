#include "resource_inputs_fixture.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "gui/linked_resource_inputs_view.hpp"
#include "gui/linked_resource_view.hpp"
#include "gui/diff_rows.hpp"
#include "gui/window.hpp"
#include "gui/output_read_coordinator.hpp"
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QTableView>
#include <QTableWidget>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTreeWidget>
#include <QtTest>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;
using namespace diffzilla;
using namespace diffzilla::gui;
namespace
{
QString path(const std::filesystem::path& p) { return QString::fromStdU16String(p.u16string()); }
void activate()
{
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
}
void write(const std::filesystem::path& p, std::span<const std::byte> bytes)
{
    std::ofstream file(p, std::ios::binary);
    file.exceptions(std::ios::badbit | std::ios::failbit);
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
void manifest(const std::filesystem::path& p, bool duplicate = false)
{
    std::ofstream file(p, std::ios::binary);
    file.exceptions(std::ios::badbit | std::ios::failbit);
    file << R"({"schema":"diffzilla.resource-inputs","schema_version":1,"inputs":[{"id":"actual","path":"actual.res"})";
    if (duplicate)
        file << R"(,{"id":"second","path":"actual.res"})";
    file << "]}";
}
std::shared_ptr<const diff::LinkedWorkbenchSource> capture(const std::filesystem::path& root, bool duplicate = false,
                                                           bool unknown = false)
{
    const auto original = testing::resource_inputs_image_fixture();
    auto rebuilt = original;
    if (unknown)
        testing::put32(rebuilt, testing::synthetic_at(0x22d0), 0x3200);
    else
        rebuilt[testing::synthetic_at(0x2380)] ^= std::byte{1};
    write(root / "actual.res", testing::resource_file_fixture());
    write(root / "linked.exe", rebuilt);
    manifest(root / "resources.json", duplicate);
    return std::make_shared<diff::LinkedWorkbenchSource>(
        diff::capture_linked_workbench(parse_pe(original), {root / "linked.exe", {}, {}, root / "resources.json"}));
}
int find(QTableWidget* table, const QString& needle)
{
    for (int n = 0; n < table->rowCount(); ++n)
        if (table->item(n, 0)->text() == needle)
            return n;
    return -1;
}
SymbolEdit renamed()
{
    SymbolEdit edit;
    edit.symbol_id = "entry";
    edit.name = "Renamed";
    edit.contribution_id = "entry-code";
    edit.rva = Rva{0x1000};
    edit.binding = SymbolBinding::External;
    edit.kind = SymbolKind::Function;
    edit.size = 17;
    return edit;
}
} // namespace
class GuiResourceInputsTests final : public QObject
{
    Q_OBJECT
  private slots:
    void retained_inputs_have_independent_findings_fields_and_byte_highlights()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        const auto source = capture(root);
        std::optional<Rva> navigated;
        LinkedResourceInputsView view([&](Rva rva) { navigated = rva; });
        view.install(source);
        view.set_current(true);
        view.resize(1300, 850);
        view.show();
        view.activateWindow();
        auto* rows = view.findChild<QTableWidget*>("linkedDiffResourceInputMatches");
        auto* tree = view.findChild<QTreeWidget*>("linkedDiffResourceInputRecords");
        auto* findings = view.findChild<QTableWidget*>("linkedDiffResourceInputFindings");
        auto* preview = view.findChild<QTableView*>("linkedDiffResourceInputPreview");
        auto* model = dynamic_cast<DiffModel*>(preview->model());
        QVERIFY(model);
        QCOMPARE(rows->rowCount(), 3);
        QCOMPARE(tree->topLevelItemCount(), 1);
        QCOMPARE(tree->topLevelItem(0)->childCount(), 3);
        QVERIFY(findings->rowCount() > 10);
        const auto inventory = find(findings, "inventory complete"), limited = find(findings, "limited");
        QVERIFY(inventory >= 0);
        QVERIFY(limited >= 0);
        QCOMPARE(findings->item(inventory, 1)->text(), QString("yes"));
        QCOMPARE(findings->item(limited, 1)->text(), QString("no"));
        const auto n = find(rows, "#10/#302/#1033");
        QVERIFY(n >= 0);
        rows->setCurrentCell(n, 0);
        QCOMPARE(rows->item(n, 5)->text(), QString("different"));
        QCOMPARE(model->rowCount(), 1);
        QVERIFY(model->rows()[0].target);
        QVERIFY(model->rows()[0].base);
        QVERIFY(model->rows()[0].target->tokens.size() > 2);
        QVERIFY(!model->rows()[0].base->tokens.empty());
        QCOMPARE(model->rows()[0].target->tokens[0].text, std::string("20"));
        QCOMPARE(model->rows()[0].base->tokens[0].text, std::string("21"));
        QVERIFY(model->rows()[0].target->tokens[0].differs);
        QVERIFY(!model->rows()[0].target->tokens[2].differs);
        auto* show = view.findChild<QPushButton*>("linkedDiffResourceInputShow");
        QVERIFY(show->isEnabled());
        show->click();
        QCOMPARE(navigated, std::optional<Rva>{Rva{0x2380}});
        auto* tabs = view.findChild<QTabWidget*>("linkedResourceInputTabs");
        tabs->setCurrentWidget(tree);
        auto* record = tree->topLevelItem(0)->child(0);
        tree->setCurrentItem(record);
        QCOMPARE(record->text(0), QString("[0] #10/#302/#1033"));
        QCOMPARE(record->text(2), QString("0x40"));
        QCOMPARE(record->text(4), QString("0x30"));
        QVERIFY(
            view.findChild<QPlainTextEdit*>("linkedDiffResourceInputDetails")->toPlainText().contains("data_version"));
        const auto other = find(rows, "#10/#101/#1033");
        QVERIFY(other >= 0);
        tabs->setCurrentWidget(rows);
        rows->setCurrentCell(other, 0);
        tabs->setCurrentWidget(tree);
        tree->setCurrentItem(record);
        auto* query = view.findChild<QLineEdit*>("linkedDiffResourceInputsFilter");
        query->setText("#302");
        QCOMPARE(tree->currentItem(), record);
        QCOMPARE(rows->currentRow(), -1);
        QCOMPARE(model->rowCount(), 1);
        QVERIFY(model->rows()[0].target);
        QCOMPARE(model->rows()[0].target->tokens[0].text, std::string("20"));
        query->clear();
        tree->setFocus();
        QTRY_COMPARE(QApplication::focusWidget(), tree);
        QVERIFY(view.copy_if_focused());
        QVERIFY(QApplication::clipboard()->text().contains("0x40"));
        QVERIFY(std::filesystem::remove(root / "actual.res"));
        QVERIFY(std::filesystem::remove(root / "resources.json"));
        QVERIFY(std::filesystem::remove(root / "linked.exe"));
        tree->setCurrentItem(tree->topLevelItem(0)->child(1));
        tree->setCurrentItem(record);
        QCOMPARE(model->rows()[0].target->tokens[0].text, std::string("20"));
        view.install(source);
        QCOMPARE(tree->currentItem(), record);
        view.set_current(false);
        QVERIFY(!show->isEnabled());
        QVERIFY(view.findChild<QLabel*>("linkedDiffResourceInputsStatus")->text().startsWith("Out of date."));
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            view.set_current(true);
            tabs->setCurrentWidget(rows);
            rows->setCurrentCell(n, 0);
            QVERIFY(view.grab().save(shots + "/linked-resource-inputs.png"));
        }
    }
    void duplicate_record_inspection_does_not_select_a_link_winner_and_unknown_bytes_stay_unknown()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path());
        LinkedResourceInputsView view({});
        view.install(capture(root, true));
        view.set_current(true);
        auto* rows = view.findChild<QTableWidget*>("linkedDiffResourceInputMatches");
        auto* tree = view.findChild<QTreeWidget*>("linkedDiffResourceInputRecords");
        auto* tabs = view.findChild<QTabWidget*>("linkedResourceInputTabs");
        auto* model = dynamic_cast<DiffModel*>(view.findChild<QTableView*>("linkedDiffResourceInputPreview")->model());
        QVERIFY(model);
        const auto n = find(rows, "#10/#302/#1033");
        QVERIFY(n >= 0);
        rows->setCurrentCell(n, 0);
        QCOMPARE(rows->item(n, 8)->text(), QString("ambiguous"));
        QCOMPARE(model->rowCount(), 1);
        QCOMPARE(model->rows()[0].change, diff::Change::Unknown);
        QVERIFY(!model->rows()[0].target);
        QCOMPARE(tree->topLevelItemCount(), 2);
        QCOMPARE(tree->topLevelItem(0)->childCount(), 3);
        tabs->setCurrentWidget(tree);
        tree->setCurrentItem(tree->topLevelItem(0)->child(0));
        QVERIFY(model->rows()[0].target);
        QCOMPARE(model->rows()[0].target->tokens[0].text, std::string("20"));
        QVERIFY(view.findChild<QLabel*>("linkedDiffResourceInputPreviewStatus")
                    ->text()
                    .contains("Which duplicate the linker picked is unknown"));
        view.install(capture(root, false, true));
        tabs->setCurrentWidget(rows);
        const auto unknown = find(rows, "#10/#302/#1033");
        QVERIFY(unknown >= 0);
        rows->setCurrentCell(unknown, 0);
        QCOMPARE(rows->item(unknown, 5)->text(), QString("unknown"));
        QCOMPARE(model->rowCount(), 1);
        QCOMPARE(model->rows()[0].change, diff::Change::Unknown);
        QVERIFY(model->rows()[0].base);
        QVERIFY(model->rows()[0].target);
        QCOMPARE(model->rows()[0].base->tokens[0].text, std::string("??"));
        QVERIFY(!model->rows()[0].target->tokens[0].differs);
    }
    void local_defaults_save_undo_redo_and_mapping_refresh_keep_resources_captured()
    {
        try {
            local_defaults_scenario();
        } catch (const std::exception& error) {
            QFAIL(error.what());
        }
    }

  private:
    void local_defaults_scenario()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const auto root = native_path(temp.path()) / "case";
        testing::emit_link_symbol_fixture(root);
        write(root / "linked.exe", testing::resource_inputs_image_fixture());
        write(root / "actual.res", testing::resource_file_fixture());
        manifest(root / "resources.json");
        const auto before = load_project_snapshot(root / "project").project().digest;
        MainWindow mapper;
        mapper.open_project(path(root / "project"), path(root / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        const auto mapping = mapper.session().info().mapping_digest;
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activate();
        auto window = compare::linked(mapper);
        QVERIFY(window);
        window.open_inputs(path(root / "linked.exe"), {}, {}, path(root / "resources.json"));
        auto* status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        auto* field = window->findChild<QLineEdit*>("linkedDiffResourceInputs");
        QVERIFY(field);
        // The field shows native separators; what is saved below is the generic form.
        QCOMPARE(field->text(), QDir::toNativeSeparators(path(root / "resources.json")));
        auto* page = dynamic_cast<LinkedResourceView*>(window->findChild<QWidget*>("linkedResourceView"));
        QVERIFY(page);
        window->findChild<QTabWidget*>("linkedDiffTabs")->setCurrentWidget(page);
        auto* input = dynamic_cast<LinkedResourceInputsView*>(window->findChild<QWidget*>("linkedResourceInputsView"));
        QVERIFY(input);
        page->findChild<QTabWidget*>("linkedResourceTabs")->setCurrentWidget(input);
        auto* pe_query = page->findChild<QLineEdit*>("linkedDiffResourceFilter");
        auto* pe_details = page->findChild<QPlainTextEdit*>("linkedDiffResourceDetails");
        QVERIFY(pe_query->isHidden());
        QVERIFY(pe_details->isHidden());
        page->findChild<QTabWidget*>("linkedResourceTabs")->setCurrentIndex(0);
        QVERIFY(!pe_query->isHidden());
        QVERIFY(!pe_details->isHidden());
        page->findChild<QTabWidget*>("linkedResourceTabs")->setCurrentWidget(input);
        auto* rows = input->findChild<QTableWidget*>("linkedDiffResourceInputMatches");
        QCOMPARE(rows->rowCount(), 3);
        QVERIFY(!input->findChild<QPushButton*>("linkedDiffResourceInputShow")->isEnabled());
        const auto shots = qEnvironmentVariable("DIFFZILLA_LINKED_SCREENSHOTS");
        if (!shots.isEmpty()) {
            QVERIFY(QDir().mkpath(shots));
            window->resize(1500, 1100);
            QVERIFY(window->grab().save(shots + "/linked-resource-input-window.png"));
        }
        auto* defaults = window->findChild<QPushButton*>("linkedDiffSaveDefaults");
        QTRY_VERIFY(defaults->isEnabled());
        defaults->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QCOMPARE(mapper.session().info().diff_configuration.linked().resource_inputs_path,
                 (root / "resources.json").generic_string());
        // The stored value does not take the shown separators: it is the shown text with forward slashes.
        QCOMPARE(QString::fromStdString(mapper.session().info().diff_configuration.linked().resource_inputs_path),
                 QDir::fromNativeSeparators(field->text()));
        QVERIFY(!QString::fromStdString(mapper.session().info().diff_configuration.linked().resource_inputs_path).contains('\\'));
        QCOMPARE(mapper.session().info().mapping_digest, mapping);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QVERIFY(mapper.session().info().diff_configuration.linked().resource_inputs_path.empty());
        mapper.session().redo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() &&
                                     mapper.session().info().diff_configuration.linked().resource_inputs_path ==
                                         (root / "resources.json").generic_string(),
                                 15000);
        mapper.session().save();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        // Session::busy() describes mutations, not every background read. The
        // independent disk verifier must still acquire the normal project lock.
        std::optional<ProjectSnapshot> saved;
        QTRY_VERIFY_WITH_TIMEOUT(([&] {
                                     try {
                                         saved = load_project_snapshot(root / "project");
                                         return true;
                                     } catch (const ProjectBusyError&) {
                                         return false;
                                     }
                                 })(),
                                 5000);
        QCOMPARE(saved->project().mapping_digest, mapping);
        QCOMPARE(saved->project().digest, before);
        const auto& configuration = saved->project().diff_configuration;
        QCOMPARE(configuration.origin("linked.resource_inputs_path"), DiffSettingsFile::ThisMachine);
        QVERIFY(parse_diff_configuration(configuration.files()).linked().resource_inputs_path.empty());
        QCOMPARE(saved->project().diff_configuration.linked().resource_inputs_path, (root / "resources.json").generic_string());
        compare::Access old = window;
        window->close();
        QTRY_VERIFY(old.isNull());
        mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        activate();
        window = compare::linked(mapper);
        QVERIFY(window);
        status = window->findChild<QLabel*>("linkedDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        field = window->findChild<QLineEdit*>("linkedDiffResourceInputs");
        QVERIFY(std::filesystem::equivalent(native_path(field->text()), root / "resources.json"));
        input = dynamic_cast<LinkedResourceInputsView*>(window->findChild<QWidget*>("linkedResourceInputsView"));
        auto* tree = input->findChild<QTreeWidget*>("linkedDiffResourceInputRecords");
        QVERIFY(tree->topLevelItemCount() == 1);
        QCOMPARE(tree->topLevelItem(0)->childCount(), 3);
        auto* held = tree->topLevelItem(0)->child(0);
        tree->setCurrentItem(held);
        QVERIFY(std::filesystem::remove(root / "linked.exe"));
        QVERIFY(std::filesystem::remove(root / "actual.res"));
        QVERIFY(std::filesystem::remove(root / "resources.json"));
        const auto generation = mapper.session().info().generation;
        mapper.session().update_symbol(renamed());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("reused"), 15000);
        QCOMPARE(tree->topLevelItem(0)->child(0), held);
        QObject build;
        output_reads().set_build_active(&build, true);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 5000);
        QVERIFY(input->findChild<QLabel*>("linkedDiffResourceInputsStatus")->text().startsWith("Out of date."));
        QTest::keyClick(window, Qt::Key_F5);
        QTest::qWait(100);
        QVERIFY(status->text().startsWith("Scores out of date."));
        output_reads().set_build_active(&build, false);
        window->close();
    }
};
QTEST_MAIN(GuiResourceInputsTests)
#include "gui_resource_inputs_tests.moc"
