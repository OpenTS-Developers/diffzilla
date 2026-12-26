#include "diff_archive_fixture.hpp"
#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "gui/apply_names_dialog.hpp"
#include "gui/diff_chrome.hpp"
#include "gui/diff_workspace.hpp"
#include "gui/final_outputs.hpp"
#include "gui/input_settling.hpp"
#include "input_read.hpp"
#include "gui/names_list_dialog.hpp"
#include "gui/object_page.hpp"
#include "gui/object_tree_model.hpp"
#include "gui/object_treemap.hpp"
#include "gui/pair_candidate_list.hpp"
#include "gui/pair_picker_dialog.hpp"
#include "gui/source_change_watcher.hpp"
#include "gui/theme.hpp"
#include "gui_compare_access.hpp"
#include "gui_workspace_fixture.hpp"
#include "gui/build_panel.hpp"
#include "output_reads.hpp"
#include "path_probe.hpp"
#include "gui/directory_read.hpp"
#include "thread_work_timer.hpp"
#include "test_case.hpp"
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDialog>
#include <QDockWidget>
#include <QElapsedTimer>
#include <QRegularExpression>
#include <QUrl>
#include <QFileDialog>
#include <QDir>
#include <QGroupBox>
#include <QHeaderView>
#include <QHelpEvent>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLibraryInfo>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QDialogButtonBox>
#include <QPointer>
#include <QSortFilterProxyModel>
#include <QProgressBar>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QResizeEvent>
#include <QScopeGuard>
#include <QScrollBar>
#include <QSemaphore>
#include <QSettings>
#include <QSplitter>
#include <QStatusBar>
#include <QStyleOptionToolButton>
#include <QTabBar>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QToolButton>
#include <QToolTip>
#include <QTreeView>
#include <QWindow>
#include <QtTest>
#include <fstream>
#include <future>
#include <stop_token>
#include <thread>
#include <numeric>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
using namespace diffzilla;
using namespace diffzilla::gui;
namespace ws = diffzilla::testing::workspace;
namespace
{
void capture_batch_widget(QWidget &widget, const QString &name)
{
    const auto directory = qEnvironmentVariable("DIFFZILLA_BATCH26A_EVIDENCE");
    if (directory.isEmpty())
        return;
    QDir().mkpath(directory);
    if (!widget.grab().save(QDir(directory).filePath(name + ".png")))
        qWarning("Could not save the workspace capture");
}
std::atomic<unsigned> workspace_reads{0};
std::atomic<unsigned> missing_folder_probes{0};
void count_missing_folder_probes(const std::filesystem::path& path)
{
    if (path.filename() == "missing-objects")
        ++missing_folder_probes;
}
#ifdef _WIN32
std::atomic<int> sharing_result{-1};
std::filesystem::path sharing_test_path;
std::filesystem::path replacement_path;
bool replaced_during_read = false;
void replace_during_read(detail::OutputRead kind, const std::filesystem::path &path)
{
    if (kind == detail::OutputRead::Object && path.lexically_normal() == sharing_test_path.lexically_normal() &&
        !replaced_during_read)
    {
        auto displaced = path;
        displaced += L".displaced";
        replaced_during_read = MoveFileExW(path.c_str(), displaced.c_str(), 0) &&
                               MoveFileExW(replacement_path.c_str(), path.c_str(), 0);
    }
}
void check_shared_capture(detail::OutputRead kind, const std::filesystem::path &path)
{
    if (kind != detail::OutputRead::Object)
        return;
    ++workspace_reads;
    if (path.lexically_normal() != sharing_test_path || sharing_result != -1)
        return;
    QProcess writer;
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert("DIFFZILLA_SHARED_OUTPUT", ws::path(path));
    writer.setProcessEnvironment(environment);
    writer.start("powershell.exe", {"-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference='Stop'; try { $f=[IO.File]::Open($env:DIFFZILLA_SHARED_OUTPUT,'Open','Write','ReadWrite,Delete'); $f.Dispose() } catch { exit ($_.Exception.InnerException.HResult -band 65535) }"});
    sharing_result = writer.waitForFinished(10000) && writer.exitStatus() == QProcess::NormalExit ? writer.exitCode() : -2;
}
std::atomic_bool watch_opening{false}, allow_watch_failure{false};
std::atomic<QThread*> opening_watch_thread{nullptr};
void refuse_test_share(const std::filesystem::path& path)
{
    if (!path.generic_u16string().starts_with(u"//synthetic/watch-test"))
        return;
    opening_watch_thread = QThread::currentThread();
    watch_opening = true;
    allow_watch_failure.wait(false);
    throw ValidationError("Synthetic unavailable directory");
}
#endif
void count_workspace_read(detail::OutputRead, const std::filesystem::path &)
{
    ++workspace_reads;
}
// Reads an object as the GUI does, with the wait that output_read_wait gives. parse throws ValidationError for bytes
// it refuses.
template <class Parse>
auto read_object(const std::filesystem::path& file, const detail::OutputReadWait& wait, const NativeTaskControl& control,
                 const Parse& parse)
{
    const detail::ScopedOutputReadWait current(wait);
    const detail::CompilerOutputRead output{detail::OutputRead::Object, file};
    return detail::parse_compiler_output<std::vector<std::byte>>(file, {"cannot open", "too large", "incomplete", "changed"},
        [](const char* message) -> void { throw std::runtime_error(message); }, [](std::uint64_t) {}, &control, output,
        parse);
}
} // namespace
class MeasuredObjectTreeFilter final : public ObjectTreeFilter
{
  public:
    struct Work
    {
        std::uint64_t filter = 0, sort = 0;
    };
    mutable Work work_;
    Work work() const
    {
        return work_;
    }
    void reset_work()
    {
        work_ = {};
    }

  protected:
    bool filterAcceptsRow(int row, const QModelIndex &parent) const override
    {
        ++work_.filter;
        return ObjectTreeFilter::filterAcceptsRow(row, parent);
    }
    bool lessThan(const QModelIndex &a, const QModelIndex &b) const override
    {
        ++work_.sort;
        return ObjectTreeFilter::lessThan(a, b);
    }
};
class GuiWorkspaceTests final : public QObject
{
    Q_OBJECT
  private slots:
    void summary_empty_states_offer_next_steps()
    {
        ws::Fixture f;
        DiffWorkspace blank(std::make_shared<ProjectContext>(), [](Rva) {});
        auto *blank_message = blank.findChild<QLabel *>("workspaceSummaryEmpty");
        QVERIFY(blank_message);
        QTRY_COMPARE(blank_message->text(), QString("Choose the objects folder in Settings to see how much of the original your objects match."));
        capture_batch_widget(blank, "summary-no-objects-folder");
        DiffWorkspace before(f.context, [](Rva) {});
        auto *summary = before.findChild<QWidget *>("workspaceSummary");
        QVERIFY(summary);
        auto *message = summary->findChild<QLabel *>("workspaceSummaryEmpty");
        QVERIFY(message);
        QTRY_COMPARE(message->text(), QString("The Summary shows how much of the original your objects match. Press Compare everything to see project scores."));
        QVERIFY(!summary->findChild<QPushButton *>("workspaceSummaryCompare")->isHidden());
        capture_batch_widget(before, "summary-nothing-compared");
        const auto empty_folder = native_path(f.directory.path()) / "empty";
        std::filesystem::create_directory(empty_folder);
        auto folder_project = f.data.project;
        folder_project.diff_configuration = parse_diff_configuration({{"diff.toml", "objects_folder='../empty'\n"}});
        const auto folder_mapping = native_path(f.directory.path()) / "empty-folder-mapping";
        save_project_new(folder_project, folder_mapping);
        auto empty_context = std::make_shared<ProjectContext>();
        empty_context->session().open(ws::path(folder_mapping), ws::path(f.data.image_path));
        QTRY_VERIFY(empty_context->session().info().loaded && !empty_context->session().busy());
        DiffWorkspace empty(empty_context, [](Rva) {});
        bool progress_shown = false;
        const auto *progress = empty.findChild<QProgressBar *>("workspaceSummaryProgress");
        QTimer watch_progress;
        connect(&watch_progress, &QTimer::timeout, this, [&] { progress_shown |= progress && !progress->isHidden(); });
        watch_progress.start(1);
        empty.show();
        ws::active();
        const auto *empty_message = empty.findChild<QLabel *>("workspaceSummaryEmpty");
        QTRY_VERIFY(empty_message->text().startsWith("The objects folder has no objects."));
        QVERIFY(progress_shown);
        QVERIFY(progress->isHidden());
        capture_batch_widget(empty, "summary-empty-objects-folder");

        auto without_names = f.data.project;
        without_names.symbols.clear();
        without_names.references.clear();
        without_names.diff_configuration = parse_diff_configuration({{"diff.toml", "objects_folder='../objects'\n"}});
        const auto root = native_path(f.directory.path()) / "no-names";
        save_project_new(without_names, root);
        auto context = std::make_shared<ProjectContext>();
        context->session().open(ws::path(root), ws::path(f.data.image_path));
        QTRY_VERIFY(context->session().info().loaded && !context->session().busy());
        DiffWorkspace unnamed(context, [](Rva) {});
        QTRY_COMPARE(unnamed.findChild<QLabel *>("workspaceSummaryEmpty")->text(),
                     QString("The Summary compares your objects with named symbols in the original. Import a names list to add names."));
        QVERIFY(!unnamed.findChild<QPushButton *>("workspaceSummaryImport")->isHidden());
        capture_batch_widget(unnamed, "summary-no-names");
    }
    void summary_tracks_filtered_rebuilt_and_out_of_date_rows()
    {
        ws::Fixture f(false, true, true);
        auto *total = f.window->findChild<QLabel *>("summaryWithoutModule");
        QVERIFY(total);
        QTRY_COMPARE(total->text(), QString("1 of 2"));
        auto *filter = f.window->findChild<QLineEdit *>("workspaceFilter");
        auto *fuzzy = f.window->findChild<QLabel *>("summaryCodeFuzzy");
        const auto all_score = fuzzy->text();
        filter->setText("one/");
        auto *filter_count = f.window->findChild<QLabel *>("summaryFilterCount");
        QVERIFY(filter_count);
        QTRY_COMPARE(filter_count->text(), QString("Filter shows 1 of 2 objects"));
        QCOMPARE(total->text(), QString("1 of 2"));
        const auto first = f.tree().find("one/item.obj");
        QVERIFY(first.isValid());
        QCOMPARE(fuzzy->text(), all_score);
        f.tree().set_changed({"one/item.obj"});
        QTRY_COMPARE(f.window->findChild<QLabel *>("summaryOutOfDate")->text(), QString("Totals include one object with scores out of date. One object changed on disk. Compare again to update its scores."));
        QCOMPARE(total->text(), QString("1 of 2"));
        QCOMPARE(fuzzy->text(), all_score);
        f.write("Updated");
        f.refresh();
        QTRY_VERIFY(f.window->findChild<QLabel *>("summaryOutOfDate")->isHidden());
        QCOMPARE(total->text(), QString("1 of 2"));
        const auto score = f.tree().find("one/item.obj").data(ObjectTreeModel::ScoreRole).toDouble();
        QCOMPARE(fuzzy->text(), QString::number(score, 'f', 2) + '%');
        filter->clear();
        QTRY_VERIFY(filter_count->isHidden());
    }
    void object_tree_single_click_opens_only_an_object()
    {
        ws::Fixture f(false, true, true);
        auto& window = *f.window;
        auto* tree = window.findChild<QTreeView*>("workspaceTree");
        auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
        const auto first = filter->mapFromSource(f.tree().find("one/item.obj"));
        const auto second = filter->mapFromSource(f.tree().find("two/item.obj"));
        QVERIFY(first.isValid() && second.isValid());
        tree->expandAll();
        QApplication::processEvents();
        const auto initial_frame = window.frame();
        QSignalSpy runs(window.project_page(), &ProjectPage::comparisonActivityChanged);
        workspace_reads = 0;
        detail::set_output_read_observer(count_workspace_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        const auto at = [&](const QModelIndex& index) { return tree->visualRect(index).center(); };
        const auto folder = first.parent();
        QVERIFY(folder.isValid());
        QTest::mouseClick(tree->viewport(), Qt::LeftButton, Qt::NoModifier, at(folder));
        QCOMPARE(window.size(), DiffWorkspace::Project);
        const QPoint branch(tree->visualRect(folder).left() - tree->indentation() / 2, at(folder).y());
        QTest::mouseClick(tree->viewport(), Qt::LeftButton, Qt::NoModifier, branch);
        QVERIFY(!tree->isExpanded(folder));
        QTest::mouseClick(tree->viewport(), Qt::LeftButton, Qt::NoModifier, branch);
        QVERIFY(tree->isExpanded(folder));
        QTest::mouseClick(tree->viewport(), Qt::LeftButton, Qt::NoModifier, at(first));
        QCOMPARE(window.size(), DiffWorkspace::Object);
        auto* breadcrumb = window.findChild<QLabel*>("workspaceBreadcrumb");
        QVERIFY(breadcrumb->text().contains("one/item.obj"));
        const auto second_point = at(second);
        QPointer<QAction> menu_open;
        QTimer::singleShot(0, &window, [&] {
            if (auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget())) {
                for (auto* action : menu->actions())
                    if (action->objectName() == "workspaceOpenObject")
                        menu_open = action;
                menu->close();
            }
        });
        QContextMenuEvent menu_event(QContextMenuEvent::Mouse, second_point, tree->viewport()->mapToGlobal(second_point));
        QApplication::sendEvent(tree->viewport(), &menu_event);
        QVERIFY(menu_open && menu_open->isEnabled());
        QVERIFY(breadcrumb->text().contains("one/item.obj"));
        QCOMPARE(tree->currentIndex(), second);
        menu_open->trigger();
        QVERIFY(breadcrumb->text().contains("two/item.obj"));
        window.set_size(DiffWorkspace::Project);
        QTest::keyClick(tree, Qt::Key_Return);
        QCOMPARE(window.size(), DiffWorkspace::Object);
        QVERIFY(breadcrumb->text().contains("two/item.obj"));
        QTest::mouseClick(tree->viewport(), Qt::LeftButton, Qt::NoModifier, at(first));
        window.set_size(DiffWorkspace::Project);
        QSignalSpy activated(tree, &QTreeView::activated);
        QTest::mouseDClick(tree->viewport(), Qt::LeftButton, Qt::NoModifier, at(first));
        QCOMPARE(activated.count(), 1);
        QCOMPARE(window.size(), DiffWorkspace::Object);
        QVERIFY(breadcrumb->text().contains("one/item.obj"));
        const auto* notice = window.findChild<QLabel*>("workspaceTreeReason");
        QVERIFY(notice && notice->isHidden());
        QVERIFY(!first.data(ObjectTreeModel::UnitRole).toString().isEmpty());
        QVERIFY(second.data(ObjectTreeModel::UnitRole).toString().isEmpty());
        const auto top = tree->viewport()->mapToGlobal(QPoint{});
        const auto pointer = tree->viewport()->mapToGlobal(at(second));
        QTest::mousePress(tree->viewport(), Qt::LeftButton, Qt::NoModifier, tree->viewport()->mapFromGlobal(pointer));
        QApplication::processEvents();
        QVERIFY(notice->isVisible() && notice->text().contains("has no module"));
        QCOMPARE(tree->currentIndex(), second);
        QVERIFY(breadcrumb->text().contains("one/item.obj"));
        qInfo() << "Mapped to unmapped: viewport Y before/after press" << top.y() << tree->viewport()->mapToGlobal(QPoint{}).y()
                << "notice height" << notice->height();
        QVERIFY(notice->height() >= notice->heightForWidth(notice->width()));
        QVERIFY(notice->height() <= 2 * notice->fontMetrics().lineSpacing() + ui::spacing_tight);
        QCOMPARE(tree->viewport()->mapToGlobal(QPoint{}), top);
        QCOMPARE(tree->indexAt(tree->viewport()->mapFromGlobal(pointer)), second);
        QTest::mouseRelease(tree->viewport(), Qt::LeftButton, Qt::NoModifier, tree->viewport()->mapFromGlobal(pointer));
        QVERIFY(breadcrumb->text().contains("two/item.obj"));
        f.ready();
        qInfo() << "Object navigation: folder jobs" << runs.count() << "compiler reads" << workspace_reads.load();
        QCOMPARE(runs.count(), 0);
        QCOMPARE(workspace_reads.load(), 0u);
        QCOMPARE(window.frame(), initial_frame);
    }

    void object_double_click_cannot_retarget_after_the_tree_moves_data()
    {
        QTest::addColumn<bool>("unreadable_object");
        QTest::newRow("no-module-notice") << false;
        QTest::newRow("project-warning") << true;
    }
    void object_double_click_cannot_retarget_after_the_tree_moves()
    {
        QFETCH(bool, unreadable_object);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        testing::DiffFixture data(root);
        const auto folder = root / "objects";
        std::filesystem::create_directory(folder);
        std::vector<std::byte> archive;
        for (const char c : std::string_view("!<arch>\n"))
            archive.push_back(std::byte(c));
        for (unsigned n = 0; n < 6; ++n) {
            const auto member = "Member" + std::to_string(n);
            const auto rva = Rva{0x1020u + 16 * n};
            data.project.symbols.push_back({member, member, {}, {}, rva, SymbolBinding::External, SymbolKind::Function, 1});
            const auto object = emit_coff(ExportPlan({{"code", ".text", rva, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}}},
                {{member, member, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 1}}, {}));
            testing::archive_append(archive, member + ".obj/", object.bytes);
        }
        const auto library = folder / "members.lib";
        testing::PdbDiffFixture::write(library, archive);
        ws::previously_written(library);
        if (unreadable_object) {
            const auto bad = folder / "unreadable.obj";
            testing::PdbDiffFixture::write(bad, std::vector<std::byte>{std::byte{}});
            ws::previously_written(bad);
        }
        data.project.diff_configuration = parse_diff_configuration({{"diff.toml", "objects_folder='../objects'\n"}});
        const auto mapping = root / "library-project";
        save_project_new(data.project, mapping);
        auto context = std::make_shared<ProjectContext>();
        auto& session = context->session();
        session.open(ws::path(mapping), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        QTRY_VERIFY_WITH_TIMEOUT(window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()), 15000);
        auto* tree = window.findChild<QTreeView*>("workspaceTree");
        auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
        auto* model = static_cast<ObjectTreeModel*>(filter->sourceModel());
        QModelIndex lower, peer;
        qsizetype count = 0;
        for (const auto& value : window.frame()->document["inputs"].toArray()) {
            const auto input = value.toObject();
            if (input["path"] != "members.lib")
                continue;
            const auto index = filter->mapFromSource(model->find("members.lib", input["member_identity"].toString()));
            QVERIFY(index.isValid());
            ++count;
            if (index.row() == 2)
                lower = index;
            if (index.row() == 5)
                peer = index;
        }
        QCOMPARE(count, 6);
        QVERIFY(lower.isValid() && peer.isValid());
        QVERIFY(lower.data(ObjectTreeModel::UnitRole).toString().isEmpty());
        tree->expandAll();
        QApplication::processEvents();
        const auto* warning = window.findChild<QWidget*>("workspaceUnreadableObject");
        QCOMPARE(warning->isVisible(), unreadable_object);
        const auto* sidebar = tree->parentWidget();
        const auto tree_top = tree->viewport()->mapTo(sidebar, QPoint{});
        const auto top = tree->viewport()->mapToGlobal(QPoint{});
        const auto before = tree->viewport()->mapToGlobal(tree->visualRect(lower).center());
        QVERIFY(tree->viewport()->rect().contains(tree->viewport()->mapFromGlobal(before)));
        const auto mouse = [&](QEvent::Type type) {
            const auto buttons = type == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton;
            QMouseEvent event(type, tree->viewport()->mapFromGlobal(before), before, Qt::LeftButton, buttons, Qt::NoModifier);
            QApplication::sendEvent(tree->viewport(), &event);
        };
        mouse(QEvent::MouseButtonPress);
        mouse(QEvent::MouseButtonRelease);
        QApplication::processEvents();
        QCOMPARE(window.size(), DiffWorkspace::Object);
        QCOMPARE(tree->currentIndex(), lower);
        auto* notice = window.findChild<QLabel*>("workspaceTreeReason");
        QVERIFY(notice->isVisible() && notice->text().contains("has no module"));
        const auto retarget = tree->indexAt(tree->viewport()->mapFromGlobal(before));
        QCOMPARE(retarget.data(ObjectTreeModel::PathRole).toString(), QString("members.lib"));
        QVERIFY(warning->isHidden());
        QCOMPARE(tree->viewport()->mapTo(sidebar, QPoint{}), tree_top);
        if (unreadable_object)
            QVERIFY(retarget.data(ObjectTreeModel::MemberRole) != lower.data(ObjectTreeModel::MemberRole));
        auto* breadcrumb = window.findChild<QLabel*>("workspaceBreadcrumb");
        const auto opened = breadcrumb->text();
        qInfo() << "Archive double-click: viewport Y" << top.y() << tree->viewport()->mapToGlobal(QPoint{}).y()
                << ", first opens" << lower.data(ObjectTreeModel::DisplayPathRole).toString()
                << ", pointer then hits" << retarget.data(ObjectTreeModel::DisplayPathRole).toString();
        mouse(QEvent::MouseButtonDblClick);
        mouse(QEvent::MouseButtonRelease);
        QCOMPARE(breadcrumb->text(), opened);
        QCOMPARE(tree->currentIndex(), lower);
        // A separate single click on another member still opens that member of the same archive.
        const auto other = retarget != lower ? retarget : peer;
        QTest::mouseClick(tree->viewport(), Qt::LeftButton, Qt::NoModifier, tree->visualRect(other).center());
        QCOMPARE(tree->currentIndex(), other);
        QVERIFY(breadcrumb->text().contains(other.data(ObjectTreeModel::DisplayPathRole).toString()));
    }

    void disabled_symbol_button_and_original_settings_explain_their_purpose()
    {
        ws::Fixture f(false, true, true);
        auto& window = *f.window;
        auto* symbol = window.findChild<QToolButton*>("workspaceSize2");
        QVERIFY(symbol && symbol->isVisible() && !symbol->isEnabled());
        QVERIFY(symbol->toolTip().contains("Open a symbol on the Object page"));
        QCOMPARE(symbol->accessibleDescription(), symbol->toolTip());
        const auto where = symbol->rect().center();
        QHelpEvent hover(QEvent::ToolTip, where, symbol->mapToGlobal(where));
        QApplication::sendEvent(symbol, &hover);
        QCOMPARE(QToolTip::text(), symbol->toolTip());
        QToolTip::hideText();
        f.open();
        QVERIFY(symbol->isEnabled());
        QVERIFY(symbol->toolTip().contains("Ctrl+3"));
        auto* tree = window.findChild<QTreeView*>("workspaceTree");
        auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
        const auto peer = filter->mapFromSource(f.tree().find("two/item.obj"));
        QVERIFY(peer.isValid());
        emit tree->activated(peer);
        QVERIFY(!symbol->isEnabled());
        QCOMPARE(symbol->toolTip(), symbol->accessibleDescription());

        window.findChild<QToolButton*>("workspaceSettings")->click();
        auto* settings = window.findChild<QDialog*>("settingsWindow");
        QVERIFY(settings && settings->isVisible());
        auto* field = settings->findChild<QLineEdit*>("settings_original");
        QVERIFY(field);
        QCOMPARE(field->accessibleName(), QString("Original Executable"));
        QVERIFY(std::ranges::any_of(settings->findChildren<QGroupBox*>(), [](const auto* box) {
            return box->title() == "Original Executable";
        }));
        settings->close();
    }

    // The edit, build and look loop on the Symbol page: copy a row's bytes and address, open the source, and read a
    // failed build's first error above the diff from before the build.
    void symbol_page_opens_the_source_and_shows_a_failed_builds_first_error()
    {
        const auto captures = qEnvironmentVariable("DIFFZILLA_DIFF_AIDS_CAPTURE");
        if (!captures.isEmpty())
            apply_theme("white");
        // two/item.obj is another object, outside the mapping's unit.
        ws::Fixture f(false, true, true, true, true);
        f.open();
        auto& window = *f.window;
        if (!captures.isEmpty())
            window.resize(1100, 560);
        auto* rows = window.findChild<QTableView*>("diffRows");
        QVERIFY(rows);
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        auto* copy_bytes = window.findChild<QAction*>("diffCopyBytes");
        auto* copy_address = window.findChild<QAction*>("diffCopyAddress");
        QVERIFY(copy_bytes && copy_address);
        // Edit > Copy bytes and Copy address follow the selected row at once, also on a function that matches.
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*window.symbol_page()), 15000);
        rows->setCurrentIndex(rows->model()->index(0, 1));
        rows->setCurrentIndex({});
        QVERIFY(!copy_bytes->isEnabled() && !copy_address->isEnabled());
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QVERIFY(copy_bytes->isEnabled() && copy_address->isEnabled());
        if (!captures.isEmpty()) {
            // For review: the row's right-click menu over the page.
            bool shot = false;
            QTimer::singleShot(300, &window, [&] {
                auto* menu = QApplication::activePopupWidget();
                if (!menu) return;
                QWidget& page = window;
                const QRect area = page.rect().translated(page.mapToGlobal(QPoint{})).united(menu->geometry());
                QPixmap image(area.size());
                image.fill(page.palette().window().color());
                QPainter painter(&image);
                painter.drawPixmap(page.mapToGlobal(QPoint{}) - area.topLeft(), page.grab());
                painter.drawPixmap(menu->pos() - area.topLeft(), menu->grab());
                painter.end();
                shot = image.save(QDir(captures).filePath("row-context-menu.png"));
                menu->close();
            });
            rows->setFocus();
            QContextMenuEvent menu_key(QContextMenuEvent::Keyboard, {});
            QApplication::sendEvent(rows, &menu_key);
            QVERIFY(shot);
        }
        QVERIFY(copy_bytes->isEnabled() && copy_address->isEnabled());
        testing::reachability::EffectReceipt bytes_effect(copy_bytes);
        copy_bytes->trigger();
        const auto bytes = QApplication::clipboard()->text();
        QVERIFY2(QRegularExpression("^[0-9A-F]{2}( [0-9A-F]{2})*$").match(bytes).hasMatch(), qPrintable(bytes));
        bytes_effect.write("Copied the bytes " + bytes + ".");
        testing::reachability::EffectReceipt address_effect(copy_address);
        copy_address->trigger();
        const auto address = QApplication::clipboard()->text();
        QVERIFY2(address.startsWith("0x"), qPrintable(address));
        address_effect.write("Copied the address " + address + ".");

        std::vector<QUrl> opened;
        const auto previous = gui::set_source_opener([&](const QUrl& url) { opened.push_back(url); return true; });
        const auto restore = qScopeGuard([&] { gui::set_source_opener(previous); });
        const QFileInfo source(QDir(f.directory.path()).filePath("src/unit.cpp"));
        auto* open = window.findChild<QAction*>("diffOpenSource");
        QTRY_VERIFY_WITH_TIMEOUT(open && open->isEnabled(), 15000);
        testing::reachability::EffectReceipt open_effect(open);
        open->trigger();
        QCOMPARE(opened.size(), std::size_t{1});
        QCOMPARE(QFileInfo(opened.back().toLocalFile()), source);
        QVERIFY(window.statusBar()->currentMessage().startsWith("Opened unit.cpp"));
        open_effect.write("Opened src/unit.cpp with the system's program.");

        auto* panel = window.findChild<gui::BuildPanel*>();
        auto* pane = panel ? panel->findChild<gui::BuildDiagnosticPane*>() : nullptr;
        QVERIFY(pane);
        pane->reset(gui::native_path(source.absolutePath()));
        pane->append(false, "cl /c /errorReport:queue unit.cpp\nunit.cpp(1): error C2065: 'count': undeclared identifier\n");
        pane->finish();
        auto* output = panel->findChild<QPlainTextEdit*>("diffBuildOutput");
        output->setPlainText("cl /c unit.cpp\nunit.cpp(1): error C2065: 'count': undeclared identifier");
        testing::compare::WorkerProbe::exit_code_failure(*panel, true);
        QVERIFY(QMetaObject::invokeMethod(panel, "finished", Qt::DirectConnection, Q_ARG(bool, false)));
        auto* banner = static_cast<SetupBanner*>(window.findChild<QFrame*>("diffBanner"));
        auto* open_error = window.findChild<QPushButton*>("diffBannerOpenError");
        auto* copy_log = window.findChild<QPushButton*>("diffBannerCopyLog");
        QVERIFY(banner && open_error && copy_log);
        QTRY_VERIFY_WITH_TIMEOUT(banner->isVisible() && open_error->isVisible() && copy_log->isVisible(), 5000);
        QVERIFY2(banner->message().contains("The build failed.") &&
                     banner->message().contains("\nunit.cpp(1): error C2065: 'count': undeclared identifier"),
                 qPrintable(banner->message()));
        QCOMPARE(open_error->text(), QString("Open unit.cpp:1"));
        if (!captures.isEmpty())
            QVERIFY(window.grab().save(QDir(captures).filePath("build-error-banner.png")));
        // The diff from before the build stays in view: the Build panel does not open over it.
        QVERIFY(window.findChild<QDockWidget*>("diffBuildDock")->isHidden());
        QVERIFY(rows->isVisible() && rows->model()->rowCount() > 0);
        testing::reachability::EffectReceipt open_error_effect(open_error);
        open_error->click();
        QCOMPARE(opened.size(), std::size_t{2});
        QCOMPARE(QFileInfo(opened.back().toLocalFile()), source);
        QCOMPARE(window.statusBar()->currentMessage(), QString("Opened unit.cpp. The error is on line 1."));
        open_error_effect.write("Opened the first error's file src/unit.cpp.");
        testing::reachability::EffectReceipt copy_log_effect(copy_log);
        copy_log->click();
        QCOMPARE(QApplication::clipboard()->text(), output->toPlainText());
        copy_log_effect.write("Copied the build output.");
        // A build with no error line opens the Build panel, which says what went wrong.
        auto* dock = window.findChild<QDockWidget*>("diffBuildDock");
        pane->reset(gui::native_path(source.absolutePath()));
        pane->finish();
        QVERIFY(QMetaObject::invokeMethod(panel, "finished", Qt::DirectConnection, Q_ARG(bool, false)));
        QTRY_VERIFY_WITH_TIMEOUT(!dock->isHidden(), 5000);
        QVERIFY(open_error->isHidden() && copy_log->isVisible());
        // A cancelled or timed-out build shows its status, not an error line printed before it stopped.
        dock->hide();
        const auto error_line = [&] {
            pane->reset(gui::native_path(source.absolutePath()));
            pane->append(false, "unit.cpp(1): error C2065: 'count': undeclared identifier\n");
            pane->finish();
        };
        error_line();
        testing::compare::WorkerProbe::exit_code_failure(*panel, false);
        panel->findChild<QLabel*>("diffBuildStatus")->setText("Build cancelled.");
        QVERIFY(QMetaObject::invokeMethod(panel, "finished", Qt::DirectConnection, Q_ARG(bool, false)));
        QTRY_VERIFY_WITH_TIMEOUT(!dock->isHidden(), 5000);
        QVERIFY(open_error->isHidden());
        QVERIFY2(!banner->message().contains("C2065") && banner->message().contains("\nBuild cancelled."),
                 qPrintable(banner->message()));
        // A failed build of another unit is not this object's, even with the same object path: no banner
        // or greyed score, and the panel opens.
        auto* score = window.findChild<QLabel*>("diffScore");
        QVERIFY(score);
        const auto muted = [&] { return score->property("diffzillaTextTone").toInt() == static_cast<int>(ui::TextTone::Muted); };
        const auto failure_shown = [&] {
            return open_error->isVisible() && banner->message().contains("C2065") && muted();
        };
        const auto failure_hidden = [&] {
            return open_error->isHidden() && copy_log->isHidden() &&
                   (!banner->isVisible() || !banner->message().contains("The build failed"));
        };
        const auto fail_for = [&](std::optional<std::string> unit) {
            dock->hide();
            error_line();
            testing::compare::WorkerProbe::exit_code_failure(*panel, true);
            testing::compare::WorkerProbe::built_unit(*panel, std::move(unit));
            QVERIFY(QMetaObject::invokeMethod(panel, "finished", Qt::DirectConnection, Q_ARG(bool, false)));
        };
        QCOMPARE(panel->open_unit(), std::optional<std::string>("unit"));
        fail_for("other");
        QTRY_VERIFY_WITH_TIMEOUT(!dock->isHidden(), 5000);
        QVERIFY(!window.symbol_page()->shows_build_error() && failure_hidden() && !muted());
        fail_for("unit");
        QTRY_VERIFY_WITH_TIMEOUT(failure_shown(), 5000);
        QVERIFY(dock->isHidden());
        // Another object hides it, and coming back shows it again.
        const auto open_symbol = [&](const QString& name, const QString& input) {
            for (const auto& value : f.window->frame()->symbols)
                if (const auto row = value.toObject(); row["name"] == name && row["input"] == input)
                    return window.open_row(f.context->project_scores()->row(f.window->frame(), row)), true;
            return false;
        };
        QVERIFY(open_symbol("PeerFunction", "two/item.obj"));
        QTRY_VERIFY_WITH_TIMEOUT(!panel->open_unit() && failure_hidden(), 15000);
        QVERIFY(open_symbol("Entry", "one/item.obj"));
        QTRY_VERIFY_WITH_TIMEOUT(panel->open_unit() == std::optional<std::string>("unit") && failure_shown(), 15000);
        // A failed project-wide command shows with any object.
        fail_for(std::nullopt);
        QTRY_VERIFY_WITH_TIMEOUT(failure_shown(), 5000);
        QVERIFY(open_symbol("PeerFunction", "two/item.obj"));
        QTRY_VERIFY_WITH_TIMEOUT(!panel->open_unit() && open_error->isVisible() &&
                                     banner->message().contains("C2065"), 15000);
        QVERIFY(open_symbol("Entry", "one/item.obj"));
        QTRY_VERIFY_WITH_TIMEOUT(panel->open_unit() == std::optional<std::string>("unit") && failure_shown(), 15000);
        // On the Project or Object page the Symbol page's banner is out of sight, so the Build panel opens.
        for (const auto size : {DiffWorkspace::Project, DiffWorkspace::Object}) {
            dock->hide();
            window.set_size(size);
            error_line();
            testing::compare::WorkerProbe::exit_code_failure(*panel, true);
            QVERIFY(QMetaObject::invokeMethod(panel, "finished", Qt::DirectConnection, Q_ARG(bool, false)));
            QTRY_VERIFY_WITH_TIMEOUT(!dock->isHidden(), 5000);
        }
    }
    void comparing_does_not_resize_a_narrow_project()
    {
        ws::Fixture f(false, true, true);
        const auto long_path = std::string(120, 'm') + ".obj";
        f.write("ThirdFunction", "_ThirdData", f.objects / "one" / long_path);
        f.write("FourthFunction", "_FourthData", f.objects / "two" / long_path);
        f.refresh();
        auto& window = *f.window;
        auto* compare = window.findChild<QPushButton*>("workspaceCompareEverything");
        auto* cancel = window.findChild<QPushButton*>("workspaceCancelComparison");
        auto* export_report = window.findChild<QPushButton*>("workspaceExportReport");
        auto* split = window.findChild<QSplitter*>("workspaceSplitter");
        auto* pill = window.findChild<QToolButton*>("workspaceCompareAgain");
        QVERIFY(compare && cancel && export_report && split && pill);
        window.resize(640, 580);
        QApplication::processEvents();
        const auto steady_width = window.width();
        QVERIFY(steady_width < 800);
        struct WidthProbe final : QObject {
            QList<int> widths;
            bool eventFilter(QObject*, QEvent* event) override
            {
                if (event->type() == QEvent::Resize)
                    widths.append(static_cast<QResizeEvent*>(event)->size().width());
                return false;
            }
        } width_changes;
        window.installEventFilter(&width_changes);
        const auto first_path = QString::fromStdString("one/" + long_path);
        const auto second_path = QString::fromStdString("two/" + long_path);
        QVERIFY(f.tree().find(first_path).isValid() && f.tree().find(second_path).isValid());
        f.tree().set_changed({first_path, second_path});
        // A synthetic change mark does not emit the ProjectPage watcher signal that queues the pill update.
        window.hide();
        window.show();
        ws::active();
        QTRY_VERIFY(pill->isVisible());
        auto* pills = dynamic_cast<PillRow*>(pill->parentWidget());
        QVERIFY(pills);
        auto* short_warning = pills->set_pill("syntheticShortWarning", "build failed", "Synthetic failure", {});
        QApplication::processEvents();
        QCOMPARE(pill_text_drawn(*short_warning, short_warning->width()), short_warning->text());
        const auto first_width = window.width();
        const auto first_pane = split->sizes();
        const auto pill_words = pill_text_drawn(*pill, pill->width());
        QVERIFY(pill_words != pill->text() && pill_words.endsWith("changed on disk · Compare again"));
        const auto natural_width = pill->sizeHint().width();
        QCOMPARE(pill_text_drawn(*pill, natural_width), pill->text());
        QVERIFY(pill->width() < natural_width);
        QVERIFY(pill->height() >= pill->sizeHint().height());
        const auto before_report = export_report->geometry();
        const auto before_frame = window.frame();
        auto& session = f.context->session();
        const auto release = std::make_shared<QSemaphore>();
        auto unblock = qScopeGuard([release] { release->release(); });
        session.enqueue([release] { release->acquire(); });
        compare->click();
        QTRY_VERIFY(cancel->isVisible() && pill->text().startsWith("Comparing "));
        const auto running_width = window.width();
        const auto running_pane = split->sizes();
        const auto running_report = export_report->geometry();
        release->release();
        unblock.dismiss();
        QTRY_VERIFY(window.frame() != before_frame && cancel->isHidden());
        f.ready();
        QTRY_VERIFY(pill->isHidden());
        const auto done_width = window.width();
        qInfo() << "Compare widths (plain, needs refresh, running, done):" << steady_width << first_width << running_width << done_width
                << "panes:" << first_pane << running_pane << split->sizes()
                << "export x:" << before_report.x() << running_report.x() << export_report->x()
                << "resize events:" << width_changes.widths;
        QVERIFY(std::ranges::all_of(width_changes.widths, [steady_width](int width) { return width == steady_width; }));
        QCOMPARE(first_width, steady_width);
        QCOMPARE(running_width, steady_width);
        QCOMPARE(done_width, steady_width);
        QCOMPARE(running_pane, first_pane);
        QCOMPARE(split->sizes(), first_pane);
        QCOMPARE(running_report, before_report);
        QCOMPARE(export_report->geometry(), before_report);
    }

    // After a build outside diffzilla many objects change on disk: the pill names two and counts the rest, keeps
    // "changed on disk · Compare again" whole however narrow it is, and the Summary line gives that cause too.
    void a_long_changed_on_disk_list_keeps_what_to_do()
    {
        ws::Fixture f(false, true, true);
        f.write("ThreeFunction", "_ThreeData", f.objects / "three.obj");
        f.write("FourFunction", "_FourData", f.objects / "four.obj");
        f.refresh();
        f.window->findChild<QTabBar *>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::SummaryTab);
        testing::compare::WorkerProbe::mark_outputs_changed(*f.window->project_page(),
                                                           {"one/item.obj", "two/item.obj", "three.obj", "four.obj"});
        auto *pill = f.window->findChild<QToolButton *>("workspaceCompareAgain");
        QTRY_VERIFY(pill && pill->isVisible());
        const QString keep(" changed on disk · Compare again");
        QCOMPARE(pill->text(), "four.obj, one/item.obj and 2 more" + keep);
        QCOMPARE(pill->toolTip(),
                 QString("four.obj, one/item.obj, three.obj, two/item.obj changed on disk. Compare again to update the scores."));
        const auto &metrics = pill->fontMetrics();
        QVERIFY(pill->minimumSizeHint().width() >= metrics.horizontalAdvance(keep));
        const auto drawn = pill_text_drawn(*pill, metrics.horizontalAdvance(keep) + metrics.horizontalAdvance("four.obj"));
        QVERIFY2(drawn.endsWith(keep) && drawn != pill->text(), qPrintable(drawn));
        auto *line = f.window->findChild<QLabel *>("summaryOutOfDate");
        QTRY_VERIFY2(line->text().endsWith(" 4 objects changed on disk. Compare again to update their scores."), qPrintable(line->text()));
        // The mapping changes too: the line gives both causes.
        ws::active(Qt::ApplicationInactive);
        auto &session = f.context->session();
        session.rename_module(session.info().module_summaries.front().id, "Renamed module");
        QTRY_VERIFY(!session.busy());
        QTRY_COMPARE(line->text(), QString("Totals are out of date. The mapping has changed since these scores were measured. "
                                           "4 objects changed on disk. Compare again to update their scores."));
        auto *stale = f.window->findChild<QToolButton *>("workspaceGlobalScoresOutOfDate");
        QVERIFY(stale && stale->isVisible());
        QCOMPARE(stale->text(), QString("stale"));
        ws::active();
    }
    void summary_reports_disk_change_without_an_old_score()
    {
        ws::Fixture f(false, true, true);
        const auto inputs=f.window->frame()->document["inputs"].toArray();
        const auto peer=std::ranges::find_if(inputs,[](const auto& item) { return item.toObject()["path"]=="two/item.obj"; });
        QVERIFY(peer!=inputs.end());
        QVERIFY(!(*peer).toObject()["figures"].toObject()["measured"].toObject()["match_percent"].isDouble());
        auto* tabs=f.window->findChild<QTabBar*>("workspaceProjectTabs");
        tabs->setCurrentIndex(DiffWorkspace::SummaryTab);
        auto* line=f.window->findChild<QLabel*>("summaryOutOfDate");
        auto* updating=f.window->findChild<QLabel*>("summaryUpdating");
        QTRY_VERIFY(updating && updating->isHidden());
        QVERIFY(line && line->isHidden());
        const auto basis=f.window->frame();
        testing::compare::WorkerProbe::mark_outputs_changed(*f.window->project_page(),{"two/item.obj"});
        QTRY_VERIFY(f.window->findChild<QToolButton*>("workspaceCompareAgain")->isVisible());
        QTRY_COMPARE(line->text(),QString("One object changed on disk. Compare again to check it."));
        QVERIFY(line->isVisible());
        QCOMPARE(f.window->frame(),basis);
    }
    // A rebuilt object found while the Linked exe page is in front waits for the Project page to be shown.
    void project_comparison_waits_while_the_linked_page_is_in_front()
    {
        ws::Fixture f;
        auto* project = f.window->project_page();
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        QVERIFY(status);
        const auto before = f.window->frame();
        f.window->set_size(DiffWorkspace::LinkedExe);
        QCOMPARE(testing::compare::WorkerProbe::held(*project), QString("They refresh when you leave the Linked exe page."));
        f.write("Rebuilt");
        QTRY_VERIFY2_WITH_TIMEOUT(testing::compare::WorkerProbe::pending(*project) &&
                                      status->text().startsWith("Scores out of date."),
                                  qPrintable(status->text()), 15000);
        QTest::qWait(1500);
        QVERIFY(testing::compare::WorkerProbe::idle(*project));
        QCOMPARE(f.window->frame(), before);
        // Asked for by hand, it still waits, and says why.
        project->findChild<QAction*>("imageDiffRefreshAction")->trigger();
        QTRY_COMPARE(status->text(), QString("Scores out of date. They refresh when you leave the Linked exe page."));
        QCOMPARE(f.window->frame(), before);
        f.window->set_size(DiffWorkspace::Project);
        QVERIFY(testing::compare::WorkerProbe::held(*project).isEmpty());
        f.ready();
        QVERIFY(f.window->frame() != before);
        QVERIFY(!f.facts("Rebuilt").isEmpty());
    }
    // With the Project page in front, a change found while the Linked exe page still compares waits for it to finish.
    void project_comparison_waits_for_the_linked_comparison_to_finish()
    {
        ws::Fixture f;
        auto* project = f.window->project_page();
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        QVERIFY(status);
        const auto before = f.window->frame();
        std::promise<void> release;
        auto started = std::make_shared<std::promise<void>>();
        auto running = started->get_future();
        auto& linked = *f.window->findChild<gui::LinkedExePage*>();
        testing::compare::WorkerProbe::hold_linked_comparison(linked, release.get_future().share(), started);
        auto released = qScopeGuard([&] { release.set_value(); });
        QVERIFY(running.wait_for(std::chrono::seconds(15)) == std::future_status::ready);
        QVERIFY(linked.comparing());
        QCOMPARE(testing::compare::WorkerProbe::held(*project),
                 QString("They refresh when the Linked exe comparison finishes."));
        f.write("Rebuilt");
        QTRY_VERIFY2_WITH_TIMEOUT(testing::compare::WorkerProbe::pending(*project) &&
                                      status->text().startsWith("Scores out of date."),
                                  qPrintable(status->text()), 15000);
        project->findChild<QAction*>("imageDiffRefreshAction")->trigger();
        QTRY_COMPARE(status->text(), QString("Scores out of date. They refresh when the Linked exe comparison finishes."));
        QTest::qWait(1000);
        QCOMPARE(f.window->frame(), before);
        released.dismiss();
        release.set_value();
        QTRY_VERIFY(!linked.comparing());
        QVERIFY(testing::compare::WorkerProbe::held(*project).isEmpty());
        f.ready();
        QVERIFY(f.window->frame() != before);
        QVERIFY(!f.facts("Rebuilt").isEmpty());
    }
    // A Linked exe comparison delays the whole project's run, not the run of the object open on the Symbol page.
    void the_open_objects_run_does_not_wait_for_the_linked_comparison()
    {
        ws::Fixture f(false, false, true);
        f.open();
        f.ready();
        auto* project = f.window->project_page();
        const auto before = f.window->frame();
        const auto old_row = f.facts("Entry");
        const auto scores = f.context->project_scores();
        std::promise<void> release;
        auto started = std::make_shared<std::promise<void>>();
        auto running = started->get_future();
        auto& linked = *f.window->findChild<gui::LinkedExePage*>();
        testing::compare::WorkerProbe::hold_linked_comparison(linked, release.get_future().share(), started);
        auto released = qScopeGuard([&] { release.set_value(); });
        QVERIFY(running.wait_for(std::chrono::seconds(15)) == std::future_status::ready);
        QCOMPARE(testing::compare::WorkerProbe::held(*project),
                 QString("They refresh when the Linked exe comparison finishes."));
        bool focused = false;
        connect(scores.get(), &ProjectScores::changed, f.window.get(), [&] {
            if (scores->focused_frame("one/item.obj", old_row["member_identity"].toString())) focused = true;
        });
        f.write("Entry", "_External", {}, true);
        QTRY_VERIFY_WITH_TIMEOUT(focused, 15000);
        // The project's own run still waits for the Linked exe comparison.
        QCOMPARE(f.window->frame(), before);
        released.dismiss();
        release.set_value();
        QTRY_VERIFY(!linked.comparing());
        f.ready();
        QVERIFY(f.window->frame() != before);
        QVERIFY(f.facts("Entry")["base_symbol_index"] != old_row["base_symbol_index"]);
    }
    // A refresh with the same saved-results key and unchanged objects shows the published results again; a changed
    // object compares again.
    void an_unchanged_refresh_shows_the_published_results_again()
    {
        ws::Fixture f;
        auto* project = f.window->project_page();
        const auto first = f.window->frame();
        const auto entry = f.facts("Entry");
        QVERIFY(!entry.isEmpty());
        f.refresh();
        QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() != first, 15000);
        f.ready();
        QVERIFY(testing::compare::WorkerProbe::republished(*project));
        const auto again = f.window->frame();
        QCOMPARE(again->document, first->document);
        QCOMPARE(again->symbols.to_array(), first->symbols.to_array());
        // The status line gives the work figures of a load from saved results.
        QVERIFY(again->from_disk && !again->inputs_reused);
        QCOMPARE(again->comparisons_reused + again->comparisons_computed, std::size_t{0});
        QCOMPARE(again->normalizations_reused + again->normalizations_computed, std::size_t{0});
        f.write("Rebuilt");
        f.refresh();
        QTRY_VERIFY_WITH_TIMEOUT(!f.facts("Rebuilt").isEmpty(), 15000);
        f.ready();
        QVERIFY(!testing::compare::WorkerProbe::republished(*project));
        // Back to the first object: the results match the first comparison.
        f.write();
        f.refresh();
        QTRY_VERIFY_WITH_TIMEOUT(!f.facts("Entry").isEmpty(), 15000);
        f.ready();
        QVERIFY(!testing::compare::WorkerProbe::republished(*project));
        QCOMPARE(f.facts("Entry")["strict_percent"], entry["strict_percent"]);
    }
    void linked_find_routes_have_distinct_targets()
    {
        ws::Fixture f;
        f.window->set_size(DiffWorkspace::LinkedExe);
        f.window->activateWindow();
        QTRY_VERIFY(f.window->isActiveWindow());
        const auto menu=f.window->findChild<QMenu*>("linkedDiffViewMenu");
        auto* browser=f.window->findChild<QLineEdit*>("linkedSymbolsSearch");
        auto* tree=f.window->findChild<QLineEdit*>("workspaceFilter");
        auto* local=f.window->findChild<QAction*>("linkedDiffFindSymbolAction");
        auto* global=f.window->findChild<QAction*>("workspaceFind");
        QVERIFY(menu && browser && tree && local && global);
        QVERIFY(menu->actions().contains(local) && menu->actions().contains(global));
        QVERIFY(!browser->placeholderText().contains("Ctrl+F"));
        QCOMPARE(local->text(),QString("Find in linked symbols"));
        QVERIFY(local->shortcut().isEmpty());
        for (const auto* item : f.window->menuBar()->actions())
            QVERIFY(item->text()!="Mapping");
        local->trigger();
        QTRY_VERIFY(browser->hasFocus());
        QTest::keyClick(browser,Qt::Key_F,Qt::ControlModifier);
        QTRY_VERIFY(tree->hasFocus());
        f.open();
        auto* mapping=f.window->findChild<QMenu*>("diffMappingMenu");
        auto* build=f.window->findChild<QMenu*>("diffObjectMenu");
        QVERIFY(mapping && build);
        for (const auto* name : {"diffUnitWeak","diffWeakDecisions","diffWeakDeclaration"}) {
            auto* action=f.window->findChild<QAction*>(name);
            QVERIFY(action && mapping->actions().contains(action) && !build->actions().contains(action));
        }
        auto *rows = f.window->findChild<QTableView *>("diffRows");
        QVERIFY(rows && rows->isVisible());
        rows->setFocus();
        QTRY_VERIFY(rows->hasFocus());
        QTest::keyClick(rows, Qt::Key_F, Qt::ControlModifier);
        QTRY_VERIFY(tree->hasFocus());
    }
    void treemap_follows_object_and_module_renames()
    {
        ws::Fixture f;
        auto *map = f.window->findChild<QWidget *>("workspaceObjectTreemap");
        QVERIFY(map);
        QTRY_VERIFY(map->accessibleDescription().contains("item.obj"));
        const auto old = f.window->findChild<QLabel *>("summaryCodeFuzzy")->text();
        workspace_reads = 0;
        detail::set_output_read_observer(count_workspace_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        f.context->session().rename_module("unit", "Renamed module");
        f.ready();
        QTRY_VERIFY(map->accessibleDescription().contains("Renamed module"));
        capture_batch_widget(*map, "objects-treemap");
        QCOMPARE(f.window->findChild<QLabel *>("summaryCodeFuzzy")->text(), old);
        QCOMPARE(workspace_reads.load(), 0u);
        QTest::keyClick(map, Qt::Key_Return);
        QCOMPARE(f.window->size(), DiffWorkspace::Object);
        f.window->set_size(DiffWorkspace::Project);
        QTest::mouseClick(map, Qt::LeftButton, Qt::NoModifier, map->rect().center());
        QCOMPARE(f.window->size(), DiffWorkspace::Object);
    }
    void summary_refresh_50000_objects_uses_the_same_layout_for_filters()
    {
        ws::Fixture f;
        auto report = std::make_shared<ImageDiffFrame>(*f.window->frame());
        QJsonArray inputs;
        for (int n = 0; n < 50000; ++n)
        {
            QJsonObject input{{"path", QString("directory%1/object%2.obj").arg(n / 100).arg(n)},
                              {"origin", "object"}, {"stamp", QJsonObject{{"size", 512}}}};
            if (n < 3)
                input["figures"] = QJsonObject{{"closest_to_done", QJsonArray{QJsonObject{
                    {"symbol", QString::number(n)}, {"name", QString("Function %1").arg(n)}, {"match", 90 - n}}}}};
            inputs.append(input);
        }
        report->document["inputs"] = inputs;
        report->document.remove("summary");
        QVERIFY(report->capture.image);
        auto *map = static_cast<ObjectTreemap *>(f.window->findChild<QWidget *>("workspaceObjectTreemap"));
        auto *filter = f.window->findChild<QLineEdit *>("workspaceFilter");
        QElapsedTimer clock;
        clock.start();
        testing::compare::WorkerProbe::publish_summary(*f.window->project_page(), report);
        QTRY_COMPARE(map->objects().size(), 50000u);
        const double initial_ms = clock.nsecsElapsed() / 1e6;
        const auto *layout = map->objects().data();
        clock.restart();
        filter->setText("object499");
        filter->setText("object49999");
        QCOMPARE(map->objects().data(), layout);
        auto *message = f.window->findChild<QLabel *>("summaryFilterCount");
        QVERIFY(message);
        QTRY_COMPARE(message->text(), QString("Filter shows 1 of 50000 objects"));
        QCOMPARE(map->objects().data(), layout);
        const double filter_ms = clock.nsecsElapsed() / 1e6;
        f.tree().set_linked("Synthetic linked status");
        QCoreApplication::processEvents();
        QCOMPARE(map->objects().data(), layout);
        auto *closest = f.window->findChild<QListWidget *>("summaryClosest");
        QCOMPARE(closest->count(), 3);
        closest->setCurrentRow(2);
        const auto selected = closest->currentItem()->text();
        testing::ThreadWorkTimer work;
        clock.restart();
        f.tree().set_changed({"directory0/object0.obj"});
        f.tree().set_changed({"directory0/object1.obj"});
        QCoreApplication::processEvents();
        const double gui_ms = work.elapsed();
        qInfo("Summary stale notification GUI turn: %.2f ms CPU, %.2f ms wall", gui_ms, clock.nsecsElapsed() / 1e6);
        QVERIFY(gui_ms < 50.0);
        QTRY_COMPARE(closest->count(), 1);
        QVERIFY(closest->currentItem());
        QCOMPARE(closest->currentItem()->text(), selected);
        QCOMPARE(map->objects().data(), layout);
        QCOMPARE(f.window->frame(), report);
        qInfo("Summary with 50000 objects: initial %.2f ms, two filters %.2f ms, two stale objects %.2f ms",
              initial_ms, filter_ms, clock.nsecsElapsed() / 1e6);
    }
    void treemap_areas_order_and_paint_cost()
    {
        ObjectTreemap preview(nullptr);
        preview.resize(300, 160);
        preview.set_objects({{"first.obj", {}, "First", {}, 100, {}, false, false, {}, false, true},
                             {"second.obj", {}, "Second", {}, 100, 85, false, true}});
        QTest::keyClick(&preview, Qt::Key_Right);
        QVERIFY(preview.accessibleDescription().contains("Second"));
        QVERIFY(preview.accessibleDescription().contains("Out of date"));
        QString selected;
        preview.open_object = [&](QString path, QString) { selected = std::move(path); };
        QTest::keyClick(&preview, Qt::Key_Return);
        QCOMPARE(selected, QString("second.obj"));
        QImage sample(preview.size(), QImage::Format_ARGB32_Premultiplied);
        preview.render(&sample);
        QCOMPARE(sample.pixelColor(180, 16).rgb(), QColor(ui::colors().score_stale).rgb());
        QCOMPARE(sample.pixelColor(149, 16).rgb(), QColor(ui::colors().border).rgb());
        const QRectF bounds(7, 13, 900, 420);
        const std::array<double, 7> sizes{1, 0, 2, 4, 1, 8, 4};
        const auto tiles = squarify(sizes, bounds);
        QCOMPARE(tiles.size(), 6u);
        std::vector<std::size_t> order;
        for (const auto &tile : tiles)
        {
            order.push_back(tile.index);
            QVERIFY(bounds.adjusted(-1e-8, -1e-8, 1e-8, 1e-8).contains(tile.bounds));
            const double area = tile.bounds.width() * tile.bounds.height();
            QVERIFY(std::abs(area / (bounds.width() * bounds.height()) - sizes[tile.index] / 20) < 1e-9);
            for (const auto &other : tiles)
                if (tile.index != other.index)
                {
                    const auto overlap = tile.bounds.intersected(other.bounds);
                    QVERIFY(overlap.width() * overlap.height() < 1e-8);
                }
        }
        QCOMPARE(order, (std::vector<std::size_t>{5, 3, 6, 2, 0, 4}));
        QVERIFY(squarify(std::array<double, 1>{0}, bounds).empty());
        QCOMPARE(squarify(std::array<double, 1>{1}, bounds).front().bounds, bounds);
        ObjectTreemap treemap(nullptr);
        treemap.resize(bounds.size().toSize());
        std::vector<TreemapObject> objects;
        for (int i = 1; i <= 50000; ++i)
            objects.push_back({QString::number(i) + ".obj", {}, "Object", {}, i % 100 + 1, 75, false, false});
        QElapsedTimer timer;
        timer.start();
        treemap.set_objects(std::move(objects));
        const auto layout_ms = timer.nsecsElapsed() / 1e6;
        QCOMPARE(treemap.objects().size(), 50000u);
        QImage pixels(treemap.size(), QImage::Format_ARGB32_Premultiplied);
        treemap.render(&pixels);
        double best = std::numeric_limits<double>::max();
        for (int n = 0; n < 3; ++n)
        {
            timer.restart();
            treemap.render(&pixels);
            best = std::min(best, timer.nsecsElapsed() / 1e6);
        }
        qInfo("Treemap for 50,000 objects: layout %.3f ms, paint %.3f ms", layout_ms, best);
        QVERIFY(best < 1000.0);
    }
    void mapper_names_list_previews_conflicts_and_undoes_once()
    {
        QTemporaryDir temporary;
        testing::DiffFixture f(native_path(temporary.path()), true);
        const auto path = temporary.filePath("names.csv");
        QFile list(path);
        QVERIFY(list.open(QIODevice::WriteOnly));
        list.write("address,name,kind\n0x402000,_External,data\n0x402008,First,data\n"
                   "0x402008,Second,data\n0x402010,Imported,data\n");
        list.close();
        MainWindow mapper;
        auto *import = mapper.findChild<QAction *>("mapperImportNamesList");
        QVERIFY(import);
        QVERIFY(!import->isEnabled());
        mapper.open_project(ws::path(f.root), ws::path(f.image_path));
        QTRY_VERIFY(import->isEnabled());
        auto &session = mapper.session();
        SymbolEdit rename;
        rename.symbol_id = "external";
        rename.name = "RenamedData";
        rename.rva = Rva{0x2000};
        rename.kind = SymbolKind::Data;
        session.update_symbol(rename);
        QTRY_VERIFY(!session.busy() && session.info().dirty);
        const auto generation = session.info().generation;
        QTimer choose;
        connect(&choose, &QTimer::timeout, this, [&] {
            if (auto *dialog = qobject_cast<QFileDialog *>(QApplication::activeModalWidget()))
            {
                dialog->selectFile(path);
                static_cast<QDialog *>(dialog)->accept();
            }
        });
        choose.start(10);
        import->trigger();
        choose.stop();
        auto *dialog = mapper.findChild<QDialog *>("namesListReview");
        QVERIFY(dialog);
        auto *apply = dialog->findChild<QPushButton *>("namesListApply");
        QTRY_VERIFY(apply->isEnabled());
        const auto report = dialog->findChild<QPlainTextEdit *>("namesListReport")->toPlainText();
        QVERIFY(report.contains("1 to add"));
        QVERIFY(report.contains("3 skipped"));
        QVERIFY(report.contains("RenamedData"));
        QVERIFY(report.contains("First") && report.contains("Second"));
        QCOMPARE(session.info().generation, generation);
        apply->click();
        QTRY_VERIFY(!session.busy() && session.info().generation > generation);
        QCOMPARE(session.info().symbol_count, 3u);
        QCOMPARE(session.info().undo_label, QString("Import names list"));
        session.undo();
        QTRY_VERIFY(!session.busy() && session.info().symbol_count == 2);
        QVERIFY(session.info().dirty);
    }
    void mapper_names_list_replaces_only_reviewed_rows()
    {
        QTemporaryDir temporary;
        testing::DiffFixture f(native_path(temporary.path()), true);
        const auto path = temporary.filePath("names.csv");
        const QByteArray plain = "0x402000,NewCounter\n0x401000,UnselectedEntry\n0x402010,AddedData\n"
                                 "0x402000,NewCounter\n0x402014,Entry\n0x402000,Invalid\xef\xbb\xbf" "Suffix\n";
        const auto write = [&](const QByteArray& bytes) {
            QFile list(path);
            return list.open(QIODevice::WriteOnly | QIODevice::Truncate) && list.write(bytes) == bytes.size();
        };
        auto no_additions = plain;
        no_additions.replace("0x402010", "not_an_address");
        QVERIFY(write(no_additions));
        auto mapper_owner = std::make_unique<MainWindow>();
        auto& mapper = *mapper_owner;
        auto& session = mapper.session();
        mapper.open_project(ws::path(f.root), ws::path(f.image_path));
        QTRY_VERIFY(!session.busy() && session.info().has_image);
        workspace_reads = 0;
        detail::set_output_read_observer(count_workspace_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        QSignalSpy errors(&session, &Session::errorOccurred);
        const auto row_for = [](const QTableView& table, int line, int column) -> QModelIndex {
            const auto* model = table.model();
            for (int row = 0; row < model->rowCount(); ++row)
                if (model->index(row, 0).data().toInt() == line) return model->index(row, column);
            return {};
        };
        const auto click_replace = [](QTableView& table, const QModelIndex& index) {
            table.scrollTo(index);
            QStyleOptionViewItem option;
            option.initFrom(&table);
            option.rect = table.visualRect(index);
            option.features = QStyleOptionViewItem::HasCheckIndicator;
            const auto box = table.style()->subElementRect(QStyle::SE_ItemViewItemCheckIndicator, &option, &table);
            QTest::mouseClick(table.viewport(), Qt::LeftButton, {}, box.center());
        };
        for (int attempt = 0; attempt < 3; ++attempt) {
            show_names_list_review(session, mapper, path);
            QPointer<QDialog> dialog = mapper.findChild<QDialog*>("namesListReview");
            QVERIFY(dialog);
            auto* apply = dialog->findChild<QPushButton*>("namesListApply");
            auto* table = dialog->findChild<QTableView*>("namesListRows");
            QVERIFY(apply && table);
            QTRY_COMPARE(table->model()->rowCount(), 6);
            QCOMPARE(apply->isEnabled(), attempt != 0);
            const auto replacement = row_for(*table, 1, 5);
            const auto unselected = row_for(*table, 2, 5);
            QVERIFY(replacement.isValid() && unselected.isValid());
            QCOMPARE(row_for(*table, 1, 3).data().toString(), attempt == 0 ? QString("_External") : QString("CurrentCounter"));
            QCOMPARE(row_for(*table, 1, 4).data().toString(), QString("NewCounter"));
            QCOMPARE(row_for(*table, 1, 1).data().toString(), address_text(0x402000));
            QCOMPARE(replacement.data(Qt::CheckStateRole).toInt(), int(Qt::Unchecked));
            QCOMPARE(unselected.data(Qt::CheckStateRole).toInt(), int(Qt::Unchecked));
            QVERIFY(!row_for(*table, 4, 5).flags().testFlag(Qt::ItemIsUserCheckable));
            QVERIFY(!row_for(*table, 5, 5).flags().testFlag(Qt::ItemIsUserCheckable));
            QVERIFY(row_for(*table, 5, 6).data().toString().contains("already uses"));
            QVERIFY(!row_for(*table, 6, 5).flags().testFlag(Qt::ItemIsUserCheckable));
            QVERIFY(row_for(*table, 6, 6).data().toString().contains("cannot be stored"));
            click_replace(*table, replacement);
            QCOMPARE(replacement.data(Qt::CheckStateRole).toInt(), int(Qt::Checked));
            QVERIFY(apply->isEnabled());
            QCOMPARE(row_for(*table, 1, 6).data().toString(), QString("Replace existing name"));
            if (attempt == 0) {
                SymbolEdit rename;
                rename.symbol_id = "external";
                rename.name = "CurrentCounter";
                rename.rva = Rva{0x2000};
                rename.kind = SymbolKind::Data;
                const auto before = session.info().generation;
                session.update_symbol(rename);
                QTRY_VERIFY(!session.busy() && session.info().generation > before);
                QVERIFY(!apply->isEnabled());
                QCOMPARE(session.info().symbol_count, 2u);
                dialog->reject();
                QVERIFY(write(plain));
            } else if (attempt == 1) {
                const auto before = session.info().generation;
                auto changed = plain;
                changed.replace("NewCounter", "DifferentProposal");
                QVERIFY(write(changed));
                apply->click();
                QTRY_COMPARE(errors.count(), 1);
                QVERIFY(errors.at(0).at(0).toString().contains("inputs changed"));
                QCOMPARE(session.info().generation, before);
                QCOMPARE(session.info().symbol_count, 2u);
                QVERIFY(write(plain));
            } else {
                const auto before = session.info().generation;
                apply->click();
                QTRY_VERIFY(!session.busy() && session.info().generation > before);
                QCOMPARE(session.info().symbol_count, 3u);
                QCOMPARE(session.info().undo_label, QString("Import names list"));
            }
            QTRY_VERIFY(!dialog);
        }
        session.undo();
        QTRY_VERIFY(!session.busy() && session.info().symbol_count == 2);
        session.inspect_symbol(Rva{0x2000}, "external");
        QTRY_VERIFY(session.symbol_view().symbol && session.symbol_view().symbol->name == "CurrentCounter");
        session.redo();
        QTRY_VERIFY(!session.busy() && session.info().symbol_count == 3);
        session.save("Import selected names");
        QTRY_VERIFY(!session.busy() && !session.info().dirty);
        mapper_owner.reset();
        try {
            const auto saved = load_project_read_view(f.root);
            const auto names = saved.symbols();
            const auto selected = std::ranges::find(names, "external", &ProjectSymbol::id);
            const auto unselected = std::ranges::find(names, "entry", &ProjectSymbol::id);
            QVERIFY(selected != names.end() && selected->name == "NewCounter" && selected->rva == Rva{0x2000});
            QVERIFY(unselected != names.end() && unselected->name == "Entry" && unselected->contribution_id == "code");
            QVERIFY(std::ranges::find(names, "AddedData", &ProjectSymbol::name) != names.end());
            QVERIFY(!saved.references().empty());
            QCOMPARE(saved.references().front().target_id, std::string("external"));
        } catch (const std::exception& error) {
            QFAIL(error.what());
        }
        QCOMPARE(workspace_reads.load(), 0u);
    }
    void pair_picker_search_is_explicit()
    {
        ws::Fixture f;
        f.write("PickerEntry");
        f.refresh();
        f.open("PickerEntry");
        QTRY_VERIFY(testing::compare::WorkerProbe::idle(*f.window->symbol_page()));
        auto *pair = f.window->findChild<QAction *>("diffPairDefinition");
        QVERIFY(pair);
        QTRY_VERIFY(pair->isEnabled());
        bool has_search = false;
        bool searched = false, inactive_blocked = false, completed = false, cancelled = false;
        QTimer close_picker;
        connect(&close_picker, &QTimer::timeout, this, [&] {
            if (auto *dialog = f.window->findChild<QDialog *>("diffPairDialog"); dialog && dialog->isVisible())
            {
                auto *search = dialog->findChild<QPushButton *>("pairSearchSimilar");
                has_search = search;
                if (!search)
                {
                    dialog->reject();
                    return;
                }
                auto *status = dialog->findChild<QLabel *>("pairSearchStatus");
                if (!searched)
                {
                    if (!search->isEnabled())
                        return;
                    ws::active(Qt::ApplicationInactive);
                    inactive_blocked = !search->isEnabled() && status->isHidden();
                    ws::active();
                    search->click();
                    searched = true;
                    ws::active(Qt::ApplicationInactive);
                    return;
                }
                if (status->text().startsWith("Finding"))
                    return;
                completed = true;
                ws::active();
                capture_batch_widget(*dialog, "pair-picker");
                search->click();
                auto *cancel = dialog->findChild<QPushButton *>("pairCancelSearch");
                if (cancel && cancel->isVisible())
                {
                    cancel->click();
                    cancelled = status->text() == "Search cancelled.";
                }
                dialog->reject();
            }
        });
        QTimer safety;
        safety.setSingleShot(true);
        connect(&safety, &QTimer::timeout, this, [&] {
            if (auto *dialog = f.window->findChild<QDialog *>("diffPairDialog"))
                dialog->reject();
        });
        close_picker.start(10);
        safety.start(10000);
        // Pair with… lists the object's symbols in place; the dialog searches the whole original.
        pair->trigger();
        QVERIFY(f.window->pair_list()->isVisible());
        f.window->pair_list()->findChild<QPushButton *>("pairCandidateSearchOriginal")->click();
        ws::active();
        QVERIFY(has_search);
        QVERIFY(searched);
        QVERIFY(inactive_blocked);
        QVERIFY(completed);
        QVERIFY(cancelled);
    }
    void pair_picker_reaches_low_scores_and_addresses_of_other_kinds()
    {
        ws::Fixture f;
        auto &session = f.context->session();
        PairPickerDialog picker(session, "UnknownFunction", SymbolKind::Function, {}, f.window.get());
        std::vector<PairPickerDialog::Candidate> candidates;
        for (std::uint32_t n = 0; n < 32; ++n)
            candidates.push_back({{}, {}, {}, Rva{0x1000 + n}, 20.0 - n / 2.0});
        picker.show_candidates(std::move(candidates));
        picker.show();
        auto *list = picker.findChild<QListWidget *>("diffPairList");
        auto *more = picker.findChild<QPushButton *>("pairShowMore");
        QVERIFY(more);
        QCOMPARE(list->count(), 16);
        more->click();
        QCOMPARE(list->count(), 32);
        QVERIFY(list->item(16)->text().contains("12.00% similar"));
        auto *address = picker.findChild<QLineEdit *>("pairOriginalAddress");
        auto *choose = picker.findChild<QPushButton *>("pairChooseAddress");
        QVERIFY(address && choose);
        address->setText(va_text(0x1018, session.info().image_base));
        choose->click();
        QTRY_VERIFY(picker.candidate() && picker.candidate()->address == Rva{0x1018});
        address->setText(va_text(0x2000, session.info().image_base));
        choose->click();
        QTRY_VERIFY(picker.candidate() && picker.candidate()->address == Rva{0x2000});
        QVERIFY(picker.findChild<QPushButton *>("pairWithOriginal")->isEnabled());
        QVERIFY(!picker.findChild<QPushButton *>("pairNameAddress")->isEnabled());
    }
    void pair_picker_measures_and_pages_a_50000_function_original()
    {
        try
        {
            QTemporaryDir temp;
            QVERIFY(temp.isValid());
            QVERIFY(QDir(temp.path()).mkdir("rebuilt"));
            testing::DiffFixture fixture(native_path(temp.path()) / "rebuilt");
            testing::SyntheticPe original;
            original.imports = false;
            original.declare_table = false;
            auto bytes = original.build();
            constexpr std::uint32_t count = 50000, stride = 8, raw = 0x200, start = 0x1000;
            constexpr std::uint32_t raw_size = (count * stride + 0x1ff) & ~0x1ffu;
            bytes.resize(raw + raw_size, std::byte{0xcc});
            testing::put16(bytes, testing::SyntheticPe::pe + 6, 1);
            testing::put32(bytes, testing::SyntheticPe::optional + 56, (start + raw_size + 0xfff) & ~0xfffu);
            testing::put_section(bytes, 0, ".text", start, count * stride, raw, raw_size, 0x60000020);
            for (std::uint32_t n = 0; n < count; ++n)
                testing::put_text(bytes, raw + stride * n, n < 16 ? std::string_view("\xb8\x01\0\0\0\xc3\xcc\xcc", stride)
                                                                : std::string_view("\x40\x41\x42\x43\x44\xc3\xcc\xcc", stride));
            const auto image = std::make_shared<PeImage>(parse_pe(bytes));
            const auto image_path = native_path(temp.filePath("original.exe"));
            { std::ofstream file(image_path, std::ios::binary); file.write(reinterpret_cast<const char *>(bytes.data()), bytes.size()); }
            const auto root = native_path(temp.filePath("project"));
            save_project_new(create_project(*image, "Synthetic picker", "original.exe"), root);
            Session session;
            session.open(ws::path(root), ws::path(image_path));
            QTRY_VERIFY(session.info().loaded && !session.busy());
            const auto object = std::make_shared<const diff::Object>(diff::load_coff(fixture.object_path));
            const auto definitions = object->symbols();
            const auto definition = std::ranges::find(definitions, "Entry", &diff::Symbol::name);
            QVERIFY(definition != definitions.end());
            PairPickerDialog picker(session, "Entry", SymbolKind::Function, PairPickerDialog::Search{
                image, load_project_read_view(root), object, static_cast<std::size_t>(definition - definitions.begin()), [] { return true; }}, nullptr);
            picker.show();
            QApplication::setActiveWindow(&picker);
            auto *find = picker.findChild<QPushButton *>("pairSearchSimilar");
            auto *more = picker.findChild<QPushButton *>("pairShowMore");
            auto *progress = picker.findChild<QProgressBar *>("pairSearchProgress");
            const auto *status = picker.findChild<QLabel *>("pairSearchStatus");
            auto *list = picker.findChild<QListWidget *>("diffPairList");
            QVERIFY(find && more && progress && status && list);
            QTRY_VERIFY(find->isEnabled());
            QElapsedTimer clock;
            clock.start();
            find->click();
            QVERIFY(progress->isVisible());
            QTRY_COMPARE(status->text(), QString("Compared 16 of 50000 functions for similar code."));
            const auto first = clock.nsecsElapsed() / 1e6;
            QCOMPARE(list->count(), 16);
            clock.restart();
            more->click();
            QTRY_COMPARE(status->text(), QString("Compared 32 of 50000 functions for similar code."));
            QCOMPARE(list->count(), 32);
            QVERIFY(list->item(31)->text().contains("0.00% similar"));
            auto *address = picker.findChild<QLineEdit *>("pairOriginalAddress");
            address->setText(QString::number(0x400000 + start + stride * (count - 1), 16));
            picker.findChild<QPushButton *>("pairChooseAddress")->click();
            QTRY_VERIFY(picker.candidate() && picker.candidate()->address == Rva{start + stride * (count - 1)});
            qInfo("Similarity search for 50000 functions: first page %.2f ms, next page %.2f ms", first, clock.nsecsElapsed() / 1e6);
        }
        catch (const std::exception &error)
        {
            QFAIL(error.what());
        }
    }
    void pair_picker_applies_a_valid_choice_after_a_new_frame()
    {
        ws::Fixture f;
        f.write("NewEntry");
        f.refresh();
        const auto before = f.window->frame();
        const auto row = f.facts("NewEntry");
        QVERIFY(!row.isEmpty());
        bool requested = false, reported_busy = false, chose = false;
        QTimer open_picker;
        connect(&open_picker, &QTimer::timeout, this, [&] {
            auto *picker = f.window->findChild<QDialog *>("diffPairDialog");
            if (!picker || !picker->isVisible())
                return;
            auto *address = picker->findChild<QLineEdit *>("pairOriginalAddress");
            auto *choose = picker->findChild<QPushButton *>("pairChooseAddress");
            auto *pair = picker->findChild<QPushButton *>("pairWithOriginal");
            if (!address || !choose || !pair)
            {
                picker->reject();
                return;
            }
            if (!requested && address->text().isEmpty())
            {
                address->setText(va_text(0x1000, f.context->session().info().image_base));
                choose->click();
            }
            if (!pair->isEnabled())
                return;
            if (!requested)
            {
                requested = true;
                f.context->session().rename_module("unit", "Updated module");
                pair->click();
                reported_busy = picker->isVisible() &&
                    picker->findChild<QLabel *>("pairSearchStatus")->text().contains("updating");
                return;
            }
            const auto current = f.window->frame();
            if (current && current != before && current->capture.generation == f.context->session().info().generation &&
                !f.context->session().busy() && testing::compare::WorkerProbe::idle(*f.window->project_page()))
            {
                pair->click();
                chose = !picker->isVisible();
                open_picker.stop();
                if (!chose)
                    picker->reject();
            }
        });
        QTimer safety;
        safety.setSingleShot(true);
        connect(&safety, &QTimer::timeout, this, [&] {
            if (auto *picker = f.window->findChild<QDialog *>("diffPairDialog"))
                picker->reject();
        });
        safety.start(15000);
        open_picker.start(10);
        f.window->project_page()->pick_pair(row);
        QVERIFY(reported_busy);
        QVERIFY(chose);
        QTRY_VERIFY(!f.context->session().busy());
        const auto &pairs = f.context->session().info().diff_configuration.pairs();
        QVERIFY(std::ranges::any_of(pairs, [](const auto &pair) { return pair.base_symbol == "NewEntry"; }));
    }
    void picker_pair_after_function_rename_is_reported_and_the_picker_shows_the_new_name()
    {
        ws::Fixture f(false, false, true);
        f.write("PickerEntry");
        f.refresh();
        auto *page = static_cast<ObjectPage *>(f.window->findChild<QWidget *>("workspaceObjectPage"));
        auto *project = f.window->project_page();
        bool clicked = false;
        QTimer select;
        connect(&select, &QTimer::timeout, this, [&] {
            auto *dialog = f.window->findChild<QDialog *>("diffPairDialog");
            if (!dialog || !dialog->isVisible())
                return;
            auto *filter = dialog->findChild<QLineEdit *>("diffPairFilter");
            filter->setText("Entry");
            auto *rows = dialog->findChild<QListWidget *>("diffPairList");
            for (int n = 0; n < rows->count(); ++n)
                if (rows->item(n)->text().startsWith("Entry "))
                {
                    rows->setCurrentRow(n);
                    const auto button = dialog->findChild<QPushButton *>("pairWithOriginal");
                    clicked = button && button->isEnabled();
                    if (clicked)
                        button->click();
                    return;
                }
        });
        QTimer safety;
        safety.setSingleShot(true);
        connect(&safety, &QTimer::timeout, this, [&] {
            if (auto *dialog = f.window->findChild<QDialog *>("diffPairDialog"))
                dialog->reject();
        });
        safety.start(10000);
        select.start(10);
        page->review("diffPairSearch", f.facts("PickerEntry"));
        select.stop();
        QVERIFY(clicked);
        f.ready();
        QCOMPARE(f.facts("PickerEntry")["symbol_id"].toString(), QString("entry"));
        QVERIFY(f.context->session().info().can_undo);
        f.write("RenamedEntry");
        f.refresh();
        QVERIFY(!f.window->frame()->document["unused_object_decisions"].toArray().isEmpty());
        const auto warning = f.window->findChild<QLabel *>("workspaceDecisionWarnings")->text();
        QVERIFY(warning.contains("PickerEntry"));
        QString shown_name;
        QTimer::singleShot(0, project, [&] {
            if (auto *dialog = f.window->findChild<QDialog *>("diffPairDialog"))
            {
                shown_name = dialog->findChild<QLabel *>("pairRebuiltName")->text();
                dialog->reject();
            }
        });
        project->pick_pair(f.facts("RenamedEntry"));
        QVERIFY(shown_name.contains("RenamedEntry"));
    }
    void second_no_pair_row_can_be_paired_after_the_first()
    {
        ws::Fixture f(false, false, true);
        f.write("PickerEntry", "SecondData");
        f.refresh();
        const auto restore_refresh = qScopeGuard([] { QSettings().remove("diff/refreshAfterMappingEdits"); });
        auto *page = static_cast<ObjectPage *>(f.window->findChild<QWidget *>("workspaceObjectPage"));
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        auto *action = f.window->findChild<QAction *>("workspaceNoPairPair");
        f.window->set_size(DiffWorkspace::Project);
        f.window->findChild<QTabBar *>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::NoPairTab);
        auto *rows = f.window->findChild<QTableView *>("workspaceProjectTable2");
        QVERIFY(page && notice && action && rows);
        const auto select = [&](const QString &name) -> QPushButton * {
            for (int row = 0; row < rows->model()->rowCount(); ++row)
                if (rows->model()->index(row, 0).data(Qt::UserRole).toJsonObject()["name"] == name)
                {
                    rows->setCurrentIndex(rows->model()->index(row, 0));
                    return qobject_cast<QPushButton *>(rows->indexWidget(rows->model()->index(row, 6)));
                }
            return nullptr;
        };
        // Clicks Pair with… and chooses the original whose row starts with `original`.
        const auto pair = [&](QPushButton *button, const QString &original) {
            bool chose = false;
            QTimer choose;
            connect(&choose, &QTimer::timeout, this, [&] {
                auto *dialog = f.window->findChild<QDialog *>("diffPairDialog");
                if (!dialog || !dialog->isVisible())
                    return;
                dialog->findChild<QLineEdit *>("diffPairFilter")->setText(original);
                auto *list = dialog->findChild<QListWidget *>("diffPairList");
                for (int n = 0; n < list->count(); ++n)
                    if (list->item(n)->text().startsWith(original + " "))
                    {
                        list->setCurrentRow(n);
                        const auto confirm = dialog->findChild<QPushButton *>("pairWithOriginal");
                        chose = confirm && confirm->isEnabled();
                        if (chose)
                            confirm->click();
                        else
                            dialog->reject();
                        return;
                    }
            });
            QTimer safety;
            safety.setSingleShot(true);
            connect(&safety, &QTimer::timeout, this, [&] {
                if (auto *dialog = f.window->findChild<QDialog *>("diffPairDialog"))
                    dialog->reject();
            });
            safety.start(10000);
            choose.start(10);
            button->click();
            return chose;
        };
        auto *first = select("PickerEntry");
        QVERIFY(first && first->isEnabled() && first->toolTip().isEmpty());
        QVERIFY(pair(first, "Entry"));
        // The pair is being saved and the comparison shown is now older than the mapping.
        auto *second = select("SecondData");
        QVERIFY(second);
        QVERIFY(!second->isEnabled());
        QVERIFY(!second->toolTip().isEmpty());
        const QString refused = second->toolTip();
        QVERIFY(!action->isEnabled());
        QCOMPARE(action->toolTip(), second->toolTip());
        // A click that comes through anyway says why instead of doing nothing.
        page->review("diffPairDefinition", rows->currentIndex().data(Qt::UserRole).toJsonObject());
        QVERIFY(notice->isVisible());
        QCOMPARE(notice->text(), second->toolTip());
        f.ready();
        QCOMPARE(f.facts("PickerEntry")["symbol_id"].toString(), QString("entry"));
        // The refresh kept the selected row, and its actions work again.
        QTRY_COMPARE(rows->currentIndex().data(Qt::UserRole).toJsonObject()["name"].toString(), QString("SecondData"));
        second = qobject_cast<QPushButton *>(rows->indexWidget(rows->currentIndex().siblingAtColumn(6)));
        QVERIFY(second && second->isEnabled() && second->toolTip().isEmpty());
        // An action without its own tooltip shows its text, so check that the reason is gone.
        QVERIFY(action->isEnabled() && action->toolTip() != refused);
        QVERIFY(!notice->isVisible());
        // With Refresh after mapping edits off, the reason says to refresh by hand.
        f.window->project_page()->findChild<QCheckBox *>("imageDiffAutomatic")->setChecked(false);
        QVERIFY(pair(second, "_External"));
        QTRY_VERIFY(!f.context->session().busy());
        QVERIFY(f.window->frame()->capture.generation != f.context->session().info().generation);
        second = qobject_cast<QPushButton *>(rows->indexWidget(rows->currentIndex().siblingAtColumn(6)));
        QVERIFY(second && !second->isEnabled());
        QVERIFY2(second->toolTip().contains("F5"), qPrintable(second->toolTip()));
        f.refresh();
        QCOMPARE(f.facts("SecondData")["symbol_id"].toString(), QString("external"));
    }
    void a_very_long_symbol_name_does_not_widen_the_name_column()
    {
        const std::string long_name(400, 'a');
        const auto name = QString::fromStdString(long_name);
        ws::Fixture f;
        f.write(long_name.c_str(), "ShortData");
        f.refresh();
        f.open(name);
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        QVERIFY(rows);
        const auto limit = [](const QAbstractItemView &view) {
            return view.fontMetrics().averageCharWidth() * ui::name_column_max_characters + 2 * ui::spacing_group;
        };
        QCOMPARE(rows->columnWidth(1), limit(*rows));
        QModelIndex cell;
        for (int group = 0; group < rows->model()->rowCount() && !cell.isValid(); ++group)
        {
            const auto heading = rows->model()->index(group, 0);
            for (int row = 0; row < rows->model()->rowCount(heading); ++row)
                if (rows->model()->index(row, 1, heading).data().toString() == name)
                    cell = rows->model()->index(row, 1, heading);
        }
        QVERIFY(cell.isValid());
        QCOMPARE(cell.data(Qt::ToolTipRole).toString(), name);
        // The user can still drag the column wider.
        QCOMPARE(rows->header()->sectionResizeMode(1), QHeaderView::Interactive);
        rows->header()->resizeSection(1, limit(*rows) + 100);
        QCOMPARE(rows->columnWidth(1), limit(*rows) + 100);
        f.window->set_size(DiffWorkspace::Project);
        f.window->findChild<QTabBar *>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::NoPairTab);
        auto *no_pair = f.window->findChild<QTableView *>("workspaceProjectTable2");
        QVERIFY(no_pair);
        int found = -1;
        for (int row = 0; row < no_pair->model()->rowCount(); ++row)
            if (no_pair->model()->index(row, 0).data(Qt::UserRole).toJsonObject()["name"] == name)
                found = row;
        QVERIFY(found >= 0);
        no_pair->setCurrentIndex(no_pair->model()->index(found, 0));
        QCOMPARE(no_pair->columnWidth(1), limit(*no_pair));
        QCOMPARE(no_pair->model()->index(found, 1).data(Qt::ToolTipRole).toString(), name);
    }
    void own_mark_can_be_removed_from_the_object_row()
    {
        ws::Fixture f;
        f.write("Entry", "NewData");
        f.refresh();
        const auto row = f.facts("NewData");
        QVERIFY(!row.isEmpty());
        f.open("NewData");
        f.window->set_size(DiffWorkspace::Object);
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        const auto button = rows->model()->index(0, 7, rows->model()->index(2, 0));
        QVERIFY(button.isValid());
        rows->setCurrentIndex(button);
        rows->scrollTo(button);
        QTest::mouseClick(rows->viewport(), Qt::LeftButton, Qt::NoModifier, rows->visualRect(button).center());
        f.ready();
        QVERIFY(f.facts("NewData")["own"].toBool());
        rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(3, 0)));
        auto *own = f.window->findChild<QAction *>("workspaceObjectOwn");
        QVERIFY(own->isEnabled() && own->isChecked());
        own->trigger();
        f.ready();
        QVERIFY(!f.facts("NewData")["own"].toBool());
        auto &session = f.context->session();
        session.undo();
        f.ready();
        QVERIFY(f.facts("NewData")["own"].toBool());
        session.save("Review data");
        QTRY_VERIFY(!session.busy() && !session.info().dirty);
        session.reload();
        f.ready();
        QVERIFY(f.facts("NewData")["own"].toBool());
    }
    void unused_mark_is_reported_after_data_rename_and_counts_follow()
    {
        ws::Fixture f(false, false, true);
        f.write("Entry", "OldData");
        f.refresh();
        auto *legend = f.window->findChild<QLabel *>("summaryFunctionsLegend");
        QTRY_VERIFY(legend->text().contains("No pair 1"));
        auto *tabs = f.window->findChild<QTabBar *>("workspaceProjectTabs");
        tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
        auto *rows = f.window->findChild<QTableView *>("imageDiffSymbols");
        for (int n = 0; n < rows->model()->rowCount(); ++n)
            if (rows->model()->index(n, 0).data().toString() == "OldData")
                rows->setCurrentIndex(rows->model()->index(n, 0));
        auto *mark = f.window->findChild<QAction *>("imageDiffOwn");
        QVERIFY(mark->isEnabled() && !mark->isChecked());
        mark->trigger();
        f.ready();
        tabs->setCurrentIndex(DiffWorkspace::SummaryTab);
        QTRY_VERIFY(legend->text().contains("No pair 0"));
        f.write("Entry", "NewData");
        f.refresh();
        QVERIFY(!f.facts("NewData")["own"].toBool());
        QTRY_VERIFY(legend->text().contains("No pair 1"));
        QVERIFY(f.window->findChild<QLabel *>("workspaceDecisionWarnings")->text().contains("OldData"));
    }
    void folders_filter_sort_and_fixed_rows()
    {
        auto frame = std::make_shared<ImageDiffFrame>();
        frame->document = QJsonObject{
            {"inputs", QJsonArray{QJsonObject{{"path", "alpha/same.obj"},
                                              {"exact", true},
                                              {"figures", QJsonObject{{"measured", QJsonObject{{"match_percent", 100.0},
                                                                                               {"functions", 1},
                                                                                               {"confirmed", 1}}}}}},
                                  QJsonObject{{"path", "beta/same.obj"},
                                              {"figures", QJsonObject{{"measured", QJsonObject{{"match_percent", 50.0},
                                                                                               {"functions", 1},
                                                                                               {"confirmed", 0}}}}}}}}};
        const QJsonObject zero_score{{"match_percent", 0.0}, {"functions", 1}, {"functions_exact", 0}};
        frame->document["summary"] = QJsonObject{
            {"figures_scope", "project"},
            {"libraries", QJsonObject{{"measured", zero_score}, {"has_compared_code", true}}},
            {"made_by_the_linker", QJsonObject{{"measured", zero_score}, {"has_compared_code", false}}}};
        ObjectTreeModel model;
        model.set_frame(frame);
        ObjectTreeFilter filter;
        filter.setSourceModel(&model);
        QCOMPARE(model.rowCount(), 5);
        QCOMPARE(model.index(1, 0).data().toString(), QString("Libraries"));
        QCOMPARE(model.index(1, 1).data().toString(), QString("0.00%"));
        QCOMPARE(model.index(2, 0).data().toString(), QString("Made by the linker"));
        QCOMPARE(model.index(2, 1).data().toString(), QString("not built"));
        QVERIFY(model.find("alpha/same.obj").isValid());
        QVERIFY(model.find("beta/same.obj").isValid());
        QVERIFY(model.find("alpha/same.obj").data(Qt::ToolTipRole) !=
                model.find("beta/same.obj").data(Qt::ToolTipRole));
        filter.set_query("beta/same");
        QVERIFY(!filter.mapFromSource(model.find("alpha/same.obj")).isValid());
        QVERIFY(filter.mapFromSource(model.find("beta/same.obj")).isValid());
        filter.set_query({});
        filter.hide_exact(true);
        QVERIFY(!filter.mapFromSource(model.find("alpha/same.obj")).isValid());
        filter.set_order(2);
        QVERIFY(filter.mapFromSource(model.find("beta/same.obj")).isValid());
    }
    void row_opens_symbol_with_equal_score_and_breadcrumb()
    {
        QTemporaryDir dir;
        testing::DiffFixture f(native_path(dir.path()));
        auto context = std::make_shared<ProjectContext>();
        context->session().open(text(f.root.generic_string()), text(f.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(context->session().info().loaded && !context->session().busy(), 15000);
        DiffWorkspace workspace(context, {});
        workspace.show();
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        workspace.project_page()->open_input(text(f.object_path.generic_string()), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(context->project_scores()->frame(), 15000);
        auto *rows = workspace.findChild<QTableView *>("imageDiffSymbols");
        QVERIFY(rows);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        workspace.findChild<QAction *>("imageDiffOpenInDiff")->trigger();
        QCOMPARE(workspace.size(), DiffWorkspace::Symbol);
        QTRY_COMPARE_WITH_TIMEOUT(workspace.findChild<QLabel *>("diffScore")->text(), QString("100.00%"), 15000);
        QCOMPARE(context->project_scores()->frame()->symbols[0].toObject()["strict_percent"].toDouble(), 100.0);
        QVERIFY(workspace.findChild<QLabel *>("workspaceBreadcrumb")->text().contains("1 of 1"));
        QVERIFY(workspace.findChild<QLabel *>("workspaceBreadcrumb")->text().contains("Entry"));
    }
    void object_size_has_headings_and_core_score()
    {
        QTemporaryDir dir;
        testing::DiffFixture f(native_path(dir.path()));
        auto context = std::make_shared<ProjectContext>();
        context->session().open(text(f.root.generic_string()), text(f.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(context->session().info().loaded && !context->session().busy(), 15000);
        DiffWorkspace workspace(context, {});
        workspace.show();
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        workspace.project_page()->open_input(text(f.object_path.generic_string()), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(context->project_scores()->frame(), 15000);
        auto row = context->project_scores()->row(context->project_scores()->frame()->symbols[0].toObject());
        workspace.open_row(row);
        workspace.findChild<QToolButton *>("workspaceSize1")->click();
        QCOMPARE(workspace.size(), DiffWorkspace::Object);
        auto *list = workspace.findChild<QTreeView *>("workspaceObjectRows");
        QVERIFY(list);
        QCOMPARE(list->model()->rowCount(), 3);
        QCOMPARE(list->model()->index(0, 0).data().toString(), QString("Code, 1 function"));
        QCOMPARE(list->model()->rowCount(list->model()->index(0, 0)), 1);
        QCOMPARE(workspace.findChild<QLabel *>("workspaceObjectScore")->text(), QString("Code fuzzy 100.00%"));
        for (const auto *action :
             {"workspaceObjectPair", "workspaceObjectReplicated", "workspaceObjectOwnership",
              "workspaceObjectPartialOwnership", "workspaceObjectShowMapper", "workspaceObjectCopyId"})
            QVERIFY2(workspace.findChild<QAction *>(action), action);
        list->setCurrentIndex(list->model()->index(0, 0, list->model()->index(0, 0)));
        workspace.findChild<QAction *>("workspaceObjectCopyId")->trigger();
        QVERIFY(QApplication::clipboard()->text().contains("entry"));
        // Pair with… shows the pair list in place of the Symbol page.
        workspace.findChild<QAction *>("workspaceObjectPair")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(workspace.pair_list()->isVisible(), 15000);
        QCOMPARE(workspace.size(), DiffWorkspace::Symbol);
    }
    void project_tabs_agree_with_cli_literals()
    {
        QTemporaryDir dir;
        testing::DiffFixture f(native_path(dir.path()));
        auto context = std::make_shared<ProjectContext>();
        context->session().open(text(f.root.generic_string()), text(f.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(context->session().info().loaded && !context->session().busy(), 15000);
        DiffWorkspace workspace(context, {});
        workspace.show();
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        workspace.project_page()->open_input(text(f.object_path.generic_string()), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(context->project_scores()->frame(), 15000);
        auto *tabs = workspace.findChild<QTabBar *>("workspaceProjectTabs");
        QVERIFY(tabs);
        QCOMPARE(tabs->count(), 6);
        QCOMPARE(tabs->tabText(DiffWorkspace::ObjectsTab), QString("Objects (1)"));
        QCOMPARE(tabs->tabText(DiffWorkspace::MissingTab), QString("Not in any object (\u2013)"));
        QCOMPARE(tabs->tabText(DiffWorkspace::NoPairTab), QString("No pair (0)"));
        QCOMPARE(tabs->tabText(DiffWorkspace::AllSymbolsTab), QString("All symbols (1)"));
        QCOMPARE(tabs->tabText(DiffWorkspace::CoverageTab), QString("Coverage (4)"));
        QProcess cli;
        cli.start(QDir(QCoreApplication::applicationDirPath()).filePath("diffzilla.exe"),
                  {"diff", text(f.root.generic_string()), "--image", text(f.image_path.generic_string()), "--mode",
                   "image", "--rebuilt-object", text(f.object_path.generic_string()), "--input-unit", "unit",
                   "--format", "json"});
        QVERIFY(cli.waitForFinished(15000));
        QVERIFY(cli.exitCode() == 0 || cli.exitCode() == 3);
        const auto report = QJsonDocument::fromJson(cli.readAllStandardOutput()).object();
        QVERIFY(!report.isEmpty());
        const auto measured = report["summary"].toObject()["measured"].toObject();
        QCOMPARE(measured["functions"].toInteger(), 1);
        QCOMPARE(measured["functions_exact"].toInteger(), 1);
        QCOMPARE(measured["code_bytes"].toInteger(), 6);
        QCOMPARE(measured["exact_code_bytes"].toInteger(), 6);
        QCOMPARE(measured["match_percent"].toDouble(), 100.0);
        QCOMPARE(context->project_scores()->frame()->document["summary"].toObject()["measured"].toObject(), measured);
        auto *tree = static_cast<ObjectTreeModel *>(
            static_cast<ObjectTreeFilter *>(workspace.findChild<QTreeView *>("workspaceTree")->model())->sourceModel());
        QVERIFY(tree);
        QCOMPARE(tree->index(0, 1).data().toString(), QString("not compared"));
        QCOMPARE(tree->find("rebuilt.obj").siblingAtColumn(1).data().toString(), QString("100.00%"));
        for (int n = 0; n < 5; ++n)
            tabs->setCurrentIndex(n);
    }
    void rename_object_reload_has_no_ghost_and_reports_old_decisions()
    {
        try
        {
            ws::Fixture f(true);
            f.open();
            const auto next = f.objects / "renamed.obj";
            std::filesystem::rename(f.data.object_path, next);
            f.context->session().reload();
            ws::wait([&] { return !f.context->session().busy(); }, "Reload did not finish");
            f.ready();
            QVERIFY(!f.tree().find("one/item.obj").isValid());
            QVERIFY(f.tree().find("renamed.obj").isValid());
            QCOMPARE(f.window->size(), DiffWorkspace::Project);
            auto *map = f.window->findChild<QWidget *>("workspaceObjectTreemap");
            QVERIFY(map);
            QTRY_VERIFY(map->accessibleDescription().contains("renamed.obj"));
            QCOMPARE(static_cast<ObjectTreemap *>(map)->objects().size(), 1u);
            QCOMPARE(f.window->findChild<QLabel *>("summaryWithoutModule")->text(), QString("1 of 1"));
            QCOMPARE(f.window->findChild<QLabel *>("summaryFunctionsExact")->text(), QString("1 of 1\n0 functions not in any object"));
            QCOMPARE(f.window->findChild<QLabel *>("summaryCodeExact")->text(), QString("100.00%"));
            QCOMPARE(f.window->findChild<QLabel *>("summaryCodeFuzzy")->text(), QString("100.00%"));
            const auto report = f.context->project_scores()->frame()->document;
            const auto unused = report["unused_own"].toArray();
            QCOMPARE(unused.size(), 1);
            QVERIFY(QJsonDocument(unused).toJson().contains("OldOwn"));
            for (const auto &value : report["symbols"].toArray())
                QVERIFY(!value.toObject()["own"].toBool());
            QCOMPARE(report["unused_object_decisions"].toArray().size(), 2);
            QCOMPARE(report["unused_object_decisions"].toArray()[0].toObject()["object"].toString(),
                     QString("object:one/item.obj"));
            QCOMPARE(report["unused_object_decisions"].toArray()[0].toObject()["kind"].toString(), QString("pair"));
            auto *notice = f.window->findChild<QLabel *>("workspaceDecisionWarnings");
            QVERIFY(notice);
            QVERIFY(!notice->isHidden());
            QVERIFY(notice->text().contains("OldOwn"));
            QCOMPARE(report["masking"].toObject()["definitions"].toArray()[0].toObject()["id"].toString(),
                     QString("old-path-mask"));
            QVERIFY(notice->text().contains("Reviewed synthetic mask"));
            QVERIFY(notice->text().contains("Open Options\u2026 and choose Masks\u2026 to review it."));
            QVERIFY(notice->text().contains("Saved pair for one/item.obj: Entry"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void moved_object_with_different_content_has_no_kept_score()
    {
        try
        {
            ws::Fixture f(true);
            f.open();
            const auto old = f.window->frame()->document["inputs"].toArray()[0].toObject()["sha256"].toString();
            const auto moved = f.objects / "moved/item.obj";
            std::filesystem::create_directories(moved.parent_path());
            std::filesystem::rename(f.data.object_path, moved);
            auto bytes = read_binary(moved);
            const auto object = diff::parse_coff(bytes);
            bytes[object.sections().front().raw_offset] = std::byte{0xa3};
            testing::PdbDiffFixture::write(moved, bytes);
            f.context->session().reload();
            ws::wait([&] { return !f.context->session().busy(); }, "Moved project did not reload");
            f.ready();
            QVERIFY(!f.tree().find("one/item.obj").isValid());
            QVERIFY(f.tree().find("moved/item.obj").isValid());
            QCOMPARE(f.window->size(), DiffWorkspace::Project);
            const auto frame = f.window->frame();
            QCOMPARE(frame->document["inputs"].toArray().size(), 1);
            QVERIFY(frame->document["inputs"].toArray()[0].toObject()["sha256"].toString() != old);
            QCOMPARE(frame->symbols.size(), 2);
            for (const auto &value : frame->symbols)
            {
                const auto row = value.toObject();
                QCOMPARE(row["input"].toString(), QString("moved/item.obj"));
                if (row["kind"] == "code")
                {
                    QCOMPARE(row["state"].toString(), QString("differing"));
                    QVERIFY(row["strict_percent"].toDouble() < 100.0);
                }
                else
                {
                    QCOMPARE(row["state"].toString(), QString("matched"));
                    QCOMPARE(row["strict_percent"].toDouble(), 100.0);
                }
            }
            QCOMPARE(frame->document["inputs"]
                         .toArray()[0]
                         .toObject()["figures"]
                         .toObject()["measured"]
                         .toObject()["exact_code_bytes"]
                         .toInteger(),
                     0);
            QCOMPARE(frame->document["unused_object_decisions"].toArray().size(), 2);
            QCOMPARE(frame->document["unused_own"].toArray().size(), 1);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void rename_code_symbols_data()
    {
        QTest::addColumn<bool>("data_symbol");
        QTest::newRow("function") << false;
        QTest::newRow("data") << true;
    }
    void rename_code_symbols()
    {
        QFETCH(bool, data_symbol);
        try
        {
            ws::Fixture f;
            auto& session = f.context->session();
            const char* target = data_symbol ? "external" : "entry";
            const char* rebuilt = data_symbol ? "_External" : "Entry";
            auto config = with_diff_pair(session.info().diff_configuration, "unit", target, rebuilt);
            DiffMask mask;
            mask.id = "renamed-definition-mask";
            mask.image_sha256 = f.data.project.image.sha256;
            mask.unit = "unit";
            mask.symbol = target;
            mask.side = DiffMaskSide::Base;
            mask.size = 1;
            mask.note = "Reviewed synthetic byte";
            config = with_diff_mask(config, mask);
            session.update_diff_configuration(config, session.info().generation);
            f.ready();
            f.open(data_symbol ? "_External" : "Entry");
            f.write(data_symbol ? "Entry" : "ChangedFunction", data_symbol ? "_ChangedData" : "_External");
            auto *locate = f.window->project_page()->findChild<QCheckBox *>("imageDiffLocate");
            QVERIFY(locate);
            locate->setChecked(true);
            f.refresh();
            const auto renamed = f.facts(data_symbol ? "_ChangedData" : "ChangedFunction");
            QVERIFY2(!renamed.isEmpty(),
                     qPrintable(QString::fromUtf8(QJsonDocument(f.window->frame()->symbols.to_array()).toJson()) +
                                "\\nNATIVE:\\n" +
                                QString::fromUtf8(QJsonDocument(f.window->frame()->document).toJson())));
            QCOMPARE(renamed["state"].toString(), QString("unpaired"));
            const auto unused = f.window->frame()->document["unused_object_decisions"].toArray();
            QVERIFY(std::ranges::any_of(unused, [&](const auto& value) {
                const auto decision = value.toObject();
                return decision["kind"] == "pair" && decision["object"] == "unit" && decision["name"] == rebuilt;
            }));
            QVERIFY(std::ranges::any_of(unused, [&](const auto& value) {
                const auto decision = value.toObject();
                return decision["kind"] == "mask" && decision["id"] == QString::fromStdString(mask.id);
            }));
            if (!data_symbol)
                QVERIFY(!renamed["locate"].toArray().isEmpty());
            // The pair broke: the page lists what the original symbol can pair with, the renamed definition first.
            auto *pairs = f.window->pair_list();
            QVERIFY(pairs->isVisible());
            QCOMPARE(pairs->findChild<QLabel *>("pairCandidateHeading")->text(),
                     QString(data_symbol ? "_External is gone from one/item.obj. Choose its definition in your object to "
                                           "pair them. The best match is first."
                                         : "Entry is gone from one/item.obj. Choose its definition in your object to pair "
                                           "them. The best match is first."));
            auto *candidates = pairs->findChild<QListWidget *>("pairCandidateList");
            QTRY_VERIFY(candidates->count() > 0);
            QCOMPARE(candidates->item(0)->toolTip(), QString(data_symbol ? "_ChangedData" : "ChangedFunction"));
            QVERIFY(!f.window->findChild<QTableView *>("diffRows")->isVisible());
            QVERIFY(f.window->findChild<QLabel *>("workspaceBreadcrumb")
                        ->text()
                        .contains(data_symbol ? "_External" : "Entry"));
            f.window->set_size(DiffWorkspace::Object);
            auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
            QStringList names;
            for (int g = 0; g < rows->model()->rowCount(); ++g)
            {
                const auto parent = rows->model()->index(g, 0);
                for (int n = 0; n < rows->model()->rowCount(parent); ++n)
                    names << rows->model()->index(n, 1, parent).data().toString();
            }
            QVERIFY(names.contains(data_symbol ? "_ChangedData" : "ChangedFunction"));
            int missing_originals = 0, stale_definitions = 0;
            for (int g = 0; g < rows->model()->rowCount(); ++g)
            {
                const auto parent = rows->model()->index(g, 0);
                for (int n = 0; n < rows->model()->rowCount(parent); ++n)
                {
                    const auto facts = rows->model()->index(n, 0, parent).data(Qt::UserRole).toJsonObject();
                    if (facts["original_name"].toString(facts["name"].toString()) ==
                        (data_symbol ? "_External" : "Entry"))
                    {
                        if (facts["state"] == "not-built")
                            ++missing_originals;
                        else
                            ++stale_definitions;
                    }
                }
            }
            QCOMPARE(stale_definitions, 0);
            QCOMPARE(missing_originals, 1);
            const auto no_pair = rows->model()->index(2, 0);
            QCOMPARE(no_pair.data().toString(), QString("No pair, 1"));
            QCOMPARE(rows->model()->index(0, 1, no_pair).data().toString(),
                     QString(data_symbol ? "_ChangedData" : "ChangedFunction"));
            if (!data_symbol)
            {
                const auto hint = rows->model()->index(0, 5, no_pair).data().toString();
                QVERIFY(hint.contains("best:"));
                QVERIFY(hint.contains("similar"));
            }
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void missing_objects_folder_waits_without_probing_the_workspace_chrome()
    {
        ws::Fixture f;
        auto* project = f.window->project_page();
        auto* tabs = f.window->findChild<QTabBar*>("workspaceProjectTabs");
        auto* banner = f.window->findChild<QWidget*>("imageDiffBanner");
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        auto* toolbar = f.window->findChild<QPushButton*>("workspaceCompareEverything");
        auto* summary = f.window->findChild<QPushButton*>("workspaceSummaryCompare");
        QVERIFY(tabs && banner && status && toolbar && summary);
        const auto missing = gui::native_path(f.directory.path()) / "missing-objects";
        QSignalSpy activity(project, &ProjectPage::comparisonActivityChanged);
        missing_folder_probes = 0;
        detail::path_probe_observer = count_missing_folder_probes;
        const auto observer = qScopeGuard([] { detail::path_probe_observer = nullptr; });
        project->open_root(ws::path(missing));
        QVERIFY(banner->isVisible());
        const auto labels = banner->findChildren<QLabel*>();
        QVERIFY(std::ranges::any_of(labels, [](const auto* label) { return label->text().contains("does not exist"); }));
        QCOMPARE(toolbar->text(), QString("Compare everything"));
        QCOMPARE(summary->text(), toolbar->text());
        QVERIFY(!status->text().contains("Starting the comparison"));
        QVERIFY(!project->comparison_progress().isVisible());
        const auto checked = missing_folder_probes.load();
        QVERIFY(checked > 0);
        for (int tab : {DiffWorkspace::ObjectsTab, DiffWorkspace::AllSymbolsTab, DiffWorkspace::SummaryTab}) {
            tabs->setCurrentIndex(tab);
            QApplication::processEvents();
        }
        QCOMPARE(missing_folder_probes.load(), checked);
        QVERIFY(std::ranges::none_of(activity, [](const auto& args) { return args.front().toBool(); }));
        QVERIFY(std::filesystem::create_directory(missing));
        project->open_root(ws::path(missing));
        QTRY_VERIFY_WITH_TIMEOUT(project->published_frame() && project->published_frame()->options.rebuilt_root == missing, 15000);
    }
    void closing_workspace_settings_rechecks_a_missing_folder()
    {
        for (const bool from_summary : {true, false}) {
            QTemporaryDir temporary;
            testing::DiffFixture fixture(native_path(temporary.path()));
            fixture.project.diff_configuration = with_diff_setting(fixture.project.diff_configuration,
                {"rebuilt_root"}, std::string("../missing-objects"), DiffSettingsFile::Shared);
            const auto root = native_path(temporary.filePath("configured"));
            save_project_new(fixture.project, root);
            MainWindow mapper;
            mapper.show();
            mapper.open_project(ws::path(root), ws::path(fixture.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
            mapper.findChild<QAction*>("showImageDiffAction")->trigger();
            auto* workspace = mapper.comparison_workspace();
            QVERIFY(workspace);
            ws::active();
            workspace->findChild<QTabBar*>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::SummaryTab);
            auto* project = workspace->project_page();
            auto* banner = workspace->findChild<QWidget*>("imageDiffBanner");
            auto* route = workspace->findChild<QAbstractButton*>("workspaceSettings");
            QVERIFY(route);
            if (from_summary) {
                auto* summary = workspace->findChild<QWidget*>("workspaceSummary");
                QVERIFY(summary);
                const auto buttons = summary->findChildren<QPushButton*>();
                const auto found = std::ranges::find(buttons, route->text(), &QPushButton::text);
                QVERIFY(found != buttons.end());
                route = *found;
            }
            auto* summary_compare = workspace->findChild<QPushButton*>("workspaceSummaryCompare");
            QVERIFY(banner && route && summary_compare);
            QTRY_VERIFY_WITH_TIMEOUT(banner->isVisible() && !project->objects_folder_problem().isEmpty() &&
                route->isVisible() && !summary_compare->isVisible(), 15000);
            QVERIFY(route->isEnabled());
            QCOMPARE(route->text(), QString("Settings\u2026"));

            route->click();
            auto* settings = mapper.findChild<QDialog*>("settingsWindow");
            QVERIFY(settings && settings->isVisible());
            QVERIFY(std::filesystem::create_directory(native_path(temporary.filePath("missing-objects"))));
            settings->reject();
            QTRY_VERIFY_WITH_TIMEOUT(project->objects_folder_problem().isEmpty() && !banner->isVisible() &&
                summary_compare->isVisible(), 15000);
            QVERIFY(!project->comparison_queued_or_running());
        }
    }
    void outside_writer_compares_once_its_object_is_complete()
    {
#ifdef _WIN32
        ws::Fixture f;
        f.ready();
        const auto before = f.window->frame();
        const auto bytes = read_binary(f.data.object_path);
        const auto original = f.facts("Entry");
        QVERIFY(!original.isEmpty());

        workspace_reads = 0;
        detail::set_output_read_observer(count_workspace_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        auto writer = CreateFileW(f.data.object_path.c_str(), GENERIC_WRITE, 0, nullptr,
                                  TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        QVERIFY(writer != INVALID_HANDLE_VALUE);
        const auto release = qScopeGuard([&] {
            if (writer != INVALID_HANDLE_VALUE)
                CloseHandle(writer);
        });
        DWORD written = 0;
        QVERIFY(WriteFile(writer, bytes.data(), 8, &written, nullptr));
        QCOMPARE(written, DWORD{8});
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        QVERIFY(status);
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::remembers_writer(*f.context, f.data.object_path), 5000);
        QVERIFY(status->text().contains("still open for writing by another program"));
        QVERIFY(status->text().startsWith("Scores out of date."));
        QCOMPARE(f.facts("Entry"), original);
        QCOMPARE(workspace_reads.load(), 0u);

        QVERIFY(CloseHandle(writer));
        writer = INVALID_HANDLE_VALUE;
        QTest::qWait(1000);
        QVERIFY(testing::compare::WorkerProbe::remembers_writer(*f.context, f.data.object_path));
        QVERIFY2(status->text().startsWith("Scores out of date.") && !status->text().startsWith("Ready"),
                 qPrintable(status->text()));
        QVERIFY(f.window->frame()->native_report);
        QCOMPARE(f.window->frame()->native_report->unreadable, std::size_t{0});
        QCOMPARE(f.facts("Entry"), original);
        QCOMPARE(workspace_reads.load(), 0u);

        f.write("ChangedFunction");
        QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() != before && !f.facts("ChangedFunction").isEmpty(), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QCOMPARE(workspace_reads.load(), 1u);
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    void symbol_reports_a_missing_objects_folder_and_blocks_selected_refresh()
    {
        ws::Fixture f(false, false, true);
        f.open();
        auto* project = f.window->project_page();
        auto* banner = f.window->findChild<QWidget*>("imageDiffBanner");
        auto* settings = f.window->findChild<QPushButton*>("imageDiffBannerSettings");
        auto* compare = f.window->findChild<QAction*>("workspaceCompareObject");
        QVERIFY(banner && settings && compare);
        QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*f.window->findChild<SymbolPage*>()), 15000);
        const auto frame = project->published_frame();
        project->open_root(ws::path(f.objects.parent_path() / "missing-objects"));
        QTRY_VERIFY_WITH_TIMEOUT(banner->isVisible() && settings->isVisible(), 5000);
        const auto message = project->objects_folder_problem();
        QVERIFY(message.contains("does not exist"));
        QCOMPARE(compare->toolTip(), message);
        QVERIFY(!compare->isEnabled());
        QVERIFY(!project->reserve_selected_refresh());
        QVERIFY(!project->comparison_queued_or_running());
        QCOMPARE(project->published_frame(), frame);
        QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
    }
    void running_folder_comparison_stays_visible_when_selected_folder_is_missing()
    {
        ws::Fixture f(false, false, true);
        auto* project = f.window->project_page();
        auto* refresh = project->findChild<QAction*>("imageDiffRefreshAction");
        auto* cancel = f.window->findChild<QPushButton*>("workspaceCancelComparison");
        QVERIFY(cancel && refresh);
        const auto before = project->published_frame();
        f.write("ChangedFunction");
        refresh->trigger();
        QVERIFY(project->run_in_flight());
        project->open_root(ws::path(f.objects.parent_path() / "missing-objects"));
        QVERIFY(project->objects_folder_problem().contains("does not exist"));
        QVERIFY(project->comparison_queued_or_running());
        QVERIFY(cancel->isVisible() && cancel->isEnabled());
        QVERIFY(project->comparison_progress().isVisible());
        QTRY_VERIFY_WITH_TIMEOUT(!project->run_in_flight(), 15000);
        QVERIFY(project->published_frame() != before);
        QVERIFY(!f.facts("ChangedFunction").isEmpty());
        QVERIFY(!cancel->isVisible());
        QVERIFY(!project->comparison_progress().isVisible());
    }
    void a_locked_object_reports_the_writer_and_retries_on_focus()
    {
#ifdef _WIN32
        ws::Fixture f(false, false, true);
        const auto before = f.window->frame();
        auto writer = CreateFileW(f.data.object_path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
        QVERIFY(writer != INVALID_HANDLE_VALUE);
        const auto release = qScopeGuard([&] { if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer); });
        testing::compare::WorkerProbe::write_wait_limit(*f.context, std::chrono::milliseconds(200));
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        auto* refresh = f.window->findChild<QAction*>("imageDiffRefreshAction");
        refresh->trigger();
        const auto locked = [&] { return status->text().contains("item.obj is still open for writing by another program"); };
        QTRY_VERIFY2_WITH_TIMEOUT(locked(), qPrintable(status->text()), 5000);
        QVERIFY(status->text().startsWith("Scores out of date."));
        QCOMPARE(f.window->frame(), before);

        testing::compare::WorkerProbe::write_wait_limit(*f.context, std::chrono::seconds(30));
        refresh->trigger();
        QTRY_VERIFY2_WITH_TIMEOUT(locked(), qPrintable(status->text()), 5000);
        QCOMPARE(f.window->frame(), before);
        QVERIFY(CloseHandle(writer));
        writer = INVALID_HANDLE_VALUE;
        ws::active(Qt::ApplicationInactive);
        ws::active(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() != before && status->text().startsWith("Ready:"), 15000);
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    void a_folder_compares_around_a_locked_object()
    {
#ifdef _WIN32
        ws::Fixture f(false, true, true);
        const auto last = f.objects / "z-last.obj";
        const auto middle = f.objects / "two/item.obj";
        const auto other_locked = f.objects / "locked.obj";
        f.write("LastDefinition", "_LastData", last);
        f.write("LockedDefinition", "_LockData", other_locked);
        f.refresh();
        const auto before = f.window->frame();
        ws::previously_written(middle);
        ws::previously_written(other_locked);
        auto writer = CreateFileW(middle.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        QVERIFY(writer != INVALID_HANDLE_VALUE);
        const auto unlock = qScopeGuard([&] { if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer); });
        auto second_writer = CreateFileW(other_locked.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        QVERIFY(second_writer != INVALID_HANDLE_VALUE);
        const auto unlock_second = qScopeGuard([&] { if (second_writer != INVALID_HANDLE_VALUE) CloseHandle(second_writer); });
        f.write("ChangedFirst");
        f.write("ChangedLast", "_LastData", last);
        testing::compare::WorkerProbe::write_wait_limit(*f.context, std::chrono::milliseconds(200));
        auto* refresh = f.window->findChild<QAction*>("imageDiffRefreshAction");
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        refresh->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() != before, 5000);
        f.ready();
        QVERIFY(f.window->frame()->native_report);
        QCOMPARE(f.window->frame()->native_report->unreadable, std::size_t{0});
        const auto native = QJsonDocument::fromJson(QByteArray::fromStdString(f.window->frame()->native_report->json)).object();
        const auto writing = native["writing_inputs"].toArray();
        QCOMPARE(writing.size(), 2);
        const auto pending = writing.last().toObject();
        QCOMPARE(pending["path"].toString(), QString("two/item.obj"));
        QCOMPARE(pending["locked"].toBool(), true);
        QCOMPARE(pending["writing_problem"].toString(), QString("item.obj is still open for writing by another program."));
        for (const auto& input : native["inputs"].toArray())
            QVERIFY(input.toObject()["path"] != pending["path"]);
        QVERIFY2(status->text().contains("item.obj is still open for writing by another program"), qPrintable(status->text()));
        const auto row = [&](QString name, QString path) {
            for (const auto& value : f.window->frame()->symbols) {
                const auto item = value.toObject();
                if (item["input"] == path && item["name"] == name) return item;
            }
            return QJsonObject{};
        };
        QVERIFY(row("ChangedFirst", "one/item.obj")["scores_out_of_date"] != true);
        QVERIFY(!row("ChangedFirst", "one/item.obj").isEmpty());
        QVERIFY(!row("ChangedLast", "z-last.obj").isEmpty());
        QVERIFY(row("ChangedLast", "z-last.obj")["scores_out_of_date"] != true);
        QCOMPARE(row("PeerFunction", "two/item.obj")["scores_out_of_date"].toBool(), true);
        QCOMPARE(row("PeerFunction", "two/item.obj")["writing_problem"], pending["writing_problem"]);
        QVERIFY(testing::compare::WorkerProbe::remembers_writer(*f.context, middle));
        QVERIFY(testing::compare::WorkerProbe::remembers_writer(*f.context, other_locked));
        const auto object = f.tree().find("two/item.obj");
        QVERIFY(object.isValid());
        QCOMPARE(object.siblingAtColumn(1).data().toString(), QString("being written"));
        const auto find_row = [](QAbstractItemModel& model, const QString& field, const QString& value) {
            for (int row = 0; row < model.rowCount(); ++row)
                if (model.index(row, 0).data(Qt::UserRole).toJsonObject()[field] == value)
                    return row;
            return -1;
        };
        auto* objects = f.window->findChild<QTableView*>("workspaceProjectTable0")->model();
        const int object_row = find_row(*objects, "path", "two/item.obj");
        QVERIFY(object_row >= 0);
        QCOMPARE(objects->index(object_row, 2).data().toString(), QString("being written"));
        auto* symbols = f.window->findChild<QTableView*>("imageDiffSymbols")->model();
        const int symbol_row = find_row(*symbols, "name", "PeerFunction");
        QVERIFY(symbol_row >= 0);
        QCOMPARE(symbols->index(symbol_row, 1).data().toString(), QString("being written"));
        auto* no_pair = f.window->findChild<QTableView*>("workspaceProjectTable2");
        const int no_pair_row = find_row(*no_pair->model(), "name", "PeerFunction");
        QVERIFY(no_pair_row >= 0);
        no_pair->setCurrentIndex(no_pair->model()->index(no_pair_row, 0));
        // A symbol of an object being written cannot be paired yet, and the action says why.
        auto* pair_action = f.window->findChild<QAction*>("workspaceNoPairPair");
        QVERIFY(!pair_action->isEnabled());
        QCOMPARE(pair_action->toolTip(), pending["writing_problem"].toString());
        QVERIFY(CloseHandle(writer));
        writer = INVALID_HANDLE_VALUE;
        QVERIFY(CloseHandle(second_writer));
        second_writer = INVALID_HANDLE_VALUE;
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && !status->text().contains("being written") &&
                                 !status->text().contains("still open"), 15000);
        f.ready();
        QCOMPARE(row("PeerFunction", "two/item.obj")["scores_out_of_date"].toBool(), false);
        const int written_row = find_row(*no_pair->model(), "name", "PeerFunction");
        QVERIFY(written_row >= 0);
        no_pair->setCurrentIndex(no_pair->model()->index(written_row, 0));
        QVERIFY(pair_action->isEnabled());
        QVERIFY(pair_action->toolTip() != pending["writing_problem"].toString());
        QVERIFY(testing::compare::WorkerProbe::remembers_writer(*f.context, middle) == false);
        QVERIFY(!testing::compare::WorkerProbe::remembers_writer(*f.context, other_locked));
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    void summary_counts_an_object_being_written_with_its_last_result()
    {
#ifdef _WIN32
        // one/item.obj is current, two/item.obj is being written and has a last result, new.obj is being written
        // and has never had one.
        ws::Fixture f(false, true, true);
        f.refresh();
        f.window->findChild<QTabBar*>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::SummaryTab);
        const auto* functions = f.window->findChild<QLabel*>("summaryFunctionsExact");
        const auto* exact = f.window->findChild<QLabel*>("summaryCodeExact");
        const auto* fuzzy = f.window->findChild<QLabel*>("summaryCodeFuzzy");
        const auto* data = f.window->findChild<QLabel*>("summaryData");
        const auto* old_scores = f.window->findChild<QLabel*>("summaryOutOfDate");
        const auto* without_module = f.window->findChild<QLabel*>("summaryWithoutModule");
        QVERIFY(functions && exact && fuzzy && data && old_scores && without_module);
        QTRY_VERIFY(!functions->text().isEmpty());
        const QStringList before{functions->text(), exact->text(), fuzzy->text(), data->text()};
        const auto modules_before = without_module->text().split(" of ");
        QCOMPARE(modules_before.size(), 2);
        QVERIFY(old_scores->isHidden());
        const auto frame = f.window->frame();
        const auto written = f.objects / "two/item.obj";
        const auto fresh = f.objects / "new.obj";
        f.write("NewFunction", "_NewData", fresh);
        ws::previously_written(written);
        auto writer = CreateFileW(written.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        QVERIFY(writer != INVALID_HANDLE_VALUE);
        const auto unlock = qScopeGuard([&] { if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer); });
        auto fresh_writer = CreateFileW(fresh.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        QVERIFY(fresh_writer != INVALID_HANDLE_VALUE);
        const auto unlock_fresh = qScopeGuard([&] { if (fresh_writer != INVALID_HANDLE_VALUE) CloseHandle(fresh_writer); });
        testing::compare::WorkerProbe::write_wait_limit(*f.context, std::chrono::milliseconds(200));
        f.window->findChild<QAction*>("imageDiffRefreshAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() != frame, 5000);
        f.ready();
        const auto writing = QJsonDocument::fromJson(QByteArray::fromStdString(f.window->frame()->native_report->json))
                                 .object()["writing_inputs"].toArray();
        QCOMPARE(writing.size(), 2);
        QCOMPARE(f.tree().find("two/item.obj").siblingAtColumn(1).data().toString(), QString("being written"));
        QVERIFY(f.tree().find("new.obj").isValid());
        // Totals keep two/item.obj's last result and leave out new.obj; the line counts only the object they include.
        QTRY_COMPARE(old_scores->text(), QString("Totals include one object with scores out of date."));
        QCOMPARE(old_scores->isVisible(), true);
        // The run cannot count symbols not in any object while objects are being written; once the summary shows
        // that run, the tile and the legend give the last count of this project scope and mapping, not a dash.
        QVERIFY(!f.window->frame()->document["workspace"].toObject()["not_in_any_object"].toObject()["count"].isDouble());
        QVERIFY2(before.front().section('\n', 1).endsWith("not in any object"), qPrintable(before.front()));
        const auto* legend = f.window->findChild<QLabel*>("summaryFunctionsLegend");
        QVERIFY(legend);
        QTRY_COMPARE(legend->toolTip(), QString("Not in any object is the last count. An object is being written, so this comparison could not count these symbols."));
        QCOMPARE(functions->text(), before.front());
        QVERIFY2(!legend->text().contains(QString("not in any object \u2013")), qPrintable(legend->text()));
        QCOMPARE((QStringList{exact->text(), fuzzy->text(), data->text()}), before.mid(1));
        // new.obj has no result yet but is still an object without a module, as the tree counts it.
        QTRY_COMPARE(without_module->text(), QString("%1 of %2").arg(modules_before[0].toInt() + 1).arg(modules_before[1].toInt() + 1));
        // An unsaved edit that changes the count: the original's _External is renamed, so no object defines it. The
        // saved mapping is the same, but the last count is of another revision, so a run while objects are still
        // being written shows no count.
        const auto counted_legend = legend->text();
        const auto generation = f.context->session().info().generation;
        SymbolEdit renamed;
        renamed.symbol_id = "external";
        renamed.name = "_Renamed";
        renamed.contribution_id = "data";
        renamed.rva = Rva{0x2000};
        renamed.kind = SymbolKind::Data;
        renamed.size = 4;
        f.context->session().update_symbol(renamed);
        QTRY_VERIFY_WITH_TIMEOUT(f.context->session().info().generation > generation && !f.context->session().busy(), 15000);
        QVERIFY(f.context->session().info().dirty);
        f.refresh();
        QVERIFY(!f.window->frame()->document["workspace"].toObject()["not_in_any_object"].toObject()["count"].isDouble());
        QTRY_COMPARE(functions->text().section('\n', 1), QString("Not in any object: –"));
        QCOMPARE(legend->toolTip(), QString("The count needs a complete project comparison. Choose Compare everything to count these symbols."));
        // Once nothing is being written, the count is of the edited mapping.
        CloseHandle(writer);
        writer = INVALID_HANDLE_VALUE;
        CloseHandle(fresh_writer);
        fresh_writer = INVALID_HANDLE_VALUE;
        f.refresh();
        const auto missing = [](const auto &shown) {
            return shown->document["workspace"].toObject()["not_in_any_object"].toObject()["count"].toInteger(-1);
        };
        QTRY_VERIFY(missing(f.window->frame()) >= 0);
        QCOMPARE(missing(f.window->frame()), missing(frame) + 1);
        QTRY_VERIFY(legend->toolTip().isEmpty());
        QVERIFY2(legend->text() != counted_legend, qPrintable(legend->text()));
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    void a_backward_step_from_a_row_not_in_the_object_starts_at_the_end()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        auto* page = f.window->findChild<SymbolPage*>();
        QVERIFY(page);
        const auto facts = [page] { return page->property("projectRowFacts").toJsonObject(); };
        QTRY_VERIFY_WITH_TIMEOUT(!facts().isEmpty(), 15000);
        const auto frame = f.window->frame();
        const auto rows = frame->object_rows.value({QString("one/item.obj"), QString{}});
        QVERIFY(rows.size() >= 2);
        const auto last = frame->symbols[rows.back()].toObject()["row_identity"].toString();
        const auto entry = f.context->project_scores()->row(frame, f.facts("Entry"));
        QVERIFY(entry && entry->facts["row_identity"].toString() != last);
        page->compare_project_row(entry);
        QTRY_COMPARE_WITH_TIMEOUT(facts()["row_identity"], entry->facts["row_identity"], 15000);
        auto* previous = f.window->findChild<QAction*>("diffPreviousSymbolAction");
        QVERIFY(previous);
        QTRY_VERIFY(previous->isEnabled());
        // The row on screen is no longer among the object's rows, as after a rebuild renamed it.
        auto gone = std::make_shared<ProjectScoreRow>(*entry);
        gone->facts["row_identity"] = "synthetic-gone-row";
        gone->facts["name_sha256"] = "synthetic-gone-name";
        testing::compare::WorkerProbe::shown_project_row(*page, gone);
        previous->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(facts()["row_identity"].toString(), last, 15000);
    }
    void retrying_an_open_writer_leaves_the_published_comparison_untouched()
    {
#ifdef _WIN32
        ws::Fixture f(false, true, true);
        const auto locked = f.objects / "two/item.obj";
        ws::previously_written(locked);
        const auto writer = CreateFileW(locked.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
        QVERIFY(writer != INVALID_HANDLE_VALUE);
        const auto unlock = qScopeGuard([&] { CloseHandle(writer); });
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        f.window->findChild<QAction*>("imageDiffRefreshAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("still open for writing") &&
                                 f.window->frame()->document["writing_inputs"].toArray().size() == 1, 15000);
        const auto pending = f.window->frame();
        const auto text = status->text();
        QSignalSpy changes(f.context->project_scores().get(), &ProjectScores::changed);
        using Probe = testing::compare::WorkerProbe;
        auto& page = *f.window->project_page();
        auto& timer = Probe::writer_timer(page);
        QTRY_VERIFY(timer.isActive());
        QCOMPARE(timer.interval(), 2000);
        // Let the first actual period expire while the writer still owns the file.
        QTRY_COMPARE(timer.interval(), 4000);
        QCOMPARE(f.window->frame(), pending);
        QCOMPARE(status->text(), text);
        QCOMPARE(changes.size(), 0);
        ws::active(Qt::ApplicationInactive);
        QVERIFY(!timer.isActive());
        ws::active();
        QVERIFY(timer.isActive());
        QCOMPARE(timer.interval(), 4000);
        const auto elapsed = [&] {
            timer.stop();
            return QMetaObject::invokeMethod(&timer, "timeout", Qt::DirectConnection);
        };
        QDialog review(f.window.get());
        review.setModal(true);
        review.show();
        QTRY_COMPARE(QApplication::activeModalWidget(), &review);
        QVERIFY(elapsed());
        QVERIFY(review.isVisible());
        QVERIFY(timer.isActive());
        QCOMPARE(timer.interval(), 4000);
        review.reject();
        // Drive the production timer without waiting for each longer period.
        for (const int next : {8000, 16000, 30000, 30000}) {
            QVERIFY(elapsed());
            QTRY_VERIFY(Probe::writer_idle(page) && timer.isActive());
            QCOMPARE(timer.interval(), next);
        }
        QCOMPARE(f.window->frame(), pending);
        QCOMPARE(status->text(), text);
        QCOMPARE(changes.size(), 0);
        auto& session = f.context->session();
        auto gate = std::make_shared<QSemaphore>();
        session.enqueue([gate] { gate->acquire(); });
        auto release = qScopeGuard([&] { gate->release(); });
        session.save("Save current mapping");
        QVERIFY(session.busy());
        QVERIFY(elapsed());
        QVERIFY(timer.isActive());
        QCOMPARE(timer.interval(), 30000);
        QCOMPARE(f.window->frame(), pending);
        release.dismiss();
        gate->release();
        QTRY_VERIFY(!session.busy());
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    void a_selected_refresh_preserves_the_folder_refresh_queued_by_a_build()
    {
        ws::Fixture f(false, true, true);
        const auto snapshot = f.window->frame();
        QObject build;
        output_reads().set_build_active(&build, true);
        f.write("RebuiltFirst");
        f.write("RebuiltPeer", "_PeerData", f.objects / "two/item.obj");
        output_reads().set_build_active(&build, false);
        auto *project = f.window->project_page();
        QVERIFY(project->reserve_selected_refresh());
        bool refused_while_running = false;
        const auto receipt = connect(project, &ProjectPage::comparisonActivityChanged, this, [&](bool running) {
            if (running)
                refused_while_running = !project->reserve_selected_refresh();
        });
        const auto disconnect_receipt = qScopeGuard([&] { disconnect(receipt); });
        QTRY_VERIFY(f.window->frame() && f.window->frame() != snapshot);
        f.ready();
        QVERIFY(refused_while_running);
        const auto rows = f.window->frame()->symbols;
        QVERIFY(std::ranges::any_of(rows, [](const auto &row) {
            return row.toObject()["input"] == "two/item.obj" && row.toObject()["name"] == "RebuiltPeer";
        }));
    }
    void incremental_folder_reuses_unchanged_outputs_and_refuses_a_concurrent_writer()
    {
#ifdef _WIN32
        QTemporaryDir directory;
        testing::DiffFixture fixture(native_path(directory.path()));
        const auto root = native_path(directory.filePath("objects"));
        std::filesystem::create_directory(root);
        const auto changed = root / "changed.obj";
        std::filesystem::copy_file(fixture.object_path, changed);
        ws::previously_written(changed);
        const auto bytes = emit_coff(ExportPlan({Section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code,
                                                       InitializedData{{std::byte{0xc3}}}}}, {}, {})).bytes;
        for (int n = 0; n < 1000; ++n)
        {
            const auto path = root / ("other" + std::to_string(n) + ".obj");
            testing::PdbDiffFixture::write(path, bytes);
            ws::previously_written(path);
        }
        diff::ImageModeOptions options;
        options.rebuilt_root = root;
        const auto mapping = load_project_read_view(fixture.root);
        const auto image = load_pe(fixture.image_path);
        const auto before = diff::image_mode_report(mapping, image, options);
        QCOMPARE(before.inventory.size(), std::size_t{1001});
        QCOMPARE(before.unreadable, std::size_t{0});
        sharing_test_path = changed.lexically_normal();
        sharing_result = -1;
        workspace_reads = 0;
        detail::set_output_read_observer(check_shared_capture);
        const auto reset = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        ws::previously_written(changed);
        options.previous_inputs = before.inputs;
        options.changed_only = true;
        const NativeTaskControl control;
        const std::atomic_bool focused = true;
        const auto wait = output_read_wait(control, focused, [] {});
        const detail::ScopedOutputReadWait settle(wait);
        const auto after = diff::image_mode_report(mapping, image, options, &control);
        QCOMPARE(workspace_reads.load(), 1u);
        QCOMPARE(sharing_result.load(), int(ERROR_SHARING_VIOLATION));
        QCOMPARE(after.unreadable, std::size_t{0});
        QVERIFY(std::ranges::equal(before.inventory, after.inventory, {}, &diff::ImageObjectStamp::path,
                                  &diff::ImageObjectStamp::path));
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    // The open row's quick comparison passes nothing to call while it waits. A retry waits and tries again.
    void output_read_wait_retries_with_no_waiting_callback()
    {
        const NativeTaskControl control;
        const std::atomic_bool focused = true;
        const auto wait = output_read_wait(control, focused, {}, {}, std::chrono::seconds(5));
        try {
            wait.retry(std::filesystem::path("changing.obj"), false);
            wait.retry(std::filesystem::path("changing.obj"), true);
        } catch (const std::bad_function_call&) {
            QFAIL("A retry called the missing waiting callback");
        }
    }
    void replaced_output_during_capture_is_still_being_written()
    {
#ifdef _WIN32
        QTemporaryDir temp;
        testing::DiffFixture fixture(native_path(temp.path()));
        const auto root = native_path(temp.filePath("objects"));
        std::filesystem::create_directory(root);
        sharing_test_path = root / "changing.obj";
        std::filesystem::copy_file(fixture.object_path, sharing_test_path);
        std::filesystem::copy_file(fixture.object_path, root / "stable.obj");
        ws::previously_written(sharing_test_path);
        ws::previously_written(root / "stable.obj");
        replacement_path = native_path(temp.filePath("replacement"));
        { std::ofstream file(replacement_path, std::ios::binary); file << "temporary"; }
        replaced_during_read = false;
        detail::set_output_read_observer(replace_during_read);
        const auto reset = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        const NativeTaskControl control;
        const std::atomic_bool focused = true;
        const auto wait = output_read_wait(control, focused, [] {}, {}, std::chrono::milliseconds(0), true);
        const detail::ScopedOutputReadWait settle(wait);
        diff::ImageModeOptions options;
        options.rebuilt_root = root;
        const auto report = diff::image_mode_report(load_project_read_view(fixture.root), load_pe(fixture.image_path), options);
        QVERIFY(replaced_during_read);
        QVERIFY(report.writing_pending);
        QCOMPARE(report.unreadable, std::size_t{0});
        const auto result = QJsonDocument::fromJson(QByteArray::fromStdString(report.json)).object();
        QCOMPARE(result["inputs"].toArray().size(), 1);
        QCOMPARE(result["inputs"].toArray().first().toObject()["path"].toString(), QString("stable.obj"));
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    // A file that does not parse and was written before the unfinished-file interval is refused by the first read,
    // with no wait. One written just now waits as one being written.
    void an_old_invalid_output_is_refused_without_waiting()
    {
#ifdef _WIN32
        QTemporaryDir temp;
        testing::DiffFixture fixture(native_path(temp.path()));
        const auto root = native_path(temp.filePath("objects"));
        std::filesystem::create_directory(root);
        const auto object = root / "broken.obj";
        { std::ofstream file(object, std::ios::binary); file << "not an object"; }
        const NativeTaskControl control;
        const std::atomic_bool focused = true;
        const auto wait = output_read_wait(control, focused, [] {}, {}, std::chrono::milliseconds(0), true);
        const detail::ScopedOutputReadWait settle(wait);
        diff::ImageModeOptions options;
        options.rebuilt_root = root;
        const auto mapping = load_project_read_view(fixture.root);
        const auto image = load_pe(fixture.image_path);
        const auto recent = diff::image_mode_report(mapping, image, options);
        QVERIFY(recent.writing_pending);
        QCOMPARE(recent.unreadable, std::size_t{0});
        std::filesystem::last_write_time(object, std::filesystem::file_time_type::clock::now() - output_unfinished_time -
                                                     std::chrono::seconds(1));
        workspace_reads = 0;
        detail::set_output_read_observer(count_workspace_read);
        const auto reset = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        QElapsedTimer elapsed;
        elapsed.start();
        const auto old = diff::image_mode_report(mapping, image, options);
        QVERIFY(!old.writing_pending);
        QCOMPARE(old.unreadable, std::size_t{1});
        QCOMPARE(workspace_reads.load(), 1u);
        QVERIFY2(elapsed.elapsed() < 2000, qPrintable(QString::number(elapsed.elapsed())));
        QVERIFY(output_unfinished_time <= std::chrono::seconds(3));
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    void a_clean_read_forgets_the_last_writer()
    {
#ifdef _WIN32
        ws::Fixture f(false, false, true);
        testing::compare::WorkerProbe::write_wait_limit(*f.context, std::chrono::milliseconds(200));
        const auto path = f.data.object_path;
        ws::previously_written(path);
        auto writer = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        QVERIFY(writer != INVALID_HANDLE_VALUE);
        const auto unlock = qScopeGuard([&] { if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer); });
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        auto* page = f.window->project_page();
        page->open_input(ws::path(path), "unit");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("item.obj is still open"), qPrintable(status->text()), 5000);
        QVERIFY(CloseHandle(writer));
        writer = INVALID_HANDLE_VALUE;
        page->open_input(ws::path(path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY(!status->text().contains("still open"));
        const bool forgotten = !testing::compare::WorkerProbe::remembers_writer(*f.context, path);
        const auto corrupt = f.objects / "broken.obj";
        { std::ofstream out(corrupt, std::ios::binary); out << "bad object"; }
        ws::previously_written(corrupt);
        page->open_input(ws::path(corrupt));
        QTRY_VERIFY_WITH_TIMEOUT(f.window->frame()->native_report && f.window->frame()->native_report->unreadable == 1, 15000);
        QVERIFY(!status->text().contains("item.obj"));
        QVERIFY2(forgotten, "The successful read left a remembered write lock");
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    void local_watch_delivers_names_when_rearm_fails()
    {
#ifdef _WIN32
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        const auto changed = root / "source.cpp";
        { std::ofstream source(changed); source << "int start;\n"; }
        std::vector<std::filesystem::path> names;
        bool untrusted = false;
        bool fail_next = false;
        SourceChangeWatcher watcher({root}, [&](auto paths, bool rescan) {
            names = std::move(paths);
            untrusted = rescan;
        }, nullptr, [&] { return !std::exchange(fail_next, false); });
        QVERIFY(watcher.problem().isEmpty());
        fail_next = true;
        { std::ofstream source(changed, std::ios::app); source << "int edited;\n"; }
        QTRY_VERIFY_WITH_TIMEOUT(std::ranges::find(names, changed.lexically_normal()) != names.end(), 5000);
        QVERIFY(untrusted);
        names.clear();
        QCoreApplication::processEvents();
        { std::ofstream source(changed, std::ios::app); source << "int after_restart;\n"; }
        QTRY_VERIFY_WITH_TIMEOUT(std::ranges::find(names, changed.lexically_normal()) != names.end(), 5000);
        QVERIFY(watcher.problem().isEmpty());
#else
        QSKIP("This test uses Windows directory notifications.");
#endif
    }
    void network_watch_reports_failure_and_detaches()
    {
#ifdef _WIN32
        const auto share = native_path("//synthetic/watch-test");
        const auto unblock = [] { allow_watch_failure = true; allow_watch_failure.notify_all(); };
        watch_opening = false;
        allow_watch_failure = false;
        detail::path_probe_observer = refuse_test_share;
        const auto cleanup = qScopeGuard([&] { unblock(); detail::path_probe_observer = nullptr; });
        auto watcher = std::make_unique<SourceChangeWatcher>(std::vector{share}, [](auto, bool) {});
        QSignalSpy opened(watcher.get(), &SourceChangeWatcher::opened);
        QTRY_VERIFY_WITH_TIMEOUT(watch_opening.load(), 5000);
        QVERIFY(watcher->opening() && opened.isEmpty());
        unblock();
        QTRY_COMPARE_WITH_TIMEOUT(opened.size(), 1, 5000);
        QVERIFY(!watcher->opening());
        QTRY_VERIFY_WITH_TIMEOUT(watcher->problem().contains("Synthetic unavailable directory"), 5000);
        QVERIFY(watcher->problem().contains("Press Refresh"));
        watcher.reset();

        watch_opening = false;
        allow_watch_failure = false;
        watcher = std::make_unique<SourceChangeWatcher>(std::vector{share}, [](auto, bool) { QFAIL("A retired watch sent a notification"); });
        QTRY_VERIFY_WITH_TIMEOUT(watch_opening.load(), 5000);
        auto* worker = opening_watch_thread.load();
        QVERIFY(worker && worker != QThread::currentThread());
        QSignalSpy finished(worker, &QThread::finished);
        watcher.reset();
        unblock();
        QTRY_COMPARE_WITH_TIMEOUT(finished.size(), 1, 5000);
#else
        QSKIP("This test uses Windows directory notifications.");
#endif
    }
    void an_unlocked_partial_object_waits_data()
    {
        QTest::addColumn<bool>("preallocate");
        QTest::newRow("partial after the header") << false;
        QTest::newRow("zero-filled allocation") << true;
    }
    void an_unlocked_partial_object_waits()
    {
        QFETCH(bool, preallocate);
        ws::Fixture f;
        const auto result = f.facts("Entry");
        const auto old = f.window->frame();
        auto bytes = read_binary(f.data.object_path);
        if (preallocate)
            std::ranges::fill(bytes, std::byte{});
        else
            bytes.resize(32);
        workspace_reads = 0;
        detail::set_output_read_observer(count_workspace_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        const auto write_partial = [&] {
            std::ofstream file(f.data.object_path, std::ios::binary | std::ios::trunc);
            file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            return file.good();
        };
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        // A writer that closes the file between writes. Nothing is read while it writes more often than the
        // settle time. It writes from its own thread, so the GUI thread's work does not space the writes out.
        std::atomic_bool written = true, done = false;
        std::thread writer([&] {
            for (int n = 0; n < 30; ++n) {
                std::this_thread::sleep_for(output_settle_time / 8);
                written = written && write_partial();
            }
            done = true;
        });
        const auto join = qScopeGuard([&] { writer.join(); });
        QTRY_VERIFY_WITH_TIMEOUT(done.load(), 10000);
        QVERIFY(written);
        QCOMPARE(workspace_reads.load(), 0u);
        QCOMPARE(f.window->frame(), old);
        QCOMPARE(f.facts("Entry"), result);
        f.write("ChangedFunction");
        QTRY_VERIFY_WITH_TIMEOUT(!f.facts("ChangedFunction").isEmpty() && status->text().startsWith("Ready:"), 15000);
        QCOMPARE(workspace_reads.load(), 1u);
    }
    void edit_actions_follow_history_without_chip_updates()
    {
        ws::Fixture f;
        f.window->hide();
        auto& session = f.context->session();
        auto* save = f.window->findChild<QAction*>("workspaceSave");
        auto* undo = f.window->findChild<QAction*>("workspaceUndo");
        auto* redo = f.window->findChild<QAction*>("workspaceRedo");
        QVERIFY(save && undo && redo);
        QVERIFY(!save->isEnabled() && !undo->isEnabled() && !redo->isEnabled());
        const auto edit = [&](bool value) {
            auto preferences = session.info().diff_configuration.preferences();
            preferences.name = value;
            session.update_diff_configuration(with_diff_preferences(session.info().diff_configuration, preferences),
                                              session.info().generation);
        };
        edit(!session.info().diff_configuration.preferences().name);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && save->isEnabled() && undo->isEnabled() && !redo->isEnabled(), 15000);
        undo->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !save->isEnabled() && !undo->isEnabled() && redo->isEnabled(), 15000);
        edit(!session.info().diff_configuration.preferences().name);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && save->isEnabled() && undo->isEnabled() && !redo->isEnabled(), 15000);
        save->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !save->isEnabled() && undo->isEnabled() && !redo->isEnabled(), 15000);
    }
    void an_abandoned_partial_object_is_reported_after_it_stops_changing()
    {
        ws::Fixture f;
        const auto before = f.window->frame();
        const auto score = f.facts("Entry");
        QVERIFY(before && !score.isEmpty());
        workspace_reads = 0;
        detail::set_output_read_observer(count_workspace_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        {
            const std::array<char, 8> garbage{};
            std::ofstream file(f.data.object_path, std::ios::binary | std::ios::trunc);
            file.write(garbage.data(), garbage.size());
            QVERIFY(file.good());
        }
        auto* status = f.window->findChild<QLabel*>("imageDiffStatus");
        // A recent file that does not parse may be one a compiler has not finished, so it waits as one being written.
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("still being written"), 5000);
        QVERIFY(!status->text().contains("unreadable"));
        QCOMPARE(f.facts("Entry"), score);
        // Unchanged for longer than that, it is refused, after a few reads.
        const auto refused = [&] {
            const auto frame = f.window->frame();
            return frame && frame->document["summary"].toObject()["rejected_inputs"].toInteger() == 1;
        };
        QTRY_VERIFY_WITH_TIMEOUT(refused(), 40000);
        QVERIFY2(f.window->findChild<QLabel*>("imageDiffSummary")->text().contains("1 unreadable"),
                 qPrintable(f.window->findChild<QLabel*>("imageDiffSummary")->text()));
        const auto refused_reads = workspace_reads.load();
        QVERIFY2(refused_reads >= 2 && refused_reads <= 6, qPrintable(QString::number(refused_reads)));
        f.write("ChangedFunction");
        QTRY_VERIFY_WITH_TIMEOUT(!f.facts("ChangedFunction").isEmpty() && status->text().startsWith("Ready:"), 15000);
        QCOMPARE(workspace_reads.load(), refused_reads + 1);
    }
    void mapper_rename_refreshes_without_output_reads()
    {
        try
        {
            ws::Fixture f;
            f.open();
            workspace_reads = 0;
            detail::set_output_read_observer(count_workspace_read);
            const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
            SymbolEdit edit;
            edit.symbol_id = "entry";
            edit.name = "MappedEntry";
            edit.contribution_id = "code";
            edit.rva = Rva{0x1000};
            edit.binding = SymbolBinding::External;
            edit.kind = SymbolKind::Function;
            edit.size = 6;
            f.context->session().update_symbol(edit);
            f.ready();
            QTRY_VERIFY_WITH_TIMEOUT(
                f.window->findChild<QLabel *>("workspaceBreadcrumb")->text().contains("MappedEntry"), 15000);
            QTRY_COMPARE_WITH_TIMEOUT(f.window->findChild<QLabel *>("diffTargetName")->text(), QString("MappedEntry"),
                                      15000);
            auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
            QCOMPARE(rows->model()->index(0, 1, rows->model()->index(0, 0)).data().toString(), QString("MappedEntry"));
            auto *proxy = static_cast<ObjectTreeFilter *>(f.window->findChild<QTreeView *>("workspaceTree")->model());
            proxy->set_query("MappedEntry");
            QVERIFY(proxy->mapFromSource(f.tree().find("one/item.obj")).isValid());
            QCOMPARE(workspace_reads.load(), 0u);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void duplicate_basenames_are_distinct_in_navigation_and_filter()
    {
        try
        {
            ws::Fixture f(false, true);
            QVERIFY(f.tree().find("one/item.obj").isValid());
            QVERIFY(f.tree().find("two/item.obj").isValid());
            f.open();
            QVERIFY(f.window->findChild<QLabel *>("workspaceBreadcrumb")->text().contains("one/item.obj"));
            auto *query = f.window->findChild<QLineEdit *>("workspaceFilter");
            query->setText("two/item.obj");
            auto *proxy = static_cast<ObjectTreeFilter *>(f.window->findChild<QTreeView *>("workspaceTree")->model());
            QVERIFY(!proxy->mapFromSource(f.tree().find("one/item.obj")).isValid());
            QVERIFY(proxy->mapFromSource(f.tree().find("two/item.obj")).isValid());
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void reset_on_objects_folder_change()
    {
        try
        {
            ws::Fixture f;
            f.open();
            const auto next = f.objects.parent_path() / "other-objects";
            std::filesystem::create_directory(next);
            f.write("OtherFunction", "_OtherData", next / "other.obj");
            DiffBuildPaths paths;
            paths.rebuilt_root = "../other-objects";
            auto configuration = with_diff_build_paths(f.context->session().info().diff_configuration, paths);
            f.context->session().update_diff_configuration(configuration, f.context->session().info().generation);
            f.ready();
            QTRY_VERIFY_WITH_TIMEOUT(f.tree().find("other.obj").isValid(), 15000);
            QVERIFY(!f.tree().find("one/item.obj").isValid());
            QCOMPARE(f.window->size(), DiffWorkspace::Project);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void focus_gate_and_switches_read_nothing()
    {
        try
        {
            ws::Fixture f;
            f.open();
            workspace_reads = 0;
            detail::set_output_read_observer(count_workspace_read);
            const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
            for (const auto size : {DiffWorkspace::Object, DiffWorkspace::Symbol, DiffWorkspace::Project})
                f.window->set_size(size);
            auto *tabs = f.window->findChild<QTabBar *>("workspaceProjectTabs");
            for (int n = 0; n < tabs->count(); ++n)
                tabs->setCurrentIndex(n);
            QTest::qWait(100);
            QCOMPARE(workspace_reads.load(), 0u);
            ws::active(Qt::ApplicationInactive);
            f.write("ChangedFunction");
            f.window->project_page()->findChild<QAction *>("imageDiffRefreshAction")->trigger();
            QTest::qWait(300);
            QCOMPARE(workspace_reads.load(), 0u);
            ws::active();
            f.ready();
            QCOMPARE(workspace_reads.load(), 1u);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void captures_four_sizes_in_light_and_dark()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        for (const auto &theme : QStringList{"white", "dark-grey"})
        {
            const auto output = directory.path() + "/" + theme;
            QProcess capture;
            auto environment = QProcessEnvironment::systemEnvironment();
            environment.insert("PATH", QLibraryInfo::path(QLibraryInfo::BinariesPath) + QDir::listSeparator() +
                                           environment.value("PATH"));
            capture.setProcessEnvironment(environment);
            capture.start(QDir(QCoreApplication::applicationDirPath()).filePath("diffzilla_gui_capture.exe"),
                          {"--workspace-synthetic", output, theme});
            QVERIFY(capture.waitForFinished(60000));
            QVERIFY2(capture.exitCode() == 0, qPrintable(QString::number(capture.exitCode()) + ": " +
                                                         QString::fromUtf8(capture.readAllStandardError())));
            for (const auto *extra : {"workspace-no-pair.png", "workspace-object-no-module.png"})
                QVERIFY2(QFileInfo::exists(output + "/" + extra), extra);
            QFile evidence(output + "/workspace-facts.json");
            QVERIFY(evidence.open(QIODevice::ReadOnly));
            const auto facts = QJsonDocument::fromJson(evidence.readAll()).object();
            QCOMPARE(facts["objects"].toInteger(), 5);
            QCOMPARE(facts["missing"].toInteger(), 3);
            QCOMPARE(facts["no_pair"].toInteger(), 1);
            QCOMPARE(facts["unused_library_members"].toInteger(), 1);
            QCOMPARE(facts["code_exact"].toDouble(), 50.0);
            QCOMPARE(facts["warning_visible"].toBool(), true);
            QVERIFY(facts["linked_findings"].toInteger() > 0);
            for (const auto &size : QStringList{"project", "object", "symbol", "linked"})
            {
                const auto name = output + "/workspace-" + size;
                QImage image(name + ".png");
                QVERIFY2(!image.isNull(), qPrintable(name));
                QVERIFY(image.width() > 0 && image.height() > 0);
                QFile inventory(name + ".json");
                QVERIFY(inventory.open(QIODevice::ReadOnly));
                QVERIFY(QJsonDocument::fromJson(inventory.readAll()).isObject());
            }
        }
    }
    void unlinked_library_members_are_not_listed_and_kept_open_reads_nothing()
    {
        try
        {
            ws::Fixture f;
            const auto member = native_path(f.directory.path()) / "member.obj";
            f.write("NeverLinked", "_NeverLinked", member);
            std::vector<std::byte> archive;
            for (const char c : std::string_view("!<arch>\n"))
                archive.push_back(std::byte(c));
            testing::archive_append(archive, "unused.obj/", read_binary(member));
            testing::PdbDiffFixture::write(f.objects / "unused.lib", archive);
            f.refresh();
            const auto frame = f.context->project_scores()->frame();
            QCOMPARE(frame->document["inputs"].toArray().size(), 1);
            for (const auto &row : frame->symbols)
                QVERIFY(row.toObject()["name"] != "NeverLinked");
            f.window.reset();
            workspace_reads = 0;
            detail::set_output_read_observer(count_workspace_read);
            const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
            f.window = std::make_unique<DiffWorkspace>(f.context, [](Rva) {});
            f.window->show();
            ws::active();
            f.ready();
            QCOMPARE(workspace_reads.load(), 0u);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void tree_marks_may_change()
    {
        auto frame = std::make_shared<ImageDiffFrame>();
        frame->document = QJsonObject{
            {"inputs",
             QJsonArray{QJsonObject{{"path", "uncertain.obj"},
                                    {"figures", QJsonObject{{"may_change", 1},
                                                            {"measured", QJsonObject{{"match_percent", 100.0},
                                                                                     {"functions", 1},
                                                                                     {"confirmed", 0},
                                                                                     {"not_settled", 1}}}}}}}}};
        ObjectTreeModel tree;
        tree.set_frame(frame);
        QVERIFY(tree.find("uncertain.obj").siblingAtColumn(1).data(Qt::DecorationRole).isValid());
    }
    void changed_object_pill_preserves_the_status_beside_a_long_path()
    {
        ws::Fixture f(false, false, true);
        const auto filename = std::string(120, 'W') + ".obj";
        const auto object = f.objects / "one" / filename;
        const auto path = QString::fromStdString("one/" + filename);
        f.write("LongDefinition", "_FirstValue", object);
        f.refresh();
        const auto frame = f.window->frame();
        QJsonObject facts;
        for (const auto& value : frame->symbols)
            if (const auto row = value.toObject(); row["input"] == path && row["name"] == "LongDefinition")
                facts = row;
        QVERIFY(!facts.isEmpty());
        f.window->open_row(f.context->project_scores()->row(frame, facts));
        auto* symbol = f.window->symbol_page();
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*symbol) &&
            symbol->property("projectRowFacts").toJsonObject()["input"] == path, 15000);
        auto* chip = f.window->findChild<QLabel*>("diffChipObjectChanged");
        QVERIFY(chip && chip->isHidden());
        f.write("LongDefinition", "_SecondValue", object);
        QTRY_VERIFY_WITH_TIMEOUT(!chip->isHidden(), 15000);
        f.window->set_size(DiffWorkspace::Project);
        auto* changed = f.window->findChild<QToolButton*>("workspace_diffChipObjectChanged");
        const auto change_full = path + ": object changed";
        QTRY_VERIFY_WITH_TIMEOUT(changed && changed->isVisible() && changed->text() == change_full, 15000);
        auto* may_change = dynamic_cast<MayChangeIndicator*>(symbol->findChild<QLabel*>("diffMayChange"));
        QVERIFY(may_change);
        may_change->set_reasons({{MayChange::ComparisonUnfinished, "The analysis could not line up <all> instructions."}});
        const auto may_change_tip = may_change->toolTip();
        const auto may_change_full = path + ": " + may_change->text();
        auto* unfinished = f.window->findChild<QToolButton*>("workspace_diffMayChange");
        QTRY_VERIFY(unfinished && unfinished->isVisible() && unfinished->text() == may_change_full);

        // Wait for the Project layouts with both pills before shrinking. The Symbol page's previous minimum
        // can otherwise leave the window wide enough that the entire path fits.
        constexpr int narrow_width = 700;
        QTRY_VERIFY2(f.window->minimumWidth() <= narrow_width && f.window->minimumSizeHint().width() <= narrow_width,
                     qPrintable(QString("Project minimum width %1 (hint %2)").arg(f.window->minimumWidth())
                                .arg(f.window->minimumSizeHint().width())));
        f.window->resize(narrow_width, f.window->height());
        QTRY_COMPARE(f.window->width(), narrow_width);
        const auto check = [&](QToolButton* pill, const QString& full, const QString& suffix, const QString& explanation) {
            QTRY_VERIFY2(pill->width() < pill->sizeHint().width(),
                         qPrintable(QString("Window %1 (min %2); pill %3 of %4; draws %5")
                            .arg(f.window->width()).arg(f.window->minimumWidth()).arg(pill->width())
                            .arg(pill->sizeHint().width()).arg(pill_text_drawn(*pill, pill->width()))));
            const auto drawn = pill_text_drawn(*pill, pill->width());
            QStyleOptionToolButton option;
            option.initFrom(pill);
            option.text = drawn;
            option.toolButtonStyle = Qt::ToolButtonTextOnly;
            option.subControls = QStyle::SC_ToolButton;
            const auto area = pill->style()->subControlRect(QStyle::CC_ToolButton, &option, QStyle::SC_ToolButton, pill).size();
            const auto glyphs = pill->fontMetrics().tightBoundingRect(drawn).size();
            const auto measurement = QString("Pill %1 of %2; label %3x%4; glyphs %5x%6; draws '%7'")
                .arg(pill->width()).arg(pill->sizeHint().width()).arg(area.width()).arg(area.height())
                .arg(glyphs.width()).arg(glyphs.height()).arg(drawn);
            qInfo().noquote() << measurement;
            QVERIFY2(drawn != full && drawn.endsWith(suffix), qPrintable(measurement));
            QVERIFY2(glyphs.width() <= area.width() && glyphs.height() <= area.height(), qPrintable(measurement));
            QVERIFY(pill->toolTip().contains(full) && pill->toolTip().contains(explanation));
            QCOMPARE(pill->accessibleName(), full);
        };
        check(changed, change_full, " object changed", "press F5");
        check(unfinished, may_change_full, " may change: comparison unfinished", may_change_tip);
    }
    void pill_context_distinguishes_duplicate_object_paths()
    {
        try
        {
            ws::Fixture f(false, true);
            f.open();
            f.ready();
            // The page is settled, name fixes included, so nothing hides the chip again after the test shows it.
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*f.window->symbol_page()), 15000);
            auto *chip = f.window->findChild<QLabel *>("diffChipObjectChanged");
            QVERIFY(chip);
            chip->show();
            QTRY_VERIFY_WITH_TIMEOUT(f.window->findChild<QToolButton *>("workspace_diffChipObjectChanged"), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(
                f.window->findChild<QToolButton *>("workspace_diffChipObjectChanged")->text().contains("one/item.obj"),
                15000);
            QJsonObject peer;
            for (const auto &value : f.context->project_scores()->frame()->symbols)
            {
                const auto row = value.toObject();
                if (row["input"] == "two/item.obj" && row["kind"] == "code")
                {
                    peer = row;
                    break;
                }
            }
            QVERIFY(!peer.isEmpty());
            f.window->open_row(f.context->project_scores()->row(peer));
            f.ready();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*f.window->symbol_page()), 15000);
            chip->show();
            QTRY_VERIFY_WITH_TIMEOUT(
                f.window->findChild<QToolButton *>("workspace_diffChipObjectChanged")->text().contains("two/item.obj"),
                15000);
            auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
            tree->setCurrentIndex(
                static_cast<ObjectTreeFilter *>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
            f.window->findChild<QAction *>("workspaceOpenObject")->trigger();
            chip->show();
            QTest::qWait(150);
            QVERIFY(
                f.window->findChild<QToolButton *>("workspace_diffChipObjectChanged")->text().contains("two/item.obj"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void size_shortcuts_and_find_restore_the_tree()
    {
        try
        {
            ws::Fixture f;
            f.open();
            f.ready();
            auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
            QVERIFY(tree->parentWidget()->isHidden());
            QVERIFY(f.window->findChild<QToolButton *>("workspaceSize2")->toolTip().contains("Ctrl+3"));
            QTest::keyClick(f.window.get(), Qt::Key_2, Qt::ControlModifier);
            QCOMPARE(f.window->size(), DiffWorkspace::Object);
            QVERIFY(!tree->parentWidget()->isHidden());
            QTest::keyClick(f.window.get(), Qt::Key_3, Qt::ControlModifier);
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QVERIFY(tree->parentWidget()->isHidden());
            QTest::keyClick(f.window.get(), Qt::Key_F, Qt::ControlModifier);
            QTRY_VERIFY_WITH_TIMEOUT(!tree->parentWidget()->isHidden(), 15000);
            QCOMPARE(f.window->focusWidget(), f.window->findChild<QLineEdit *>("workspaceFilter"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void next_symbol_keeps_breadcrumb_current()
    {
        try
        {
            ws::Fixture f;
            f.open();
            f.ready();
            auto *next = f.window->findChild<QAction *>("diffNextSymbolAction");
            QVERIFY(next && next->isEnabled());
            next->trigger();
            QTRY_COMPARE_WITH_TIMEOUT(f.window->findChild<QLabel *>("diffBaseName")->text(), QString("_External"),
                                      15000);
            QTRY_VERIFY_WITH_TIMEOUT(f.window->findChild<QLabel *>("workspaceBreadcrumb")->text().contains("_External"),
                                     15000);
            QVERIFY(f.window->findChild<QLabel *>("workspaceBreadcrumb")->text().contains("2 of 2"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void mapper_diff_actions_open_the_requested_size()
    {
        MainWindow mapper;
        const auto open = [&mapper](const char *name) {
            mapper.findChild<QAction *>(name)->trigger();
            return mapper.comparison_workspace();
        };
        auto *workspace = open("mapperComparison");
        QVERIFY(workspace);
        QCOMPARE(workspace->size(), DiffWorkspace::Project);
        QCOMPARE(open("showDiffAction"), workspace);
        QCOMPARE(workspace->size(), DiffWorkspace::Symbol);
        QVERIFY(workspace->symbol_page()->isVisible());
        QCOMPARE(open("showImageDiffAction"), workspace);
        QCOMPARE(workspace->size(), DiffWorkspace::Project);
        QCOMPARE(open("showLinkedDiffAction"), workspace);
        QCOMPARE(workspace->size(), DiffWorkspace::LinkedExe);
        QCOMPARE(mapper.comparison_workspace(), workspace);

        QTemporaryDir directory;
        testing::DiffFixture data(native_path(directory.path()));
        mapper.open_project(ws::path(data.root), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.activate_symbol("entry", Rva{0x1000});
        QCOMPARE(open("showDiffAction"), workspace);
        QCOMPARE(workspace->size(), DiffWorkspace::Symbol);
        QVERIFY(workspace->findChild<SymbolPage *>()->isVisible());
    }
    void project_opens_at_the_expected_window_data()
    {
        QTest::addColumn<QString>("key");
        QTest::newRow("objects-folder") << QString("objects_folder");
        QTest::newRow("old-key") << QString("rebuilt_root");
        QTest::newRow("no-objects-folder") << QString{};
    }
    void project_opens_at_the_expected_window()
    {
        QFETCH(QString, key);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture data(native_path(directory.path()));
        const auto project = native_path(directory.path()) / "open-project";
        if (!key.isEmpty())
            data.project.diff_configuration =
                parse_diff_configuration({{"diff.toml", key.toStdString() + "='..'\n"}});
        save_project_new(data.project, project);

        MainWindow mapper;
        mapper.show();
        mapper.open_project(ws::path(project), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* workspace = mapper.comparison_workspace();
        if (key.isEmpty()) {
            QVERIFY(mapper.isVisible());
            QVERIFY(!workspace);
        } else {
            QVERIFY(workspace);
            QCOMPARE(workspace->size(), DiffWorkspace::Project);
            QVERIFY(workspace->isVisible());
            QVERIFY(!mapper.isVisible());
        }
    }
    void view_switches_windows_without_moving_either_selection()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture data(native_path(directory.path()), true);
        const auto project = native_path(directory.path()) / "open-project";
        data.project.diff_configuration = parse_diff_configuration({{"diff.toml", "objects_folder='..'\n"}});
        save_project_new(data.project, project);
        MainWindow mapper;
        mapper.show();
        mapper.open_project(ws::path(project), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().has_image && !mapper.session().busy(), 15000);
        auto *workspace = mapper.comparison_workspace();
        QVERIFY(workspace && workspace->isVisible() && !mapper.isVisible());
        const auto view_action = [](QMainWindow &window, const QString &text) -> QAction * {
            for (auto *entry : window.menuBar()->actions())
                if (entry->text() == "View" && entry->menu())
                    for (auto *action : entry->menu()->actions())
                        if (action->text() == text)
                            return action;
            return nullptr;
        };
        auto *show_mapper = view_action(*workspace, "Mapper");
        auto *comparison = view_action(mapper, "Comparison");
        QVERIFY(show_mapper && show_mapper->isEnabled() && show_mapper->shortcut().isEmpty());
        QVERIFY(comparison && comparison->isEnabled() && comparison->shortcut().isEmpty());
        auto *header = workspace->findChild<QToolButton *>("workspaceShowMapper");
        QVERIFY(header && header->text() == "Mapper");
        auto *original = workspace->findChild<QAction *>("imageDiffShowOriginal");
        QVERIFY(original && !original->isEnabled());
        mapper.navigate(Rva{0x2000});
        QTRY_COMPARE(mapper.session().page().requested.value, 0x2000u);
        show_mapper->trigger();
        QTRY_VERIFY(mapper.isVisible());
        QCOMPARE(mapper.session().page().requested.value, 0x2000u);
        QVERIFY(mapper.close());
        QVERIFY(!mapper.isVisible() && workspace->isVisible());
        header->click();
        QTRY_VERIFY(mapper.isVisible());
        QCOMPARE(mapper.session().page().requested.value, 0x2000u);

        workspace->open_mapper_selection({}, {});
        QCOMPARE(workspace->size(), DiffWorkspace::Object);
        QCOMPARE(view_action(*workspace, "Mapper"), show_mapper);
        workspace->set_size(DiffWorkspace::LinkedExe);
        QCOMPARE(view_action(*workspace, "Mapper"), show_mapper);
        workspace->open_mapper_selection("entry", "unit");
        QCOMPARE(view_action(*workspace, "Mapper"), show_mapper);
        auto *symbol = workspace->symbol_page();
        auto *rows = symbol->findChild<QTableView *>("diffRows");
        QVERIFY(rows);
        symbol->compare_with(ws::path(data.object_path), "entry");
        ws::active();
        QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(), 2, 15000);
        rows->setCurrentIndex(rows->model()->index(1, 0));
        const auto selected = rows->currentIndex();
        mapper.navigate(Rva{0x2000});
        QTRY_COMPARE(mapper.session().page().requested.value, 0x2000u);
        auto *listing = mapper.findChild<QTableView *>("listingView");
        QVERIFY(listing);
        QTRY_VERIFY(listing->currentIndex().isValid());
        const auto cursor = listing->currentIndex();
        mapper.showMinimized();
        show_mapper->trigger();
        QTRY_VERIFY(mapper.isVisible() && !mapper.isMinimized());
        QCOMPARE(mapper.session().page().requested.value, 0x2000u);
        QCOMPARE(listing->currentIndex(), cursor);
        workspace->showMinimized();
        comparison->trigger();
        QTRY_VERIFY(workspace->isVisible() && !workspace->isMinimized());
        QCOMPARE(mapper.comparison_workspace(), workspace);
        QCOMPARE(workspace->size(), DiffWorkspace::Symbol);
        QCOMPARE(rows->currentIndex(), selected);
    }
    void workspace_and_hidden_mapper_share_lifetime_without_affecting_other_projects()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        const auto first_root = root / "first-project";
        const auto second_root = root / "second-project";
        testing::DiffFixture data(root);
        data.project.diff_configuration = parse_diff_configuration({{"diff.toml", "objects_folder='..'\n"}});
        save_project_new(data.project, first_root);
        save_project_new(data.project, second_root);
        MainWindow first, second;
        first.show();
        second.show();
        first.open_project(ws::path(first_root), ws::path(data.image_path));
        second.open_project(ws::path(second_root), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(first.session().info().loaded && !first.session().busy() &&
                                     second.session().info().loaded && !second.session().busy(), 15000);
        QCOMPARE(QDir::fromNativeSeparators(second.session().info().root), QDir::fromNativeSeparators(ws::path(second_root)));
        QPointer<DiffWorkspace> a = first.comparison_workspace();
        QPointer<DiffWorkspace> b = second.comparison_workspace();
        QVERIFY(a && b && a != b);
        for (const auto& [workspace, mapper] : {std::pair{a.data(), &first}, std::pair{b.data(), &second}}) {
            QVERIFY(workspace->isVisible() && !mapper->isVisible());
            QCOMPARE(workspace->windowType(), Qt::Window);
            QVERIFY(!workspace->parentWidget());
            QVERIFY(!workspace->windowHandle()->transientParent());
            QVERIFY(!(workspace->windowFlags() & Qt::WindowStaysOnTopHint));
#ifdef _WIN32
            if (QGuiApplication::platformName() == QStringLiteral("windows")) {
                const auto handle = reinterpret_cast<HWND>(workspace->winId());
                QVERIFY(!(GetWindowLongPtrW(handle, GWL_EXSTYLE) & (WS_EX_TOOLWINDOW | WS_EX_TOPMOST)));
                QVERIFY(!GetWindow(handle, GW_OWNER));
            }
#endif
        }
        auto* mapper_raw = first.findChild<QAction*>("showRawNamesAction");
        auto* diff_raw = a->findChild<QAction*>("showRawNamesAction", Qt::FindDirectChildrenOnly);
        QVERIFY(mapper_raw && diff_raw);
        mapper_raw->setChecked(true);
        QVERIFY(diff_raw->isChecked());
        diff_raw->setChecked(false);
        QVERIFY(!mapper_raw->isChecked());
        a->findChild<QToolButton*>("workspaceShowMapper")->click();
        QVERIFY(first.isVisible() && a->isVisible() && !second.isVisible());
        first.hide();
        QVERIFY(a->close());
        QTRY_VERIFY(!a && first.isVisible());
        QCOMPARE(QDir::fromNativeSeparators(first.session().info().root), QDir::fromNativeSeparators(ws::path(first_root)));
        QVERIFY(b->isVisible() && !second.isVisible());
        QVERIFY(second.close());
        QTRY_VERIFY(!b && !second.isVisible());
        QVERIFY(first.isVisible());
    }
    void peer_window_z_order_on_isolated_win32_desktop()
    {
#ifdef _WIN32
        const auto desktop_name = qEnvironmentVariable("DIFFZILLA_ISOLATED_WIN32_DESKTOP");
        if (desktop_name.isEmpty() || QGuiApplication::platformName() != "windows")
            QSKIP("Requires an isolated inactive native desktop");
        const auto desktop = GetThreadDesktop(GetCurrentThreadId());
        wchar_t actual[256]{};
        DWORD required = 0;
        QVERIFY(GetUserObjectInformationW(desktop, UOI_NAME, actual, sizeof(actual), &required));
        QCOMPARE(QString::fromWCharArray(actual), desktop_name);
        const auto input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
        if (input) {
            const auto close = qScopeGuard([input] { CloseDesktop(input); });
            wchar_t name[256]{};
            QVERIFY(GetUserObjectInformationW(input, UOI_NAME, name, sizeof(name), &required));
            QVERIFY(QString::fromWCharArray(name) != desktop_name);
        }
        MainWindow mapper;
        mapper.show();
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto* workspace = mapper.comparison_workspace();
        QVERIFY(workspace && workspace->isVisible());
        const auto a = reinterpret_cast<HWND>(mapper.winId());
        const auto b = reinterpret_cast<HWND>(workspace->winId());
        for (const auto window : {a, b}) {
            QVERIFY(!GetWindow(window, GW_OWNER));
            QVERIFY(!(GetWindowLongPtrW(window, GWL_EXSTYLE) & (WS_EX_TOOLWINDOW | WS_EX_TOPMOST)));
        }
        const auto above = [](HWND first, HWND second) {
            for (auto next = GetWindow(second, GW_HWNDPREV); next; next = GetWindow(next, GW_HWNDPREV))
                if (next == first) return true;
            return false;
        };
        QTRY_VERIFY(above(b, a));
        workspace->findChild<QToolButton*>("workspaceShowMapper")->click();
        QTRY_VERIFY(above(a, b));
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        QTRY_VERIFY(above(b, a));
        auto* open_settings = workspace->findChild<QToolButton*>("workspaceSettings");
        open_settings->click();
        const auto* settings = mapper.findChild<QDialog*>("settingsWindow");
        QVERIFY(settings && settings->isVisible());
        const auto settings_window = reinterpret_cast<HWND>(settings->winId());
        QVERIFY(IsWindowVisible(settings_window));
        QVERIFY(mapper.close());
        QVERIFY(!IsWindowVisible(a) && IsWindowVisible(b));
        workspace->findChild<QToolButton*>("workspaceShowMapper")->click();
        QVERIFY(mapper.isVisible());
        const auto reopened = reinterpret_cast<HWND>(mapper.winId());
        qInfo() << "Revealed mapper: same HWND" << (reopened == a) << "native visibility"
                << bool(IsWindowVisible(reopened)) << "above comparison" << above(reopened, b);
        QTRY_VERIFY(IsWindowVisible(reopened) && above(reopened, b));
        open_settings->click();
        QCOMPARE(mapper.findChild<QDialog*>("settingsWindow"), settings);
        QVERIFY(IsWindowVisible(reinterpret_cast<HWND>(settings->winId())));
        qInfo() << "Native peer stacking passed; desktop inactive; OS foreground and shell taskbar not exercised";
#else
        QSKIP("Requires Windows");
#endif
    }
    void symbol_navigation_separates_instruction_target_and_passive_follow()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture data(native_path(directory.path()), true);
        MainWindow mapper;
        mapper.open_project(ws::path(data.root), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().has_image && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto* workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        workspace->open_mapper_selection("entry", "unit");
        auto* symbol = workspace->symbol_page();
        auto* rows = symbol->findChild<QTableView*>("diffRows");
        auto* show_instruction = symbol->findChild<QAction*>("diffShowInMapper");
        auto* show_target = symbol->findChild<QAction*>("diffShowOperandInMapper");
        QVERIFY(rows && show_instruction && show_target);
        symbol->compare_with(ws::path(data.object_path), "entry");
        ws::active();
        QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(), 2, 15000);
        const auto before_dismissal = rows->currentIndex();
        QVERIFY(mapper.close());
        QVERIFY(!mapper.isVisible() && workspace->isVisible());
        QCOMPARE(rows->currentIndex(), before_dismissal);

        rows->setCurrentIndex(rows->model()->index(0, 0));
        rows->setCurrentIndex(rows->model()->index(1, 0)); // ret: no operand destination
        QTRY_COMPARE(mapper.session().page().requested.value, 0x1005u);
        QVERIFY(!show_target->isVisible() && !show_target->isEnabled());
        QVERIFY(!mapper.isVisible());
        rows->setCurrentIndex(rows->model()->index(0, 0)); // mov eax, [0x402000]
        QTRY_VERIFY(show_target->isVisible() && show_target->isEnabled());
        QVERIFY(show_target->text().startsWith("Show target in mapper:"));
        QVERIFY(show_target->text().contains("00402000"));
        QVERIFY(!mapper.isVisible());

        auto* model = static_cast<DiffModel*>(rows->model());
        model->selected_field = 1; // Relocation field at 0x401001, not either navigation destination.
        show_target->trigger();
        QTRY_COMPARE(mapper.session().page().requested.value, 0x2000u);
        QVERIFY(mapper.isVisible() && workspace->isVisible());
        auto* listing = mapper.findChild<QTableView*>("listingView");
        QVERIFY(listing && listing->isColumnHidden(5));
        const auto at = listing->currentIndex().row();
        QVERIFY(at >= 0);
        QCOMPARE(listing->model()->index(at, 2).data().toString(), QString("Gap"));
        QVERIFY(listing->model()->index(at, 3).data().toString().contains("External"));
        QVERIFY(listing->model()->index(at, 6).data().toString().isEmpty());
        QCOMPARE(mapper.session().info().modules.size(), 1);

        workspace->activateWindow();
        QTRY_VERIFY(workspace->isActiveWindow());
        rows->setCurrentIndex(rows->model()->index(1, 0));
        QTRY_COMPARE(mapper.session().page().requested.value, 0x1005u);
        QVERIFY(workspace->isActiveWindow() && mapper.isVisible());
        rows->setCurrentIndex(rows->model()->index(0, 0));
        model->selected_field = 1;
        QVERIFY(mapper.close());
        QVERIFY(show_instruction->isEnabled());
        QCOMPARE(show_instruction->text(), QString("Show instruction in mapper"));
        show_instruction->trigger();
        QTRY_COMPARE(mapper.session().page().requested.value, 0x1000u);
        QVERIFY(mapper.isVisible());
        QVERIFY(mapper.close());
        workspace->findChild<QToolButton*>("workspaceShowMapper")->click();
        QVERIFY(mapper.isVisible());
        QVERIFY(mapper.close());
        workspace->raise();
        workspace->activateWindow();
        rows->setFocus();
        QTRY_VERIFY(workspace->isActiveWindow());
        QTest::keyClick(rows, Qt::Key_M, Qt::ControlModifier);
        QTRY_VERIFY(mapper.isVisible());
        QTRY_COMPARE(mapper.session().page().requested.value, 0x1000u);
    }
    void symbol_navigation_uses_original_addressing_not_an_in_range_number()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        const auto pe_path = root / "original.exe", objects = root / "objects", mapping = root / "project";
        QVERIFY(std::filesystem::create_directory(objects));
        const auto obj_path = objects / "rebuilt.obj";
        testing::SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto bytes = builder.build();
        const std::vector<std::byte> body{
            std::byte{0xb8}, std::byte{0}, std::byte{0x20}, std::byte{0x40}, std::byte{0}, // mov eax,0x402000
            std::byte{0x8b}, std::byte{0x80}, std::byte{0}, std::byte{0x20}, std::byte{0x40}, std::byte{0}, // mov eax,[eax+0x402000]
            std::byte{0xe8}, std::byte{0x20}, std::byte{0}, std::byte{0}, std::byte{0}, // call 0x401030
            std::byte{0xc7}, std::byte{0x05}, std::byte{0}, std::byte{0x20}, std::byte{0x40}, std::byte{0},
            std::byte{4}, std::byte{0x20}, std::byte{0x40}, std::byte{0}, // mov [Label], offset Label+4
            std::byte{0xc7}, std::byte{0x05}, std::byte{0}, std::byte{0x20}, std::byte{0x40}, std::byte{0},
            std::byte{0}, std::byte{0x30}, std::byte{0x40}, std::byte{0}, // mov [0x402000], 0x403000
            std::byte{0xc3}};
        std::ranges::copy(body, bytes.begin() + 0x200);
        auto project = create_project(parse_pe(bytes), "Navigation fixture", "original.exe");
        const auto text_section = std::ranges::find(project.sections, Rva{0x1000}, &LogicalSection::start);
        const auto data_section = std::ranges::find(project.sections, Rva{0x2000}, &LogicalSection::start);
        QVERIFY(text_section != project.sections.end() && data_section != project.sections.end());
        project.modules = {{"unit", "Unit", "rebuilt.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", text_section->id, Rva{0x1000}, body.size(), SectionKind::Code, 1},
                                 {"data", "unit", data_section->id, Rva{0x2000}, 8, SectionKind::ReadOnlyData, 4}};
        project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, body.size()},
                           {"label", "Label", {}, "data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data, 8}};
        project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='rebuilt.obj'\n"}});
        project.references = {{"first", "code", Rva{0x1012}, RelocationKind::Dir32, "label", 0, Rva{0x2000}},
                              {"second", "code", Rva{0x1016}, RelocationKind::Dir32, "label", 4, Rva{0x2004}}};
        save_project_new(project, mapping);
        const auto write = [](const auto& path, const auto& buffer) {
            std::ofstream file(path, std::ios::binary);
            file.exceptions(std::ios::badbit | std::ios::failbit);
            file.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        };
        write(pe_path, bytes);
        const Section code{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
        write(obj_path, emit_coff(ExportPlan({code}, {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function,
                                                     DefinedSymbol{"text", 0}, static_cast<std::uint32_t>(body.size())},
                                                    {"label", "Label", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}}},
                                                   {{"guess1", "text", 1, RelocationKind::Dir32, "label", 0},
                                                    {"guess2", "text", 7, RelocationKind::Dir32, "label", 0},
                                                    {"first", "text", 0x12, RelocationKind::Dir32, "label", 0},
                                                    {"second", "text", 0x16, RelocationKind::Dir32, "label", 4}})).bytes);
        ws::previously_written(obj_path);

        MainWindow mapper;
        mapper.open_project(ws::path(mapping), ws::path(pe_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().has_image && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto* workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        ws::active();
        QVERIFY(QTest::qWaitFor([&] { return static_cast<bool>(workspace->frame()); }, 5000));
        const auto frame = workspace->frame();
        QJsonObject entry;
        for (const auto& value : frame->symbols)
            if (const auto row = value.toObject(); row["name"] == "Entry" && row["symbol_id"] == "entry") {
                entry = row;
                break;
            }
        QVERIFY(!entry.isEmpty());
        QCOMPARE(entry.value("observed_references").toInt(), 2);
        const auto comparison = mapper.project_context()->project_scores()->row(frame, entry);
        QVERIFY(comparison && entry.value("strict_percent").isDouble());
        workspace->open_row(comparison);
        auto* symbol = workspace->symbol_page();
        auto* rows = symbol->findChild<QTableView*>("diffRows");
        auto* target = symbol->findChild<QAction*>("diffShowOperandInMapper");
        QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(), 6, 15000);
        for (int row : {0, 1}) {
            rows->setCurrentIndex(rows->model()->index(row, 0));
            QVERIFY(!target->isVisible() && !target->isEnabled());
        }
        rows->setCurrentIndex(rows->model()->index(2, 0));
        QVERIFY(target->isVisible() && target->isEnabled());
        target->trigger();
        QTRY_COMPARE(mapper.session().page().requested.value, 0x1030u);

        const auto both = rows->model()->index(3, 0);
        rows->setCurrentIndex(both);
        QVERIFY(!target->isVisible()); // Without an operand hit the row is ambiguous.
        rows->scrollTo(both);
        auto* delegate = static_cast<DiffDelegate*>(rows->itemDelegate());
        const auto rect = rows->visualRect(both);
        const auto field_point = [&](std::uint32_t offset) {
            for (int x = rect.left(); x < rect.right(); ++x) {
                const QPoint point{x, rect.center().y()};
                const auto* token = delegate->token_at(both, point);
                if (token && token->text == "Label" && token->field == offset) return point;
            }
            return QPoint{-1, -1};
        };
        const auto first = field_point(0x12), second = field_point(0x16);
        QVERIFY(rect.contains(first) && rect.contains(second) && first != second);
        const auto menu_hit = [&](const QPoint& point, bool choose, QContextMenuEvent::Reason reason = QContextMenuEvent::Mouse) {
            bool opened = false, available = false;
            QTimer::singleShot(0, workspace, [&] {
                if (auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget())) {
                    opened = true;
                    available = menu->actions().contains(target) && target->isEnabled();
                    if (available && choose)
                        QTest::mouseClick(menu, Qt::LeftButton, {}, menu->actionGeometry(target).center());
                    else menu->close();
                }
            });
            QContextMenuEvent event(reason, point, rows->viewport()->mapToGlobal(point));
            QApplication::sendEvent(rows->viewport(), &event);
            QApplication::processEvents();
            return std::pair{opened, available};
        };
        QTest::mouseClick(rows->viewport(), Qt::LeftButton, {}, first);
        QVERIFY(target->isVisible() && target->text().contains("00402000"));
        QCOMPARE(menu_hit(second, true), (std::pair{true, true}));
        QTRY_COMPARE(mapper.session().page().requested.value, 0x2004u);
        QCOMPARE(menu_hit(first, true), (std::pair{true, true}));
        QTRY_COMPARE(mapper.session().page().requested.value, 0x2000u);
        QCOMPARE(menu_hit(rect.topLeft() + QPoint(1, rect.height() / 2), false), (std::pair{true, false}));
        const QPoint blank{rect.center().x(), rows->viewport()->height() - 1};
        QVERIFY(!rows->indexAt(blank).isValid());
        QCOMPARE(menu_hit(blank, false), (std::pair{false, false}));
        const auto negative = rows->visualRect(rows->model()->index(1, 0)).center();
        QCOMPARE(menu_hit(negative, false), (std::pair{true, false}));

        const auto raw = rows->model()->index(4, 0);
        rows->scrollTo(raw);
        const auto raw_rect = rows->visualRect(raw);
        const auto number_point = [&](std::string_view value) {
            for (int x = raw_rect.left(); x < raw_rect.right(); ++x) {
                const QPoint point{x, raw_rect.center().y()};
                const auto* token = delegate->token_at(raw, point);
                if (token && token->kind == diff::TokenKind::Number && token->text == value && !token->field) return point;
            }
            return QPoint{-1, -1};
        };
        const auto memory = number_point("0x402000"), literal = number_point("0x403000");
        QVERIFY(raw_rect.contains(memory) && raw_rect.contains(literal));
        QCOMPARE(menu_hit(literal, false), (std::pair{true, false}));
        QTest::mouseClick(rows->viewport(), Qt::LeftButton, {}, literal);
        QVERIFY(!target->isVisible() && !target->isEnabled());
        QCOMPARE(menu_hit(literal, false, QContextMenuEvent::Keyboard), (std::pair{true, true}));
        QVERIFY(target->text().contains("00402000"));
        QCOMPARE(menu_hit(raw_rect.topLeft() + QPoint(1, raw_rect.height() / 2), false), (std::pair{true, true}));
        QCOMPARE(menu_hit(memory, true), (std::pair{true, true}));
        QTRY_COMPARE(mapper.session().page().requested.value, 0x2000u);
        QCOMPARE(menu_hit(second, false), (std::pair{true, true}));
        QCOMPARE(menu_hit(second, false, QContextMenuEvent::Keyboard), (std::pair{true, false}));
    }
    // A field read from the original's bytes is drawn apart from a mapped reference, and Mapping > Add the missing
    // references adds it after a preview, as one step that Undo removes.
    void missing_references_preview_apply_and_undo()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        const auto pe_path = root / "original.exe", objects = root / "objects", mapping = root / "project";
        QVERIFY(std::filesystem::create_directory(objects));
        const auto obj_path = objects / "rebuilt.obj";
        testing::SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto bytes = builder.build();
        const std::vector<std::byte> body{
            std::byte{0xb8}, std::byte{0}, std::byte{0x20}, std::byte{0x40}, std::byte{0}, // mov eax,0x402000
            std::byte{0x8b}, std::byte{0x80}, std::byte{0}, std::byte{0x20}, std::byte{0x40}, std::byte{0}, // mov eax,[eax+0x402000]
            std::byte{0xc3}};
        std::ranges::copy(body, bytes.begin() + 0x200);
        auto project = create_project(parse_pe(bytes), "Missing references fixture", "original.exe");
        const auto text_section = std::ranges::find(project.sections, Rva{0x1000}, &LogicalSection::start);
        const auto data_section = std::ranges::find(project.sections, Rva{0x2000}, &LogicalSection::start);
        QVERIFY(text_section != project.sections.end() && data_section != project.sections.end());
        project.modules = {{"unit", "Unit", "rebuilt.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", text_section->id, Rva{0x1000}, body.size(), SectionKind::Code, 1},
                                 {"data", "unit", data_section->id, Rva{0x2000}, 8, SectionKind::ReadOnlyData, 4}};
        project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, body.size()},
                           {"label", "Label", {}, "data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data, 8}};
        project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='rebuilt.obj'\n"}});
        save_project_new(project, mapping);
        const auto write = [](const auto& path, const auto& buffer) {
            std::ofstream file(path, std::ios::binary);
            file.exceptions(std::ios::badbit | std::ios::failbit);
            file.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        };
        write(pe_path, bytes);
        const Section code{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
        write(obj_path, emit_coff(ExportPlan({code}, {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function,
                                                     DefinedSymbol{"text", 0}, static_cast<std::uint32_t>(body.size())},
                                                    {"label", "Label", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}}},
                                                   {{"guess1", "text", 1, RelocationKind::Dir32, "label", 0},
                                                    {"guess2", "text", 7, RelocationKind::Dir32, "label", 0}})).bytes);
        ws::previously_written(obj_path);

        MainWindow mapper;
        mapper.open_project(ws::path(mapping), ws::path(pe_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().has_image && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto* workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        ws::active();
        QVERIFY(QTest::qWaitFor([&] { return static_cast<bool>(workspace->frame()); }, 5000));
        const auto frame = workspace->frame();
        QJsonObject entry;
        for (const auto& value : frame->symbols)
            if (const auto row = value.toObject(); row["symbol_id"] == "entry") entry = row;
        QCOMPARE(entry.value("observed_references").toInt(), 2);
        const auto comparison = mapper.project_context()->project_scores()->row(frame, entry);
        QVERIFY(comparison);
        workspace->open_row(comparison);
        auto* symbol = workspace->symbol_page();
        auto* rows = symbol->findChild<QTableView*>("diffRows");
        // The status line sits in the Details dock, which belongs to the workspace window.
        auto* status = symbol->window()->findChild<QLabel*>("diffStatus");
        auto* add = symbol->findChild<QAction*>("diffAddMissingReferences");
        QVERIFY(rows);
        QVERIFY(status);
        QVERIFY(add);
        QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(), 3, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("2 references read from the bytes are not in the mapping"), 15000);

        // The original's target is marked; your side and the row's plain text say where it came from.
        const auto original = rows->model()->index(0, 0), yours = rows->model()->index(0, 1);
        QVERIFY(rows->model()->data(original, Qt::DisplayRole).toString().contains("Label (from bytes)"));
        QVERIFY(rows->model()->data(original, Qt::ToolTipRole).toString().contains("Read from the original's bytes. The mapping has no reference here."));
        QVERIFY(!rows->model()->data(yours, Qt::ToolTipRole).toString().contains("Read from the original's bytes."));
        rows->scrollTo(original);
        auto* delegate = static_cast<DiffDelegate*>(rows->itemDelegate());
        const auto marked = [&](const QModelIndex& index) {
            const auto rect = rows->visualRect(index);
            for (int x = rect.left(); x < rect.right(); ++x)
                if (const auto* token = delegate->token_at(index, QPoint(x, rect.center().y())); token && token->text == "Label")
                    return std::optional(token->observed);
            return std::optional<bool>{};
        };
        QCOMPARE(marked(original), std::optional(true));
        QCOMPARE(marked(yours), std::optional(false));

        // Preview, then cancel: nothing changes.
        QVERIFY(add->isEnabled());
        const auto generation = mapper.session().info().generation;
        int previews = 0;
        bool cancel = true;
        QTimer review;
        review.setInterval(20);
        connect(&review, &QTimer::timeout, &review, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog || dialog->objectName() != "diffMissingReferences") return;
            auto* summary = dialog->findChild<QLabel*>("diffMissingReferencesSummary");
            auto* list = dialog->findChild<QPlainTextEdit*>("diffMissingReferencesList");
            auto* buttons = dialog->findChild<QDialogButtonBox*>();
            QVERIFY(summary && list && buttons);
            QVERIFY(summary->text().contains("2 point where your relocation points"));
            QVERIFY(list->toPlainText().contains("+1 → Label") && list->toPlainText().contains("+7 → Label"));
            QVERIFY(!list->toPlainText().contains("Left out"));
            QCOMPARE(buttons->button(QDialogButtonBox::Ok)->text(), QString("Add 2 references"));
            ++previews;
            cancel ? dialog->reject() : buttons->button(QDialogButtonBox::Ok)->click();
        });
        review.start();
        add->trigger();
        QCOMPARE(previews, 1);
        QCOMPARE(mapper.session().info().generation, generation);
        QVERIFY(!mapper.session().info().can_undo);

        // Apply: one undo step, and the page compares again without the observed fields.
        cancel = false;
        add->trigger();
        review.stop();
        QCOMPARE(previews, 2);
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().can_undo && !mapper.session().busy(), 15000);
        QCOMPARE(mapper.session().info().undo_label, QString("Add 2 missing references to Entry"));
        QTRY_VERIFY_WITH_TIMEOUT(!status->text().contains("read from the bytes") && status->text().contains("100.00% strict"), 30000);
        QVERIFY(!add->isEnabled());

        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().info().can_undo && !mapper.session().busy(), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("2 references read from the bytes are not in the mapping"), 30000);
        QVERIFY(add->isEnabled());
    }
    void data_navigation_requires_independent_original_evidence_data()
    {
        QTest::addColumn<int>("evidence");
        QTest::newRow("rebuilt-only") << 0;
        QTest::newRow("mapping") << 1;
        QTest::newRow("highlow") << 2;
        QTest::newRow("highadj-extra-word") << 3;
    }
    void data_navigation_requires_independent_original_evidence()
    {
        QFETCH(int, evidence);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        const auto pe_path = root / "original.exe", objects = root / "objects", mapping = root / "project";
        QVERIFY(std::filesystem::create_directory(objects));
        const auto obj_path = objects / "rebuilt.obj";
        testing::SyntheticPe pe;
        pe.imports = pe.declare_table = false;
        auto bytes = pe.build();
        testing::put32(bytes, pe.at(0x2000), 0x403000);
        if (evidence >= 2) {
            const auto dir = pe.directories + 5 * 8;
            testing::put32(bytes, dir, 0x2080);
            testing::put32(bytes, dir + 4, 12);
            testing::put32(bytes, pe.at(0x2080), 0x2000);
            testing::put32(bytes, pe.at(0x2084), 12);
            testing::put16(bytes, pe.at(0x2088), evidence == 2 ? 0x3000 : 0x4004);
            testing::put16(bytes, pe.at(0x208a), evidence == 2 ? 0 : 0x3000);
        }
        auto project = create_project(parse_pe(bytes), "Data navigation fixture", "original.exe");
        const auto section = [&](std::uint32_t rva) {
            return std::ranges::find(project.sections, Rva{rva}, &LogicalSection::start);
        };
        QVERIFY(section(0x2000) != project.sections.end() && section(0x3000) != project.sections.end());
        project.modules = {{"unit", "Unit", "rebuilt.obj", "modules/unit.toml"}};
        project.contributions = {{"data", "unit", section(0x2000)->id, Rva{0x2000}, 4, SectionKind::ReadOnlyData, 4},
                                 {"destination", "unit", section(0x3000)->id, Rva{0x3000}, 4, SectionKind::Data, 4}};
        project.symbols = {{"ptr", "Pointer", {}, "data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data, 4},
                           {"dst", "Destination", {}, "destination", Rva{0x3000}, SymbolBinding::External, SymbolKind::Data, 4}};
        project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='rebuilt.obj'\n"}});
        if (evidence == 1)
            project.references = {{"fix", "data", Rva{0x2000}, RelocationKind::Dir32, "dst", 0, Rva{0x3000}}};
        save_project_new(project, mapping);
        const auto write = [](const auto& path, const auto& buffer) {
            std::ofstream file(path, std::ios::binary);
            file.exceptions(std::ios::badbit | std::ios::failbit);
            file.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        };
        write(pe_path, bytes);
        const Section data{"data", ".rdata", Rva{0x2000}, 4, SectionKind::ReadOnlyData, InitializedData{std::vector<std::byte>(4)}};
        write(obj_path, emit_coff(ExportPlan({data}, {{"ptr", "Pointer", SymbolBinding::External, SymbolKind::Data,
                                                      DefinedSymbol{"data", 0}, {}},
                                                     {"dst", "Destination", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}}},
                                                    {{"fix", "data", 0, RelocationKind::Dir32, "dst", 0}})).bytes);
        ws::previously_written(obj_path);
        MainWindow mapper;
        mapper.open_project(ws::path(mapping), ws::path(pe_path));
        QVERIFY(QTest::qWaitFor([&] { return mapper.session().info().has_image && !mapper.session().busy(); }, 5000));
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto* workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        ws::active();
        QVERIFY(QTest::qWaitFor([&] { return static_cast<bool>(workspace->frame()); }, 5000));
        const auto frame = workspace->frame();
        QJsonObject pointer;
        for (const auto& value : frame->symbols)
            if (const auto row = value.toObject(); row["name"] == "Pointer" && row["symbol_id"] == "ptr") {
                pointer = row;
                break;
            }
        QVERIFY(!pointer.isEmpty());
        QCOMPARE(pointer.value("module_id").toString(), QString("unit"));
        QCOMPARE(pointer.value("observed_references").toInt(), evidence == 1 ? 0 : 1);
        const auto comparison = mapper.project_context()->project_scores()->row(frame, pointer);
        QVERIFY(comparison && pointer.value("strict_percent").isDouble());
        workspace->open_row(comparison);
        auto* symbol = workspace->symbol_page();
        QVERIFY(symbol);
        auto* rows = symbol->findChild<QTableView*>("diffRows");
        auto* target = symbol->findChild<QAction*>("diffShowOperandInMapper");
        QVERIFY(rows && rows->model() && target);
        QVERIFY(QTest::qWaitFor([&] { return rows->model()->rowCount() != 0; }, 5000));
        QCOMPARE(rows->model()->rowCount(), 1);
        const auto original = rows->model()->index(0, 0);
        rows->setCurrentIndex(original);
        // The comparison can name the pointer from the rebuilt relocation without authorizing navigation.
        const auto details = original.data(Qt::ToolTipRole).toString();
        QVERIFY2(details.contains("Original: 0x403000 Destination"), qPrintable(details));
        const bool known = evidence == 1 || evidence == 2;
        QTRY_COMPARE(target->isEnabled(), known);
        QCOMPARE(target->isVisible(), known);
        if (known) {
            target->trigger();
            QTRY_COMPARE(mapper.session().page().requested.value, 0x3000u);
        }
    }
    void mapper_module_rename_preserves_the_open_object_data()
    {
        QTest::addColumn<QString>("action");
        QTest::newRow("diff") << QString("showDiffAction");
        QTest::newRow("image-diff") << QString("showImageDiffAction");
        QTest::newRow("linked-diff") << QString("showLinkedDiffAction");
    }
    void mapper_module_rename_preserves_the_open_object()
    {
        QFETCH(QString, action);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture files(native_path(directory.path()));
        files.project.modules[0].object_path = "before.obj";
        files.project.diff_configuration = parse_diff_configuration({
            {"diff.toml", "objects_folder='..'\n[units.before]\nobject_path='rebuilt.obj'\n"}});
        const auto root = native_path(directory.path()) / "rename-project";
        save_project_new(files.project, root);
        MainWindow mapper;
        mapper.show();
        mapper.open_project(ws::path(root), ws::path(files.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);

        mapper.activate_symbol("entry", Rva{0x1000});
        mapper.findChild<QAction *>(action)->trigger();
        auto* workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        ws::active();
        // The Project comparison waits while the Linked exe page is in front, so leave it as a user would.
        if (action == "showLinkedDiffAction")
            workspace->set_size(DiffWorkspace::Project);
        QTRY_VERIFY_WITH_TIMEOUT(workspace->frame() && testing::compare::WorkerProbe::idle(*workspace->project_page()), 15000);
        const auto frame = workspace->frame();
        const auto row = std::ranges::find_if(frame->symbols, [](const auto& value) {
            return value.toObject()["symbol_id"] == "entry";
        });
        QVERIFY(row != frame->symbols.end());
        workspace->open_row(mapper.project_context()->project_scores()->row(frame, (*row).toObject()));
        auto* symbol = workspace->symbol_page();
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*symbol), 15000);
        auto* breadcrumb = workspace->findChild<QLabel *>("workspaceBreadcrumb");
        QVERIFY(breadcrumb->text().contains("rebuilt.obj"));
        const auto before = breadcrumb->text();

        workspace_reads = 0;
        detail::set_output_read_observer(count_workspace_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        auto& session = mapper.session();
        const auto generation = session.info().generation;
        session.rename_module("unit", "Renamed module", QString("after.obj"));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && workspace->frame() &&
                                     workspace->frame()->capture.generation > generation, 15000);
        QCOMPARE(workspace->symbol_page(), symbol);
        QCOMPARE(workspace->size(), DiffWorkspace::Symbol);
        QCOMPARE(breadcrumb->text(), before);
        QCOMPARE(session.info().object_settings->keys.at("unit"), std::string("after"));
        QCOMPARE(workspace_reads.load(), 0u);
    }
    void additional_entry_tree_and_sizes()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(text(f.root.generic_string()), text(f.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto *action = mapper.findChild<QAction *>("showImageDiffAction");
        QVERIFY(action);
        action->trigger();
        auto *workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        QVERIFY(workspace->findChild<QTreeView *>("workspaceTree"));
        QVERIFY(testing::compare::WorkerProbe::discovery_bridge_bound(*workspace->findChild<ProjectPage *>()));
        QCOMPARE(workspace->findChild<ProjectPage *>()->property("workspaceReviewBridgeBound").isValid(), false);
        QVERIFY(workspace->findChild<QLineEdit *>("workspaceFilter"));
        QVERIFY(workspace->findChild<QComboBox *>("workspaceSort"));
        QVERIFY(workspace->findChild<QCheckBox *>("workspaceHideExact"));
        QVERIFY(mapper.findChild<QAction *>("showDiffAction"));
    }
    void apply_names_says_what_each_row_adds()
    {
        using Proposal = diff::NameProposal;
        diff::NameProposalPlan plan;
        const auto add = [&](std::string name, std::string conflict = {}) -> Proposal& {
            auto& row = plan.rows.emplace_back();
            row.rva = 0x1000;
            row.proposed = std::move(name);
            row.conflict = std::move(conflict);
            row.selectable = true;
            row.ticked = row.conflict.empty();
            return row;
        };
        add("_plain");
        auto& found = add("_static_function");
        found.source = Proposal::Source::Code;
        found.binding = SymbolBinding::Local;
        add("_other").second_name_of = "_plain";
        auto& size = add("_data");
        size.action = Proposal::Action::Size;
        size.size = 12;
        add("_similar", "Two places.").source = Proposal::Source::Code;
        const std::array<std::size_t, 5> all{0, 1, 2, 3, 4};
        const ApplyNamesDialog dialog(plan, 0x400000, all);
        const auto* rows = dialog.findChild<QTableWidget*>("applyNamesRows");
        QVERIFY(rows && !rows->isColumnHidden(5));
        const char* const expected[] = {"", "Found by its code, Static", "Second name of _plain", "Adds only the size, 12 bytes", "Two places."};
        for (int n = 0; n < 5; ++n) QCOMPARE(rows->item(n, 5)->text(), QString(expected[n]));
        QCOMPARE(dialog.ticked().size(), std::size_t{4});
        QCOMPARE(dialog.findChild<QPushButton*>("applyNamesApply")->text(), QString("Apply 3 names and 1 size"));
        // A long reason leaves the names readable.
        plan.rows[4].conflict = std::string(400, 'x');
        plan.rows[1].proposed = "?Set_Eruption_Extension_Factor@RadBeam@@SIXM@Z";
        ApplyNamesDialog wide(plan, 0x400000, all);
        wide.ensurePolished();
        const auto* names = wide.findChild<QTableWidget*>("applyNamesRows");
        QVERIFY(names->columnWidth(3) >= names->fontMetrics().horizontalAdvance(QString::fromStdString(plan.rows[1].proposed)));
        const ApplyNamesDialog plain(plan, 0x400000, std::span(all).first(1));
        QVERIFY(plain.findChild<QTableWidget*>("applyNamesRows")->isColumnHidden(5));
        // The filter, the selection and the order.
        plan.rows[0].rva = 0x2000;
        plan.rows[0].rebinds = std::make_shared<const std::vector<StableId>>(10);
        plan.rows[2].rebinds = std::make_shared<const std::vector<StableId>>(9);
        ApplyNamesDialog tools(plan, 0x400000, all);
        auto* table = tools.findChild<QTableWidget*>("applyNamesRows");
        auto* filter = tools.findChild<QLineEdit*>("applyNamesFilter");
        auto* tick = tools.findChild<QPushButton*>("applyNamesTick");
        auto* untick = tools.findChild<QPushButton*>("applyNamesUntick");
        QVERIFY(filter && tick && untick && !tick->isEnabled() && !untick->isEnabled());
        filter->setText("XXXX");
        for (int n = 0; n < 5; ++n) QCOMPARE(table->isRowHidden(n), n != 4);
        table->selectAll();
        QVERIFY(tick->isEnabled() && untick->isEnabled());
        untick->click();
        QCOMPARE(tools.ticked().size(), std::size_t{4});
        tick->click();
        QCOMPARE(tools.ticked().size(), std::size_t{5});
        filter->clear();
        table->selectAll();
        untick->click();
        QVERIFY(tools.ticked().empty());
        table->selectRow(1);
        tick->click();
        QCOMPARE(tools.ticked(), std::vector<std::size_t>{1});
        auto* header = table->horizontalHeader();
        header->setSortIndicator(4, Qt::DescendingOrder);
        QCOMPARE(table->item(0, 4)->text(), QString("10"));
        QCOMPARE(table->item(1, 4)->text(), QString("9"));
        QCOMPARE(tools.ticked(), std::vector<std::size_t>{1});
        header->setSortIndicator(1, Qt::DescendingOrder);
        QCOMPARE(table->item(0, 1)->text(), QString("0x00402000"));
        // The filter still hides the same rows after the order changes.
        filter->setText("_plain");
        header->setSortIndicator(1, Qt::AscendingOrder);
        for (int n = 0; n < 5; ++n) QCOMPARE(table->isRowHidden(n), !table->item(n, 3)->text().contains("_plain") && !table->item(n, 5)->text().contains("_plain"));
    }
    void apply_names_from_object_notes_refreshes_all_sizes_without_reads()
    {
        try
        {
            ws::Fixture f;
            f.write("Entry", "_ChangedData");
            f.refresh();
            f.open();
            f.ready();
            f.window->set_size(DiffWorkspace::Object);
            auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
            rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(0, 0)));
            auto *note = f.window->findChild<QLabel *>("workspaceObjectNotes");
            QVERIFY(note->text().contains("href='apply'"));
            workspace_reads = 0;
            detail::set_output_read_observer(count_workspace_read);
            const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
            bool applied = false;
            QTimer review;
            review.setInterval(20);
            connect(&review, &QTimer::timeout, &review,
                    [&]
                    {
                        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
                        if (!dialog)
                            return;
                        auto *choices = dialog->findChild<QTableWidget *>("applyNamesRows");
                        auto *button = dialog->findChild<QPushButton *>("applyNamesApply");
                        if (!choices || !button)
                            return;
                        for (int n = 0; n < choices->rowCount(); ++n)
                            if (choices->item(n, 0)->flags() & Qt::ItemIsEnabled)
                                choices->item(n, 0)->setCheckState(Qt::Checked);
                        if (button->isEnabled())
                        {
                            applied = true;
                            button->click();
                        }
                    });
            review.start();
            QMetaObject::invokeMethod(note, "linkActivated", Qt::DirectConnection, Q_ARG(QString, QString("apply")));
            QTRY_VERIFY_WITH_TIMEOUT(applied, 15000);
            review.stop();
            f.ready();
            QTRY_VERIFY_WITH_TIMEOUT(f.context->session().info().dirty, 15000);
            f.open("_ChangedData");
            f.ready();
            QTRY_VERIFY_WITH_TIMEOUT(f.window->findChild<QLabel *>("diffTargetName")->text().contains("_ChangedData"),
                                     15000);
            QVERIFY(f.window->findChild<QLabel *>("workspaceBreadcrumb")->text().contains("_ChangedData"));
            QCOMPARE(workspace_reads.load(), 0u);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void disk_kept_object_bulk_names_are_reviewable_without_output_reads_data()
    {
        QTest::addColumn<int>("moves");
        QTest::newRow("same object") << 0;
        QTest::newRow("another object") << 1;
        QTest::newRow("another object and back") << 2;
    }
    void disk_kept_object_bulk_names_are_reviewable_without_output_reads()
    {
        try
        {
            QFETCH(int, moves);
            ws::Fixture f(false, true, true);
            f.write("Entry", "_ChangedData");
            f.refresh();
            f.window.reset();
            f.context.reset();
            f.context = std::make_shared<ProjectContext>();
            f.context->session().open(ws::path(f.data.root), ws::path(f.data.image_path));
            ws::wait([&] { return f.context->session().info().loaded && !f.context->session().busy(); },
                     "Reopen did not finish");
            f.window = std::make_unique<DiffWorkspace>(f.context, [](Rva) {});
            f.window->show();
            ws::active();
            f.ready();
            QCOMPARE(f.window->frame()->from_disk, true);
            QVERIFY(!f.window->frame()->native_report);
            const auto frame = f.window->frame();
            const auto native_rows = frame->document["symbols"].toArray();
            QVERIFY(!native_rows.isEmpty());
            QCOMPARE(frame->symbols.native_count(), native_rows.size());
            QCOMPARE(frame->symbols.extra_count(), frame->symbols.size() - native_rows.size());
            for (qsizetype n = 0; n < native_rows.size(); ++n) {
                const auto row = frame->symbols.at(n).toObject();
                QCOMPARE(row["_native_row"].toInteger(), n);
                QCOMPARE(row.value("name"), native_rows.at(n).toObject().value("name"));
                QVERIFY(row.contains("display_state"));
            }
            f.open();
            f.ready();
            f.window->set_size(DiffWorkspace::Object);
            auto *button = f.window->findChild<QPushButton *>("workspaceObjectApplyNames");
            QVERIFY(button);
            QCOMPARE(button->isEnabled(), true);
            workspace_reads = 0;
            detail::set_output_read_observer(count_workspace_read);
            const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
            int proposals = -1;
            QTimer closer;
            closer.setInterval(1);
            connect(&closer, &QTimer::timeout, &closer,
                    [&]
                    {
                        if (auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget()))
                        {
                            if (auto *rows = dialog->findChild<QTableWidget *>("applyNamesRows"))
                                proposals = rows->rowCount();
                            dialog->reject();
                        }
                    });
            const auto generation = f.context->session().info().generation;
            const auto scores = f.context->project_scores();
            const auto jobs = testing::compare::WorkerProbe::selection_jobs(*scores);
            closer.start();
            f.window->findChild<QAction *>("workspaceObjectApplyNamesAction")->trigger();
            QCOMPARE(testing::compare::WorkerProbe::selection_jobs(*scores), jobs + 1);
            if (moves) {
                auto* tree = f.window->findChild<QTreeView*>("workspaceTree");
                auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
                const auto peer = filter->mapFromSource(f.tree().find("two/item.obj", {}));
                QVERIFY(peer.isValid());
                emit tree->activated(peer);
                if (moves == 2) {
                    const auto first = filter->mapFromSource(f.tree().find("one/item.obj", {}));
                    QVERIFY(first.isValid());
                    emit tree->activated(first);
                }
                QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::selection_jobs_idle(*scores), 15000);
                QCOMPARE(proposals, -1);
                QVERIFY(f.window->statusBar()->currentMessage().contains("Name review for one/item.obj canceled"));
                QVERIFY(!f.window->findChild<QLabel*>("workspaceObjectNamesNotice")->isVisible());
            } else {
                QTRY_COMPARE_WITH_TIMEOUT(proposals, 1, 15000);
            }
            QCOMPARE(f.context->session().info().generation, generation);
            QVERIFY(!f.context->session().info().dirty && !f.context->session().info().can_undo);
            QCOMPARE(workspace_reads.load(), 0u);
        }
        catch (const std::exception &error)
        {
            QFAIL(error.what());
        }
    }
    void object_bulk_names_recheck_the_mapping_and_scope_refusals_data()
    {
        QTest::addColumn<QString>("change");
        for (const auto* change : {"saved", "switch to saved", "busy", "worker refusal", "worker refusal after leaving"})
            QTest::newRow(change) << QString(change);
    }
    void object_bulk_names_recheck_the_mapping_and_scope_refusals()
    {
        QFETCH(QString, change);
        ws::Fixture f(false, true, true);
        f.write("Entry", "_ChangedData");
        f.refresh();
        auto& session = f.context->session();
        auto* project = f.window->project_page();
        auto* source = project->findChild<QComboBox*>("imageDiffSource");
        auto* automatic = project->findChild<QCheckBox*>("imageDiffAutomatic");
        QVERIFY(source && automatic);
        const auto restore_refresh = qScopeGuard([] { QSettings().remove("diff/refreshAfterMappingEdits"); });
        automatic->setChecked(false);
        const auto generation = session.info().generation;
        if (change == "saved") {
            source->setCurrentIndex(1);
            QTRY_VERIFY_WITH_TIMEOUT(f.window->frame()->capture.source == DiffTargetSource::Saved, 15000);
            f.ready();
        }
        f.open();
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        auto* names = f.window->findChild<QPushButton*>("workspaceObjectApplyNames");
        auto* notice = f.window->findChild<QLabel*>("workspaceObjectNamesNotice");
        auto* shared = f.window->findChild<QLabel*>("workspaceRowNotice");
        QVERIFY(names && names->isEnabled() && notice && shared);
        shared->setText("Unrelated comparison warning");
        shared->show();
        const bool worker_refusal = change.startsWith("worker refusal");
        const auto held = std::make_shared<QSemaphore>();
        const auto proceed = std::make_shared<QSemaphore>();
        auto release = qScopeGuard([proceed] { proceed->release(); });
        if (worker_refusal || change == "busy") {
            session.enqueue([held, proceed] { held->release(); proceed->acquire(); });
            QTRY_VERIFY_WITH_TIMEOUT(held->available() != 0, 15000);
            testing::compare::WorkerProbe::stop_input_watches(*f.window->symbol_page(), *project);
        }
        bool accepted = false;
        QTimer close_review;
        close_review.setInterval(10);
        connect(&close_review, &QTimer::timeout, &close_review, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) return;
            auto* rows = dialog->findChild<QTableWidget*>("applyNamesRows");
            auto* apply = dialog->findChild<QPushButton*>("applyNamesApply");
            if (!rows || !apply) { dialog->reject(); return; }
            close_review.stop();
            for (int n = 0; n < rows->rowCount(); ++n)
                if (rows->item(n, 0)->flags() & Qt::ItemIsEnabled)
                    rows->item(n, 0)->setCheckState(Qt::Checked);
            if (change == "switch to saved") source->setCurrentIndex(1);
            if (change == "busy") session.undo();
            if (apply->isEnabled()) { accepted = true; apply->click(); } else dialog->reject();
        });
        close_review.start();
        names->click();
        if (change == "saved" || change == "switch to saved") {
            QTRY_VERIFY_WITH_TIMEOUT(notice->isVisible() && notice->text().contains("Choose Applied mapping"), 15000);
            QCOMPARE(accepted, change == "switch to saved");
        } else if (change == "busy") {
            QTRY_VERIFY_WITH_TIMEOUT(notice->isVisible() && notice->text().contains("Wait for the mapping operation"), 15000);
            QVERIFY(accepted && session.busy());
            proceed->release(); release.dismiss();
        } else {
            QTRY_VERIFY_WITH_TIMEOUT(accepted && session.busy(), 15000);
            const auto peer = f.objects / "two/item.obj";
            std::filesystem::last_write_time(peer, std::filesystem::last_write_time(peer) + std::chrono::seconds(2));
            if (change == "worker refusal after leaving") f.window->set_size(DiffWorkspace::Project);
            proceed->release(); release.dismiss();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 15000);
            if (change == "worker refusal") {
                QTRY_VERIFY(notice->isVisible() && notice->text().contains("changed or moved"));
                f.window->set_size(DiffWorkspace::Symbol);
                QVERIFY(!notice->isVisible());
            }
        }
        f.window->set_size(DiffWorkspace::Project);
        QVERIFY(!notice->isVisible());
        QVERIFY(shared->isVisible() && shared->text() == "Unrelated comparison warning");
        f.window->set_size(DiffWorkspace::Object);
        QVERIFY(!notice->isVisible());
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 15000);
        QCOMPARE(session.info().generation, generation);
        QVERIFY(!session.info().dirty && !session.info().can_undo);
    }
    void tree_score_change_is_acknowledged_when_selected()
    {
        auto frame = std::make_shared<ImageDiffFrame>();
        frame->document = QJsonObject{
            {"inputs", QJsonArray{QJsonObject{
                           {"path", "changed.obj"},
                           {"figures", QJsonObject{{"changes_since_last_build",
                                                    QJsonArray{QJsonObject{{"was", 75.0}, {"now", 50.0}}}}}}}}}};
        ObjectTreeModel tree;
        tree.set_frame(frame);
        auto index = tree.find("changed.obj");
        QVERIFY(index.data().toString().endsWith("▼"));
        tree.acknowledge(index);
        QVERIFY(!index.data().toString().contains("▼"));
    }
    void tree_30000_objects_latency()
    {
        auto frame = std::make_shared<ImageDiffFrame>();
        QJsonArray inputs;
        for (int n = 0; n < 30000; ++n)
        {
            const bool exact = n % 4 == 0;
            const double score = exact ? 100.0 : double(n % 100);
            inputs.append(QJsonObject{
                {"path", QString("folder%1/object%2.obj").arg(n / 100).arg(n)},
                {"module_id", QString("module%1").arg(n)},
                {"unit_id", QString("unit%1").arg(n)},
                {"unit_complete", n % 3 == 0},
                {"exact", exact},
                {"code_state", "compared"},
                {"sha256", QString::number(n, 16).rightJustified(64, QChar('0'))},
                {"figures",
                 QJsonObject{
                     {"measured", QJsonObject{{"match_percent", score}, {"functions", 17}, {"code_bytes", 4096}}},
                     {"first_original_rva", 4096 + n * 32},
                     {"may_change", exact ? 0 : n % 5},
                     {"changes_since_last_build",
                      QJsonArray{QJsonObject{{"was", int(score + 25) % 101}, {"now", score}}}},
                     {"counts", QJsonObject{{"paired", 17}, {"no_pair", exact ? 0 : 3}}},
                     {"workspace", QJsonObject{{"code", QJsonObject{{"count", 17}}}}}}},
                {"order", QJsonObject{{"complete", false}, {"reason", "Synthetic partial order"}}}});
            frame->object_search.insert(QString("folder%1/object%2.obj").arg(n / 100).arg(n) + QChar(0),
                                        QString(" SyntheticFunction%1 Data%1 notes").arg(n));
        }
        frame->document = QJsonObject{{"inputs", inputs}};
        ObjectTreeModel model;
        MeasuredObjectTreeFilter filter;
        filter.setSourceModel(&model);
        QTreeView tree;
        configure_result_tree(tree);
        tree.setModel(&filter);
        tree.show();
        testing::ThreadWorkTimer timer;
        model.set_frame(frame);
        const auto populate = timer.elapsed();
        QCOMPARE(testing::compare::WorkerProbe::tree_nodes(model), std::size_t{30305});
        filter.reset_work();
        timer.restart();
        filter.set_query("object29999");
        const auto project = filter.index(0, 0);
        for (int n = 0; n < filter.rowCount(project); ++n)
            (void)filter.rowCount(filter.index(n, 0, project));
        const auto search = timer.elapsed();
        const auto filter_work = filter.work().filter;
        filter.reset_work();
        timer.restart();
        filter.set_query("SyntheticFunction29999");
        for (int n = 0; n < filter.rowCount(filter.index(0, 0)); ++n)
            (void)filter.rowCount(filter.index(n, 0, filter.index(0, 0)));
        const auto search_symbols = timer.elapsed();
        const auto symbol_filter_work = filter.work().filter;
        filter.set_query({});
        filter.reset_work();
        timer.restart();
        filter.set_order(2);
        for (int n = 0; n < filter.rowCount(filter.index(0, 0)); ++n)
            (void)filter.rowCount(filter.index(n, 0, filter.index(0, 0)));
        const auto sort = timer.elapsed();
        const auto sort_work = filter.work().sort;
        filter.reset_work();
        timer.restart();
        filter.set_order(1);
        for (int n = 0; n < filter.rowCount(filter.index(0, 0)); ++n)
            (void)filter.rowCount(filter.index(n, 0, filter.index(0, 0)));
        const auto score_sort = timer.elapsed();
        const auto score_sort_work = filter.work().sort;
        const auto first_folder = filter.index(0, 0, filter.index(0, 0));
        QCOMPARE(filter.index(0, 0, first_folder).data(ObjectTreeModel::ScoreRole).toDouble(), 1.0);
        timer.restart();
        const auto selected = filter.mapFromSource(model.find("folder299/object29999.obj"));
        QVERIFY(selected.isValid());
        tree.setCurrentIndex(selected);
        tree.scrollTo(selected);
        QApplication::processEvents();
        QCOMPARE(selected.data(ObjectTreeModel::UnitRole).toString(), QString("unit29999"));
        QCOMPARE(selected.data(ObjectTreeModel::DoneRole).toBool(), false);
        QCOMPARE(selected.data(ObjectTreeModel::ScoreRole).toDouble(), 99.0);
        QCOMPARE(selected.data().toString(), QString("object29999.obj \u25B2"));
        const auto open = timer.elapsed();
        qInfo() << "workspace thread work ms: populate" << populate << "filter" << search << "sort" << sort << "open"
                << open << "symbol filter" << search_symbols << "score sort" << score_sort << "filter visits"
                << filter_work << "symbol filter visits" << symbol_filter_work << "sort comparisons" << sort_work
                << "score comparisons" << score_sort_work;
        QVERIFY(filter_work <= 100000);
        QVERIFY(sort_work <= 600000);
        QVERIFY(symbol_filter_work <= 100000);
        QVERIFY(score_sort_work <= 600000);
        QVERIFY(search_symbols < 150);
        QVERIFY(score_sort < 150);
        QVERIFY(populate < 150);
        QVERIFY(search < 150);
        QVERIFY(sort < 150);
        QVERIFY(open < 150);
    }
    void started_run_finishes_while_unfocused()
    {
        try
        {
            ws::Fixture f;
            const auto before = f.context->project_scores()->frame();
            auto bytes = read_binary(f.data.object_path);
            const auto object = diff::parse_coff(bytes);
            bytes[object.sections().front().raw_offset] = std::byte{0xa3};
            testing::PdbDiffFixture::write(f.data.object_path, bytes);
            bool left = false;
            connect(f.window->project_page(), &ProjectPage::normalizationBoundary, f.window.get(),
                    [&](auto, auto, auto, auto)
                    {
                        if (!left)
                        {
                            left = true;
                            ws::active(Qt::ApplicationInactive);
                        }
                    });
            f.window->project_page()->findChild<QAction *>("imageDiffRefreshAction")->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(left, 15000);
            QTRY_VERIFY_WITH_TIMEOUT(f.context->project_scores()->frame() != before, 15000);
            f.ready();
            ws::active();
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void object_page_restyle_measures_no_rows()
    {
        // A visible Object page with 1000 rows changes the tone of every Match cell when its scores go out of date.
        // Each change used to make the header measure every row again (minutes for a large object).
        QMainWindow host;
        auto *page = new ObjectPage(host);
        host.setCentralWidget(page);
        host.resize(1200, 800);
        host.show();
        auto frame = std::make_shared<ImageDiffFrame>();
        QJsonArray order;
        for (int n = 0; n < 1000; ++n) {
            frame->symbols.append(QJsonObject{{"input", "big.obj"}, {"name", QString("Function%1").arg(n)}, {"kind", "code"},
                                              {"original_rva", 16 * n}, {"strict_percent", double(n % 101)},
                                              {"state", n % 101 == 100 ? "matched" : "differing"}, {"base_bytes", 16}});
            order.append(n);
        }
        std::vector<qsizetype> rows_of_object(1000);
        std::iota(rows_of_object.begin(), rows_of_object.end(), qsizetype{0});
        frame->object_rows.insert({"big.obj", {}}, rows_of_object);
        frame->document = QJsonObject{{"inputs", QJsonArray{QJsonObject{
            {"path", "big.obj"},
            {"figures", QJsonObject{{"workspace", QJsonObject{{"code", QJsonObject{{"count", 1000}, {"rows", order}}}}},
                                    {"measured", QJsonObject{{"match_percent", 50.0}}}}}}}}};
        page->show_object(frame, "big.obj");
        QCoreApplication::processEvents();
        auto *rows = page->findChild<QTreeView *>("workspaceObjectRows");
        QVERIFY(rows && rows->isVisible());
        struct CountingDelegate final : QStyledItemDelegate {
            using QStyledItemDelegate::QStyledItemDelegate;
            mutable int measured = 0;
            QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override
            {
                ++measured;
                return QStyledItemDelegate::sizeHint(option, index);
            }
        };
        auto *counter = new CountingDelegate(rows);
        rows->setItemDelegateForColumn(2, counter);
        QElapsedTimer timer;
        timer.start();
        page->set_score_problem("This object changed on disk.");
        QCoreApplication::processEvents();
        const auto match = rows->model()->index(7, 3, rows->model()->index(0, 0));
        QCOMPARE(match.data(Qt::ToolTipRole).toString(), QString("This object changed on disk."));
        QCOMPARE(match.data(Qt::ForegroundRole).value<QBrush>().color(), ui::tone_color(ui::TextTone::Warning));
        page->set_score_problem({});
        QCoreApplication::processEvents();
        QVERIFY(match.data(Qt::ToolTipRole).toString().isEmpty());
        QVERIFY(match.data(Qt::ForegroundRole).value<QBrush>().color() != ui::tone_color(ui::TextTone::Warning));
        // Before the fix this measured about two million cells.
        QVERIFY2(counter->measured < 100, qPrintable(QString::number(counter->measured)));
        QVERIFY2(timer.elapsed() < 5000, qPrintable(QString::number(timer.elapsed())));
    }
    void same_symbol_row_finds_a_moved_symbol_by_name()
    {
        ImageDiffFrame frame;
        const auto row = [](QString name, int index, bool comdat, QString kind = "code") {
            return QJsonObject{{"input", "a.obj"}, {"name", name}, {"name_sha256", name + "-hash"}, {"kind", kind},
                               {"comdat", comdat}, {"base_symbol_index", index},
                               {"row_identity", QString("definition:a.obj:%1:%2").arg(name).arg(index)}};
        };
        frame.symbols.append(row("Earlier", 4, false));
        frame.symbols.append(row("Moved", 9, true));
        frame.symbols.append(row("Moved", 40, false, "data"));
        frame.symbols.append(row("Moved", 70, true));
        frame.object_rows.insert({"a.obj", {}}, {0, 1, 2, 3});
        // The identity names index 30, which a rebuild moved. Of the rows named Moved, the same kind and COMDAT state
        // come first, then the nearest index.
        auto old = row("Moved", 30, true);
        QCOMPARE(same_symbol_row(frame, old, "a.obj", {}), qsizetype{1});
        old["base_symbol_index"] = 60;
        QCOMPARE(same_symbol_row(frame, old, "a.obj", {}), qsizetype{3});
        QCOMPARE(same_symbol_row(frame, row("Moved", 70, true), "a.obj", {}), qsizetype{3});
        QCOMPARE(same_symbol_row(frame, row("Removed", 5, false), "a.obj", {}), qsizetype{-1});
        QCOMPARE(same_symbol_row(frame, row("Moved", 30, true), "b.obj", {}), qsizetype{-1});
        frame.document = QJsonObject{{"writing_inputs", QJsonArray{QJsonObject{
            {"path", "b.obj"}, {"writing_problem", "b.obj is still being written."}}}},
            {"inputs", QJsonArray{QJsonObject{{"path", "a.obj"}}}}};
        QCOMPARE(input_read_problem(frame, "b.obj", {}).text, QString("b.obj is still being written."));
        QVERIFY(!input_read_problem(frame, "a.obj", {}));
        QVERIFY(input_read_problem(frame, "c.obj", {}).kind == InputReadProblem::Kind::Missing);
    }
    void a_rebuild_that_moves_the_open_symbol_keeps_it_open()
    {
#ifdef _WIN32
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            const auto before = f.facts("Entry");
            auto *gone = f.window->findChild<QLabel *>("workspaceSymbolGone");
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QVERIFY(!gone->isVisible());
            // The rebuilt object is still open for writing: the page waits for it and does not call the symbol gone.
            f.write("Entry", "_External", {}, true);
            ws::previously_written(f.data.object_path);
            auto writer = CreateFileW(f.data.object_path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr);
            QVERIFY(writer != INVALID_HANDLE_VALUE);
            const auto release = qScopeGuard([&] { if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer); });
            testing::compare::WorkerProbe::write_wait_limit(*f.context, std::chrono::milliseconds(200));
            const auto locked_frame = f.window->frame();
            f.window->findChild<QAction *>("imageDiffRefreshAction")->trigger();
            auto *status = f.window->findChild<QLabel *>("imageDiffStatus");
            QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("still open for writing"), qPrintable(status->text()), 5000);
            QVERIFY2(!gone->isVisible() || gone->property("waitingForBuild").toBool(), qPrintable(gone->text()));
            QVERIFY(!gone->text().contains("is gone"));
            QVERIFY(CloseHandle(writer));
            writer = INVALID_HANDLE_VALUE;
            testing::compare::WorkerProbe::write_wait_limit(*f.context, std::chrono::seconds(30));
            f.refresh();
            const auto after = f.facts("Entry");
            QVERIFY(!after.isEmpty());
            QVERIFY(after["base_symbol_index"] != before["base_symbol_index"]);
            QVERIFY(after["row_identity"] != before["row_identity"]);
            QVERIFY(f.window->frame() != locked_frame);
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QVERIFY2(!gone->isVisible(), qPrintable(gone->text()));
            QVERIFY(f.window->findChild<QLabel *>("workspaceBreadcrumb")->text().contains("Entry"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
#else
        QSKIP("This test uses Windows file sharing.");
#endif
    }
    void a_project_frame_behind_another_page_fills_the_tables_when_shown()
    {
        try
        {
            ws::Fixture f(false, false, true);
            auto *tabs = f.window->findChild<QTabBar *>("workspaceProjectTabs");
            tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
            auto *rows = f.window->findChild<QTableView *>("imageDiffSymbols");
            auto *source = static_cast<QSortFilterProxyModel *>(rows->model())->sourceModel();
            QVERIFY(rows->model()->rowCount() > 1);
            // A row other than the first, so a lost selection would show.
            const auto chosen = rows->model()->index(rows->model()->rowCount() - 1, 0);
            rows->setCurrentIndex(chosen);
            const auto chosen_name = chosen.data(Qt::UserRole).toJsonObject()["name"].toString();
            QVERIFY(!chosen_name.isEmpty());
            f.open();
            f.ready();
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            auto *objects = f.window->findChild<QTableView *>("workspaceProjectTable0")->model();
            QSignalSpy symbol_resets(source, &QAbstractItemModel::modelReset);
            QSignalSpy object_resets(objects, &QAbstractItemModel::modelReset);
            const auto before = f.window->frame();
            f.write("Entry", "_External", {}, true);
            f.refresh();
            QVERIFY(f.window->frame() != before);
            // The new frame reached the open page, and the Project tables did no work per row.
            QCOMPARE(source->rowCount(), 0);
            QCOMPARE(object_resets.count(), 0);
            QVERIFY(symbol_resets.count() >= 1);
            symbol_resets.clear();
            f.window->set_size(DiffWorkspace::Project);
            QCOMPARE(symbol_resets.count(), 1);
            QCOMPARE(object_resets.count(), 1);
            QCOMPARE(source->rowCount(), static_cast<int>(f.window->frame()->symbols.size()));
            QVERIFY(objects->rowCount() > 0);
            QCOMPARE(rows->currentIndex().data(Qt::UserRole).toJsonObject()["name"].toString(), chosen_name);
            QVERIFY(f.window->findChild<QAction *>("imageDiffRefreshAction")->isEnabled());
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void a_half_written_rebuild_waits_without_an_error()
    {
#ifdef _WIN32
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            const auto before = f.facts("Entry");
            auto *gone = f.window->findChild<QLabel *>("workspaceSymbolGone");
            auto *status = f.window->findChild<QLabel *>("imageDiffStatus");
            const auto scores = f.context->project_scores();
            QStringList problems;
            const auto check = [&] {
                std::vector<std::shared_ptr<const ImageDiffFrame>> frames = scores->focused_frames();
                frames.push_back(scores->frame());
                for (const auto &frame : frames)
                    if (frame && frame->document["summary"].toObject()["rejected_inputs"].toInteger())
                        problems << "A frame refused the object: " + status->text();
                if (gone->isVisible() && !gone->property("waitingForBuild").toBool())
                    problems << gone->text();
            };
            connect(scores.get(), &ProjectScores::changed, f.window.get(), check);
            // The rebuild stops halfway with the file closed and the compiler paused for longer than the settle wait.
            const auto full_path = std::filesystem::path(gui::native_path(f.directory.path())) / "full.obj";
            f.write("Entry", "_External", full_path, true);
            std::vector<char> bytes;
            {
                std::ifstream full(full_path, std::ios::binary);
                bytes.assign(std::istreambuf_iterator<char>(full), {});
            }
            {
                std::ofstream half(f.data.object_path, std::ios::binary | std::ios::trunc);
                half.write(bytes.data(), static_cast<std::streamsize>(bytes.size() / 2));
            }
            std::filesystem::last_write_time(f.data.object_path,
                                             std::filesystem::file_time_type::clock::now() - std::chrono::seconds(1));
            f.window->findChild<QAction *>("imageDiffRefreshAction")->trigger();
            QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("still being written"), qPrintable(status->text()), 5000);
            check();
            // The compiler finishes the file.
            {
                std::ofstream rest(f.data.object_path, std::ios::binary | std::ios::trunc);
                rest.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
            }
            ws::previously_written(f.data.object_path);
            f.refresh();
            check();
            QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
            const auto after = f.facts("Entry");
            QVERIFY(!after.isEmpty());
            QVERIFY(after["row_identity"] != before["row_identity"]);
            QVERIFY(!status->text().contains("being written"));
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QVERIFY2(!gone->isVisible(), qPrintable(gone->text()));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
#else
        QSKIP("This test needs the Windows read that waits for writers.");
#endif
    }
    void a_rebuilt_open_object_is_compared_before_the_project()
    {
        try
        {
            ws::Fixture f(false, true, true);
            f.open();
            f.ready();
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            const auto before = f.window->frame();
            const auto old_row = f.facts("Entry");
            const auto member = old_row["member_identity"].toString();
            const auto scores = f.context->project_scores();
            // Record what the open object shows each time the scores change.
            std::vector<bool> focused_first;
            connect(scores.get(), &ProjectScores::changed, f.window.get(), [&] {
                if (const auto focused = scores->focused_frame("one/item.obj", member))
                    focused_first.push_back(f.window->frame() == before);
            });
            // The watcher sees the rebuild. Nothing here asks for a refresh.
            f.write("Entry", "_External", {}, true);
            QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() != before &&
                                         f.facts("Entry")["base_symbol_index"] != old_row["base_symbol_index"], 15000);
            f.ready();
            // The open object's comparison arrived while the project still showed the old one.
            QVERIFY(!focused_first.empty());
            QVERIFY(focused_first.front());
            QVERIFY(!scores->focused_frame("one/item.obj", member));
            QVERIFY(!f.window->frame()->options.focus_object);
            QVERIFY(!f.window->findChild<QLabel *>("workspaceSymbolGone")->isVisible());
            // The settled scores equal those from comparing everything again.
            const auto settled = f.window->frame()->symbols.to_array();
            f.refresh();
            QCOMPARE(f.window->frame()->symbols.to_array(), settled);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void a_rebuild_shows_the_function_at_once_and_the_object_replaces_it_unchanged()
    {
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            auto *view = page->findChild<FunctionDiffView *>();
            auto *banner = static_cast<SetupBanner *>(page->findChild<QFrame *>("diffBanner"));
            QVERIFY(banner);
            auto *rename = page->findChild<QAction *>("diffRenameSymbol");
            const auto shown = testing::compare::WorkerProbe::shown_rows(*view);
            QVERIFY(!shown.isEmpty());
            // Small views, scrolled to their ends: a refresh must leave both where they are.
            auto *rows = testing::compare::WorkerProbe::view_rows(*view);
            auto *list = page->findChild<QListWidget *>("diffSymbols");
            rows->setFixedHeight(rows->horizontalHeader()->height() + rows->verticalHeader()->defaultSectionSize() + 2);
            list->setFixedHeight(list->sizeHintForRow(0) + 2);
            QTRY_VERIFY(rows->verticalScrollBar()->maximum() > 0 && list->verticalScrollBar()->maximum() > 0);
            rows->verticalScrollBar()->setValue(rows->verticalScrollBar()->maximum());
            list->verticalScrollBar()->setValue(list->verticalScrollBar()->maximum());
            const auto rows_at = rows->verticalScrollBar()->value();
            const auto list_at = list->verticalScrollBar()->value();
            // The object's comparison waits, so the quick comparison of the function lands first.
            std::promise<void> release;
            auto started = std::make_shared<std::promise<void>>();
            auto entered = started->get_future();
            testing::compare::WorkerProbe::delay_comparison(*page, release.get_future().share(), started);
            QVERIFY(entered.wait_for(std::chrono::seconds(15)) == std::future_status::ready);
            auto released = qScopeGuard([&] { release.set_value(); });
            int blank = 0;
            bool rename_usable = false;
            QStringList provisional_rows;
            QString provisional_banner;
            QTimer sample;
            connect(&sample, &QTimer::timeout, page, [&] {
                if (testing::compare::WorkerProbe::view_model(*view)->rowCount() == 0)
                    ++blank;
                if (testing::compare::WorkerProbe::provisional(*page) && provisional_rows.isEmpty()) {
                    provisional_rows = testing::compare::WorkerProbe::shown_rows(*view);
                    provisional_banner = banner->isVisible() ? banner->message() : QString{};
                    rename_usable = rename && rename->isEnabled();
                }
            });
            sample.start(1);
            f.write("Entry", "_External", {}, true);
            QTRY_VERIFY_WITH_TIMEOUT(!provisional_rows.isEmpty(), 15000);
            QVERIFY2(provisional_banner.startsWith("Provisional: this function compared alone at "), qPrintable(provisional_banner));
            QVERIFY(rename_usable);
            QCOMPARE(provisional_rows, shown);
            released.dismiss();
            release.set_value();
            f.ready();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page) && !testing::compare::WorkerProbe::provisional(*page), 15000);
            sample.stop();
            // With equal inputs the object's comparison changes nothing on the page but the mark.
            QCOMPARE(testing::compare::WorkerProbe::shown_rows(*view), provisional_rows);
            QVERIFY(!banner->isVisible() || !banner->message().startsWith("Provisional"));
            QCOMPARE(blank, 0);
            QCOMPARE(rows->verticalScrollBar()->value(), rows_at);
            QCOMPARE(list->verticalScrollBar()->value(), list_at);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void opening_another_symbol_names_it_at_once()
    {
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            auto *status = f.window->findChild<QLabel *>("diffStatus");
            QVERIFY(status);
            QVERIFY2(status->text().contains("Entry"), qPrintable(status->text()));
            f.open("_External");
            // Before its comparison runs, the page already says which symbol it is comparing, and that the diff on
            // the page is still Entry's.
            QVERIFY2(status->text().startsWith("Comparing _External") &&
                         (!status->text().contains("Entry") || status->text().endsWith("Showing Entry until it is ready.")),
                     qPrintable(status->text()));
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            QVERIFY2(status->text().contains("_External"), qPrintable(status->text()));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // Writes the fixture's object with these functions: a name in copies is given the original's code, any other
    // name some other code. The data symbol stays.
    static void write_functions(ws::Fixture &f, const QStringList &names, const QStringList &copies)
    {
        const auto image = load_pe(f.data.image_path);
        auto code = image.read(Rva{0x1000}, 6);
        const auto original = code;
        code.clear();
        std::vector<diffzilla::Symbol> symbols;
        std::vector<Relocation> relocations;
        std::uint8_t filler = 0x40;
        for (const auto &name : names)
        {
            const auto offset = static_cast<std::uint32_t>(code.size());
            if (copies.contains(name))
            {
                code.insert(code.end(), original.begin(), original.end());
                relocations.push_back({"field" + std::to_string(offset), "code", offset + 1, RelocationKind::Dir32, "external", 0});
            }
            else
            {
                auto other = original;
                for (auto &byte : other)
                    byte = static_cast<std::remove_reference_t<decltype(byte)>>(filler++);
                code.insert(code.end(), other.begin(), other.end());
            }
            symbols.push_back({"function" + std::to_string(offset), name.toStdString(), SymbolBinding::External,
                               SymbolKind::Function, DefinedSymbol{"code", offset}, 6});
        }
        symbols.push_back({"external", "_External", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}});
        std::vector<Section> sections{{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{std::move(code)}},
                                      {"data", ".rdata", Rva{0x2000}, 4, SectionKind::ReadOnlyData, InitializedData{image.read(Rva{0x2000}, 4)}}};
        const auto object = emit_coff(ExportPlan(std::move(sections), std::move(symbols), std::move(relocations)));
        std::ofstream file(f.data.object_path, std::ios::binary);
        file.write(reinterpret_cast<const char *>(object.bytes.data()), static_cast<std::streamsize>(object.bytes.size()));
        file.close();
        ws::previously_written(f.data.object_path);
    }
    void a_lost_pair_lists_the_candidates_in_place_and_two_clicks_pair_them()
    {
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            QVERIFY(!f.context->session().info().can_undo);
            // The function is renamed in your source: the open function loses its pair.
            write_functions(f, {"Other", "RenamedEntry", "Third"}, {"RenamedEntry"});
            f.refresh();
            auto *list = f.window->pair_list();
            QTRY_VERIFY(list->isVisible());
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            auto *filter = list->findChild<QLineEdit *>("pairCandidateFilter");
            QVERIFY(rows && filter);
            QTRY_VERIFY(QApplication::focusWidget() == filter);
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            // Functions only, the best match first.
            const auto shown = list->shown();
            QCOMPARE(shown.size(), std::size_t(3));
            QCOMPARE(shown.front().name, QString("RenamedEntry"));
            QVERIFY(shown.front().score && *shown.front().score > shown[1].score.value_or(0));
            QVERIFY2(rows->item(0)->text().startsWith("RenamedEntry · "), qPrintable(rows->item(0)->text()));
            // Typing filters.
            QTest::keyClicks(filter, "thi");
            QCOMPARE(rows->count(), 1);
            QVERIFY(rows->item(0)->text().startsWith("Third"));
            filter->clear();
            QCOMPARE(rows->count(), 3);
            // The first click chooses the row; the second pairs.
            const auto center = rows->visualItemRect(rows->item(0)).center();
            QTest::mouseClick(rows->viewport(), Qt::LeftButton, {}, center);
            QVERIFY(list->isVisible());
            QVERIFY(!f.context->session().busy() && !f.context->session().info().can_undo);
            auto *view = page->findChild<FunctionDiffView *>();
            // From the second click until the new pair's diff is ready, the page is never empty: the last diff of
            // the function stays under the banner.
            int blank = 0;
            QTimer sample;
            connect(&sample, &QTimer::timeout, page, [&] {
                if (page->isVisible() && testing::compare::WorkerProbe::view_model(*view)->rowCount() == 0)
                    ++blank;
            });
            sample.start(1);
            QElapsedTimer clock;
            clock.start();
            QTest::mouseClick(rows->viewport(), Qt::LeftButton, {}, center);
            // The list stays, turned off, until the pair's diff replaces it.
            QVERIFY(!list->isVisible() || !rows->isEnabled());
            QTRY_VERIFY_WITH_TIMEOUT(!list->isVisible(), 15000);
            auto *status = f.window->findChild<QLabel *>("diffStatus");
            QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("RenamedEntry") && status->text().contains("↔") &&
                                     !testing::compare::WorkerProbe::shown_rows(*view).isEmpty(), 15000);
            sample.stop();
            qInfo("Second click to diff: %lld ms, blank samples: %d", clock.elapsed(), blank);
            QCOMPARE(blank, 0);
            QCOMPARE(f.context->session().info().undo_label, QString("Pair symbols in the mapping"));
            f.ready();
            QCOMPARE(f.facts("RenamedEntry")["symbol_id"].toString(), QString("entry"));
            // One undo step records the pair.
            f.context->session().undo();
            QTRY_VERIFY(!f.context->session().busy());
            QVERIFY(!f.context->session().info().can_undo);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // Pair and rename original gives the original function the new name of your source: the names match, the pair
    // saved for the old name goes, the diff replaces the list, and one undo brings the old name and the pair back. A
    // name another symbol of the mapping uses turns the choice off, and a check that another row or Cancel overtakes
    // changes nothing.
    void pair_and_rename_original_renames_the_original_in_the_mapping()
    {
        try
        {
            // The mapping has the saved pair Entry ↔ Entry.
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            auto &session = f.context->session();
            const auto mapping_name = [&](const char *id) {
                for (const auto &symbol : f.window->frame()->capture.revision.symbols())
                    if (symbol.id == id)
                        return QString::fromStdString(symbol.name);
                return QString{};
            };
            // The mapping's data symbol takes the name Third, which your object then uses for a function.
            SymbolEdit data;
            data.symbol_id = "external";
            data.name = "Third";
            data.contribution_id = "data";
            data.rva = Rva{0x2000};
            data.binding = SymbolBinding::External;
            data.kind = SymbolKind::Data;
            data.size = 4;
            session.update_symbol(data);
            QTRY_VERIFY(!session.busy() && session.info().can_undo);
            const auto data_label = session.info().undo_label;
            f.ready();
            // The function is renamed in your source: the original Entry loses its pair.
            write_functions(f, {"Other", "RenamedEntry", "Third"}, {"RenamedEntry"});
            f.refresh();
            auto *list = f.window->pair_list();
            QTRY_VERIFY(list->isVisible());
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            auto *pair = list->findChild<QPushButton *>("pairCandidatePair");
            auto *rename = list->findChild<QPushButton *>("pairCandidatePairRename");
            QVERIFY(rows && pair && rename);
            QCOMPARE(pair->text(), QString("Pair"));
            QCOMPARE(rename->shortcut(), QKeySequence(Qt::ALT | Qt::Key_R));
            const auto row_of = [&](const QString &name) {
                for (int n = 0; n < rows->count(); ++n)
                    if (rows->item(n)->text().startsWith(name + " · "))
                        return n;
                return -1;
            };
            if (row_of("Third") < 0)
            {
                list->findChild<QCheckBox *>("pairCandidateShowPaired")->setChecked(true);
                QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            }
            // The first click on a row only chooses it, because the list opened by itself.
            const auto choose = [&](const QString &name) {
                const auto n = row_of(name);
                QVERIFY2(n >= 0, qPrintable(name));
                QTest::mouseClick(rows->viewport(), Qt::LeftButton, {}, rows->visualItemRect(rows->item(n)).center());
                QCOMPARE(rows->currentRow(), n);
            };
            choose("Third");
            QVERIFY(pair->isEnabled());
            QVERIFY(!rename->isEnabled());
            QVERIFY2(rename->toolTip().contains("Another symbol in the mapping already uses the name Third"),
                     qPrintable(rename->toolTip()));
            choose("RenamedEntry");
            QVERIFY(list->isVisible() && pair->isEnabled() && rename->isEnabled());
            QVERIFY2(rename->toolTip().startsWith("Renames Entry to RenamedEntry in the mapping"),
                     qPrintable(rename->toolTip()));
            // Another row, chosen while the name is checked, makes the check stale: nothing is renamed.
            rename->click();
            choose("Other");
            QTest::qWait(500);
            QTRY_VERIFY(!session.busy());
            QVERIFY(list->isVisible());
            QCOMPARE(session.info().undo_label, data_label);
            // Leaving the Symbol page while the name is checked: nothing is renamed.
            rename->click();
            f.window->set_size(DiffWorkspace::Object);
            QTest::qWait(500);
            QTRY_VERIFY(!session.busy());
            QCOMPARE(session.info().undo_label, data_label);
            f.window->set_size(DiffWorkspace::Symbol);
            QTRY_VERIFY(list->isVisible());
            choose("RenamedEntry");
            // A rename the worker refuses is not announced: the list comes back, with the refusal on it.
            {
                QJsonObject rebuilt;
                for (const auto &candidate : list->shown())
                    if (candidate.name == "RenamedEntry")
                        rebuilt = candidate.row;
                auto moved = list->subject().row;
                QVERIFY(moved["original_rva"].isDouble());
                moved["original_rva"] = 0x1001;
                testing::compare::WorkerProbe::confirm_rename(*f.window, rebuilt, moved, "Synthetic warning");
                list->pair_and_rename(rebuilt, moved);
                QVERIFY(!rows->isEnabled() && !rename->isEnabled());
                QTRY_VERIFY_WITH_TIMEOUT(rows->isEnabled() && !session.busy(), 15000);
                QVERIFY2(list->problem().contains("moved"), qPrintable(list->problem()));
                QVERIFY(list->isVisible() && rename->isEnabled());
                QVERIFY(!f.window->statusBar()->currentMessage().startsWith("Renamed"));
                QCOMPARE(session.info().undo_label, data_label);
            }
            if (const auto folder = qEnvironmentVariable("DIFFZILLA_PAIR_RENAME_CAPTURE"); !folder.isEmpty())
            {
                QDir().mkpath(folder);
                QVERIFY(f.window->grab().save(QDir(folder).filePath("pair-and-rename-original.png")));
            }
            rename->click();
            QTRY_VERIFY2_WITH_TIMEOUT(!list->isVisible(), qPrintable(list->problem()), 15000);
            auto *view = page->findChild<FunctionDiffView *>();
            auto *status = f.window->findChild<QLabel *>("diffStatus");
            QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("RenamedEntry") && status->text().contains("↔") &&
                                         !testing::compare::WorkerProbe::shown_rows(*view).isEmpty(), 15000);
            QVERIFY2(f.window->statusBar()->currentMessage().startsWith("Renamed Entry to RenamedEntry in the mapping."),
                     qPrintable(f.window->statusBar()->currentMessage()));
            QCOMPARE(session.info().undo_label, QString("Apply name in the mapping"));
            f.ready();
            QCOMPARE(mapping_name("entry"), QString("RenamedEntry"));
            QCOMPARE(f.facts("RenamedEntry")["symbol_id"].toString(), QString("entry"));
            // The names match: no pair is saved, and the pair saved for the old name is gone in the same step.
            QVERIFY(session.info().diff_configuration.pairs().empty());
            // One undo step brings the old name and its pair back; the data symbol's rename is the step before it.
            session.undo();
            QTRY_VERIFY(!session.busy());
            f.ready();
            QCOMPARE(mapping_name("entry"), QString("Entry"));
            QCOMPARE(mapping_name("external"), QString("Third"));
            QCOMPARE(session.info().diff_configuration.pairs().size(), std::size_t(1));
            QCOMPARE(session.info().undo_label, data_label);
            // Entry is gone from your object again. Cancel while the name is checked: nothing is renamed.
            QTRY_VERIFY_WITH_TIMEOUT(list->isVisible(), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            choose("RenamedEntry");
            QTRY_VERIFY(rename->isEnabled());
            rename->click();
            list->findChild<QPushButton *>("pairCandidateCancel")->click();
            QTest::qWait(500);
            QTRY_VERIFY(!session.busy());
            QCOMPARE(session.info().undo_label, data_label);
            QCOMPARE(mapping_name("entry"), QString("Entry"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // The two names differ only in what the compiler adds, so they read the same. The messages show the linkage names.
    void pair_and_rename_original_tells_names_apart_that_read_the_same()
    {
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            write_functions(f, {"Other", "_Entry@8", "Third"}, {"_Entry@8"});
            f.refresh();
            auto *list = f.window->pair_list();
            QTRY_VERIFY(list->isVisible());
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            auto *rename = list->findChild<QPushButton *>("pairCandidatePairRename");
            QVERIFY(rows && rename);
            const auto found = rows->findItems("_Entry@8 · ", Qt::MatchStartsWith);
            QCOMPARE(found.size(), 1);
            QTest::mouseClick(rows->viewport(), Qt::LeftButton, {}, rows->visualItemRect(found.front()).center());
            QVERIFY(rename->isEnabled());
            QVERIFY2(rename->toolTip().startsWith("Renames Entry to _Entry@8 in the mapping"), qPrintable(rename->toolTip()));
            rename->click();
            QTRY_VERIFY2_WITH_TIMEOUT(!list->isVisible(), qPrintable(list->problem()), 15000);
            QVERIFY2(f.window->statusBar()->currentMessage().startsWith("Renamed Entry to _Entry@8 in the mapping."),
                     qPrintable(f.window->statusBar()->currentMessage()));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // The comparison does not pair numbered data such as $SG1 by its name alone, so a rename would not pair it: the
    // choice is off and its tooltip says to use Pair.
    void pair_and_rename_original_is_off_for_numbered_data_symbols()
    {
        try
        {
            ws::Fixture f(false, false, true, false);
            f.open();
            f.ready();
            // Nothing in the code refers to the data, so no link says which original data $SG1 is.
            {
                const auto image = load_pe(f.data.image_path);
                std::vector<Section> sections{
                    {"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}},
                    {"data", ".rdata", Rva{0x2000}, 4, SectionKind::ReadOnlyData, InitializedData{image.read(Rva{0x2000}, 4)}}};
                const auto object = emit_coff(ExportPlan(std::move(sections),
                    {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
                     {"numbered", "$SG1", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}}},
                    {}));
                std::ofstream file(f.data.object_path, std::ios::binary);
                file.write(reinterpret_cast<const char *>(object.bytes.data()), static_cast<std::streamsize>(object.bytes.size()));
                file.close();
                ws::previously_written(f.data.object_path);
            }
            f.refresh();
            f.window->set_size(DiffWorkspace::Object);
            auto *objects = f.window->findChild<QTreeView *>("workspaceObjectRows");
            QModelIndex numbered;
            QTRY_VERIFY([&] {
                for (int group = 0; group < objects->model()->rowCount(); ++group)
                    for (int n = 0; n < objects->model()->rowCount(objects->model()->index(group, 0)); ++n)
                        if (const auto index = objects->model()->index(n, 0, objects->model()->index(group, 0));
                            index.data(Qt::UserRole).toJsonObject()["name"] == "$SG1")
                            numbered = index;
                return numbered.isValid();
            }());
            objects->setCurrentIndex(numbered);
            auto *pair_with = f.window->findChild<QAction *>("workspaceObjectPair");
            QVERIFY(pair_with);
            QTRY_VERIFY2(pair_with->isEnabled(), qPrintable(pair_with->toolTip()));
            pair_with->trigger();
            auto *list = f.window->pair_list();
            QTRY_VERIFY(list->isVisible());
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            if (rows->count() == 0)
                list->findChild<QCheckBox *>("pairCandidateShowPaired")->setChecked(true);
            QTRY_VERIFY(rows->count() > 0);
            rows->setCurrentRow(0);
            auto *rename = list->findChild<QPushButton *>("pairCandidatePairRename");
            QVERIFY(list->findChild<QPushButton *>("pairCandidatePair")->isEnabled());
            QVERIFY(!rename->isEnabled());
            QVERIFY2(rename->toolTip().contains("does not pair numbered data such as $SG1"), qPrintable(rename->toolTip()));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // A mapping rename that leaves the open function without a pair never shows an empty page: the last diff stays
    // until the pair list replaces it, and an undo brings back the diff.
    void a_mapping_rename_that_breaks_the_pair_lists_the_candidates_without_a_blank_page()
    {
        try
        {
            ws::Fixture f(false, false, true, false);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            auto *view = page->findChild<FunctionDiffView *>();
            auto *status = f.window->findChild<QLabel *>("diffStatus");
            auto *list = f.window->pair_list();
            QVERIFY(view && status && list);
            QVERIFY(testing::compare::WorkerProbe::view_model(*view)->rowCount() > 0);
            QVERIFY(!list->isVisible());
            int blank = 0;
            QTimer sample;
            connect(&sample, &QTimer::timeout, page, [&] {
                if (page->isVisible() && testing::compare::WorkerProbe::view_model(*view)->rowCount() == 0)
                    ++blank;
            });
            sample.start(1);
            auto &session = f.context->session();
            SymbolEdit rename;
            rename.symbol_id = "entry";
            rename.name = "Moved";
            rename.contribution_id = "code";
            rename.rva = Rva{0x1000};
            rename.binding = SymbolBinding::External;
            rename.kind = SymbolKind::Function;
            rename.size = 6;
            session.update_symbol(rename);
            // Nothing pairs Entry in your object with Moved: the list of what Moved can pair with replaces the diff.
            QTRY_VERIFY_WITH_TIMEOUT(list->isVisible(), 15000);
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            const auto shown = list->shown();
            QVERIFY(!shown.empty());
            QCOMPARE(shown.front().name, QString("Entry"));
            f.ready();
            QVERIFY(list->isVisible());
            QVERIFY2(status->text().contains("has no pair"), qPrintable(status->text()));
            // The undo pairs them again, and the diff comes back in place of the list.
            session.undo();
            QTRY_VERIFY_WITH_TIMEOUT(!list->isVisible() && page->isVisible() &&
                                         !testing::compare::WorkerProbe::shown_rows(*view).isEmpty(), 15000);
            f.ready();
            QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("Entry") && status->text().contains("↔"), 15000);
            sample.stop();
            QCOMPARE(blank, 0);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void stepping_to_another_function_shows_its_diff_without_a_blank_page()
    {
        try
        {
            ws::Fixture f(false, false, true);
            write_functions(f, {"Entry", "Other", "Third"}, {"Entry"});
            f.refresh();
            f.open();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            auto *view = page->findChild<FunctionDiffView *>();
            auto *next = page->findChild<QAction *>("diffNextSymbolAction");
            QVERIFY(view && next);
            const auto scores = testing::compare::WorkerProbe::memo_scores(*page);
            QVERIFY(scores);
            int blank = 0;
            QTimer sample;
            connect(&sample, &QTimer::timeout, page, [&] {
                if (testing::compare::WorkerProbe::view_model(*view)->rowCount() == 0)
                    ++blank;
            });
            sample.start(1);
            const auto row = testing::compare::WorkerProbe::project_row(*page);
            auto *status = f.window->findChild<QLabel *>("diffStatus");
            QVERIFY(status);
            next->trigger();
            // Until its own rows arrive, the last diff stays, and the banner names the new function, out of date.
            if (testing::compare::WorkerProbe::project_row(*page) != row && !testing::compare::WorkerProbe::idle(*page))
                QVERIFY2(status->text().startsWith("Comparing ") && status->property("outOfDate").toBool(),
                         qPrintable(status->text()));
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::project_row(*page) != row &&
                                         testing::compare::WorkerProbe::idle(*page), 15000);
            sample.stop();
            const auto shown = testing::compare::WorkerProbe::project_row(*page);
            QVERIFY(shown && shown->facts["name"].toString() != row->facts["name"].toString());
            QCOMPARE(blank, 0);
            // The step used the object's scores it already had.
            QCOMPARE(testing::compare::WorkerProbe::memo_scores(*page), scores);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // While a step waits for its diff, the banner gives the function being compared and the one still shown.
    void a_slow_step_names_both_functions_in_the_banner()
    {
        try
        {
            ws::Fixture f(false, false, true);
            write_functions(f, {"Entry", "Other", "Third"}, {"Entry"});
            f.refresh();
            f.open();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            auto *view = page->findChild<FunctionDiffView *>();
            auto *next = page->findChild<QAction *>("diffNextSymbolAction");
            auto *status = f.window->findChild<QLabel *>("diffStatus");
            QVERIFY(view && next && status);
            const auto rows = testing::compare::WorkerProbe::view_model(*view)->rowCount();
            QVERIFY(rows > 0);
            // The page's worker is busy, as on a loaded machine, so the step waits.
            std::promise<void> release;
            auto started = std::make_shared<std::promise<void>>();
            auto running = started->get_future();
            testing::compare::WorkerProbe::delay_comparison(*page, release.get_future().share(), started);
            auto unblock = qScopeGuard([&] { release.set_value(); });
            QVERIFY(running.wait_for(std::chrono::seconds(15)) == std::future_status::ready);
            next->trigger();
            QTest::qWait(100);
            // The next symbol in the object's order is compared; Entry stays on the page until it is ready.
            const auto banner = status->text();
            QVERIFY2(banner.startsWith("Comparing ") && !banner.startsWith("Comparing Entry") &&
                         banner.endsWith("Showing Entry until it is ready."), qPrintable(banner));
            const auto next_name = banner.mid(10, banner.indexOf(QChar(0x2026)) - 10);
            QVERIFY(status->property("outOfDate").toBool());
            QCOMPARE(testing::compare::WorkerProbe::view_model(*view)->rowCount(), rows);
            // The user sees it: the banner above the diff says it, and the header marks the diff out of date.
            auto *shown = f.window->findChild<QWidget *>("diffBanner");
            auto *chip = f.window->findChild<QWidget *>("diffChipStale");
            QVERIFY(shown && shown->isVisible() && chip && chip->isVisible());
            if (const auto capture = qEnvironmentVariable("DIFFZILLA_STEP_BANNER_CAPTURE"); !capture.isEmpty())
            {
                QVERIFY(f.window->grab().save(capture));
            }
            unblock.dismiss();
            release.set_value();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page) && !status->property("outOfDate").toBool() &&
                                         !status->text().contains("Showing"), 15000);
            QVERIFY2(!next_name.isEmpty() && status->text().contains(next_name), qPrintable(status->text()));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void a_rebuild_while_another_application_is_active_compares_the_open_object_only()
    {
        try
        {
            ws::Fixture f(false, true, true);
            f.open();
            f.ready();
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            const auto before = f.window->frame();
            const auto member = f.facts("Entry")["member_identity"].toString();
            const auto scores = f.context->project_scores();
            const auto row = testing::compare::WorkerProbe::project_row(*page);
            QVERIFY(row && row->frame == before);
            ws::active(Qt::ApplicationInactive);
            auto resume = qScopeGuard([] { ws::active(); });
            // The editor is in front and rebuilds the open object.
            f.write("Entry", "_External", {}, true);
            QTRY_VERIFY_WITH_TIMEOUT(scores->focused_frame("one/item.obj", member) &&
                                         testing::compare::WorkerProbe::project_row(*page) &&
                                         testing::compare::WorkerProbe::project_row(*page)->frame != before &&
                                         testing::compare::WorkerProbe::idle(*page), 15000);
            // The Symbol page shows the new comparison; the whole project waits.
            QVERIFY(testing::compare::WorkerProbe::project_row(*page)->frame ==
                    scores->focused_frame("one/item.obj", member));
            QTest::qWait(300);
            QVERIFY(f.window->frame() == before);
            resume.dismiss();
            ws::active();
            QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() != before, 15000);
            f.ready();
            QVERIFY(!scores->focused_frame("one/item.obj", member));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // A build that writes the object several times while the editor is in front: the object is compared for its
    // last state, and the runs for the states before it do not pile up.
    void several_rebuilds_while_inactive_end_with_the_last_object_compared()
    {
        try
        {
            ws::Fixture f(false, true, true);
            // Entry starts different from the original, so only the last write below gives 100 %.
            write_functions(f, {"Entry", "Other"}, {});
            f.refresh();
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            const auto before = f.window->frame();
            const auto member = f.facts("Entry")["member_identity"].toString();
            const auto scores = f.context->project_scores();
            const auto times = testing::compare::WorkerProbe::time_runs(*f.window->project_page());
            const auto count = [&](const char *part) {
                const std::lock_guard lock(times->mutex);
                const auto at = times->parts.find(part);
                return at == times->parts.end() ? std::uint64_t{0} : at->second.count;
            };
            ws::active(Qt::ApplicationInactive);
            auto resume = qScopeGuard([] { ws::active(); });
            // Six writes 40 ms apart: Entry differs from the original in all but the last.
            constexpr int writes = 6;
            for (int n = 0; n < writes; ++n)
            {
                write_functions(f, {"Entry", "Other"}, n + 1 == writes ? QStringList{"Entry"} : QStringList{});
                QTest::qWait(40);
            }
            QElapsedTimer settle;
            settle.start();
            const auto focused_entry = [&]() -> QJsonObject {
                const auto frame = scores->focused_frame("one/item.obj", member);
                if (!frame)
                    return {};
                for (const auto &value : frame->symbols)
                    if (const auto row = value.toObject(); row["name"] == "Entry")
                        return row;
                return {};
            };
            // The last state: Entry has the original's code again.
            QTRY_VERIFY2_WITH_TIMEOUT(focused_entry()["strict_percent"].toDouble() == 100.0 &&
                                         testing::compare::WorkerProbe::project_row(*page) &&
                                         testing::compare::WorkerProbe::project_row(*page)->frame ==
                                             scores->focused_frame("one/item.obj", member) &&
                                         testing::compare::WorkerProbe::idle(*page),
                                      qPrintable(testing::compare::WorkerProbe::state(*f.window->project_page()) + " | " +
                                                 testing::compare::WorkerProbe::state(*page)), 15000);
            const auto settled_ms = settle.elapsed();
            QTest::qWait(500);
            // Nothing more runs once the last state is shown.
            const auto prepared = count("prepare"), built = count("build frame");
            qInfo("%d writes 40 ms apart: settled %lld ms after the last write; %llu prepared and %llu published runs",
                  writes, settled_ms, static_cast<unsigned long long>(prepared), static_cast<unsigned long long>(built));
            QVERIFY2(built < writes, qPrintable(QString::number(built)));
            QCOMPARE(focused_entry()["strict_percent"].toDouble(), 100.0);
            QVERIFY(f.window->frame() == before);
            resume.dismiss();
            ws::active();
            QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() != before, 15000);
            f.ready();
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void pair_with_lists_paired_symbols_on_request_and_cancel_changes_nothing()
    {
        try
        {
            ws::Fixture f;
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            const auto pair_names = [&] {
                QStringList out;
                for (const auto &pair : f.context->session().info().diff_configuration.pairs())
                    out << QString::fromStdString(pair.unit + ':' + pair.base_symbol);
                return out;
            };
            const auto pairs = pair_names();
            QCOMPARE(pairs.size(), 1);
            // Pair with… on the open function: its pair stays until another is chosen.
            auto *action = page->findChild<QAction *>("diffPairDefinition");
            QTRY_VERIFY(action->isEnabled());
            action->trigger();
            auto *list = f.window->pair_list();
            QTRY_VERIFY(list->isVisible());
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            auto *paired = list->findChild<QCheckBox *>("pairCandidateShowPaired");
            QVERIFY(rows && paired);
            // Esc goes back to the diff as it was.
            QTest::keyClick(list->findChild<QLineEdit *>("pairCandidateFilter"), Qt::Key_Escape);
            QVERIFY(!list->isVisible());
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QVERIFY(page->isVisible());
            QVERIFY(!f.context->session().busy() && !f.context->session().info().can_undo);
            QCOMPARE(pair_names(), pairs);
            // From the Object page, a function with no pair opens the same list, and Cancel changes nothing.
            write_functions(f, {"Entry", "Extra"}, {"Entry"});
            f.refresh();
            f.window->set_size(DiffWorkspace::Object);
            auto *objects = f.window->findChild<QTreeView *>("workspaceObjectRows");
            QModelIndex extra;
            QTRY_VERIFY([&] {
                for (int group = 0; group < objects->model()->rowCount(); ++group)
                    for (int n = 0; n < objects->model()->rowCount(objects->model()->index(group, 0)); ++n)
                        if (const auto index = objects->model()->index(n, 0, objects->model()->index(group, 0));
                            index.data(Qt::UserRole).toJsonObject()["name"] == "Extra")
                            extra = index;
                return extra.isValid();
            }());
            objects->setCurrentIndex(extra);
            emit objects->activated(extra);
            QTRY_VERIFY(list->isVisible());
            // The module's only function is paired, so the list is empty until paired symbols are shown.
            QCOMPARE(rows->count(), 0);
            paired->setChecked(true);
            QCOMPARE(rows->count(), 1);
            QVERIFY2(rows->item(0)->text().contains("paired with Entry"), qPrintable(rows->item(0)->text()));
            list->findChild<QPushButton *>("pairCandidateCancel")->click();
            QVERIFY(!list->isVisible());
            QCOMPARE(f.window->size(), DiffWorkspace::Object);
            QVERIFY(!f.context->session().info().can_undo);
            QCOMPARE(pair_names(), pairs);
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // The real clicks of a pair from the Object page: one on the row's Pair with…, one on the symbol in the list.
    void pairing_from_the_object_page_takes_two_clicks()
    {
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            // Entry is gone from your object; Other has its code.
            write_functions(f, {"Third", "Other"}, {"Other"});
            f.refresh();
            auto *list = f.window->pair_list();
            QTRY_VERIFY(list->isVisible());
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            f.window->set_size(DiffWorkspace::Object);
            auto *objects = f.window->findChild<QTreeView *>("workspaceObjectRows");
            QModelIndex entry;
            QTRY_VERIFY([&] {
                for (int group = 0; group < objects->model()->rowCount(); ++group)
                    for (int n = 0; n < objects->model()->rowCount(objects->model()->index(group, 0)); ++n)
                        if (const auto index = objects->model()->index(n, 0, objects->model()->index(group, 0));
                            index.data(Qt::UserRole).toJsonObject()["symbol_id"] == "entry" &&
                            index.data(Qt::UserRole).toJsonObject()["state"] == "not-built")
                            entry = index;
                return entry.isValid();
            }());
            objects->scrollTo(entry);
            // Click 1: Pair with… on the original symbol's row.
            const auto cell = objects->visualRect(entry.siblingAtColumn(6));
            QVERIFY(cell.isValid());
            QTest::mouseClick(objects->viewport(), Qt::LeftButton, {}, cell.center());
            QTRY_VERIFY(list->isVisible());
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            QVERIFY2(rows->count() >= 1 && rows->item(0)->text().startsWith("Other · "), qPrintable(rows->item(0)->text()));
            QVERIFY(!f.context->session().info().can_undo);
            // A click within a double-click time of the list opening belongs to the click that opened it.
            QTest::qWait(QApplication::doubleClickInterval() + 50);
            // Click 2: the symbol pairs.
            QTest::mouseClick(rows->viewport(), Qt::LeftButton, {}, rows->visualItemRect(rows->item(0)).center());
            QVERIFY(!list->isVisible() || !rows->isEnabled());
            QTRY_VERIFY_WITH_TIMEOUT(!list->isVisible(), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(!f.context->session().busy() && f.context->session().info().can_undo, 15000);
            QCOMPARE(f.context->session().info().undo_label, QString("Pair symbols in the mapping"));
            f.ready();
            QCOMPARE(f.facts("Other")["symbol_id"].toString(), QString("entry"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // A quick double-click on a symbol in the list pairs it. The second click of a double-click is no click of its own.
    void a_double_click_on_a_candidate_pairs_it()
    {
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            write_functions(f, {"Other", "RenamedEntry", "Third"}, {"RenamedEntry"});
            f.refresh();
            auto *list = f.window->pair_list();
            QTRY_VERIFY(list->isVisible());
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 15000);
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            const auto center = rows->visualItemRect(rows->item(0)).center();
            // What Windows sends for a double-click: press, release, press, double-click, release.
            QTest::mousePress(rows->viewport(), Qt::LeftButton, {}, center);
            QTest::mouseRelease(rows->viewport(), Qt::LeftButton, {}, center);
            QVERIFY(list->isVisible());
            QTest::mousePress(rows->viewport(), Qt::LeftButton, {}, center);
            QTest::mouseDClick(rows->viewport(), Qt::LeftButton, {}, center);
            QTest::mouseRelease(rows->viewport(), Qt::LeftButton, {}, center);
            QVERIFY(!list->isVisible() || !rows->isEnabled());
            QTRY_VERIFY_WITH_TIMEOUT(!list->isVisible(), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(!f.context->session().busy() && f.context->session().info().can_undo, 15000);
            QCOMPARE(f.context->session().info().undo_label, QString("Pair symbols in the mapping"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // Until the user chooses, the selection is the top row while the scores come in; after a choice the row stays
    // the user's and the order does not change under them. The rows are sorted once per batch of scores.
    void the_pair_list_selection_follows_the_best_row_until_the_user_chooses()
    {
        try
        {
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            QStringList names;
            for (int n = 0; n < 120; ++n)
                names << QString("Function%1").arg(n, 3, 10, QChar('0'));
            names << "RenamedEntry";
            write_functions(f, names, {"RenamedEntry"});
            f.refresh();
            auto *list = f.window->pair_list();
            QTRY_VERIFY_WITH_TIMEOUT(list->isVisible(), 15000);
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            // Untouched: whatever the order, the selection is the top row.
            QTimer sample;
            int off_top = 0;
            connect(&sample, &QTimer::timeout, list, [&] {
                if (!list->touched() && rows->count() && rows->currentRow() != 0)
                    ++off_top;
            });
            sample.start(1);
            QTRY_VERIFY_WITH_TIMEOUT(!list->scoring(), 30000);
            sample.stop();
            QCOMPARE(off_top, 0);
            QCOMPARE(rows->currentRow(), 0);
            QCOMPARE(list->shown().front().name, QString("RenamedEntry"));
            // Far fewer sorts than results.
            qInfo("Sorts for %d candidates: %zu", rows->count(), list->sorts());
            QVERIFY2(list->sorts() < 60, qPrintable(QString::number(list->sorts())));
            if (const auto capture = qEnvironmentVariable("DIFFZILLA_PAIR_LIST_CAPTURE"); !capture.isEmpty())
                QVERIFY(f.window->grab().save(capture));
            // A choice of the user's: the arrow key moves to the next row, which stays chosen.
            auto *filter = list->findChild<QLineEdit *>("pairCandidateFilter");
            QTest::keyClick(filter, Qt::Key_Down);
            QVERIFY(list->touched());
            QCOMPARE(rows->currentRow(), 1);
            const auto chosen = rows->currentItem()->toolTip();
            // Show paired symbols lists the rows again; the user's row stays selected.
            list->findChild<QCheckBox *>("pairCandidateShowPaired")->setChecked(true);
            QCOMPARE(rows->currentItem()->toolTip(), chosen);
            // Enter pairs the user's row, not the best one.
            QTest::keyClick(filter, Qt::Key_Return);
            QVERIFY(!list->isVisible() || !rows->isEnabled());
            QTRY_VERIFY_WITH_TIMEOUT(!list->isVisible(), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(!f.context->session().busy() && f.context->session().info().can_undo, 15000);
            f.ready();
            QCOMPARE(f.facts(chosen)["symbol_id"].toString(), QString("entry"));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // The pair list with many candidates: time to the list, time to every score, and the longest pause of the
    // window. DIFFZILLA_PAIR_CANDIDATES sets the number (500 by default).
    void a_pair_list_of_many_candidates_does_not_pause_the_window()
    {
        try
        {
            const int count = qEnvironmentVariableIsSet("DIFFZILLA_PAIR_CANDIDATES")
                                  ? qEnvironmentVariableIntValue("DIFFZILLA_PAIR_CANDIDATES") : 500;
            ws::Fixture f(false, false, true);
            f.open();
            f.ready();
            auto *page = f.window->symbol_page();
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
            QStringList names;
            for (int n = 0; n < count - 1; ++n)
                names << QString("Function%1").arg(n, 4, 10, QChar('0'));
            names << "RenamedEntry";
            write_functions(f, names, {"RenamedEntry"});
            auto *list = f.window->pair_list();
            auto *rows = list->findChild<QListWidget *>("pairCandidateList");
            QElapsedTimer clock, gap;
            qint64 shown_ms = -1, scored_ms = -1, pause_before = 0, pause_scoring = 0;
            QTimer sample;
            sample.setTimerType(Qt::PreciseTimer);
            connect(&sample, &QTimer::timeout, list, [&] {
                const auto pause = gap.restart();
                if (shown_ms < 0 && list->isVisible() && rows->count())
                    shown_ms = clock.elapsed();
                if (shown_ms < 0)
                    pause_before = std::max(pause_before, pause);
                else if (scored_ms < 0)
                    pause_scoring = std::max(pause_scoring, pause);                if (shown_ms >= 0 && scored_ms < 0 && !list->scoring())
                    scored_ms = clock.elapsed();
            });
            clock.start();
            gap.start();
            sample.start(2);
            f.refresh();
            QTRY_VERIFY_WITH_TIMEOUT(scored_ms >= 0, 120000);
            sample.stop();
            qInfo("%d candidates: list shown %lld ms, scored %lld ms after the refresh; longest pause before the list "
                  "%lld ms, while scoring %lld ms; %zu sorts",
                  rows->count(), shown_ms, scored_ms, pause_before, pause_scoring, list->sorts());
            QCOMPARE(rows->count(), count);
            QCOMPARE(list->shown().front().name, QString("RenamedEntry"));
            // A generous bound, for a loaded machine; the measured figures are in the output above.
            // Unoptimized code is several times slower.
#ifdef NDEBUG
            constexpr qint64 longest_pause = 250;
#else
            constexpr qint64 longest_pause = 2500;
#endif
            QVERIFY2(pause_scoring < longest_pause, qPrintable(QString::number(pause_scoring)));
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    // The stable-file check. The waiting callback is called when a file is still in its settle time, so the tests
    // check it instead of short times. A machine busy for longer than the settle time between the write and the
    // check sees a settled file; those attempts are run again.
    void an_outside_write_is_read_after_a_short_stable_check()
    {
        QCOMPARE(output_settle_time, std::chrono::milliseconds(75));
        QTemporaryDir folder;
        const auto file = native_path(folder.path()) / "fresh.obj";
        bool waited = false;
        for (int attempt = 0; attempt < 5 && !waited; ++attempt) {
            QElapsedTimer timer;
            timer.start();
            std::ofstream(file, std::ios::binary | std::ios::trunc) << "written " << attempt;
            const auto stamp = wait_for_settled_inputs(std::span(&file, 1), {}, nullptr, [&] { waited = true; });
            QVERIFY(stamp.has_value());
            if (waited)
                QVERIFY2(timer.elapsed() >= 60 && timer.elapsed() < 3000, qPrintable(QString::number(timer.elapsed())));
        }
        QVERIFY(waited);
    }
    void a_file_written_again_during_the_check_waits_for_the_new_write()
    {
        QTemporaryDir folder;
        const auto file = native_path(folder.path()) / "growing.obj";
        QElapsedTimer since_rewrite;
        std::optional<QByteArray> stamp;
        for (int attempt = 0; attempt < 5 && !since_rewrite.isValid(); ++attempt) {
            std::ofstream(file, std::ios::binary | std::ios::trunc) << "first";
            stamp = wait_for_settled_inputs(std::span(&file, 1), {}, nullptr, [&] {
                std::ofstream(file, std::ios::binary | std::ios::trunc) << "second and longer";
                since_rewrite.start();
            });
        }
        QVERIFY(since_rewrite.isValid());
        QVERIFY2(since_rewrite.elapsed() >= 60, qPrintable(QString::number(since_rewrite.elapsed())));
        // The stamp is the one of the second write: a check of the settled file gives the same one.
        QVERIFY(stamp.has_value());
        QVERIFY(wait_for_settled_inputs(std::span(&file, 1), {}, nullptr, {}) == stamp);
    }
    void an_object_from_our_finished_build_is_read_without_waiting()
    {
        QTemporaryDir folder;
        const auto file = native_path(folder.path()) / "built.obj";
        std::ofstream(file, std::ios::binary) << "built object";
        mark_outputs_final(std::span(&file, 1));
        bool waited = false;
        QVERIFY(wait_for_settled_inputs(std::span(&file, 1), {}, nullptr, [&] { waited = true; }).has_value());
        QVERIFY(!waited);
        // The read itself does not wait for the settle time either. The path is spelled differently.
        NativeTaskControl control;
        const std::atomic_bool focused = true;
        int waits = 0;
        const auto spelled = std::filesystem::path(QString::fromStdWString(file.native()).toUpper().toStdWString());
        const auto read = read_object(spelled, output_read_wait(control, focused, [&] { ++waits; }), control,
                                      [](const std::vector<std::byte>& bytes) { return bytes.size(); });
        QCOMPARE(read, std::size_t{12});
        QCOMPARE(waits, 0);
    }
    void a_broken_object_from_our_finished_build_is_refused_at_once()
    {
        QTemporaryDir folder;
        const auto file = native_path(folder.path()) / "broken-build.obj";
        std::ofstream(file, std::ios::binary) << "not an object";
        mark_outputs_final(std::span(&file, 1));
        NativeTaskControl control;
        const std::atomic_bool focused = true;
        int waits = 0;
        bool refused = false;
        try {
            read_object(file, output_read_wait(control, focused, [&] { ++waits; }), control,
                        [](const std::vector<std::byte>&) -> int { throw ValidationError("broken"); });
        } catch (const ValidationError&) {
            refused = true;
        }
        QVERIFY(refused);
        // Not retried as a file that may be unfinished.
        QCOMPARE(waits, 0);
    }
    void a_new_outside_write_after_our_build_waits_again()
    {
        QTemporaryDir folder;
        const auto file = native_path(folder.path()) / "again.obj";
        bool waited = false;
        for (int attempt = 0; attempt < 5 && !waited; ++attempt) {
            std::ofstream(file, std::ios::binary | std::ios::trunc) << "first";
            mark_outputs_final(std::span(&file, 1));
            QVERIFY(is_final_output(file, std::filesystem::last_write_time(file), std::filesystem::file_size(file)));
            std::ofstream(file, std::ios::binary | std::ios::app) << " and written again";
            QVERIFY(!is_final_output(file, std::filesystem::last_write_time(file), std::filesystem::file_size(file)));
            QVERIFY(wait_for_settled_inputs(std::span(&file, 1), {}, nullptr, [&] { waited = true; }).has_value());
        }
        QVERIFY(waited);
    }
    void a_half_written_object_is_retried_without_showing_an_error()
    {
        QTemporaryDir folder;
        const auto file = native_path(folder.path()) / "half.obj";
        std::ofstream(file, std::ios::binary) << "half";
        NativeTaskControl control;
        const std::atomic_bool focused = true;
        int waits = 0;
        // The writer finishes the file after the first read found it unfinished.
        std::atomic_bool refused = false;
        std::thread writer([&] {
            while (!refused)
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            std::ofstream(file, std::ios::binary | std::ios::app) << " finished";
        });
        std::size_t parsed = 0;
        QString escaped;
        try {
            parsed = read_object(file, output_read_wait(control, focused, [&] { ++waits; }), control,
                                 [&](const std::vector<std::byte>& bytes) {
                                     if (bytes.size() < 13) {
                                         refused = true;
                                         throw ValidationError("incomplete");
                                     }
                                     return bytes.size();
                                 });
        } catch (const std::exception& error) {
            escaped = error.what();
        }
        refused = true;
        writer.join();
        QVERIFY2(escaped.isEmpty(), qPrintable(escaped));
        QCOMPARE(parsed, std::size_t{13});
        // The page shows that it waits for the write, not an error.
        QVERIFY(waits > 0);
    }
    void a_fresh_object_that_never_parses_is_refused_after_the_unfinished_time()
    {
        QTemporaryDir folder;
        const auto file = native_path(folder.path()) / "broken.obj";
        QElapsedTimer timer;
        timer.start();
        std::ofstream(file, std::ios::binary) << "not an object";
        NativeTaskControl control;
        const std::atomic_bool focused = true;
        int parses = 0;
        bool refused = false;
        try {
            read_object(file, output_read_wait(control, focused, [] {}), control,
                        [&](const std::vector<std::byte>&) -> int { ++parses; throw ValidationError("broken"); });
        } catch (const ValidationError&) {
            refused = true;
        }
        QVERIFY(refused);
        QVERIFY(parses > 1);
        QVERIFY2(timer.elapsed() >= 2900 && timer.elapsed() < 10000, qPrintable(QString::number(timer.elapsed())));
    }
    void a_cancelled_read_of_a_fresh_object_stops_at_once_data()
    {
        QTest::addColumn<bool>("cancel");
        QTest::newRow("cancelled") << true;
        QTest::newRow("diffzilla loses focus") << false;
    }
    void a_cancelled_read_of_a_fresh_object_stops_at_once()
    {
        QFETCH(bool, cancel);
        QTemporaryDir folder;
        const auto file = native_path(folder.path()) / "fresh.obj";
        std::ofstream(file, std::ios::binary) << "not an object yet";
        std::stop_source stop;
        NativeTaskControl control{stop.get_token()};
        std::atomic_bool focused = true;
        std::atomic_bool retrying = false;
        std::thread interrupt([&] {
            while (!retrying)
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            if (cancel)
                stop.request_stop();
            else
                focused = false;
        });
        QElapsedTimer timer;
        bool stopped = false;
        try {
            read_object(file, output_read_wait(control, focused, [&] { timer.start(); retrying = true; }), control,
                        [](const std::vector<std::byte>&) -> int { throw ValidationError("unfinished"); });
        } catch (const TaskCancelled&) {
            stopped = cancel;
        } catch (const InputWaitInterrupted& error) {
            stopped = !cancel && error.reason == InputWaitInterrupted::Unfocused;
        } catch (const ValidationError&) {
        }
        retrying = true;
        interrupt.join();
        QVERIFY(stopped);
        // Well within the 3 seconds a fresh file that does not parse is retried.
        QVERIFY2(timer.elapsed() < 1500, qPrintable(QString::number(timer.elapsed())));
    }
    void object_tree_marks_many_changed_rows_with_one_signal_per_folder()
    {
        auto frame = std::make_shared<ImageDiffFrame>();
        QJsonArray inputs;
        QStringList paths;
        for (int n = 0; n < 400; ++n) {
            paths.append(QString("folder%1/object%2.obj").arg(n / 200).arg(n));
            inputs.append(QJsonObject{{"path", paths.back()},
                                      {"figures", QJsonObject{{"measured", QJsonObject{{"match_percent", 50.0}, {"functions", 1}}}}}});
        }
        frame->document = QJsonObject{{"inputs", inputs}};
        ObjectTreeModel model;
        model.set_frame(frame);
        QSignalSpy changed(&model, &QAbstractItemModel::dataChanged);
        model.set_changed(paths);
        QVERIFY2(changed.size() <= 2, qPrintable(QString::number(changed.size())));
        QVERIFY(model.find(paths[123]).data(ObjectTreeModel::OutOfDateRole).toBool());
    }
    void object_page_rewrite_reuses_rows_and_matches_full_rebuild()
    {
        try
        {
            diffzilla::test::TempDir directory("object-page-rewrite");
            testing::DiffFixture data{directory.path(), true};
            const auto objects = directory.path() / "objects";
            std::filesystem::create_directories(objects / "one");
            data.object_path = objects / "one/item.obj";
            const auto section = std::ranges::find_if(data.project.sections, [](const auto& value) {
                return value.start.value == 0x2000;
            });
            QVERIFY(section != data.project.sections.end());
            data.project.contributions.push_back(
                {"data", "unit", section->id, Rva{0x2000}, 4, SectionKind::ReadOnlyData, 4});
            data.project.symbols.back().contribution_id = "data";
            data.project.symbols.back().size = 4;
            data.project.modules.front().object_path = "one/item.obj";
            auto config = parse_diff_configuration(
                {{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='one/item.obj'\n"}});
            config = with_diff_pair(config, "unit", "entry", "Entry");
            data.project.diff_configuration = config;
            data.root = directory.path() / "workspace-project";
            save_project_new(data.project, data.root);
            const auto write_object = [&](bool changed)
            {
                const auto image = load_pe(data.image_path);
                auto code = image.read(Rva{0x1000}, 6);
                if (changed)
                    code[0] ^= std::byte{2};
                std::vector<Section> sections{
                    {"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{code}},
                    {"data", ".rdata", Rva{0x2000}, 4, SectionKind::ReadOnlyData,
                     InitializedData{image.read(Rva{0x2000}, 4)}}};
                const auto object = emit_coff(ExportPlan(
                    std::move(sections),
                    {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
                     {"external", "_ChangedData", SymbolBinding::External, SymbolKind::Data,
                      DefinedSymbol{"data", 0}, {}}},
                    {{"field", "code", 1, RelocationKind::Dir32, "external", 0}}));
                std::ofstream file(data.object_path, std::ios::binary);
                file.write(reinterpret_cast<const char*>(object.bytes.data()),
                           static_cast<std::streamsize>(object.bytes.size()));
                file.close();
                ws::previously_written(data.object_path);
            };
            write_object(false);
            auto context = std::make_shared<ProjectContext>();
            context->session().open(ws::path(data.root), ws::path(data.image_path));
            ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                     "Workspace project did not open");
            auto window = std::make_unique<DiffWorkspace>(context, [](Rva) {});
            window->show();
            ws::active();
            const auto ready = [&]
            {
                ws::wait([&]
                {
                    const auto frame = window->frame();
                    return frame && frame->capture.generation == context->session().info().generation &&
                           frame->capture.epoch == context->session().revision_epoch() && !context->session().busy() &&
                           testing::compare::WorkerProbe::idle(*window->project_page()) &&
                           testing::compare::WorkerProbe::store_idle(*window->project_page()) &&
                           gui::output_reads().readers_idle();
                }, "Workspace results did not settle");
            };
            ready();
            const auto frame_row = [&](const QString& name)
            {
                for (const auto& value : window->frame()->symbols)
                    if (const auto row = value.toObject();
                        row["input"].toString() == "one/item.obj" && row["name"].toString() == name)
                        return row;
                return QJsonObject{};
            };
            const auto entry = frame_row("Entry");
            QVERIFY(!entry.isEmpty());
            window->open_row(context->project_scores()->row(window->frame(), entry));
            ready();
            window->set_size(DiffWorkspace::Object);
            auto* page = static_cast<ObjectPage*>(window->findChild<QWidget*>("workspaceObjectPage"));
            QVERIFY(page);
            auto* rows = page->findChild<QTreeView*>("workspaceObjectRows");
            QVERIFY(rows);
            const auto find_row = [&](const QString& name) -> QModelIndex
            {
                for (int group = 0; group < rows->model()->rowCount(); ++group) {
                    const auto parent = rows->model()->index(group, 0);
                    for (int n = 0; n < rows->model()->rowCount(parent); ++n) {
                        const auto index = rows->model()->index(n, 0, parent);
                        const auto facts = index.data(Qt::UserRole).toJsonObject();
                        if (facts["input"].toString() == "one/item.obj" && facts["name"].toString() == name)
                            return index;
                    }
                }
                return {};
            };
            const auto entry_index = find_row("Entry");
            QVERIFY(entry_index.isValid());
            rows->setCurrentIndex(entry_index);
            QCoreApplication::processEvents();
            auto* notes = page->findChild<QLabel*>("workspaceObjectNotes");
            auto* status = window->findChild<QLabel*>("workspaceObjectStatus");
            auto* caution = page->findChild<QLabel*>("workspaceObjectCaution");
            auto* info = page->findChild<QLabel*>("workspaceObjectInfo");
            auto* pair = page->findChild<QAction*>("workspaceObjectPair");
            auto* own = page->findChild<QAction*>("workspaceObjectOwn");
            auto* apply = page->findChild<QAction*>("workspaceObjectApplyName");
            auto* add = page->findChild<QAction*>("workspaceObjectAddModule");
            QVERIFY(notes);
            QVERIFY(status);
            QVERIFY(caution);
            QVERIFY(info);
            QVERIFY(pair);
            QVERIFY(own);
            QVERIFY(apply);
            QVERIFY(add);
            QVERIFY(notes->text().contains("Apply name in the mapping"));
            QVERIFY(apply->isEnabled());
            QVERIFY(status->text().contains(" of "));

            const auto first_frame = window->frame();
            // The rewrite updates the rows in place: no reset, and changed rows say so.
            QSignalSpy resets(rows->model(), &QAbstractItemModel::modelReset);
            QSignalSpy changes(rows->model(), &QAbstractItemModel::dataChanged);
            write_object(true);
            window->project_page()->findChild<QAction*>("imageDiffRefreshAction")->trigger();
            ready();
            QVERIFY(window->frame() != first_frame);
            QCOMPARE(resets.size(), 0);
            QVERIFY(!changes.isEmpty());
            QVERIFY(rows->currentIndex().isValid());
            QCOMPARE(rows->currentIndex().siblingAtColumn(0).data(Qt::UserRole).toJsonObject()["name"].toString(),
                     QString("Entry"));
            QVERIFY(!notes->text().contains("Apply name in the mapping"));
            QVERIFY(!apply->isEnabled());
            QVERIFY(status->text().contains(" of "));
            // Columns the reuse fitted are as wide as after a full rebuild of the same frame.
            const auto widths = [&] {
                QStringList values;
                for (int column = 0; column < 5; ++column)
                    values << QString::number(rows->columnWidth(column));
                return values;
            };
            const auto reused_widths = widths();
            page->clear();
            page->show_object(window->frame(), "one/item.obj", {});
            QCOMPARE(widths(), reused_widths);

            const auto changed_data = find_row("_ChangedData");
            QVERIFY(changed_data.isValid());
            rows->setCurrentIndex(changed_data);
            QCoreApplication::processEvents();
            QVERIFY(own->isEnabled() && !own->isChecked());
            own->trigger();
            ready();
            const auto owned_row = find_row("_ChangedData");
            QVERIFY(owned_row.isValid());
            rows->setCurrentIndex(owned_row);
            QCoreApplication::processEvents();
            QVERIFY(own->isChecked());
            QVERIFY(notes->text().contains("Not in the original"));
            QVERIFY(status->text().contains(" of "));

            const auto presentation = [&]
            {
                return QStringList{
                    notes->text(), status->text(),
                    QString::number(caution->isHidden()), caution->text(), caution->toolTip(),
                    QString::number(info->isHidden()), info->text(), info->toolTip(),
                    QString::number(pair->isEnabled()), pair->toolTip(),
                    QString::number(own->isEnabled()), QString::number(own->isChecked()), own->toolTip(),
                    QString::number(apply->isEnabled()), apply->toolTip(),
                    QString::number(add->isEnabled()), add->toolTip(),
                    QString::number(rows->columnWidth(0)), QString::number(rows->columnWidth(1)),
                    QString::number(rows->columnWidth(2)), QString::number(rows->columnWidth(3)),
                    QString::number(rows->columnWidth(4))};
            };
            const auto reused = presentation();
            const auto shown_frame = window->frame();
            page->clear();
            page->show_object(shown_frame, "one/item.obj", {});
            const auto rebuilt_row = find_row("_ChangedData");
            QVERIFY(rebuilt_row.isValid());
            rows->setCurrentIndex(rebuilt_row);
            QCoreApplication::processEvents();
            QCOMPARE(presentation(), reused);
        }
        catch (const std::exception& e)
        {
            QFAIL(e.what());
        }
    }
    void object_page_reuse_updates_current_row_and_matches_full_rebuild()
    {
        QMainWindow host;
        ObjectPage page(host);
        host.setCentralWidget(&page);
        host.resize(900, 600);
        host.show();
        const auto make_frame = [](bool after)
        {
            auto frame = std::make_shared<ImageDiffFrame>();
            QJsonObject first{{"input", "part.obj"}, {"name", "Changed"}, {"kind", "code"},
                              {"original_rva", 0x1000}, {"state", "unpaired"}, {"base_symbol_index", 0},
                              {"object_position", 1}, {"object_total", 2},
                              {"difference_summary", after ? QString{} : QString("1 call differs")}};
            if (after)
                first["own"] = true;
            else {
                first["strict_percent"] = 80.0;
                first["may_change"] = true;
                first["comdat"] = true;
                first["out_of_order"] = true;
                first["order_positions"] = QJsonObject{{"object", 2}, {"original", 2}, {"total", 3}};
                first["name_proposals"] = QJsonArray{QJsonObject{{"proposed", "Other"}}};
            }
            QJsonObject second{{"input", "part.obj"}, {"name", "Other"}, {"kind", "code"},
                               {"original_rva", 0x1010}, {"strict_percent", 100.0}, {"state", "matched"},
                               {"base_symbol_index", 1}, {"object_position", 2}, {"object_total", 2}};
            frame->symbols.append(first);
            frame->symbols.append(second);
            frame->object_rows.insert({"part.obj", {}}, std::vector<qsizetype>{0, 1});
            frame->document = QJsonObject{
                {"inputs", QJsonArray{QJsonObject{
                    {"path", "part.obj"},
                    {"apply_names_count", 1},
                    {"figures", QJsonObject{
                        {"workspace", QJsonObject{{"code", QJsonObject{{"count", 2}, {"rows", QJsonArray{0, 1}}}}}},
                        {"counts", QJsonObject{{"paired", 1}}},
                        {"measured", QJsonObject{{"match_percent", 75.0}}}}}}}}};
            return frame;
        };
        const auto first_frame = make_frame(false);
        const auto second_frame = make_frame(true);
        page.show_object(first_frame, "part.obj");
        QCoreApplication::processEvents();
        auto *rows = page.findChild<QTreeView *>("workspaceObjectRows");
        QVERIFY(rows);
        auto *notes = page.findChild<QLabel *>("workspaceObjectNotes");
        auto *status = page.findChild<QLabel *>("workspaceObjectStatus");
        auto *caution = page.findChild<QLabel *>("workspaceObjectCaution");
        auto *info = page.findChild<QLabel *>("workspaceObjectInfo");
        auto *pair = page.findChild<QAction *>("workspaceObjectPair");
        auto *own = page.findChild<QAction *>("workspaceObjectOwn");
        auto *apply = page.findChild<QAction *>("workspaceObjectApplyName");
        auto *add = page.findChild<QAction *>("workspaceObjectAddModule");
        QVERIFY(notes && status && caution && info && pair && own && apply && add);
        const auto group = rows->model()->index(0, 0);
        const auto selected = rows->model()->index(0, 0, group);
        rows->setCurrentIndex(selected);
        rows->selectionModel()->select(rows->model()->index(1, 0, group),
                                       QItemSelectionModel::Select | QItemSelectionModel::Rows);
        QCoreApplication::processEvents();
        QVERIFY(notes->text().contains("Apply name in the mapping"));
        QVERIFY(status->text().contains(QStringLiteral(" \u00B7 1 of 2")));
        QVERIFY(!caution->isHidden() && caution->text() == "out of order");
        QVERIFY(!info->isHidden());
        QVERIFY(pair->isEnabled());
        QVERIFY(own->isEnabled() && !own->isChecked());
        QVERIFY(apply->isEnabled());

        QSignalSpy changes(rows->model(), &QAbstractItemModel::dataChanged);
        QSignalSpy resets(rows->model(), &QAbstractItemModel::modelReset);
        page.show_object(second_frame, "part.obj");
        QCoreApplication::processEvents();
        QCOMPARE(resets.size(), 0);
        bool whole_row = false;
        for (int n = 0; n < changes.size(); ++n) {
            const auto top = changes.at(n).at(0).toModelIndex();
            const auto bottom = changes.at(n).at(1).toModelIndex();
            whole_row = whole_row || (top.column() == 0 && bottom.column() >= 7);
        }
        QVERIFY2(whole_row, "A reused row did not repaint its action cells");
        QCOMPARE(rows->selectionModel()->selectedRows().size(), 1);
        QVERIFY(notes->text().contains("Not in the original"));
        QVERIFY(!notes->text().contains("Apply name in the mapping"));
        QVERIFY(status->text().contains(QStringLiteral(" \u00B7 1 of 2")));
        QVERIFY(caution->isHidden());
        QVERIFY(info->isHidden());
        QVERIFY(own->isChecked() && own->isEnabled());
        QVERIFY(!apply->isEnabled());

        const auto presentation = [&] {
            return QStringList{
                notes->text(), status->text(),
                QString::number(caution->isHidden()), caution->text(), caution->toolTip(),
                QString::number(info->isHidden()), info->text(), info->toolTip(),
                QString::number(pair->isEnabled()), pair->toolTip(),
                QString::number(own->isEnabled()), QString::number(own->isChecked()), own->toolTip(),
                QString::number(apply->isEnabled()), apply->toolTip(),
                QString::number(add->isEnabled()), add->toolTip(),
                QString::number(rows->selectionModel()->selectedRows().size()),
                QString::number(rows->columnWidth(0)), QString::number(rows->columnWidth(1)),
                QString::number(rows->columnWidth(2)), QString::number(rows->columnWidth(3)),
                QString::number(rows->columnWidth(4))};
        };
        const auto reused = presentation();
        page.clear();
        page.show_object(second_frame, "part.obj");
        const auto rebuilt_group = rows->model()->index(0, 0);
        rows->setCurrentIndex(rows->model()->index(0, 0, rebuilt_group));
        QCoreApplication::processEvents();
        QCOMPARE(presentation(), reused);
    }
    void object_page_refit_while_scrolled_down_matches_full_rebuild()
    {
        // A column fits to at most 1000 rows around the view, so the object needs more rows than that. The page is
        // scrolled to the end and the first row gets a wide name and size: the refit must see it, as a full
        // rebuild from the top does.
        QMainWindow host;
        ObjectPage page(host);
        host.setCentralWidget(&page);
        host.resize(900, 600);
        host.show();
        constexpr int count = 2500;
        const auto make_frame = [](bool wide)
        {
            auto frame = std::make_shared<ImageDiffFrame>();
            QJsonArray indices;
            std::vector<qsizetype> order;
            for (int n = 0; n < count; ++n) {
                const bool first = n == 0 && wide;
                frame->symbols.append(QJsonObject{
                    {"input", "part.obj"}, {"name", first ? QString("WideFunctionNameNearTheTop_%1").arg(n) : QString("F%1").arg(n)},
                    {"kind", "code"}, {"original_rva", 0x1000 + 16 * n}, {"strict_percent", 100.0}, {"state", "matched"},
                    {"base_symbol_index", n}, {"base_bytes", first ? 123456789 : 16}});
                indices.append(n);
                order.push_back(n);
            }
            frame->object_rows.insert({"part.obj", {}}, order);
            frame->document = QJsonObject{
                {"inputs", QJsonArray{QJsonObject{
                    {"path", "part.obj"},
                    {"figures", QJsonObject{
                        {"workspace", QJsonObject{{"code", QJsonObject{{"count", count}, {"rows", indices}}}}},
                        {"counts", QJsonObject{{"paired", count}}},
                        {"measured", QJsonObject{{"match_percent", 100.0}}}}}}}}};
            return frame;
        };
        const auto narrow = make_frame(false);
        const auto wide = make_frame(true);
        page.show_object(narrow, "part.obj");
        QCoreApplication::processEvents();
        auto *rows = page.findChild<QTreeView *>("workspaceObjectRows");
        QVERIFY(rows);
        rows->verticalScrollBar()->setValue(rows->verticalScrollBar()->maximum());
        QCoreApplication::processEvents();
        QVERIFY(rows->verticalScrollBar()->value() > 0);
        const auto widths = [&] {
            QStringList values;
            for (int column = 0; column < 5; ++column)
                values << QString::number(rows->columnWidth(column));
            return values;
        };
        const auto narrow_widths = widths();
        QSignalSpy resets(rows->model(), &QAbstractItemModel::modelReset);
        page.show_object(wide, "part.obj");
        QCoreApplication::processEvents();
        QCOMPARE(resets.size(), 0);
        const auto reused = widths();
        QVERIFY(reused != narrow_widths);
        page.clear();
        page.show_object(wide, "part.obj");
        QCoreApplication::processEvents();
        QCOMPARE(widths(), reused);
    }
    void object_page_different_object_updates_chips_and_actions()
    {
        QMainWindow host;
        ObjectPage page(host);
        host.setCentralWidget(&page);
        host.resize(900, 600);
        host.show();
        auto first = std::make_shared<ImageDiffFrame>();
        const QJsonObject old_row{
            {"input", "one.obj"}, {"name", "First"}, {"kind", "code"}, {"original_rva", 0x1000},
            {"strict_percent", 50.0}, {"state", "differing"}, {"may_change", true}, {"comdat", true},
            {"difference_summary", "1 call differs"}, {"object_position", 1}, {"object_total", 2}};
        first->symbols.append(old_row);
        first->object_rows.insert({"one.obj", {}}, {0});
        first->document = QJsonObject{
            {"inputs", QJsonArray{QJsonObject{
                {"path", "one.obj"},
                {"figures", QJsonObject{
                    {"workspace", QJsonObject{{"code", QJsonObject{{"count", 1}, {"rows", QJsonArray{0}}}}}},
                    {"counts", QJsonObject{{"paired", 1}}}}}}}}};
        page.show_object(first, "one.obj");
        auto *rows = page.findChild<QTreeView *>("workspaceObjectRows");
        auto *notes = page.findChild<QLabel *>("workspaceObjectNotes");
        auto *status = page.findChild<QLabel *>("workspaceObjectStatus");
        auto *caution = page.findChild<QLabel *>("workspaceObjectCaution");
        auto *info = page.findChild<QLabel *>("workspaceObjectInfo");
        auto *pair = page.findChild<QAction *>("workspaceObjectPair");
        auto *own = page.findChild<QAction *>("workspaceObjectOwn");
        auto *apply = page.findChild<QAction *>("workspaceObjectApplyName");
        QVERIFY(rows && notes && status && caution && info && pair && own && apply);
        const auto group = rows->model()->index(0, 0);
        rows->setCurrentIndex(rows->model()->index(0, 0, group));
        QCoreApplication::processEvents();
        QVERIFY(!caution->isHidden());
        QVERIFY(!info->isHidden());
        QVERIFY(notes->text().contains("1 call differs"));
        QVERIFY(status->text().contains(QStringLiteral(" \u00B7 1 of 2")));
        QVERIFY(pair->isEnabled());

        auto second = std::make_shared<ImageDiffFrame>();
        const QJsonObject new_row{
            {"input", "two.obj"}, {"name", "Second"}, {"kind", "code"}, {"original_rva", 0x1010},
            {"strict_percent", 100.0}, {"state", "matched"}, {"object_position", 1}, {"object_total", 1}};
        second->symbols.append(new_row);
        second->object_rows.insert({"two.obj", {}}, {0});
        second->document = QJsonObject{
            {"inputs", QJsonArray{QJsonObject{
                {"path", "two.obj"},
                {"figures", QJsonObject{
                    {"workspace", QJsonObject{{"code", QJsonObject{{"count", 1}, {"rows", QJsonArray{0}}}}}},
                    {"counts", QJsonObject{{"paired", 1}}}}}}}}};
        page.show_object(second, "two.obj");
        QCoreApplication::processEvents();
        QVERIFY(caution->isHidden());
        QVERIFY(info->isHidden());
        QVERIFY(notes->text().isEmpty());
        QVERIFY(!status->text().contains(QStringLiteral(" \u00B7 ")));
        QVERIFY(!rows->currentIndex().isValid());
        QVERIFY(!pair->isEnabled());
        QVERIFY(!own->isEnabled() && !own->isChecked());
        QVERIFY(!apply->isEnabled());

        // With no row chosen, a refresh of the same object while it is written says so, as a full rebuild does.
        auto writing = std::make_shared<ImageDiffFrame>();
        writing->symbols.append(new_row);
        writing->object_rows.insert({"two.obj", {}}, {0});
        writing->document = QJsonObject{
            {"inputs", QJsonArray{QJsonObject{
                {"path", "two.obj"},
                {"writing_problem", "two.obj is being written"},
                {"figures", QJsonObject{
                    {"workspace", QJsonObject{{"code", QJsonObject{{"count", 1}, {"rows", QJsonArray{0}}}}}},
                    {"counts", QJsonObject{{"paired", 1}}}}}}}}};
        QSignalSpy resets(rows->model(), &QAbstractItemModel::modelReset);
        page.show_object(writing, "two.obj");
        QCoreApplication::processEvents();
        QCOMPARE(resets.size(), 0);
        QCOMPARE(status->text(), QString("two.obj is being written"));
        page.clear();
        page.show_object(writing, "two.obj");
        QCOMPARE(status->text(), QString("two.obj is being written"));
    }
    void object_order_notes_quiet_line_and_empty_state()
    {
        QMainWindow host;
        ObjectPage page(host);
        auto frame = std::make_shared<ImageDiffFrame>();
        const QJsonObject first{{"input", "part.obj"},
                                {"name", "Second"},
                                {"kind", "code"},
                                {"original_rva", 32},
                                {"strict_percent", 50.0},
                                {"state", "differing"},
                                {"out_of_order", true},
                                {"order_positions", QJsonObject{{"object", 2}, {"original", 2}, {"total", 3}}},
                                {"comdat", true},
                                {"difference_summary", "1 call has no name in the original"},
                                {"name_proposals", QJsonArray{QJsonObject{{"proposed", "Name"}}}}};
        const QJsonObject second{{"input", "part.obj"}, {"name", "First"},         {"kind", "code"},
                                 {"target_rva", 16},    {"strict_percent", 100.0}, {"state", "matched"}};
        frame->symbols.append(first);
        frame->symbols.append(second);
        frame->object_rows.insert({"part.obj", {}}, {0, 1});
        frame->document = QJsonObject{
            {"inputs",
             QJsonArray{QJsonObject{
                 {"path", "part.obj"},
                 {"figures", QJsonObject{{"workspace",
                                          QJsonObject{{"code", QJsonObject{{"count", 2}, {"rows", QJsonArray{1, 0}}}}}},
                                         {"counts", QJsonObject{{"paired", 2}}},
                                         {"measured", QJsonObject{{"match_percent", 75.0}}}}},
                 {"order", QJsonObject{{"not_one_block", QJsonArray{QJsonObject{{"name", "Between"}}}}}}}}}};
        page.show_object(frame, "part.obj");
        auto *rows = page.findChild<QTreeView *>("workspaceObjectRows");
        const auto group = rows->model()->index(0, 0);
        QCOMPARE(rows->model()->index(0, 1, group).data().toString(), QString("First"));
        QCOMPARE(rows->model()->index(1, 1, group).data().toString(), QString("Second"));
        QVERIFY(rows->model()->index(1, 5, group).data().toString().contains("out of order"));
        QVERIFY(rows->model()->index(1, 5, group).data().toString().contains("COMDAT"));
        QVERIFY(page.findChild<QLabel *>("workspaceNoModule")->text().contains("2 paired symbols"));
        QVERIFY(page.findChild<QLabel *>("workspaceObjectOrder")->text().contains("Between"));
        rows->setCurrentIndex(rows->model()->index(1, 0, group));
        auto* caution = page.findChild<QLabel*>("workspaceObjectCaution");
        QVERIFY(!caution->isHidden());
        QCOMPARE(caution->text(), QString("out of order"));
        QVERIFY(caution->toolTip().contains("order relative to other symbols"));
        const auto notes = page.findChild<QLabel*>("workspaceObjectNotes")->text();
        QVERIFY(notes.contains("second in your object, second in the original"));
        QVERIFY(notes.contains("Apply name in the mapping"));
        frame = std::make_shared<ImageDiffFrame>();
        page.show_object(frame, "empty.obj");
        QVERIFY(!page.findChild<QLabel *>("workspaceObjectEmpty")->isHidden());
        QVERIFY(page.findChild<QLabel *>("workspaceObjectEmpty")->text().contains("import a names list"));
    }
};
int main(int argc, char **argv)
{
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    QTemporaryDir preferences;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, preferences.path());
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("workspace");
    if (qEnvironmentVariableIsSet("DIFFZILLA_BATCH26A_EVIDENCE"))
        apply_theme(qEnvironmentVariable("DIFFZILLA_THEME"));
    GuiWorkspaceTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_workspace_tests.moc"
