#include "diff_image_comparison_observer.hpp"
#include "diff_image_comparison_pool.hpp"
#include "gui/object_page.hpp"
#include "gui/pair_candidate_list.hpp"
#include "gui/theme.hpp"
#include "gui_workspace_action_audit.hpp"
#include "gui_workspace_fixture.hpp"
#include "output_reads.hpp"
#include "table_leads_fixture.hpp"
#include "workspace_figures_fixture.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QHeaderView>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QProcess>
#include <QPushButton>
#include <QScopeGuard>
#include <QSemaphore>
#include <QSettings>
#include <QSignalSpy>
#include <QStackedWidget>
#include <QStatusBar>
#include <QStyle>
#include <QStyleOptionViewItem>
#include <QTimer>
#include <QTreeWidget>
#include <QtTest>
#include <atomic>
#include <mutex>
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
std::atomic<unsigned> scope_reads{0};
std::atomic<unsigned> first_object_comparisons{0}, second_object_comparisons{0}, all_object_comparisons{0};
std::mutex compared_paths_mutex;
QStringList compared_paths;
void observe_object_comparison(std::string_view path, std::string_view) noexcept
{
    ++all_object_comparisons;
    {
        const std::lock_guard lock(compared_paths_mutex);
        compared_paths << QString::fromUtf8(path.data(), static_cast<qsizetype>(path.size()));
    }
    if (path == "first.obj")
        ++first_object_comparisons;
    if (path == "second.obj")
        ++second_object_comparisons;
}
std::mutex scope_read_paths_mutex;
QStringList scope_read_paths;
void observe_scope_read(detail::OutputRead kind, const std::filesystem::path &path)
{
    ++scope_reads;
    // Which reads a failing count saw: printed by the test, not compared.
    const std::lock_guard lock(scope_read_paths_mutex);
    scope_read_paths << QStringLiteral("%1 %2").arg(static_cast<int>(kind)).arg(QString::fromStdWString(path.wstring()));
}
// Two tables of two pointers. The original's words: 0x3080 _f, 0x3084 _g, 0x3090 _f, and 0x3094 _g, or _h when the
// pointers do not agree. tables.obj points both tables at _f and _g. With owned set, module tables owns both tables
// and the mapping has no relocations in them.
struct TablesWorkspace
{
    struct Setup
    {
        bool owned = true, agree = true;
        std::function<void(Project &)> adjust;
        const char *table_a = "_tableA";
        // A second object, so a comparison still finishes while tables.obj is being written.
        bool spare = false;
        // Changes to the original's bytes and names after the tables are written, and another tables.obj.
        std::function<void(create_module_testing::Original &)> original;
        std::function<std::vector<std::byte>()> object;
    };
    diffzilla::test::TempDir temp{"gui-tables"};
    create_module_testing::Original original{temp.path()};
    std::filesystem::path objects = temp.path() / "objects", root = temp.path() / "project",
                          image = temp.path() / "original.exe";
    std::string table_a;
    std::function<std::vector<std::byte>()> object;
    std::shared_ptr<ProjectContext> context = std::make_shared<ProjectContext>();
    std::unique_ptr<DiffWorkspace> window;
    explicit TablesWorkspace(Setup setup) : table_a(setup.table_a), object(setup.object)
    {
        const auto base = original.base();
        original.put_word(0x3080, base + 0x1000);
        original.put_word(0x3084, base + 0x1010);
        original.put_word(0x3090, base + 0x1000);
        original.put_word(0x3094, base + (setup.agree ? 0x1010 : 0x1020));
        original.data("ta", "_tableA", 0x3080, 8);
        original.data("tb", "_tableB", 0x3090, 8);
        if (setup.original)
            setup.original(original);
        auto &p = original.project;
        if (setup.owned)
        {
            const auto section = p.sections.back().id;
            p.modules.push_back({"tables", "tables", "tables.obj"});
            p.contributions.push_back({"ta-bytes", "tables", section, Rva{0x3080}, 8, SectionKind::Data, 1});
            p.contributions.push_back({"tb-bytes", "tables", section, Rva{0x3090}, 8, SectionKind::Data, 1});
            original.symbol("ta").contribution_id = "ta-bytes";
            original.symbol("tb").contribution_id = "tb-bytes";
        }
        if (setup.adjust)
            setup.adjust(p);
        p.image.sha256 = parse_pe(original.bytes).sha256();
        p.diff_configuration = with_diff_build_paths(p.diff_configuration, DiffBuildPaths{{}, "../objects"});
        std::filesystem::create_directories(objects);
        save_project_new(p, root);
        testing::PdbDiffFixture::write(image, original.bytes);
        write();
        if (setup.spare)
            testing::PdbDiffFixture::write(objects / "spare.obj", create_module_testing::coff(
                {{".data", create_module_testing::body({1, 2, 3, 4}), create_module_testing::data_flags, {}}},
                {{"_spare", 0, 1, create_module_testing::external}}));
        context->session().open(ws::path(root), ws::path(image));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                 "The tables mapping did not open");
        window = std::make_unique<DiffWorkspace>(context, [](Rva) {});
        window->show();
        ws::active();
        ready();
    }
    // tables.obj, with its first pointer's addend.
    void write(unsigned addend = 0)
    {
        using namespace create_module_testing;
        if (object) {
            testing::PdbDiffFixture::write(objects / "tables.obj", object());
            return;
        }
        auto bytes = coff({{".data", body({addend, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), data_flags,
                            {{0, 2, dir32}, {4, 3, dir32}, {8, 2, dir32}, {12, 3, dir32}}}},
                          {{table_a, 0, 1, external}, {"_tableB", 8, 1, external}, {"_f", 0, 0, external},
                           {"_g", 0, 0, external}});
        testing::PdbDiffFixture::write(objects / "tables.obj", bytes);
    }
    void ready()
    {
        ws::wait([&] {
            const auto frame = window->frame();
            return frame && frame->capture.generation == context->session().info().generation &&
                   frame->capture.epoch == context->session().revision_epoch() && !context->session().busy() &&
                   testing::compare::WorkerProbe::idle(*window->project_page()) && output_reads().readers_idle();
        }, "The tables comparison did not settle");
    }
#ifdef _WIN32
    // Opens tables.obj for writing with no sharing, as an outside build does, and compares again.
    HANDLE write_elsewhere()
    {
        const auto file = objects / "tables.obj";
        ws::previously_written(file);
        const auto handle = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        ws::require(handle != INVALID_HANDLE_VALUE, "tables.obj could not be opened for writing");
        testing::compare::WorkerProbe::write_wait_limit(*context, std::chrono::milliseconds(200));
        const auto frame = window->frame();
        auto *refresh = window->project_page()->findChild<QAction *>("imageDiffRefreshAction");
        refresh->trigger();
        if (!QTest::qWaitFor([&] { return window->frame() != frame; }, 15000)) {
            const auto *status = window->findChild<QLabel *>("imageDiffStatus");
            const auto message = QString("The comparison did not run again: refresh %1, status %2")
                                     .arg(refresh->isEnabled()).arg(status ? status->text() : QString("none"));
            qWarning().noquote() << message;
            throw std::runtime_error(message.toStdString());
        }
        ready();
        return handle;
    }
#endif
    QTreeView &tree() const { return *window->findChild<QTreeView *>("workspaceTree"); }
    void refresh()
    {
        window->project_page()->findChild<QAction *>("imageDiffRefreshAction")->trigger();
        ready();
    }
    // Rewrites tables.obj while diffzilla is in the background, so it is marked changed and not compared again.
    void change_on_disk()
    {
        ws::active(Qt::ApplicationInactive);
        write(4);
    }
    void select()
    {
        auto *filter = static_cast<ObjectTreeFilter *>(tree().model());
        auto *model = static_cast<ObjectTreeModel *>(filter->sourceModel());
        tree().setCurrentIndex(filter->mapFromSource(model->find("tables.obj")));
    }
    QJsonObject facts(const QString &name) const
    {
        for (const auto &value : window->frame()->symbols)
            if (const auto row = value.toObject(); row["name"] == name && row["input"] == "tables.obj")
                return row;
        return {};
    }
    // The Symbol page, with this symbol of tables.obj compared.
    QAction &open(const QString &name)
    {
        window->open_row(context->project_scores()->row(window->frame(), facts(name)));
        ws::wait([&] { return testing::compare::WorkerProbe::idle(*window->findChild<SymbolPage *>()) &&
                              window->findChild<SymbolPage *>()->property("projectRowFacts").toJsonObject()["name"] == name; },
                 "The symbol was not compared");
        return *window->findChild<QAction *>("diffAddToModule");
    }
    std::vector<std::uint32_t> references() const
    {
        std::vector<std::uint32_t> sources;
        for (const auto &reference : window->frame()->capture.revision.references())
            sources.push_back(reference.source.value);
        std::ranges::sort(sources);
        return sources;
    }
    // Runs act once the review is open; act closes it.
    bool review(const std::function<void()> &open_review, const std::function<void(QDialog &)> &act)
    {
        bool opened = false;
        QTimer watch;
        watch.setInterval(10);
        QObject::connect(&watch, &QTimer::timeout, window.get(), [&] {
            auto *dialog = window->findChild<QDialog *>("workspaceCreateModuleReview");
            if (!dialog || !dialog->isVisible())
                return;
            watch.stop();
            opened = true;
            act(*dialog);
        });
        watch.start();
        open_review();
        QTest::qWaitFor([&] { return opened && !window->findChild<QDialog *>("workspaceCreateModuleReview"); }, 15000);
        return opened;
    }
};
// The figures mapping with first.obj, second.obj and third.obj, compared once and settled.
struct FiguresWorkspace
{
    workspace_figures_testing::Fixture data;
    std::filesystem::path image_path = data.temp.path() / "original.exe";
    std::shared_ptr<ProjectContext> context = std::make_shared<ProjectContext>();
    std::unique_ptr<DiffWorkspace> window;
    QAction *option = nullptr;
    FiguresWorkspace()
    {
        testing::PdbDiffFixture::write(image_path, data.original.bytes);
        for (const auto *name : {"first.obj", "second.obj", "third.obj"})
            change(name, false);
        context->session().open(ws::path(data.root), ws::path(image_path));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                 "The three-object mapping did not open");
        window = std::make_unique<DiffWorkspace>(context, [](Rva) {});
        window->show();
        ws::active();
        ws::wait([&] { return window->frame() && idle(); }, "The three-object comparison did not settle");
        option = window->findChild<QAction *>("workspaceRefreshOpenObjectOnly");
        ws::require(option && !option->isChecked(), "The open-object option is missing or already on");
    }
    ~FiguresWorkspace()
    {
        if (option && option->isChecked())
            option->trigger();
    }
    bool idle() const
    {
        const auto *project = window->project_page();
        const auto frame = window->frame();
        const auto pool = frame ? frame->options.comparison_work : nullptr;
        return !project->comparison_queued_or_running() && testing::compare::WorkerProbe::idle(*project) &&
               output_reads().readers_idle() && (!pool || pool->stats().jobs == 0) && !context->session().busy();
    }
    void settle() const { ws::wait([&] { return idle(); }, "The workspace did not settle"); }
    // Writes an object, with its first function changed or as in the original.
    void change(const std::string &path, bool changed = true)
    {
        if (path == "first.obj")
            data.write(path, {{"A", 0x1000, false, changed}, {"B", 0x1010, false, false}}, "Q", 0x3000, false);
        else if (path == "second.obj")
            data.write(path, {{"C", 0x1020, false, changed}}, "R", 0x3010, false);
        else
            data.write(path, {{"D", 0x1030, false, changed}, {"Helper", 0x1080, false, false}}, "ExtraData", 0x3040, false);
        ws::previously_written(data.objects / path);
    }
    // The score of a function in the result the tree shows for its object.
    double score(const QString &path, const QString &name) const
    {
        const auto overlay = context->project_scores()->focused_frame(path, {});
        const auto frame = overlay ? overlay : window->frame();
        for (const auto &value : frame->symbols)
            if (const auto facts = value.toObject(); facts["name"] == name && facts["input"] == path)
                return facts["strict_percent"].toDouble(-1);
        return -1;
    }
    ObjectTreeModel &model() const
    {
        auto *tree = window->findChild<QTreeView *>("workspaceTree");
        return *static_cast<ObjectTreeModel *>(static_cast<ObjectTreeFilter *>(tree->model())->sourceModel());
    }
    bool stale(const QString &path) const { return model().find(path).data(ObjectTreeModel::OutOfDateRole).toBool(); }
    // Activates the object's tree row, as a double click does.
    void open(const QString &path)
    {
        auto *tree = window->findChild<QTreeView *>("workspaceTree");
        const auto index = static_cast<ObjectTreeFilter *>(tree->model())->mapFromSource(model().find(path));
        ws::require(index.isValid(), "The object is not in the tree");
        tree->setCurrentIndex(index);
        emit tree->activated(index);
    }
    // Activates a function's row on the Object page and waits for the Symbol page to show it.
    void open_symbol(const QString &name)
    {
        activate_symbol(name);
        auto *symbol = window->findChild<SymbolPage *>();
        ws::wait([&] { return testing::compare::WorkerProbe::idle(*symbol) &&
                              symbol->property("projectRowFacts").toJsonObject()["name"] == name; },
                 "The function did not open on the Symbol page");
    }
    void activate_symbol(const QString &name)
    {
        auto *rows = window->findChild<QTreeView *>("workspaceObjectRows");
        ws::require(rows, "The Object page has no rows");
        QModelIndex found;
        QStringList seen;
        const std::function<void(const QModelIndex &)> search = [&](const QModelIndex &parent) {
            for (int n = 0; n < rows->model()->rowCount(parent) && !found.isValid(); ++n) {
                const auto index = rows->model()->index(n, 0, parent);
                const auto facts = index.data(Qt::UserRole).toJsonObject();
                seen << facts["name"].toString();
                if (facts["name"].toString() == name)
                    found = index;
                search(index);
            }
        };
        if (!QTest::qWaitFor([&] { seen.clear(); search({}); return found.isValid(); }, 15000))
            throw std::runtime_error(("The function is not on the Object page: " + seen.join(", ")).toStdString());
        rows->setCurrentIndex(found);
        emit rows->activated(found);
    }
};
// The review row of a symbol, by its name in your object.
QTreeWidgetItem *review_row(QDialog &dialog, const QString &name)
{
    auto *rows = dialog.findChild<QTreeWidget *>("workspaceCreateModuleRows");
    for (int module = 0; rows && module < rows->topLevelItemCount(); ++module)
        for (int row = 0; row < rows->topLevelItem(module)->childCount(); ++row)
            if (auto *item = rows->topLevelItem(module)->child(row); item->text(1) == name)
                return item;
    return nullptr;
}
QString review_text(QDialog &dialog, const char *name)
{
    const auto *label = dialog.findChild<QLabel *>(name);
    return label && label->isVisible() ? label->text() : QString{};
}
QString confirm_text(QDialog &dialog)
{
    return dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm")->text();
}
// Clicks the box of a review row with the mouse, as the user does. The row must be open to be seen.
void click_box(QTreeWidget &rows, QTreeWidgetItem *item)
{
    rows.scrollToItem(item);
    QApplication::processEvents();
    QStyleOptionViewItem option;
    option.initFrom(&rows);
    option.rect = rows.visualItemRect(item);
    option.rect.setRight(rows.header()->sectionViewportPosition(0) + rows.columnWidth(0) - 1);
    option.features = QStyleOptionViewItem::HasCheckIndicator | QStyleOptionViewItem::HasDisplay;
    option.text = item->text(0);
    const auto box = rows.style()->subElementRect(QStyle::SE_ItemViewItemCheckIndicator, &option, &rows);
    QTest::mouseClick(rows.viewport(), Qt::LeftButton, {}, box.center());
}
} // namespace
class GuiWorkspaceRevisionTests final : public QObject
{
    Q_OBJECT
  private slots:

    void disabled_controls_have_specific_reasons_data()
    {
        QTest::addColumn<QString>("control");
        QTest::addColumn<QString>("expected");
        QTest::newRow("define-function")
            << QString("defineFunctionAction")
            << QString("Choose an unassigned range in the original before defining a function.");
        QTest::newRow("define-data") << QString("defineDataAction")
                                     << QString("Choose an unassigned range in the original before defining data.");
        QTest::newRow("apply-names") << QString("diffApplyNames")
                                     << QString("There are no names to apply for this object.");
        QTest::newRow("linked-input")
            << QString("linked:linkedDiffInput")
            << QString("This input list contains no objects. Use Inputs to choose an input list.");
        QTest::newRow("data-mode") << QString("diffDataMode")
                                   << QString("Choose data with initialized bytes to change its view.");
        QTest::newRow("data-scope") << QString("diffDataScope")
                                    << QString("Compare data with a supported extent before changing its scope.");
        QTest::newRow("data-realign") << QString("diffDataRealign")
                                      << QString("Choose data with initialized bytes before realigning its rows.");
        QTest::newRow("find-pdb") << QString("findDiffTypePdb")
                                  << QString("This object lists no PDB path. Use PDB to choose one.");
        QTest::newRow("remember-pair") << QString("raw:diffRememberPair")
                                       << QString(
                                              "Choose Applied mapping and a paired symbol before pairing the symbols.");
        QTest::newRow("remember-criteria") << QString("raw:diffRememberPreferences")
                                           << QString("Choose Applied mapping before saving project defaults.");
        QTest::newRow("manage-masks")
            << QString("raw:diffManageMasks")
            << QString("Choose Applied mapping and finish comparing this object before reviewing masks.");
        QTest::newRow("build-cancel") << QString("cancelDiffBuild") << QString("No build is running.");
        QTest::newRow("build-source") << QString("buildOnSourceChange") << QString("Set up a build command first.");
        QTest::newRow("pair-picker-saved") << QString("image-raw:imageDiffPairPicker")
                                            << QString("Choose a current symbol of your object.");
        QTest::newRow("image-defaults") << QString("image-raw:imageDiffSaveDefaults")
                                        << QString("Choose Applied mapping before saving project defaults.");
        QTest::newRow("linked-show") << QString("linked:linkedDiffShowOriginal")
                                     << QString("Choose a current symbol row with bytes in the original.");
        QTest::newRow("linked-next") << QString("linked:linkedDiffNextDifference")
                                     << QString("There is no next difference in this comparison.");
        QTest::newRow("linked-previous") << QString("linked:linkedDiffPreviousDifference")
                                         << QString("There is no previous difference in this comparison.");
        QTest::newRow("linked-defaults")
            << QString("linked:linkedDiffSaveDefaults")
            << QString("Compare a linked exe in Applied mapping before saving project defaults.");
        QTest::newRow("import-show")
            << QString("linked:linkedDiffImportShow")
            << QString("Choose an import with an address in the original while this comparison is current.");
        QTest::newRow("resource-show")
            << QString("linked:linkedDiffResourceShow")
            << QString("Choose a resource with an address in the original while this comparison is current.");
        QTest::newRow("resource-export") << QString("linked:linkedDiffResourceExport")
                                         << QString("Compare resources before preparing a RES build input.");
    }
    void disabled_controls_have_specific_reasons()
    {
        QFETCH(QString, control);
        QFETCH(QString, expected);
        QTemporaryDir directory;
        testing::DiffFixture data(native_path(directory.path()), true);
        MainWindow mapper;
        mapper.show();
        mapper.open_project(ws::path(data.root), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.activate_symbol("entry", Rva{0x1000});
        const auto check = [&](QObject &root, const QString &name)
        {
            if (auto *action = root.findChild<QAction *>(name))
            {
                QCOMPARE(action->isEnabled(), false);
                QCOMPARE(action->toolTip(), expected);
            }
            else
            {
                auto *widget = root.findChild<QWidget *>(name);
                QVERIFY(widget);
                if (name == "linkedDiffInput")
                    QCOMPARE(qobject_cast<QComboBox *>(widget)->count(), 0);
                else
                    QCOMPARE(widget->isEnabled(), false);
                QCOMPARE(widget->toolTip(), expected);
            }
        };
        if (control.startsWith("define"))
            check(mapper, control);
        else if (control.startsWith("linked:"))
        {
            testing::compare::Access page(testing::compare::Kind::Linked, mapper.project_context(), [](Rva) {});
            check(page.surface(), control.section(':', 1));
        }
        else if (control.startsWith("image"))
        {
            testing::compare::Access page(testing::compare::Kind::Project, mapper.project_context(), [](Rva) {});
            page.show();
            page.open_input(ws::path(data.object_path), "unit");
            ws::active();
            QTRY_VERIFY_WITH_TIMEOUT(page.background_idle() &&
                                         page.findChild<QLabel *>("imageDiffStatus")->text().startsWith("Ready:"),
                                     15000);
            auto *rows = page.findChild<QTableView *>("imageDiffSymbols");
            rows->setCurrentIndex(rows->model()->index(0, 0));
            if (control.startsWith("image-raw:"))
                page.findChild<QComboBox *>("imageDiffSource")->setCurrentIndex(1);
            check(*page, control.section(':', 1));
        }
        else
        {
            mapper.findChild<QAction *>("showDiffAction")->trigger();
            auto page = testing::compare::object(mapper);
            page.follow_symbol("entry", "unit");
            page.open_object(ws::path(data.object_path));
            ws::active();
            QTRY_VERIFY_WITH_TIMEOUT(page.background_idle() && page.status()->text().contains("strict"), 15000);
            if (control.startsWith("raw:"))
            {
                page.findChild<QComboBox *>("diffTargetSource")->setCurrentIndex(2);
                control = control.section(':', 1);
            }
            check(*page.operator->(), control);
        }
    }
    void tree_keeps_the_core_changed_not_compared_mark()
    {
        auto frame = std::make_shared<ImageDiffFrame>();
        frame->document = QJsonObject{
            {"inputs", QJsonArray{QJsonObject{
                           {"path", "item.obj"},
                           {"scores_out_of_date", true},
                           {"figures", QJsonObject{{"measured", QJsonObject{{"match_percent", QJsonValue::Null}}}}}}}}};
        ObjectTreeModel model;
        model.set_frame(frame);
        const auto item = model.find("item.obj");
        QCOMPARE(item.data(Qt::ToolTipRole).toString(), QString("item.obj \u00B7 score out of date"));
        QCOMPARE(item.siblingAtColumn(1).data(ObjectTreeModel::ScoreRole).isValid(), false);
        QCOMPARE(item.siblingAtColumn(1).data(Qt::DecorationRole).isNull(), false);
    }
    void tree_mapper_uses_clicked_object_and_scope_groups()
    {
        ws::Fixture f;
        f.ready();
        std::uint32_t address = 0;
        f.window = std::make_unique<DiffWorkspace>(f.context, [&](Rva rva) { address = rva.value; });
        f.window->show();
        ws::active();
        f.ready();
        f.open("_External");
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        auto *object_rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        object_rows->setCurrentIndex(object_rows->model()->index(0, 0, object_rows->model()->index(1, 0)));
        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
        auto *filter = static_cast<ObjectTreeFilter *>(tree->model());
        tree->setCurrentIndex(filter->mapFromSource(f.tree().find("one/item.obj")));
        f.window->findChild<QAction *>("workspaceTreeShowMapper")->trigger();
        QCOMPARE(address, 0x1000u);
        f.window->findChild<QAction *>("workspaceCopyObjectId")->trigger();
        QCOMPARE(QApplication::clipboard()->text(), QString("object:one/item.obj"));
        auto frame = std::make_shared<ImageDiffFrame>();
        frame->document = QJsonObject{
            {"summary",
             QJsonObject{{"figures_scope", "selected-inputs"},
                         {"libraries", QJsonObject{{"measured", QJsonObject{{"match_percent", 100}}}}},
                         {"made_by_the_linker", QJsonObject{{"measured", QJsonObject{{"match_percent", 50}}}}}}}};
        ObjectTreeModel model;
        model.set_frame(frame);
        QCOMPARE(model.index(1, 1).data().toString(), QString("not compared"));
        QCOMPARE(model.index(2, 1).data().toString(), QString("not compared"));
        auto summary = frame->document["summary"].toObject();
        summary["figures_scope"] = "project";
        summary["complete"] = false;
        auto libraries = summary["libraries"].toObject();
        libraries["complete"] = false;
        summary["libraries"] = libraries;
        auto linker = summary["made_by_the_linker"].toObject();
        linker["complete"] = false;
        summary["made_by_the_linker"] = linker;
        frame->document["summary"] = summary;
        model.set_frame(frame);
        QCOMPARE(model.index(0, 1).data().toString(), QString("not compared"));
        QCOMPARE(model.index(1, 1).data().toString(), QString("not compared"));
        QCOMPARE(model.index(2, 1).data().toString(), QString("not compared"));
    }
    void singular_object_headings_and_no_permanent_tree_guidance()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        QCOMPARE(rows->model()->index(1, 0).data().toString(), QString("Data, 1 symbol"));
        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
        tree->setCurrentIndex(tree->model()->index(0, 0));
        QCOMPARE(f.window->findChild<QLabel *>("workspaceTreeReason")->isVisible(), false);
        QCOMPARE(f.window->findChild<QAction *>("workspaceObjectPair")->text(), QString("Pair with\u2026"));
    }
    void audit_disabled_label_is_not_a_reason()
    {
        QAction action("Pair with\u2026", this);
        action.setObjectName("testDefaultTooltip");
        action.setEnabled(false);
        testing::reachability::WorkspaceActionAudit audit;
        audit.action(action, "object");
        QCOMPARE(audit.errors(), QStringList{"No disabled reason: object/action/testDefaultTooltip"});
    }

    void no_pair_row_buttons_and_inline_own_note()
    {
        ws::Fixture f;
        f.write("UnpairedEntry");
        f.refresh();
        f.open("UnpairedEntry");
        f.ready();
        f.window->set_size(DiffWorkspace::Project);
        f.window->findChild<QTabBar *>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::NoPairTab);
        auto *rows = f.window->findChild<QTableView *>("workspaceProjectTable2");
        rows->setCurrentIndex(rows->model()->index(0, 0));
        auto *pair = f.window->findChild<QPushButton *>("workspaceNoPairPairButton");
        auto *own = f.window->findChild<QPushButton *>("workspaceNoPairOwnButton");
        QVERIFY(pair);
        QVERIFY(own);
        QCOMPARE(pair->text(), QString("Pair with\u2026"));
        QCOMPARE(own->text(), QString("Mark not in the original"));
        f.window->set_size(DiffWorkspace::Object);
        auto *object_rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        object_rows->setCurrentIndex(object_rows->model()->index(0, 0, object_rows->model()->index(2, 0)));
        auto *note = f.window->findChild<QLabel *>("workspaceObjectNotes");
        // The link says what it does, in the same words as the row button and the No pair tab.
        QVERIFY2(note->text().contains("<a href='own'>Mark not in the original</a>"), qPrintable(note->text()));
        auto *caution = f.window->findChild<StatusChip *>("workspaceObjectCaution");
        QVERIFY(caution);
        // State labels are lower case.
        QVERIFY2(caution->text() == "may change" || caution->text() == "out of order", qPrintable(caution->text()));
        QVERIFY(f.window->findChild<StatusChip *>("workspaceObjectInfo"));
        // The mark's column fits the longer of the two labels its button draws, on the Object page and in All symbols.
        const auto widest = [](const QFontMetrics &metrics) {
            return std::max(metrics.horizontalAdvance("Mark not in the original"),
                            metrics.horizontalAdvance("Clear not in the original"));
        };
        QVERIFY(object_rows->columnWidth(7) > widest(object_rows->fontMetrics()));
        auto *symbols = f.window->findChild<QTableView *>("imageDiffSymbols");
        QVERIFY(symbols);
        // Column 10 of All symbols has the mark's button.
        QCOMPARE(symbols->columnWidth(10), widest(symbols->fontMetrics()) + 2 * ui::spacing_group);
    }
    void comparison_progress_is_visible_from_object_size()
    {
        ws::Fixture f(false, true);
        f.open();
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        auto *panel = f.window->findChild<QWidget *>("imageDiffRunPanel");
        QVERIFY(panel);
        QCOMPARE(f.window->statusBar()->isAncestorOf(panel), true);
        bool observed = false;
        connect(f.window->project_page(), &ProjectPage::inputCompared, f.window.get(),
                [&](quint64, qsizetype completed, qsizetype total)
                {
                    if (completed < total)
                        observed |= panel->isVisibleTo(f.window.get());
                });
        f.write("ChangedEntry");
        f.window->project_page()->findChild<QAction *>("imageDiffRefreshAction")->trigger();
        f.ready();
        QCOMPARE(observed, true);
        QCOMPARE(panel->isVisible(), false);
    }
    void missing_review_row_has_a_visible_next_step()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        auto facts = f.facts("Entry");
        // A row a rebuild renamed: neither its identity nor its name is in the comparison.
        facts["row_identity"] = "synthetic-gone-row";
        facts["name_sha256"] = "synthetic-gone-name";
        auto *action = f.window->findChild<QAction *>("imageDiffOwnership");
        QSignalSpy triggered(action, &QAction::triggered);
        auto *page = dynamic_cast<ObjectPage *>(f.window->findChild<QWidget *>("workspaceObjectPage"));
        QVERIFY(page);
        page->review("imageDiffOwnership", facts);
        QCOMPARE(triggered.count(), 0);
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        QVERIFY(notice);
        QCOMPARE(notice->isVisible(), true);
        QCOMPARE(
            notice->text(),
            QString("This symbol is no longer in the comparison. Refresh the workspace and choose its current row."));
    }
    void summary_counts_a_shared_comdat_once_with_and_without_a_filter()
    {
        workspace_figures_testing::Fixture data;
        const auto image = data.temp.path() / "original.exe";
        testing::PdbDiffFixture::write(image, data.original.bytes);
        auto context = std::make_shared<ProjectContext>();
        context->session().open(ws::path(data.root), ws::path(image));
        QTRY_VERIFY(context->session().info().loaded && !context->session().busy());
        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        const auto *functions = window.findChild<QLabel *>("summaryFunctionsExact");
        const auto *legend = window.findChild<QLabel *>("summaryFunctionsLegend");
        const auto *exact = window.findChild<QLabel *>("summaryCodeExact");
        const auto *fuzzy = window.findChild<QLabel *>("summaryCodeFuzzy");
        const auto *data_score = window.findChild<QLabel *>("summaryData");
        auto *view = window.findChild<QTreeView *>("workspaceTree");
        auto *tree = static_cast<ObjectTreeModel *>(static_cast<ObjectTreeFilter *>(view->model())->sourceModel());
        const auto group = [&] { return tree->index(0, 1).data(ObjectTreeModel::ScoreRole).toDouble(); };
        QTRY_COMPARE(functions->text(), QString("4 of 6\n1 function not in any object"));
        QCOMPARE(exact->text(), QString("66.67%"));
        QCOMPARE(fuzzy->text(), QString("75.00%"));
        QCOMPARE(data_score->text(), QString("37.50%\n1 of 4 data symbols exact"));
        QCOMPARE(group(), 75.0);
        QCOMPARE(legend->text(),
                 QString("Functions: exact 4  ·  partly matched 1  ·  not in any object 1\n"
                         "Data not in any object 2  ·  No pair 1  ·  COMDATs 1 (counted once)  ·  COMDAT copies in objects 1"));
        const auto original = functions->text();
        auto *filter = window.findChild<QLineEdit *>("workspaceFilter");
        filter->setText("first.obj");
        QTRY_COMPARE(window.findChild<QLabel *>("summaryFilterCount")->text(), QString("Filter shows 1 of 3 objects"));
        QCOMPARE(functions->text(), original);
        QCOMPARE(group(), 75.0);
        auto *tabs = window.findChild<QTabBar *>("workspaceProjectTabs");
        tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
        ws::active(Qt::ApplicationInactive);
        const auto old_frame = window.frame();
        data.write("second.obj", {{"C", 0x1020, false, false}, {"S", 0x1040, true, false}}, "R", 0x3010, false);
        QTRY_VERIFY(tree->find("second.obj").data(ObjectTreeModel::OutOfDateRole).toBool());
        QTRY_COMPARE(group(), 75.0);
        QCOMPARE(window.frame(), old_frame);
        QCOMPARE(tabs->currentIndex(), static_cast<int>(DiffWorkspace::ObjectsTab));
        tabs->setCurrentIndex(DiffWorkspace::SummaryTab);
        QTRY_COMPARE(window.findChild<QLabel *>("summaryOutOfDate")->text(), QString("Totals include one object with scores out of date. One object changed on disk. Compare again to update its scores."));
        QCOMPARE(functions->text(), QString("4 of 6\n1 function not in any object"));
        QCOMPARE(exact->text(), QString("66.67%"));
        QCOMPARE(fuzzy->text(), QString("75.00%"));
        QVERIFY(legend->text().contains("COMDAT copies in objects 1"));
        const auto current = functions->text();
        filter->clear();
        QTRY_VERIFY(window.findChild<QLabel *>("summaryFilterCount")->isHidden());
        QCOMPARE(functions->text(), current);
        QCOMPARE(group(), 75.0);
    }
    void picker_rename_checks_other_objects_kept_results()
    {
        workspace_figures_testing::Fixture data;
        const auto image = data.temp.path() / "original.exe";
        testing::PdbDiffFixture::write(image, data.original.bytes);
        auto context = std::make_shared<ProjectContext>();
        auto &session = context->session();
        session.open(ws::path(data.root), ws::path(image));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        std::optional<ImageContextCapture> capture;
        session.read_image_context([&](auto value) { capture = std::move(value); });
        QTRY_VERIFY(capture && capture->image);
        ImageReviewEdit rename;
        rename.symbol = "A";
        rename.address = Rva{0x1000};
        rename.rebuilt_name = "NewA";
        rename.unit = "second";
        rename.input_path = ws::path(data.objects / "second.obj");
        std::optional<std::pair<QString, bool>> verdict;
        const auto receive = [&](QString message, bool unchecked) { verdict.emplace(message, unchecked); };
        session.preview_image_rename(rename, *capture, receive);
        QTRY_VERIFY(verdict);
        QVERIFY(verdict->second);
        QVERIFY(verdict->first.contains("first.obj"));
        QVERIFY(!session.info().dirty);

        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        QTRY_VERIFY(window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()) &&
                    testing::compare::WorkerProbe::store_idle(*window.project_page()));
        verdict.reset();
        session.preview_image_rename(rename, *capture, receive);
        QTRY_VERIFY(verdict);
        QVERIFY2(verdict->first.contains("would stop a name matching in first.obj"), qPrintable(verdict->first));
        QVERIFY(!verdict->second);
        QVERIFY(!session.info().dirty);
    }
    void named_user_library_survives_mapper_rename_without_reads()
    {
        workspace_figures_testing::RichFixture data;
        auto context = std::make_shared<ProjectContext>();
        context->session().open(ws::path(data.root), ws::path(data.image_path));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                 "Library mapping did not open");
        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        ws::wait([&] { return window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()); },
                 "Library comparison did not finish");
        auto frame = window.frame();
        QJsonObject facts;
        for (const auto &value : frame->symbols)
            if (value.toObject()["name"] == "LibraryFn")
                facts = value.toObject();
        QVERIFY(!facts.isEmpty());
        window.open_row(context->project_scores()->row(frame, facts));
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*window.findChild<SymbolPage *>()), 15000);
        scope_reads = 0;
        detail::set_output_read_observer(observe_scope_read);
        const auto reset = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        SymbolEdit edit;
        edit.symbol_id = "LibraryFn";
        edit.name = "MappedLibraryFn";
        edit.contribution_id = "LibraryFn-bytes";
        edit.rva = Rva{0x1060};
        edit.binding = SymbolBinding::External;
        edit.kind = SymbolKind::Function;
        edit.size = 6;
        context->session().update_symbol(edit);
        QTRY_COMPARE_WITH_TIMEOUT(window.findChild<QLabel *>("diffTargetName")->text(), QString("MappedLibraryFn"),
                                  15000);
        QVERIFY(window.findChild<QLabel *>("workspaceBreadcrumb")->text().contains("MappedLibraryFn"));
        frame = window.frame();
        QJsonObject member;
        for (const auto &value : frame->document["inputs"].toArray())
            if (value.toObject()["path"] == "engine.lib")
                member = value.toObject();
        QCOMPARE(member["unit_id"].toString(), QString("library"));
        QCOMPARE(member["origin"].toString(), QString("library"));
        QCOMPARE(frame->document["summary"].toObject()["unused_library_members"].toInteger(), 1);
        auto *tree = window.findChild<QTreeView *>("workspaceTree");
        auto *filter = static_cast<ObjectTreeFilter *>(tree->model());
        auto *model = static_cast<ObjectTreeModel *>(filter->sourceModel());
        filter->set_query("MappedLibraryFn");
        QVERIFY(filter->mapFromSource(model->find("engine.lib", member["member_identity"].toString())).isValid());
        window.set_size(DiffWorkspace::Object);
        auto *rows = window.findChild<QTreeView *>("workspaceObjectRows");
        QCOMPARE(rows->model()->index(0, 1, rows->model()->index(0, 0)).data().toString(), QString("MappedLibraryFn"));
        QCOMPARE(scope_reads.load(), 0u);
    }
    void object_add_module_obeys_the_page_rule()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(0, 0)));
        auto *object = f.window->findChild<QAction *>("workspaceObjectAddModule");
        auto *image = f.window->findChild<QAction *>("imageDiffAssign");
        QCOMPARE(image->isEnabled(), false);
        QCOMPARE(object->isEnabled(), false);
        QCOMPARE(rows->currentIndex().siblingAtColumn(1).data().toString(), QString("Entry"));
        QCOMPARE(object->toolTip(), QString("Module Unit already owns this function."));
        QCOMPARE(image->toolTip(), object->toolTip());
    }
    void selected_object_pair_action_opens_the_picker()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(0, 0)));
        auto *action = f.window->findChild<QAction *>("workspaceObjectPair");
        QCOMPARE(action->isEnabled(), true);
        bool seen = false;
        int entries = 0;
        QString title, id;
        QTimer closer;
        closer.setInterval(10);
        connect(&closer, &QTimer::timeout, &closer,
                [&]
                {
                    auto *dialog = f.window->findChild<QDialog *>("diffPairDialog");
                    if (!dialog || !dialog->isVisible())
                        return;
                    auto *list = dialog->findChild<QListWidget *>("diffPairList");
                    if (!list || list->count() == 0)
                        return;
                    entries = list->count();
                    id = list->item(0)->data(Qt::UserRole).toString();
                    title = dialog->windowTitle();
                    seen = true;
                    closer.stop();
                    dialog->reject();
                });
        closer.start();
        // Pair with… lists the object's symbols in place; its search opens the dialog for the whole original.
        action->trigger();
        QTRY_VERIFY(f.window->pair_list()->isVisible());
        f.window->pair_list()->findChild<QPushButton *>("pairCandidateSearchOriginal")->click();
        QTRY_COMPARE_WITH_TIMEOUT(seen, true, 15000);
        QCOMPARE(entries, 1);
        QCOMPARE(id, QString("entry"));
        QCOMPARE(title, QString("Pair with"));
    }
    void size_shortcuts_match_disabled_size_buttons()
    {
        ws::Fixture f;
        QCOMPARE(f.window->findChild<QToolButton *>("workspaceSize1")->isEnabled(), false);
        QCOMPARE(f.window->findChild<QAction *>("workspaceSizeAction1")->isEnabled(), false);
        QCOMPARE(f.window->findChild<QToolButton *>("workspaceSize2")->isEnabled(), false);
        QCOMPARE(f.window->findChild<QAction *>("workspaceSizeAction2")->isEnabled(), false);
    }
    void object_add_module_opens_the_confirmation_data()
    {
        QTest::addColumn<bool>("coverage");
        QTest::newRow("symbols") << false;
        QTest::newRow("coverage-with-filter") << true;
    }
    void object_add_module_opens_the_confirmation()
    {
        QFETCH(bool, coverage);
        workspace_figures_testing::RichFixture data;
        MainWindow mapper;
        mapper.open_project(ws::path(data.root), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction *>("showImageDiffAction")->trigger();
        auto *window = mapper.comparison_workspace();
        QVERIFY(window);
        ws::active();
        ws::wait([&] { return window->frame() && testing::compare::WorkerProbe::idle(*window->project_page()); },
                 "Module review fixture did not settle");
        QJsonObject facts;
        for (const auto &value : window->frame()->symbols)
            if (value.toObject()["name"] == "D")
                facts = value.toObject();
        QCOMPARE(facts["symbol_id"].toString(), QString("D"));
        window->open_row(mapper.project_context()->project_scores()->row(window->frame(), facts));
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*window->findChild<SymbolPage *>()), 15000);
        window->set_size(DiffWorkspace::Object);
        auto *rows = window->findChild<QTreeView *>("workspaceObjectRows");
        rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(0, 0)));
        if (coverage)
        {
            window->project_page()->findChild<QTabWidget *>("imageDiffTabs")->setCurrentIndex(1);
            window->project_page()->set_workspace_filter("No matching row", 0);
        }
        auto *action = window->findChild<QAction *>("workspaceObjectAddModule");
        QCOMPARE(action->isEnabled(), true);
        testing::reachability::WorkspaceActionAudit audit;
        testing::reachability::Inventory actual;
        bool found = false;
        testing::reachability::observe_provider(actual, *rows, "object",
                                                [&](QAction &command)
                                                {
                                                    if (command.objectName() == "workspaceObjectAddModule")
                                                    {
                                                        found = true;
                                                        audit.action(command, "object");
                                                    }
                                                });
        QCOMPARE(found, true);
        QTRY_VERIFY_WITH_TIMEOUT((
                                     [&]
                                     {
                                         for (const auto &name : audit.dialogs())
                                             if (name.startsWith("workspaceCreateModuleReview:"))
                                                 return true;
                                         return false;
                                     })(),
                                 15000);
        if (coverage)
        {
            QCOMPARE(window->project_page()->findChild<QTabWidget *>("imageDiffTabs")->currentIndex(), 1);
            QCOMPARE(window->project_page()->findChild<QLineEdit *>("imageDiffFilter")->text(),
                     QString("No matching row"));
        }
        QVERIFY2(audit.errors().isEmpty(), qPrintable(audit.errors().join('\n')));
    }
    void object_row_menu_has_specific_effects_data()
    {
        QTest::addColumn<QString>("command");
        for (const auto *name :
             {"workspaceObjectOpen", "workspaceObjectReplicated", "workspaceObjectShowMapper", "workspaceObjectCopyId",
              "workspaceObjectOwn", "workspaceObjectApplyName", "workspaceObjectApplyNamesAction"})
            QTest::newRow(name) << QString(name);
    }
    void object_row_menu_has_specific_effects()
    {
        QFETCH(QString, command);
        ws::Fixture f;
        const bool own = command == "workspaceObjectOwn";
        const bool apply = command.startsWith("workspaceObjectApply");
        if (own)
        {
            f.write("UnpairedEntry");
            f.refresh();
            f.open("UnpairedEntry");
        }
        else if (apply)
        {
            f.write("Entry", "_ChangedData");
            f.refresh();
            f.open("_ChangedData");
        }
        else
            f.open();
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(own ? 2 : 0, 0)));
        const auto facts = rows->currentIndex().data(Qt::UserRole).toJsonObject();
        QCOMPARE(facts["name"].toString(), QString(own ? "UnpairedEntry" : "Entry"));
        auto *action = f.window->findChild<QAction *>(command);
        QCOMPARE(action->isEnabled(), true);
        f.navigated.clear();
        QApplication::clipboard()->setText("row-copy sentinel");
        testing::reachability::WorkspaceActionAudit audit;
        testing::reachability::Inventory actual;
        bool found = false;
        audit.observe_navigation([&] { return f.navigated.empty()?QString{}:QString::number(f.navigated.back().value); });
        // The bulk Apply names acts on the whole object: the row menu leaves it out, the Mapping menu runs it.
        const bool whole_object = command == "workspaceObjectApplyNamesAction";
        testing::reachability::observe_provider(actual, *rows, "object",
                                                [&](QAction &live)
                                                {
                                                    if (live.objectName() == command)
                                                    {
                                                        found = true;
                                                        if (!whole_object)
                                                            audit.action(live, "object");
                                                    }
                                                });
        QCOMPARE(found, !whole_object);
        if (whole_object)
        {
            testing::reachability::Inventory menus;
            testing::reachability::observe(menus, *f.window, "object");
            QVERIFY(std::ranges::any_of(menus, [&](const auto &entry) {
                return entry.name == command && entry.place == "menu/Mapping" && entry.visible && entry.enabled;
            }));
            QCOMPARE(action->shortcut(), QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_N));
            audit.action(*action, "object");
        }
        if (command == "workspaceObjectOpen")
        {
            QTRY_COMPARE_WITH_TIMEOUT(f.window->size(), DiffWorkspace::Symbol, 15000);
            QTRY_COMPARE_WITH_TIMEOUT(f.window->findChild<QLabel *>("diffTargetName")->text(), QString("Entry"), 15000);
        }
        else if (command == "workspaceObjectReplicated")
        {
            QTRY_COMPARE_WITH_TIMEOUT(audit.dialogs(), QStringList{"replicatedReviewDialog:Replicated groups"}, 15000);
        }
        else if (command == "workspaceObjectShowMapper")
        {
            QCOMPARE(f.navigated.size(), std::size_t(1));
            QCOMPARE(f.navigated[0].value, 0x1000u);
        }
        else if (command == "workspaceObjectCopyId")
        {
            QCOMPARE(QApplication::clipboard()->text().section('\n', 0, 0), QString("Symbol: entry"));
        }
        else if (own)
        {
            QTRY_COMPARE_WITH_TIMEOUT(f.context->session().info().diff_configuration.own().size(), std::size_t(1),
                                      15000);
            const auto &mark = f.context->session().info().diff_configuration.own().front();
            QCOMPARE(QString::fromStdString(mark.object), QString("object:one/item.obj"));
            QCOMPARE(QString::fromStdString(mark.symbol), QString("UnpairedEntry"));
        }
        else
        {
            QTRY_COMPARE_WITH_TIMEOUT(audit.dialogs(), QStringList{"applyNamesDialog:Apply names in the mapping"},
                                      15000);
        }
        QVERIFY2(audit.errors().isEmpty(), qPrintable(audit.errors().join('\n')));
    }
    void object_ownership_routes_open_reviews_data()
    {
        QTest::addColumn<QString>("action");
        QTest::addColumn<QString>("dialog");
        QTest::newRow("whole") << QString("workspaceObjectOwnership") << QString("imageMappingReview:");
        QTest::newRow("partial") << QString("workspaceObjectPartialOwnership") << QString("ownershipRangeDialog:");
    }
    void object_ownership_routes_open_reviews()
    {
        QFETCH(QString, action);
        QFETCH(QString, dialog);
        workspace_figures_testing::RichFixture data;
        for (const auto *path : {"first.obj", "third.obj"})
            std::filesystem::remove(data.objects / path);
        data.write("second.obj", {{"A", 0x1000, false, false}}, "UnusedData", 0x3000, false);
        auto project = data.original.project;
        std::ranges::find(project.contributions, std::string("A-bytes"), &Contribution::id)->size = 16;
        data.root = data.temp.path() / "ownership-mapping";
        save_project_new(project, data.root);
        auto context = std::make_shared<ProjectContext>();
        context->session().open(ws::path(data.root), ws::path(data.image_path));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                 "Ownership mapping did not open");
        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        ws::wait([&] { return window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()); },
                 "Ownership comparison did not settle");
        QJsonObject facts;
        for (const auto &value : window.frame()->symbols)
        {
            const auto row = value.toObject();
            if (row["input"] == "second.obj" && row["name"] == "A")
                facts = row;
        }
        QCOMPARE(facts["ownership"].toObject()["finding"].toString(), QString("ownership-disagreement"));
        window.open_row(context->project_scores()->row(window.frame(), facts));
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*window.findChild<SymbolPage *>()), 15000);
        window.set_size(DiffWorkspace::Object);
        auto *rows = window.findChild<QTreeView *>("workspaceObjectRows");
        rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(0, 0)));
        QCOMPARE(rows->currentIndex().data(Qt::UserRole).toJsonObject()["symbol_id"].toString(), QString("A"));
        auto *command = window.findChild<QAction *>(action);
        QCOMPARE(command->isEnabled(), true);
        testing::reachability::WorkspaceActionAudit audit;
        testing::reachability::Inventory actual;
        bool found = false;
        testing::reachability::observe_provider(actual, *rows, "object",
                                                [&](QAction &live)
                                                {
                                                    if (live.objectName() == action)
                                                    {
                                                        found = true;
                                                        audit.action(live, "object");
                                                    }
                                                });
        QCOMPARE(found, true);
        QTRY_VERIFY_WITH_TIMEOUT((
                                     [&]
                                     {
                                         for (const auto &name : audit.dialogs())
                                             if (name.startsWith(dialog))
                                                 return true;
                                         return false;
                                     })(),
                                 15000);
        QVERIFY2(audit.errors().isEmpty(), qPrintable(audit.errors().join('\n')));
    }
    void gone_symbol_does_not_keep_hidden_page_shortcuts()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        f.write("ChangedFunction");
        f.refresh();
        f.ready();
        QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
        // The page of a symbol that lost its pair lists what it can pair with now.
        QVERIFY(f.window->pair_list()->isVisible());
        auto *action = f.window->findChild<QAction *>("diffShowBytes");
        QVERIFY(action->isEnabled());
        QVERIFY(!action->shortcut().isEmpty());
        QSignalSpy fired(action, &QAction::triggered);
        QTest::keySequence(f.window.get(), action->shortcut());
        QCOMPARE(fired.count(), 0);
    }
    void gone_symbol_focus_cycle_stays_on_visible_controls()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        f.write("ChangedFunction");
        f.refresh();
        f.ready();
        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
        f.window->findChild<QAction *>("workspaceTreeAction")->setChecked(true);
        tree->setFocus();
        QTest::keyClick(tree, Qt::Key_F6);
        // The pair list takes the place of the gone note; its filter is the first control.
        QCOMPARE(f.window->focusWidget()->objectName(), QString("pairCandidateFilter"));
    }
    void late_row_receipt_cannot_replace_the_current_selection()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        const auto old = f.facts("Entry");
        f.open("_External");
        f.ready();
        const QString expected = "<a href='0'>Project</a> \u203A <a href='1'>one/item.obj</a> \u203A _External \u00B7 "
                                 "2 of 2 in one/item.obj";
        QCOMPARE(f.window->findChild<QLabel *>("workspaceBreadcrumb")->text(), expected);
        auto *page = f.window->findChild<SymbolPage *>();
        QSignalSpy dialogs(page->findChild<QAction *>("diffApplyNames"), &QAction::triggered);
        emit page->projectRowPresented(old, {});
        QCOMPARE(f.window->findChild<QLabel *>("workspaceBreadcrumb")->text(), expected);
        QCOMPARE(dialogs.count(), 0);
    }
    void workspace_menu_order_is_consistent_at_every_size()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        for (const auto size :
             {DiffWorkspace::Project, DiffWorkspace::Object, DiffWorkspace::Symbol, DiffWorkspace::LinkedExe})
        {
            f.window->set_size(size);
            QStringList titles;
            for (auto *action : f.window->menuBar()->actions())
                titles << action->text();
            const QStringList expected = size == DiffWorkspace::LinkedExe
                ? QStringList{"File", "Edit", "View", "Compare", "Build", "Help"}
                : QStringList{"File", "Edit", "Mapping", "View", "Compare", "Build", "Help"};
            QCOMPARE(titles, expected);
            auto *help = f.window->menuBar()->actions().last()->menu();
            QVERIFY(help);
            QCOMPARE(help->actions().size(), 1);
            QCOMPARE(help->actions().first()->objectName(), QString("aboutDiffzilla"));
        }
    }
    void decision_warnings_use_paths_and_a_next_step()
    {
        ws::Fixture f(true);
        auto *warning = f.window->findChild<QLabel *>("workspaceDecisionWarnings");
        QVERIFY(warning);
        QVERIFY(warning->isVisible());
        QVERIFY(warning->text().contains("OldOwn in one/item.obj is marked Not in the original, but the mark no longer "
                                         "applies. Review the mark in the mapping."));
        QVERIFY(!warning->text().contains("object:"));
    }
    void library_member_name_is_kept_in_workspace_navigation()
    {
        workspace_figures_testing::RichFixture data;
        const auto support = data.objects / "dependencies" / "sdk";
        std::filesystem::create_directories(support);
        std::filesystem::rename(data.objects / "engine.lib", support / "engine.lib");
        const QString path = "dependencies/sdk/engine.lib";
        auto context = std::make_shared<ProjectContext>();
        context->session().open(ws::path(data.root), ws::path(data.image_path));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                 "Library project did not open");
        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        ws::wait([&] { return window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()); },
                 "Library comparison did not finish");
        const auto frame = window.frame();
        QJsonObject input;
        for (const auto &value : frame->document["inputs"].toArray())
            if (value.toObject()["path"] == path)
                input = value.toObject();
        QVERIFY(!input.isEmpty());
        QCOMPARE(input["member_name"].toString(), QString("library.obj"));
        QCOMPARE(input["object_display"].toString(), path + " (library.obj)");
        auto *table = window.findChild<QTableView *>("workspaceProjectTable0");
        bool listed = false;
        for (int row = 0; row < table->model()->rowCount(); ++row)
            if (table->model()->index(row, 0).data(Qt::UserRole).toJsonObject()["path"] == path)
            {
                const auto item = table->model()->index(row, 0);
                QCOMPARE(item.data().toString(), QString("engine.lib (library.obj)"));
                QCOMPARE(item.data(Qt::ToolTipRole).toString(), path + " (library.obj)");
                listed = true;
            }
        QCOMPARE(listed, true);
        auto *tree = window.findChild<QTreeView *>("workspaceTree");
        auto *model = static_cast<ObjectTreeModel *>(static_cast<ObjectTreeFilter *>(tree->model())->sourceModel());
        const auto member = model->find(path, input["member_identity"].toString());
        QVERIFY(member.isValid());
        QCOMPARE(member.data().toString(), QString("library.obj"));
        QCOMPARE(member.data(Qt::ToolTipRole).toString(), path + " (library.obj)");
        QCOMPARE(member.parent().data().toString(), QString("engine.lib"));
        QCOMPARE(member.parent().parent().data().toString(), QString("Libraries"));
        auto *filter = static_cast<ObjectTreeFilter *>(tree->model());
        filter->set_query("library.obj");
        QVERIFY(filter->mapFromSource(member).isValid());
        filter->set_query({});
        QJsonObject facts;
        for (const auto &value : frame->symbols)
            if (value.toObject()["name"] == "LibraryFn")
                facts = value.toObject();
        QVERIFY(!facts.isEmpty());
        window.open_row(context->project_scores()->row(frame, facts));
        ws::wait([&] { return testing::compare::WorkerProbe::idle(*window.findChild<SymbolPage *>()); },
                 "Library symbol did not open");
        QVERIFY(window.findChild<QLabel *>("workspaceBreadcrumb")->text().contains("engine.lib (library.obj)"));
        window.set_size(DiffWorkspace::Object);
        QVERIFY(window.findChild<QLabel *>("workspaceBreadcrumb")->text().contains("engine.lib (library.obj)"));
        QVERIFY(
            window.findChild<QLabel *>("workspaceObjectStatus")->text().startsWith("engine.lib (library.obj) built "));
        window.set_size(DiffWorkspace::Symbol);
        window.findChild<QLabel *>("diffChipObjectChanged")->show();
        QTRY_VERIFY_WITH_TIMEOUT(window.findChild<QToolButton *>("workspace_diffChipObjectChanged") &&
                                     window.findChild<QToolButton *>("workspace_diffChipObjectChanged")
                                         ->text()
                                         .contains("engine.lib (library.obj)"),
                                 15000);
    }
    void another_object_uses_the_workspace_service_scope()
    {
        ws::Fixture f(false, true);
        f.open();
        f.ready();
        scope_reads = 0;
        detail::set_output_read_observer(observe_scope_read);
        const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        f.window->findChild<SymbolPage *>()->open_base(ws::path(f.objects / "two/item.obj"));
        f.ready();
        QTRY_COMPARE_WITH_TIMEOUT(f.window->frame()->document["workspace"].toObject()["objects"].toObject()["count"].toInteger(), 1, 15000);
        QCOMPARE(scope_reads.load(), 0u);
        QCOMPARE(f.window->size(), DiffWorkspace::Object);
        QCOMPARE(f.window->findChild<QToolButton *>("workspaceSize2")->isEnabled(), false);
        QVERIFY(f.window->findChild<QLabel *>("workspaceBreadcrumb")->text().contains("two/item.obj"));
    }
    void symbol_steps_follow_native_object_order()
    {
        workspace_figures_testing::RichFixture data;
        std::vector<Section> sections;
        std::vector<Symbol> definitions;
        unsigned position = 0;
        for (const auto [name, rva] : {std::pair{"B", 0x1010u}, std::pair{"A", 0x1000u}, std::pair{"S", 0x1040u}})
        {
            const auto body = data.image.read(Rva{rva}, 6);
            sections.push_back(
                {name, ".text", Rva{0x1000 + 16 * position++}, 1, SectionKind::Code, InitializedData{body}});
            sections.back().comdat = std::string_view(name) == "S";
            definitions.push_back(
                {name, name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{name, 0}, 6});
        }
        sections.push_back(
            {"Q", ".data", Rva{0x3000}, 4, SectionKind::Data, InitializedData{data.image.read(Rva{0x3000}, 4)}});
        definitions.push_back({"Q", "Q", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"Q", 0}, {}});
        auto raw = emit_coff(ExportPlan(std::move(sections), std::move(definitions), {})).bytes;
        const auto before = diff::parse_coff(raw);
        const auto a_index = before.symbols()[*diff::find_definition(before, "A")].raw_index,
                   b_index = before.symbols()[*diff::find_definition(before, "B")].raw_index;
        std::uint32_t table = 0;
        for (unsigned n = 0; n < 4; ++n)
            table |= std::to_integer<std::uint32_t>(raw[8 + n]) << (8 * n);
        const auto a_offset = table + a_index * 18, b_offset = table + b_index * 18;
        QCOMPARE(raw[a_offset + 17], raw[b_offset + 17]);
        const auto width = 18 * (1 + std::to_integer<unsigned>(raw[a_offset + 17]));
        if (a_index < b_index)
            for (unsigned n = 0; n < width; ++n)
                std::swap(raw[a_offset + n], raw[b_offset + n]);
        testing::PdbDiffFixture::write(data.objects / "first.obj", raw);
        const auto proof = diff::parse_coff(raw);
        QVERIFY(*diff::find_definition(proof, "B") < *diff::find_definition(proof, "A"));
        auto context = std::make_shared<ProjectContext>();
        context->session().open(ws::path(data.root), ws::path(data.image_path));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                 "Ordered project did not open");
        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        ws::wait([&] { return window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()); },
                 "Ordered project did not settle");
        QJsonObject a;
        for (const auto &value : window.frame()->symbols)
        {
            const auto row = value.toObject();
            if (row["input"] == "first.obj" && row["name"] == "A")
                a = row;
        }
        window.open_row(context->project_scores()->row(window.frame(), a));
        ws::wait([&] { return testing::compare::WorkerProbe::idle(*window.findChild<SymbolPage *>()); },
                 "Ordered symbol did not open");
        window.findChild<QAction *>("diffNextSymbolAction")->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(window.findChild<QLabel *>("diffBaseName")->text(), QString("B"), 15000);
        QVERIFY(window.findChild<QLabel *>("workspaceBreadcrumb")->text().contains("2 of 4"));
    }
    void workspace_focus_cycle_uses_visible_tree_and_rows()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        auto *rows = f.window->findChild<QTableView *>("diffRows");
        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
        rows->setFocus();
        QTest::keyClick(rows, Qt::Key_F6);
        QCOMPARE(f.window->focusWidget(), tree);
        QCOMPARE(tree->parentWidget()->isVisible(), true);
        QTest::keyClick(tree, Qt::Key_F6);
        QCOMPARE(f.window->focusWidget(), rows);
    }
    void object_page_has_shared_edit_and_step_shortcuts()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        f.window->set_size(DiffWorkspace::Object);
        QSet<QString> keys;
        for (auto *action : f.window->actions())
            keys.insert(action->shortcut().toString(QKeySequence::PortableText));
        QVERIFY(keys.contains("Ctrl+S"));
        QVERIFY(keys.contains("Ctrl+Z"));
        QVERIFY(keys.contains("Ctrl+Shift+Z") || keys.contains("Ctrl+Y"));
        QVERIFY(keys.contains("Alt+Down"));
        QVERIFY(keys.contains("Alt+Up"));
        QVERIFY(keys.contains("Ctrl+,"));
    }
    void symbol_refresh_discards_old_same_generation_scores()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        auto bytes = read_binary(f.data.object_path);
        const auto object = diff::parse_coff(bytes);
        bytes[object.sections().front().raw_offset] = std::byte{0xa3};
        testing::PdbDiffFixture::write(f.data.object_path, bytes);
        f.refresh();
        f.ready();
        const auto current = f.facts("Entry");
        QCOMPARE(current["strict_percent"].toDouble(), 95.0);
        QTRY_COMPARE_WITH_TIMEOUT(f.window->findChild<QLabel *>("diffScore")->text(), QString("95.00%"), 15000);
    }
    void object_menu_uses_native_add_count_and_reason()
    {
        ws::Fixture f;
        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
        tree->setCurrentIndex(
            static_cast<ObjectTreeFilter *>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
        auto *add = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_COMPARE_WITH_TIMEOUT(add->text(), QString("Add symbols to module Unit…"), 15000);
        QCOMPARE(add->isEnabled(), false);
        QVERIFY(!add->toolTip().isEmpty());
    }
    void compare_object_reads_selected_output_only()
    {
        ws::Fixture f(false, true);
        // The refresh that follows a changed file reads both objects. Without this it would start before this comparison
        // ends on a slow machine.
        testing::compare::WorkerProbe::hold_automatic_refresh(*f.window->project_page());
        f.write("ChangedFunction");
        f.write("ChangedPeer", "_ChangedPeerData", f.objects / "two/item.obj");
        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
        tree->setCurrentIndex(
            static_cast<ObjectTreeFilter *>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
        scope_reads = 0;
        {
            const std::lock_guard lock(scope_read_paths_mutex);
            scope_read_paths.clear();
        }
        detail::set_output_read_observer(observe_scope_read);
        const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        const auto before = f.window->frame();
        f.window->findChild<QAction *>("workspaceCompareObject")->trigger();
        ws::wait(
            [&]
            {
                return f.window->frame() != before && testing::compare::WorkerProbe::idle(*f.window->project_page()) &&
                       output_reads().readers_idle();
            },
            "Selected comparison did not finish");
        QVERIFY2(scope_reads.load() == 1u, qPrintable(scope_read_paths.join(", ")));
        QCOMPARE(f.window->frame()->document["inputs"].toArray().size(), 2);
        for (const auto &value : f.window->frame()->symbols)
        {
            const auto row = value.toObject();
            if (row["input"] == "two/item.obj")
                QCOMPARE(row["scores_out_of_date"].toBool(), true);
        }
    }
    void focused_automatic_refresh_data()
    {
        QTest::addColumn<bool>("focused");
        QTest::addColumn<bool>("first_changed");
        QTest::addColumn<bool>("second_changed");
        QTest::addColumn<QString>("mapping_change");
        QTest::newRow("default-first") << false << true << false << QString{};
        QTest::newRow("default-second") << false << false << true << QString{};
        QTest::newRow("default-both") << false << true << true << QString{};
        QTest::newRow("focused-first") << true << true << false << QString{};
        QTest::newRow("focused-second") << true << false << true << QString{};
        QTest::newRow("focused-both") << true << true << true << QString{};
        QTest::newRow("default-mapping-peer") << false << false << true << QString("peer-extent");
        QTest::newRow("focused-mapping-peer") << true << false << true << QString("peer-extent");
        QTest::newRow("default-done") << false << false << false << QString("peer-done");
        QTest::newRow("focused-done") << true << false << false << QString("peer-done");
        QTest::newRow("focused-done-with-dirty-peer") << true << false << false << QString("peer-done-dirty");
    }
    void focused_automatic_refresh()
    {
        QFETCH(bool, focused);
        QFETCH(bool, first_changed);
        QFETCH(bool, second_changed);
        QFETCH(QString, mapping_change);

        workspace_figures_testing::Fixture data;
        const auto image_path = data.temp.path() / "original.exe";
        testing::PdbDiffFixture::write(image_path, data.original.bytes);
        std::filesystem::remove(data.objects / "third.obj");
        const auto write = [&](bool first, bool changed) {
            const auto* path = first ? "first.obj" : "second.obj";
            data.write(path, {{first ? "A" : "C", first ? 0x1000u : 0x1020u, false, changed}},
                       first ? "Q" : "R", first ? 0x3000u : 0x3010u, false);
            ws::previously_written(data.objects / path);
        };
        write(true, false);
        write(false, false);

        auto context = std::make_shared<ProjectContext>();
        context->session().open(ws::path(data.root), ws::path(image_path));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                 "The two-object mapping did not open");
        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        auto* project = window.project_page();
        const auto idle = [&] {
            const auto frame = window.frame();
            const auto pool = frame ? frame->options.comparison_work : nullptr;
            return !project->comparison_queued_or_running() && testing::compare::WorkerProbe::idle(*project) &&
                   output_reads().readers_idle() && (!pool || pool->stats().jobs == 0);
        };
        QTRY_VERIFY_WITH_TIMEOUT(window.frame() && idle(), 15000);
        const auto initial = window.frame();
        const auto inputs = initial->document["inputs"].toArray();
        QCOMPARE(inputs.size(), 2);
        QCOMPARE(inputs.at(0).toObject()["path"].toString(), QString("first.obj"));
        QCOMPARE(inputs.at(1).toObject()["path"].toString(), QString("second.obj"));

        auto* option = window.findChild<QAction*>("workspaceRefreshOpenObjectOnly");
        QVERIFY(option && option->isCheckable());
        QVERIFY(!option->isChecked());
        const auto reset_option = qScopeGuard([&] {
            if (option->isChecked())
                option->trigger();
        });
        if (focused)
            option->trigger();
        QCOMPARE(option->isChecked(), focused);

        auto* tree = window.findChild<QTreeView*>("workspaceTree");
        auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
        auto* model = static_cast<ObjectTreeModel*>(filter->sourceModel());
        const auto open = [&](const QString& path) {
            const auto index = filter->mapFromSource(model->find(path));
            ws::require(index.isValid(), "The object disappeared from the tree");
            tree->setCurrentIndex(index);
            emit tree->activated(index);
        };
        open("first.obj");
        QTRY_VERIFY_WITH_TIMEOUT(idle(), 15000);
        const auto score = [&](const char* name) {
            const auto path = QLatin1String(name) == "A" ? QString("first.obj") : QString("second.obj");
            const auto overlay = focused ? context->project_scores()->focused_frame(path, {}) : nullptr;
            const auto frame = overlay ? overlay : window.frame();
            for (const auto& value : frame->symbols)
                if (const auto facts = value.toObject(); facts["name"] == QLatin1String(name))
                    return facts["strict_percent"].toDouble(-1);
            return -1.0;
        };
        QCOMPARE(score("A"), 100.0);
        QCOMPARE(score("C"), 100.0);

        // Observe cache misses on the comparison worker, including work that never publishes.
        first_object_comparisons = 0;
        second_object_comparisons = 0;
        diff::set_image_comparison_observer(observe_object_comparison);
        const auto observer = qScopeGuard([] { diff::set_image_comparison_observer(nullptr); });
        const auto stale = [&](const QString& path) {
            return model->find(path).data(ObjectTreeModel::OutOfDateRole).toBool();
        };
        const auto changed_score = [&](const char* name) { return score(name) >= 0 && score(name) < 100; };

        if (mapping_change == "peer-done-dirty") {
            auto& session = context->session();
            const auto before = window.frame();
            const auto generation = session.info().generation;
            {
                const auto restore_focus = qScopeGuard([] { ws::active(); });
                ws::active(Qt::ApplicationInactive);
                write(false, true);
                QTRY_VERIFY_WITH_TIMEOUT(stale("second.obj"), 15000);
                const auto done = with_diff_unit_complete(session.info().diff_configuration, "second", true);
                session.update_diff_configuration(done, generation);
                QTRY_VERIFY_WITH_TIMEOUT(session.info().generation > generation && !session.busy(), 15000);
            }
            QTRY_VERIFY_WITH_TIMEOUT(idle(), 15000);
            QVERIFY(project->project_scores_out_of_date());
            QCOMPARE(window.frame(), before);
            QVERIFY(!stale("first.obj"));
            QVERIFY(stale("second.obj"));
            QCOMPARE(score("A"), 100.0);
            QCOMPARE(score("C"), 100.0);
            QCOMPARE(first_object_comparisons.load(), 0u);
            QCOMPARE(second_object_comparisons.load(), 0u);
            return;
        }

        if (!mapping_change.isEmpty()) {
            auto& session = context->session();
            const auto generation = session.info().generation;
            if (mapping_change == "peer-extent") {
                SymbolEdit edit;
                edit.symbol_id = "C";
                edit.name = "C";
                edit.rva = Rva{0x1020};
                edit.contribution_id = "C-bytes";
                edit.kind = SymbolKind::Function;
                edit.size = 5;
                session.update_symbol(edit);
            } else {
                const auto done = with_diff_unit_complete(session.info().diff_configuration, "second", true);
                session.update_diff_configuration(done, generation);
            }
            QTRY_VERIFY_WITH_TIMEOUT(session.info().generation > generation && !session.busy() && idle(), 15000);
            if (mapping_change == "peer-done") {
                QTRY_VERIFY_WITH_TIMEOUT(model->find("second.obj").data(ObjectTreeModel::DoneRole).toBool(), 15000);
                QTRY_VERIFY_WITH_TIMEOUT(window.frame() &&
                                             window.frame()->capture.generation == session.info().generation && idle(),
                                         15000);
                QCOMPARE(score("A"), 100.0);
                QCOMPARE(score("C"), 100.0);
                QCOMPARE(first_object_comparisons.load(), 0u);
                QCOMPARE(second_object_comparisons.load(), 0u);
                QVERIFY(!stale("first.obj"));
                QVERIFY(!stale("second.obj"));
                return;
            }
            if (focused)
                QTRY_VERIFY_WITH_TIMEOUT(stale("second.obj"), 15000);
        } else {
            const auto restore_focus = qScopeGuard([] { ws::active(); });
            ws::active(Qt::ApplicationInactive);
            if (first_changed)
                write(true, true);
            if (second_changed)
                write(false, true);
            if (first_changed)
                QTRY_VERIFY_WITH_TIMEOUT(stale("first.obj"), 15000);
            if (second_changed)
                QTRY_VERIFY_WITH_TIMEOUT(stale("second.obj"), 15000);
            QCOMPARE(first_object_comparisons.load(), 0u);
            QCOMPARE(second_object_comparisons.load(), 0u);
        }

        if (!focused)
            QTRY_VERIFY_WITH_TIMEOUT(window.frame() != initial && idle(), 15000);
        else if (first_changed)
            QTRY_VERIFY_WITH_TIMEOUT(changed_score("A") && idle(), 15000);
        else
            QTRY_VERIFY_WITH_TIMEOUT(idle(), 15000);
        if (first_changed)
            QVERIFY(changed_score("A"));
        else
            QCOMPARE(score("A"), 100.0);
        if (second_changed && !focused)
            QVERIFY(changed_score("C"));
        else
            QCOMPARE(score("C"), 100.0);
        QCOMPARE(window.frame()->document["inputs"].toArray().size(), 2);
        QVERIFY(!stale("first.obj"));
        QCOMPARE(stale("second.obj"), focused && second_changed);
        // A rebuilt file changes comparison evidence for both of its symbols.
        // The mapping extent edit changes only C, so the comparison for R is reusable.
        const unsigned second_work = mapping_change == "peer-extent" ? 1u : 2u;
        QCOMPARE(first_object_comparisons.load(), first_changed ? 2u : 0u);
        QCOMPARE(second_object_comparisons.load(), second_changed && !focused ? second_work : 0u);

        if (focused && second_changed && (first_changed || !mapping_change.isEmpty())) {
            first_object_comparisons = 0;
            second_object_comparisons = 0;
            open("second.obj");
            QTRY_VERIFY_WITH_TIMEOUT(changed_score("C") && !stale("second.obj") && idle(), 15000);
            QCOMPARE(first_object_comparisons.load(), 0u);
            QCOMPARE(second_object_comparisons.load(), second_work);
            open("second.obj");
            QTRY_VERIFY_WITH_TIMEOUT(idle(), 15000);
            QCOMPARE(first_object_comparisons.load(), 0u);
            QCOMPARE(second_object_comparisons.load(), second_work);
        }

        if (focused) {
            auto* compare_all = window.findChild<QAction*>("workspaceCompareEverythingAction");
            QVERIFY(compare_all && compare_all->isEnabled());
            const auto partial = window.frame();
            compare_all->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(window.frame() != partial && idle(), 15000);
            QVERIFY(!stale("first.obj"));
            QVERIFY(!stale("second.obj"));
            const auto completed = window.frame();
            auto options = data.options();
            options.capture_name_proposals = completed->options.capture_name_proposals;
            options.capture_create_module = completed->options.capture_create_module;
            options.preferences = completed->options.preferences;
            options.masks = completed->options.masks;
            const auto fresh = diff::image_mode_report(completed->capture.revision, data.image, std::move(options));
            QVERIFY(window.frame()->native_report);
            const auto parse = [](const std::string& json) {
                return QJsonDocument::fromJson(QByteArray::fromStdString(json)).object();
            };
            const auto actual = parse(window.frame()->native_report->json), expected = parse(fresh.json);
            for (const auto* name : {"symbols", "overview", "effective_overview", "not_built"})
                QCOMPARE(actual[name], expected[name]);
        }
    }
    void open_objects_keep_their_fresh_scores()
    {
        try {
            FiguresWorkspace w;
            w.option->trigger();
            w.settle();
            const QStringList paths{"first.obj", "second.obj", "third.obj"};
            {
                const auto restore_focus = qScopeGuard([] { ws::active(); });
                ws::active(Qt::ApplicationInactive);
                for (const auto &path : paths)
                    w.change(utf8(path));
                for (const auto &path : paths)
                    QTRY_VERIFY_WITH_TIMEOUT(w.stale(path), 15000);
            }
            w.settle();
            for (qsizetype n = 0; n < paths.size(); ++n) {
                w.open(paths[n]);
                QTRY_VERIFY_WITH_TIMEOUT(!w.stale(paths[n]) && w.idle(), 15000);
                for (qsizetype opened = 0; opened <= n; ++opened)
                    QVERIFY2(!w.stale(paths[opened]),
                             qPrintable(paths[opened] + " is out of date again after opening " + paths[n]));
            }
            QVERIFY(w.score("first.obj", "A") < 100);
            QVERIFY(w.score("second.obj", "C") < 100);

            // Opening them again compares nothing.
            all_object_comparisons = 0;
            compared_paths.clear();
            diff::set_image_comparison_observer(observe_object_comparison);
            const auto observer = qScopeGuard([] { diff::set_image_comparison_observer(nullptr); });
            for (const auto &path : paths) {
                w.open(path);
                QTRY_VERIFY_WITH_TIMEOUT(w.idle(), 15000);
                QVERIFY2(!w.stale(path), qPrintable(path));
            }
            QVERIFY2(all_object_comparisons.load() == 0, qPrintable(compared_paths.join(", ")));
            QVERIFY(w.score("first.obj", "A") < 100);

            // A rebuild of an object that is not open marks only that object.
            {
                const auto restore_focus = qScopeGuard([] { ws::active(); });
                ws::active(Qt::ApplicationInactive);
                w.change("first.obj", false);
                QTRY_VERIFY_WITH_TIMEOUT(w.stale("first.obj"), 15000);
            }
            w.settle();
            QVERIFY(w.stale("first.obj"));
            QVERIFY(!w.stale("second.obj"));
            QVERIFY(!w.stale("third.obj"));

            // A mapping edit marks every object but the open one, which is compared again.
            auto &session = w.context->session();
            const auto generation = session.info().generation;
            SymbolEdit edit;
            edit.symbol_id = "C";
            edit.name = "C";
            edit.rva = Rva{0x1020};
            edit.contribution_id = "C-bytes";
            edit.kind = SymbolKind::Function;
            edit.size = 5;
            session.update_symbol(edit);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().generation > generation && w.idle(), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(!w.stale("third.obj") && w.idle(), 15000);
            QVERIFY(w.stale("first.obj"));
            QVERIFY(w.stale("second.obj"));
        } catch (const std::exception &error) {
            QFAIL(error.what());
        }
    }
    void opening_functions_starts_no_comparison_data()
    {
        QTest::addColumn<bool>("focused");
        QTest::newRow("default") << false;
        QTest::newRow("open-object-only") << true;
    }
    void opening_functions_starts_no_comparison()
    {
        QFETCH(bool, focused);
        try {
            FiguresWorkspace w;
            if (focused) {
                w.option->trigger();
                w.settle();
            }
            w.open("first.obj");
            QVERIFY(!w.window->project_page()->comparison_queued_or_running());
            w.settle();
            w.open_symbol("A");
            w.settle();
            const auto scores = w.context->project_scores();
            const auto frame = w.window->frame();
            const auto overlay = scores->focused_frame("first.obj", {});
            QVERIFY(!overlay);
            const auto detached = testing::compare::WorkerProbe::detached_recomparisons(*scores);
            const auto selections = testing::compare::WorkerProbe::selection_comparisons(*scores);
            all_object_comparisons = 0;
            compared_paths.clear();
            scope_reads = 0;
            scope_read_paths.clear();
            diff::set_image_comparison_observer(observe_object_comparison);
            detail::set_output_read_observer(observe_scope_read);
            const auto observers = qScopeGuard([] {
                diff::set_image_comparison_observer(nullptr);
                detail::set_output_read_observer(nullptr);
            });
            for (const auto *name : {"B", "Q", "A", "B"}) {
                w.open("first.obj");
                w.open_symbol(name);
                w.settle();
            }
            QVERIFY2(all_object_comparisons.load() == 0, qPrintable(compared_paths.join(", ")));
            QVERIFY2(scope_reads.load() == 0, qPrintable(scope_read_paths.join(", ")));
            QCOMPARE(w.window->frame(), frame);
            QCOMPARE(scores->focused_frame("first.obj", {}), overlay);
            QCOMPARE(testing::compare::WorkerProbe::detached_recomparisons(*scores), detached);
            QCOMPARE(testing::compare::WorkerProbe::selection_comparisons(*scores), selections);
        } catch (const std::exception &error) {
            QFAIL(error.what());
        }
    }
    void compare_against_reads_only_the_open_object_data()
    {
        QTest::addColumn<bool>("focused");
        QTest::newRow("default") << false;
        QTest::newRow("open-object-only") << true;
    }
    void compare_against_reads_only_the_open_object()
    {
        QFETCH(bool, focused);
        try {
            FiguresWorkspace w;
            if (focused) {
                w.option->trigger();
                w.settle();
            }
            w.open("first.obj");
            w.settle();
            w.open_symbol("A");
            w.settle();
            auto *symbol = w.window->findChild<SymbolPage *>();
            auto *source = symbol->findChild<QComboBox *>("diffTargetSource");
            QVERIFY(source);
            const auto scores = w.context->project_scores();
            const auto frame = w.window->frame();
            const auto detached = testing::compare::WorkerProbe::detached_recomparisons(*scores);
            all_object_comparisons = 0;
            compared_paths.clear();
            scope_reads = 0;
            scope_read_paths.clear();
            diff::set_image_comparison_observer(observe_object_comparison);
            detail::set_output_read_observer(observe_scope_read);
            const auto observers = qScopeGuard([] {
                diff::set_image_comparison_observer(nullptr);
                detail::set_output_read_observer(nullptr);
            });
            for (const int index : {1, 0, 2, 0}) {
                const auto before = all_object_comparisons.load();
                // An export package waits for the user to choose one, so nothing is shown and only the workers settle.
                const auto settled = [&] {
                    const auto state = testing::compare::WorkerProbe::state(*symbol);
                    return index == 2 ? state.startsWith("loading=0 package=0") && state.contains("runners=111111")
                                      : testing::compare::WorkerProbe::idle(*symbol);
                };
                QVERIFY2(QTest::qWaitFor([&] { return settled() && w.idle(); }, 15000),
                         qPrintable(QString("Source %1: symbol %2, project idle %3, status %4")
                                        .arg(index)
                                        .arg(testing::compare::WorkerProbe::state(*symbol))
                                        .arg(w.idle())
                                        .arg(w.window->findChild<QLabel *>("diffStatus")
                                                 ? w.window->findChild<QLabel *>("diffStatus")->text()
                                                 : QString("none"))));
                // Back on the applied mapping, the open object's comparisons are reused.
                if (index == 0)
                    QCOMPARE(all_object_comparisons.load(), before);
            }
            for (const auto &path : compared_paths)
                QVERIFY2(path == "first.obj", qPrintable(compared_paths.join(", ")));
            {
                const std::lock_guard lock(scope_read_paths_mutex);
                for (const auto &read : scope_read_paths)
                    QVERIFY2(read.endsWith("first.obj"), qPrintable(scope_read_paths.join(", ")));
            }
            QCOMPARE(w.window->frame(), frame);
            QCOMPARE(testing::compare::WorkerProbe::detached_recomparisons(*scores), detached);
            QVERIFY(!w.stale("second.obj"));
            QVERIFY(!w.stale("third.obj"));
        } catch (const std::exception &error) {
            QFAIL(error.what());
        }
    }
    void out_of_date_symbol_shows_its_last_comparison()
    {
        try {
            FiguresWorkspace w;
            auto *automatic = w.window->findChild<QCheckBox *>("imageDiffAutomatic");
            QVERIFY(automatic && automatic->isChecked());
            const auto restore = qScopeGuard([automatic] { automatic->setChecked(true); });
            automatic->setChecked(false);
            w.open("first.obj");
            w.settle();
            w.open_symbol("A");
            w.settle();

            // A mapping edit nothing compares again yet: the C row is out of date.
            auto &session = w.context->session();
            const auto generation = session.info().generation;
            SymbolEdit edit;
            edit.symbol_id = "C";
            edit.name = "C";
            edit.rva = Rva{0x1020};
            edit.contribution_id = "C-bytes";
            edit.kind = SymbolKind::Function;
            edit.size = 5;
            session.update_symbol(edit);
            QTRY_VERIFY_WITH_TIMEOUT(session.info().generation > generation && w.idle(), 15000);
            const auto stale_frame = w.window->frame();
            QVERIFY(stale_frame->capture.generation != session.info().generation);

            w.open("second.obj");
            w.settle();
            w.activate_symbol("C");
            auto *symbol = w.window->findChild<SymbolPage *>();
            auto *view = symbol->findChild<FunctionDiffView *>();
            auto *status = w.window->findChild<QLabel *>("diffStatus");
            const auto shown = [&] {
                const auto frame = testing::compare::WorkerProbe::symbol_frame(*view);
                return frame.original && frame.original->name == "C";
            };
            QVERIFY2(QTest::qWaitFor(shown, 15000), qPrintable("Nothing shown: " + status->text()));
            QVERIFY2(status->text().contains("out of date"), qPrintable(status->text()));
            QCOMPARE(w.window->frame(), stale_frame);
            // The last comparison is not offered for edits.
            QVERIFY(!w.window->findChild<QAction *>("diffAddToModule")->isEnabled());

            // Refresh replaces it with the current comparison.
            w.window->project_page()->findChild<QAction *>("imageDiffRefreshAction")->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(w.window->frame() != stale_frame && w.idle() &&
                                         testing::compare::WorkerProbe::idle(*symbol) &&
                                         symbol->property("projectRowFacts").toJsonObject()["name"] == "C",
                                     15000);
            QVERIFY(shown());
            QVERIFY2(!status->text().contains("out of date"), qPrintable(status->text()));
        } catch (const std::exception &error) {
            QFAIL(error.what());
        }
    }
    void compare_object_is_disabled_while_the_project_runs()
    {
        ws::Fixture f(false, true, true);
        const auto before = f.window->frame();
        auto* tree = f.window->findChild<QTreeView*>("workspaceTree");
        tree->setCurrentIndex(static_cast<ObjectTreeFilter*>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
        auto* action = f.window->findChild<QAction*>("workspaceCompareObject");
        QVERIFY(action->isEnabled());
        f.write("UpdatedFirst");
        f.write("UpdatedSecond", "_PeerData", f.objects / "two/item.obj");
        f.window->findChild<QAction*>("imageDiffRefreshAction")->trigger();
        QVERIFY(!testing::compare::WorkerProbe::idle(*f.window->project_page()));
        QVERIFY2(!action->isEnabled(), "Compare this object again is reachable during a started Project run");
        action->trigger();
        f.ready();
        QVERIFY(f.window->frame() != before);
        const auto rows = f.window->frame()->symbols;
        for (const auto* name : {"UpdatedFirst", "UpdatedSecond"})
            QVERIFY(std::ranges::any_of(rows, [name](const auto& row) {
                const auto value = row.toObject();
                return value["name"].toString() == QLatin1String(name) && !value["scores_out_of_date"].toBool();
            }));
        QVERIFY(action->isEnabled());
    }
    void changed_object_dot_uses_notifications_without_reads()
    {
        ws::Fixture f(false, true);
        scope_reads = 0;
        scope_read_paths.clear();
        detail::set_output_read_observer(observe_scope_read);
        const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        f.write("ChangedFunction");
        QTRY_VERIFY_WITH_TIMEOUT(
            f.tree().find("one/item.obj").data(Qt::ToolTipRole).toString().contains("score out of date"), 15000);
        QCOMPARE(f.tree().find("two/item.obj").data(Qt::ToolTipRole).toString().contains("score out of date"),
                 false);
        QCOMPARE(scope_reads.load(), 0u);
    }
    void missing_tab_includes_native_ranges()
    {
        try
        {
            workspace_figures_testing::RichFixture data;
            auto context = std::make_shared<ProjectContext>();
            context->session().open(ws::path(data.root), ws::path(data.image_path));
            ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                     "Rich project did not open");
            DiffWorkspace window(context, [](Rva) {});
            window.show();
            ws::active();
            ws::wait([&] { return window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()); },
                     "Rich workspace did not settle");
            auto *ranges = window.findChild<QTableView *>("workspaceMissingRanges");
            QVERIFY(ranges);
            QCOMPARE(ranges->model()->rowCount(), 2);
            QCOMPARE(ranges->model()->index(0, 0).data().toString(), QString("0x00401050"));
            QCOMPARE(ranges->model()->index(0, 1).data().toLongLong(), 6ll);
        }
        catch (const std::exception &error)
        {
            QFAIL(error.what());
        }
    }
    void distinct_scopes_share_retained_objects()
    {
        ws::Fixture f(false, true);
        scope_reads = 0;
        scope_read_paths.clear();
        detail::set_output_read_observer(observe_scope_read);
        const auto guard = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        testing::compare::Access old(testing::compare::Kind::Project, f.context, [](Rva) {});
        old.show();
        old.open_input(ws::path(f.data.object_path), "unit");
        ws::active();
        QTRY_VERIFY_WITH_TIMEOUT(old.background_idle() &&
                                     old.findChild<QLabel *>("imageDiffStatus")->text().startsWith("Ready:"),
                                 15000);
        QCOMPARE(old.findChild<ProjectPage *>()->published_frame()->inputs.input_count(), std::size_t{1});
        {
            const std::lock_guard lock(scope_read_paths_mutex);
            for (const auto &read : scope_read_paths)
                qWarning("Read during the scope (kind, path): %s", qPrintable(read));
        }
        QCOMPARE(scope_reads.load(), 0u);
        QCOMPARE(f.window->frame()->document["workspace"].toObject()["objects"].toObject()["count"].toInteger(), 2);
        QVERIFY(old.findChild<QLabel *>("imageDiffSummary")->text().contains("not in any object: not counted"));
    }
    void object_notes_show_native_details()
    {
        QMainWindow host;
        ObjectPage page(host);
        auto frame = std::make_shared<ImageDiffFrame>();
        frame->image_base = 0x400000;
        const QJsonObject row{
            {"input", "part.obj"},
            {"name", "B"},
            {"kind", "code"},
            {"state", "incomplete"},
            {"strict_percent", 50.0},
            {"out_of_order", true},
            {"order_positions", QJsonObject{{"object", 3}, {"original", 2}, {"total", 3}}},
            {"comdat", true},
            {"comdat_elsewhere", QJsonArray{"other.obj"}},
            {"comdat_original_copy", true},
            {"may_change", true},
            {"diagnostics", QJsonArray{"Comparison stopped"}},
            {"linked_elsewhere", QJsonArray{QJsonObject{{"rva", 0x1234}, {"name", "Elsewhere"}}}},
            {"layout_finding", QJsonObject{{"kind", "overlap"}, {"bytes", 4}, {"next_name", "Neighbour"}}}};
        frame->symbols.append(row);
        frame->document = QJsonObject{
            {"inputs",
             QJsonArray{QJsonObject{
                 {"path", "part.obj"},
                 {"figures",
                  QJsonObject{
                      {"workspace", QJsonObject{{"code", QJsonObject{{"count", 1}, {"rows", QJsonArray{0}}}}}}}}}}}};
        page.show_object(frame, "part.obj");
        auto *rows = page.findChild<QTreeView *>("workspaceObjectRows");
        const auto notes = rows->model()->index(0, 5, rows->model()->index(0, 0)).data().toString();
        QVERIFY(notes.contains("last in your object, second in the original"));
        QVERIFY(notes.contains("also in other.obj; the original has one copy"));
        QVERIFY(notes.contains("May change: Comparison stopped"));
        QVERIFY(notes.contains("Relocations to this symbol point to 00401234, where Elsewhere starts"));
        QVERIFY(notes.contains("overlaps Neighbour by 4 bytes"));
    }
    void objects_commands_and_unpaired_routes_are_present()
    {
        ws::Fixture f;
        QVERIFY(f.window->findChild<QPushButton *>("workspaceCompareEverything"));
        QVERIFY(f.window->findChild<QPushButton *>("workspaceExportReport"));
        QVERIFY(f.window->findChild<QAction *>("workspaceNoPairPair"));
        QVERIFY(f.window->findChild<QAction *>("workspaceNoPairOwn"));
        QVERIFY(f.window->findChild<QAction *>("workspaceObjectOwn"));
        QVERIFY(f.window->findChild<QAction *>("workspaceObjectAddModule"));
    }
    void a_selection_while_inactive_is_delivered_at_once()
    {
        ws::Fixture f;
        auto scores = f.context->project_scores();
        const auto frame = f.window->frame();
        QList<int> delivered;
        ws::active(Qt::ApplicationInactive);
        auto resume = qScopeGuard([] { ws::active(); });
        // The open object is compared while another application has focus, so its rows do not wait for focus.
        scores->materialize(scores->row(frame, frame->symbols[0].toObject()), [&](auto, QString) { delivered << 0; });
        scores->materialize(scores->row(frame, frame->symbols[1].toObject()), [&](auto, QString) { delivered << 1; });
        QTRY_COMPARE_WITH_TIMEOUT(delivered, (QList<int>{0, 1}), 15000);
    }
    void rich_workspace_and_cli_agree_as_literals()
    {
        workspace_figures_testing::RichFixture data;
        auto context = std::make_shared<ProjectContext>();
        context->session().open(ws::path(data.root), ws::path(data.image_path));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); },
                 "Rich project did not open");
        DiffWorkspace window(context, [](Rva) {});
        window.show();
        ws::active();
        ws::wait([&] { return window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()); },
                 "Rich workspace did not settle");
        const auto frame = window.frame();
        QVERIFY(frame->native_report);
        const auto native_rows = QJsonDocument::fromJson(QByteArray::fromStdString(diff::image_workspace_rows_json(
                                                             frame->capture.revision, *frame->native_report)))
                                     .array();
        QCOMPARE(native_rows.size(), 14);
        QCOMPARE(frame->symbols.size(), 14);
        for (qsizetype n = 0; n < 14; ++n)
        {
            const auto native = native_rows[n].toObject(), published = frame->symbols[n].toObject();
            for (auto it = native.begin(); it != native.end(); ++it)
                QCOMPARE(published.value(it.key()), it.value());
        }

        qInfo().noquote() << QJsonDocument(frame->document).toJson(QJsonDocument::Compact);
        const auto summary = frame->document["summary"].toObject(), code = summary["measured"].toObject();
        QCOMPARE(code["functions"].toInteger(), 6);
        QCOMPARE(code["functions_exact"].toInteger(), 3);
        QCOMPARE(code["code_bytes"].toInteger(), 36);
        QCOMPARE(code["exact_code_bytes"].toInteger(), 18);
        QCOMPARE(summary["no_pair"].toObject()["count"].toInteger(), 1);
        QCOMPARE(summary["unused_library_members"].toInteger(), 1);
        QCOMPARE(summary["not_in_any_object"].toObject()["count"].toInteger(), 3);
        QCOMPARE(code["match_percent"].toDouble(), 74.91666666666667);
        QCOMPARE(code["exact_code_percent"].toDouble(), 50.0);
        const auto measured_data = summary["measured_data"].toObject();
        // Q and R contribute six equal bytes. MissingData and AdjacentData contribute four bytes each.
        QCOMPARE(measured_data["bytes"].toInteger(), 16);
        QCOMPARE(measured_data["equal_bytes"].toDouble(), 6.0);
        QCOMPARE(measured_data["percent"].toDouble(), 37.5);
        QCOMPARE(measured_data["symbols"].toInteger(), 4);
        QCOMPARE(measured_data["exact"].toInteger(), 1);
        QCOMPARE(summary["libraries"].toObject()["has_compared_code"].toBool(), true);
        QCOMPARE(summary["made_by_the_linker"].toObject()["has_compared_code"].toBool(), true);
        auto *tabs = window.findChild<QTabBar *>("workspaceProjectTabs");
        QCOMPARE(tabs->tabText(DiffWorkspace::ObjectsTab), QString("Objects (5)"));
        QCOMPARE(tabs->tabText(DiffWorkspace::MissingTab), QString("Not in any object (3)"));
        QCOMPARE(tabs->tabText(DiffWorkspace::NoPairTab), QString("No pair (3)"));
        QCOMPARE(tabs->tabText(DiffWorkspace::AllSymbolsTab), QString("All symbols (14)"));
        for (const auto [tab, count] : {std::pair{0, 5}, std::pair{1, 3}, std::pair{2, 3}})
            QCOMPARE(window.findChild<QTableView *>(QString("workspaceProjectTable%1").arg(tab))->model()->rowCount(),
                     count);
        QCOMPARE(tabs->tabText(DiffWorkspace::CoverageTab), QString("Coverage (17)"));
        QCOMPARE(window.findChild<QTableView *>("imageDiffSymbols")->model()->rowCount(), 14);
        QCOMPARE(window.findChild<QTableView *>("imageDiffRanges")->model()->rowCount(), 17);
        auto *tree = static_cast<ObjectTreeModel *>(
            static_cast<ObjectTreeFilter *>(window.findChild<QTreeView *>("workspaceTree")->model())->sourceModel());
        QCOMPARE(tree->find("first.obj").siblingAtColumn(1).data().toString(), QString("99.83%"));
        QCOMPARE(tree->index(0, 1).data().toString(), QString("74.92%"));
        const auto facts = frame->symbols[frame->object_rows.value({"first.obj", {}}).front()].toObject();
        window.open_row(context->project_scores()->row(frame, facts));
        window.set_size(DiffWorkspace::Object);
        auto *rows = window.findChild<QTreeView *>("workspaceObjectRows");
        QCOMPARE(rows->model()->index(0, 0).data().toString(), QString("Code, 3 functions"));
        QCOMPARE(rows->model()->rowCount(rows->model()->index(0, 0)), 3);
        QCOMPARE(rows->model()->index(1, 0).data().toString(), QString("Data, 1 symbol"));
        QCOMPARE(window.findChild<QLabel *>("workspaceObjectScore")->text(), QString("Code fuzzy 99.83%"));
        QProcess cli;
        cli.start(QDir(QCoreApplication::applicationDirPath()).filePath("diffzilla.exe"),
                  {"diff", ws::path(data.root), "--image", ws::path(data.image_path), "--mode", "image",
                   "--rebuilt-root", ws::path(data.objects), "--format", "json"});
        QVERIFY(cli.waitForFinished(15000));
        QCOMPARE(cli.exitCode(), 3);
        const auto report = QJsonDocument::fromJson(cli.readAllStandardOutput()).object();
        QCOMPARE(report["summary"].toObject()["measured"].toObject(), code);
        QCOMPARE(report["summary"].toObject()["measured_data"].toObject(), measured_data);
        QCOMPARE(report["workspace"].toObject(), frame->document["workspace"].toObject());
    }
    void tree_population_work_is_linear()
    {
        auto frame = std::make_shared<ImageDiffFrame>();
        QJsonArray inputs;
        for (int n = 0; n < 30000; ++n)
            inputs.append(QJsonObject{{"path", QString("folder%1/object%2.obj").arg(n / 100).arg(n)}});
        frame->document = QJsonObject{{"inputs", inputs}};
        ObjectTreeModel model;
        model.set_frame(frame);
        QCOMPARE(testing::compare::WorkerProbe::tree_nodes(model), std::size_t{30305});
        for (int n = 30000; n < 60000; ++n)
            inputs.append(QJsonObject{{"path", QString("folder%1/object%2.obj").arg(n / 100).arg(n)}});
        frame->document["inputs"] = inputs;
        model.set_frame(frame);
        QCOMPARE(testing::compare::WorkerProbe::tree_nodes(model), std::size_t{60605});
    }
    void create_module_opens_a_review_without_editing()
    {
        ws::Fixture f(false, true);
        const auto frame = f.window->frame();
        f.window->open_row(f.context->project_scores()->row(
            frame, frame->symbols[frame->object_rows.value({"two/item.obj", {}}).front()].toObject()));
        f.window->set_size(DiffWorkspace::Object);
        const auto generation = f.context->session().info().generation;
        bool reviewed = false;
        QTimer closer;
        closer.setInterval(10);
        connect(&closer, &QTimer::timeout, &closer,
                [&]
                {
                    if (auto *dialog = f.window->findChild<QDialog *>("workspaceCreateModuleReview");
                        dialog && dialog->isVisible())
                    {
                        reviewed = true;
                        dialog->reject();
                    }
                });
        closer.start();
        f.window->findChild<QPushButton *>("workspaceObjectCreateModule")->click();
        QTRY_VERIFY_WITH_TIMEOUT(reviewed, 15000);
        QCOMPARE(f.context->session().info().generation, generation);
    }
    void create_module_lists_the_constants_without_a_name()
    {
        // The last text of your object is used only by a function that the original does not have.
        const std::string long_name = "W?Read_Scenario_And_Everything_That_Belongs_To_It$:HouseClass$n(pn$CCFileClass$$ipnxa)v";
        const auto code = [&](bool unused) {
            testing::LeadCodeFixture f;
            for (const char c : std::string_view("one\0two\0six\0", 12)) f.constant_bytes.push_back(static_cast<std::byte>(c));
            const auto use = [&](std::uint32_t offset) { f.code({0x68}); f.address(testing::LeadCodeFixture::constants + offset); };
            f.name(long_name); use(0); use(4); f.code({0xb0, 0, 0xc3});
            if (unused) { f.name("unused_"); use(8); f.code({0xc3}); }
            return f;
        };
        test::TempDir folder("module-constants");
        const auto write = [&](const char* name, const auto& contents) {
            std::ofstream(folder.path() / name, std::ios::binary).write(reinterpret_cast<const char*>(contents.data()), static_cast<std::streamsize>(contents.size()));
        };
        std::filesystem::create_directory(folder.path() / "objects");
        const auto bytes = code(false).image();
        write("original.exe", bytes);
        write("objects/yours.obj", code(true).object());
        save_project_new(code(false).project(bytes), folder.path() / "project");
        auto context = std::make_shared<ProjectContext>();
        auto &session = context->session();
        session.open(ws::path(folder.path() / "project"), ws::path(folder.path() / "original.exe"));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        DiffWorkspace window(context, {});
        window.show();
        ws::active();
        window.project_page()->open_root(ws::path(folder.path() / "objects"));
        QTRY_VERIFY_WITH_TIMEOUT(window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()), 15000);
        auto *tree = window.findChild<QTreeView *>("workspaceTree");
        auto *filter = static_cast<ObjectTreeFilter *>(tree->model());
        auto *model = static_cast<ObjectTreeModel *>(filter->sourceModel());
        auto *action = window.findChild<QAction *>("workspaceTreeCreateModule");
        // Opens the review, sets the ticks of the ranges, and confirms.
        QStringList seen, buttons;
        bool readable = false;
        const auto review = [&](bool first, bool second) {
            seen.clear();
            buttons.clear();
            QTimer confirm;
            confirm.setInterval(10);
            connect(&confirm, &QTimer::timeout, &confirm, [&] {
                auto *dialog = window.findChild<QDialog *>("workspaceCreateModuleReview");
                if (!dialog || !dialog->isVisible()) return;
                confirm.stop();
                auto *table = dialog->findChild<QTreeWidget *>("workspaceCreateModuleRows");
                auto *button = dialog->findChild<QPushButton *>("workspaceCreateModuleConfirm");
                QList<QTreeWidgetItem *> ranges;
                for (QTreeWidgetItemIterator at(table); *at; ++at)
                    if ((*at)->text(0) == "(no name)") {
                        ranges << *at;
                        seen << (*at)->text(1) + "|" + ((*at)->checkState(0) == Qt::Checked ? "ticked" : "unticked") + "|" + (*at)->text(4).section(':', 0, 0);
                    }
                // However long the names are, the window opens with room for the reasons.
                readable = table->columnViewportPosition(4) + dialog->width() / 4 <= table->viewport()->width()
                    && table->topLevelItem(0)->child(0)->toolTip(1).contains(QString::fromStdString(long_name));
                buttons << button->text();
                if (ranges.size() == 2) {
                    ranges[0]->setCheckState(0, first ? Qt::Checked : Qt::Unchecked);
                    ranges[1]->setCheckState(0, second ? Qt::Checked : Qt::Unchecked);
                }
                buttons << button->text();
                button->click();
            });
            confirm.start();
            // A review waits for the active window, and the dialog before it was that.
            window.activateWindow();
            QTRY_VERIFY_WITH_TIMEOUT(window.isActiveWindow(), 15000);
            action->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(!buttons.isEmpty() && !session.busy(), 15000);
        };
        const QStringList ranges{"CONST+0 to CONST+8|ticked|", "CONST+8 to CONST+c|unticked|Only the bytes are the same"};
        tree->setCurrentIndex(filter->mapFromSource(model->find("yours.obj")));
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        review(false, false);
        QCOMPARE(seen, ranges);
        QVERIFY2(readable, "the reasons are outside the window");
        QCOMPARE(buttons, QStringList({"Create module with 1 symbol and 1 range of constants", "Create module with 1 symbol"}));
        QTRY_COMPARE_WITH_TIMEOUT(session.info().contribution_count, std::size_t(1), 15000);

        // The module exists now, and the same action offers what it lacks.
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*window.project_page()), 15000);
        QTRY_COMPARE_WITH_TIMEOUT(action->text(), QString("Add 2 ranges of constants to module yours…"), 15000);
        review(true, true);
        QCOMPARE(seen, ranges);
        QCOMPARE(buttons, QStringList({"Add 1 range of constants to module yours", "Add 2 ranges of constants to module yours"}));
        QTRY_COMPARE_WITH_TIMEOUT(session.info().contribution_count, std::size_t(3), 15000);
        session.undo();
        QTRY_COMPARE_WITH_TIMEOUT(session.info().contribution_count, std::size_t(1), 15000);
    }
    void tree_create_module_has_a_positive_audit_receipt()
    {
        workspace_figures_testing::Fixture data;
        const auto image_file=data.temp.path()/"audit-original.exe";testing::PdbDiffFixture::write(image_file,data.original.bytes);
        auto context=std::make_shared<ProjectContext>();context->session().open(ws::path(data.root),ws::path(image_file));
        ws::wait([&]{return context->session().info().loaded&&!context->session().busy();},"Create module mapping did not open");
        DiffWorkspace window(context,{});window.setAttribute(Qt::WA_DeleteOnClose,false);window.show();ws::active();
        ws::wait([&]{return window.frame() && testing::compare::WorkerProbe::idle(*window.project_page());},"Create module comparison did not settle");
        auto* tree=window.findChild<QTreeView*>("workspaceTree");auto* filter=static_cast<ObjectTreeFilter*>(tree->model());
        auto* model=static_cast<ObjectTreeModel*>(filter->sourceModel());tree->setCurrentIndex(filter->mapFromSource(model->find("third.obj")));
        auto* action=window.findChild<QAction*>("workspaceTreeCreateModule");QTRY_COMPARE_WITH_TIMEOUT(action->isEnabled(),true,15000);
        QCOMPARE(action->text(),QString("Create module\u2026"));
        const auto generation=context->session().info().generation;
        bool preview=false,confirm=false;QString object,symbol;
        testing::reachability::WorkspaceActionAudit audit;
        audit.observe_dialog([&](QDialog& dialog){if(dialog.objectName()!="workspaceCreateModuleReview")return;
            auto* rows=dialog.findChild<QTreeWidget*>("workspaceCreateModuleRows");
            if(rows && rows->topLevelItemCount()==1){object=rows->topLevelItem(0)->text(1);if(rows->topLevelItem(0)->childCount())symbol=rows->topLevelItem(0)->child(0)->text(0);}
            if(auto* button=dialog.findChild<QPushButton*>("workspaceCreateModuleConfirm")) {
                preview = button->text() == "Create module with 1 symbol";
                confirm = button->isEnabled();
            }
        });
        audit.action(*action,"workspace-added");QCOMPARE(audit.errors(),QStringList{});
        QCOMPARE(audit.receipts(),QString("workspace-added/action/workspaceTreeCreateModule\teffect\treview opened: workspaceCreateModuleReview\n"));
        QCOMPARE(object,QString("third.obj"));QCOMPARE(symbol,QString("D"));QCOMPARE(preview,true);QCOMPARE(confirm,true);
        QCOMPARE(context->session().info().generation,generation);

        audit.allow_dialogs(true);
        scope_reads = 0;
        detail::set_output_read_observer(observe_scope_read);
        const auto reads = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        QTimer apply;
        apply.setInterval(10);
        connect(&apply, &QTimer::timeout, &window, [&] {
            auto *review = window.findChild<QDialog *>("workspaceCreateModuleReview");
            if (!review || !review->isVisible()) return;
            auto *button = review->findChild<QPushButton *>("workspaceCreateModuleConfirm");
            apply.stop();
            if (button && button->isEnabled()) button->click();
            else review->reject();
        });
        window.activateWindow();
        QTRY_VERIFY(window.isActiveWindow());
        apply.start();
        action->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(context->session().info().generation, generation + 1, 15000);
        QTRY_COMPARE_WITH_TIMEOUT(window.frame()->capture.generation, generation + 1, 15000);
        QCOMPARE(context->session().info().undo_label, QString("Create module"));
        QVERIFY(!model->find("third.obj").data(ObjectTreeModel::ModuleRole).toString().isEmpty());
        QVERIFY(!window.frame()->document["summary"].toObject().isEmpty());
        QCOMPARE(scope_reads.load(), 0u);
    }
    void module_review_waits_for_another_modal()
    {
        TablesWorkspace f({.spare = true});
        f.select();
        f.window->activateWindow();
        QTRY_VERIFY(f.window->isActiveWindow());
        auto* action=f.window->findChild<QAction*>("workspaceTreeCreateModule");
        QTRY_VERIFY(action && action->isEnabled());
        auto *status = f.window->statusBar();
        const auto idle_status_height = status->height();
        const auto generation=f.context->session().info().generation;
        scope_reads=0;
        detail::set_output_read_observer(observe_scope_read);
        const auto observer=qScopeGuard([]{detail::set_output_read_observer(nullptr);});
        bool opened_early=false;
        QTimer watchdog;
        connect(&watchdog,&QTimer::timeout,f.window.get(),[&] {
            if (auto* review=f.window->findChild<QDialog*>("workspaceCreateModuleReview");review && review->isVisible()) {
                opened_early=true;
                review->reject();
            }
        });
        watchdog.start(5);
        QDialog blocker(f.window.get());
        blocker.setWindowModality(Qt::ApplicationModal);
        action->trigger();
        blocker.show();
        QTRY_COMPARE(QApplication::activeModalWidget(),static_cast<QWidget*>(&blocker));
        auto* ready=f.window->findChild<QPushButton*>("workspaceOpenModuleReview");
        QTRY_VERIFY(opened_early || (ready && ready->isVisible()));
        QVERIFY(!opened_early);
        QCOMPARE(ready->parentWidget(), static_cast<QWidget*>(status));
        QCOMPARE(QApplication::activeModalWidget(),static_cast<QWidget*>(&blocker));
        blocker.reject();
        f.window->activateWindow();
        QTRY_VERIFY(f.window->isActiveWindow());
        auto* proxy=static_cast<ObjectTreeFilter*>(f.tree().model());
        auto* model=static_cast<ObjectTreeModel*>(proxy->sourceModel());
        f.tree().setCurrentIndex(proxy->mapFromSource(model->find("spare.obj")));
        QTRY_VERIFY(ready->isVisible());
        QVERIFY(!opened_early);
        watchdog.stop();
        QVERIFY(f.review([&] { QTest::mouseClick(ready, Qt::LeftButton); }, [&](QDialog& review) {
            const bool intended = review_row(review, "_tableA") && review_row(review, "_tableB");
            review.reject();
            QVERIFY(intended);
        }));
        QVERIFY(ready->isHidden());
        QTRY_COMPARE(status->height(), idle_status_height);
        QCOMPARE(f.context->session().info().generation,generation);
        QCOMPARE(scope_reads.load(),0u);
    }
    void module_review_preparation_does_not_start_planning_while_inactive()
    {
        using Probe = testing::compare::WorkerProbe;
        TablesWorkspace f({.owned = false, .spare = true});
        f.select();
        f.window->activateWindow();
        QTRY_VERIFY(f.window->isActiveWindow());
        auto basis = std::make_shared<ImageDiffFrame>(*f.window->frame());
        QVERIFY(basis->inputs.create_module_capture());
        basis->inputs = basis->inputs.without_create_module_capture();
        QVERIFY(basis->inputs.fully_resident());
        Probe::publish_summary(*f.window->project_page(), basis);
        QTRY_COMPARE(f.window->frame(), basis);
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        auto *ready = f.window->findChild<QPushButton *>("workspaceOpenModuleReview");
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        QVERIFY(action && ready && notice);
        const auto focus = qScopeGuard([] { ws::active(); });
        const auto generation = f.context->session().info().generation;
        const auto score_jobs = Probe::selection_jobs(*f.context->project_scores());
        struct Preparing : QObject {
            bool shown = false;
            bool eventFilter(QObject *object, QEvent *event) override {
                if (event->type() == QEvent::Show && static_cast<QLabel *>(object)->text().startsWith("Preparing the review"))
                    shown = true;
                return false;
            }
        } preparing;
        notice->installEventFilter(&preparing);
        scope_reads = 0;
        detail::set_output_read_observer(observe_scope_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });

        QTRY_VERIFY(action->isEnabled());
        action->trigger();
        auto *proxy = static_cast<ObjectTreeFilter *>(f.tree().model());
        auto *model = static_cast<ObjectTreeModel *>(proxy->sourceModel());
        f.tree().setCurrentIndex(proxy->mapFromSource(model->find("spare.obj")));
        QVERIFY(action->isEnabled());
        action->trigger();
        ws::active(Qt::ApplicationInactive);
        QCOMPARE(Probe::selection_jobs(*f.context->project_scores()), score_jobs + 2);
        QTRY_VERIFY(ready->isVisible() && Probe::selection_jobs_idle(*f.context->project_scores()));
        QVERIFY(ready->toolTip().contains("spare.obj"));
        QVERIFY(!preparing.shown);
        QVERIFY(!f.window->findChild<QDialog *>("workspaceCreateModuleReview"));
        QCOMPARE(scope_reads.load(), 0u);
        f.select();
        ws::active();
        QVERIFY(f.review([&] { QTest::mouseClick(ready, Qt::LeftButton); }, [&](QDialog &review) {
            const auto labels = review.findChildren<QLabel *>();
            const bool spare = std::ranges::any_of(labels, [](const auto *label) { return label->text().contains("\"spare\""); });
            review.reject();
            QVERIFY(spare);
        }));
        QVERIFY(preparing.shown);
        QVERIFY(ready->isHidden());
        QCOMPARE(scope_reads.load(), 0u);
        QCOMPARE(f.context->session().info().generation, generation);
    }
    void deferred_module_review_rechecks_comparison_mapping_and_input_and_clears_on_close()
    {
        TablesWorkspace f({});
        f.select();
        f.window->activateWindow();
        QTRY_VERIFY(f.window->isActiveWindow());
        auto* action=f.window->findChild<QAction*>("workspaceTreeCreateModule");
        QTRY_VERIFY(action && action->isEnabled());
        auto* ready=f.window->findChild<QPushButton*>("workspaceOpenModuleReview");
        QVERIFY(ready);
        const auto generation=f.context->session().info().generation;
        const auto reactivate=qScopeGuard([] { ws::active(); });
        const auto defer=[&] {
            if (!QTest::qWaitFor([&] { return action->isEnabled(); }, 15000))
                return false;
            action->trigger();
            ws::active(Qt::ApplicationInactive);
            return QTest::qWaitFor([&]{return ready->isVisible();},15000);
        };
        QVERIFY(defer());
        QVERIFY(!f.window->findChild<QDialog*>("workspaceCreateModuleReview"));
        ws::previously_written(f.objects / "tables.obj");
        ws::active();
        ready->click();
        const auto* message=f.window->findChild<QLabel*>("workspaceRowNotice");
        QTRY_VERIFY(message && message->isVisible() && message->text().contains("changed"));
        QVERIFY(!f.window->findChild<QDialog*>("workspaceCreateModuleReview"));
        QVERIFY(ready->isHidden());
        QCOMPARE(f.context->session().info().generation,generation);
        f.refresh();
        QVERIFY(defer());
        auto* criteria = f.window->findChild<QCheckBox *>("imageDiffStorage");
        QVERIFY(criteria);
        const bool storage = criteria->isChecked();
        criteria->setChecked(!storage);
        criteria->setChecked(storage);
        ws::active();
        ready->click();
        QTRY_VERIFY(message->isVisible() && message->text().startsWith("The comparison changed"));
        QVERIFY(ready->isHidden());
        QVERIFY(!f.window->findChild<QDialog*>("workspaceCreateModuleReview"));
        QCOMPARE(f.context->session().info().generation,generation);

        f.refresh();
        QVERIFY(defer());
        auto &session = f.context->session();
        session.rename_module("tables", "Renamed tables");
        QTRY_VERIFY(!session.busy());
        QCOMPARE(session.info().generation,generation+1);
        ws::active();
        ready->click();
        QTRY_VERIFY(message->isVisible() && message->text().startsWith("The mapping changed"));
        QVERIFY(ready->isHidden());
        QVERIFY(!f.window->findChild<QDialog*>("workspaceCreateModuleReview"));

        f.refresh();
        QVERIFY(defer());
        f.window->setAttribute(Qt::WA_DeleteOnClose,false);
        f.window->close();
        f.window->show();
        ws::active();
        f.ready();
        QVERIFY(!f.window->findChild<QDialog*>("workspaceCreateModuleReview"));
        QVERIFY(ready->isHidden());
        QCOMPARE(session.info().generation,generation+1);
        QVERIFY(f.references().empty());
    }
    void module_review_refuses_uncompared_inputs_and_reported_disk_change()
    {
        using Probe = testing::compare::WorkerProbe;
        TablesWorkspace f({.owned = false});
        f.select();
        f.window->activateWindow();
        QTRY_VERIFY(f.window->isActiveWindow());
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        auto *path = f.window->findChild<QLineEdit *>("imageDiffPath");
        QVERIFY(action && notice && path && action->isEnabled());
        const auto generation = f.context->session().info().generation;
        const auto basis = f.window->frame();
        const auto old_path = path->text();
        const auto other = f.temp.path() / "other";
        std::filesystem::create_directory(other);
        path->setText(ws::path(other));
        QCOMPARE(f.window->frame(), basis);
        action->trigger();
        QVERIFY2(notice->isVisible() && notice->text().contains("Inputs or Options"), qPrintable(notice->text()));
        QVERIFY(!f.window->findChild<QDialog *>("workspaceCreateModuleReview"));

        path->setText(old_path);
        f.refresh();
        f.select();
        QTRY_VERIFY(action->isEnabled());
        const auto stamp = std::filesystem::last_write_time(f.objects / "tables.obj");
        Probe::mark_outputs_changed(*f.window->project_page(), {"tables.obj"});
        QCOMPARE(std::filesystem::last_write_time(f.objects / "tables.obj") == stamp, true);
        action->trigger();
        QVERIFY2(notice->isVisible() && notice->text().startsWith("tables.obj changed"), qPrintable(notice->text()));
        QVERIFY(!f.window->findChild<QDialog *>("workspaceCreateModuleReview"));
        QCOMPARE(f.context->session().info().generation, generation);
    }
    void superseded_or_invalidated_open_review_cannot_apply()
    {
        using Probe = testing::compare::WorkerProbe;
        for (const bool supersede : {true, false}) {
            TablesWorkspace f({.spare = true});
            f.select();
            f.window->activateWindow();
            QTRY_VERIFY(f.window->isActiveWindow());
            auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
            auto *ready = f.window->findChild<QPushButton *>("workspaceOpenModuleReview");
            auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
            auto &session = f.context->session();
            const auto generation = session.info().generation;
            const auto undo = session.info().undo_label;
            QTRY_VERIFY(action && ready && notice && action->isEnabled());
            QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
                if (supersede) {
                    auto *proxy = static_cast<ObjectTreeFilter *>(f.tree().model());
                    auto *model = static_cast<ObjectTreeModel *>(proxy->sourceModel());
                    f.tree().setCurrentIndex(proxy->mapFromSource(model->find("spare.obj")));
                    action->trigger();
                } else {
                    // A watcher notice is evidence even when the file's size and write time still match.
                    Probe::mark_outputs_changed(*f.window->project_page(), {"tables.obj"});
                }
                auto *apply = dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm");
                if (apply && apply->isEnabled()) QTest::mouseClick(apply, Qt::LeftButton);
                else { dialog.reject(); QFAIL("The old review did not reach its acceptance fence"); }
            }));
            if (supersede)
                QVERIFY(ready->isVisible() && ready->toolTip().contains("spare.obj"));
            else
                QVERIFY(notice->isVisible() && notice->text().startsWith("tables.obj changed"));
            f.ready();
            QCOMPARE(session.info().generation, generation);
            QCOMPARE(session.info().undo_label, undo);
            QVERIFY(f.references().empty());
        }
    }
    void module_review_worker_launch_waits_for_explicit_resume_data()
    {
        QTest::addColumn<bool>("preparing_inputs");
        QTest::addColumn<int>("block");
        QTest::newRow("plan-modal") << false << 0;
        QTest::newRow("prepare-modal") << true << 0;
        QTest::newRow("plan-inactive") << false << 1;
        QTest::newRow("prepare-inactive") << true << 1;
        QTest::newRow("plan-other-window") << false << 2;
        QTest::newRow("prepare-other-window") << true << 2;
    }
    void module_review_worker_launch_waits_for_explicit_resume()
    {
        using Probe = testing::compare::WorkerProbe;
        QFETCH(bool, preparing_inputs);
        QFETCH(int, block);
        TablesWorkspace f({.owned = false});
        if (preparing_inputs) {
            auto basis = std::make_shared<ImageDiffFrame>(*f.window->frame());
            QVERIFY(basis->inputs.create_module_capture());
            basis->inputs = basis->inputs.without_create_module_capture();
            Probe::publish_summary(*f.window->project_page(), basis);
            QTRY_COMPARE(f.window->frame(), basis);
        }
        f.select();
        f.window->activateWindow();
        QTRY_VERIFY(f.window->isActiveWindow());
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        auto *ready = f.window->findChild<QPushButton *>("workspaceOpenModuleReview");
        QTRY_VERIFY(action && ready && action->isEnabled());
        struct Work {
            QSemaphore arrived, release;
            std::atomic_bool first{true};
            std::atomic_uint admitted{0};
        };
        auto work = std::make_shared<Work>();
        Probe::observe_module_review_work(*f.window, [work, preparing_inputs](bool preparing, bool entered) {
            if (preparing != preparing_inputs) return;
            if (entered) ++work->admitted;
            else if (work->first.exchange(false)) {
                work->arrived.release();
                work->release.acquire();
            }
        });
        // Release the worker before destroying the workspace, including on a failed assertion.
        auto unblock = qScopeGuard([&] { work->release.release(); });
        QDialog modal(f.window.get());
        QWidget other;
        const auto refocus = [&] {
            modal.hide();
            other.hide();
            f.window->activateWindow();
            ws::active();
        };
        const auto restore = qScopeGuard(refocus);
        scope_reads = 0;
        detail::set_output_read_observer(observe_scope_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        const auto generation = f.context->session().info().generation;
        action->trigger();
        QTRY_COMPARE(work->arrived.available(), 1);
        if (block == 0) {
            modal.setWindowModality(Qt::ApplicationModal);
            modal.show();
            QTRY_COMPARE(QApplication::activeModalWidget(), static_cast<QWidget *>(&modal));
            QVERIFY(f.context->project_scores()->focused());
        } else if (block == 1) {
            ws::active(Qt::ApplicationInactive);
            QVERIFY(!f.context->project_scores()->focused());
        } else {
            other.show();
            other.activateWindow();
            QTRY_VERIFY(other.isActiveWindow());
            QVERIFY(f.context->project_scores()->focused());
        }
        work->release.release();
        unblock.dismiss();
        QTRY_VERIFY(ready->isVisible());
        QCOMPARE(work->admitted.load(), 0u);
        QVERIFY(!f.window->findChild<QDialog *>("workspaceCreateModuleReview"));
        refocus();
        QTRY_VERIFY(f.window->isActiveWindow());
        QVERIFY(ready->isVisible());
        QCOMPARE(work->admitted.load(), 0u);
        QVERIFY(f.review([&] { ready->setFocus(); QTest::keyClick(ready, Qt::Key_Space); }, [](QDialog &dialog) {
            dialog.reject();
        }));
        QCOMPARE(work->admitted.load(), 1u);
        QCOMPARE(scope_reads.load(), 0u);
        QCOMPARE(f.context->session().info().generation, generation);
    }
    void module_rename_closes_an_open_add_to_module_review()
    {
        workspace_figures_testing::Fixture data;
        data.write("first.obj", {{"A", 0x1000, false, false}, {"B", 0x1010, false, false},
                                {"S", 0x1040, true, false}, {"D", 0x1030, false, false}}, "Q", 0x3000, false);
        data.write("third.obj", {{"Helper", 0x1080, false, false}}, "ExtraData", 0x3040, false);
        const auto image = data.temp.path() / "original.exe";
        testing::PdbDiffFixture::write(image, data.original.bytes);
        auto context = std::make_shared<ProjectContext>();
        auto &session = context->session();
        session.open(ws::path(data.root), ws::path(image));
        QTRY_VERIFY(session.info().loaded && !session.busy());
        DiffWorkspace window(context, {});
        window.show();
        ws::active();
        QTRY_VERIFY_WITH_TIMEOUT(window.frame() && testing::compare::WorkerProbe::idle(*window.project_page()), 15000);
        auto *tree = window.findChild<QTreeView *>("workspaceTree");
        auto *filter = static_cast<ObjectTreeFilter *>(tree->model());
        auto *model = static_cast<ObjectTreeModel *>(filter->sourceModel());
        tree->setCurrentIndex(filter->mapFromSource(model->find("first.obj")));
        auto *add = window.findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(add && add->isEnabled(), 15000);
        const auto generation = session.info().generation;
        QPointer<QDialog> review;
        bool renamed = false, closed_by_product = false;
        QTimer watch;
        watch.setInterval(10);
        connect(&watch, &QTimer::timeout, &window, [&] {
            if (!renamed) {
                review = window.findChild<QDialog *>("workspaceCreateModuleReview");
                if (review && review->isVisible()) {
                    const auto evidence = qEnvironmentVariable("DIFFZILLA_BATCH26B_EVIDENCE");
                    if (!evidence.isEmpty()) {
                        watch.stop();
                        const auto previous = ui::theme().id;
                        for (const auto &[theme, file] : {std::pair{"white", "module-review-light.png"},
                                                          {"dark-grey", "module-review-dark.png"}}) {
                            apply_theme(theme);
                            QApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
                            review->grab().save(QDir(evidence).filePath(file));
                        }
                        apply_theme(QString::fromUtf8(previous));
                        watch.start();
                    }
                    renamed = true;
                    session.rename_module("first", "Renamed module");
                }
            } else if (session.info().generation > generation) {
                closed_by_product = !review || !review->isVisible();
                watch.stop();
                if (!closed_by_product) review->reject();
            }
        });
        watch.start();
        add->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(renamed && !watch.isActive(), 15000);
        QVERIFY(closed_by_product);
        const auto *notice = window.findChild<QLabel*>("workspaceRowNotice");
        QVERIFY(notice && notice->isVisible() && notice->text().contains("module changed"));
        QCOMPARE(session.info().undo_label, QString("Rename module Renamed module"));
        QTRY_VERIFY_WITH_TIMEOUT(window.frame()->capture.generation == session.info().generation, 15000);
        QTRY_COMPARE_WITH_TIMEOUT(add->text(), QString("Add 1 symbol to module Renamed module…"), 15000);

        const auto next = session.info().generation;
        bool edited_elsewhere = false;
        QTimer other_edit;
        other_edit.setInterval(10);
        connect(&other_edit, &QTimer::timeout, &window, [&] {
            auto* dialog = window.findChild<QDialog*>("workspaceCreateModuleReview");
            if (!edited_elsewhere && dialog && dialog->isVisible()) {
                edited_elsewhere = true;
                session.rename_module("second", "Other module");
            } else if (edited_elsewhere && session.info().generation > next) {
                other_edit.stop();
                if (dialog && dialog->isVisible()) dialog->reject();
            }
        });
        window.activateWindow();
        QTRY_VERIFY(window.isActiveWindow());
        other_edit.start();
        add->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(edited_elsewhere && !other_edit.isActive(), 15000);
        QVERIFY(notice->isVisible());
        QCOMPARE(notice->text(), QString("The mapping changed while the review was open. Open the object to review again."));
        QCOMPARE(session.info().undo_label, QString("Rename module Other module"));
        auto* row_notice = window.findChild<QLabel*>("workspaceRowNotice");
        row_notice->setText("The report could not be written. Choose another file and try again.");
        QTRY_VERIFY_WITH_TIMEOUT(window.frame()->capture.generation == session.info().generation &&
            !window.project_page()->comparison_queued_or_running(), 15000);
        QCOMPARE(row_notice->text(), QString("The report could not be written. Choose another file and try again."));
        emit tree->activated(filter->mapFromSource(model->find("first.obj")));
        auto* retry = window.findChild<QWidget*>("workspaceReviewNotice");
        QVERIFY(retry);
        auto* button = retry->findChild<QPushButton*>();
        QTRY_VERIFY_WITH_TIMEOUT(button && button->isVisible() && button->isEnabled(), 15000);
        bool reopened = false;
        QTimer reopened_watch;
        connect(&reopened_watch, &QTimer::timeout, &window, [&] {
            auto* dialog = window.findChild<QDialog*>("workspaceCreateModuleReview");
            if (dialog && dialog->isVisible()) {
                reopened = true;
                reopened_watch.stop();
                dialog->reject();
            }
        });
        window.activateWindow();
        QTRY_VERIFY(window.isActiveWindow());
        reopened_watch.start(10);
        button->click();
        QTRY_VERIFY_WITH_TIMEOUT(reopened, 15000);
    }
    void add_to_module_review_shows_pointers_left_as_numbers()
    {
        TablesWorkspace f({.owned = false, .agree = false});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        QCOMPARE(action->text(), QString("Create module…"));
        const auto generation = f.context->session().info().generation;
        QStringList ticked, unticked;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            auto *b = review_row(dialog, "_tableB");
            QVERIFY(b);
            ticked << b->text(4) << review_text(dialog, "workspaceCreateModuleNumbers")
                   << review_text(dialog, "workspaceCreateModuleCounts") << confirm_text(dialog);
            b->setCheckState(0, Qt::Unchecked);
            unticked << review_text(dialog, "workspaceCreateModuleNumbers")
                     << review_text(dialog, "workspaceCreateModuleCounts") << confirm_text(dialog);
            dialog.reject();
        }));
        QCOMPARE(ticked, (QStringList{
            "1 pointer in _tableB is left as a number. You can store it later with Make relocation in the mapper's Possible pointers panel.",
            "1 pointer in _tableB is left as a number. Export module writes the original's bytes there.",
            "2 symbols ticked. 1 pointer is left as a number.", "Create module with 2 symbols"}));
        QCOMPARE(unticked, (QStringList{{}, "1 symbol ticked.", "Create module with 1 symbol"}));
        QCOMPARE(f.context->session().info().generation, generation);
    }
    void add_to_module_review_lists_relocations_your_object_proves()
    {
        TablesWorkspace f({});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_COMPARE_WITH_TIMEOUT(action->text(), QString("Add 4 relocations to module tables…"), 15000);
        QVERIFY(action->isEnabled());
        const auto generation = f.context->session().info().generation;
        QStringList shown;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            for (const auto *name : {"_tableA", "_tableB"}) {
                auto *row = review_row(dialog, name);
                QVERIFY(row);
                QVERIFY(row->flags() & Qt::ItemIsEnabled);
                QVERIFY(row->flags() & Qt::ItemIsUserCheckable);
                QVERIFY(!(row->flags() & Qt::ItemIsSelectable));
                QCOMPARE(row->checkState(0), Qt::Checked);
                QCOMPARE(row->childCount(), 2);
                for (int n = 0; n < row->childCount(); ++n) {
                    const auto *child = row->child(n);
                    QVERIFY(child->flags() & Qt::ItemIsUserCheckable);
                    QCOMPARE(child->checkState(0), Qt::Checked);
                    shown << QStringList{child->text(0), child->text(1), child->text(2), child->text(3), child->text(4)}.join('|');
                }
            }
            shown << dialog.windowTitle() << review_text(dialog, "workspaceCreateModuleNumbers")
                  << review_text(dialog, "workspaceCreateModuleCounts") << confirm_text(dialog);
            dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm")->click();
        }));
        QCOMPARE(shown, (QStringList{"_tableA +0|_f|Number|Relocation to _f|", "_tableA +4|_g|Number|Relocation to _g|",
                                     "_tableB +0|_f|Number|Relocation to _f|", "_tableB +4|_g|Number|Relocation to _g|",
                                     "Add to module", {}, "4 relocations ticked.", "Add 4 relocations to module tables"}));
        QTRY_COMPARE_WITH_TIMEOUT(f.context->session().info().generation, generation + 1, 15000);
        f.ready();
        QCOMPARE(f.context->session().info().undo_label, QString("Add 4 relocations to module tables"));
        QCOMPARE(f.references(), (std::vector<std::uint32_t>{0x3080, 0x3084, 0x3090, 0x3094}));
        f.context->session().undo();
        f.ready();
        QVERIFY(f.references().empty());
        f.context->session().redo();
        f.ready();
        QCOMPARE(f.references().size(), 4u);
    }
    void add_to_module_review_counts_follow_ticks()
    {
        // _tableA+4 has a relocation to _h-10 made by hand, so _tableA has one relocation row to tick and one muted
        // row. The rows are ticked with mouse clicks on their boxes.
        TablesWorkspace f({.adjust = [](Project &p) {
            p.references.push_back({"other", "ta-bytes", Rva{0x3084}, RelocationKind::Dir32, "h", -0x10, Rva{0x1010},
                                    ReferenceState::Accepted});
        }});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_COMPARE_WITH_TIMEOUT(action->text(), QString("Add 3 relocations to module tables…"), 15000);
        QStringList counts;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            auto *rows = dialog.findChild<QTreeWidget *>("workspaceCreateModuleRows");
            auto *a = review_row(dialog, "_tableA");
            auto *b = review_row(dialog, "_tableB");
            QVERIFY(rows && a && b);
            rows->expandItem(a);
            rows->expandItem(b);
            // The muted row has no box, and the symbol row's box shows the one row that can be ticked.
            auto *muted = a->child(1);
            QVERIFY(!(muted->flags() & Qt::ItemIsEnabled));
            QVERIFY(!muted->data(0, Qt::CheckStateRole).isValid());
            QCOMPARE(a->data(0, Qt::CheckStateRole).toInt(), int(Qt::Checked));
            counts << review_text(dialog, "workspaceCreateModuleCounts");
            click_box(*rows, a);
            QCOMPARE(a->checkState(0), Qt::Unchecked);
            QCOMPARE(a->child(0)->checkState(0), Qt::Unchecked);
            QVERIFY(!muted->data(0, Qt::CheckStateRole).isValid());
            counts << review_text(dialog, "workspaceCreateModuleCounts") << confirm_text(dialog);
            click_box(*rows, a);
            QCOMPARE(a->checkState(0), Qt::Checked);
            QCOMPARE(a->child(0)->checkState(0), Qt::Checked);
            QVERIFY(!muted->data(0, Qt::CheckStateRole).isValid());
            counts << review_text(dialog, "workspaceCreateModuleCounts");
            // A mixed row: one of _tableB's relocations unticked, then a click on _tableB ticks both.
            click_box(*rows, b->child(1));
            QCOMPARE(b->checkState(0), Qt::PartiallyChecked);
            counts << review_text(dialog, "workspaceCreateModuleCounts");
            click_box(*rows, a);
            click_box(*rows, b);
            QCOMPARE(b->checkState(0), Qt::Checked);
            QCOMPARE(b->child(0)->checkState(0), Qt::Checked);
            QCOMPARE(b->child(1)->checkState(0), Qt::Checked);
            counts << review_text(dialog, "workspaceCreateModuleCounts") << confirm_text(dialog);
            dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm")->click();
        }));
        QCOMPARE(counts, (QStringList{"3 relocations ticked.", "2 relocations ticked.", "Add 2 relocations to module tables",
                                      "3 relocations ticked.", "2 relocations ticked.", "2 relocations ticked.",
                                      "Add 2 relocations to module tables"}));
        QTRY_COMPARE_WITH_TIMEOUT(f.context->session().info().undo_label, QString("Add 2 relocations to module tables"), 15000);
        f.ready();
        QCOMPARE(f.references(), (std::vector<std::uint32_t>{0x3084, 0x3090, 0x3094}));
    }
    // Two objects define _tableA, and a build deletes one of them. The last comparison said that nothing shows whose the
    // variable is, and that is still so while the object is missing.
    void create_module_leaves_what_a_missing_object_can_own_to_you()
    {
        TablesWorkspace f({.owned = false});
        const auto peer = f.objects / "peer.obj";
        const auto input = [&](const QString &path) {
            for (const auto &value : f.window->frame()->document["inputs"].toArray())
                if (value.toObject()["path"] == path)
                    return value.toObject();
            return QJsonObject{};
        };
        auto *refresh = f.window->project_page()->findChild<QAction *>("imageDiffRefreshAction");
        std::filesystem::copy_file(f.objects / "tables.obj", peer);
        refresh->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!input("peer.obj").isEmpty(), 15000);
        f.ready();
        std::filesystem::remove(peer);
        QTRY_VERIFY_WITH_TIMEOUT(input("peer.obj")["missing"].toBool(), 15000);
        f.ready();
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        const auto generation = f.context->session().info().generation;
        QStringList reasons;
        bool ticked = false, can_create = false;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            for (const auto *name : {"_tableA", "_tableB"})
                if (const auto *row = review_row(dialog, name)) {
                    ticked |= row->checkState(0) != Qt::Unchecked;
                    reasons << row->text(4);
                }
            can_create = dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm")->isEnabled();
            dialog.reject();
        }));
        QVERIFY(!ticked);
        // A module without rows is still yours to create here.
        QVERIFY(can_create);
        QCOMPARE(reasons.size(), 2);
        for (const auto &reason : reasons)
            QVERIFY2(reason.contains("can belong to peer.obj, which is missing. Build that file and compare again."), qPrintable(reason));
        QCOMPARE(f.context->session().info().generation, generation);
    }
    // An Add to module review of _tableA, _tableB and _count, a static of tables.obj that _tableA+0 points to. The
    // warning and the counts follow the ticks: with _count unticked, that pointer is left as a number.
    void create_module_review_numbers_follow_an_unticked_static()
    {
        TablesWorkspace f({.owned = false,
                           .original = [](create_module_testing::Original &original) {
                               original.data("count", "_count", 0x30a0, 4, SymbolBinding::Local);
                               original.put_word(0x3080, original.base() + 0x30a0);
                           },
                           .object = [] {
                               using namespace create_module_testing;
                               return coff({{".data", body({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
                                             data_flags, {{0, 2, dir32}, {4, 4, dir32}}}},
                                           {{"_tableA", 0, 1, external}, {"_tableB", 8, 1, external},
                                            {"_count", 16, 1, static_symbol}, {"_f", 0, 0, external},
                                            {"_g", 0, 0, external}});
                           }});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        const auto generation = f.context->session().info().generation;
        QStringList shown;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            auto *rows = dialog.findChild<QTreeWidget *>("workspaceCreateModuleRows");
            auto *a = review_row(dialog, "_tableA");
            auto *count = review_row(dialog, "_count");
            QVERIFY(rows && a && count);
            QCOMPARE(a->checkState(0), Qt::Checked);
            QCOMPARE(count->checkState(0), Qt::Checked);
            const auto read = [&] {
                shown << review_text(dialog, "workspaceCreateModuleNumbers") << review_text(dialog, "workspaceCreateModuleCounts");
            };
            read();
            click_box(*rows, count);
            read();
            click_box(*rows, count);
            read();
            click_box(*rows, count);
            click_box(*rows, a);
            read();
            dialog.reject();
        }));
        QCOMPARE(shown, (QStringList{
            {}, "3 symbols ticked.",
            "1 pointer in _tableA is left as a number. Export module writes the original's bytes there.",
            "2 symbols ticked. 1 pointer is left as a number.",
            {}, "3 symbols ticked.",
            {}, "1 symbol ticked."}));
        QCOMPARE(f.context->session().info().generation, generation);
    }
    // _count's own pointer differs from the original only in its addend, which the match leaves out, so _count's match
    // would drop and it starts unticked. _tableA+0 points to _count, so _tableA's pointer is left as a number until
    // _count is ticked too. Ticking _count back takes that pointer out of the warning and the counts.
    void create_module_review_numbers_follow_a_static_ticked_back()
    {
        TablesWorkspace f({.owned = false,
                           .adjust = [](Project &p) {
                               DiffPreferences preferences;
                               preferences.addend = false;
                               p.diff_configuration = with_diff_preferences(p.diff_configuration, preferences);
                           },
                           .original = [](create_module_testing::Original &original) {
                               original.data("count", "_count", 0x30a0, 4, SymbolBinding::Local);
                               original.put_word(0x3080, original.base() + 0x30a0);
                               original.put_word(0x30a0, original.base() + 0x1018);
                               original.symbol("g").size = 16;
                           },
                           .object = [] {
                               using namespace create_module_testing;
                               return coff({{".data", body({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0}),
                                             data_flags, {{0, 2, dir32}, {4, 4, dir32}, {16, 4, dir32}}}},
                                           {{"_tableA", 0, 1, external}, {"_tableB", 8, 1, external},
                                            {"_count", 16, 1, static_symbol}, {"_f", 0, 0, external},
                                            {"_g", 0, 0, external}});
                           }});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        const auto generation = f.context->session().info().generation;
        QStringList shown;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            auto *rows = dialog.findChild<QTreeWidget *>("workspaceCreateModuleRows");
            auto *a = review_row(dialog, "_tableA");
            auto *count = review_row(dialog, "_count");
            QVERIFY(rows && a && count);
            QCOMPARE(count->checkState(0), Qt::Unchecked);
            QVERIFY(a->text(4).contains("Tick _count too to store it."));
            const auto read = [&] {
                shown << review_text(dialog, "workspaceCreateModuleNumbers") << review_text(dialog, "workspaceCreateModuleCounts");
            };
            if (a->checkState(0) != Qt::Checked)
                click_box(*rows, a);
            QCOMPARE(a->checkState(0), Qt::Checked);
            read();
            click_box(*rows, count);
            QCOMPARE(count->checkState(0), Qt::Checked);
            read();
            click_box(*rows, count);
            read();
            dialog.reject();
        }));
        QCOMPARE(shown, (QStringList{
            "1 pointer in _tableA is left as a number. Export module writes the original's bytes there.",
            "2 symbols ticked. 1 pointer is left as a number.",
            "1 pointer in _count is left as a number. Export module writes the original's bytes there.",
            "3 symbols ticked. 1 pointer is left as a number.",
            "1 pointer in _tableA is left as a number. Export module writes the original's bytes there.",
            "2 symbols ticked. 1 pointer is left as a number."}));
        QCOMPARE(f.context->session().info().generation, generation);
    }
    // A build rewrites tables.obj so that _tableA+0 no longer agrees with the original, and Refresh compares it again
    // with the same mapping: the tree action counts the relocations again.
    void tree_add_to_module_count_follows_a_refresh()
    {
        TablesWorkspace f({});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_COMPARE_WITH_TIMEOUT(action->text(), QString("Add 4 relocations to module tables…"), 15000);
        const auto generation = f.context->session().info().generation;
        const auto frame = f.window->frame();
        f.write(4);
        f.refresh();
        QVERIFY(f.window->frame() != frame);
        QCOMPARE(f.context->session().info().generation, generation);
        f.select();
        QTRY_COMPARE_WITH_TIMEOUT(action->text(), QString("Add 3 relocations to module tables…"), 15000);
        QVERIFY(action->isEnabled());
    }
    void tree_add_to_module_counts_proof_rows_and_respects_writing()
    {
        TablesWorkspace f({.spare = true});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_COMPARE_WITH_TIMEOUT(action->text(), QString("Add 4 relocations to module tables…"), 15000);
        QVERIFY(action->isEnabled());
        emit f.tree().activated(f.tree().currentIndex());
        auto *button = f.window->findChild<QPushButton *>("workspaceObjectCreateModule");
        QTRY_COMPARE_WITH_TIMEOUT(button->text(), action->text(), 15000);
        QVERIFY(button->isEnabled());
#ifdef _WIN32
        const auto handle = f.write_elsewhere();
        const auto release = qScopeGuard([&] { CloseHandle(handle); });
        f.window->set_size(DiffWorkspace::Project);
        f.select();
        const auto problem = f.tree().currentIndex().data(ObjectTreeModel::FactsRole).toJsonObject()["writing_problem"].toString();
        QVERIFY(!problem.isEmpty());
        QTRY_COMPARE_WITH_TIMEOUT(action->toolTip(), problem, 15000);
        QVERIFY(!action->isEnabled());
        QCOMPARE(action->text(), QString("Add symbols to module tables…"));
#endif
    }
    void add_to_module_review_reads_no_objects()
    {
        TablesWorkspace f({.owned = false, .agree = false});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        const auto generation = f.context->session().info().generation;
        scope_reads = 0;
        detail::set_output_read_observer(observe_scope_read);
        const auto reads = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm")->click();
        }));
        QTRY_COMPARE_WITH_TIMEOUT(f.context->session().info().generation, generation + 1, 15000);
        QCOMPARE(scope_reads.load(), 0u);
        f.ready();
        QCOMPARE(f.references(), (std::vector<std::uint32_t>{0x3080, 0x3084, 0x3090}));
    }
    void add_to_module_review_closes_on_a_mapping_change()
    {
        TablesWorkspace f({});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        auto &session = f.context->session();
        const auto generation = session.info().generation;
        // The data symbol is renamed in the mapper while its review is open.
        bool closed_by_product = false;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            SymbolEdit edit;
            edit.symbol_id = "ta";
            edit.name = "_tableRenamed";
            edit.contribution_id = "ta-bytes";
            edit.rva = Rva{0x3080};
            edit.kind = SymbolKind::Data;
            edit.size = 8;
            session.update_symbol(edit);
            closed_by_product = QTest::qWaitFor([&] { return !dialog.isVisible(); }, 15000);
            if (!closed_by_product)
                dialog.reject();
        }));
        QVERIFY(closed_by_product);
        QTRY_COMPARE_WITH_TIMEOUT(session.info().generation, generation + 1, 15000);
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        QTRY_COMPARE_WITH_TIMEOUT(notice->text(), QString("The mapping changed while the review was open. Open the object to review again."), 15000);
        QVERIFY(notice->isVisible());
        f.ready();
        QVERIFY(f.references().empty());
    }
    void add_to_module_review_closes_when_its_module_is_renamed()
    {
        TablesWorkspace f({});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        auto &session = f.context->session();
        const auto generation = session.info().generation;
        bool closed_by_product = false;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            session.rename_module("tables", "Renamed tables");
            closed_by_product = QTest::qWaitFor([&] { return !dialog.isVisible(); }, 15000);
            if (!closed_by_product)
                dialog.reject();
        }));
        QVERIFY(closed_by_product);
        QTRY_COMPARE_WITH_TIMEOUT(session.info().generation, generation + 1, 15000);
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        QTRY_COMPARE_WITH_TIMEOUT(notice->text(), QString("The module changed while the review was open. Open the object to review again."), 15000);
        QCOMPARE(session.info().undo_label, QString("Rename module Renamed tables"));
        f.ready();
        QVERIFY(f.references().empty());
        QTRY_COMPARE_WITH_TIMEOUT(action->text(), QString("Add 4 relocations to module Renamed tables…"), 15000);
    }
    void add_to_module_review_refuses_an_object_rewritten_before_apply()
    {
        TablesWorkspace f({});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        const auto generation = f.context->session().info().generation;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            f.write(4);
            dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm")->click();
        }));
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        QTRY_VERIFY_WITH_TIMEOUT(notice->isVisible() && notice->text().contains("changed or moved after the preview"), 15000);
        QVERIFY2(notice->text().endsWith("Compare this object again and open a new preview."), qPrintable(notice->text()));
        QCOMPARE(f.context->session().info().generation, generation);
        QVERIFY(f.references().empty());
    }
    void add_to_module_availability_reasons()
    {
        // _tableB belongs to another module; the module of tables.obj owns _tableA.
        TablesWorkspace f({.adjust = [](Project &p) {
            p.modules.push_back({"other", "other", "other.obj"});
            std::ranges::find(p.contributions, std::string("tb-bytes"), &Contribution::id)->module_id = "other";
        }});
        f.select();
        emit f.tree().activated(f.tree().currentIndex());
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        const auto select = [&](const QString &name) {
            for (int group = 0; group < rows->model()->rowCount(); ++group) {
                const auto parent = rows->model()->index(group, 0);
                for (int row = 0; row < rows->model()->rowCount(parent); ++row)
                    if (rows->model()->index(row, 1, parent).data().toString() == name) {
                        rows->setCurrentIndex(rows->model()->index(row, 0, parent));
                        return true;
                    }
            }
            return false;
        };
        auto *object = f.window->findChild<QAction *>("workspaceObjectAddModule");
        const auto state = [&](const QString &name) {
            if (!select(name))
                return QString("missing");
            return QString("%1 %2").arg(object->isEnabled()).arg(object->toolTip());
        };
        QCOMPARE(state("_tableA"), QString("1 Review the relocations your object proves for this symbol."));
        QCOMPARE(state("_tableB"), QString("0 Module other owns this symbol, so Add to module does not change it."));
        f.change_on_disk();
        QTRY_COMPARE_WITH_TIMEOUT(state("_tableA"), QString("0 Compare this object again before adding a symbol to its module."), 15000);
        ws::active();
    }
    void symbol_page_add_to_module_opens_the_one_symbol_review()
    {
        {
            TablesWorkspace f({});
            auto &action = f.open("_tableA");
            QTRY_VERIFY_WITH_TIMEOUT(action.isEnabled(), 15000);
            QVERIFY(action.isVisible());
            QCOMPARE(action.text(), QString("Add to module…"));
            QCOMPARE(action.toolTip(), QString("Review the relocations your object proves for this symbol."));
            auto *menu = f.window->findChild<QMenu *>("diffMappingMenu");
            QVERIFY(menu && menu->actions().contains(&action));
            const auto generation = f.context->session().info().generation;
            testing::reachability::EffectReceipt receipt(&action);
            QStringList shown;
            QVERIFY(f.review([&] { action.trigger(); }, [&](QDialog &dialog) {
                auto *rows = dialog.findChild<QTreeWidget *>("workspaceCreateModuleRows");
                shown << QString::number(rows->topLevelItemCount()) << QString::number(rows->topLevelItem(0)->childCount());
                if (auto *a = review_row(dialog, "_tableA"))
                    shown << QString::number(a->childCount());
                shown << dialog.windowTitle() << confirm_text(dialog);
                dialog.reject();
            }));
            receipt.write("review opened: workspaceCreateModuleReview");
            QCOMPARE(shown, (QStringList{"1", "1", "2", "Add to module", "Add 2 relocations to module tables"}));
            QCOMPARE(f.context->session().info().generation, generation);
        }
        // A paired symbol no module owns opens the Create module review of that symbol only.
        TablesWorkspace unowned({.owned = false});
        auto &create = unowned.open("_tableA");
        QTRY_VERIFY_WITH_TIMEOUT(create.isEnabled(), 15000);
        // The object has no module, so the action says what it opens. No reason: the tooltip is the label.
        QCOMPARE(create.text(), QString("Create module…"));
        QCOMPARE(create.toolTip(), QString("Create module"));
        QStringList created;
        QVERIFY(unowned.review([&] { create.trigger(); }, [&](QDialog &dialog) {
            auto *rows = dialog.findChild<QTreeWidget *>("workspaceCreateModuleRows");
            created << QString::number(rows->topLevelItem(0)->childCount()) << rows->topLevelItem(0)->child(0)->text(1)
                    << dialog.windowTitle();
            dialog.reject();
        }));
        QCOMPARE(created, (QStringList{"1", "_tableA", "Create module"}));
    }
    // From the Symbol page the review lists _tableA only. _tableA+0 points to _count, a static of the same object with
    // no row there, so the reason sends the user to the Object page instead of asking for a tick.
    void symbol_page_one_symbol_review_does_not_ask_for_a_row_it_does_not_list()
    {
        TablesWorkspace f({.owned = false,
                           .original = [](create_module_testing::Original &original) {
                               original.data("count", "_count", 0x30a0, 4, SymbolBinding::Local);
                               original.put_word(0x3080, original.base() + 0x30a0);
                               original.put_word(0x30a0, original.base() + 0x1010);
                           },
                           .object = [] {
                               using namespace create_module_testing;
                               return coff({{".data", body({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
                                             data_flags, {{0, 2, dir32}, {4, 4, dir32}, {16, 4, dir32}}}},
                                           {{"_tableA", 0, 1, external}, {"_tableB", 8, 1, external},
                                            {"_count", 16, 1, static_symbol}, {"_f", 0, 0, external},
                                            {"_g", 0, 0, external}});
                           }});
        auto &create = f.open("_tableA");
        QTRY_VERIFY_WITH_TIMEOUT(create.isEnabled(), 15000);
        QCOMPARE(create.text(), QString("Create module…"));
        QString reason;
        int listed = 0;
        QVERIFY(f.review([&] { create.trigger(); }, [&](QDialog &dialog) {
            auto *rows = dialog.findChild<QTreeWidget *>("workspaceCreateModuleRows");
            listed = rows->topLevelItem(0)->childCount();
            if (auto *a = review_row(dialog, "_tableA"))
                reason = a->text(4);
            dialog.reject();
        }));
        QCOMPARE(listed, 1);
        QVERIFY2(reason.contains("It points to _count, a static this object adds. Use Create module… on the Object page to store it with _count."),
                 qPrintable(reason));
        QVERIFY2(!reason.contains("Tick _count"), qPrintable(reason));
    }
    // The review shows the core's sentence for each row's code, as the command line and the service do, without the
    // object's path the review already shows.
    void review_reasons_are_the_core_sentences()
    {
        // Module block owns the bytes of _tableB without its symbol, so _tableB overlaps an allocation: a row whose
        // sentence an older review rewrote.
        TablesWorkspace f({.owned = false,
                           .adjust = [](Project &p) {
                               p.modules.push_back({"block", "block", "block.obj"});
                               p.contributions.push_back({"block-bytes", "block", p.sections.back().id, Rva{0x3090}, 8,
                                                          SectionKind::Data, 1});
                           },
                           .object = [] {
                               using namespace create_module_testing;
                               return coff({{".data", body({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4}),
                                             data_flags, {{0, 3, dir32}, {4, 4, dir32}, {8, 3, dir32}, {12, 4, dir32}}}},
                                           {{"_tableA", 0, 1, external}, {"_tableB", 8, 1, external},
                                            {"_extra", 16, 1, external}, {"_f", 0, 0, external},
                                            {"_g", 0, 0, external}});
                           }});
        f.select();
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        QString reason, overlap;
        QVERIFY(f.review([&] { action->trigger(); }, [&](QDialog &dialog) {
            if (auto *extra = review_row(dialog, "_extra"))
                reason = extra->text(4);
            if (auto *b = review_row(dialog, "_tableB"))
                overlap = b->text(4);
            dialog.reject();
        }));
        QCOMPARE(reason, QString("_extra has no pair. Pair it with its original symbol and compare again."));
        QCOMPARE(overlap, QString("_tableB overlaps bytes owned by a module. Review those bytes in the mapper before "
                                  "creating its module."));
    }
    // A full review keeps its own request: choosing another object in the tree while it is prepared does not drop it,
    // and the page says which review is being prepared.
    void a_review_being_prepared_survives_choosing_another_object()
    {
        // spare.obj has no module; tables.obj has one, so choosing it starts the tree's count of symbols to add.
        TablesWorkspace f({.spare = true});
        auto *filter = static_cast<ObjectTreeFilter *>(f.tree().model());
        auto *model = static_cast<ObjectTreeModel *>(filter->sourceModel());
        f.tree().setCurrentIndex(filter->mapFromSource(model->find("spare.obj")));
        auto *action = f.window->findChild<QAction *>("workspaceTreeCreateModule");
        QTRY_VERIFY_WITH_TIMEOUT(action->isEnabled(), 15000);
        QCOMPARE(action->text(), QString("Create module…"));
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        QString preparing, counting;
        const auto choose_tables = [&] {
            preparing = notice->isVisible() ? notice->text() : QString{};
            f.select();
            // Choosing tables.obj starts its count at once, while the review is still being prepared.
            counting = action->text();
        };
        QString title, object;
        QVERIFY(f.review([&] { action->trigger(); choose_tables(); }, [&](QDialog &dialog) {
            title = dialog.windowTitle();
            if (auto *rows = dialog.findChild<QTreeWidget *>("workspaceCreateModuleRows"); rows && rows->topLevelItemCount())
                object = rows->topLevelItem(0)->text(1);
            dialog.reject();
        }));
        QCOMPARE(preparing, QString("Preparing the review of spare.obj…"));
        QCOMPARE(counting, QString("Checking symbols to add…"));
        QCOMPARE(title, QString("Create module"));
        QCOMPARE(object, QString("spare.obj"));
        QVERIFY(notice->isHidden() || notice->text() != preparing);
    }
    void symbol_page_add_to_module_follows_a_saved_pair()
    {
        // Your code renamed _tableA to _tableX; the saved pair still pairs it with the original's _tableA.
        TablesWorkspace f({.adjust = [](Project &p) {
                               p.diff_configuration = with_diff_pair(p.diff_configuration, "tables", "ta", "_tableX");
                           },
                           .table_a = "_tableX"});
        QCOMPARE(f.facts("_tableX")["symbol_id"].toString(), QString("ta"));
        auto &action = f.open("_tableX");
        QTRY_VERIFY_WITH_TIMEOUT(action.isEnabled(), 15000);
        QStringList shown;
        QVERIFY(f.review([&] { action.trigger(); }, [&](QDialog &dialog) {
            if (auto *row = review_row(dialog, "_tableX"))
                shown << row->text(0) << QString::number(row->childCount()) << row->child(0)->text(0);
            shown << confirm_text(dialog);
            dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm")->click();
        }));
        QCOMPARE(shown, (QStringList{"_tableA", "2", "_tableA +0", "Add 2 relocations to module tables"}));
        QTRY_COMPARE_WITH_TIMEOUT(f.context->session().info().undo_label, QString("Add 2 relocations to module tables"), 15000);
        f.ready();
        QCOMPARE(f.references(), (std::vector<std::uint32_t>{0x3080, 0x3084}));
    }
    // A review opened from the Symbol page that goes out of date closes and says why there, as on Object and Project:
    // the mapping changes, the module is renamed, or the object is rewritten before Apply.
    void symbol_page_add_to_module_review_that_closes_says_why()
    {
        TablesWorkspace f({});
        auto &session = f.context->session();
        auto *notice = f.window->findChild<QLabel *>("workspaceRowNotice");
        auto *page = f.window->findChild<SymbolPage *>();
        const auto close_with = [&](const std::function<void()> &change) -> bool {
            auto &action = f.open("_tableA");
            f.window->activateWindow();
            if (!QTest::qWaitFor([&] { return f.window->isActiveWindow() && action.isEnabled(); }, 15000))
                return false;
            bool closed = false;
            const bool opened = f.review([&] { action.trigger(); }, [&](QDialog &dialog) {
                change();
                closed = QTest::qWaitFor([&] { return !dialog.isVisible(); }, 15000);
                if (!closed)
                    dialog.reject();
            });
            f.ready();
            return opened && closed;
        };
        QVERIFY(close_with([&] {
            SymbolEdit edit;
            edit.symbol_id = "tb";
            edit.name = "_tableRenamed";
            edit.contribution_id = "tb-bytes";
            edit.rva = Rva{0x3090};
            edit.kind = SymbolKind::Data;
            edit.size = 8;
            session.update_symbol(edit);
        }));
        QVERIFY(page->isVisible());
        QTRY_COMPARE_WITH_TIMEOUT(notice->text(), QString("The mapping changed while the review was open. Open the object to review again."), 15000);
        QVERIFY(notice->isVisible());
        QVERIFY(close_with([&] { session.rename_module("tables", "Renamed tables"); }));
        QVERIFY(page->isVisible());
        QTRY_COMPARE_WITH_TIMEOUT(notice->text(), QString("The module changed while the review was open. Open the object to review again."), 15000);
        QVERIFY(notice->isVisible());
        QCOMPARE(session.info().undo_label, QString("Rename module Renamed tables"));
        auto &action = f.open("_tableA");
        f.window->activateWindow();
        QTRY_VERIFY_WITH_TIMEOUT(f.window->isActiveWindow() && action.isEnabled(), 15000);
        const auto generation = session.info().generation;
        QVERIFY(f.review([&] { action.trigger(); }, [&](QDialog &dialog) {
            f.write(4);
            dialog.findChild<QPushButton *>("workspaceCreateModuleConfirm")->click();
        }));
        QVERIFY(page->isVisible());
        QTRY_VERIFY_WITH_TIMEOUT(notice->isVisible() && notice->text().contains("changed or moved after the preview"), 15000);
        QCOMPARE(session.info().generation, generation);
        QVERIFY(f.references().empty());
    }
    void symbol_page_add_to_module_is_disabled_with_reasons()
    {
        {
            ws::Fixture f;
            f.open();
            f.ready();
            auto *action = f.window->findChild<QAction *>("diffAddToModule");
            QTRY_COMPARE_WITH_TIMEOUT(action->toolTip(), QString("Module Unit already owns this function."), 15000);
            QVERIFY(!action->isEnabled());
            f.write("Entry", "_ChangedData");
            f.refresh();
            f.open("_ChangedData");
            QTRY_COMPARE_WITH_TIMEOUT(action->toolTip(), QString("Choose a paired symbol."), 15000);
            QVERIFY(!action->isEnabled());
        }
        TablesWorkspace f({.adjust = [](Project &p) {
                               p.modules.push_back({"other", "other", "other.obj"});
                               std::ranges::find(p.contributions, std::string("tb-bytes"), &Contribution::id)->module_id = "other";
                           },
                           .spare = true});
        auto &other = f.open("_tableB");
        QTRY_COMPARE_WITH_TIMEOUT(other.toolTip(), QString("Module other owns this symbol, so Add to module does not change it."), 15000);
        QVERIFY(!other.isEnabled());
        auto &action = f.open("_tableA");
        QTRY_VERIFY_WITH_TIMEOUT(action.isEnabled(), 15000);
        // The Symbol page's own source: with Saved mapping the action is off, and back on Applied mapping it does not
        // use the row shown before, since the page now compares the symbol on its own.
        auto *page = f.window->findChild<SymbolPage *>();
        auto *own_source = page->findChild<QComboBox *>("diffTargetSource");
        QVERIFY(own_source);
        own_source->setCurrentIndex(1);
        QTRY_COMPARE_WITH_TIMEOUT(action.toolTip(), QString("Choose Applied mapping before adding a symbol to its module."), 15000);
        QVERIFY(!action.isEnabled());
        own_source->setCurrentIndex(0);
        QTRY_COMPARE_WITH_TIMEOUT(action.toolTip(), QString("Open this symbol from its object's row to add it to its module."), 15000);
        QVERIFY(!action.isEnabled());
        f.ready();
        f.open("_tableA");
        QTRY_VERIFY_WITH_TIMEOUT(action.isEnabled(), 15000);
        // Entering another original symbol directly drops the row shown before.
        auto *target = page->findChild<QLineEdit *>("diffTargetSelector");
        target->setText("_tableB");
        QTest::keyClick(target, Qt::Key_Return);
        QCOMPARE(action.toolTip(), QString("Open this symbol from its object's row to add it to its module."));
        QVERIFY(!action.isEnabled());
        f.ready();
        f.open("_tableA");
        QTRY_VERIFY_WITH_TIMEOUT(action.isEnabled(), 15000);
        // Saved mapping cannot be edited.
        auto *source = f.window->findChild<QComboBox *>("imageDiffSource");
        source->setCurrentIndex(1);
        QTRY_COMPARE_WITH_TIMEOUT(action.toolTip(), QString("Compare this object again before adding a symbol to its module."), 15000);
        QVERIFY(!action.isEnabled());
        source->setCurrentIndex(0);
        f.ready();
        f.open("_tableA");
        QTRY_VERIFY_WITH_TIMEOUT(action.isEnabled(), 15000);
        // Your object changed on disk and is not compared again yet.
        f.change_on_disk();
        QTRY_COMPARE_WITH_TIMEOUT(action.toolTip(), QString("Compare this object again before adding a symbol to its module."), 15000);
        QVERIFY(!action.isEnabled());
        ws::active();
#ifdef _WIN32
        f.write();
        f.refresh();
        f.open("_tableA");
        QTRY_VERIFY_WITH_TIMEOUT(action.isEnabled(), 15000);
        const auto handle = f.write_elsewhere();
        const auto release = qScopeGuard([&] { CloseHandle(handle); });
        f.open("_tableA");
        const auto problem = f.facts("_tableA")["writing_problem"].toString();
        QVERIFY(!problem.isEmpty());
        QTRY_COMPARE_WITH_TIMEOUT(action.toolTip(), problem, 15000);
        QVERIFY(!action.isEnabled());
#endif
    }
    void create_module_without_pairs_shows_a_name_and_next_step()
    {
        ws::Fixture f(false, true, true);
        auto* tree = f.window->findChild<QTreeView*>("workspaceTree");
        auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
        tree->setCurrentIndex(filter->mapFromSource(f.tree().find("two/item.obj")));
        emit tree->activated(tree->currentIndex());
        auto* create = f.window->findChild<QPushButton*>("workspaceObjectCreateModule");
        QVERIFY(create && create->isEnabled());
        bool saw_review = false;
        QTimer watch;
        connect(&watch, &QTimer::timeout, f.window.get(), [&] {
            auto* dialog = f.window->findChild<QDialog*>("workspaceCreateModuleReview");
            if (!dialog || !dialog->isVisible())
                return;
            watch.stop();
            saw_review = true;
            QStringList text;
            for (const auto* label : dialog->findChildren<QLabel*>())
                text << label->text();
            dialog->reject();
            const auto message = text.join('\n');
            QVERIFY(message.contains("None of this object's symbols are paired with the original."));
            QVERIFY(message.contains("Use Pair with") && message.contains("two/item"));
            QVERIFY(!message.contains("already exists"));
        });
        watch.start(10);
        create->click();
        QTRY_VERIFY_WITH_TIMEOUT(saw_review, 15000);
    }
    void tree_edit_actions_are_disabled_while_building()
    {
        ws::Fixture f(false,true);auto* tree=f.window->findChild<QTreeView*>("workspaceTree");
        tree->setCurrentIndex(static_cast<ObjectTreeFilter*>(tree->model())->mapFromSource(f.tree().find("two/item.obj")));
        auto* create=f.window->findChild<QAction*>("workspaceTreeCreateModule");QVERIFY(create->isEnabled());
        output_reads().set_build_active(this,true);
        const auto guard=qScopeGuard([&]{output_reads().set_build_active(this,false);});
        QTRY_COMPARE_WITH_TIMEOUT(create->isEnabled(),false,15000);
        QCOMPARE(create->toolTip(),QString("Wait for the build to finish before changing the mapping."));
        tree->setCurrentIndex(static_cast<ObjectTreeFilter*>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
        QCOMPARE(f.window->findChild<QAction*>("workspaceMarkObjectDone")->isEnabled(),false);
    }
    void edits_are_disabled_without_selection_and_for_saved_or_stale_results()
    {
        ws::Fixture f;f.open();f.ready();
        auto* tree=f.window->findChild<QTreeView*>("workspaceTree");tree->setCurrentIndex({});
        QCOMPARE(f.window->findChild<QAction*>("workspaceTreeCreateModule")->isEnabled(),false);
        QCOMPARE(f.window->findChild<QAction*>("workspaceMarkObjectDone")->isEnabled(),false);
        auto* source=f.window->findChild<QComboBox*>("diffTargetSource");source->setCurrentIndex(1);
        auto* page=f.window->findChild<SymbolPage*>();
        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page),15000);
        for(const auto* name:{"diffRenameSymbol","diffRememberPair","diffRememberPreferences"})
            QCOMPARE(f.window->findChild<QObject*>(name)->property("enabled").toBool(),false);
        source->setCurrentIndex(0);QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page),15000);
        const auto old=f.context->session().info().generation;bool stale_seen=false,disabled=true;
        connect(&f.context->session(),&Session::infoChanged,f.window.get(),[&] {
            if(f.context->session().info().generation>old && !testing::compare::WorkerProbe::idle(*page)) {
                stale_seen=true;
                for(const auto* name:{"diffRenameSymbol","diffRememberPair","diffRememberPreferences"})
                    disabled &= !f.window->findChild<QObject*>(name)->property("enabled").toBool();
            }
        });
        auto preferences=f.context->session().info().diff_configuration.preferences();preferences.storage=false;
        f.context->session().update_diff_configuration(with_diff_preferences(f.context->session().info().diff_configuration,preferences),old);
        QTRY_VERIFY_WITH_TIMEOUT(f.context->session().info().generation>old && !f.context->session().busy(),15000);
        QCOMPARE(stale_seen,true);QCOMPARE(disabled,true);
    }
    void tree_edits_require_current_applied_results()
    {
        ws::Fixture f;f.window->set_size(DiffWorkspace::Project);auto* tree=f.window->findChild<QTreeView*>("workspaceTree");
        const auto select_object=[&]{tree->setCurrentIndex(static_cast<ObjectTreeFilter*>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));};
        select_object();auto* done=f.window->findChild<QAction*>("workspaceMarkObjectDone");QCOMPARE(done->isEnabled(),true);
        auto* source=f.window->findChild<QComboBox*>("imageDiffSource");source->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() && f.window->frame()->capture.source==DiffTargetSource::Saved,15000);
        select_object();QCOMPARE(done->isEnabled(),false);
        QCOMPARE(done->toolTip(),QString("Choose Applied mapping in Options before changing the mapping."));
        source->setCurrentIndex(0);QTRY_VERIFY_WITH_TIMEOUT(f.window->frame() && f.window->frame()->capture.source==DiffTargetSource::Applied,15000);f.ready();select_object();QCOMPARE(done->isEnabled(),true);
        const auto generation=f.context->session().info().generation;bool stale_seen=false,disabled=true;
        connect(&f.context->session(),&Session::infoChanged,f.window.get(),[&]{
            if(f.context->session().info().generation>generation && f.window->frame() && f.window->frame()->capture.generation!=f.context->session().info().generation) {stale_seen=true;disabled &= !done->isEnabled();}
        });
        auto preferences=f.context->session().info().diff_configuration.preferences();preferences.storage=false;
        f.context->session().update_diff_configuration(with_diff_preferences(f.context->session().info().diff_configuration,preferences),generation);
        QTRY_VERIFY_WITH_TIMEOUT(f.context->session().info().generation>generation && !f.context->session().busy(),15000);
        QCOMPARE(stale_seen,true);QCOMPARE(disabled,true);
    }
    void object_show_in_mapper_uses_selected_row()
    {
        ws::Fixture f;
        f.open();
        f.window->set_size(DiffWorkspace::Object);
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(1, 0)));
        f.window->findChild<QAction *>("workspaceShowMapperAction")->trigger();
        QCOMPARE(f.navigated.size(), std::size_t{1});
        QCOMPARE(f.navigated.front().value, 0x2000u);
    }
    void object_quiet_apply_names_and_incomplete_order_are_controls()
    {
        QMainWindow host;
        ObjectPage page(host);
        auto frame = std::make_shared<ImageDiffFrame>();
        const QJsonObject row{{"name", "NewName"},
                              {"kind", "code"},
                              {"state", "differing"},
                              {"name_proposals", QJsonArray{QJsonObject{{"proposed", "NewName"}}}}};
        frame->symbols.append(row);
        const QJsonObject groups{{"code", QJsonObject{{"count", 1}, {"rows", QJsonArray{0}}}},
                                 {"data", QJsonObject{{"count", 0}, {"rows", QJsonArray{}}}},
                                 {"no_pair", QJsonObject{{"count", 0}, {"rows", QJsonArray{}}}}};
        frame->document = QJsonObject{
            {"inputs", QJsonArray{QJsonObject{
                           {"path", "folder/part.obj"},
                           {"apply_names_count", 1},
                           {"figures", QJsonObject{{"workspace", groups}, {"counts", QJsonObject{{"paired", 1}}}}},
                           {"order", QJsonObject{{"complete", false}}}}}}};
        page.show_object(frame, "folder/part.obj");
        auto *apply = page.findChild<QPushButton *>("workspaceObjectApplyNames");
        QVERIFY(apply);
        QCOMPARE(apply->text(), QString("Apply 1 name in the mapping\u2026"));
        QCOMPARE(page.findChild<QLabel *>("workspaceNoModule")->text(),
                 QString("This object has no module yet. Its one paired symbol is paired by name."));
        QCOMPARE(page.findChild<QLabel *>("workspaceObjectOrder")->text(),
                 QString("Order is not complete. Some original ranges overlap or some objects have not been compared. "
                         "Review overlapping ranges in the mapper, then choose Compare everything."));
        frame->document["inputs"] = QJsonArray{
            QJsonObject{{"path", "folder/part.obj"},
                        {"figures", QJsonObject{{"workspace", groups}, {"counts", QJsonObject{{"paired", 0}}}}}}};
        page.show_object(frame, "folder/part.obj");
        QVERIFY(page.findChild<QLabel *>("workspaceObjectEmpty")->text().contains("href='pair'"));
        QVERIFY(page.findChild<QLabel *>("workspaceObjectEmpty")->text().contains("part.obj"));
    }
    void object_with_a_module_shows_apply_names_in_the_header()
    {
        QMainWindow host;
        ObjectPage page(host);
        auto frame = std::make_shared<ImageDiffFrame>();
        const QJsonObject groups{{"code", QJsonObject{{"count", 0}, {"rows", QJsonArray{}}}},
                                 {"data", QJsonObject{{"count", 0}, {"rows", QJsonArray{}}}},
                                 {"no_pair", QJsonObject{{"count", 0}, {"rows", QJsonArray{}}}}};
        const auto input = [&](qint64 names) {
            return QJsonObject{{"path", "folder/part.obj"},
                               {"module_id", "part-module"},
                               {"module_name", "Renamed part"},
                               {"apply_names_count", names},
                               {"figures", QJsonObject{{"workspace", groups}, {"counts", QJsonObject{{"paired", 2}}}}}};
        };
        frame->document = QJsonObject{{"inputs", QJsonArray{input(2)}}};
        int runs = 0;
        page.apply_names = [&] { ++runs; };
        page.show_object(frame, "folder/part.obj");
        auto *button = page.findChild<QPushButton *>("workspaceObjectApplyNames");
        auto *action = page.findChild<QAction *>("workspaceObjectApplyNamesAction");
        QVERIFY(button && action);
        // An object with a module has the header button too, as a visible route beside the Mapping menu.
        QVERIFY(button->isVisibleTo(&page));
        QVERIFY(button->isEnabled());
        QCOMPARE(button->text(), QString("Apply 2 names in the mapping…"));
        QCOMPARE(action->text(), button->text());
        QVERIFY(action->isEnabled());
        button->click();
        QCOMPARE(runs, 1);
        action->trigger();
        QCOMPARE(runs, 2);
        // With nothing to apply, it is hidden, and the Mapping menu entry says why it is disabled.
        frame->document = QJsonObject{{"inputs", QJsonArray{input(0)}}};
        page.show_object(frame, "folder/part.obj");
        QVERIFY(!button->isVisibleTo(&page));
        QVERIFY(!action->isEnabled());
        QCOMPARE(action->toolTip(), QString("This object has no names to apply in the mapping."));
        action->trigger();
        QCOMPARE(runs, 2);
    }
    void about_copies_build_details()
    {
        const auto version = QCoreApplication::applicationVersion();
        const auto restore = qScopeGuard([version] {
            QCoreApplication::setApplicationVersion(version);
            qApp->setProperty("buildCommit", {});
            qApp->setProperty("buildDate", {});
        });
        QCoreApplication::setApplicationVersion("1.2.3-dev.4 (01234567)");
        qApp->setProperty("buildCommit", "0123456789abcdef0123456789abcdef01234567");
        qApp->setProperty("buildDate", "2026-03-05");
        MainWindow mapper;
        mapper.show();
        const auto menus = mapper.menuBar()->actions();
        QVERIFY(!menus.isEmpty());
        QCOMPARE(menus.last()->text(), QString("Help"));
        auto *help = menus.last()->menu();
        QVERIFY(help);
        QCOMPARE(help->actions().size(), 1);
        auto *about = help->actions().first();
        QCOMPARE(about->text(), QString("About diffzilla"));
        about->trigger();
        QTRY_VERIFY(QApplication::activeModalWidget());
        auto *dialog = QApplication::activeModalWidget();
        QCOMPARE(dialog->windowTitle(), about->text());
        auto *label = dialog->findChild<QLabel *>();
        QVERIFY(label && label->isVisible());
        QStringList lines{"diffzilla 1.2.3-dev.4 (01234567)", "Commit: 0123456789abcdef0123456789abcdef01234567",
                          "Built: 2026-03-05", QString("Qt ") + qVersion()};
        QCOMPARE(label->text(), lines.join('\n'));
        auto *buttons = dialog->findChild<QDialogButtonBox *>();
        QVERIFY(buttons);
        QPushButton *copy = nullptr;
        for (auto *button : buttons->findChildren<QPushButton *>())
            if (button->text() == "Copy")
                copy = button;
        QVERIFY(copy && copy->text() == "Copy");
        QApplication::clipboard()->clear();
        copy->click();
        QCOMPARE(QApplication::clipboard()->text(), label->text());
        QVERIFY(buttons->button(QDialogButtonBox::Close));
        buttons->button(QDialogButtonBox::Close)->click();
        QTRY_VERIFY(!QApplication::activeModalWidget());
        qApp->setProperty("buildCommit", {});
        qApp->setProperty("buildDate", {});
        about->trigger();
        QTRY_VERIFY(QApplication::activeModalWidget());
        auto *brief = QApplication::activeModalWidget()->findChild<QLabel *>();
        QVERIFY(brief);
        QCOMPARE(brief->text(), lines.first() + '\n' + lines.last());
        QApplication::activeModalWidget()->close();
    }
    void menu_uses_real_ellipsis()
    {
        MainWindow mapper;
        QMenu *view = nullptr;
        for (auto *entry : mapper.menuBar()->actions())
            if (entry->menu() && entry->text() == "View")
                view = entry->menu();
        QVERIFY(view);
        QStringList labels;
        for (auto *entry : view->actions())
            if (!entry->isSeparator())
                labels << entry->text();
        QVERIFY2(!labels.contains("Open comparison workspace"), qPrintable(labels.join('|')));
        QCOMPARE(labels.count("Comparison"), 1);
        QVERIFY2(labels.contains("Compare objects"), qPrintable(labels.join('|')));
        for (auto *entry : mapper.findChildren<QAction *>())
            QVERIFY2(!entry->text().contains("..."), qPrintable(entry->text()));
    }
    void first_steps_compare_objects_runs_the_compare_objects_action()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture data(native_path(directory.path()));
        auto project = data.project;
        project.modules.clear();
        project.contributions.clear();
        project.symbols.clear();
        const auto root = native_path(directory.path()) / "first-steps";
        save_project_new(project, root);
        MainWindow mapper;
        mapper.show();
        mapper.open_project(ws::path(root), ws::path(data.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto *banner = mapper.findChild<QWidget *>("mapperFirstSteps");
        QVERIFY(banner);
        QTRY_VERIFY_WITH_TIMEOUT(banner->isVisible(), 15000);
        QPushButton *compare = nullptr;
        for (auto *button : banner->findChildren<QPushButton *>())
            if (button->text() == "Compare objects")
                compare = button;
        QVERIFY(compare);
        QVERIFY(compare->isEnabled());
        auto *action = mapper.findChild<QAction *>("showImageDiffAction");
        QVERIFY(action);
        QCOMPARE(action->text(), QString("Compare objects"));
        QSignalSpy triggered(action, &QAction::triggered);
        compare->click();
        QCOMPARE(triggered.count(), 1);
        auto *workspace = mapper.comparison_workspace();
        QVERIFY(workspace);
        QVERIFY(workspace->isVisible());
        QCOMPARE(workspace->size(), DiffWorkspace::Project);
        // A project with no symbols puts the cursor on a gap row, so there is no symbol to compare.
        // The mapper's rows arrive after the project loads, so the action changes when they do.
        const auto *symbol = mapper.findChild<QAction *>("showDiffAction");
        QTRY_VERIFY(!symbol->isEnabled());
        QCOMPARE(symbol->toolTip(), QString("This row is a gap; there is no symbol to compare."));
        // Already open on another page: the button still lands on Project, in the same window.
        const auto back_to_project = [&](DiffWorkspace::Size from)
        {
            QCOMPARE(workspace->size(), from);
            compare->click();
            QCOMPARE(mapper.comparison_workspace(), workspace);
            QCOMPARE(workspace->size(), DiffWorkspace::Project);
            QVERIFY(workspace->isVisible());
        };
        mapper.findChild<QAction *>("showLinkedDiffAction")->trigger();
        back_to_project(DiffWorkspace::LinkedExe);
        if (QTest::currentTestFailed())
            return;
        // The Object page, reached the way the mapper opens a row with no symbol.
        workspace->open_mapper_selection(StableId{}, StableId{});
        back_to_project(DiffWorkspace::Object);
        if (QTest::currentTestFailed())
            return;
        QCOMPARE(triggered.count(), 3);
        QCOMPARE(mapper.comparison_workspace(), workspace);
    }
    void no_idle_workspace_timers()
    {
        ws::Fixture f;
        f.open();
        f.ready();
        QTest::qWait(100);
        QList<int> intervals;
        for (auto *timer : f.window->findChildren<QTimer *>(QString{}, Qt::FindDirectChildrenOnly))
            if (timer->isActive())
                intervals.append(timer->interval());
        QCOMPARE(intervals, QList<int>{});
    }
    void reload_does_not_broadcast_focus()
    {
        ws::Fixture f;
        QSignalSpy focus(qApp, &QGuiApplication::applicationStateChanged);
        f.context->session().reload();
        ws::wait([&] { return !f.context->session().busy(); }, "Reload did not finish");
        f.ready();
        QCOMPARE(focus.count(), 0);
    }
    void vanished_object_is_not_current()
    {
        ws::Fixture f;
        f.open();
        f.window->set_size(DiffWorkspace::Object);
        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
        const auto listed = rows->model()->rowCount();
        QVERIFY(listed > 0);
        const auto score = f.window->findChild<QLabel *>("workspaceObjectScore")->text();
        std::filesystem::rename(f.data.object_path, f.objects / "renamed.obj");
        f.refresh();
        // The open object's last scores are still listed, and the tree says that the object is missing.
        QVERIFY(f.tree().find("one/item.obj").isValid());
        QVERIFY(f.tree().find("one/item.obj").data(ObjectTreeModel::FactsRole).toJsonObject()["missing"].toBool());
        QCOMPARE(f.window->findChild<QToolButton *>("workspaceSize1")->isEnabled(), true);
        QCOMPARE(f.window->size(), DiffWorkspace::Object);
        QCOMPARE(rows->model()->rowCount(), listed);
        QCOMPARE(f.window->findChild<QLabel *>("workspaceObjectScore")->text(),
                 score + QString(" \u00B7 out of date"));
        QVERIFY(f.window->findChild<QLabel *>("workspaceObjectGone")->isHidden());
        // A refresh that finds it still missing accepts that it is gone.
        f.refresh();
        QVERIFY(!f.tree().find("one/item.obj").isValid());
        const auto *gone = f.window->findChild<QLabel *>("workspaceObjectGone");
        QVERIFY(gone->isVisible());
        QCOMPARE(gone->text(), QString("one/item.obj is gone. Choose another object."));
        QCOMPARE(f.window->size(), DiffWorkspace::Project);
    }
    void selected_input_missing_is_not_counted()
    {
        ws::Fixture f;
        f.window->project_page()->open_input(ws::path(f.data.object_path), "unit");
        f.ready();
        QCOMPARE(f.window->findChild<QTabBar *>("workspaceProjectTabs")->tabText(DiffWorkspace::MissingTab),
                 QString("Not in any object (\u2013)"));
        QCOMPARE(f.tree().index(3, 0).data().toString(), QString("Not in any object"));
        QVERIFY(!f.window->findChild<QLabel *>("imageDiffHeadline")->text().contains("not in any object"));
        QVERIFY(f.window->findChild<QLabel *>("imageDiffSummary")->text().contains("not in any object: not counted"));
    }
    void mark_done_matches_selected_row_and_explains_no_module()
    {
        ws::Fixture f(false, true);
        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
        auto *proxy = static_cast<ObjectTreeFilter *>(tree->model());
        tree->setCurrentIndex(proxy->mapFromSource(f.tree().find("one/item.obj")));
        auto *done = f.window->findChild<QAction *>("workspaceMarkObjectDone");
        done->trigger();
        f.ready();
        QCOMPARE(done->isChecked(), true);
        done->trigger();
        f.ready();
        QVERIFY(!f.tree().find("one/item.obj").data().toString().startsWith(QString::fromUtf8("✓")));
        tree->setCurrentIndex(proxy->mapFromSource(f.tree().find("two/item.obj")));
        QCOMPARE(done->isEnabled(), false);
        auto *reason = f.window->findChild<QLabel *>("workspaceTreeReason");
        QVERIFY(reason);
        QCOMPARE(reason->text(), QString("This object has no module. Create a module before marking it done."));
    }
    void refresh_preserves_expansion_and_selection()
    {
        ws::Fixture f(false, true);
        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
        auto *proxy = static_cast<ObjectTreeFilter *>(tree->model());
        const auto item = proxy->mapFromSource(f.tree().find("one/item.obj"));
        tree->expand(item.parent());
        tree->setCurrentIndex(item);
        f.context->session().update_diff_configuration(
            with_diff_unit_complete(f.context->session().info().diff_configuration, "unit", true),
            f.context->session().info().generation);
        f.ready();
        const auto current = proxy->mapFromSource(f.tree().find("one/item.obj"));
        QCOMPARE(tree->isExpanded(current.parent()), true);
        QCOMPARE(tree->currentIndex().data(ObjectTreeModel::PathRole).toString(), QString("one/item.obj"));
    }
    void different_image_scope_does_not_replace_workspace()
    {
        ws::Fixture f(false, true);
        auto *objects = f.window->findChild<QTableView *>("workspaceProjectTable0");
        QCOMPARE(objects->model()->rowCount(), 2);
        testing::compare::Access old(testing::compare::Kind::Project, f.context, [](Rva) {});
        old.show();
        old.open_input(ws::path(f.data.object_path), "unit");
        ws::active();
        QTRY_VERIFY_WITH_TIMEOUT(old.background_idle() &&
                                     old.findChild<QLabel *>("imageDiffStatus")->text().startsWith("Ready:"),
                                 15000);
        QCOMPARE(objects->model()->rowCount(), 2);
        QVERIFY(f.tree().find("two/item.obj").isValid());
    }
    void retained_symbol_compares_once_after_scope_and_mapping_change()
    {
        ws::Fixture f(false, true, true);
        f.open();
        auto* symbol = f.window->findChild<SymbolPage*>();
        using Probe = testing::compare::WorkerProbe;
        QVERIFY(symbol);
        auto symbol_state = [&] { return Probe::audit_effects(*symbol); };
        const auto generation = f.context->session().info().generation;
        QTRY_COMPARE_WITH_TIMEOUT(symbol_state().value("symbol/result generation").toULongLong(), generation, 15000);
        const auto* breadcrumb = f.window->findChild<QLabel*>("workspaceBreadcrumb");
        QVERIFY(breadcrumb);
        const auto position = breadcrumb->text();
        auto* name = symbol->findChild<QCheckBox*>("diffCompareName");
        QVERIFY(name);
        const auto first_request = symbol_state().value("symbol/comparison request").toULongLong();
        const auto local_name = !name->isChecked();
        name->setChecked(local_name);
        QTRY_VERIFY_WITH_TIMEOUT(Probe::idle(*symbol) && name->isChecked() == local_name &&
            symbol_state().value("symbol/comparison request").toULongLong() > first_request, 15000);
        QCOMPARE(breadcrumb->text(), position);
        testing::compare::Access another(testing::compare::Kind::Project, f.context, [](Rva) {});
        another.show();
        another.open_input(ws::path(f.data.object_path), "unit");
        ws::active();
        QTRY_VERIFY_WITH_TIMEOUT(another.background_idle() &&
            another.findChild<ProjectPage*>()->published_frame() &&
            another.findChild<ProjectPage*>()->published_frame()->options.rebuilt_object, 15000);
        // What the other window published reaches Symbol through the project scores, so Symbol settles before the count.
        QTRY_VERIFY_WITH_TIMEOUT(Probe::idle(*symbol) && Probe::selection_jobs_idle(*f.context->project_scores()), 15000);
        QApplication::processEvents();
        QTRY_VERIFY_WITH_TIMEOUT(Probe::idle(*symbol), 15000);
        const auto before = symbol_state().value("symbol/comparison request").toULongLong();
        const auto project_before = Probe::detached_recomparisons(*f.context->project_scores());
        auto& session = f.context->session();
        auto preferences = session.info().diff_configuration.preferences();
        preferences.name = !preferences.name;
        session.update_diff_configuration(with_diff_preferences(session.info().diff_configuration, preferences), generation);
        QTRY_COMPARE_WITH_TIMEOUT(symbol_state().value("symbol/result generation").toULongLong(), generation + 1, 15000);
        // The function compared on its own shows first; the object's comparison then replaces it once.
        QTRY_VERIFY_WITH_TIMEOUT(!Probe::provisional(*symbol) && Probe::idle(*symbol), 15000);
        const auto displayed = symbol_state().value("symbol/comparison request").toULongLong();
        QVERIFY2(displayed > before && displayed <= before + 3,
                 qPrintable(QString("request %1 after %2, first %3").arg(displayed).arg(before).arg(first_request)));
        f.ready();
        const auto project_after = Probe::detached_recomparisons(*f.context->project_scores());
        QVERIFY(project_after <= project_before + 1);
        QTest::qWait(250);
        QCOMPARE(symbol_state().value("symbol/comparison request").toULongLong(), displayed);
        QCOMPARE(Probe::detached_recomparisons(*f.context->project_scores()), project_after);
    }
    void settings_opens_comparison_options()
    {
        ws::Fixture f;
        QTimer::singleShot(0, f.window.get(),
                           []
                           {
                               if (auto *modal = qobject_cast<QDialog *>(QApplication::activeModalWidget()))
                                   modal->reject();
                           });
        f.window->findChild<QToolButton *>("workspaceSettings")->click();
        auto *options = f.window->findChild<QDialog *>("settingsWindow");
        QVERIFY(options);
        QCOMPARE(options->isVisible(), true);
        QVERIFY(!options->isModal());
    }
};
int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QTemporaryDir preferences;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, preferences.path());
    QCoreApplication::setOrganizationName("workspace-revision-tests");
    QCoreApplication::setApplicationName("workspace-revision");
    GuiWorkspaceRevisionTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_workspace_revision_tests.moc"
