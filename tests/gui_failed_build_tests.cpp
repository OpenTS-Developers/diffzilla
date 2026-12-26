#include "diff_fixture.hpp"
#include "gui/build_approval_settings.hpp"
#include "gui/build_panel.hpp"
#include "gui/diff_chrome.hpp"
#include "gui/diff_workspace.hpp"
#include "gui/theme.hpp"
#include "gui_workspace_fixture.hpp"
#include "workspace_figures_fixture.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDockWidget>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSettings>
#include <QSignalSpy>
#include <QTableView>
#include <QTemporaryDir>
#include <QToolButton>
#include <QtTest>
#include <filesystem>
#include <fstream>
using namespace diffzilla;
using namespace diffzilla::gui;
namespace fs = std::filesystem;
namespace ws = diffzilla::testing::workspace;
using Probe = diffzilla::testing::compare::WorkerProbe;
namespace
{
enum class Button { Header, Panel };
constexpr int instructions = 60;
// mov eax, n for each instruction, then ret. Sixty rows, so the diff scrolls.
std::vector<std::byte> body(int changed = 7)
{
    std::vector<std::byte> bytes;
    for (int n = 0; n < instructions; ++n) {
        bytes.push_back(std::byte{0xb8});
        bytes.push_back(static_cast<std::byte>(n));
        bytes.push_back(n == changed ? std::byte{1} : std::byte{0});
        bytes.push_back(std::byte{0});
        bytes.push_back(std::byte{0});
    }
    bytes.push_back(std::byte{0xc3});
    return bytes;
}
// Only a stop of the test: a loaded machine can take far longer than usual for each step.
constexpr int wait_limit = 60000;
void wait_for(const std::function<bool()>& ready, const char* message) { ws::require(QTest::qWaitFor(ready, wait_limit), message); }
void write_bytes(const fs::path& file, const auto& bytes)
{
    std::ofstream output(file, std::ios::binary | std::ios::trunc);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
struct Definition
{
    const char* name;
    std::vector<std::byte> code;
};
void write_object(const fs::path& file, const std::vector<Definition>& definitions)
{
    std::vector<std::byte> bytes;
    std::vector<Symbol> symbols;
    for (const auto& [name, code] : definitions) {
        while (bytes.size() % 16)
            bytes.push_back(std::byte{0x90});
        symbols.push_back({name, name, SymbolBinding::External, SymbolKind::Function,
                           DefinedSymbol{"text", static_cast<std::uint32_t>(bytes.size())}, static_cast<std::uint32_t>(code.size())});
        bytes.insert(bytes.end(), code.begin(), code.end());
    }
    const Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{bytes}};
    write_bytes(file, emit_coff(ExportPlan({section}, symbols, {})).bytes);
}
void write_object(const fs::path& file, const char* name, const std::vector<std::byte>& code) { write_object(file, {{name, code}}); }
const std::vector<std::byte> second_body{std::byte{0xb8}, std::byte{9}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
struct Fixture
{
    QTemporaryDir directory;
    fs::path base = native_path(directory.path()), objects = base / "objects", object = objects / "one/item.obj",
             script = base / "build.cmd", next = base / "next.obj", other = objects / "two/other.obj",
             source = base / "project/unit.cpp";
    bool library = false;
    std::shared_ptr<ProjectContext> context = std::make_shared<ProjectContext>();
    std::unique_ptr<DiffWorkspace> window;
    BuildPanel* panel = nullptr;
    explicit Fixture(bool peer = true, bool in_library = false) : library(in_library)
    {
        if (library)
            object = objects / "item.lib";
        fs::create_directories(objects / "one");
        fs::create_directories(objects / "two");
        testing::SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto bytes = builder.build();
        const auto entry = body(-1);
        const auto& second = second_body;
        std::ranges::copy(entry, bytes.begin() + 0x200);
        std::ranges::copy(second, bytes.begin() + 0x200 + 0x140);
        const auto size = static_cast<std::uint32_t>(entry.size());
        const auto image_path = base / "original.exe";
        write_bytes(image_path, bytes);
        auto project = create_project(parse_pe(bytes), "Failed build", "original.exe");
        const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; });
        project.modules = {{"unit", "Unit", library ? "item.obj" : "one/item.obj", "modules/unit.toml"}};
        if (library) {
            project.schema_version = 3;
            project.required_features["library-modules"] = 1;
            project.extra_tables = {
                {"sources.csv", {"id", "label", "sha256", "records"}, {{"library-source", "Synthetic library", project.image.sha256, "1"}}},
                {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
                 {{"library-binding", "library-module-v1", "unit", "library-source", "1",
                   R"({"version":1,"archive":"item.lib","member":"name:item.obj"})"}}}};
        }
        project.contributions = {{"code", "unit", text->id, Rva{0x1000}, size, SectionKind::Code, 1}};
        project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, size}};
        std::string peer_unit;
        if (peer) {
            project.modules.push_back({"other", "Other", "two/other.obj", "modules/other.toml"});
            project.contributions.push_back({"code2", "other", text->id, Rva{0x1140}, 6, SectionKind::Code, 1});
            project.symbols.push_back({"second", "Second", {}, "code2", Rva{0x1140}, SymbolBinding::External, SymbolKind::Function, 6});
            peer_unit = "[units.other]\nobject_path='two/other.obj'\n";
            write_object(objects / "two/other.obj", "Second", second);
            ws::previously_written(objects / "two/other.obj");
        }
        const std::string line = "call \"" + QDir::toNativeSeparators(ws::path(script)).toStdString() + "\"";
        project.diff_configuration = parse_diff_configuration({{"diff.toml",
            "schema_version=1\nrebuilt_root='../objects'\n[build]\nobject_command='" + line + "'\ncommand='" + line +
            "'\n" + (library ? std::string{} : "[units.unit]\nobject_path='one/item.obj'\nsource_path='unit.cpp'\n") + peer_unit}});
        const auto root = base / "project";
        save_project_new(project, root);
        std::ofstream(source) << "int entry();\n";
        write(object, "Entry", body());
        ws::previously_written(object);
        context->session().open(ws::path(root), ws::path(image_path));
        wait_for([&] { return context->session().info().loaded && !context->session().busy(); }, "The project did not open");
        SettingsApprovalStore store;
        auto approvals = build_approvals(store, context->session().info().root);
        approvals.approve("object_command", line, "");
        approvals.approve("command", line, "");
        store.sync();
        window = std::make_unique<DiffWorkspace>(context, [](Rva) {});
        window->resize(1280, 640);
        window->show();
        ws::active();
        ready();
        panel = window->findChild<BuildPanel*>();
        Probe::coordination_root(*panel, directory.filePath("coordination"));
    }
    void write(const fs::path& file, const char* name, const std::vector<std::byte>& code) const
    {
        if (!library)
            return write_object(file, name, code);
        const auto member = base / "member.obj";
        write_object(member, name, code);
        std::vector<std::byte> archive;
        for (const char c : std::string_view("!<arch>\n"))
            archive.push_back(std::byte(c));
        testing::archive_append(archive, "item.obj/", read_binary(member));
        write_bytes(file, archive);
    }
    void ready()
    {
        wait_for([&] {
            const auto frame = window->frame();
            return frame && !context->session().busy() && Probe::idle(*window->project_page()) &&
                   Probe::store_idle(*window->project_page()) && Probe::idle(*window->symbol_page()) && output_reads().readers_idle();
        }, "The workspace did not settle");
    }
    QTableView* rows() const { return window->findChild<QTableView*>("diffRows"); }
    void open()
    {
        const auto frame = window->frame();
        for (const auto& value : frame->symbols)
            if (const auto row = value.toObject(); row["name"] == "Entry")
                window->open_row(context->project_scores()->row(frame, row));
        ready();
        wait_for([&] { return rows()->model()->rowCount() >= instructions; }, "The diff did not open");
    }
    void commands(const std::string& text) { std::ofstream(script, std::ios::trunc) << "@echo off\n" << text << "exit /b 0\n"; }
    std::string native(const fs::path& path) const { return "\"" + QDir::toNativeSeparators(ws::path(path)).toStdString() + "\""; }
    void failing()
    {
        commands("del " + native(object) + "\necho unit.cpp(12) : error C2065: 'count': undeclared identifier\nexit /b 2\n");
    }
    void good(const char* name, const std::vector<std::byte>& code)
    {
        write(next, name, code);
        commands("copy /y " + native(next) + " " + native(object) + " >nul\n");
    }
    void build(Button button)
    {
        QSignalSpy finished(panel, &BuildPanel::finished);
        press(button);
        wait_for([&] { return finished.count() == 1; }, "The build did not finish");
    }
    void press(Button button)
    {
        if (button == Button::Header) {
            window->findChild<QToolButton*>("workspaceBuild")->click();
            return;
        }
        window->findChild<QAction*>("diffBuildPanelAction")->trigger();
        panel->findChild<QPushButton*>("runDiffBuild")->click();
    }
    template <class Widget> Widget* find(const char* name) const { return window->findChild<Widget*>(name); }
    bool shows(const char* name) const
    {
        const auto* widget = find<QWidget>(name);
        return widget && widget->isVisible();
    }
    // Only a comparison made after the build says what the window makes of the object now.
    void settle()
    {
        // The offscreen platform takes the focus away when the Build panel floats. The user is still in diffzilla.
        ws::active();
        for (const int pause : {500, 300}) {
            QTest::qWait(pause);
            wait_for([&] {
                return !context->session().busy() && !window->project_page()->comparison_queued_or_running() &&
                       Probe::idle(*window->project_page()) && Probe::store_idle(*window->project_page()) && output_reads().readers_idle();
            }, "The comparison did not settle");
        }
        QTest::qWait(200);
    }
    void refresh()
    {
        find<QAction>("imageDiffRefreshAction")->trigger();
        settle();
    }
    // The Build result above every page; empty while it is hidden.
    QString notice() const
    {
        const auto* banner = static_cast<SetupBanner*>(find<QWidget>("workspaceBuildNotice"));
        return banner->isVisible() ? banner->message() : QString{};
    }
    QString project_banner() const
    {
        const auto* banner = static_cast<SetupBanner*>(find<QWidget>("imageDiffBanner"));
        return banner->isVisible() ? banner->message() : QString{};
    }
    QJsonObject workspace_counts() const { return window->frame()->document["workspace"].toObject()["state_counts"].toObject(); }
    QJsonObject summary() const { return window->frame()->document["summary"].toObject(); }
    // What the window says on every page.
    QStringList pills() const
    {
        QStringList shown;
        for (const auto* button : window->findChildren<QToolButton*>(QRegularExpression("^workspace(_|CompareAgain|GlobalScores)")))
            if (button->isVisible()) shown << button->text();
        return shown;
    }
    QString banner() const
    {
        const auto* label = find<QWidget>("diffBanner");
        if (!label || !label->isVisible())
            return {};
        QStringList lines;
        for (const auto* line : label->findChildren<QLabel*>())
            if (line->isVisible())
                lines << line->text();
        return lines.join('\n');
    }
    QModelIndex tree_object() const
    {
        auto* filter = static_cast<ObjectTreeFilter*>(find<QTreeView>("workspaceTree")->model());
        const auto shown = window->frame()->document["inputs"].toArray();
        for (const auto& value : shown)
            if (const auto input = value.toObject(); input["path"].toString() == name())
                return static_cast<ObjectTreeModel*>(filter->sourceModel())->find(name(), input["member_identity"].toString());
        return {};
    }
    QString name() const { return library ? "item.lib" : "one/item.obj"; }
    QJsonObject row(const QString& symbol = "Entry") const
    {
        for (const auto& value : window->frame()->symbols)
            if (const auto facts = value.toObject(); facts["name"] == symbol && facts["input"].isString())
                return facts;
        return {};
    }
    // Where the user is in the diff.
    void place()
    {
        rows()->setCurrentIndex(rows()->model()->index(40, 0));
        rows()->verticalScrollBar()->setValue(25);
    }
    void require_place(const char* when) const
    {
        const auto what = QString("%1: page %2, rows %3 visible %4, top %5, row %6, banner [%7]").arg(when).arg(window->size())
            .arg(rows()->model()->rowCount()).arg(rows()->isVisible()).arg(rows()->verticalScrollBar()->value())
            .arg(rows()->currentIndex().row()).arg(banner()) +
            QString(", symbol gone %1, pairing %2, object gone %3").arg(shows("workspaceSymbolGone"))
                .arg(shows("pairCandidateHeading")).arg(shows("workspaceObjectGone"));
        ws::require(window->size() == DiffWorkspace::Symbol && rows()->isVisible() && rows()->model()->rowCount() == instructions + 1 &&
                        rows()->verticalScrollBar()->value() == 25 && rows()->currentIndex().row() == 40 &&
                        !shows("workspaceSymbolGone") && !shows("pairCandidateHeading") && !shows("workspaceObjectGone"),
                    qPrintable(what));
    }
    // Nothing that reads the object, or changes the mapping from its scores, is offered for the old diff.
    void require_not_current() const
    {
        ws::require(!Probe::applied_generation(*window->symbol_page()), "The old diff counts as current");
        for (const auto* action : {"diffApplyNames", "diffRename"})
            if (const auto* offered = find<QAction>(action))
                ws::require(!offered->isEnabled(), action);
        for (const auto* button : {"diffRememberPair", "diffManageMasks"})
            if (const auto* offered = find<QPushButton>(button))
                ws::require(!offered->isEnabled(), button);
        const auto facts = tree_object().data(ObjectTreeModel::FactsRole).toJsonObject();
        ws::require(facts["missing"].toBool() || facts["unreadable"].toBool() || facts.contains("writing_problem"),
                    qPrintable("The tree does not say that the object cannot be compared: " +
                                       QString("problem %1, status %2, frame pending %3, exists %4").arg(facts["writing_problem"].toString(),
                                           find<QLabel>("imageDiffStatus")->text(),
                                           QString::fromUtf8(QJsonDocument(window->frame()->document["writing_inputs"].toArray()).toJson(QJsonDocument::Compact)))
                                           .arg(fs::exists(object))));
        ws::require(!window->project_page()->row_edit_problem(row(), false).isEmpty(), "The old row can be paired");
    }
    void capture(const char* name) const
    {
        const auto folder = qEnvironmentVariable("DIFFZILLA_FAILED_BUILD_CAPTURES");
        if (folder.isEmpty())
            return;
        QCoreApplication::processEvents();
        ws::require(window->grab().save(folder + "/" + name + "-" + qEnvironmentVariable("DIFFZILLA_THEME", "light") + ".png"),
                    "The capture was not saved");
    }
};
void buttons()
{
    QTest::addColumn<int>("button");
    QTest::addColumn<bool>("peer");
    QTest::newRow("header") << 0 << true;
    QTest::newRow("panel") << 1 << true;
    // With no other object, a comparison of the folder finds nothing at all.
    QTest::newRow("header, only object") << 0 << false;
    QTest::newRow("panel, only object") << 1 << false;
}
template <class Run> void guarded(Run run)
{
    try { run(); } catch (const std::exception& error) { QFAIL(error.what()); }
}
} // namespace
class GuiFailedBuildTests final : public QObject
{
    Q_OBJECT
  private slots:
    void a_failed_build_leaves_the_diff_where_it_was_data() { buttons(); }
    void a_failed_build_leaves_the_diff_where_it_was()
    {
        QFETCH(int, button);
        QFETCH(bool, peer);
        guarded([&] {
            const auto from = static_cast<Button>(button);
            Fixture f(peer);
            f.open();
            f.place();
            const auto score = f.tree_object().data(ObjectTreeModel::ScoreRole);
            QVERIFY(score.isValid());
            f.failing();
            f.build(from);
            f.require_place("at once");
            f.settle();
            f.require_place("after the failed build");
            f.require_not_current();
            QVERIFY2(f.banner().contains("The build failed and item.obj is missing. This diff is from before the build."), qPrintable(f.banner()));
            QVERIFY2(f.banner().contains("error C2065: 'count'"), qPrintable(f.banner()));
            QVERIFY(f.shows("diffBannerOutput"));
            QCOMPARE(f.tree_object().data(ObjectTreeModel::ScoreRole), score);
            QVERIFY(f.tree_object().data(ObjectTreeModel::OutOfDateRole).toBool() ||
                    f.tree_object().data(Qt::ToolTipRole).toString().contains("missing"));
            if (button == 0 && peer) f.capture("failed");
            f.build(from);
            f.require_place("second build, at once");
            f.settle();
            f.require_place("after the second failed build");
            f.require_not_current();
            f.good("Entry", body(9));
            f.build(from);
            f.settle();
            f.require_place("after a good build");
            QVERIFY(Probe::applied_generation(*f.window->symbol_page()));
            QCOMPARE(f.banner(), QString{});
            QVERIFY(!f.tree_object().data(ObjectTreeModel::FactsRole).toJsonObject().contains("writing_problem"));
            QVERIFY(!f.row().contains("writing_problem"));
            QVERIFY(f.row()["strict_percent"].toDouble() < 100.0);
            // Read whole, the object really does not have the function.
            f.good("Renamed", body(9));
            f.build(from);
            f.settle();
            QTRY_VERIFY_WITH_TIMEOUT(f.shows("pairCandidateHeading"), wait_limit);
            QVERIFY(!f.rows()->isVisible());
            f.good("Entry", body(9));
            f.build(from);
            f.settle();
            QTRY_VERIFY_WITH_TIMEOUT(f.rows()->isVisible() && !f.shows("pairCandidateHeading"), wait_limit);
            QVERIFY(!f.shows("workspaceObjectGone"));
        });
    }
    void a_good_build_with_more_rows_shows_the_same_instructions()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            const auto shown = [&](int row) {
                QStringList cells;
                for (int column = 0; column < f.rows()->model()->columnCount(); ++column)
                    cells << f.rows()->model()->index(row, column).data().toString();
                return cells.join(' ');
            };
            QVERIFY2(shown(40).contains("0x28"), qPrintable(shown(40)));
            QVERIFY2(shown(25).contains("0x19"), qPrintable(shown(25)));
            f.failing();
            f.build(Button::Header);
            f.settle();
            f.require_place("before the longer function");
            // Three instructions more at the start of the rebuilt function.
            auto longer = body();
            longer.insert(longer.begin(), 3, std::byte{0x90});
            f.good("Entry", longer);
            f.build(Button::Header);
            f.settle();
            QVERIFY(Probe::applied_generation(*f.window->symbol_page()));
            QCOMPARE(f.rows()->model()->rowCount(), instructions + 4);
            const auto top = f.rows()->verticalScrollBar()->value(), current = f.rows()->currentIndex().row();
            QVERIFY2(shown(top).contains("0x19"), qPrintable(QString("top %1: %2").arg(top).arg(shown(top))));
            QVERIFY2(shown(current).contains("0x28"), qPrintable(QString("row %1: %2").arg(current).arg(shown(current))));
        });
    }
    void a_deleted_object_leaves_the_diff_where_it_was()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            fs::remove(f.object);
            QTRY_VERIFY_WITH_TIMEOUT(f.banner().contains("missing"), 8000);
            f.settle();
            f.require_place("deleted");
            f.require_not_current();
            QVERIFY2(f.banner().contains("one/item.obj is missing from your objects folder."), qPrintable(f.banner()));
            QVERIFY2(f.banner().contains("This diff is the comparison from "), qPrintable(f.banner()));
            QVERIFY(!f.banner().contains("build failed"));
            f.capture("deleted");
            // A refresh by hand does not close the open object.
            f.find<QAction>("imageDiffRefreshAction")->trigger();
            f.settle();
            f.require_place("deleted, refreshed");
            // Clicking the function in its object's list goes back to its diff.
            f.window->set_size(DiffWorkspace::Object);
            f.settle();
            auto* list = f.find<QTreeView>("workspaceObjectRows");
            const auto entry = list->model()->match(list->model()->index(0, 1), Qt::DisplayRole, "Entry", 1,
                                                    Qt::MatchContains | Qt::MatchRecursive);
            QVERIFY(!entry.isEmpty());
            list->setCurrentIndex(entry.front());
            list->setFocus();
            QTest::keyClick(list, Qt::Key_Return);
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QVERIFY(f.rows()->isVisible());
            f.write(f.object, "Entry", body(9));
            QTRY_VERIFY_WITH_TIMEOUT(Probe::applied_generation(*f.window->symbol_page()) && f.banner().isEmpty(), wait_limit);
            f.settle();
            f.require_place("back");
        });
    }
    // The Symbol page is not in front when the build ends, so it does not find out itself.
    void other_pages_name_a_missing_object_while_diffzilla_has_focus()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.window->set_size(DiffWorkspace::Project);
            f.failing();
            QSignalSpy finished(f.panel, &BuildPanel::finished);
            f.press(Button::Header);
            wait_for([&] { ws::active(); return finished.count() == 1; }, "The build did not finish");
            f.settle();
            QCOMPARE(f.window->size(), DiffWorkspace::Project);
            QVERIFY(f.window->findChild<QWidget*>("diffChipStale")->isHidden());
            const auto* pill = f.window->findChild<QToolButton*>("workspace_diffChipStale");
            QVERIFY(pill && pill->isVisible());
            QCOMPARE(pill->text(), QString("one/item.obj: missing"));
            QVERIFY2(pill->toolTip().contains("missing from your objects folder"), qPrintable(pill->toolTip()));
            f.window->set_size(DiffWorkspace::Symbol);
            f.settle();
            QVERIFY(!pill->isVisible());
        });
    }
    void other_pages_do_not_lose_a_missing_object()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.window->set_size(DiffWorkspace::Object);
            const auto rows = f.find<QTreeView>("workspaceObjectRows")->model()->rowCount();
            const auto before = f.window->frame()->document["summary"].toObject();
            f.failing();
            f.build(Button::Header);
            f.settle();
            QCOMPARE(f.window->size(), DiffWorkspace::Object);
            QVERIFY(!f.shows("workspaceObjectGone"));
            QCOMPARE(f.find<QTreeView>("workspaceObjectRows")->model()->rowCount(), rows);
            QVERIFY(f.find<QToolButton>("workspaceSize1")->isEnabled());
            f.require_not_current();
            f.capture("object-page");
            f.window->set_size(DiffWorkspace::Project);
            f.settle();
            const auto after = f.window->frame()->document["summary"].toObject();
            QCOMPARE(after["matched"], before["matched"]);
            QCOMPARE(after["differing"], before["differing"]);
            QCOMPARE(f.window->frame()->document["inputs"].toArray().size(), 2);
            QVERIFY2(f.pills().contains("one/item.obj: missing") && !f.pills().join('|').contains("changed"), qPrintable(f.pills().join('|')));
            f.capture("project-page");
            // The change since the last build is measured from the last comparison that had the object.
            f.good("Entry", body(-1));
            f.build(Button::Header);
            f.settle();
            QVERIFY(f.tree_object().data().toString().size());
            QCOMPARE(f.row()["strict_percent"].toDouble(), 100.0);
            QVERIFY2(f.row().contains("previous_strict_percent") || !f.window->frame()->document["changes"].isNull(), "No history");
        });
    }
    void a_refresh_by_hand_drops_other_missing_objects()
    {
        guarded([&] {
            Fixture f;
            f.open();
            fs::remove(f.objects / "two/other.obj");
            f.settle();
            QCOMPARE(f.row("Second")["missing"].toBool(), true);
            f.window->set_size(DiffWorkspace::Project);
            f.find<QAction>("imageDiffRefreshAction")->trigger();
            f.settle();
            QVERIFY(f.row("Second").isEmpty());
            QCOMPARE(f.window->frame()->document["inputs"].toArray().size(), 1);
        });
    }
    void a_failed_build_does_not_stop_the_totals()
    {
        guarded([&] {
            Fixture f;
            f.open();
            const QJsonValue functions = f.summary()["measured"].toObject()["functions"];
            QCOMPARE(functions.toInteger(), 2);
            QCOMPARE(f.summary()["measured"].toObject()["confirmed"].toInteger(), 1);
            const auto before = f.summary();
            const auto counts = f.workspace_counts();
            f.failing();
            f.build(Button::Header);
            f.settle();
            // Every total is as it was with the object.
            for (const auto* key : {"measured", "measured_data", "may_change", "matched", "differing", "paired", "below_full", "not_built"})
                QCOMPARE(f.summary()[key], before[key]);
            QCOMPARE(f.summary()["not_in_any_object"].toObject()["count"], before["not_in_any_object"].toObject()["count"]);
            QCOMPARE(f.workspace_counts(), counts);
            // A good build of another object counts although this one is still missing.
            auto changed = second_body;
            changed[1] = std::byte{8};
            write_object(f.next, "Second", changed);
            f.commands("copy /y " + f.native(f.next) + " " + f.native(f.other) + " >nul\n");
            f.build(Button::Header);
            f.settle();
            QCOMPARE(f.row("Entry")["missing"].toBool(), true);
            QCOMPARE(f.summary()["measured"].toObject()["functions"], functions);
            QCOMPARE(f.summary()["measured"].toObject()["confirmed"].toInteger(), 0);
            QCOMPARE(f.summary()["matched"].toInteger(), 0);
            QCOMPARE(f.summary()["differing"].toInteger(), 2);
            QVERIFY(f.summary()["measured"].toObject()["match_percent"].toDouble() < before["measured"].toObject()["match_percent"].toDouble());
            f.window->set_size(DiffWorkspace::Project);
            f.settle();
            QVERIFY(f.find<QLabel>("summaryOutOfDate")->text().contains("Totals include one object with scores out of date."));
            QCOMPARE(f.find<QLabel>("imageDiffCountChip_missing_inputs")->text(), QString("1 object missing"));
            // Its function is still one of those closest to done, and another comparison is not what it needs.
            const auto* closest = f.find<QListWidget>("summaryClosest");
            QStringList listed;
            for (int n = 0; n < closest->count(); ++n)
                listed << closest->item(n)->text();
            QCOMPARE(listed.filter("one/item.obj").size(), 1);
            QVERIFY2(listed.filter("one/item.obj").first().startsWith("Entry  ·  ") &&
                         listed.filter("one/item.obj").first().endsWith("%  ·  out of date"), qPrintable(listed.join('\n')));
            QCOMPARE(f.find<QTableView>("workspaceMissingRanges")->toolTip(),
                     QString("Ranges are not complete. one/item.obj is missing. Build it to update them."));
            f.capture("closest");
        });
    }
    void a_symbol_removed_from_the_mapping_leaves_a_missing_object()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            f.failing();
            f.build(Button::Header);
            f.settle();
            const auto before = f.row("Entry");
            const auto counts = f.workspace_counts();
            const QJsonValue measured = f.summary()["measured"];
            QVERIFY(before["strict_percent"].isDouble());
            f.context->session().delete_symbol("entry");
            f.settle();
            f.refresh();
            QVERIFY(f.row("Entry").isEmpty());
            f.require_place("symbol removed");
            QVERIFY2(f.banner().contains("The mapping no longer has this symbol."), qPrintable(f.banner()));
            // Another comparison without the symbol does not lose its last score.
            f.context->session().undo();
            f.settle();
            QCOMPARE(f.row("Entry")["strict_percent"], before["strict_percent"]);
            QVERIFY(f.row("Entry")["missing"].toBool());
            QCOMPARE(f.workspace_counts(), counts);
            QCOMPARE(f.summary()["measured"], measured);
            int in_object = 0;
            for (const auto& value : f.window->frame()->document["inputs"].toArray())
                if (const auto input = value.toObject(); input["path"].toString() == f.name())
                    for (const auto& index : input["figures"].toObject()["workspace"].toObject()["code"].toObject()["rows"].toArray())
                        in_object += f.window->frame()->symbols[index.toInteger()].toObject()["name"] == "Entry";
            QCOMPARE(in_object, 1);
            f.require_place("deletion undone");
        });
    }
    void a_refresh_after_a_failed_build_drops_what_was_missing_before()
    {
        guarded([&] {
            Fixture f;
            f.open();
            fs::remove(f.other);
            f.settle();
            QVERIFY(f.row("Second")["missing"].toBool());
            f.failing();
            f.build(Button::Header);
            f.settle();
            QVERIFY(f.row("Second")["missing"].toBool() && f.row("Entry")["missing"].toBool());
            QCOMPARE(f.window->frame()->document["inputs"].toArray().size(), 2);
            f.refresh();
            QVERIFY(f.row("Second").isEmpty());
            QVERIFY(f.row("Entry")["missing"].toBool());
            f.require_not_current();
        });
    }
    void other_functions_of_a_missing_object_say_why_they_do_not_open()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            f.failing();
            f.build(Button::Header);
            f.settle();
            // Another function replaces the diff, and the missing object's own row says why it opens nothing.
            const auto frame = f.window->frame();
            QVERIFY(f.window->open_row(f.context->project_scores()->row(frame, f.row("Second"))));
            f.settle();
            auto* tree = f.find<QTreeView>("workspaceTree");
            const auto item = static_cast<ObjectTreeFilter*>(tree->model())->mapFromSource(f.tree_object());
            QVERIFY(item.isValid());
            emit tree->activated(item);
            auto* rows = f.find<QTreeView>("workspaceObjectRows");
            QModelIndex entry;
            for (int group = 0; group < rows->model()->rowCount(); ++group)
                for (int n = 0; n < rows->model()->rowCount(rows->model()->index(group, 0)); ++n)
                    if (const auto index = rows->model()->index(n, 0, rows->model()->index(group, 0));
                        index.data(Qt::UserRole).toJsonObject()["name"] == "Entry")
                        entry = index;
            QVERIFY(entry.isValid());
            rows->setCurrentIndex(entry);
            f.find<QAction>("workspaceObjectOpen")->trigger();
            QCOMPARE(f.window->size(), DiffWorkspace::Object);
            const auto* notice = f.find<QLabel>("workspaceRowNotice");
            QVERIFY(notice && notice->isVisible());
            QCOMPARE(notice->text(), QString("The diff of Entry cannot be opened. one/item.obj is missing from your objects folder. "
                                             "Build it to compare it again."));
            f.capture("row-of-missing-object");
            for (const auto* action : {"workspaceObjectPair", "workspaceObjectApplyName", "workspaceObjectOwn"})
                QVERIFY2(!f.find<QAction>(action)->isEnabled(), action);
            QVERIFY(f.window->open_row(f.context->project_scores()->row(f.window->frame(), f.row("Second"))));
            QVERIFY(!notice->isVisible());
        });
    }
    void a_function_that_moved_is_offered_where_it_is_now()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            write_object(f.next, {{"Second", second_body}, {"Entry", body(9)}});
            f.commands("copy /y " + f.native(f.next) + " " + f.native(f.other) + " >nul\ndel " + f.native(f.object) + "\n");
            f.build(Button::Header);
            f.settle();
            f.require_place("moved");
            int listed = 0;
            for (const auto& value : f.window->frame()->symbols)
                listed += value.toObject()["name"] == "Entry" && value.toObject()["base_symbol_index"].isDouble();
            QCOMPARE(listed, 1);
            QCOMPARE(f.summary()["measured"].toObject()["functions"].toInteger(), 2);
            QVERIFY2(f.banner().contains("This function is in two/other.obj now."), qPrintable(f.banner()));
            auto* open = f.find<QPushButton>("diffBannerElsewhere");
            QVERIFY(open && open->isVisible());
            QCOMPARE(open->text(), QString("Open in two/other.obj"));
            f.capture("moved");
            open->click();
            f.settle();
            QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
            QVERIFY(Probe::applied_generation(*f.window->symbol_page()));
            QCOMPARE(f.banner(), QString{});
            QCOMPARE(f.window->symbol_page()->property("projectRowFacts").toJsonObject()["input"].toString(), QString("two/other.obj"));
        });
    }
    void another_object_with_the_same_function_does_not_replace_a_missing_one()
    {
        guarded([&] {
            Fixture f;
            write_object(f.other, {{"Second", second_body}, {"Entry", body(9)}});
            f.refresh();
            f.open();
            f.place();
            const auto before = f.summary();
            const auto path = f.window->symbol_page()->property("projectRowFacts").toJsonObject()["input"].toString();
            f.object = f.objects / native_path(path);
            f.failing();
            f.build(Button::Header);
            f.settle();
            f.require_place("one of two objects missing");
            QVERIFY(!f.shows("diffBannerElsewhere"));
            QCOMPARE(f.summary()["measured"].toObject()["functions"], before["measured"].toObject()["functions"]);
            QCOMPARE(f.window->frame()->document["inputs"].toArray().size(), 2);
            // Deleting the symbol and undoing that brings back the row of the missing object too.
            const auto rows = [&] {
                int found = 0;
                for (const auto& value : f.window->frame()->symbols)
                    found += value.toObject()["name"] == "Entry" && value.toObject()["input"].toString() == path;
                return found;
            };
            QCOMPARE(rows(), 1);
            f.context->session().delete_symbol("entry");
            f.settle();
            QCOMPARE(rows(), 0);
            f.context->session().undo();
            f.settle();
            QCOMPARE(rows(), 1);
            QCOMPARE(f.summary()["measured"].toObject()["functions"], before["measured"].toObject()["functions"]);
        });
    }
    void a_deleted_objects_folder_leaves_the_diff_where_it_was()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            f.commands("rmdir /s /q " + f.native(f.objects) + "\necho unit.cpp(12) : error C2065: 'count': undeclared identifier\nexit /b 2\n");
            f.build(Button::Header);
            f.settle();
            f.require_place("no folder");
            QVERIFY(!fs::exists(f.objects));
            QVERIFY2(f.banner().contains("The build failed and item.obj is missing. This diff is from before the build."), qPrintable(f.banner()));
            QVERIFY2(!f.banner().contains("Cannot watch") && !f.banner().contains("Comparing"), qPrintable(f.banner()));
            QVERIFY2(!f.project_banner().contains("Cannot watch") && f.project_banner().contains("does not exist"), qPrintable(f.project_banner()));
            f.capture("no-folder");
            fs::create_directories(f.objects / "one");
            fs::create_directories(f.objects / "two");
            write_object(f.other, "Second", second_body);
            f.good("Entry", body(9));
            f.build(Button::Header);
            f.settle();
            f.require_place("folder back");
            QCOMPARE(f.project_banner(), QString{});
            QVERIFY(Probe::applied_generation(*f.window->symbol_page()));
            QCOMPARE(f.banner(), QString{});
        });
    }
    void another_mapping_while_the_object_is_missing_does_not_leave_the_page_stale()
    {
        guarded([&] {
            Fixture f;
            f.open();
            auto* source = f.window->symbol_page()->findChild<QComboBox*>("diffTargetSource");
            QVERIFY(source);
            f.failing();
            f.build(Button::Header);
            f.settle();
            source->setCurrentIndex(1);
            f.settle();
            f.good("Entry", body(9));
            f.build(Button::Header);
            f.settle();
            source->setCurrentIndex(0);
            f.settle();
            QTRY_VERIFY_WITH_TIMEOUT(Probe::applied_generation(*f.window->symbol_page()), wait_limit);
            QCOMPARE(f.banner(), QString{});
        });
    }
    void a_failed_build_is_reported_once()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            f.failing();
            f.build(Button::Header);
            f.settle();
            QCOMPARE(f.notice(), QString{});
            QVERIFY(f.shows("diffBannerOpenError") && f.shows("diffBannerOutput") && f.shows("diffBannerCopyLog"));
            QVERIFY(!f.shows("diffBannerOptions"));
            QVERIFY(f.shows("diffChipStale") && !f.shows("diffChipObjectChanged"));
            QVERIFY(f.find<QLabel>("diffChipStale")->toolTip().contains("one/item.obj is missing"));
            for (const auto* action : {"diffPairDefinition", "diffWeakDeclaration", "diffWeakDecisions", "diffUnitWeak"})
                if (const auto* offered = f.find<QAction>(action)) QVERIFY2(!offered->isEnabled(), action);
            f.window->set_size(DiffWorkspace::Project);
            f.settle();
            QCOMPARE(f.notice(), QString("Build failed with exit code 2. 1 object is missing; its last scores are shown."));
            QVERIFY2(f.pills().contains("one/item.obj: missing"), qPrintable(f.pills().join('|')));
            QVERIFY2(!f.pills().join('|').contains("object changed") && !f.pills().join('|').contains("build failed"), qPrintable(f.pills().join('|')));
            // With every object missing, the notice counts them all.
            f.commands("del " + f.native(f.other) + "\nexit /b 2\n");
            f.build(Button::Header);
            f.settle();
            QCOMPARE(f.notice(), QString("Build failed with exit code 2. 2 objects are missing; their last scores are shown."));
        });
    }
    void a_long_error_does_not_widen_the_window()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.commands("del " + f.native(f.object) + "\necho unit.cpp(12) : error C2664: " + std::string(600, 'x') + "\nexit /b 2\n");
            f.build(Button::Header);
            f.settle();
            const auto* banner = f.window->symbol_page()->findChild<QWidget*>("diffBanner");
            QVERIFY(banner && banner->isVisible());
            QVERIFY(f.banner().size() < 300);
            QVERIFY(banner->toolTip().contains(QString(600, 'x')));
            const auto* button = f.find<QPushButton>("diffBannerOutput");
            const auto* message = banner->findChild<QLabel*>();
            QVERIFY(message && button->mapTo(banner, QPoint()).x() >= message->geometry().right());
            QVERIFY(banner->minimumSizeHint().width() < 500);
            f.window->resize(700, 640);
            f.settle();
            f.capture("narrow");
            // Too narrow for both side by side, the buttons go under the message.
            QWidget host;
            host.resize(1600, 600);
            host.show();
            SetupBanner narrow("narrowBanner", &host);
            auto* action = new QPushButton("Show build output", &narrow);
            narrow.add_button(action);
            narrow.set_message(f.banner());
            narrow.show();
            const auto width = narrow.minimumSizeHint().width();
            narrow.resize(4 * width, 200);
            QTRY_VERIFY(action->x() > narrow.findChild<QLabel*>()->geometry().right());
            narrow.resize(width + 10, 400);
            QTRY_VERIFY(action->y() > narrow.findChild<QLabel*>()->geometry().bottom());
        });
    }
    void project_defaults_do_not_lose_the_last_scores()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            f.failing();
            f.build(Button::Header);
            f.settle();
            QVERIFY(!f.window->symbol_page()->findChild<QPushButton*>("diffRememberPreferences")->isEnabled());
            auto* defaults = f.window->findChild<QPushButton*>("imageDiffSaveDefaults");
            QVERIFY(defaults && defaults->isEnabled());
            defaults->click();
            f.settle();
            QVERIFY(!f.row("Entry").isEmpty());
            f.require_place("project defaults saved");
        });
    }
    void a_build_on_a_source_change_that_fails_leaves_the_diff_where_it_was()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            f.failing();
            f.find<QAction>("diffBuildPanelAction")->trigger();
            auto* watch = f.panel->findChild<QCheckBox*>("buildOnSourceChange");
            QVERIFY(watch->isEnabled());
            watch->setChecked(true);
            QTRY_VERIFY_WITH_TIMEOUT(f.panel->watching_sources(), wait_limit);
            QSignalSpy finished(f.panel, &BuildPanel::finished);
            std::ofstream(f.source, std::ios::app) << "// edited\n";
            QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, wait_limit);
            f.settle();
            f.require_place("failed build on a source change");
            f.require_not_current();
            f.good("Entry", body(9));
            const auto watched = [&] { return f.panel->findChild<QLabel*>("diffBuildStatus")->text(); };
            QTRY_VERIFY2_WITH_TIMEOUT(watch->isChecked() && f.panel->watching_sources(), qPrintable(watched()), wait_limit);
            std::ofstream(f.source, std::ios::app) << "// edited again\n";
            QTRY_VERIFY2_WITH_TIMEOUT(finished.count() == 2, qPrintable(watched()), wait_limit);
            f.settle();
            f.require_place("good build on a source change");
            QVERIFY(Probe::applied_generation(*f.window->symbol_page()));
        });
    }
    void a_comparison_that_starts_before_the_project_follows_the_open_object()
    {
        guarded([&] {
            Fixture f;
            f.open();
            auto* status = f.window->project_page()->findChild<QLabel*>("imageDiffStatus");
            bool overtaken = false;
            const auto connection = connect(f.context->project_scores().get(), &ProjectScores::changed, f.window.get(), [&] {
                if (overtaken || !status->text().startsWith("Open object compared.")) return;
                overtaken = true;
                // Queued ahead of the step that compares the project next.
                QTimer::singleShot(0, f.window.get(), [&] { f.find<QAction>("imageDiffRefreshAction")->trigger(); });
            });
            f.write(f.object, "Entry", body(9));
            QTRY_VERIFY_WITH_TIMEOUT(overtaken, wait_limit);
            disconnect(connection);
            f.settle();
            QVERIFY(Probe::applied_generation(*f.window->symbol_page()));
        });
    }
    void an_object_rewritten_twice_while_inactive_is_compared_both_times()
    {
        guarded([&] {
            Fixture f;
            f.open();
            const auto restore = qScopeGuard([] { ws::active(); });
            const auto project_frame = f.window->frame();
            ws::active(Qt::ApplicationInactive);
            const auto compared = [&] {
                return Probe::applied_generation(*f.window->symbol_page()) && f.banner().isEmpty() && Probe::idle(*f.window->project_page()) &&
                       Probe::idle(*f.window->symbol_page());
            };
            QString last = Probe::project_row(*f.window->symbol_page())->facts["strict_percent"].toVariant().toString();
            for (int n = 1; n <= 3; ++n) {
                // Each write has one more instruction as in the original, so its score differs from the one before.
                auto code = body(-1);
                for (int at = n; at < 4; ++at)
                    code[static_cast<std::size_t>(at * 5 + 1)] = std::byte{0x55};
                f.write(f.object, "Entry", code);
                const auto score = [&] { return Probe::project_row(*f.window->symbol_page())->facts["strict_percent"].toVariant().toString(); };
                QTRY_VERIFY2_WITH_TIMEOUT(score() != last && compared(),
                                          qPrintable(QString("write %1: %2 | %3").arg(n).arg(f.banner(), Probe::state(*f.window->project_page()))), wait_limit);
                last = score();
                // The project waits for the user to come back.
                QTest::qWait(1000);
                QVERIFY(compared());
                QCOMPARE(f.window->frame(), project_frame);
            }
            ws::active();
            f.settle();
            QVERIFY(f.window->frame() != project_frame);
            QVERIFY(compared());
        });
    }
    void a_quickly_rewritten_object_is_compared_in_the_end()
    {
        guarded([&] {
            // Each write arrives while the comparison of the one before it is under way, at another point each time.
            // While another application has focus, only the open object is compared. DIFFZILLA_REWRITE_ROUNDS repeats
            // this for a stress run.
            const int rounds = std::max(12, qEnvironmentVariableIntValue("DIFFZILLA_REWRITE_ROUNDS"));
            Fixture f;
            f.open();
            const auto restore = qScopeGuard([] { ws::active(); });
            const auto& project = *f.window->project_page();
            const auto& page = *f.window->symbol_page();
            // diffzilla can have the object open for a moment, as it can while a compiler writes it.
            QString refused;
            const auto rewrite = [&](int changed) {
                try { f.write(f.object, "Entry", body(changed)); return true; }
                catch (const std::exception& error) {
                    std::error_code reason;
                    fs::last_write_time(f.object, reason);
                    refused = QString("%1, %2").arg(error.what(), QString::fromStdString(reason.message()));
                    return false;
                }
            };
            for (int round = 0; round < rounds; ++round) {
                const bool inactive = round % 2;
                ws::active(inactive ? Qt::ApplicationInactive : Qt::ApplicationActive);
                for (int n = 0; n < 6; ++n) {
                    std::error_code busy;
                    if (n % 3 == 2)
                        fs::remove(f.object, busy);
                    rewrite(n + round % 7);
                    if (!QTest::qWaitFor([&] { return !Probe::idle(project); }, 1000))
                        continue;
                    QTest::qWait((n * 37 + round * 13) % 120);
                }
                // Not QTRY_VERIFY, which would write again after a successful write.
                QVERIFY2(QTest::qWaitFor([&] { return rewrite(9); }, wait_limit), qPrintable(refused));
                QTRY_VERIFY2_WITH_TIMEOUT(Probe::applied_generation(page) && f.banner().isEmpty() && Probe::idle(project) &&
                                              (inactive || !project.comparison_queued_or_running()),
                                          qPrintable(QString("round %1: %2 %3 | %4").arg(round).arg(f.banner(), Probe::state(project), Probe::state(page))), wait_limit);
            }
        });
    }
    void a_cancelled_build_leaves_the_diff_where_it_was()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            const auto started = f.base / "started.txt";
            f.commands("del " + f.native(f.object) + "\necho x>" + f.native(started) + "\nping -n 60 127.0.0.1 >nul\n");
            QSignalSpy finished(f.panel, &BuildPanel::finished);
            f.press(Button::Header);
            QTRY_VERIFY_WITH_TIMEOUT(fs::exists(started), wait_limit);
            QTest::qWait(500);
            f.require_place("while the build runs");
            f.panel->findChild<QPushButton*>("cancelDiffBuild")->click();
            QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, wait_limit);
            f.settle();
            f.require_place("cancelled");
            f.require_not_current();
            QVERIFY2(f.banner().contains("The build was cancelled and item.obj is missing."), qPrintable(f.banner()));
            f.capture("cancelled");
        });
    }
    void a_slow_write_leaves_the_diff_where_it_was()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            const auto started = f.base / "started.txt", release = f.base / "release.txt";
            f.good("Entry", body(9));
            f.commands("echo partial>" + f.native(f.object) + "\necho x>" + f.native(started) + "\n:wait\nif exist " + f.native(release) +
                       " goto ready\nping -n 2 127.0.0.1 >nul\ngoto wait\n:ready\ncopy /y " + f.native(f.next) + " " + f.native(f.object) + " >nul\n");
            QSignalSpy finished(f.panel, &BuildPanel::finished);
            f.press(Button::Panel);
            QTRY_VERIFY_WITH_TIMEOUT(fs::exists(started), wait_limit);
            QTest::qWait(2000);
            f.require_place("while the object is written");
            f.capture("building");
            std::ofstream(release) << "go";
            QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, wait_limit);
            f.settle();
            f.require_place("written");
            QVERIFY(Probe::applied_generation(*f.window->symbol_page()));
        });
    }
    void an_unreadable_object_leaves_the_diff_where_it_was()
    {
        guarded([&] {
            Fixture f;
            f.open();
            f.place();
            f.commands("echo partial>" + f.native(f.object) + "\necho unit.cpp(12) : fatal error C1001: internal compiler error\nexit /b 2\n");
            f.build(Button::Header);
            f.settle();
            f.require_place("unfinished object");
            QTest::qWait(3500); // After 3 seconds the file counts as unreadable, not as unfinished.
            f.find<QAction>("imageDiffRefreshAction")->trigger();
            f.settle();
            f.require_place("unreadable object");
            f.require_not_current();
            QVERIFY2(f.banner().contains("The build failed. This diff is from before the build."), qPrintable(f.banner()));
            f.capture("unreadable");
            f.good("Entry", body(9));
            f.build(Button::Header);
            f.settle();
            f.require_place("readable again");
        });
    }
    void a_library_that_is_missing_leaves_the_diff_where_it_was()
    {
        guarded([&] {
            Fixture f(true, true);
            f.open();
            f.place();
            QVERIFY(f.row()["member_identity"].isString());
            f.failing();
            f.build(Button::Header);
            f.settle();
            f.require_place("library missing");
            f.require_not_current();
            // The rebuilt member has another identity; the open function follows it by the member's name.
            f.good("Entry", body(9));
            f.build(Button::Header);
            f.settle();
            f.require_place("library back");
            QVERIFY(Probe::applied_generation(*f.window->symbol_page()));
        });
    }
};
int main(int argc, char** argv)
{
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    QTemporaryDir preferences;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, preferences.path());
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("failed-build");
    if (qEnvironmentVariableIsSet("DIFFZILLA_THEME"))
        apply_theme(qEnvironmentVariable("DIFFZILLA_THEME"));
    GuiFailedBuildTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_failed_build_tests.moc"
