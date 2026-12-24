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
#include <QDockWidget>
#include <QLabel>
#include <QPushButton>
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
void write_bytes(const fs::path& file, const auto& bytes)
{
    std::ofstream output(file, std::ios::binary | std::ios::trunc);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
void write_object(const fs::path& file, const char* name, const std::vector<std::byte>& code)
{
    const Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{code}};
    write_bytes(file, emit_coff(ExportPlan({section},
        {{"code", name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0},
          static_cast<std::uint32_t>(code.size())}}, {})).bytes);
}
struct Fixture
{
    QTemporaryDir directory;
    fs::path base = native_path(directory.path()), objects = base / "objects", object = objects / "one/item.obj",
             script = base / "build.cmd", next = base / "next.obj";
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
        const std::vector<std::byte> second{std::byte{0xb8}, std::byte{9}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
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
            "'\n" + (library ? std::string{} : "[units.unit]\nobject_path='one/item.obj'\n") + peer_unit}});
        const auto root = base / "project";
        save_project_new(project, root);
        write(object, "Entry", body());
        ws::previously_written(object);
        context->session().open(ws::path(root), ws::path(image_path));
        ws::wait([&] { return context->session().info().loaded && !context->session().busy(); }, "The project did not open");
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
        ws::wait([&] {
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
        ws::wait([&] { return rows()->model()->rowCount() >= instructions; }, "The diff did not open");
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
        ws::wait([&] { return finished.count() == 1; }, "The build did not finish");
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
            ws::wait([&] {
                return !context->session().busy() && !window->project_page()->comparison_queued_or_running() &&
                       Probe::idle(*window->project_page()) && Probe::store_idle(*window->project_page()) && output_reads().readers_idle();
            }, "The comparison did not settle");
        }
        QTest::qWait(200);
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
            QTRY_VERIFY_WITH_TIMEOUT(f.shows("pairCandidateHeading"), 5000);
            QVERIFY(!f.rows()->isVisible());
            f.good("Entry", body(9));
            f.build(from);
            f.settle();
            QTRY_VERIFY_WITH_TIMEOUT(f.rows()->isVisible() && !f.shows("pairCandidateHeading"), 5000);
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
            QTRY_VERIFY_WITH_TIMEOUT(Probe::applied_generation(*f.window->symbol_page()) && f.banner().isEmpty(), 10000);
            f.settle();
            f.require_place("back");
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
            QTRY_VERIFY_WITH_TIMEOUT(fs::exists(started), 10000);
            QTest::qWait(500);
            f.require_place("while the build runs");
            f.panel->findChild<QPushButton*>("cancelDiffBuild")->click();
            QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 10000);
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
            QTRY_VERIFY_WITH_TIMEOUT(fs::exists(started), 10000);
            QTest::qWait(2000);
            f.require_place("while the object is written");
            f.capture("building");
            std::ofstream(release) << "go";
            QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 10000);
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
