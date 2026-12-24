#include "../src/diff_ownership_range.hpp"
#include "../src/diff_image_store.hpp"
#include "../src/diff_replicated_adoption.hpp"
#include "../src/revision_editor.hpp"
#include "diff_replica_fixture.hpp"
#include "create_module_move_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diff_fixture.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "diff_ownership_range_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/relocation_conversion.hpp"
#include "gui/diff_chrome.hpp"
#include "gui/diff_workspace.hpp"
#include "gui/image_coverage_strip.hpp"
#include "gui/image_locations.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/pair_candidate_list.hpp"
#include "gui/project_context.hpp"
#include "gui/project_scores.hpp"
#include "gui/settings_window.hpp"
#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "gui_compare_access.hpp"
#include "output_reads.hpp"
#include "path_probe.hpp"
#include <cstdio>
#ifdef _WIN32
#include <share.h>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef pascal
#endif
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDockWidget>
#include <QFile>
#include <QFileDialog>
#include <QHeaderView>
#include <QHelpEvent>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSemaphore>
#include <QSettings>
#include <QSignalSpy>
#include <QTabBar>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QTreeWidget>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QToolButton>
#include <QToolTip>
#include <QTreeView>
#include <QtTest>
#include <functional>
namespace compare = diffzilla::testing::compare;
using namespace diffzilla;
using namespace diffzilla::gui;
namespace
{
std::atomic<unsigned> row_output_reads{0};
void count_row_output(detail::OutputRead, const std::filesystem::path&) { ++row_output_reads; }
void activation(Qt::ApplicationState state)
{
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, state));
}
ProjectSnapshot read_saved_snapshot(const std::filesystem::path& root)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;)
        try {
            return load_project_snapshot(root);
        } catch (const ProjectBusyError&) {
            if (std::chrono::steady_clock::now() >= deadline)
                throw;
            QTest::qWait(5);
        }
}
void select_unpaired(const compare::Access& window)
{
    auto* rows = window.findChild<QTableView*>("imageDiffSymbols");
    for (int n = 0; n < rows->model()->rowCount(); ++n)
        if (rows->model()->index(n, 1).data().toString() == "no pair") {
            rows->setCurrentIndex(rows->model()->index(n, 0));
            return;
        }
}
bool try_discovery(const compare::Access &window, QString *refusal = nullptr)
{
    auto *picker = window->findChild<QAction *>("imageDiffPairPicker");
    if (!picker->isEnabled())
        return false;
    bool accepted = false;
    QTimer::singleShot(0, window, [&] {
        auto *dialog = window->findChild<QDialog *>("diffPairDialog");
        if (!dialog)
            return;
        auto *button = dialog->findChild<QPushButton *>("pairDefineHere");
        if (button->isEnabled())
            button->click();
        accepted = !dialog->isVisible();
        if (refusal)
            *refusal = dialog->findChild<QLabel *>("pairSearchStatus")->text();
        if (!accepted)
            dialog->reject();
    });
    picker->trigger();
    return accepted;
}

QString path_text(const std::filesystem::path& path) { return QString::fromStdU16String(path.u16string()); }
compare::Access overview(MainWindow& mapper)
{
    mapper.findChild<QAction*>("showImageDiffAction")->trigger();
    activation(Qt::ApplicationActive);
    auto page = compare::project(mapper);
    if (page)
        if (auto* tabs = page.findChild<QTabBar*>("workspaceProjectTabs"))
            tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
    return page;
}
diff::ImageModeOptions cold_options(const ImageDiffFrame& frame)
{
    auto options = frame.options;
    options.comparison_cache.reset();
    options.comparison_work.reset();
    options.comparison_epoch.reset();
    options.comparison_revision.reset();
    options.normalization_cache.reset();
    options.normalization_epoch.reset();
    options.normalization_revision.reset();
    return options;
}
SymbolEdit rename_edit(std::string name)
{
    SymbolEdit e;
    e.symbol_id = "entry";
    e.name = text(name);
    e.contribution_id = "code";
    e.rva = Rva{0x1000};
    e.binding = SymbolBinding::External;
    e.kind = SymbolKind::Function;
    e.size = 6;
    return e;
}
} // namespace
class GuiImageDiffTests final : public QObject
{
    Q_OBJECT
  private slots:
    void settings_banner_keeps_reload_first_and_shows_all_problems() {
        QTemporaryDir directory;testing::DiffFixture f(native_path(directory.path()));
        std::string bytes;for(unsigned i=0;i<40;++i)bytes+="unknown_"+std::to_string(i)+"=true\n";
        f.project.diff_configuration=parse_diff_configuration({{"diff.toml",bytes}});
        const auto root=native_path(directory.path())/"many-problems";save_project_new(f.project,root);
        MainWindow mapper;mapper.open_project(path_text(root),path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        std::filesystem::create_directories(root/".local");{std::ofstream file(root/".local/diff.toml");file<<"source_folder='outside'\n";}
        mapper.session().check_external_changes(true);QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().local_stale&&!mapper.session().busy(),15000);
        auto* label=mapper.findChild<QLabel*>("externalChangeText");QVERIFY(label);
        QCOMPARE(label->text().section('\n',0,0),QString("This machine's settings changed on disk. [Reload them]"));
        QVERIFY(label->text().contains("and 37 more"));QVERIFY(label->text().split('\n').size()<=5);
        auto* all=mapper.findChild<QPushButton*>("settingsProblemsButton");QVERIFY(all);QVERIFY(!all->isHidden());
        QString full;
        all->click();
        auto *settings = mapper.findChild<QDialog *>("settingsWindow");
        QVERIFY(settings);
        auto *problems = settings->findChild<QLabel *>("settingsProblems");
        QVERIFY(problems);
        full = problems->text();
        QCOMPARE(full.split('\n', Qt::SkipEmptyParts).size(), 41);
        QVERIFY(full.section('\n', 0, 0).contains("changed on disk"));
        QVERIFY(full.contains("unknown_39"));
    }
    void library_path_problems_stay_visible_in_mapper_and_workspace()
    {
        QTemporaryDir directory;testing::DiffFixture f(native_path(directory.path()));
        const auto objects=native_path(directory.path())/"objects";std::filesystem::create_directory(objects);std::filesystem::copy_file(f.object_path,objects/"unit.obj");
        f.project.diff_configuration=parse_diff_configuration({{"diff.toml","schema_version=2\nobjects_folder='../objects'\nlibrary_paths=['../missing.lib']\n"}});
        const auto root=native_path(directory.path())/"library-settings";save_project_new(f.project,root);
        MainWindow mapper;mapper.open_project(path_text(root),path_text(f.image_path));QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        DiffWorkspace window(mapper.project_context(),{});window.show();activation(Qt::ApplicationActive);window.project_page()->open_root(path_text(objects));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.project_context()->project_scores()->frame() && mapper.project_context()->project_scores()->frame()->native_report && compare::WorkerProbe::idle(*window.project_page()),15000);
        auto* workspace=window.findChild<QLabel*>("workspaceDecisionWarnings");QVERIFY(workspace);QVERIFY(!workspace->isHidden());QVERIFY(workspace->text().contains("diff.toml line 3"));
        auto* notice=mapper.findChild<QWidget*>("externalChangeNotice");QVERIFY(notice);QVERIFY(!notice->isHidden());
        QVERIFY(mapper.findChild<QLabel*>("externalChangeText")->text().contains("Library path ../missing.lib was not found"));
        mapper.findChild<QPushButton *>("settingsProblemsButton")->click();
        auto *settings = mapper.findChild<QDialog *>("settingsWindow");
        QVERIFY(settings);
        QVERIFY(settings->findChild<QLabel *>("settingsProblems")
                    ->text()
                    .contains("Library path ../missing.lib was not found"));
        const auto frame = window.frame();
        const auto found = std::ranges::find_if(frame->symbols, [](const auto& entry) {
            return entry.toObject()["name"] == "Entry";
        });
        QVERIFY(found != frame->symbols.end());
        window.open_row(mapper.project_context()->project_scores()->row(frame, (*found).toObject()));
        QCOMPARE(window.size(), DiffWorkspace::Symbol);
        QVERIFY(workspace->isVisible());
        QVERIFY(workspace->text().contains("Library path ../missing.lib was not found"));
        window.set_size(DiffWorkspace::Object);
        QVERIFY(workspace->isVisible());
        QVERIFY(workspace->text().contains("Library path ../missing.lib was not found"));
    }
    void row_can_enable_masks_locally_after_image_ignored_them()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture f(native_path(directory.path()));
        DiffMask mask; mask.id = "reviewed-byte"; mask.image_sha256 = f.project.image.sha256;
        mask.unit = "unit"; mask.symbol = "entry"; mask.offset = 1; mask.size = 1; mask.note = "Reviewed immediate";
        f.project.diff_configuration = with_diff_mask({}, mask);
        f.root = native_path(directory.path()) / "local-masks"; save_project_new(f.project, f.root);
        auto bytes = read_binary(f.object_path); const auto object = diff::parse_coff(bytes);
        bytes[object.sections().front().raw_offset + 1] = std::byte{2}; testing::PdbDiffFixture::write(f.object_path, bytes);
        MainWindow mapper; mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto project = overview(mapper); project.open_input(path_text(f.object_path), "unit");
        auto* image_ignore = project.findChild<QCheckBox*>("imageDiffIgnoreMasks"); image_ignore->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && project.status()->text().startsWith("Ready:"), 15000);
        project.findChild<QAction*>("imageDiffOpenInDiff")->trigger(); auto symbol = compare::object(mapper);
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("strict"), 15000);
        auto* ignore = symbol.findChild<QCheckBox*>("diffIgnoreMasks"); QVERIFY(ignore && ignore->isChecked());
        const auto image_facts = project.rows()->model()->index(0, 0).data(Qt::UserRole).toJsonObject();
        row_output_reads = 0; detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        ignore->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("100.00% effective strict"), 15000);
        QVERIFY(image_ignore->isChecked());
        QCOMPARE(project.rows()->model()->index(0, 0).data(Qt::UserRole).toJsonObject(), image_facts);
        QCOMPARE(row_output_reads.load(), 0u); QVERIFY(!mapper.session().info().dirty);
    }
    void row_compare_options_are_local_without_reads()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()), true);
        fixture.project.symbols.back().name = "_MappedName";
        fixture.root = native_path(directory.path()) / "renamed";
        save_project_new(fixture.project, fixture.root);
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto project = overview(mapper);
        project.open_input(path_text(fixture.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(project.status()->text().startsWith("Ready:") && project.background_idle(), 15000);
        auto* rows = project.rows();
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QVERIFY(rows->currentIndex().data(Qt::UserRole).toJsonObject()["strict_percent"].toDouble() < 100);
        project.findChild<QAction*>("imageDiffOpenInDiff")->trigger();
        auto symbol = compare::object(mapper);
        QVERIFY(symbol);
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("strict"), 15000);
        auto* names = symbol.findChild<QCheckBox*>("diffCompareName");
        QVERIFY(names && names->isChecked());
        row_output_reads = 0; detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        names->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && symbol.background_idle() &&
            symbol.findChild<QLabel*>("diffScore")->text() == "100.00%", 15000);
        QVERIFY(rows->model()->index(0, 2).data().toString() != "100.00%");
        QCOMPARE(symbol.findChild<QLabel*>("diffScore")->text(), QString("100.00%"));
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(row_output_reads.load(), 0u);
    }
    void captured_diff_is_replaced_by_row_activation()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        window.open_input(path_text(fixture.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(window.status()->text().startsWith("Ready:") && window.background_idle(), 15000);
        QVERIFY(!window.findChild<QAction*>("imageDiffOpenSymbol"));
        auto* rows = window.rows();
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QVERIFY(QMetaObject::invokeMethod(rows, "activated", Qt::DirectConnection, Q_ARG(QModelIndex, rows->currentIndex())));
        auto symbol = compare::object(mapper);
        QVERIFY(symbol);
        QTRY_COMPARE_WITH_TIMEOUT(symbol.findChild<QLabel*>("diffScore")->text(), rows->model()->index(0, 2).data().toString(), 15000);
    }
    void every_project_fixture_row_uses_its_own_pair_data()
    {
        QTest::addColumn<QString>("fixture");
        for (const auto* name : {"code", "code-differing", "ownerless", "typed", "linked-data", "archive", "alias", "saved-collision", "unpaired", "numbered", "several-objects", "conflict", "comdat-copies", "not-owned", "masked", "fold-emission", "fold-saved"})
            QTest::newRow(name) << QString(name);
    }
    void every_project_fixture_row_uses_its_own_pair()
    {
        QFETCH(QString, fixture);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        std::filesystem::path project, image, object;
        if (fixture.startsWith("fold-")) {
            testing::DiffEmissionFixture data(root);
            project = data.root; image = data.physical.image_path; object = data.package / "objects/other.obj";
            if (fixture == "fold-saved") {
                auto saved = load_project_snapshot(project).project();
                saved.diff_configuration = with_diff_pair(saved.diff_configuration, "unit-b", "member-b", "_B");
                project = root / "fold-saved"; save_project_new(saved, project);
            }
        } else if (fixture == "typed") {
            testing::PdbDiffFixture data(root);
            project = data.root; image = data.image_path; object = data.local_comdat_path;
        } else if (fixture == "linked-data") {
            const auto folder = root / "linked-data";
            testing::emit_link_symbol_fixture(folder);
            project = folder / "project"; image = folder / "original.exe"; object = folder / "unit.obj";
        } else {
            testing::DiffFixture code(root);
            if (fixture == "ownerless" || fixture == "several-objects" || fixture == "conflict") {
                code.project.symbols.front().contribution_id.clear();
                code.project.contributions.clear();
                code.project.modules.clear();
                code.root = root / "ownerless";
                save_project_new(code.project, code.root);
            }
            if (fixture == "alias") {
                code.project.schema_version = 2; code.project.symbols.front().name = "Renamed";
                code.project.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"},
                    {{"source", "Synthetic alias", code.project.image.sha256, "1"}}});
                code.project.extra_tables.push_back({"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
                    {{"alias", "entry", "Entry", "source", "1"}}});
                code.root = root / "alias"; save_project_new(code.project, code.root);
            } else if (fixture == "saved-collision") {
                code.project.schema_version = 2; code.project.symbols.front().name = "X";
                code.project.contributions.push_back({"later-code", "unit", code.project.contributions.front().section_id, Rva{0x1010}, 3, SectionKind::Code, 1});
                code.project.symbols.push_back({"c", "C", {}, "later-code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 3});
                code.project.diff_configuration = with_diff_pair({}, "unit", "c", "X");
                code.root = root / "saved-collision"; save_project_new(code.project, code.root);
                const auto bytes = load_pe(code.image_path).read(Rva{0x1000}, 6);
                testing::PdbDiffFixture::write(code.object_path, emit_coff(ExportPlan(
                    {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{bytes}}},
                    {{"entry", "X", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}}, {})).bytes);
            } else if (fixture == "masked") {
                DiffMask mask; mask.id = "reviewed-byte"; mask.image_sha256 = code.project.image.sha256;
                mask.unit = "unit"; mask.symbol = "entry"; mask.offset = 1; mask.size = 1; mask.note = "Reviewed immediate";
                code.project.diff_configuration = with_diff_mask({}, mask);
                code.root = root / "masked"; save_project_new(code.project, code.root);
                auto bytes = read_binary(code.object_path); const auto parsed = diff::parse_coff(bytes);
                bytes[parsed.sections().front().raw_offset + 1] = std::byte{2}; testing::PdbDiffFixture::write(code.object_path, bytes);
            } else if (fixture == "code-differing") {
                auto bytes = read_binary(code.object_path); const auto parsed = diff::parse_coff(bytes);
                bytes[parsed.sections().front().raw_offset + 1] = std::byte{2}; testing::PdbDiffFixture::write(code.object_path, bytes);
            } else if (fixture == "archive") {
                std::vector<std::byte> library;
                for (const char c : std::string_view("!<arch>\n")) library.push_back(std::byte(c));
                testing::archive_append(library, "unit.obj/", read_binary(code.object_path));
                code.object_path = root / "objects.lib"; testing::PdbDiffFixture::write(code.object_path, library);
            }
            if (fixture == "unpaired" || fixture == "numbered") {
                const auto bytes = load_pe(code.image_path).read(Rva{0x1000}, 6);
                testing::PdbDiffFixture::write(code.object_path, emit_coff(ExportPlan(
                    {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{bytes}}},
                    {{"extra", fixture == "numbered" ? "$L123" : "Extra", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}}, {})).bytes);
            }
            if (fixture == "several-objects" || fixture == "conflict" || fixture == "comdat-copies") {
                const auto folder = root / "objects"; std::filesystem::create_directory(folder);
                auto bytes = read_binary(code.object_path);
                if (fixture == "comdat-copies") {
                    const auto parsed = diff::parse_coff(bytes);
                    const auto symbol = std::ranges::find(parsed.symbols(), std::string("Entry"), &diff::Symbol::name);
                    QVERIFY(symbol != parsed.symbols().end() && symbol->section);
                    bytes.at(20 + 40 * *symbol->section + 37) |= std::byte{0x10};
                    std::size_t table = 0;
                    for (unsigned n = 0; n < 4; ++n) table |= std::to_integer<std::size_t>(bytes.at(8 + n)) << (8 * n);
                    for (const auto& section : parsed.symbols()) if (section.section_symbol && section.section == symbol->section)
                        bytes.at(table + 18 * (section.raw_index + 1) + 14) = std::byte{2};
                }
                testing::PdbDiffFixture::write(folder / "unit.obj", bytes);
                testing::PdbDiffFixture::write(folder / "other.obj", bytes);
                code.object_path = folder;
            }
            if (fixture == "not-owned") {
                code.project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
                code.project.modules.front().object_path = "elsewhere.obj";
                code.root = root / "not-owned"; save_project_new(code.project, code.root);
            }
            project = code.root; image = code.image_path; object = code.object_path;
        }
        MainWindow mapper;
        mapper.open_project(path_text(project), path_text(image));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto overview_window = overview(mapper);
        if (std::filesystem::is_directory(object)) overview_window.open_root(path_text(object));
        else overview_window.open_input(path_text(object), fixture == "ownerless" ? QString{} : fixture == "not-owned" ? QString("other") : fixture.startsWith("fold-") ? QString("unit-b") : QString("unit"),
                                   fixture == "archive" ? QString("name:unit.obj") : QString{});
        QTRY_VERIFY_WITH_TIMEOUT(overview_window.status()->text().startsWith("Ready:") && overview_window.background_idle(), 15000);
        const auto shared_frame = mapper.project_context()->project_scores()->frame();
        QVERIFY(shared_frame && shared_frame->native_report);
        const auto native_document = QJsonDocument::fromJson(QByteArray::fromStdString(shared_frame->native_report->json)).object();
        QCOMPARE(shared_frame->document["summary"], native_document["summary"]);
        const auto native_inputs = native_document["inputs"].toArray();
        QCOMPARE(shared_frame->document["inputs"], native_document["inputs"]);
        QVERIFY(native_document["summary"].toObject()["measured_data"].isObject());
        for (const auto& input : native_inputs)
            QVERIFY(input.toObject()["figures"].toObject()["measured"].isObject());
        auto* rows = overview_window.rows();
        unsigned compared = 0;
        row_output_reads = 0;
        detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        for (int n = 0; n < rows->model()->rowCount(); ++n) {
            const auto index = rows->model()->index(n, 0);
            const auto row = index.data(Qt::UserRole).toJsonObject();
            const bool scored = row["strict_percent"].isDouble();
            if (fixture == "alias") {
                QCOMPARE(row["symbol_id"].toString(), QString("entry"));
                QCOMPARE(row["strict_percent"].toDouble(), 100.0);
            } else if (fixture == "saved-collision") {
                QCOMPARE(row["symbol_id"].toString(), QString("c"));
                QCOMPARE(row["captured_target_rva"].toInteger(), qint64{0x1010});
                QCOMPARE(row["pairing_rule"].toString(), QString("saved"));
            }
            rows->setCurrentIndex(index);
            auto* open = overview_window.findChild<QAction*>("imageDiffOpenInDiff");
            QVERIFY2(open->isEnabled(), qPrintable(row["name"].toString()));
            open->trigger();
            auto symbol = compare::object(mapper);
            QVERIFY(symbol);
            QTRY_VERIFY2_WITH_TIMEOUT(symbol.background_idle() && (scored ? symbol.status()->text().contains("strict") : symbol.status()->text().startsWith("No pair.")),
                qPrintable(compare::WorkerProbe::state(*mapper.comparison_workspace()->symbol_page()) + " status=" + symbol.status()->text()), 15000);
            QCOMPARE(symbol.findChild<QLabel*>("diffScore")->text(), scored ? rows->model()->index(n, 2).data().toString() : QString{});
            if (row["symbol_id"].isString()) {
                symbol.follow_symbol("unrelated", "unit");
                QTRY_VERIFY_WITH_TIMEOUT(!symbol.status()->text().endsWith(QChar(0x2026)), 15000);
                symbol.follow_symbol(utf8(row[row["emission_id"].isString() ? "emission_id" : "symbol_id"].toString()), "unit");
                QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle(), 15000);
                QCOMPARE(symbol.findChild<QLabel*>("diffScore")->text(), scored ? rows->model()->index(n, 2).data().toString() : QString{});
            }
            if (row["state"] == "not-built") {
                QCOMPARE(symbol.findChild<QLabel*>("diffTargetName")->text(), row["name"].toString());
                QCOMPARE(symbol.findChild<QLabel*>("diffBaseName")->text(), QString("Not in this object"));
                auto* list = symbol.findChild<QListWidget*>("diffSymbols"); bool found = false;
                for (int item = 0; item < list->count(); ++item)
                    if (list->item(item)->data(SymbolListDelegate::original_symbol_role).toString() == row["symbol_id"].toString()) found = true;
                QVERIFY(found); ++compared; continue;
            }
            auto legacy = std::make_shared<ReportSymbolScores>();
            const auto unit = fixture == "ownerless" ? QString{} : QString("unit");
            legacy->units[unit].original_only.push_back({"LegacyGhost", "legacy-ghost"});
            legacy->owners.insert(row["name"].toString(), MappedOwner{"other", "Other unit", {64.0, "exact"}});
            symbol.set_match_scores(legacy);
            auto* visible_list = symbol.findChild<QListWidget*>("diffSymbols");
            bool visible = false;
            for (int item = 0; item < visible_list->count(); ++item) {
                const auto* shown = visible_list->item(item);
                QVERIFY(shown->data(SymbolListDelegate::original_symbol_role).toString() != "legacy-ghost");
                if (!shown->data(SymbolListDelegate::section_role).toBool() && shown->data(Qt::UserRole).isValid() &&
                    shown->data(Qt::UserRole).toULongLong() == static_cast<qulonglong>(row["base_symbol_index"].toInteger())) {
                    visible = true;
                    if (scored) QCOMPARE(shown->data(SymbolListDelegate::score_role).toDouble(), row["strict_percent"].toDouble());
                    else QVERIFY(!shown->data(SymbolListDelegate::score_role).isValid());
                }
            }
            QVERIFY(visible);
            if (fixture == "ownerless" && scored) {
                QTimer::singleShot(50, symbol.findChild<QPushButton*>("diffRememberPair"), [] {
                    if (auto* warning = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) warning->accept();
                });
                symbol.findChild<QPushButton*>("diffRememberPair")->click();
                QCOMPARE(symbol.findChild<QPlainTextEdit*>("diffExplain")->toPlainText(), QString("This mapped symbol has no module. Add it to a module before saving a pair or a mask."));
                QVERIFY(mapper.session().info().diff_configuration.pairs().empty());
            }
            qInfo().noquote() << "Pair agreement" << fixture << row["name"].toString() << row["symbol_id"].toString()
                              << row["captured_target_rva"].toInteger() << row["state"].toString() << row["strict_percent"].toDouble();
            if (row["symbol_id"].isString() && row["comdat_representative"].toBool(true)) {
                auto* catalog = mapper.findChild<QTableView*>("symbolResults");
                bool found = false;
                for (int m = 0; m < catalog->model()->rowCount(); ++m)
                    if (catalog->model()->index(m, 0).data(Qt::UserRole).toString() == row["symbol_id"].toString()) {
                        found = true;
                        QCOMPARE(catalog->model()->index(m, catalog_match_column).data().toString(), QString{});
                    }
                QVERIFY(found);
            }
            const auto* list = compare::WorkerProbe::scores(*mapper.comparison_workspace()->symbol_page());
            QVERIFY(list && list->by_name.contains(row["name"].toString()));
            if (scored) QCOMPARE(list->by_name[row["name"].toString()].strict.value(), row["strict_percent"].toDouble());
            else QVERIFY(!list->by_name[row["name"].toString()].strict);
            ++compared;
        }
        QVERIFY(compared > 0);
        QCOMPARE(row_output_reads.load(), 0u);
    }
    void library_row_guards_other_members_and_refreshes_as_a_member()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture f(native_path(directory.path()), true);
        const auto image = load_pe(f.image_path);
        auto body = image.read(Rva{0x1000}, 6); for (unsigned n = 1; n < 5; ++n) body[n] = std::byte{};
        const auto changed = emit_coff(ExportPlan({{"code", ".text", Rva{}, 1, SectionKind::Code, InitializedData{body}}},
            {{"f", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
             {"data", "_Changed", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}}},
            {{"load", "code", 1, RelocationKind::Dir32, "data", 0}}));
        std::vector<std::byte> archive; for (const char c : std::string_view("!<arch>\n")) archive.push_back(std::byte(c));
        testing::archive_append(archive, "a.obj/", changed.bytes);
        testing::archive_append(archive, "b.obj/", read_binary(f.object_path));
        const auto library = native_path(directory.path()) / "objects.lib"; testing::PdbDiffFixture::write(library, archive);
        MainWindow mapper; mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto project = overview(mapper); project.open_input(path_text(library), "unit", "name:a.obj");
        QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && project.status()->text().startsWith("Ready:"), 15000);
        project.findChild<QAction*>("imageDiffOpenInDiff")->trigger(); auto symbol = compare::object(mapper);
        auto* apply = symbol.findChild<QAction*>("diffApplyNames");
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && apply->isEnabled(), 15000);
        bool guarded = false;
        QTimer::singleShot(0, &mapper, [&] {
            auto* dialog = symbol.findChild<QDialog*>("applyNamesDialog");
            if (!dialog) dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) return;
            auto* rows = dialog->findChild<QTableWidget*>("applyNamesRows");
            guarded = rows && rows->rowCount() == 1 && rows->item(0, 0)->checkState() == Qt::Unchecked &&
                      rows->item(0, 5)->text().contains("other objects in this library");
            dialog->reject();
        }); apply->trigger(); QVERIFY(guarded); QVERIFY(!mapper.session().info().dirty);
        auto* source = symbol.findChild<QComboBox*>("diffTargetSource"); QVERIFY(source);
        source->setCurrentIndex(static_cast<int>(DiffTargetSource::Saved));
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("strict"), 15000);
        source->setCurrentIndex(static_cast<int>(DiffTargetSource::Applied));
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("strict"), 15000);
        row_output_reads = 0; detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        symbol.findChild<QAction*>("diffRefreshAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("strict"), 15000);
        QCOMPARE(row_output_reads.load(), 1u);
        QVERIFY(symbol.findChild<QLabel*>("diffArchiveMember")->text().contains("a.obj"));
        QCOMPARE(symbol.findChild<QLabel*>("diffBaseName")->text(), QString("Entry"));
    }
    void row_pair_confirmation_cannot_leak_into_follow()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        fixture.project.contributions.push_back({"other-code", "unit", fixture.project.contributions.front().section_id, Rva{0x1010}, 1, SectionKind::Code, 1});
        fixture.project.symbols.push_back({"other", "Other", {}, "other-code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 1});
        fixture.root = native_path(directory.path()) / "pair-project"; save_project_new(fixture.project, fixture.root);
        MainWindow mapper; mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto project = overview(mapper); project.open_input(path_text(fixture.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && project.status()->text().startsWith("Ready:"), 15000);
        project.findChild<QAction*>("imageDiffOpenInDiff")->trigger(); auto symbol = compare::object(mapper);
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("strict"), 15000);
        for (const bool accept : {false, true}) {
            symbol.follow_symbol("entry", "unit");
            QTRY_COMPARE_WITH_TIMEOUT(symbol.findChild<QLabel*>("diffBaseName")->text(), QString("Entry"), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle(), 15000);
            bool answered = false;
            QTimer poll; poll.setInterval(5);
            connect(&poll, &QTimer::timeout, &mapper, [&] {
                auto* dialog = symbol.findChild<QDialog*>("diffPairDialog"); if (!dialog) return;
                auto* list = dialog->findChild<QListWidget*>("diffPairList");
                auto* filter = dialog->findChild<QLineEdit*>("diffPairFilter");
                if (filter->text() != "Other") { filter->setText("Other"); return; }
                if (!list || list->count() != 1 || list->item(0)->data(Qt::UserRole).toString() != "other") return;
                list->setCurrentRow(0); answered = true; poll.stop();
                if (accept) dialog->accept(); else dialog->reject();
            });
            auto* pair = symbol.findChild<QAction*>("diffPairDefinition");
            QTRY_VERIFY_WITH_TIMEOUT(pair->isEnabled(), 15000);
            // Pair with… lists the object's symbols in place; its search opens the dialog for the whole original.
            pair->trigger();
            auto* search = symbol.findChild<QPushButton*>("pairCandidateSearchOriginal");
            QTRY_VERIFY(search && search->isVisible());
            poll.start(); search->click(); QVERIFY(answered);
            QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && symbol.background_idle(), 15000);
            QCOMPARE(mapper.session().info().diff_configuration.pairs().size(), accept ? std::size_t{1} : std::size_t{0});
            const auto confirmed = mapper.session().info().diff_configuration;
            if (accept) { QCOMPARE(confirmed.pairs().front().target, std::string("other")); QCOMPARE(confirmed.pairs().front().base_symbol, std::string("Entry")); }
            symbol.follow_symbol("entry", "unit"); symbol.follow_symbol("other", "unit");
            QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && symbol.background_idle(), 15000);
            QCOMPARE(mapper.session().info().diff_configuration, confirmed);
        }
    }
    void closing_an_image_page_keeps_the_other_pages_run()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto context = std::make_shared<ProjectContext>();
        context->session().open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(context->session().info().loaded && !context->session().busy(), 15000);
        compare::CompareHost host;
        auto* first = new ProjectPage(context, {}, host, {}, 512ull * 1024 * 1024);
        auto* second = new ProjectPage(context, {}, host, {}, 512ull * 1024 * 1024);
        auto* first_status = first->findChild<QLabel*>("imageDiffStatus");
        auto* second_status = second->findChild<QLabel*>("imageDiffStatus");
        QVERIFY(first_status && second_status);
        host.add_page(*first, first->action_list()); host.add_page(*second, second->action_list());
        host.show(); activation(Qt::ApplicationActive);
        first->open_input(path_text(fixture.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(first_status->text().startsWith("Ready:"), 15000);
        host.set_current_page(second);
        second->open_input(path_text(fixture.object_path), "unit");
        QVERIFY(!compare::WorkerProbe::idle(*second));
        host.close_page(first); host.set_current_page(second);
        QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::idle(*second) &&
            second_status->text().startsWith("Ready:"), 15000);
        QCOMPARE(second->findChild<QTableView*>("imageDiffSymbols")->model()->index(0, 2).data().toString(), QString("100.00%"));
    }
    void project_scores_belong_to_the_project_context()
    {
        auto context = std::make_shared<ProjectContext>();
        const auto scores = context->project_scores();
        QVERIFY(scores);
        QCOMPARE(context->project_scores(), scores);
        auto other = std::make_shared<ProjectContext>();
        QVERIFY(other->project_scores() != scores);
    }
    void refresh_waits_for_network_use_it()
    {
        const char* phase = "Opening the project";
        try {
        QTemporaryDir dir; QVERIFY(dir.isValid()); testing::DiffFixture f(native_path(dir.path()));
        std::filesystem::create_directories(f.root / ".local");
        { std::ofstream out(f.root / ".local/diff.toml"); out << "schema_version=1\nrebuilt_root='//synthetic/share/objects'\n"; }
        static std::atomic<unsigned> probes, gui_probes;
        probes = 0; gui_probes = 0;
        detail::path_probe_observer = +[](const std::filesystem::path& path) {
            if (network_path(path_text(path))) {
                ++probes;
                if (QThread::currentThread() == qApp->thread()) ++gui_probes;
                throw ValidationError("Synthetic network probe stopped");
            }
        };
        const auto reset = qScopeGuard([] { detail::path_probe_observer = nullptr; });
        MainWindow mapper; mapper.open_project(path_text(f.root),path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        phase = "Checking the Project page before consent";
        auto window = overview(mapper);
        auto* use = window->findChild<QPushButton*>("imageDiffUseNetworkPath");
        QVERIFY(use);
        QTRY_VERIFY(use->isVisible());
        auto* refresh = window->findChild<QPushButton*>("imageDiffRun");
        QVERIFY(refresh);
        refresh->click();
        QTest::qWait(100);
        QCOMPARE(probes.load(), 0u);
        auto* banner = static_cast<SetupBanner*>(window->findChild<QWidget*>("imageDiffBanner"));
        QVERIFY(banner->isVisible());
        QVERIFY(banner->message().contains("Network path from the settings file.") && banner->message().contains("//synthetic/share/objects"));
        const auto before_consent = mapper.session().info().diff_configuration;
        QVERIFY(blocked_network_paths(mapper.session().info().diff_configuration, path_text(f.root)).contains("//synthetic/share/objects"));
        phase = "Checking the Symbol page before consent";
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto object_window = compare::object(mapper);
        QVERIFY(object_window);
        object_window.follow_symbol("entry", "unit");
        auto* object_status = object_window->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(object_status->text().contains("Network path from the settings file"), 15000);
        QCOMPARE(probes.load(), 0u);
        QVERIFY(object_status->text().contains("Open settings and press Use it"));
        phase = "Returning to the Project page";
        mapper.comparison_workspace()->set_size(DiffWorkspace::Project);
        window->raise();
        activation(Qt::ApplicationActive);
        // Consent permits the first probe; the hook stops it before the operating system sees it.
        phase = "Checking the probe after consent";
        try { use->click(); }
        catch (...) { QFAIL("A network exception escaped Use it"); }
        QTRY_VERIFY_WITH_TIMEOUT(probes.load() > 0, 15000);
        QCOMPARE(gui_probes.load(), 0u);
        QVERIFY(blocked_network_paths(mapper.session().info().diff_configuration, path_text(f.root)).isEmpty());
        QVERIFY(!use->isVisible());
        QCOMPARE(mapper.session().info().diff_configuration, before_consent);
        } catch (const std::exception& error) {
            QFAIL(qPrintable(QString::fromLatin1(phase) + "\n" + QString::fromUtf8(error.what())));
        }
    }
    void shared_image_defaults_keep_this_machine_preferences()
    {
        QTemporaryDir dir; QVERIFY(dir.isValid()); testing::DiffFixture f(native_path(dir.path()));
        std::filesystem::create_directories(f.root / ".local");
        { std::ofstream out(f.root / ".local/diff.toml"); out << "schema_version=1\n[criteria]\nname=false\n"; }
        MainWindow mapper; mapper.open_project(path_text(f.root),path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        auto window=overview(mapper); window.open_input(path_text(f.object_path),"unit");
        auto* defaults=window->findChild<QPushButton*>("imageDiffSaveDefaults");
        auto* status=window->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(defaults->isEnabled(),15000); defaults->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(),15000);
        const auto config=mapper.session().info().diff_configuration;
        QVERIFY(parse_diff_configuration(config.files()).preferences().name && !config.preferences().name);
        auto* names=window->findChild<QCheckBox*>("imageDiffName"); QVERIFY(names); names->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(defaults->isEnabled(),15000); defaults->click();
        QVERIFY(status->text().contains("This machine"));
        QCOMPARE(mapper.session().info().diff_configuration,config);
    }
    void independent_contexts_are_retained_and_fenced()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        Session session;
        session.open(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        session.update_symbol(rename_edit("Changed"));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 15000);
        std::optional<ImageContextCapture> applied, saved;
        session.read_image_context([&](auto c) { applied = std::move(c); });
        session.read_image_context([&](auto c) { saved = std::move(c); }, DiffTargetSource::Saved);
        QTRY_VERIFY_WITH_TIMEOUT(applied && saved, 10000);
        QVERIFY(applied->problem.isEmpty() && saved->problem.isEmpty());
        QVERIFY(applied->image && saved->image && applied->image == saved->image);
        QCOMPARE(applied->revision.symbols().front().name, std::string("Changed"));
        QCOMPARE(saved->revision.symbols().front().name, std::string("Entry"));
        QCOMPARE(applied->revision.work_stats().legacy_materializations, std::uint64_t(0));
        QCOMPARE(saved->revision.work_stats().legacy_materializations, std::uint64_t(0));
        auto gate = std::make_shared<QSemaphore>();
        auto entered = std::make_shared<std::atomic_bool>(false);
        struct Release {
            std::shared_ptr<QSemaphore> gate;
            ~Release() { gate->release(); }
        } release{gate};
        session.enqueue([gate, entered] {
            *entered = true;
            gate->acquire();
        });
        QTRY_VERIFY_WITH_TIMEOUT(entered->load(), 3000);
        std::optional<ImageContextCapture> stale;
        session.read_image_context([&](auto c) { stale = std::move(c); });
        session.update_symbol(rename_edit("Again"));
        gate->release();
        QTRY_VERIFY_WITH_TIMEOUT(stale && !session.busy(), 10000);
        QVERIFY(!stale->problem.isEmpty() && !stale->image && !stale->revision.valid());
        QCOMPARE(applied->revision.symbols().front().name, std::string("Changed"));
    }
    void mapping_edits_reuse_inputs_but_failed_refresh_focus_and_builds_do_not()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto disk = load_project_snapshot(f.root).project().digest;
        const auto tree = native_path(dir.path()) / "objects", parked = native_path(dir.path()) / "parked";
        std::filesystem::create_directory(tree);
        std::filesystem::copy_file(f.object_path, tree / "unit.obj");
        const auto bytes = read_binary(f.object_path);
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        QVERIFY(window);
        window.open_root(path_text(tree));
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        auto* source = window->findChild<QComboBox*>("imageDiffSource");
        const auto state_for = [&](const QString& name) {
            for (int n = 0; n < rows->model()->rowCount(); ++n)
                if (rows->model()->index(n, 0).data().toString() == name)
                    return rows->model()->index(n, 1).data().toString();
            return QString("[missing]");
        };
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("inputs read"),
                                 15000);
        std::filesystem::rename(tree, parked);
        mapper.session().update_symbol(rename_edit("Renamed"));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("inputs reused"),
                                 15000);
        QCOMPARE(state_for("Entry"), QString("no pair"));
        source->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready: saved") && status->text().contains("inputs reused"),
                                 15000);
        QCOMPARE(state_for("Entry"), QString("exact"));
        source->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().startsWith("Ready: applied") && status->text().contains("inputs reused"), 15000);
        QTest::keyClick(window, Qt::Key_F5);
        auto* cancel = window->findChild<QPushButton*>("imageDiffCancel");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Scores out of date.") && !cancel->isEnabled(), 15000);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QTest::qWait(700);
        // A failed explicit refresh dirties the input epoch. Undo cannot resurrect old bytes as current.
        QVERIFY(status->text().startsWith("Scores out of date."));
        QVERIFY(!window->findChild<QAction*>("imageDiffShowOriginal")->isEnabled());
        std::filesystem::rename(parked, tree);
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("inputs read"),
                                 15000);
        QCOMPARE(state_for("Entry"), QString("exact"));
        activation(Qt::ApplicationInactive);
        testing::PdbDiffFixture::write(tree / "unit.obj", std::vector<std::byte>(8));
        activation(Qt::ApplicationActive);
        QTRY_COMPARE_WITH_TIMEOUT(state_for("[unreadable input]"), QString("unreadable"), 15000);
        QVERIFY(status->text().startsWith("Ready:") && status->text().contains("inputs read"));
        QObject build;
        struct ReleaseBuild {
            QObject* owner;
            ~ReleaseBuild() { output_reads().set_build_active(owner, false); }
        } release{&build};
        output_reads().set_build_active(&build, true);
        testing::PdbDiffFixture::write(tree / "unit.obj", bytes);
        QTest::qWait(350);
        QVERIFY(status->text().startsWith("Scores out of date."));
        output_reads().set_build_active(&build, false);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("inputs read"),
                                 15000);
        QCOMPARE(state_for("Entry"), QString("exact"));
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(read_saved_snapshot(f.root).project().digest, disk);
    }
    void comparison_work_reuses_exact_inputs_and_rechecks_changed_outputs()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto digest = load_project_snapshot(f.root).project().digest;
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        // Exercise the per-definition cache even when a complete disk report is available.
        compare::WorkerProbe::cold_image(*mapper.project_context());
        auto window = overview(mapper);
        window.open_input(path_text(f.object_path), "unit");
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        auto* names = window->findChild<QCheckBox*>("imageDiffName");
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().startsWith("Ready:") && status->text().contains("comparisons 0 reused / 1 computed"), 15000);
        names->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().startsWith("Ready:") && status->text().contains("comparisons 0 reused / 1 computed"), 15000);
        names->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().startsWith("Ready:") && status->text().contains("comparisons 1 reused / 0 computed"), 15000);
        auto raw = read_binary(f.object_path);
        const auto object = diff::parse_coff(raw);
        const auto symbol = std::ranges::find(object.symbols(), std::string("Entry"), &diff::Symbol::name);
        QVERIFY(symbol != object.symbols().end() && symbol->section);
        raw.at(object.sections()[*symbol->section].raw_offset + symbol->value + 1) = std::byte{2};
        testing::PdbDiffFixture::write(f.object_path, raw);
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("inputs read") &&
                                     status->text().contains("comparisons 0 reused / 1 computed"),
                                 15000);
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        QCOMPARE(rows->model()->index(0, 1).data().toString(), QString("differing"));
        QTest::keyClick(window, Qt::Key_F5);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text().contains("inputs read") &&
                                     status->text().contains("comparisons 1 reused / 0 computed"),
                                 15000);
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(read_saved_snapshot(f.root).project().digest, digest);
    }
    void completed_input_is_usable_before_image_totals()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        bool observed = false;
        auto* panel = window->findChild<QWidget*>("imageDiffRunPanel");
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        window.on_inputCompared( this, [&](quint64, qsizetype completed, qsizetype total) {
            if (observed)
                return;
            observed = true;
            QCOMPARE(completed, qsizetype(1));
            QCOMPARE(total, qsizetype(1));
            QVERIFY(window->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Comparing:"));
            QVERIFY(panel->isVisible());
            QVERIFY(window->findChild<QLabel*>("imageDiffRunLabel")->text().contains("Finishing"));
            QCOMPARE(window->findChild<QTableView*>("imageDiffRanges")->model()->rowCount(), 0);
            QCOMPARE(rows->model()->rowCount(), 0);
            QVERIFY(!window->findChild<QAction*>("imageDiffShowOriginal")->isEnabled());
            QVERIFY(!window->findChild<QPushButton*>("imageDiffSaveDefaults")->isEnabled());
            QVERIFY(!window->findChild<QAction*>("imageDiffOwnership")->isEnabled());
            QVERIFY(!window->findChild<QAction*>("imageDiffOpenInDiff")->isEnabled());
        });
        window.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(observed, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        QVERIFY(!panel->isVisible());
        QCOMPARE(rows->model()->rowCount(), 1);
        QCOMPARE(rows->model()->index(0, 0).data().toString(), QString("Entry"));
        auto* captured = window->findChild<QAction*>("imageDiffOpenInDiff");
        QVERIFY(captured->isEnabled());
        if (const auto path = qEnvironmentVariable("DIFFZILLA_IMAGE_PARTIAL_CAPTURE"); !path.isEmpty())
            QVERIFY(window->grab().save(path));
        captured->trigger();
        QPointer<SymbolPage> frozen = mapper.comparison_workspace()->symbol_page();
        QVERIFY(frozen);
        auto* frozen_status = frozen ? frozen->window()->findChild<QLabel*>("diffStatus") : nullptr;
        QVERIFY(frozen_status);
        QTRY_VERIFY_WITH_TIMEOUT(frozen_status->text().contains("100"), 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void prioritized_inputs_merge_in_canonical_order_and_keep_selection()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        window.open_input(path_text(f.object_path), "unit");
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        const auto tree = native_path(dir.path()) / "objects";
        std::filesystem::create_directory(tree);
        std::filesystem::copy_file(f.object_path, tree / "unit.obj");
        auto bytes = read_binary(f.object_path);
        auto object = diff::parse_coff(bytes);
        const auto symbol = std::ranges::find(object.symbols(), std::string("Entry"), &diff::Symbol::name);
        QVERIFY(symbol != object.symbols().end() && symbol->section);
        bytes.at(object.sections()[*symbol->section].raw_offset + symbol->value + 1) = std::byte{2};
        // A COMDAT copy, which several objects may define. A plain second definition of the name would be
        // two objects claiming one symbol, which is shown as a problem and not compared.
        bytes.at(20 + 40 * *symbol->section + 37) |= std::byte{0x10};
        std::size_t table = 0;
        for (unsigned n = 0; n < 4; ++n) table |= std::to_integer<std::size_t>(bytes.at(8 + n)) << (8 * n);
        for (const auto& section : object.symbols())
            if (section.section_symbol && section.section == symbol->section)
                bytes.at(table + 18 * (section.raw_index + 1) + 14) = std::byte{2}; // Any copy may be kept.
        testing::PdbDiffFixture::write(tree / "other.obj", bytes);
        int deliveries = 0;
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        window.on_inputCompared( this, [&](quint64, qsizetype, qsizetype total) {
            ++deliveries;
            QCOMPARE(total, qsizetype(2));
            // The earlier report stays until this one is complete.
            QCOMPARE(rows->model()->rowCount(), 1);
            QCOMPARE(rows->model()->index(0, 5).data().toString().isEmpty(), false);
        });
        window.open_root(path_text(tree));
        QTRY_VERIFY_WITH_TIMEOUT(deliveries >= 2 && status->text().startsWith("Ready:"), 15000);
        QCOMPARE(rows->model()->rowCount(), 2);
        QCOMPARE(rows->model()->index(0, 5).data().toString(), QString("other.obj"));
        QCOMPARE(rows->model()->index(0, 1).data().toString(), QString("differing"));
        QCOMPARE(rows->model()->index(1, 5).data().toString(), QString("unit.obj"));
        QCOMPARE(rows->currentIndex().row(), 0);
        window->findChild<QAction*>("imageDiffOpenInDiff")->trigger();
        QPointer<SymbolPage> differing = mapper.comparison_workspace()->symbol_page();
        QVERIFY(differing);
        auto* differing_status = differing->window()->findChild<QLabel*>("diffStatus");
        QVERIFY(differing_status);
        QTRY_VERIFY_WITH_TIMEOUT(differing_status->text().contains("%"), 15000);
        QVERIFY(!differing_status->text().contains("100%"));
        QCOMPARE(window->findChild<QTableView*>("imageDiffSymbols")->currentIndex().row(), 0);
        QVERIFY(!mapper.session().info().dirty);
    }
    void close_during_input_delivery_does_not_wait_for_another_gui_event()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto mapper = std::make_unique<MainWindow>();
        mapper->open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper->session().info().loaded && !mapper->session().busy(), 15000);
        compare::Access window = overview(*mapper);
        bool closed = false;
        window.on_inputCompared( this, [&](quint64, qsizetype, qsizetype) {
            closed = true;
            mapper.reset();
        });
        window.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(closed && window.isNull(), 15000);
        QVERIFY(output_reads().readers_idle());
    }
    void unrelated_input_progress_survives_repeated_mapping_edits()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto base = native_path(dir.path());
        testing::DiffFixture f(base, true);
        auto project = f.project;
        project.modules.push_back({"stable", "Stable", "stable.obj", "modules/stable.toml"});
        project.contributions.push_back(
            {"stable-code", "stable", project.contributions.front().section_id, Rva{0x1010}, 24, SectionKind::Code, 1});
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                          std::byte{0},    std::byte{0}, std::byte{0xc3}};
        std::vector<std::byte> code;
        std::vector<Symbol> symbols;
        auto bytes = read_binary(f.image_path);
        for (unsigned n = 0; n < 4; ++n) {
            const auto id = "stable-" + std::to_string(n), name = "_Stable" + std::to_string(n);
            project.symbols.push_back(
                {id, name, {}, "stable-code", Rva{0x1010 + n * 6}, SymbolBinding::External, SymbolKind::Function, 6});
            symbols.push_back(
                {id, name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", n * 6}, 6});
            code.insert(code.end(), body.begin(), body.end());
        }
        std::copy(code.begin(), code.end(), bytes.begin() + 0x210);
        project.image.sha256 = parse_pe(bytes).sha256();
        testing::PdbDiffFixture::write(f.image_path, bytes);
        const auto mapping = base / "live-project", objects = base / "objects", parked = base / "parked";
        save_project_new(project, mapping);
        const auto digest = load_project_snapshot(mapping).project().digest;
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        testing::PdbDiffFixture::write(
            objects / "stable.obj",
            emit_coff(ExportPlan({{"text", ".text", Rva{0x1010}, 1, SectionKind::Code, InitializedData{code}}},
                                 std::move(symbols), {}))
                .bytes);
        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        unsigned edits = 0, background_steps = 0, reused_while_editing = 0;
        bool hidden = false;
        window.on_normalizationBoundary( this,
                [&](quint64, qsizetype, qsizetype, bool current) {
                    if (!current) {
                        ++background_steps;
                        return;
                    }
                    if (mapper.session().busy() || edits >= 24)
                        return;
                    if (!hidden) {
                        std::filesystem::rename(objects, parked);
                        hidden = true; // Later frames must use the exact captured bytes.
                    }
                    ++edits;
                    SymbolEdit edit;
                    edit.symbol_id = "external";
                    edit.name = QString("_EditedExternal%1").arg(edits);
                    edit.rva = Rva{0x2000};
                    mapper.session().update_symbol(std::move(edit));
                });
        window.on_inputReused( this, [&](quint64, qsizetype input) {
            QCOMPARE(input, qsizetype(0)); // The caller's renamed target must invalidate input 1.
            if (edits && edits < 24) {
                ++reused_while_editing;
                QVERIFY(status->text().startsWith("Comparing:"));
                QVERIFY(!window->findChild<QPushButton*>("imageDiffSaveDefaults")->isEnabled());
            }
        });
        window.open_root(path_text(objects));
        QTRY_VERIFY_WITH_TIMEOUT(edits == 24 && !mapper.session().busy() && status->text().startsWith("Ready:"), 30000);
        QVERIFY(hidden && background_steps > 0 && reused_while_editing > 0);
        QVERIFY(status->text().contains("inputs reused"));
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        QCOMPARE(rows->model()->rowCount(), 5);
        for (int n = 0; n < rows->model()->rowCount(); ++n) {
            const auto name = rows->model()->index(n, 0).data().toString();
            QCOMPARE(rows->model()->index(n, 1).data().toString(),
                     name == "Entry" ? QString("differing") : QString("exact"));
        }
        QCOMPARE(read_saved_snapshot(mapping).project().digest, digest);
        QVERIFY(mapper.session().info().dirty);
    }
    void selected_symbol_priority_survives_completed_input_replay()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto base = native_path(dir.path());
        testing::DiffFixture f(base, true);
        auto project = f.project;
        project.modules.push_back({"stable", "Stable", "stable.obj", "modules/stable.toml"});
        project.contributions.push_back(
            {"stable-code", "stable", project.contributions.front().section_id, Rva{0x1010}, 24, SectionKind::Code, 1});
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                          std::byte{0},    std::byte{0}, std::byte{0xc3}};
        std::vector<std::byte> code;
        std::vector<Symbol> symbols;
        auto bytes = read_binary(f.image_path);
        for (unsigned n = 0; n < 4; ++n) {
            const auto id = "stable-" + std::to_string(n), name = "_Stable" + std::to_string(n);
            project.symbols.push_back(
                {id, name, {}, "stable-code", Rva{0x1010 + n * 6}, SymbolBinding::External, SymbolKind::Function, 6});
            symbols.push_back(
                {id, name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", n * 6}, 6});
            code.insert(code.end(), body.begin(), body.end());
        }
        std::copy(code.begin(), code.end(), bytes.begin() + 0x210);
        project.image.sha256 = parse_pe(bytes).sha256();
        testing::PdbDiffFixture::write(f.image_path, bytes);
        const auto mapping = base / "live-project", objects = base / "objects", parked = base / "parked";
        save_project_new(project, mapping);
        const auto digest = load_project_snapshot(mapping).project().digest;
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        testing::PdbDiffFixture::write(
            objects / "stable.obj",
            emit_coff(ExportPlan({{"text", ".text", Rva{0x1010}, 1, SectionKind::Code, InitializedData{code}}},
                                 std::move(symbols), {}))
                .bytes);
        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        window.open_root(path_text(objects));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        for (int n = 0; n < rows->model()->rowCount(); ++n)
            if (rows->model()->index(n, 0).data().toString() == "_Stable3")
                rows->setCurrentIndex(rows->model()->index(n, 0));
        QCOMPARE(rows->currentIndex().data().toString(), QString("_Stable3"));
        std::filesystem::rename(objects, parked);
        auto reused=window.watch_inputReused();
        unsigned current_boundaries = 0;
        window.on_inputReused( this, [&](quint64, qsizetype input) {
            QCOMPARE(input, qsizetype(0));
            // The last report stays on screen until this one is complete.
            QCOMPARE(rows->model()->rowCount(), 5);
            QCOMPARE(rows->currentIndex().data().toString(), QString("_Stable3"));
            QVERIFY(status->text().startsWith("Comparing:"));
        });
        window.on_normalizationBoundary( this,
                [&](quint64, qsizetype input, qsizetype definitions, bool current) {
                    if (current && input == 0 && definitions == 1) {
                        ++current_boundaries;
                        QCOMPARE(rows->currentIndex().data().toString(), QString("_Stable3"));
                    }
                });
        SymbolEdit change;
        change.symbol_id = "external";
        change.name = "_PriorityReplayExternal";
        change.rva = Rva{0x2000};
        mapper.session().update_symbol(std::move(change));
        QTRY_VERIFY_WITH_TIMEOUT(reused.count() > 0 && current_boundaries > 0 && !mapper.session().busy() &&
                                     status->text().startsWith("Ready:"),
                                 20000);
        QCOMPARE(rows->model()->rowCount(), 5);
        QCOMPARE(rows->currentIndex().data().toString(), QString("_Stable3"));
        for (int n = 0; n < rows->model()->rowCount(); ++n)
            QCOMPARE(rows->model()->index(n, 1).data().toString(),
                     rows->model()->index(n, 0).data().toString() == "Entry" ? QString("differing")
                                                                             : QString("exact"));
        QCOMPARE(read_saved_snapshot(mapping).project().digest, digest);
    }
    void rows_wait_for_the_complete_report_through_repeated_edits()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto base = native_path(dir.path());
        testing::DiffFixture f(base, true);
        auto project = f.project;
        auto bytes = read_binary(f.image_path);
        project.contributions.front().size = 0x100;
        std::vector<Symbol> definitions{
            {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}};
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                          std::byte{0},    std::byte{0}, std::byte{0xc3}};
        for (unsigned n = 1; n < 16; ++n) {
            const auto id = "stable-" + std::to_string(n), name = "_Stable" + std::to_string(n);
            project.symbols.push_back(
                {id, name, {}, "code", Rva{0x1000 + n * 16}, SymbolBinding::External, SymbolKind::Function, 6});
            definitions.push_back(
                {id, name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", n * 16}, 6});
            std::copy(body.begin(), body.end(), bytes.begin() + 0x200 + n * 16);
        }
        const auto image = parse_pe(bytes);
        project.image.sha256 = image.sha256();
        testing::PdbDiffFixture::write(f.image_path, bytes);
        definitions.push_back(
            {"external", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}});
        const auto mapping = base / "definition-project", object = base / "definitions.obj";
        save_project_new(project, mapping);
        const auto digest = load_project_snapshot(mapping).project().digest;
        testing::PdbDiffFixture::write(
            object,
            emit_coff(ExportPlan({{"text", ".text", Rva{0x1000}, 1, SectionKind::Code,
                                   InitializedData{image.read(Rva{0x1000}, 0x100)}}},
                                 std::move(definitions), {{"field", "text", 1, RelocationKind::Dir32, "external", 0}}))
                .bytes);
        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        bool rows_too_early = false, hidden = false;
        unsigned edits = 0, current_definitions = 0;
        const auto first_rows =
            window.on_normalizationBoundary( this,
                    [&](quint64, qsizetype, qsizetype definitions, bool current) {
                        if (!current || definitions != 1)
                            return;
                        if (rows->model()->rowCount() != 0 || !status->text().startsWith("Comparing:")) {
                            rows_too_early = true;
                            return;
                        }
                        ++current_definitions;
                        QVERIFY(window->findChild<QLabel*>("imageDiffRunLabel")->text().contains("Comparing your objects"));
                        QVERIFY(!window->findChild<QPushButton*>("imageDiffSaveDefaults")->isEnabled());
                        if (!hidden) {
                            std::filesystem::rename(object, base / "parked.obj");
                            hidden = true;
                        }
                        if (edits < 12) {
                            ++edits;
                            SymbolEdit change;
                            change.symbol_id = "external";
                            change.name = QString("_EditedPrefix%1").arg(edits);
                            change.rva = Rva{0x2000};
                            mapper.session().update_symbol(std::move(change));
                        }
                    });
        window.open_input(path_text(object), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(rows_too_early ||
                                     (edits == 12 && !mapper.session().busy() && status->text().startsWith("Ready:")),
                                 30000);
        QVERIFY2(!rows_too_early, "Rows reached the table before the report was complete");
        QVERIFY(hidden && current_definitions >= 13);
        QCOMPARE(rows->model()->rowCount(), 16);
        QVERIFY(!window->findChild<QWidget*>("imageDiffRunPanel")->isVisible());
        QCOMPARE(read_saved_snapshot(mapping).project().digest, digest);
        QVERIFY(mapper.session().info().dirty);
        disconnect(first_rows);
        for (int n = 0; n < rows->model()->rowCount(); ++n)
            if (rows->model()->index(n, 0).data().toString() == "_Stable15")
                rows->setCurrentIndex(rows->model()->index(n, 0));
        QCOMPARE(rows->currentIndex().data().toString(), QString("_Stable15"));
        bool table_changed = false;
        unsigned later_edits = 0, later_boundaries = 0;
        const auto edit_again = [&] {
            ++later_edits;
            SymbolEdit change;
            change.symbol_id = "external";
            change.name = QString("_LaterEdit%1").arg(later_edits);
            change.rva = Rva{0x2000};
            mapper.session().update_symbol(std::move(change));
        };
        window.on_normalizationBoundary( this,
                [&](quint64, qsizetype, qsizetype definitions, bool current) {
                    if (!current || definitions != 1)
                        return;
                    if (rows->model()->rowCount() != 16 || rows->currentIndex().data().toString() != "_Stable15") {
                        table_changed = true;
                        return;
                    }
                    ++later_boundaries;
                    QVERIFY(status->text().startsWith("Comparing:"));
                    QVERIFY(window->findChild<QLabel*>("imageDiffRunLabel")->text().contains("last comparison"));
                    if (later_edits < 8)
                        edit_again();
                });
        edit_again();
        QTRY_VERIFY_WITH_TIMEOUT(
            table_changed || (later_edits == 8 && !mapper.session().busy() && status->text().startsWith("Ready:")),
            30000);
        QVERIFY2(!table_changed, "The table changed under the selection while a report was running");
        QVERIFY(later_boundaries >= 8);
        QCOMPARE(rows->model()->rowCount(), 16);
        QCOMPARE(rows->currentIndex().data().toString(), QString("_Stable15"));
        QCOMPARE(read_saved_snapshot(mapping).project().digest, digest);
    }
    void changed_reference_reuses_other_definitions_and_rebuilds_totals()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto base = native_path(dir.path());
        testing::DiffFixture f(base, true);
        auto bytes = read_binary(f.image_path);
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                          std::byte{0},    std::byte{0}, std::byte{0xc3}};
        std::copy(body.begin(), body.end(), bytes.begin() + 0x210);
        const auto image = parse_pe(bytes);
        testing::PdbDiffFixture::write(f.image_path, bytes);
        auto project = f.project;
        project.image.sha256 = image.sha256();
        project.contributions.front().size = 0x20;
        project.symbols.push_back(
            {"other", "Other", {}, "code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6});
        const auto mapping = base / "normalization-project", file = base / "normalization.obj";
        save_project_new(project, mapping);
        const auto digest = load_project_snapshot(mapping).project().digest;
        testing::PdbDiffFixture::write(
            file,
            emit_coff(
                ExportPlan(
                    {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code,
                      InitializedData{image.read(Rva{0x1000}, 0x16)}}},
                    {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
                     {"other", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 16}, 6},
                     {"external",
                      "_External",
                      SymbolBinding::External,
                      SymbolKind::Data,
                      UndefinedSymbol{Rva{0x2000}},
                      {}}},
                    {{"field", "text", 1, RelocationKind::Dir32, "external", 0}}))
                .bytes);
        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        auto* summary = window->findChild<QLabel*>("imageDiffSummary");
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        auto reused=window.watch_definitionsReused();
        auto whole=window.watch_reportReused();
        window.open_input(path_text(file), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY(status->text().contains("symbols 0 reused / 2 normalized"));
        std::filesystem::rename(file, base / "parked.obj");
        row_output_reads = 0;
        detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        unsigned edits = 0;
        const auto edit = [&] {
            SymbolEdit change;
            change.symbol_id = "external";
            change.rva = Rva{0x2000};
            change.name = QString("_ChangedExternal%1").arg(++edits);
            mapper.session().update_symbol(std::move(change));
        };
        window.on_definitionsReused( this, [&](quint64, qsizetype count) {
            QCOMPARE(count, qsizetype(1));
            QVERIFY(status->text().startsWith("Ready:"));
            QVERIFY(status->text().contains("symbols 1 reused / 1 normalized"));
            QVERIFY(!summary->text().contains("pending"));
            QCOMPARE(rows->model()->rowCount(), 2);
            for (int n = 0; n < 2; ++n)
                QCOMPARE(rows->model()->index(n, 1).data().toString(),
                         rows->model()->index(n, 0).data().toString() == "Entry" ? QString("differing")
                                                                                 : QString("exact"));
            if (edits < 12)
                QTimer::singleShot(0, window, edit);
        });
        edit();
        QTRY_VERIFY_WITH_TIMEOUT(edits == 12 && reused.count() == 12 && !mapper.session().busy() &&
                                     status->text().startsWith("Ready:"),
                                 30000);
        QCOMPARE(whole.count(), 0);
        QCOMPARE(row_output_reads.load(), 0u);
        QCOMPARE(read_saved_snapshot(mapping).project().digest, digest);
        QVERIFY(mapper.session().info().dirty);
        QVERIFY(window->findChild<QPushButton*>("imageDiffSaveDefaults")->isEnabled());
    }
    void complete_reports_advance_during_unrelated_metadata_edits()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto base = native_path(dir.path());
        testing::DiffFixture f(base, true);
        auto project = f.project;
        project.symbols.push_back({"metadata", "_Metadata"});
        const auto mapping = base / "metadata-project";
        save_project_new(project, mapping);
        const auto disk = load_project_snapshot(mapping).project().digest;
        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        auto* summary = window->findChild<QLabel*>("imageDiffSummary");
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        auto* defaults = window->findChild<QPushButton*>("imageDiffSaveDefaults");
        unsigned reuses = 0, fresh_boundaries = 0;
        window.on_normalizationBoundary( this,
                [&](quint64, qsizetype, qsizetype, bool current) {
                    if (current && mapper.session().info().dirty)
                        ++fresh_boundaries;
                });
        const auto edit = [&] {
            SymbolEdit change;
            change.symbol_id = "metadata";
            change.name = QString("_Metadata%1").arg(reuses + 1);
            mapper.session().update_symbol(std::move(change));
        };
        window.on_reportReused( this, [&](quint64) {
            ++reuses;
            QVERIFY(status->text().startsWith("Ready:"));
            QVERIFY(status->text().contains("inputs reused"));
            QVERIFY(status->text().contains("1 reused / 0 computed"));
            QVERIFY(!summary->text().contains("pending"));
            QVERIFY(defaults->isEnabled());
            QCOMPARE(rows->model()->rowCount(), 1);
            QCOMPARE(rows->model()->index(0, 1).data().toString(), QString("exact"));
            if (reuses < 12)
                QTimer::singleShot(0, window, edit);
        });
        window.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        const auto hidden = base / "parked.obj";
        std::filesystem::rename(f.object_path, hidden);
        row_output_reads = 0;
        detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        edit();
        QTRY_VERIFY_WITH_TIMEOUT(reuses == 12 && !mapper.session().busy() && status->text().startsWith("Ready:"),
                                 30000);
        QCOMPARE(fresh_boundaries, 0u);
        QCOMPARE(read_saved_snapshot(mapping).project().digest, disk);
        QVERIFY(mapper.session().info().dirty);
        // A referenced mapped rename must keep using fresh normalization.
        SymbolEdit changed;
        changed.symbol_id = "external";
        changed.name = "_ChangedExternal";
        changed.rva = Rva{0x2000};
        mapper.session().update_symbol(std::move(changed));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && status->text().startsWith("Ready:") &&
                                     rows->model()->index(0, 1).data().toString() == "differing",
                                 15000);
        QCOMPARE(reuses, 12u);
        QVERIFY(fresh_boundaries > 0);
        QCOMPARE(row_output_reads.load(), 0u);
    }
    void close_during_complete_report_replay_delivery()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto base = native_path(dir.path());
        testing::DiffFixture f(base);
        auto project = f.project;
        project.symbols.push_back({"metadata", "_Metadata"});
        const auto mapping = base / "metadata-project";
        save_project_new(project, mapping);
        auto mapper = std::make_unique<MainWindow>();
        mapper->open_project(path_text(mapping), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper->session().info().loaded && !mapper->session().busy(), 15000);
        compare::Access window = overview(*mapper);
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        window.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        window.on_reportReused( this, [&](quint64) { mapper.reset(); });
        SymbolEdit changed;
        changed.symbol_id = "metadata";
        changed.name = "_RenamedMetadata";
        mapper->session().update_symbol(std::move(changed));
        QTRY_VERIFY_WITH_TIMEOUT(window.isNull(), 15000);
        QVERIFY(output_reads().readers_idle());
    }
    void source_retention_refusal_keeps_full_comparison_and_captured_inputs()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()), true);
        auto project = f.project;
        project.name = std::string(3000, 'N');
        project.symbols.push_back({"metadata", "_Metadata"});
        const auto mapping = native_path(dir.path()) / "retention-project";
        save_project_new(project, mapping);
        const auto disk = load_project_snapshot(mapping).project().digest;
        const auto tree = native_path(dir.path()) / "objects", parked = native_path(dir.path()) / "parked";
        std::filesystem::create_directory(tree);
        std::filesystem::copy_file(f.object_path, tree / "unit.obj");
        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        compare::Access window = compare::new_project(mapper.project_context(), [](Rva) {}, &mapper, {}, 4096);
        window->show();
        activation(Qt::ApplicationActive);
        auto reuse=window.watch_inputReused();
        auto report_reuse=window.watch_reportReused();
        window.open_root(path_text(tree));
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") &&
                                     status->text().contains("comparison may take longer. Background preparation is off because the mapping snapshots exceed the retention limit."),
                                 15000);
        QCOMPARE(rows->model()->rowCount(), 1);
        QCOMPARE(rows->model()->index(0, 1).data().toString(), QString("exact"));
        std::filesystem::rename(tree, parked);
        SymbolEdit edit;
        edit.symbol_id = "external";
        edit.name = "_ChangedExternal";
        edit.rva = Rva{0x2000};
        mapper.session().update_symbol(std::move(edit));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") &&
                                     status->text().contains("comparison may take longer. Background preparation is off because the mapping snapshots exceed the retention limit.") &&
                                     status->text().contains("inputs reused"),
                                 15000);
        QCOMPARE(rows->model()->rowCount(), 1);
        QCOMPARE(rows->model()->index(0, 1).data().toString(), QString("differing"));
        // This edit otherwise qualifies for complete replay. Source admission
        // must refuse it while the full current comparison still completes.
        SymbolEdit metadata;
        metadata.symbol_id = "metadata";
        metadata.name = "_ChangedMetadata";
        mapper.session().update_symbol(std::move(metadata));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && status->text().startsWith("Ready:") &&
                                     status->text().contains("comparison may take longer. Background preparation is off because the mapping snapshots exceed the retention limit.") &&
                                     status->text().contains("inputs reused"),
                                 15000);
        QCOMPARE(rows->model()->index(0, 1).data().toString(), QString("differing"));
        QCOMPARE(reuse.count(), 0);
        QCOMPARE(report_reuse.count(), 0);
        QVERIFY(window->findChild<QAction*>("imageDiffShowOriginal")->isEnabled());
        QCOMPARE(read_saved_snapshot(mapping).project().digest, disk);
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(window.isNull(), 15000);
        QVERIFY(output_reads().readers_idle());
    }
    void close_during_normalization_boundary_releases_suspended_runs()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto mapper = std::make_unique<MainWindow>();
        mapper->open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper->session().info().loaded && !mapper->session().busy(), 15000);
        compare::Access window = overview(*mapper);
        bool closed = false;
        window.on_normalizationBoundary( this,
                [&](quint64, qsizetype, qsizetype, bool current) {
                    QVERIFY(current);
                    closed = true;
                    mapper.reset();
                });
        window.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(closed && window.isNull(), 15000);
        QVERIFY(output_reads().readers_idle());
    }
    void changed_settings_restart_a_run_and_reuse_captured_inputs()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        bool changed = false;
        quint64 old_request = 0;
        int deliveries = 0;
        window.on_inputCompared( this, [&](quint64 request, qsizetype, qsizetype) {
            ++deliveries;
            if (!changed) {
                changed = true;
                old_request = request;
                window->findChild<QCheckBox*>("imageDiffName")->setChecked(false);
                QVERIFY(!window->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Comparing:"));
                QVERIFY(!window->findChild<QAction*>("imageDiffOpenInDiff")->isEnabled());
            } else
                QVERIFY(request > old_request);
        });
        window.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(changed && deliveries >= 2, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        QVERIFY(window->findChild<QLabel*>("imageDiffStatus")->text().contains("inputs reused"));
        QVERIFY(!window->findChild<QCheckBox*>("imageDiffName")->isChecked());
        QVERIFY(!mapper.session().info().dirty);
    }
    void configured_unicode_root_and_missing_original()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto base = native_path(dir.path());
        const auto objects = base / std::filesystem::path(u8"objects-\u0394");
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        auto project = f.project;
        project.diff_configuration =
            parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects-\u0394'\n"}});
        const auto configured = base / "configured";
        save_project_new(project, configured);
        MainWindow mapper;
        mapper.open_project(path_text(configured), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_root({});
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY(w->findChild<QLabel*>("imageDiffSummary")->text().contains("1 exact"));
        QVERIFY(std::filesystem::remove(f.image_path)); // Synthetic input only; retained image stays valid.
        Session no_image;
        no_image.open(path_text(f.root));
        QTRY_VERIFY_WITH_TIMEOUT(no_image.info().loaded && !no_image.busy(), 15000);
        QVERIFY(!no_image.info().has_image);
        std::optional<ImageContextCapture> refused;
        no_image.read_image_context([&](auto c) { refused = std::move(c); });
        QVERIFY(refused && !refused->problem.isEmpty() && !refused->image && !refused->revision.valid());
    }
    void absolute_unit_paths_agree_across_comparison_windows_data()
    {
        QTest::addColumn<bool>("outside");
        QTest::newRow("inside objects folder") << false;
        QTest::newRow("outside objects folder") << true;
    }
    void absolute_unit_paths_agree_across_comparison_windows()
    {
        QFETCH(bool, outside);
        QTemporaryDir dir; QVERIFY(dir.isValid()); testing::DiffFixture f(native_path(dir.path()));
        const auto objects = native_path(dir.filePath("objects"));
        std::filesystem::create_directory(objects);
        const auto object = outside ? f.object_path : objects / "chosen.obj";
        if (!outside) std::filesystem::copy_file(f.object_path, object);
        std::filesystem::create_directories(f.root / ".local");
        { std::ofstream out(f.root / ".local/diff.toml");
          out << "schema_version=1\nrebuilt_root='" << objects.generic_string() << "'\n[units.unit]\nobject_path='" << object.generic_string() << "'\n"; }
        MainWindow mapper; mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        auto* status = mapper.findChild<QLabel*>("matchScoreStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Match scores for"), 15000);
        auto* units = mapper.findChild<QTableView*>("unitsOverview");
        QTRY_VERIFY_WITH_TIMEOUT(units->model()->rowCount() > 0, 15000);
        QCOMPARE(units->model()->index(0, 2).data().toString(), QString("exact"));
        auto image = overview(mapper);
        auto* image_status = image->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(image_status->text().startsWith("Ready:"), 15000);
        auto* rows = image->findChild<QTableView*>("imageDiffSymbols");
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        QCOMPARE(rows->model()->index(0, 1).data().toString(), QString("exact"));
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        window.follow_symbol("entry", "unit");
        activation(Qt::ApplicationActive);
        auto* score = window->findChild<QLabel*>("diffStatus");
        QVERIFY(score);
        QTRY_VERIFY2_WITH_TIMEOUT(score->text().contains("100.00% strict"), qPrintable(score->text()), 15000);
    }
    void absolute_this_machine_objects_folder_is_read_after_save_and_reopen()
    {
        QTemporaryDir dir; QVERIFY(dir.isValid()); testing::DiffFixture f(native_path(dir.path()));
        const auto objects = native_path(dir.filePath("absolute-objects"));
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        {
            Session session; session.open(path_text(f.root),path_text(f.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(),15000);
            const auto digest=session.info().digest, mapping=session.info().mapping_digest;
            SettingsWindow editor(session);
            bool chose = false;
            QTimer::singleShot(0, &editor, [&] {
                auto *chooser = editor.findChild<QFileDialog *>();
                QVERIFY(chooser);
                chooser->selectFile(path_text(objects));
                chose = QMetaObject::invokeMethod(chooser, "accept", Qt::DirectConnection);
            });
            editor.findChild<QPushButton *>("settingsBrowse_objects_folder")->click();
            QVERIFY(chose);
            editor.findChild<QPushButton *>("settingsApply_objects_folder")->click();
            QTRY_VERIFY_WITH_TIMEOUT(session.info().dirty && !session.busy(),15000);
            QCOMPARE(session.info().digest, digest); QCOMPARE(session.info().mapping_digest, mapping);
            session.save("Objects folder");
            QTRY_VERIFY_WITH_TIMEOUT(!session.info().dirty && !session.busy(),15000);
            QCOMPARE(session.info().digest, digest); QCOMPARE(session.info().mapping_digest, mapping);
        }
        MainWindow mapper; mapper.open_project(path_text(f.root),path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        QCOMPARE(mapper.session().info().diff_configuration.rebuilt_root(), objects.generic_string());
        auto* status=mapper.findChild<QLabel*>("matchScoreStatus");
        mapper.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Match scores for"),15000);
        auto* units=mapper.findChild<QTableView*>("unitsOverview");
        QVERIFY(units); QTRY_VERIFY_WITH_TIMEOUT(units->model()->rowCount()>0,15000);
        QCOMPARE(units->model()->index(0, 2).data().toString(), QString("exact"));
    }
    void match_scores_say_where_the_objects_folder_is_set()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* refresh = mapper.findChild<QAction*>("refreshMatchScoresAction");
        auto* status = mapper.findChild<QLabel*>("matchScoreStatus");
        QVERIFY(refresh && status);
        // Apply is enough for a comparison, so the tip does not ask for a saved folder.
        QVERIFY2(!refresh->toolTip().contains("saved") && refresh->toolTip().contains("objects folder"),
                 qPrintable(refresh->toolTip()));
        refresh->trigger();
        const QString where = QStringLiteral("settings");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("Choose the objects folder"), 15000);
        QVERIFY(mapper.findChild<QPushButton *>("matchOpenSettings")->isEnabled());
        QVERIFY2(
            status->text().contains(QStringLiteral("Choose the objects folder to compare. Open settings.")),
            qPrintable(status->text()));
        // The Diff window says the same when it looks for the object, and the place it names is there.
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window->show();
        window.follow_symbol("entry", "unit");
        auto* diff_status = window->findChild<QLabel*>("diffStatus");
        QVERIFY(diff_status);
        QTRY_VERIFY_WITH_TIMEOUT(diff_status->text().contains("No objects folder is set"), 15000);
        QVERIFY2(diff_status->text().contains(where, Qt::CaseInsensitive), qPrintable(diff_status->text()));
        // It names the object it looked for.
        QCOMPARE(
            diff_status->text(),
            QStringLiteral("No objects folder is set, so unit.obj cannot be found. Choose the object with "
                           "Your object…, or open Settings and choose the objects folder."));
        QMenu* unit_menu = nullptr;
        for (auto* action : window->menuBar()->actions())
            if (action->text() == "Build") unit_menu = action->menu();
        auto* panel = window->findChild<QAction*>("diffBuildPanelAction");
        QVERIFY(unit_menu && panel && unit_menu->actions().contains(panel));
        QCOMPARE(panel->text(), QStringLiteral("Build panel…"));
        panel->trigger();
        auto* set_up = window->findChild<QPushButton*>("setUpDiffBuild");
        QVERIFY(set_up);
        QCOMPARE(set_up->text(), QStringLiteral("Set up…"));
        QTRY_VERIFY_WITH_TIMEOUT(set_up->isVisible() && set_up->isEnabled(), 15000);
    }
    void renaming_a_module_takes_its_default_object_path_along()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto base = native_path(dir.path());
        const auto objects = base / "objects";
        std::filesystem::create_directory(objects);
        // Only the renamed object exists, so a score or an opened object proves the new path was used.
        std::filesystem::copy_file(f.object_path, objects / "Renamed.obj");
        auto project = f.project;
        project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n"}});
        const auto configured = base / "configured";
        save_project_new(project, configured);
        MainWindow mapper;
        mapper.open_project(path_text(configured), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window->show();
        window.follow_symbol("entry", "unit");
        auto* object = window->findChild<QLineEdit*>("diffObjectPath");
        QVERIFY(object);
        QTRY_VERIFY_WITH_TIMEOUT(object->text().endsWith("unit.obj"), 15000);
        auto* modules = mapper.findChild<QTreeView*>("modulesView");
        auto* rename = mapper.findChild<QPushButton*>("renameModuleButton");
        QVERIFY(modules && rename && modules->model()->rowCount() == 1);
        modules->setCurrentIndex(modules->model()->index(0, 0));
        emit modules->clicked(modules->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(), 15000);
        const auto module_path = [&] { return mapper.session().info().module_summaries.front().object_path; };
        // Opens Rename, lets edit change the fields, and accepts or cancels. Returns what the path field showed first.
        const auto rename_with = [&](const std::function<void(QLineEdit&, QLineEdit&)>& edit, bool accept) {
            QString shown, problem;
            QTimer::singleShot(0, &mapper, [&] {
                auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
                if (!dialog || dialog->objectName() != "renameModuleDialog") { problem = "Rename did not open"; return; }
                auto* name = dialog->findChild<QLineEdit*>("moduleName");
                auto* path = dialog->findChild<QLineEdit*>("moduleObjectPath");
                if (!name || !path) { problem = "Rename has no name or path field"; dialog->reject(); return; }
                shown = path->text();
                edit(*name, *path);
                if (accept) QTest::mouseClick(dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok), Qt::LeftButton);
                else dialog->reject();
            });
            const auto generation = mapper.session().info().generation;
            modules->setCurrentIndex(modules->model()->index(0, 0));
            emit modules->clicked(modules->model()->index(0, 0));
            (void)QTest::qWaitFor([&] { return rename->isEnabled(); }, 15000);
            rename->click();
            if (accept) (void)QTest::qWaitFor([&] { return !mapper.session().busy() && mapper.session().info().generation > generation; }, 15000);
            return problem.isEmpty() ? shown : problem;
        };
        const auto type = [](QLineEdit& field, const QString& value) {
            QTest::keyClick(&field, Qt::Key_A, Qt::ControlModifier);
            QTest::keyClicks(&field, value);
        };
        QString followed;
        QCOMPARE(rename_with([&](QLineEdit& name, QLineEdit& path) { type(name, "Renamed"); followed = path.text(); }, true),
                 QStringLiteral("unit.obj"));
        QCOMPARE(followed, QStringLiteral("Renamed.obj"));
        QCOMPARE(mapper.session().info().module_summaries.front().name, QStringLiteral("Renamed"));
        QCOMPARE(module_path(), QStringLiteral("Renamed.obj"));
        // The Diff window opens the object at the new path by itself.
        QTRY_VERIFY_WITH_TIMEOUT(object->text().endsWith("Renamed.obj"), 15000);
        // Scores and the Units list compare the object at the new path.
        auto* refresh = mapper.findChild<QAction*>("refreshMatchScoresAction");
        auto* status = mapper.findChild<QLabel*>("matchScoreStatus");
        refresh->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Match scores for"), 15000);
        auto* units = mapper.findChild<QTableView*>("unitsOverview");
        QVERIFY(units && units->model()->rowCount() == 1);
        QCOMPARE(units->model()->index(0, 2).data().toString(), QString("exact"));
        auto* sidebar = window->findChild<QTabBar*>("diffSidebarTabs");
        auto* unit_list = window->findChild<QListWidget*>("diffUnits");
        sidebar->setCurrentIndex(1);
        QListWidgetItem* unit_row = nullptr;
        for (int n = 0; n < unit_list->count(); ++n)
            if (!unit_list->item(n)->data(SymbolListDelegate::section_role).toBool()) unit_row = unit_list->item(n);
        QVERIFY(unit_row);
        QVERIFY2(unit_row->text().startsWith("Renamed"), qPrintable(unit_row->text()));
        QCOMPARE(unit_row->data(SymbolListDelegate::score_role).toDouble(), 100.0);
        sidebar->setCurrentIndex(0);
        // A path the user typed stops following the name.
        QCOMPARE(rename_with([&](QLineEdit& name, QLineEdit& path) {
            type(path, "custom/kept.obj"); type(name, "Again"); followed = path.text();
        }, true), QStringLiteral("Renamed.obj"));
        QCOMPARE(followed, QStringLiteral("custom/kept.obj"));
        QCOMPARE(module_path(), QStringLiteral("custom/kept.obj"));
        // A path that is not the default for the name stays as it is.
        QCOMPARE(rename_with([&](QLineEdit& name, QLineEdit& path) { type(name, "Third"); followed = path.text(); }, true),
                 QStringLiteral("custom/kept.obj"));
        QCOMPARE(followed, QStringLiteral("custom/kept.obj"));
        QCOMPARE(mapper.session().info().module_summaries.front().name, QStringLiteral("Third"));
        QCOMPARE(module_path(), QStringLiteral("custom/kept.obj"));
        // Cancel writes nothing.
        const auto before = mapper.session().info().generation;
        QCOMPARE(rename_with([&](QLineEdit& name, QLineEdit&) { type(name, "Never"); }, false), QStringLiteral("custom/kept.obj"));
        QCOMPARE(mapper.session().info().generation, before);
    }
    void rename_dialog_reports_path_key_override() {
        QTemporaryDir dir;QVERIFY(dir.isValid());testing::DiffFixture f(native_path(dir.path()));
        auto project=f.project;project.diff_configuration=parse_diff_configuration({{"diff.toml","[objects.\"unit.obj\"]\npath='fixed.obj'\n"}});
        const auto root=native_path(dir.path())/"configured";save_project_new(project,root);
        MainWindow mapper;mapper.open_project(path_text(root),path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        auto* modules=mapper.findChild<QTreeView*>("modulesView");auto* rename=mapper.findChild<QPushButton*>("renameModuleButton");
        QVERIFY(modules&&rename);modules->setCurrentIndex(modules->model()->index(0,0));emit modules->clicked(modules->currentIndex());
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(),15000);
        QString note;bool visible=false;
        QTimer::singleShot(0,&mapper,[&] {
            if(auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget())) {
                if(auto* label=dialog->findChild<QLabel*>("renameModuleOverride")){note=label->text();visible=label->isVisible();}
                dialog->reject();
            }
        });
        rename->click();QVERIFY(visible);
        QCOMPARE(
            note,
            QStringLiteral(
                "Settings reads this object from fixed.obj instead. Change it there to use the new path."));
        QVERIFY(!mapper.session().info().dirty);
    }
    void rename_checks_the_object_path_before_it_closes()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.schema_version = 2;
        project.modules.push_back({"extra", "Extra", "extra.obj", "modules/extra.toml"});
        // A unit of the other module has a path of its own.
        project.comparison_units = {{"extra-main", "extra", "Extra main", "extra.obj", {}, {}, {}},
                                    {"extra-side", "extra", "Extra side", "sub/side.obj", {}, {}, {}}};
        // An object path in the settings wins over the module's.
        project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\n[units.unit]\nobject_path='main.obj'\n"}});
        const auto configured = native_path(dir.path()) / "configured";
        save_project_new(project, configured);
        MainWindow mapper;
        mapper.open_project(path_text(configured), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* modules = mapper.findChild<QTreeView*>("modulesView");
        auto* rename = mapper.findChild<QPushButton*>("renameModuleButton");
        QVERIFY(modules && rename);
        QModelIndex unit_row;
        for (int row = 0; row < modules->model()->rowCount(); ++row)
            if (modules->model()->index(row, 0).data().toString() == "Unit") unit_row = modules->model()->index(row, 0);
        QVERIFY(unit_row.isValid());
        modules->setCurrentIndex(unit_row);
        emit modules->clicked(unit_row);
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(), 15000);
        const auto generation = mapper.session().info().generation;
        QStringList seen;
        bool ok_follows_fields = false, still_open = true;
        QString note, tip;
        QTimer::singleShot(0, &mapper, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog || dialog->objectName() != "renameModuleDialog") { seen << "Rename did not open"; return; }
            auto* name = dialog->findChild<QLineEdit*>("moduleName");
            auto* path = dialog->findChild<QLineEdit*>("moduleObjectPath");
            auto* problem = dialog->findChild<QLabel*>("renameModuleProblem");
            auto* ok = dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok);
            if (!name || !path || !problem) { seen << "Rename has no name, path or problem line"; dialog->reject(); return; }
            if (auto* line = dialog->findChild<QLabel*>("renameModuleOverride")) note = line->text();
            tip = path->toolTip();
            // OK waits for both fields.
            const auto name_text = name->text(), path_text_before = path->text();
            path->clear(); const bool without_path = !ok->isEnabled();
            path->setText(path_text_before); name->clear(); const bool without_name = !ok->isEnabled();
            name->setText(name_text); ok_follows_fields = without_path && without_name && ok->isEnabled();
            // Each refused path keeps the dialog open and says why.
            for (const auto* value : {"EXTRA.obj", "SUB/side.obj", "..\\x.obj", "C:/x.obj", "con.obj"}) {
                path->setText(value);
                QTest::mouseClick(ok, Qt::LeftButton);
                seen << (dialog->isVisible() && problem->isVisible() ? problem->text() : QStringLiteral("closed"));
            }
            still_open = dialog->isVisible();
            // A Windows separator is fine: it is stored with /.
            path->setText("sub\\unit.obj");
            QTest::mouseClick(ok, Qt::LeftButton);
        });
        rename->click();
        QCOMPARE(
            note,
            QStringLiteral(
                "Settings reads this object from main.obj instead. Change it there to use the new path."));
        QCOMPARE(tip, QStringLiteral("Where this module's object is, in the objects folder. While it is the name plus .obj, it changes with the name."));
        QVERIFY(ok_follows_fields);
        QVERIFY(still_open);
        const QString inside = QStringLiteral("Use a path inside the objects folder, with / between folders, such as sub/unit.obj.");
        QCOMPARE(seen, QStringList({QStringLiteral("Module Extra already uses extra.obj. Choose another object path."),
                                    QStringLiteral("Module Extra already uses sub/side.obj. Choose another object path."),
                                    inside, inside, inside}));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        // Only the accepted path was applied, in one step.
        QCOMPARE(mapper.session().info().generation, generation + 1);
        QString applied;
        for (const auto& summary : mapper.session().info().module_summaries) if (summary.id == "unit") applied = summary.object_path;
        QCOMPARE(applied, QStringLiteral("sub/unit.obj"));
    }
    void rename_keeps_an_unchanged_path_that_differs_from_its_own_object_by_case()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.schema_version = 2;
        // The module's own object has the same path in other case.
        project.comparison_units = {{"unit-upper", "unit", "Unit upper", "UNIT.OBJ", {}, {}, {}}};
        const auto configured = native_path(dir.path()) / "configured";
        save_project_new(project, configured);
        MainWindow mapper;
        mapper.open_project(path_text(configured), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* modules = mapper.findChild<QTreeView*>("modulesView");
        auto* rename = mapper.findChild<QPushButton*>("renameModuleButton");
        QVERIFY(modules && rename);
        QModelIndex unit_row;
        for (int row = 0; row < modules->model()->rowCount(); ++row)
            if (modules->model()->index(row, 0).data().toString() == "Unit") unit_row = modules->model()->index(row, 0);
        QVERIFY(unit_row.isValid());
        modules->setCurrentIndex(unit_row);
        emit modules->clicked(unit_row);
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(), 15000);
        const auto generation = mapper.session().info().generation;
        QString refused;
        QTimer::singleShot(0, &mapper, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog || dialog->objectName() != "renameModuleDialog") { refused = "Rename did not open"; return; }
            auto* name = dialog->findChild<QLineEdit*>("moduleName");
            auto* path = dialog->findChild<QLineEdit*>("moduleObjectPath");
            auto* problem = dialog->findChild<QLabel*>("renameModuleProblem");
            auto* ok = dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok);
            // Only the name changes; the path stays unit.obj.
            name->setText("Kept"); path->setText("unit.obj");
            QTest::mouseClick(ok, Qt::LeftButton);
            if (dialog->isVisible()) { refused = problem->text(); dialog->reject(); }
        });
        rename->click();
        QCOMPARE(refused, QString());
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QString name, path;
        for (const auto& summary : mapper.session().info().module_summaries)
            if (summary.id == "unit") { name = summary.name; path = summary.object_path; }
        QCOMPARE(name, QStringLiteral("Kept"));
        QCOMPARE(path, QStringLiteral("unit.obj"));
    }
    void new_module_asks_for_a_name_and_an_object_path()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* create = mapper.findChild<QPushButton*>("createModuleButton");
        QVERIFY(create);
        QTRY_VERIFY_WITH_TIMEOUT(create->isEnabled(), 15000);
        bool labelled = false, placeholder = false, empty_refused = false, filled_allowed = false;
        QString problem;
        QTimer::singleShot(0, &mapper, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog || dialog->objectName() != "newModuleDialog") { problem = "New module did not open"; return; }
            auto* name = dialog->findChild<QLineEdit*>("moduleName");
            auto* path = dialog->findChild<QLineEdit*>("moduleObjectPath");
            auto* ok = dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok);
            for (auto* label : dialog->findChildren<QLabel*>()) labelled |= label->text() == "Object path";
            placeholder = path->placeholderText() == "Path under the objects folder";
            empty_refused = !ok->isEnabled();
            name->setText("Fresh");
            filled_allowed = ok->isEnabled() && path->text() == "Fresh.obj";
            path->clear();
            empty_refused = empty_refused && !ok->isEnabled();
            dialog->reject();
        });
        create->click();
        QVERIFY2(problem.isEmpty(), qPrintable(problem));
        QVERIFY(labelled);
        QVERIFY(placeholder);
        QVERIFY(empty_refused);
        QVERIFY(filled_allowed);
    }
    void symbols_match_column_and_refresh_deltas()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto base = native_path(dir.path());
        const auto objects = base / "objects";
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        auto project = f.project;
        project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n"}});
        const auto configured = base / "configured";
        save_project_new(project, configured);
        MainWindow mapper;
        mapper.open_project(path_text(configured), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* symbols = mapper.findChild<QTableView*>("symbolResults");
        auto* status = mapper.findChild<QLabel*>("matchScoreStatus");
        auto* refresh = mapper.findChild<QAction*>("refreshMatchScoresAction");
        QVERIFY(symbols && status && refresh);
        QVERIFY(symbols->isColumnHidden(catalog_match_column));
        QTRY_VERIFY_WITH_TIMEOUT(symbols->model()->rowCount() > 0, 15000);
        const auto entry_row = [&] {
            for (int row = 0; row < symbols->model()->rowCount(); ++row)
                if (symbols->model()->index(row, 0).data().toString() == "Entry") return row;
            return -1;
        };
        QVERIFY(entry_row() >= 0);
        refresh->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Match scores for"), 15000);
        QVERIFY2(!status->text().contains("Since the previous refresh"), qPrintable(status->text()));
        QVERIFY2(!status->text().contains("unit cache"), qPrintable(status->text()));
        const auto unit_cache = configured / ".local" / "diffzilla" / "diff" / "cache" / "units";
        const auto cached_units = [&] {
            std::size_t count = 0;
            for (const auto& entry : std::filesystem::directory_iterator(unit_cache))
                count += entry.path().extension() == ".json";
            return count;
        };
        QCOMPARE(cached_units(), std::size_t(1));
        // Unchanged inputs: the unit comes from the cache, with the same scores.
        status->clear();
        refresh->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Match scores for"), 15000);
        QVERIFY2(status->text().contains("1 unchanged objects reused from the last run"), qPrintable(status->text()));
        QCOMPARE(cached_units(), std::size_t(1));
        QVERIFY(!symbols->isColumnHidden(catalog_match_column));
        QCOMPARE(symbols->model()->headerData(catalog_match_column, Qt::Horizontal).toString(), QString("Match"));
        QCOMPARE(symbols->model()->index(entry_row(), catalog_match_column).data().toString(), QString("100.00%"));
        QCOMPARE(symbols->model()->index(entry_row(), catalog_match_column).data(Qt::ToolTipRole).toString(), QString("exact"));
        auto* modules = mapper.findChild<QTreeView*>("modulesView");
        QVERIFY(modules && modules->model()->columnCount() == 4 && modules->model()->rowCount() > 0);
        QCOMPARE(modules->model()->headerData(3, Qt::Horizontal).toString(), QString("Exact"));
        QCOMPARE(modules->model()->index(0, 3).data().toString(), QString("1/1 symbols"));
        auto* units = mapper.findChild<QTableView*>("unitsOverview");
        QVERIFY(units && units->model()->rowCount() == 1);
        QCOMPARE(units->model()->index(0, 2).data().toString(), QString("exact"));
        QCOMPARE(units->model()->index(0, 3).data().toString(), QString("100.00%"));
        QCOMPARE(units->model()->index(0, 4).data().toString(), QString("100.00%"));
        QCOMPARE(units->model()->index(0, 5).data().toString(), QString("1/1"));
        QCOMPARE(units->model()->index(0, 6).data().toString(), QString());
        // The mapper's Objects panel uses the workspace's column names.
        QStringList headers;
        for (int column = 3; column < 6; ++column)
            headers << units->model()->headerData(column, Qt::Horizontal).toString();
        QCOMPARE(headers, (QStringList{"Code fuzzy", "Code exact", "Functions exact"}));
        auto* totals = mapper.findChild<QLabel*>("unitsTotals");
        QVERIFY2(totals->text().contains("Code fuzzy 100.00% · Code exact 100.00% · 1 of 1 functions") && totals->text().contains("1 exact · 0 may change"), qPrintable(totals->text()));
        QVERIFY2(totals->toolTip().contains("1 of 1 objects exact, 1 built"), qPrintable(totals->toolTip()));
        QVERIFY2(!totals->toolTip().contains("strict"), qPrintable(totals->toolTip()));
        QVERIFY(mapper.findChild<QPushButton*>("exportUnitsReportButton")->isEnabled());
        // The workspace tree lists the scored object and opens its definitions.
        mapper.activate_symbol("entry", Rva{0x1000});
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto diff_window = compare::object(mapper);
        QVERIFY(diff_window);
        auto* tree = diff_window.findChild<QTreeView*>("workspaceTree");
        auto* show_tree = diff_window.findChild<QAction*>("workspaceTreeAction");
        QVERIFY(tree && show_tree);
        show_tree->setChecked(true);
        QVERIFY(tree->isVisible());
        auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
        auto* object_tree = static_cast<ObjectTreeModel*>(filter->sourceModel());
        QTRY_VERIFY_WITH_TIMEOUT(object_tree->find("unit.obj").isValid(), 15000);
        const auto object = object_tree->find("unit.obj");
        QCOMPARE(object.data(ObjectTreeModel::ScoreRole).toDouble(), 100.0);
        QVERIFY(object.data(ObjectTreeModel::ExactRole).toBool());
        tree->setCurrentIndex(filter->mapFromSource(object));
        diff_window.findChild<QAction*>("workspaceOpenObject")->trigger();
        auto* workspace = mapper.comparison_workspace();
        QCOMPARE(workspace->size(), DiffWorkspace::Object);
        auto* definitions = workspace->findChild<QTreeView*>("workspaceObjectRows");
        QVERIFY(definitions && definitions->isVisible());
        QTRY_VERIFY_WITH_TIMEOUT(definitions->model()->rowCount() > 0, 15000);
        if (const auto capture = qEnvironmentVariable("DIFFZILLA_MATCH_SCORES_CAPTURE"); !capture.isEmpty()) {
            mapper.findChild<QDockWidget*>("unitsDock")->show();
            mapper.findChild<QDockWidget*>("unitsDock")->raise();
            mapper.resize(1400, 900);
            QCoreApplication::processEvents();
            QVERIFY(mapper.grab().save(capture));
        }
        // A rebuild that loses the object shows the regression as a delta.
        QVERIFY(std::filesystem::remove(objects / "unit.obj"));
        status->clear();
        refresh->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Match scores for"), 15000);
        QVERIFY2(status->text().contains("1 lost exact"), qPrintable(status->text()));
        QVERIFY(symbols->model()->index(entry_row(), catalog_match_column).data().toString() != "100.00%");
        QCOMPARE(units->model()->index(0, 2).data().toString(), QString("not-built"));
        // A unit nothing could score is listed apart, and never counted as zero.
        QVERIFY2(totals->text().contains("1 object with no score"), qPrintable(totals->text()));
        QVERIFY2(totals->text().contains("0 of 0 functions"), qPrintable(totals->text()));
        // The workspace still shows the open object's last score, marked as missing.
        QTRY_VERIFY_WITH_TIMEOUT(object_tree->find("unit.obj").data(ObjectTreeModel::FactsRole).toJsonObject()["missing"].toBool(), 15000);
        QCOMPARE(object_tree->find("unit.obj").data(ObjectTreeModel::ScoreRole).toDouble(), 100.0);
        QVERIFY(!mapper.session().info().dirty);
        // The last refresh is kept as local state and shown again after reopening.
        const auto saved = configured / ".local" / "diffzilla" / "diff" / "match-report.json";
        QVERIFY(std::filesystem::is_regular_file(saved));
        std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        // Saved scores are current only for the build of the tool that made them.
        QFile saved_file(QString::fromStdU16String(saved.u16string()));
        QVERIFY(saved_file.open(QIODevice::ReadOnly));
        const auto saved_bytes = saved_file.readAll();
        saved_file.close();
        const auto saved_report = QJsonDocument::fromJson(saved_bytes).object();
        QVERIFY(!saved_report.value("tool").toString().isEmpty());
        const auto status_with = [&](const QByteArray& bytes) {
            QFile out(QString::fromStdU16String(saved.u16string()));
            if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate) || out.write(bytes) != bytes.size()) return QString("not written");
            out.close();
            MainWindow window;
            window.open_project(path_text(configured), path_text(f.image_path));
            auto* label = window.findChild<QLabel*>("matchScoreStatus");
            (void)QTest::qWaitFor([&] { return label->text().startsWith("Match scores for") || label->text().startsWith("The saved match scores could not be read"); }, 15000);
            return label->text() + '\n' + window.findChild<QLabel*>("unitsTotals")->text();
        };
        auto other_build = saved_report;
        other_build["tool"] = "diffzilla-gui another build";
        auto other_text = status_with(QJsonDocument(other_build).toJson(QJsonDocument::Compact));
        QVERIFY2(other_text.contains("made by another build of diffzilla"), qPrintable(other_text));
        // The totals say why too, and blame no mapping change that never happened.
        QVERIFY2(other_text.contains("scores out of date: made by another build of diffzilla")
                     && !other_text.contains("mapping change"), qPrintable(other_text));
        auto no_build = saved_report;
        no_build.remove("tool");
        other_text = status_with(QJsonDocument(no_build).toJson(QJsonDocument::Compact));
        QVERIFY2(other_text.contains("made by another build of diffzilla"), qPrintable(other_text));
        auto old_states = saved_report;
        old_states["schema_version"] = 2;
        const auto old_text = status_with(QJsonDocument(old_states).toJson(QJsonDocument::Compact));
        QVERIFY2(old_text.contains("saved match scores could not be read"), qPrintable(old_text));
        {
            QFile out(QString::fromStdU16String(saved.u16string()));
            QVERIFY(out.open(QIODevice::WriteOnly | QIODevice::Truncate) && out.write(saved_bytes) == saved_bytes.size());
        }
        MainWindow reopened;
        reopened.open_project(path_text(configured), path_text(f.image_path));
        auto* reopened_status = reopened.findChild<QLabel*>("matchScoreStatus");
        auto* reopened_symbols = reopened.findChild<QTableView*>("symbolResults");
        QTRY_VERIFY_WITH_TIMEOUT(reopened_status->text().startsWith("Match scores for"), 15000);
        QVERIFY2(reopened_status->text().contains("from the refresh at")
                     && !reopened_status->text().contains("before later mapping changes")
                     && !reopened_status->text().contains("another build"),
                 qPrintable(reopened_status->text()));
        QTRY_VERIFY_WITH_TIMEOUT(reopened_symbols->model()->rowCount() > 0, 15000);
        QVERIFY(!reopened_symbols->isColumnHidden(catalog_match_column));
        // The rebuilt object is back, so the next refresh regains the exact match.
        reopened_status->clear();
        reopened.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(reopened_status->text().startsWith("Match scores for"), 15000);
        QVERIFY2(reopened_status->text().contains("1 newly exact")
                     && reopened_status->text().contains("1 unchanged objects reused from the last run"),
                 qPrintable(reopened_status->text()));
        // An unsaved draft is keyed by its own content, not by the saved digest it keeps.
        const auto before_draft = cached_units();
        auto& session = reopened.session();
        QVERIFY(!session.info().module_summaries.empty());
        session.rename_module(session.info().module_summaries.front().id, "Draft module");
        QTRY_VERIFY_WITH_TIMEOUT(session.info().dirty && !session.busy(), 15000);
        reopened_status->clear();
        reopened.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(reopened_status->text().startsWith("Match scores for"), 15000);
        QVERIFY2(!reopened_status->text().contains("unit cache"), qPrintable(reopened_status->text()));
        QCOMPARE(cached_units(), before_draft + 1);
        reopened_status->clear();
        reopened.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(reopened_status->text().startsWith("Match scores for"), 15000);
        QVERIFY2(reopened_status->text().contains("1 unchanged objects reused from the last run"),
                 qPrintable(reopened_status->text()));
        QCOMPARE(cached_units(), before_draft + 1);
        // While scores are shown, an edit refreshes them without a request.
        auto* follow = reopened.findChild<QAction*>("followMatchScoresAction");
        QVERIFY(follow);
        follow->setChecked(true);
        reopened_status->clear();
        session.rename_module(session.info().module_summaries.front().id, "Followed module");
        QTRY_VERIFY_WITH_TIMEOUT(reopened_status->text().startsWith("Match scores for"), 15000);
        QCOMPARE(cached_units(), before_draft + 2);
        {
            QSettings settings;
            const auto key = QStringLiteral("diff/refreshOpenObjectOnly");
            const auto previous = settings.value(key);
            const auto restore = qScopeGuard([&] {
                if (previous.isValid()) settings.setValue(key, previous);
                else settings.remove(key);
            });
            auto* timer = reopened.findChild<QTimer*>("followMatchScoresTimer");
            QVERIFY(timer);
            QVERIFY(!timer->isActive());
            timer->setInterval(60000);
            settings.setValue(key, true);
            QVERIFY(std::filesystem::remove(objects / "unit.obj"));
            reopened_status->clear();
            const auto generation = session.info().generation;
            session.rename_module(session.info().module_summaries.front().id, "Open-object-only module");
            QTRY_VERIFY_WITH_TIMEOUT(session.info().generation != generation && !session.busy(), 15000);
            QVERIFY(!timer->isActive());
            auto* reopened_units = reopened.findChild<QTableView*>("unitsOverview");
            QVERIFY(reopened_units);
            QCOMPARE(reopened_units->model()->index(0, 2).data().toString(), QString("exact"));
            QVERIFY(QMetaObject::invokeMethod(timer, "timeout"));
            QVERIFY(reopened_status->text().isEmpty());
            reopened.findChild<QAction*>("refreshMatchScoresAction")->trigger();
            QTRY_VERIFY2_WITH_TIMEOUT(reopened_status->text().startsWith("Match scores for"), qPrintable(reopened_status->text()), 15000);
            QCOMPARE(reopened_units->model()->index(0, 2).data().toString(), QString("not-built"));
            std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        }
        // Turned off, an edit leaves the scores marked out of date.
        follow->setChecked(false);
        reopened_status->clear();
        session.rename_module(session.info().module_summaries.front().id, "Unfollowed module");
        QTRY_VERIFY_WITH_TIMEOUT(session.info().dirty && !session.busy(), 15000);
        QTest::qWait(2500);
        QVERIFY2(reopened_status->text().isEmpty(), qPrintable(reopened_status->text()));
    }
    void overview_navigation_settings_and_saved_source()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto tree = native_path(dir.path()) / "objects";
        std::filesystem::create_directory(tree);
        std::filesystem::copy_file(f.object_path, tree / "unit.obj");
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_root(path_text(tree));
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        auto* summary = w->findChild<QLabel*>("imageDiffSummary");
        auto* rows = w->findChild<QTableView*>("imageDiffSymbols");
        auto* ranges = w->findChild<QTableView*>("imageDiffRanges");
        auto* details = w->findChild<QPlainTextEdit*>("imageDiffDetails");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY2(summary->text().contains("1 exact"), qPrintable(summary->text()));
        QCOMPARE(rows->model()->rowCount(), 1);
        QVERIFY(ranges->model()->rowCount() > 0);
        QCOMPARE(rows->model()->index(0, 0).data().toString(), QString("Entry"));
        QCOMPARE(rows->model()->index(0, 2).data().toString(), QString("100.00%"));
        QVERIFY(details->toPlainText().contains("comparison_input_identity"));
        QVERIFY(details->toPlainText().contains("original_image"));
        QVERIFY(details->toPlainText().contains("loaded-origin"));
        const auto screenshot = qEnvironmentVariable("DIFFZILLA_IMAGE_DIFF_CAPTURE");
        if (!screenshot.isEmpty())
            QVERIFY(w->grab().save(screenshot));
        QVERIFY(!mapper.session().info().dirty);
        auto* show = w->findChild<QAction*>("imageDiffShowOriginal");
        QVERIFY(show->isEnabled());
        mapper.navigate(Rva{0x1005});
        QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value, std::uint32_t(0x1005), 10000);
        show->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value, std::uint32_t(0x1000), 10000);
        auto* names = w->findChild<QCheckBox*>("imageDiffName");
        names->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && details->toPlainText().contains("override"),
                                 15000);
        QVERIFY(!mapper.session().info().dirty);
        auto* defaults = w->findChild<QPushButton*>("imageDiffSaveDefaults");
        QVERIFY(defaults->isEnabled());
        defaults->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QVERIFY(!mapper.session().info().diff_configuration.preferences().name);
        auto* source = w->findChild<QComboBox*>("imageDiffSource");
        source->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready: saved"), 15000);
        QVERIFY(names->isChecked());
        QVERIFY(!defaults->isEnabled());
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        source->setCurrentIndex(0);
        w.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready: applied"), 15000);
        QVERIFY(details->toPlainText().contains("single-input") || details->toPlainText().contains("explicit"));
        w.open_input(path_text(f.object_path), "missing-unit");
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().startsWith("Scores out of date.") && !w->findChild<QPushButton*>("imageDiffCancel")->isEnabled(), 15000);
        QVERIFY(!show->isEnabled());
        QVERIFY(!mapper.session().info().dirty);
    }
    void locate_name_and_pair_are_reviewed_by_exact_id_and_share_undo()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.symbols.front().name = "OldEntry";
        auto alias = project.symbols.front();
        alias.id = "alias-entry";
        alias.name = "AliasEntry";
        project.symbols.push_back(alias);
        const auto root = native_path(dir.path()) / "aliases";
        save_project_new(project, root);
        const auto disk_digest = load_project_snapshot(root).project().digest;
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        w->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
        w.open_input(path_text(f.object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        auto* rows = w->findChild<QTableView*>("imageDiffSymbols");
        auto* candidates = w->findChild<QTableWidget*>("imageDiffCandidates");
        auto select_alias = [&] {
            for (int n = 0; n < rows->model()->rowCount(); ++n)
                if (rows->model()->index(n, 1).data().toString() == "no pair")
                    rows->setCurrentIndex(rows->model()->index(n, 0));
            for (int n = 0; n < candidates->rowCount(); ++n)
                if (candidates->item(n, 0)->data(Qt::UserRole).toJsonObject()["symbol_id"] == "alias-entry")
                    candidates->setCurrentCell(n, 0);
        };
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        select_alias();
        bool reviewed = false;
        QTimer::singleShot(0, w, [&] {
            auto* d = w->findChild<QDialog*>("diffPairDialog");
            if (!d)
                return;
            auto *rows = d->findChild<QListWidget *>("diffPairList");
            auto *apply = d->findChild<QPushButton *>("pairApplyName");
            reviewed = rows->currentItem() && rows->currentItem()->data(Qt::UserRole) == QString("alias-entry") &&
                       apply->isEnabled();
            if (reviewed)
                apply->click();
            else
                d->reject();
        });
        auto *picker = w->findChild<QAction *>("imageDiffPairPicker");
        testing::reachability::EffectReceipt rename_effect(picker);
        picker->trigger();
        QVERIFY(reviewed);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        std::optional<ImageContextCapture> changed;
        mapper.session().read_image_context([&](auto c) { changed = std::move(c); });
        QTRY_VERIFY_WITH_TIMEOUT(changed, 10000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QCOMPARE(rows->currentIndex().siblingAtColumn(0).data().toString(), QString("Entry"));
        QString selected, original;
        for (const auto& s : changed->revision.symbols()) {
            if (s.id == "alias-entry")
                selected = text(s.name);
            if (s.id == "entry")
                original = text(s.name);
        }
        QCOMPARE(selected, QString("Entry"));
        QCOMPARE(original, QString("OldEntry"));
        rename_effect.write("Renamed alias-entry to Entry; the other definition kept OldEntry.");
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        select_alias();
        reviewed = false;
        QTimer::singleShot(0, w, [&] {
            auto* d = w->findChild<QDialog*>("diffPairDialog");
            if (!d)
                return;
            auto *rows = d->findChild<QListWidget *>("diffPairList");
            auto *apply = d->findChild<QPushButton *>("pairWithOriginal");
            reviewed = rows->currentItem() && rows->currentItem()->data(Qt::UserRole) == QString("alias-entry") &&
                       apply->isEnabled();
            if (reviewed)
                apply->click();
            else
                d->reject();
        });
        testing::reachability::EffectReceipt pair_effect(picker);
        picker->trigger();
        QVERIFY(reviewed);
        QTRY_VERIFY_WITH_TIMEOUT(
            !mapper.session().busy() && mapper.session().info().diff_configuration.pairs().size() == 1, 15000);
        QCOMPARE(mapper.session().info().diff_configuration.pairs().front().target, std::string("alias-entry"));
        QCOMPARE(mapper.session().info().diff_configuration.pairs().front().unit, std::string("unit"));
        pair_effect.write("Remembered alias-entry as the pair in unit.");
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        auto* source = w->findChild<QComboBox*>("imageDiffSource");
        source->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready: saved"), 15000);
        select_alias();
        QVERIFY(!picker->isEnabled());
        QCOMPARE(changed->revision.digest(), disk_digest); // Both draft operations retained the saved origin.
        QCOMPARE(read_saved_snapshot(root).project().digest, disk_digest);
    }
    void lossy_linkage_presentation_cannot_become_a_reviewed_name()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.symbols.front().name = "OldEntry";
        const auto root = native_path(dir.path()) / "lossy";
        save_project_new(project, root);
        const auto image = load_pe(f.image_path);
        Section code{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
        const auto raw_name = std::string(1, static_cast<char>(0xff)) + "Entry";
        const auto object = emit_coff(ExportPlan(
            {code}, {{"entry", raw_name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6}},
            {}));
        testing::PdbDiffFixture::write(f.object_path, object.bytes);
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        w->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
        w.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        auto* rows = w->findChild<QTableView*>("imageDiffSymbols");
        for (int n = 0; n < rows->model()->rowCount(); ++n)
            if (!rows->model()->index(n, 0).data(Qt::UserRole).toJsonObject()["locate"].toArray().isEmpty())
                rows->setCurrentIndex(rows->model()->index(n, 0));
        auto* candidates = w->findChild<QTableWidget*>("imageDiffCandidates");
        QVERIFY(candidates->rowCount() > 0);
        candidates->setCurrentCell(0, 0);
        QVERIFY(!w->findChild<QAction*>("imageDiffPairPicker")->isEnabled());
        QVERIFY(!mapper.session().info().dirty);
    }
    void image_review_rejects_saved_stale_and_other_epoch_contexts()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        std::optional<ImageContextCapture> applied, saved;
        session.read_image_context([&](auto c) { applied = std::move(c); });
        session.read_image_context([&](auto c) { saved = std::move(c); }, DiffTargetSource::Saved);
        QTRY_VERIFY_WITH_TIMEOUT(applied && saved, 10000);
        ImageReviewEdit edit;
        edit.symbol = "entry";
        edit.rebuilt_name = "Changed";
        session.apply_image_review(edit, *saved);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(!session.info().dirty);
        auto other = *applied;
        ++other.epoch;
        session.apply_image_review(edit, other);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 2, 10000);
        QVERIFY(!session.info().dirty);
        const auto clone = native_path(dir.path()) / "same-project-other-root";
        save_project_new(f.project, clone);
        auto foreign = *applied;
        foreign.revision = load_project_read_view(clone);
        session.apply_image_review(edit, foreign);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 3, 10000);
        QVERIFY(!session.info().dirty);
        session.update_symbol(rename_edit("Intermediate"));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 15000);
        session.apply_image_review(edit, *applied);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 4, 10000);
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
    }
    void moving_a_missing_allocation_points_to_code_and_data_routes()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()), true);
        auto project = f.project;
        // A function and a data symbol in the mapping that no allocation covers yet.
        project.symbols.push_back({"loose", "Loose", {}, {}, Rva{0x1010}, SymbolBinding::External, SymbolKind::Function});
        const auto root = native_path(dir.path()) / "no-allocation";
        save_project_new(project, root);
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        std::optional<ImageContextCapture> applied;
        session.read_image_context([&](auto c) { applied = std::move(c); });
        QTRY_VERIFY_WITH_TIMEOUT(applied.has_value(), 10000);
        const std::array<std::pair<const char*, QString>, 2> cases{{
            {"loose", "This function has no allocation yet, so there is none to move. Choose Add to module… for it, "
                      "or Define function… in the mapper."},
            {"external", "This data symbol has no allocation yet, so there is none to move. Choose Add to module… for "
                         "it, or Define data… in the mapper."}}};
        for (const auto& [symbol, expected] : cases) {
            ImageReviewEdit edit;
            edit.kind = ImageReviewKind::MoveAllocation;
            edit.symbol = symbol;
            edit.module = "unit";
            const auto before = errors.count();
            session.apply_image_review(edit, *applied);
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == before + 1, 10000);
            const auto message = errors.back().front().toString();
            QVERIFY2(message.contains(expected), qPrintable(message));
            QVERIFY(!message.contains("Define function") || QString(symbol) == "loose");
            QVERIFY(!session.info().dirty);
        }
    }
    void manual_image_definition_rechecks_source_on_worker()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        std::optional<ImageContextCapture> applied, saved;
        session.read_image_context([&](auto c) { applied = std::move(c); });
        session.read_image_context([&](auto c) { saved = std::move(c); }, DiffTargetSource::Saved);
        QTRY_VERIFY_WITH_TIMEOUT(applied && saved, 10000);
        Definition definition;
        definition.module_id = "unit";
        definition.section_id = applied->revision.contributions().front().section_id;
        definition.start = Rva{0x1006};
        definition.end = 0x1007;
        definition.name = "Manual";
        definition.image_review = *saved;
        session.define(definition);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 10000);
        QVERIFY(!session.info().dirty);
        auto wrong_epoch = *applied;
        ++wrong_epoch.epoch;
        definition.image_review = wrong_epoch;
        session.define(definition);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 2, 10000);
        QVERIFY(!session.info().dirty);
        definition.image_review = *applied;
        definition.name = " Manual ";
        session.define(definition);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 3, 10000);
        QVERIFY(!session.info().dirty);
        definition.name = "Manual";
        session.update_symbol(rename_edit("Changed"));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 15000);
        definition.image_review = *applied;
        session.define(definition);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 4, 10000);
        QCOMPARE(session.info().symbol_count, std::size_t(1));
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
    }
    void locate_review_is_cancelled_by_revision_change_or_parent_close()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.symbols.front().name = "OldEntry";
        const auto root = native_path(dir.path()) / "old";
        save_project_new(project, root);
        auto mapper = std::make_unique<MainWindow>();
        mapper->open_project(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper->session().info().loaded && !mapper->session().busy(), 15000);
        auto w = overview(*mapper);
        w->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
        w.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        select_unpaired(w);
        auto* candidates = w->findChild<QTableWidget*>("imageDiffCandidates");
        QVERIFY(candidates->rowCount() > 0);
        candidates->setCurrentCell(0, 0);
        auto* rename = w->findChild<QAction*>("imageDiffPairPicker");
        QVERIFY(rename->isEnabled());
        QTimer::singleShot(0, w, [&] {
            mapper->session().update_symbol(rename_edit("Intermediate"));
            if (auto *dialog = w->findChild<QDialog *>("diffPairDialog"))
                dialog->reject();
        });
        rename->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper->session().busy() && mapper->session().info().dirty, 15000);
        mapper->session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper->session().busy() && !mapper->session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        select_unpaired(w);
        candidates->setCurrentCell(0, 0);
        QVERIFY(rename->isEnabled());
        compare::Access life(w);
        QTimer::singleShot(0, w, [&] { mapper.reset(); });
        rename->trigger();
        QVERIFY(life.isNull());
    }
    void symbol_owner_review_lists_the_mask_before_one_undoable_move()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        owner_move_testing::Fixture fixture(true, false, native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.base / "original.exe"));
        auto& session = mapper.session();
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        const auto settings = session.info().diff_configuration;
        auto window = overview(mapper);
        QVERIFY(window);
        window->findChild<QTabBar*>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
        auto* ownership = window.findChild<QAction*>("imageDiffOwnership");
        auto* rows = window.rows();
        QTRY_VERIFY_WITH_TIMEOUT(window.background_idle() && rows->model()->rowCount() > 0, 15000);
        for (int n = 0; n < rows->model()->rowCount(); ++n) {
            const auto index = rows->model()->index(n, 0);
            if (index.data(Qt::UserRole).toJsonObject()["symbol_id"] == "chosen")
                rows->setCurrentIndex(index);
        }
        QTRY_VERIFY_WITH_TIMEOUT(ownership && ownership->isEnabled(), 15000);
        bool reviewed = false;
        QTimer driver;
        driver.setInterval(10);
        connect(&driver, &QTimer::timeout, &driver, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog || dialog->objectName() != "imageMappingReview")
                return;
            if (dialog->windowTitle() == "Review whole-allocation ownership") {
                if (auto* alternate = dialog->findChild<QPushButton*>("imageReviewMoveSymbol"))
                    alternate->click();
                else
                    dialog->reject();
            } else if (dialog->windowTitle() == "Move symbol owner") {
                const auto detail = dialog->findChild<QPlainTextEdit*>("imageReviewDescription")->toPlainText();
                reviewed = detail.contains("reviewed-byte follows this symbol to New");
                if (reviewed)
                    dialog->findChild<QPushButton*>("imageReviewApply")->click();
                else
                    dialog->reject();
            }
        });
        driver.start();
        ownership->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(reviewed && !session.busy() && session.info().can_undo, 15000);
        QCOMPARE(session.info().diff_configuration.masks().front().unit, std::string("new"));
        QCOMPARE(session.info().undo_label, QString("Move symbol owner"));
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().can_undo, 15000);
        QVERIFY(session.info().diff_configuration == settings);
    }

    void ownership_review_moves_the_complete_allocation_with_one_undo()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()), true);
        auto project = f.project;
        project.modules.push_back({"destination", "Destination", "destination.obj", "modules/destination.toml"});
        auto alias = project.symbols.front();
        alias.id = "second";
        alias.name = "AliasEntry";
        project.symbols.push_back(alias);
        const auto root = native_path(dir.path()) / "ownership";
        save_project_new(project, root);
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        w.open_input(path_text(f.object_path), "destination");
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        auto* button = w->findChild<QAction*>("imageDiffOwnership");
        QVERIFY(button->isEnabled());
        QTimer poll;
        bool reviewed = false;
        connect(&poll, &QTimer::timeout, w, [&] {
            auto* d = w->findChild<QDialog*>("imageMappingReview");
            if (!d)
                return;
            poll.stop();
            auto* apply = d->findChild<QPushButton*>("imageReviewApply");
            auto* all = d->findChild<QCheckBox*>("imageReviewWholeAllocation");
            const auto description = d->findChild<QPlainTextEdit*>("imageReviewDescription")->toPlainText();
            reviewed = !apply->isEnabled() && description.contains("Affected symbols: 2; saved reference fields: 1") &&
                       description.contains("Proposed module ID: destination");
            if (reviewed) {
                all->setChecked(true);
                apply->click();
            } else
                d->reject();
        });
        poll.start(10);
        testing::reachability::EffectReceipt ownership_effect(button);
        button->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(reviewed && !mapper.session().busy() && mapper.session().info().dirty, 15000);
        std::optional<ImageContextCapture> changed;
        mapper.session().read_image_context([&](auto c) { changed = std::move(c); });
        QTRY_VERIFY_WITH_TIMEOUT(changed, 10000);
        QCOMPARE(changed->revision.contributions().front().module_id, std::string("destination"));
        QCOMPARE(changed->revision.symbols().front().id, std::string("entry"));
        QCOMPARE(changed->revision.references().front().target_id, std::string("external"));
        QCOMPARE(changed->revision.references().front().addend, std::int64_t(0));
        QCOMPARE(changed->revision.references().front().state, ReferenceState::Accepted);
        QCOMPARE(changed->revision.contributions().front().size, std::uint64_t(6));
        QCOMPARE(changed->revision.symbols().front().rva->value, std::uint32_t(0x1000));
        ownership_effect.write("Moved the complete 6-byte allocation to destination with its reference intact.");
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
    }
    void listed_masks_keep_raw_findings_and_ignore_is_window_local()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto image = load_pe(f.image_path);
        auto project = f.project;
        DiffMask mask;
        mask.id = "reviewed-immediate";
        mask.image_sha256 = image.sha256();
        mask.unit = "unit";
        mask.symbol = "entry";
        mask.offset = 1;
        mask.size = 1;
        mask.note = "Reviewed <target> immediate";
        project.diff_configuration = with_diff_mask({}, mask);
        const auto root = native_path(dir.path()) / "masked";
        save_project_new(project, root);
        const auto before = load_project_snapshot(root);
        auto bytes = read_binary(f.object_path);
        const auto object = diff::parse_coff(bytes);
        const auto definition = std::ranges::find(object.symbols(), std::string("Entry"), &diff::Symbol::name);
        QVERIFY(definition != object.symbols().end() && definition->section);
        bytes.at(object.sections()[*definition->section].raw_offset + definition->value + 1) = std::byte{2};
        testing::PdbDiffFixture::write(f.object_path, bytes);
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        QVERIFY(window);
        window.open_input(path_text(f.object_path), "unit");
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        auto* table = window->findChild<QTableView*>("imageDiffSymbols");
        auto* ignore = window->findChild<QCheckBox*>("imageDiffIgnoreMasks");
        QVERIFY(ignore && !ignore->isChecked());
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QCOMPARE(table->model()->index(0, 1).data().toString(), QString("differing"));
        QCOMPARE(table->model()->index(0, 6).data().toString(), QString("100.00%"));
        QCOMPARE(table->model()->index(0, 8).data().toString(), QString("matches with masks"));
        QVERIFY(window->findChild<QLabel*>("imageDiffSummary")->text().contains("matches with masks 1"));
        QVERIFY(window->findChild<QLabel*>("imageDiffSummary")
                    ->text()
                    .contains(text(diff_mask_kind_name(mask.kind)) + " 1/0 B"));
        table->setCurrentIndex(table->model()->index(0, 0));
        QVERIFY(window->findChild<QPlainTextEdit*>("imageDiffDetails")->toPlainText().contains(text(mask.note)));
        QVERIFY(!table->isColumnHidden(6));
        QVERIFY(table->columnWidth(2) >= 140 && table->columnWidth(7) >= 140);
        for (auto* label : window->findChildren<QLabel*>())
            QVERIFY(!label->text().contains("Listed masks are not applied"));
        const auto overview_capture = qEnvironmentVariable("DIFFZILLA_IMAGE_MASK_CAPTURE");
        if (!overview_capture.isEmpty()) {
            window->resize(1560, 950);
            QTest::qWait(50);
            QVERIFY(window->grab().save(overview_capture));
        }
        auto* coverage_mode = window->findChild<QComboBox*>("imageDiffCoverageMode");
        auto* ranges = window->findChild<QTableView*>("imageDiffRanges");
        auto* tabs = window->findChild<QTabWidget*>("imageDiffTabs");
        QVERIFY(coverage_mode && ranges && tabs);
        auto* strip = window->findChild<ImageCoverageStrip*>("imageDiffCoverageStrip");
        QVERIFY(strip);
        QCOMPARE(coverage_mode->currentIndex(), 0);
        int selected = -1;
        for (int n = 0; n < ranges->model()->rowCount(); ++n)
            if (ranges->model()->index(n, 0).data(Qt::UserRole).toJsonObject()["rva"].toInteger() == 0x1000)
                selected = n;
        QVERIFY(selected >= 0);
        tabs->setCurrentIndex(1);
        ranges->setCurrentIndex(ranges->model()->index(selected, 0));
        const auto ready = status->text();
        testing::PdbDiffFixture::write(f.object_path, std::vector<std::byte>(8));
        row_output_reads = 0;
        detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        coverage_mode->setCurrentIndex(1);
        QTest::qWait(350);
        QCOMPARE(status->text(), ready);
        QVERIFY(window->findChild<QLabel*>("imageDiffCoverage")->text().contains("excluded 1 B"));
        QCOMPARE(ranges->currentIndex().data(Qt::UserRole).toJsonObject()["rva"].toInteger(), qint64(0x1000));
        QCOMPARE(ranges->currentIndex().data(Qt::UserRole).toJsonObject()["state"].toString(), QString("matching"));
        bool excluded = false;
        for (int n = 0; n < ranges->model()->rowCount(); ++n) {
            const auto row = ranges->model()->index(n, 0).data(Qt::UserRole).toJsonObject();
            if (row["state"].toString() == "excluded") {
                QCOMPARE(row["rva"].toInteger(), qint64(0x1001));
                QCOMPARE(row["size"].toInteger(), qint64(1));
                excluded = true;
                ranges->setCurrentIndex(ranges->model()->index(n, 0));
            }
        }
        QVERIFY(excluded);
        QCOMPARE(strip->selected(), ranges->currentIndex().row());
        QTest::keyClick(strip, Qt::Key_S);
        QCOMPARE(strip->view_start(), std::uint64_t(0x1001));
        QCOMPARE(strip->view_end(), std::uint64_t(0x1002));
        QTest::mouseClick(strip, Qt::LeftButton, Qt::NoModifier, strip->strip_rect().center());
        QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value, std::uint32_t(0x1001), 10000);
        const auto coverage_capture = qEnvironmentVariable("DIFFZILLA_IMAGE_COVERAGE_CAPTURE");
        if (!coverage_capture.isEmpty()) {
            window->resize(1560, 950);
            QTest::qWait(50);
            QVERIFY(window->grab().save(coverage_capture));
        }
        coverage_mode->setCurrentIndex(0);
        QTest::keyClick(strip, Qt::Key_0);
        QVERIFY(window->findChild<QLabel*>("imageDiffCoverage")->text().contains("differing 6 B"));
        QCOMPARE(status->text(), ready);
        testing::PdbDiffFixture::write(f.object_path, bytes);
        // The 8-byte object can be read in the background once it has been unchanged for the settle time. It does
        // not parse and is new, so it is read again later instead of being shown: what the window shows stays.
        QVERIFY(row_output_reads.load() <= 4u);
        QCOMPARE(status->text(), ready);
        tabs->setCurrentIndex(0);
        activation(Qt::ApplicationActive);
        table->setCurrentIndex(table->model()->index(0, 0));
        auto* open_symbol = window.findChild<QAction*>("imageDiffOpenInDiff");
        QTRY_VERIFY_WITH_TIMEOUT(open_symbol->isEnabled(), 15000);
        open_symbol->trigger();
        auto* frozen = mapper.comparison_workspace()->symbol_page();
        QVERIFY(frozen);
        auto* score = frozen->window()->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(score->text().contains("100.00% effective strict"), qPrintable(score->text()), 15000);
        QVERIFY(score->text().contains("unmasked"));
        const auto symbol_capture = qEnvironmentVariable("DIFFZILLA_IMAGE_MASK_SYMBOL_CAPTURE");
        if (!symbol_capture.isEmpty()) {
            QTest::qWait(50);
            QVERIFY(frozen->grab().save(symbol_capture));
        }
        ignore->setChecked(true);
        // The Project page fills its table when it is in front again.
        mapper.comparison_workspace()->set_size(DiffWorkspace::Project);
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().startsWith("Ready:") && table->model()->index(0, 8).data().toString() == "differing", 15000);
        QCOMPARE(table->model()->index(0, 2).data().toString(), table->model()->index(0, 6).data().toString());
        QVERIFY(score->text().contains("100.00% effective strict"));
        QVERIFY(!frozen->findChild<QCheckBox*>("diffIgnoreMasks")->isChecked());
        window->findChild<QPushButton*>("imageDiffProjectDefaults")->click();
        QVERIFY(!ignore->isChecked());
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") &&
                                     table->model()->index(0, 8).data().toString() == "matches with masks",
                                 15000);
        activation(Qt::ApplicationInactive);
        ignore->setChecked(true);
        QTest::qWait(350);
        QVERIFY(status->text().startsWith("Scores out of date."));
        QSignalSpy strip_navigation(strip, &ImageCoverageStrip::rangeActivated);
        QTest::keyClick(strip, Qt::Key_Return);
        QCOMPARE(strip_navigation.count(), 0);
        window->findChild<QPushButton*>("imageDiffProjectDefaults")->click();
        QVERIFY(!ignore->isChecked());
        activation(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") &&
                                     table->model()->index(0, 8).data().toString() == "matches with masks",
                                 15000);
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(read_saved_snapshot(root).project().digest, before.project().digest);
        QVERIFY(read_binary(f.object_path) == bytes);
    }
    void row_pair_recompares_without_the_project_page_or_output_reads()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto project = overview(mapper);
        project.open_input(path_text(fixture.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(project.status()->text().startsWith("Ready:") && project.background_idle(), 15000);
        project.findChild<QAction*>("imageDiffOpenInDiff")->trigger();
        auto symbol = compare::object(mapper);
        QVERIFY(symbol);
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("100.00% strict"), 15000);
        mapper.navigate(Rva{0x1005});
        QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value, std::uint32_t(0x1005), 10000);
        symbol.findChild<QAction*>("diffShowInMapper")->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value, std::uint32_t(0x1000), 10000);
        QVERIFY(!project.project_page().isVisible());
        QVERIFY(symbol);
        QVERIFY(std::filesystem::remove(fixture.object_path));
        row_output_reads = 0; detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        mapper.session().update_symbol(rename_edit("Changed"));
        QVERIFY(!symbol.findChild<QAction*>("diffShowInMapper")->isEnabled());
        // The rename leaves Entry without a pair: the pair list for the original stands in for the diff, and the
        // Symbol page lets go of its last comparison instead of showing an empty "No pair" diff.
        auto* pairs = mapper.comparison_workspace()->pair_list();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && symbol.background_idle() && pairs->isVisible(), 15000);
        QVERIFY(!symbol.findChild<QLabel*>("diffTargetName")->isVisible());
        // The comparison of the edited mapping, made from the object already read, has Entry with no pair.
        const auto shown = pairs->shown();
        QVERIFY(!shown.empty() && shown.front().name == "Entry");
        QCOMPARE(row_output_reads.load(), 0u);
    }

    void row_typed_symbol_retains_pdb_and_allocation_scope()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        auto project = load_project_snapshot(f.root).project();
        project.diff_configuration = parse_diff_configuration(
            {{"diff.toml", "schema_version=1\nrebuilt_root='..'\n[units.unit]\ntype_pdb_path='" +
                               f.pdb_path.filename().generic_string() + "'\n"}});
        const auto root = native_path(dir.path()) / "configured";
        save_project_new(project, root);
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto overview_window = overview(mapper);
        overview_window.open_input(path_text(f.comdat_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(overview_window->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"),
                                 15000);
        auto* open = overview_window->findChild<QAction*>("imageDiffOpenInDiff");
        QVERIFY(open->isEnabled());
        open->trigger();
        auto* symbol = mapper.comparison_workspace()->symbol_page();
        QVERIFY(symbol);
        auto* score = symbol->window()->findChild<QLabel*>("diffStatus");
        auto* mode = symbol->findChild<QComboBox*>("diffDataMode");
        auto* scope = symbol->findChild<QComboBox*>("diffDataScope");
        auto* rows = symbol->findChild<QTableView*>("diffRows");
        auto* scope_status = symbol->window()->findChild<QLabel*>("diffRecordScopeStatus");
        QVERIFY(score && mode && scope && rows && scope_status);
        QTRY_VERIFY_WITH_TIMEOUT(score->text().contains("100.00% strict") && scope->isEnabled(), 15000);
        QVERIFY(scope_status->text().contains("Record scope"));
        QVERIFY(scope_status->text().contains("unclassified trailing 0/20 bytes"));
        testing::reachability::EffectReceipt mode_effect(mode);
        mode->setCurrentIndex(3);
        const auto typed = [&] {
            for (int n = 0; n < rows->model()->rowCount(); ++n)
                if (rows->model()->index(n, 0).data().toString().contains("tag"))
                    return true;
            return false;
        };
        QTRY_VERIFY_WITH_TIMEOUT(typed(), 15000);
        mode_effect.write("Rendered the typed record and displayed its tag field.");
        QVERIFY(std::filesystem::remove(f.pdb_path));
        testing::PdbDiffFixture::write(f.comdat_path, std::vector<std::byte>(8));
        auto* object_changed = symbol->findChild<QLabel*>("diffChipObjectChanged");
        QVERIFY(object_changed);
        QTRY_VERIFY_WITH_TIMEOUT(object_changed->isVisible(), 15000);
        row_output_reads = 0;
        detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        testing::reachability::EffectReceipt scope_effect(scope);
        scope->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(score->text().contains("37.50% strict") && scope_status->text().contains("Full allocation"),
                                 15000);
        scope_effect.write("Compared the full allocation and displayed its 37.50% strict score.");
        scope->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(score->text().contains("100.00% strict") && typed(), 15000);
        QVERIFY(object_changed->isVisible());
        QCOMPARE(row_output_reads.load(), 0u);
        QVERIFY(!mapper.session().info().dirty);
        const auto screenshot = qEnvironmentVariable("DIFFZILLA_IMAGE_SYMBOL_CAPTURE");
        if (!screenshot.isEmpty())
            QVERIFY(symbol->grab().save(screenshot));
        scope->setCurrentIndex(1);
        auto* workspace = mapper.comparison_workspace();
        QPointer<SymbolPage> lifetime(symbol);
        workspace->close();
        QTRY_VERIFY_WITH_TIMEOUT(lifetime.isNull(), 10000);
    }
    // Opt-in type PDB discovery: the PDB the object names, found next to it,
    // types the record only while the checkbox is on.
    void discovered_type_pdb_types_the_record()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        testing::PdbDiffFixture::write(f.comdat_path.parent_path() / "embedded.pdb", read_binary(f.pdb_path));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto overview_window = overview(mapper);
        auto* status = overview_window->findChild<QLabel*>("imageDiffStatus");
        auto* discover = overview_window->findChild<QCheckBox*>("imageDiffDiscoverTypes");
        QVERIFY(discover && discover->isChecked()); // On by default; this first looks at what it adds.
        discover->setChecked(false);
        overview_window.open_input(path_text(f.comdat_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        // The score label of the selected symbol's window, or empty.
        const auto score = [&] {
            auto* open = overview_window->findChild<QAction*>("imageDiffOpenInDiff");
            if (!QTest::qWaitFor([&] { return open && open->isEnabled(); }, 15000))
                return QString{};
            open->trigger();
            auto* symbol = mapper.comparison_workspace()->symbol_page();
            if (!symbol)
                return QString{};
            auto* label = symbol->window()->findChild<QLabel*>("diffStatus");
            auto* scope = symbol->window()->findChild<QLabel*>("diffRecordScopeStatus");
            if (!label || !scope)
                return QString{};
            if (!QTest::qWaitFor([&] {
                    return !symbol->property("projectRowFacts").toJsonObject().isEmpty() &&
                           label->text().contains("strict") && !label->property("outOfDate").toBool();
                }, 15000))
                return QString{};
            const auto text = label->text() + " " + scope->text().toLower();
            mapper.comparison_workspace()->set_size(DiffWorkspace::Project);
            if (symbol->isVisible())
                return QString{};
            return text;
        };
        const auto plain = score();
        QVERIFY2(plain.contains("strict") && !plain.contains("record scope"), qPrintable(plain));
        discover->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        const auto typed = score();
        QVERIFY2(typed.contains("100.00% strict") && typed.contains("record scope"), qPrintable(typed));
        QVERIFY(!mapper.session().info().dirty);
    }
    void numbered_rows_say_how_they_got_their_result()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native_path(dir.path()) / "case";
        std::filesystem::create_directories(root);
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        auto bytes = shape.build();
        const auto put = [&](std::uint32_t rva, std::initializer_list<unsigned> values) {
            auto at = parse_pe(bytes).file_offset(Rva{rva}, values.size()).value();
            for (const auto value : values) bytes.at(at++) = std::byte(value);
        };
        const auto base = parse_pe(bytes).image_base();
        const auto address = [&](std::uint32_t rva, std::uint32_t target) {
            const auto va = base + target;
            put(rva, {va & 255, (va >> 8) & 255, (va >> 16) & 255, va >> 24});
        };
        // _f refers to $T1, whose bytes match, and to $T2, whose last byte differs. $T3 has a pointer with only itself to go on.
        put(0x1000, {0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3});
        address(0x1001, 0x3020);
        address(0x1006, 0x3030);
        address(0x100b, 0x3040);
        put(0x3020, {1, 2, 3, 4});
        put(0x3030, {5, 6, 7, 0xee});
        address(0x3040, 0x3050);
        put(0x3050, {9, 9, 9, 9});
        const auto image = parse_pe(bytes);
        auto project = create_project(image, "Links", "original.exe");
        const auto section_at = [&](std::uint32_t start) {
            return std::ranges::find_if(project.sections, [&](const auto& s) { return s.start.value == start; })->id;
        };
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", section_at(0x1000), Rva{0x1000}, 0x10, SectionKind::Code, 1},
                                 {"data", "unit", section_at(0x3000), Rva{0x3000}, 0x100, SectionKind::Data, 1}};
        project.symbols = {{"_f", "_f", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 16}};
        const auto mapping = root / "mapping";
        save_project_new(project, mapping);
        const auto image_path = root / "original.exe";
        testing::PdbDiffFixture::write(image_path, bytes);
        using namespace testing::codeview;
        Bytes code, data;
        for (const unsigned value : {0x68u, 0u, 0u, 0u, 0u, 0x68u, 0u, 0u, 0u, 0u, 0x68u, 0u, 0u, 0u, 0u, 0xc3u}) code.u(value, 1);
        for (const unsigned value : {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 0u, 0u, 0u, 0u, 9u, 9u, 9u, 9u}) data.u(value, 1);
        const auto object = coff({{".text", code, 0x60500020, {{1, 1, 6}, {6, 2, 6}, {11, 3, 6}}}, {".rdata", data, 0x40300040, {{8, 4, 6}}}},
                                 {{"_f", 0, 1, 2, 0x20}, {"$T1", 0, 2, 3}, {"$T2", 4, 2, 3}, {"$T3", 8, 2, 3}, {"$T4", 12, 2, 3}, {"$T5", 16, 2, 3}});
        const auto object_path = root / "unit.obj";
        testing::PdbDiffFixture::write(object_path, object);

        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto window = overview(mapper);
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        window.open_input(path_text(object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        auto* rows = window->findChild<QTableView*>("imageDiffSymbols");
        const auto row_of = [&](const QString& name) {
            for (int n = 0; n < rows->model()->rowCount(); ++n)
                if (rows->model()->index(n, 0).data().toString() == name) return n;
            return -1;
        };
        const auto state = [&](const QString& name) { return rows->model()->index(row_of(name), 1).data().toString(); };
        const auto tip = [&](const QString& name) { return rows->model()->index(row_of(name), 1).data(Qt::ToolTipRole).toString(); };
        // A link gives the address, not the size: equal bytes over your object's size leave the size unconfirmed.
        QCOMPARE(state("$T1"), state_label("bytes-match"));
        QVERIFY2(tip("$T1").contains("_f gives") && tip("$T1").contains("Every byte"), qPrintable(tip("$T1")));
        QCOMPARE(state("$T2"), QString("differs at +0x3, via 1 reference"));
        QCOMPARE(state("$T3"), QString("consistent, via 1 reference"));
        QCOMPARE(state("$T4"), state_label("bytes-match"));
        QVERIFY(row_of("$T5") >= 0);
        QCOMPARE(state("$T5"), QString("not checked: nothing refers to it"));
        QVERIFY2(tip("$T2").contains("_f gives") && tip("$T2").contains(va_text(0x3030, base)), qPrintable(tip("$T2")));
        QVERIFY2(tip("$T3").contains("own link"), qPrintable(tip("$T3")));
        QVERIFY2(tip("$T5").contains("was not compared"), qPrintable(tip("$T5")));

        // A differing one opens like any other row, and doesn't call its size unconfirmed.
        rows->setCurrentIndex(rows->model()->index(row_of("$T2"), 0));
        auto* open = window->findChild<QAction*>("imageDiffOpenInDiff");
        QTRY_VERIFY_WITH_TIMEOUT(open->isEnabled(), 15000);
        open->trigger();
        auto* symbol = mapper.comparison_workspace()->symbol_page();
        QVERIFY(symbol);
        auto* label = symbol->window()->findChild<QLabel*>("diffStatus");
        QVERIFY(label);
        QTRY_VERIFY_WITH_TIMEOUT(label->text().contains("strict"), 15000);
        QVERIFY2(!label->text().contains("100") && !label->text().contains("size unconfirmed"), qPrintable(label->text()));
        QVERIFY(!mapper.session().info().dirty);
    }
    void unmapped_discovery_uses_original_extent_and_one_draft_group()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.symbols.clear();
        project.contributions.clear();
        const auto root = native_path(dir.path()) / "unmapped";
        save_project_new(project, root);
        // The compared candidate covers only MOV (five bytes). Native discovery
        // must retain the original RET as well, independently of the COFF size.
        const auto image = load_pe(f.image_path);
        Section code{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 5)}};
        testing::PdbDiffFixture::write(f.object_path,
                                       emit_coff(ExportPlan({code},
                                                            {{"entry", "Entry", SymbolBinding::Local,
                                                              SymbolKind::Function, DefinedSymbol{"code", 0}, 5}},
                                                            {}))
                                           .bytes);
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(f.image_path));
        auto& session = mapper.session();
        QSignalSpy errors(&session, &Session::errorOccurred);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto w = overview(mapper);
        w->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
        w.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        auto* candidates = w->findChild<QTableWidget*>("imageDiffCandidates");
        QVERIFY(candidates->rowCount() > 0);
        candidates->setCurrentCell(0, 0);
        const auto candidate = candidates->item(0, 0)->data(Qt::UserRole).toJsonObject();
        QCOMPARE(candidate["kind"].toString(), QString("unmapped"));
        QCOMPARE(candidate["size"].toInteger(), qint64(5));
        auto *picker = w->findChild<QAction *>("imageDiffPairPicker");
        QVERIFY(picker->isEnabled());
        const auto choose = [&](const char *outcome)
        {
            bool acted = false;
            QTimer::singleShot(0, w, [&] {
                if (auto *d = w->findChild<QDialog *>("diffPairDialog"))
                {
                    const auto *list = d->findChild<QListWidget *>("diffPairList");
                    auto *button = d->findChild<QPushButton *>(outcome);
                    acted = list->currentItem() && list->currentItem()->text().startsWith("Unnamed code") &&
                            button->isEnabled();
                    if (acted)
                        button->click();
                    else
                        d->reject();
                }
            });
            picker->trigger();
            return acted;
        };
        QVERIFY(choose("pairNameAddress"));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == 1, 15000);
        QCOMPARE(session.info().undo_label, QString("Add symbol at address"));
        const auto saved_before = read_saved_snapshot(root);
        session.save("Name static helper");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        const auto saved_name = read_saved_snapshot(root);
        QCOMPARE(saved_name.project().symbols.front().binding, SymbolBinding::Local);
        QVERIFY(saved_name.project().symbols.front().provenance.empty());
        QCOMPARE(saved_name.project().extra_tables.size(), saved_before.project().extra_tables.size());
        for (std::size_t n = 0; n < saved_before.project().extra_tables.size(); ++n)
            QCOMPARE(saved_name.project().extra_tables[n].rows, saved_before.project().extra_tables[n].rows);
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().symbol_count == 0, 15000);
        session.save("Remove static helper again");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        const auto discovery_disk = read_saved_snapshot(root).project().digest;
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel *>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        select_unpaired(w);
        candidates->setCurrentCell(0, 0);
        testing::reachability::EffectReceipt discovery_effect(picker);
        QVERIFY(choose("pairDefineHere"));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.findChild<QDialog*>("defineDialog"), 15000);
        QPointer<QDialog> dialog = mapper.findChild<QDialog*>("defineDialog");
        QCOMPARE(dialog->findChild<QLineEdit*>("defineName")->text(), QString("Entry"));
        QCOMPARE(dialog->findChild<QComboBox*>("defineModule")->currentData().toString(), QString("unit"));
        QCOMPARE(rva_from_va(dialog->findChild<QLineEdit*>("defineEnd")->text(), session.info().image_base).value(),
                 std::uint64_t(0x1006));
        QVERIFY(!session.info().dirty);
        dialog->findChild<QCheckBox*>("reviewDiscovery")->setChecked(true);
        dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 15000);
        QCOMPARE(errors.count(), 0);
        QCOMPARE(session.info().symbol_count, std::size_t(1));
        std::optional<ImageContextCapture> changed;
        session.read_image_context([&](auto c) { changed = std::move(c); });
        QTRY_VERIFY_WITH_TIMEOUT(changed, 10000);
        QCOMPARE(changed->revision.symbols().front().name, std::string("Entry"));
        QCOMPARE(changed->revision.contributions().front().size, std::uint64_t(6));
        discovery_effect.write("Defined Entry with the reviewed six-byte extent.");
        QCOMPARE(read_saved_snapshot(root).project().digest, discovery_disk);
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        QCOMPARE(session.info().symbol_count, std::size_t(0));
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 15000);
        QCOMPARE(session.info().symbol_count, std::size_t(1));
    }
    void pending_image_discovery_is_cancelled_before_delivery()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.symbols.clear();
        project.contributions.clear();
        const auto root = native_path(dir.path()) / "pending";
        save_project_new(project, root);
        MainWindow mapper;
        auto& session = mapper.session();
        mapper.open_project(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto w = overview(mapper);
        w->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
        w.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        auto* candidates = w->findChild<QTableWidget*>("imageDiffCandidates");
        QVERIFY(candidates->rowCount() > 0);
        candidates->setCurrentCell(0, 0);
        auto gate = std::make_shared<QSemaphore>();
        auto entered = std::make_shared<std::atomic_bool>(false);
        struct Release {
            std::shared_ptr<QSemaphore> gate;
            ~Release() { gate->release(); }
        } release{gate};
        session.enqueue([gate, entered] {
            *entered = true;
            gate->acquire();
        });
        QTRY_VERIFY_WITH_TIMEOUT(entered->load(), 3000);
        select_unpaired(w);
        candidates->setCurrentCell(0, 0);
        QVERIFY(try_discovery(w));
        activation(Qt::ApplicationInactive);
        gate->release();
        QTRY_VERIFY_WITH_TIMEOUT(!session.discovery_result().pending, 10000);
        QTest::qWait(150);
        QVERIFY(!mapper.findChild<QDialog*>("defineDialog"));
        QVERIFY(!session.info().dirty);
        activation(Qt::ApplicationActive);
    }
    void image_discovery_review_is_revoked_even_after_manual_override()
    {
        for (int event = 0; event < 6; ++event) {
            QTemporaryDir dir;
            QVERIFY(dir.isValid());
            testing::DiffFixture f(native_path(dir.path()));
            auto project = f.project;
            project.symbols.clear();
            project.contributions.clear();
            const auto root = native_path(dir.path()) / "unmapped";
            save_project_new(project, root);
            MainWindow mapper;
            mapper.open_project(path_text(root), path_text(f.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
            auto w = overview(mapper);
            w->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
            w.open_input(path_text(f.object_path), "unit");
            QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
            auto* candidates = w->findChild<QTableWidget*>("imageDiffCandidates");
            QVERIFY(candidates->rowCount() > 0);
            candidates->setCurrentCell(0, 0);
            select_unpaired(w);
            candidates->setCurrentCell(0, 0);
            QVERIFY(try_discovery(w));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.findChild<QDialog*>("defineDialog"), 15000);
            QPointer<QDialog> dialog = mapper.findChild<QDialog*>("defineDialog");
            dialog->findChild<QCheckBox*>("manualDefinition")->setChecked(true);
            QObject build;
            if (event == 0)
                w->findChild<QComboBox*>("imageDiffSource")->setCurrentIndex(1);
            if (event == 1)
                activation(Qt::ApplicationInactive);
            if (event == 2)
                output_reads().set_build_active(&build, true);
            if (event == 3)
                mapper.session().rename_module("unit", "Changed");
            if (event == 4) {
                auto* automatic = w->findChild<QCheckBox*>("imageDiffAutomatic");
                automatic->setChecked(false);
                QVERIFY(std::filesystem::remove(f.object_path));
                automatic->setChecked(true); // Automatic refresh must revoke failed/changed evidence.
            }
            if (event == 5)
                w->close();
            QTRY_VERIFY_WITH_TIMEOUT(dialog.isNull(), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
            QCOMPARE(mapper.session().info().symbol_count, std::size_t(0));
            QCOMPARE(mapper.session().info().dirty, event == 3);
            output_reads().set_build_active(&build, false);
            activation(Qt::ApplicationActive);
        }
    }
    void module_label_refresh_matches_a_full_comparison()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto objects = native_path(dir.path()) / "objects";
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        auto project = f.project;
        project.contributions.push_back({"missing-code", "unit", project.contributions.front().section_id,
                                         Rva{0x1010}, 6, SectionKind::Code, 1});
        project.symbols.push_back({"missing", "Missing", {}, "missing-code", Rva{0x1010},
                                   SymbolBinding::External, SymbolKind::Function, 6});
        project.schema_version = 3;
        project.required_features["weak-externals"] = 1;
        project.extra_tables = {{"sources.csv", metadata_schema(MetadataKind::Source).header,
                                 {{"source", "Weak declarations", sha256("weak declarations"), "1"}}},
                                {"evidence/weak.csv", metadata_schema(MetadataKind::Evidence).header,
                                 {{"weak-entry", "weak-external-v1", "entry", "source", "1",
                                   R"({"version":1,"unit_kind":"module","unit":"unit","name":"WeakEntry","fallback_kind":"symbol","search":3})"}}}};
        const auto mapping = native_path(dir.path()) / "missing-symbol";
        save_project_new(project, mapping);
        MainWindow mapper;
        auto& session = mapper.session();
        mapper.open_project(path_text(mapping), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto window = overview(mapper);
        auto& page = window.project_page();
        window.open_root(path_text(objects));
        QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::current(page), 15000);
        QSignalSpy reused(&page, &ProjectPage::reportReused);
        for (int step = 0; step < 3; ++step) {
            const auto prior = page.published_frame();
            if (step == 0) session.rename_module("unit", "Renamed");
            if (step == 1) session.undo();
            if (step == 2) session.redo();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && compare::WorkerProbe::current(page) && page.published_frame() != prior, 15000);
            const auto frame = page.published_frame();
            const auto options = cold_options(*frame);
            const auto cold = diff::image_mode_report(frame->capture.revision, *frame->capture.image, options);
            QCOMPARE(QJsonDocument(frame->document).toJson(QJsonDocument::Compact),
                     QJsonDocument::fromJson(QByteArray::fromStdString(cold.json)).toJson(QJsonDocument::Compact));
            QCOMPARE(frame->document["inputs"].toArray().at(0).toObject()["module_name"].toString(),
                     step == 1 ? QString("Unit") : QString("Renamed"));
            QCOMPARE(frame->comparisons_computed, std::size_t(0));
            QCOMPARE(frame->normalizations_computed, std::size_t(0));
            QCOMPARE(reused.size(), step + 1);
            if (step == 2) {
                diff::ImageResultStore store(mapping, diff::image_store_context(frame->capture.revision,
                    *frame->capture.image, options, project_score_tool_identity()));
                std::optional<diff::ImageStoredResults> kept;
                QTRY_VERIFY_WITH_TIMEOUT((kept = store.load(true)).has_value(), 15000);
                QCOMPARE(QJsonDocument::fromJson(QByteArray::fromStdString(kept->report.json)).object(), frame->document);
                QCOMPARE(kept->report.text, cold.text);
                QVERIFY(cold.text.find("no object defines, in Renamed: Missing") != std::string::npos);
            }
        }
        const auto prior = page.published_frame();
        session.rename_module("unit", "Renamed and moved", QString("different.obj"));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && compare::WorkerProbe::current(page) && page.published_frame() != prior, 15000);
        const auto mixed = page.published_frame();
        QVERIFY(diff::image_revision_changes(prior->capture.revision, mixed->capture.revision).full());
        QCOMPARE(reused.size(), 3);
        const auto options = cold_options(*mixed);
        const auto cold = diff::image_mode_report(mixed->capture.revision, *mixed->capture.image, options);
        QCOMPARE(mixed->document, QJsonDocument::fromJson(QByteArray::fromStdString(cold.json)).object());
    }
    void overview_descriptions_share_raw_report_rows()
    {
        const QJsonObject covered{{"rva", 4096}, {"size", 4}, {"state", "matched"}};
        const QJsonObject gap{{"rva", 4100}, {"size", 16}, {"state", "unmapped"}, {"fill", true}};
        const QJsonArray raw{covered, gap};
        const ProjectOverviewRanges original(raw, {{QStringLiteral("Example"), QStringLiteral("Function"),
                                                     QStringLiteral("00 01 02 03")}, {}});
        QCOMPARE(original.raw(), raw);
        auto expected = covered;
        expected["module"] = QStringLiteral("Example");
        expected["symbol"] = QStringLiteral("Function");
        expected["first_bytes"] = QStringLiteral("00 01 02 03");
        auto refreshed = original;
        QCOMPARE(refreshed.at(0), expected);
        QCOMPARE(refreshed.at(1), gap);
        QCOMPARE(refreshed.to_array(), QJsonArray({expected, gap}));
        refreshed = ProjectOverviewRanges(raw, {{QStringLiteral("Renamed"), {}, {}}, {}});
        QCOMPARE(refreshed.raw(), raw);
        QCOMPARE(refreshed.at(0).value("module").toString(), QStringLiteral("Renamed"));
        QCOMPARE(original.at(0), expected);
    }
    void saved_module_label_refresh_reopens_from_the_store()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto objects = native_path(dir.path()) / "objects";
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.object_path, objects / "unit.obj");
        QString base_digest;
        {
            MainWindow mapper;
            auto& session = mapper.session();
            mapper.open_project(path_text(f.root), path_text(f.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
            auto window = overview(mapper);
            auto& page = window.project_page();
            window.open_root(path_text(objects));
            QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::current(page) && compare::WorkerProbe::store_idle(page), 15000);
            const auto prior = page.published_frame();
            base_digest = prior->document["project"].toObject()["mapping_digest"].toString();
            session.rename_module("unit", "Renamed and saved");
            QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::current(page) && page.published_frame() != prior &&
                                     compare::WorkerProbe::store_idle(page), 15000);
            QCOMPARE(page.published_frame()->comparisons_computed, std::size_t(0));
            session.save();
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        }
        MainWindow reopened_mapper;
        auto& session = reopened_mapper.session();
        reopened_mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto window = overview(reopened_mapper);
        auto& page = window.project_page();
        window.open_root(path_text(objects));
        QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::current(page), 15000);
        const auto frame = page.published_frame();
        QVERIFY(frame->from_disk);
        QCOMPARE(frame->comparisons_computed, std::size_t(0));
        const auto saved_digest = QString::fromStdString(frame->capture.revision.mapping_digest());
        QVERIFY(saved_digest != base_digest);
        QCOMPARE(frame->document["project"].toObject()["mapping_digest"].toString(), saved_digest);
        MainWindow cold_mapper;
        auto& cold_session = cold_mapper.session();
        cold_mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(cold_session.info().loaded && !cold_session.busy(), 15000);
        compare::WorkerProbe::disable_image_store(*cold_mapper.project_context());
        auto cold_window = overview(cold_mapper);
        auto& cold_page = cold_window.project_page();
        cold_window.open_root(path_text(objects));
        QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::current(cold_page), 15000);
        const auto cold = cold_page.published_frame();
        QVERIFY(cold->comparisons_computed > 0);
        QCOMPARE(frame->document.keys(), cold->document.keys());
        for (auto it = frame->document.begin(); it != frame->document.end(); ++it)
            QVERIFY2(it.value() == cold->document.value(it.key()), qPrintable(it.key()));
        QCOMPARE(frame->symbols.to_array(), cold->symbols.to_array());
        QCOMPARE(frame->overview.to_array(), cold->overview.to_array());
        QCOMPARE(frame->effective_overview.to_array(), cold->effective_overview.to_array());
        QVERIFY(frame->report_text && cold->report_text);
        QCOMPARE(*frame->report_text, *cold->report_text);
    }
    void module_label_refresh_with_replica_policy_data()
    {
        QTest::addColumn<int>("generation");
        QTest::newRow("legacy-policy-becomes-stale") << 1;
        QTest::newRow("current-policy-keeps-omission") << 2;
    }
    void module_label_refresh_with_replica_policy()
    {
        QFETCH(int, generation);
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native_path(dir.path());
        testing::DiffReplicaFixture f(root, true);
        auto image = std::make_shared<const PeImage>(f.image);
        detail::RevisionEditor editor(load_project_snapshot(f.root));
        const auto review = [&] {
            auto data = diff::review_replicated_data(editor.draft(), image, "group");
            const auto life = diff::review_replicated_lifecycle(editor.draft(), image, data);
            diff::ReplicatedPolicyRequest request;
            request.policy = ReplicatedPolicy::Single;
            return diff::review_replicated_policy(editor.draft(), image, data, life, request);
        };
        QVERIFY(diff::apply_replicated_policy_adoption(editor, diff::prepare_replicated_policy_adoption(
            editor.draft(), image, review(), {true, true, true, true}), image));
        if (generation == 1)
            editor.apply(diff::replicated_policy_reseal(editor.draft(), review(), 1), "Write legacy review");
        QCOMPARE(diff::stored_replicated_policy_generation(editor.draft(), image, review()), generation);
        commit_project_changes(editor.base(), editor.prepare_save("Save fixture policy"));
        const auto objects = root / "objects";
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.object_path, objects / "b.obj");
        MainWindow mapper;
        auto& session = mapper.session();
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto window = overview(mapper);
        auto& page = window.project_page();
        window.open_root(path_text(objects));
        QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::current(page), 15000);
        const auto before = page.published_frame();
        QCOMPARE(before->document["summary"].toObject()["omitted"].toInteger(), 1);
        QSignalSpy reused(&page, &ProjectPage::reportReused);
        session.rename_module("a", "Renamed home");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && compare::WorkerProbe::current(page) && page.published_frame() != before, 15000);
        const auto frame = page.published_frame();
        const auto options = cold_options(*frame);
        const auto cold = diff::image_mode_report(frame->capture.revision, *frame->capture.image, options);
        const auto actual = QJsonDocument(frame->document).toJson(QJsonDocument::Compact);
        QCOMPARE(actual, QJsonDocument::fromJson(QByteArray::fromStdString(cold.json)).toJson(QJsonDocument::Compact));
        QVERIFY(diff::image_revision_changes(before->capture.revision, frame->capture.revision).labels_only());
        QCOMPARE(reused.size(), generation == 2 ? 1 : 0);
        if (generation == 2) {
            QVERIFY(actual.contains(", home Renamed home"));
            QCOMPARE(frame->comparisons_computed, std::size_t(0));
            QCOMPARE(frame->normalizations_computed, std::size_t(0));
        } else {
            QCOMPARE(frame->document["summary"].toObject()["omitted"].toInteger(), 0);
        }
    }
    void refresh_after_mapping_edits_is_remembered_for_new_windows()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto key = QStringLiteral("diff/refreshAfterMappingEdits");
        const auto restore = qScopeGuard([&] { QSettings().remove(key); });
        QSettings().remove(key);
        // Window 1 starts on by default and turns it off; window 2 starts off and turns it on; window 3 starts on.
        for (int window = 0; window < 3; ++window) {
            MainWindow mapper;
            mapper.open_project(path_text(f.root), path_text(f.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
            auto w = overview(mapper);
            auto* automatic = w->findChild<QCheckBox*>("imageDiffAutomatic");
            QVERIFY(automatic);
            QCOMPARE(automatic->isChecked(), window != 1);
            if (window == 2)
                break;
            automatic->setChecked(window == 1);
            QCOMPARE(QSettings().value(key).toBool(), window == 1);
        }
    }
    void add_to_module_from_all_symbols_preserves_the_original_identity()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.contributions.clear();
        project.symbols.front().contribution_id.clear();
        project.symbols.front().name = "OriginalName";
        project.symbols.front().size.reset();
        project.diff_configuration = with_diff_pair(project.diff_configuration, "unit", "entry", "Entry");
        const auto root = native_path(dir.path()) / "ownerless";
        save_project_new(project, root);
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(f.image_path));
        auto& session = mapper.session();
        QSignalSpy errors(&session, &Session::errorOccurred);
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto w = overview(mapper);
        w->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
        w.open_input(path_text(f.object_path), "unit");
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        auto* definitions = w->findChild<QTableView*>("imageDiffSymbols");
        QCOMPARE(definitions->model()->rowCount(), 1);
        definitions->setCurrentIndex(definitions->model()->index(0, 0));
        auto* assign = w->findChild<QAction*>("imageDiffAssign");
        QVERIFY(assign->isEnabled());
        testing::reachability::EffectReceipt add_effect(assign);
        bool reviewed = false;
        QTimer confirm;
        confirm.setInterval(10);
        connect(&confirm, &QTimer::timeout, this, [&] {
            auto *dialog = w->findChild<QDialog*>("workspaceCreateModuleReview");
            if (!dialog || !dialog->isVisible()) return;
            confirm.stop();
            auto *table = dialog->findChild<QTreeWidget*>("workspaceCreateModuleRows");
            auto *button = dialog->findChild<QPushButton*>("workspaceCreateModuleConfirm");
            if (table && table->topLevelItemCount() == 1 && table->topLevelItem(0)->childCount() == 1) {
                const auto *row = table->topLevelItem(0)->child(0);
                reviewed = row->text(0) == "OriginalName" && row->text(1) == "Entry" && row->checkState(0) == Qt::Checked;
            }
            if (button && button->isEnabled()) button->click();
            else dialog->reject();
        });
        confirm.start();
        assign->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(session.info().dirty && !session.busy(), 15000);
        QVERIFY(reviewed);
        std::optional<ImageContextCapture> changed;
        session.read_image_context([&](auto capture) { changed = std::move(capture); });
        QTRY_VERIFY_WITH_TIMEOUT(changed, 10000);
        const auto &symbol = changed->revision.symbols().front();
        QCOMPARE(symbol.id, std::string("entry"));
        QCOMPARE(symbol.name, std::string("OriginalName"));
        QVERIFY(!symbol.contribution_id.empty());
        QCOMPARE(changed->revision.contributions().front().size, std::uint64_t(6));
        QCOMPARE(read_saved_snapshot(root).project().contributions.size(), std::size_t(0));
        QCOMPARE(errors.count(), 0);
        add_effect.write("Added the reviewed OriginalName to the object's module.");
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        QCOMPARE(session.info().contribution_count, std::size_t(0));
        QCOMPARE(session.info().symbol_count, std::size_t(1));
    }
    void partial_ownership_legacy_refusal_finishes_without_editing()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::OwnershipRangeFixture f(native_path(dir.path()), true);
        const auto saved = read_saved_snapshot(f.root);
        Session session;
        QSignalSpy errors(&session, &Session::errorOccurred);
        session.open(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        const auto before = session.info();
        QVERIFY(before.conversion_problem.contains("convert-relocations"));
        std::optional<ImageContextCapture> context;
        session.read_image_context([&](auto c) { context = std::move(c); });
        QTRY_VERIFY_WITH_TIMEOUT(context, 10000);
        QVERIFY(context->problem.isEmpty());
        const auto review = diff::prepare_ownership_range(context->revision, context->image,
            {"b", "destination", Rva{0x1008}, 0x1010});
        session.apply_ownership_range(review, *context, true);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && errors.count() == 1, 20000);
        QCOMPARE(errors.front().front().toString(), before.conversion_problem);
        QVERIFY(!session.info().dirty);
        QCOMPARE(session.info().generation, before.generation);
        QCOMPARE(read_saved_snapshot(f.root).project().files, saved.project().files);
    }
    void partial_ownership_reviews_original_boundaries_and_all_expression_changes()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::OwnershipRangeFixture f(native_path(dir.path()), true);
        // A5.3 requires an explicit conversion before any GUI write. Keep the
        // shared legacy fixture for reader tests; convert this editable copy.
        const auto legacy = read_saved_snapshot(f.root);
        ProjectEditor conversion(legacy);
        QVERIFY(conversion.apply("Convert undecided relocations", [](Project& p) { convert_undecided_relocations(p); }));
        QCOMPARE(undecided_relocations(legacy.project()).total(), std::size_t{1});
        QCOMPARE(undecided_relocations(conversion.draft()).total(), std::size_t{0});
        f.project = commit_project_changes(legacy, conversion.prepare_save("Convert undecided relocations")).snapshot.project();
        Section code{"code", ".text",           Rva{0x1008},
                     1,      SectionKind::Code, InitializedData{f.image->read(Rva{0x1008}, 6)}};
        const auto object = native_path(dir.path()) / "dest.obj";
        testing::PdbDiffFixture::write(
            object,
            emit_coff(ExportPlan(
                          {code},
                          {{"b", "B", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
                           {"a", "A", SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{Rva{0x1000}}, {}}},
                          {{"field", "code", 1, RelocationKind::Dir32, "a", 0}}))
                .bytes);
        MainWindow mapper;
        auto& session = mapper.session();
        QSignalSpy errors(&session, &Session::errorOccurred);
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        auto w = overview(mapper);
        w.open_input(path_text(object), "destination");
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
        auto* partial = w->findChild<QAction*>("imageDiffPartialOwnership");
        QVERIFY(partial && partial->isEnabled());
        testing::reachability::EffectReceipt range_effect(partial);
        partial->trigger();
        QPointer<QDialog> dialog = w->findChild<QDialog*>("ownershipRangeDialog");
        QVERIFY(dialog);
        auto* begin = dialog->findChild<QLineEdit*>("ownershipRangeBegin");
        auto* end = dialog->findChild<QLineEdit*>("ownershipRangeEnd");
        QCOMPARE(rva_from_va(begin->text(), session.info().image_base).value(), std::uint64_t(0x1008));
        QCOMPARE(rva_from_va(end->text(), session.info().image_base).value(),
                 std::uint64_t(0x100e)); // Original declared size only.
        end->setText("0x00401010");
        auto* prepare = dialog->findChild<QPushButton*>("ownershipRangePrepare");
        auto* status = dialog->findChild<QLabel*>("ownershipRangeStatus");
        auto* apply = dialog->findChild<QPushButton*>("ownershipRangeApply");
        auto* acknowledge = dialog->findChild<QCheckBox*>("ownershipRangeAcknowledge");
        auto* rebases = dialog->findChild<QCheckBox*>("ownershipRangeRebases");
        QVERIFY(!apply->isEnabled());
        prepare->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Check every affected record"), 20000);
        QCOMPARE(dialog->findChild<QTableView*>("ownershipRangeSymbols")->model()->rowCount(), 2);
        QCOMPARE(dialog->findChild<QTableView*>("ownershipRangeFields")->model()->rowCount(), 1);
        QCOMPARE(dialog->findChild<QTableView*>("ownershipRangeExpressions")->model()->rowCount(), 6);
        QVERIFY(!dialog->findChild<QPlainTextEdit*>("ownershipRangeDescription")->toPlainText().contains("Original allocation ID"));
        QVERIFY(dialog->findChild<QPlainTextEdit*>("ownershipRangeTechnical")->toPlainText().contains("Original allocation ID"));
        auto* expressions = dialog->findChild<QTableView*>("ownershipRangeExpressions");
        int copied = -1;
        for (int n = 0; n < expressions->model()->rowCount(); ++n)
            if (expressions->model()->index(n, 0).data().toString() == "to-middle")
                copied = n;
        QVERIFY(copied >= 0);
        bool one_past = false;
        for (int n = 0; n < expressions->model()->rowCount(); ++n)
            if (expressions->model()->index(n, 0).data().toString() == "one-past") {
                QCOMPARE(expressions->model()->index(n, 1).data().toString(), QString("Use the saved one-past target"));
                one_past = true;
            }
        QVERIFY(one_past);
        expressions->setCurrentIndex(expressions->model()->index(copied, 0));
        const auto full = expressions->currentIndex().data(Qt::UserRole + 1).toString();
        QVERIFY(full.contains("to-middle") && full.contains("anchor:"));
        expressions->findChild<QAction*>("ownershipRangeCopyRow")->trigger();
        QCOMPARE(QGuiApplication::clipboard()->text(), full);
        QVERIFY(!apply->isEnabled());
        acknowledge->setChecked(true);
        QVERIFY(!apply->isEnabled());
        rebases->setChecked(true);
        QVERIFY(apply->isEnabled());
        end->setText("0x0040100a");
        QVERIFY(!apply->isEnabled());
        prepare->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("known symbol extent"), 20000);
        QVERIFY(!apply->isEnabled());
        end->setText("0x00401010");
        prepare->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Check every affected record"), 20000);
        QVERIFY(!acknowledge->isChecked() && !rebases->isChecked());
        acknowledge->setChecked(true);
        rebases->setChecked(true);
        const auto capture = qEnvironmentVariable("DIFFZILLA_OWNERSHIP_RANGE_CAPTURE");
        if (!capture.isEmpty()) {
            diffzilla::gui::apply_theme("white"); QTest::qWait(80);
            QVERIFY(dialog->grab().save(capture));
        }
        apply->click();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && (session.info().dirty || !errors.isEmpty()), 20000);
        QVERIFY2(errors.isEmpty(), qPrintable(errors.isEmpty() ? QString{} : errors.front().front().toString()));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 20000);
        QTRY_VERIFY(dialog.isNull());
        QCOMPARE(errors.count(), 0);
        QCOMPARE(session.info().symbol_count, std::size_t(4));
        QCOMPARE(session.info().contribution_count, std::size_t(4));
        range_effect.write("Moved the reviewed range after confirming its two symbols and relocation expressions.");
        std::optional<ImageContextCapture> changed;
        session.read_image_context([&](auto c) { changed = std::move(c); });
        QTRY_VERIFY_WITH_TIMEOUT(changed, 10000);
        auto after = changed->revision.materialize();
        for (const auto& before : f.project.references) {
            const auto at = std::ranges::find(after.references, before.id, &ProjectReference::id);
            QVERIFY(at != after.references.end());
            QCOMPARE(at->state, before.state);
            QCOMPARE(at->observed_target, before.observed_target);
            const auto a = project_symbol_rva(f.project, before.target_id),
                       b = project_symbol_rva(after, at->target_id);
            QVERIFY(a && b);
            QCOMPARE(std::int64_t(a->value) + before.addend, std::int64_t(b->value) + at->addend);
        }
        QCOMPARE(read_saved_snapshot(f.root).project().contributions.size(), std::size_t(2));
        session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 20000);
        QCOMPARE(session.info().contribution_count, std::size_t(2));
        session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().dirty, 20000);
        QCOMPARE(session.info().contribution_count, std::size_t(4));
    }
    void partial_ownership_review_closes_on_source_change_and_pending_parent_teardown()
    {
        for (int event = 0; event < 2; ++event) {
            QTemporaryDir dir;
            QVERIFY(dir.isValid());
            testing::OwnershipRangeFixture f(native_path(dir.path()));
            Section code{"code", ".text",           Rva{0x1008},
                         1,      SectionKind::Code, InitializedData{f.image->read(Rva{0x1008}, 6)}};
            const auto object = native_path(dir.path()) / "dest.obj";
            testing::PdbDiffFixture::write(object,
                                           emit_coff(ExportPlan({code},
                                                                {{"b", "B", SymbolBinding::External,
                                                                  SymbolKind::Function, DefinedSymbol{"code", 0}, 6}},
                                                                {}))
                                               .bytes);
            auto mapper = std::make_unique<MainWindow>();
            auto context = mapper->project_context();
            mapper->open_project(path_text(f.root), path_text(f.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(context->session().info().loaded && !context->session().busy(), 15000);
            auto w = overview(*mapper);
            w.open_input(path_text(object), "destination");
            QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:"), 15000);
            auto* partial = w->findChild<QAction*>("imageDiffPartialOwnership");
            QVERIFY(partial->isEnabled());
            partial->trigger();
            QPointer<QDialog> dialog = w->findChild<QDialog*>("ownershipRangeDialog");
            QVERIFY(dialog);
            dialog->findChild<QPushButton*>("ownershipRangePrepare")->click();
            if (event == 0)
                w->findChild<QComboBox*>("imageDiffSource")->setCurrentIndex(1);
            else
                mapper.reset();
            QTRY_VERIFY_WITH_TIMEOUT(dialog.isNull(), 15000);
            QVERIFY(!context->session().info().dirty);
            QCOMPARE(context->session().info().contribution_count, std::size_t(2));
        }
    }
    void locate_candidates_remain_advisory_and_tied()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        auto project = f.project;
        project.symbols.front().name = "OldEntry";
        auto duplicate = project.symbols.front();
        duplicate.id = "other-entry";
        duplicate.name = "OtherEntry";
        project.symbols.push_back(duplicate);
        const auto root = native_path(dir.path()) / "aliases";
        save_project_new(project, root);
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
        w.open_input(path_text(f.object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        auto* table = w->findChild<QTableView*>("imageDiffSymbols");
        int unpaired = -1;
        for (int row = 0; row < table->model()->rowCount(); ++row)
            if (table->model()->index(row, 1).data().toString() == "no pair")
                unpaired = row;
        QVERIFY(unpaired >= 0);
        table->setCurrentIndex(table->model()->index(unpaired, 0));
        QVERIFY(w->findChild<QAction*>("imageDiffOpenInDiff")->isEnabled());
        auto* candidates = w->findChild<QTableWidget*>("imageDiffCandidates");
        QVERIFY(candidates->rowCount() >= 2);
        QCOMPARE(candidates->item(0, 2)->text(), QString("100.00%"));
        QCOMPARE(candidates->item(0, 4)->text(), QString("tied"));
        QCOMPARE(candidates->item(1, 4)->text(), QString("tied"));
        auto* show = w->findChild<QAction*>("imageDiffShowCandidate");
        QVERIFY(!show->isEnabled());
        candidates->setCurrentCell(0, 0);
        QVERIFY(show->isEnabled());
        testing::reachability::EffectReceipt candidate_effect(show);
        show->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value, std::uint32_t(0x1000), 10000);
        candidate_effect.write("Navigated the mapper to the selected similar code at RVA 0x1000.");
        QVERIFY(!mapper.session().info().dirty);
        activation(Qt::ApplicationInactive);
        QVERIFY(!show->isEnabled());
    }
    void opening_starts_the_comparison_without_waiting_for_focus()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        const auto base = native_path(dir.path());
        std::filesystem::create_directory(base / "objects");
        std::filesystem::copy_file(f.object_path, base / "objects" / "unit.obj");
        auto project = f.project;
        project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n"}});
        const auto configured = base / "configured";
        save_project_new(project, configured);
        MainWindow mapper;
        mapper.open_project(path_text(configured), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        // No activation: the focus stays where it was when the window opened.
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto w = compare::project(mapper);
        QVERIFY(w);
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QVERIFY(!status->text().startsWith("Choose"));
        QVERIFY(w->findChild<QPushButton*>("imageDiffRun")->isEnabled());
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY(w->findChild<QLabel*>("imageDiffSummary")->text().contains("1 exact"));
    }
    void opening_with_nothing_chosen_asks_for_an_input()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto w = compare::project(mapper);
        QVERIFY(w);
        QTest::qWait(500);
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        // Asking isn't a fault, and focus coming back doesn't turn it into one.
        QVERIFY(status->text().startsWith("Choose"));
        activation(Qt::ApplicationInactive);
        activation(Qt::ApplicationActive);
        QTest::qWait(500);
        QVERIFY(status->text().startsWith("Choose"));
        QVERIFY(w->findChild<QPushButton*>("imageDiffRun")->isEnabled());
        // A run with nothing chosen says where each choice is made, starting from a window you can open.
        w->findChild<QPushButton*>("imageDiffRun")->click();
        const QString expected = QStringLiteral("Choose the objects folder to compare. Open settings.");
        const auto shown = [&] {
            for (auto* label : w->findChildren<QLabel*>())
                if (label->text().contains(expected)) return true;
            return false;
        };
        QTRY_VERIFY2_WITH_TIMEOUT(shown(), qPrintable(status->text()), 15000);
    }
    void definitions_read_in_image_order_and_say_what_each_row_is()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::PdbDiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_input(path_text(f.object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 30000);
        auto* table = w->findChild<QTableView*>("imageDiffSymbols");
        const auto* model = table->model();
        const int va = 9;
        // First on screen, and the rows are in address order with those lacking one last.
        QCOMPARE(table->horizontalHeader()->visualIndex(va), 0);
        QVERIFY(model->rowCount() > 1);
        QCOMPARE(model->headerData(va, Qt::Horizontal).toString(), QString("Address"));
        bool past_addresses = false;
        QString previous;
        for (int n = 0; n < model->rowCount(); ++n) {
            const auto cell = model->index(n, va).data().toString();
            if (!cell.startsWith("0x")) {
                past_addresses = true;
                QVERIFY2(!cell.isEmpty(), "A row without an address should say why");
                continue;
            }
            QVERIFY2(!past_addresses, "A row with an address sorted after one without");
            QVERIFY(previous.isEmpty() || previous.size() < cell.size() || previous <= cell);
            previous = cell;
        }
        // Each state can be listed alone, the legend's click selects the same list, and a second click undoes it.
        auto* show = w->findChild<QComboBox*>("imageDiffStateFilter");
        QVERIFY(show && show->count() > 1);
        QVERIFY(show->itemText(0).startsWith(QString("All symbols (%1)").arg(model->rowCount())));
        const int all = model->rowCount();
        auto* legend = w->findChild<QWidget*>("imageDiffCoverageLegend");
        auto* strip = w->findChild<ImageCoverageStrip*>("imageDiffCoverageStrip");
        auto* typed = static_cast<ImageCoverageLegend*>(legend);
        QVERIFY(strip);
        const int matching = 0;
        if (strip->state_bytes().at(matching) && show->findData("matched") >= 0) {
            QTest::mouseClick(legend, Qt::LeftButton, {}, typed->entry_rect(matching).center());
            QCOMPARE(show->currentData().toString(), QString("matched"));
            QVERIFY(model->rowCount() < all);
            for (int n = 0; n < model->rowCount(); ++n)
                QCOMPARE(model->index(n, 1).data().toString(), QString("exact"));
            QTest::mouseClick(legend, Qt::LeftButton, {}, typed->entry_rect(matching).center());
            QCOMPARE(show->currentData().toString(), QString());
            QCOMPARE(model->rowCount(), all);
        }
        // Bytes no definition row is about show in the coverage list instead.
        auto* tabs = w->findChild<QTabWidget*>("imageDiffTabs");
        auto* ranges = w->findChild<QTableView*>("imageDiffRanges");
        const int unmapped = 4;
        QVERIFY(strip->state_bytes().at(unmapped));
        QTest::mouseClick(legend, Qt::LeftButton, {}, typed->entry_rect(unmapped).center());
        QCOMPARE(tabs->currentIndex(), 1);
        QCOMPARE(w->findChild<QTabBar*>("workspaceProjectTabs")->currentIndex(), DiffWorkspace::CoverageTab);
        int shown = 0;
        for (int n = 0; n < ranges->model()->rowCount(); ++n)
            if (!ranges->isRowHidden(n)) {
                ++shown;
                QCOMPARE(ranges->model()->index(n, 2).data().toString(), QString("unmapped"));
            }
        QVERIFY(shown > 0);
        QTest::mouseClick(legend, Qt::LeftButton, {}, typed->entry_rect(unmapped).center());
        // The strip names what's under the cursor, with a VA like the table's.
        strip->resize(640, strip->height());
        bool named = false;
        for (int x = 0; x < strip->width() && !named; ++x) {
            const QPoint at(x, strip->height() / 2);
            QHelpEvent help(QEvent::ToolTip, at, strip->mapToGlobal(at));
            QCoreApplication::sendEvent(strip, &help);
            named = QToolTip::text().contains("<br>");
        }
        QVERIFY2(named, qPrintable(QToolTip::text()));
        QVERIFY(QToolTip::text().contains("0x4"));
    }
    void bytes_match_coverage_legend_lists_its_definitions()
    {
        try {
        QTemporaryDir dir; QVERIFY(dir.isValid());
        const auto root = native_path(dir.path());
        testing::SyntheticPe shape; shape.imports = false; shape.declare_table = false;
        const auto bytes = shape.build(); const auto image = parse_pe(bytes);
        const auto image_path = root / "original.exe"; testing::PdbDiffFixture::write(image_path, bytes);
        auto project = create_project(image, "Synthetic bytes", "original.exe");
        project.symbols = {{"blob", "_blob", {}, {}, Rva{0x3000}, SymbolBinding::External, SymbolKind::Data, {}}};
        const auto mapping = root / "mapping"; save_project_new(project, mapping);
        using namespace testing::codeview;
        Bytes contents; const auto data = image.read(Rva{0x3000}, 4); contents.insert(contents.end(), data.begin(), data.end());
        auto object = coff({{".data", contents, 0xc0301040, {}}}, {{"_blob", 0, 1, 2}, {".data", 0, 1, 3}});
        const auto table = std::to_integer<unsigned>(object[8]) | std::to_integer<unsigned>(object[9]) << 8;
        object[12] = std::byte{3}; object[table + 18 + 17] = std::byte{1};
        std::vector<std::byte> aux(18); aux[0] = std::byte{4}; aux[14] = std::byte{2};
        object.insert(object.begin() + table + 36, aux.begin(), aux.end());
        const auto object_path = root / "blob.obj"; testing::PdbDiffFixture::write(object_path, object);
        MainWindow mapper; mapper.open_project(path_text(mapping), path_text(image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper); QVERIFY(w); w.open_input(path_text(object_path));
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().startsWith("Ready:"), qPrintable(status->text()), 30000);
        const auto* model = w->findChild<QTableView*>("imageDiffSymbols")->model();
        QCOMPARE(model->rowCount(), 1);
        QCOMPARE(model->index(0, 1).data().toString(), QString("bytes match (size unknown)"));
        auto* legend = w->findChild<ImageCoverageLegend*>("imageDiffCoverageLegend");
        auto* strip = w->findChild<ImageCoverageStrip*>("imageDiffCoverageStrip");
        QVERIFY(legend && strip && strip->state_bytes().at(1));
        QCOMPARE(legend->definition_count(1), qsizetype{1});
        QTest::mouseClick(legend, Qt::LeftButton, {}, legend->entry_rect(1).center());
        QCOMPARE(model->rowCount(), 1);
        QCOMPARE(w->findChild<QTabWidget*>("imageDiffTabs")->currentIndex(), 0);
        QVERIFY(!w->findChild<QLabel*>("imageDiffSummary")->text().contains("0 in several objects"));
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }
    void several_objects_has_a_label_and_an_actionable_tooltip()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native_path(dir.path());
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        const auto bytes = shape.build();
        const auto image_path = root / "original.exe";
        testing::PdbDiffFixture::write(image_path, bytes);
        auto project = create_project(parse_pe(bytes), "Synthetic names", "original.exe");
        project.symbols = {{"f", "_f", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 1}};
        const auto mapping = root / "mapping";
        save_project_new(project, mapping);
        using namespace testing::codeview;
        Bytes code;
        code.u(0xc3, 1);
        const auto object = coff({{".text", code, 0x60500020, {}}}, {{"_f", 0, 1, 2, 0x20}});
        const auto objects = root / "objects";
        std::filesystem::create_directories(objects);
        testing::PdbDiffFixture::write(objects / "a.obj", object);
        testing::PdbDiffFixture::write(objects / "b.obj", object);
        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_root(path_text(objects));
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 30000);
        const auto* model = w->findChild<QTableView*>("imageDiffSymbols")->model();

        QCOMPARE(model->rowCount(), 2);
        for (int n = 0; n < model->rowCount(); ++n) {
            QCOMPARE(model->index(n, 1).data().toString(), QString("in several objects"));
            const auto tip = model->index(n, 1).data(Qt::ToolTipRole).toString();
            for (const auto& words : {"a.obj", "b.obj", "stale object", "create a module"})
                QVERIFY2(tip.contains(words, Qt::CaseInsensitive), qPrintable(tip));
        }
        QCOMPARE(state_label("several-objects"), QString("in several objects"));
        QCOMPARE(state_label("several-objects", StateSides::LinkedExe), QString("in several objects"));
    }
    void not_owned_shows_no_module_and_its_count()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native_path(dir.path());
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        const auto bytes = shape.build();
        const auto image_path = root / "original.exe";
        testing::PdbDiffFixture::write(image_path, bytes);
        auto project = create_project(parse_pe(bytes), "Synthetic names", "original.exe");
        project.symbols = {{"f", "_f", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 1}};
        const auto mapping = root / "mapping";
        save_project_new(project, mapping);
        using namespace testing::codeview;
        Bytes code;
        code.u(0xc3, 1);
        const auto object = coff({{".text", code, 0x60500020, {}}}, {{"_f", 0, 1, 2, 0x20}});
        const auto objects = root / "objects";
        std::filesystem::create_directories(objects);
        testing::PdbDiffFixture::write(objects / "a.obj", object);

        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_root(path_text(objects));
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 30000);
        const auto* model = w->findChild<QTableView*>("imageDiffSymbols")->model();

        QCOMPARE(model->rowCount(), 1);
        QCOMPARE(model->index(0, 4).data().toString(), QString("no module"));
        const auto* chip = w.findChild<QLabel*>("imageDiffCountChip_not_owned");
        QVERIFY(chip);
        QCOMPARE(chip->text(), QString("1 no module"));
        QVERIFY(chip->isVisible());
    }
    // A file in a library folder that cannot be read is a quiet note: an Info chip with the file and the reason,
    // not an unreadable input and not a settings problem.
    void skipped_library_file_is_a_quiet_note()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native_path(dir.path());
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        const auto bytes = shape.build();
        const auto image_path = root / "original.exe";
        testing::PdbDiffFixture::write(image_path, bytes);
        auto project = create_project(parse_pe(bytes), "Synthetic names", "original.exe");
        project.symbols = {{"f", "_f", {}, {}, Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 1}};
        project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=2\nlibrary_paths=['../vendor']\n"}});
        const auto mapping = root / "mapping";
        save_project_new(project, mapping);
        const std::vector<std::byte> omf{std::byte{0xf0}, std::byte{0x0d}, std::byte{0}, std::byte{0}};
        std::filesystem::create_directories(root / "vendor");
        testing::PdbDiffFixture::write(root / "vendor" / "bad.lib", omf);
        using namespace testing::codeview;
        Bytes code;
        code.u(0xc3, 1);
        const auto objects = root / "objects";
        std::filesystem::create_directories(objects);
        testing::PdbDiffFixture::write(objects / "a.obj", coff({{".text", code, 0x60500020, {}}}, {{"_f", 0, 1, 2, 0x20}}));

        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_root(path_text(objects));
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 30000);
        const auto* skipped = w.findChild<QLabel*>("imageDiffCountChip_skipped_library_files");
        QVERIFY(skipped);
        QCOMPARE(skipped->text(), QString("1 library file skipped"));
        QVERIFY(skipped->isVisible());
        QVERIFY2(skipped->toolTip().contains("bad.lib: OMF library input"), qPrintable(skipped->toolTip()));
        const auto* unreadable = w.findChild<QLabel*>("imageDiffCountChip_rejected_inputs");
        QVERIFY(unreadable && !unreadable->isVisible());
        QTRY_VERIFY(!mapper.session().property("projectSettingsProblems").toString().contains("bad.lib"));
    }
    void unpaired_comdats_read_apart_from_rows_that_can_be_gaps()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto root = native_path(dir.path());
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        const auto bytes = shape.build();
        const auto image_path = root / "original.exe";
        testing::PdbDiffFixture::write(image_path, bytes);
        auto project = create_project(parse_pe(bytes), "Synthetic no pair", "original.exe");
        const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; });
        QVERIFY(section != project.sections.end());
        project.modules = {{"unit", "Unit", "both.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", section->id, Rva{0x1000}, 0x10, SectionKind::Code, 1}};
        project.symbols = {{"mapped", "_mapped", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 16}};
        const auto mapping = root / "mapping";
        save_project_new(project, mapping);
        // One object: _inline in a COMDAT section, _plain in an ordinary one. The mapping has neither.
        using namespace testing::codeview;
        Bytes inline_code, plain_code;
        for (const unsigned value : {0x33u, 0xc0u, 0xc3u, 0x90u}) inline_code.u(value, 1);
        for (const unsigned value : {0x31u, 0xc9u, 0xc3u, 0x90u}) plain_code.u(value, 1);
        // The section symbol's auxiliary record, laid out as one raw record: length 4, selection 2 (any).
        const std::string auxiliary("\x04\0\0\0\0\0\0\0", 8);
        auto object = coff({{".text", inline_code, 0x60501020, {}}, {".text", plain_code, 0x60500020, {}}},
                           {{".text", 0, 1, 3}, {auxiliary, 0, 0, 0, 2}, {"_inline", 0, 1, 2, 0x20}, {"_plain", 0, 2, 2, 0x20}});
        std::uint32_t symbols_at = 0;
        for (unsigned n = 0; n < 4; ++n)
            symbols_at |= std::to_integer<std::uint32_t>(object.at(8 + n)) << (8 * n);
        object.at(symbols_at + 17) = std::byte{1};
        const auto object_path = root / "both.obj";
        testing::PdbDiffFixture::write(object_path, object);
        MainWindow mapper;
        mapper.open_project(path_text(mapping), path_text(image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_input(path_text(object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 30000);
        const auto* model = w->findChild<QTableView*>("imageDiffSymbols")->model();
        bool seen_comdat = false, seen_plain = false;
        for (int n = 0; n < model->rowCount(); ++n) {
            // No internal state word reaches a State cell.
            for (const int column : {1, 8}) {
                const auto cell = model->index(n, column).data().toString();
                QVERIFY2(!cell.contains("incomplete", Qt::CaseInsensitive) && !cell.contains("unpaired", Qt::CaseInsensitive), qPrintable(cell));
            }
            const auto row = model->index(n, 0).data(Qt::UserRole).toJsonObject();
            if (row["state"] != "unpaired")
                continue;
            const bool comdat = row["comdat"].toBool();
            seen_comdat = seen_comdat || (comdat && row["name"] == "_inline");
            seen_plain = seen_plain || (!comdat && row["name"] == "_plain");
            const auto label = model->index(n, 1).data().toString();
            QCOMPARE(label, comdat ? QString("no pair, COMDAT") : QString("no pair"));
            QCOMPARE(model->index(n, 8).data().toString(), QString("no pair"));
            const auto tip = model->index(n, 1).data(Qt::ToolTipRole).toString();
            QVERIFY(row["referenced_in_objects"].isBool());
            QCOMPARE(tip, row["referenced_in_objects"].toBool() ? QString("No pair. Your objects refer to it.")
                                                              : QString("No pair. Nothing in your objects refers to it."));
            // Only what is known: nothing is paired with it. How the original was linked is not.
            QVERIFY2(!tip.contains("linker") && !tip.contains("not in original"), qPrintable(tip));
        }
        QVERIFY(seen_comdat && seen_plain);
        // The Show list names them the same way, and no entry uses an internal state word.
        auto* show = w->findChild<QComboBox*>("imageDiffStateFilter");
        QVERIFY(show->findText("No pair (1)") >= 0);
        QVERIFY(show->findText("No pair, COMDAT (1)") >= 0);
        for (int n = 0; n < show->count(); ++n)
            QVERIFY2(!show->itemText(n).contains("incomplete", Qt::CaseInsensitive) && !show->itemText(n).contains("unpaired", Qt::CaseInsensitive),
                     qPrintable(show->itemText(n)));
        // A comparison that stopped short has its own words in every table, the Show list included.
        QCOMPARE(state_label("incomplete"), QString("comparison unfinished"));
        QCOMPARE(state_label("unresolved"), QString("comparison unfinished"));
        // A successful comparison reads exact, in the Show list too.
        QCOMPARE(state_label("matched"), QString("exact"));
        for (int n = 0; n < show->count(); ++n)
            QVERIFY2(!show->itemText(n).contains("matched", Qt::CaseInsensitive), qPrintable(show->itemText(n)));
    }
    void the_gaps_and_overlaps_filter_shows_the_finding_in_state()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto base = native_path(dir.path());
        // A one-byte char the object states, then 23 bytes before the next mapped name: more than the section's alignment of 16.
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        auto bytes = shape.build();
        const auto begin = parse_pe(bytes).file_offset(Rva{0x3080}, 32).value();
        for (std::size_t n = 0; n < 32; ++n)
            bytes.at(begin + n) = std::byte{};
        bytes.at(begin) = std::byte{0x41};
        const auto image_path = base / "original.exe";
        testing::PdbDiffFixture::write(image_path, bytes);
        auto project = create_project(parse_pe(bytes), "Synthetic gap", "original.exe");
        const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; });
        QVERIFY(section != project.sections.end());
        project.modules = {{"unit", "Unit", "char.obj", "modules/unit.toml"}};
        project.contributions = {{"data", "unit", section->id, Rva{0x3080}, 32, SectionKind::Data, 1}};
        project.symbols = {{"char", "_char", {}, "data", Rva{0x3080}, SymbolBinding::External, SymbolKind::Data, {}},
                           {"next", "_next", {}, "data", Rva{0x3098}, SymbolBinding::External, SymbolKind::Data, {}}};
        const auto root = base / "mapping";
        save_project_new(project, root);
        using namespace testing::codeview;
        Bytes body;
        body.resize(8);
        body[0] = std::byte{0x41};
        RawSection types{".debug$T", {}, 0x42100040, {}};
        types.data.u(2, 4);
        RawSection symbols{".debug$S", {}, 0x42100040, {}};
        symbols.data.u(2, 4);
        Bytes declaration;
        declaration.u(0x70, 4);
        declaration.u(0, 4);
        declaration.u(0, 2);
        declaration.pascal("char");
        const auto at = record(symbols.data, 0x1008, declaration);
        symbols.relocations = {{static_cast<std::uint32_t>(at + 8), 0, 0x0b}, {static_cast<std::uint32_t>(at + 12), 0, 0x0a}};
        const auto object_path = base / "char.obj";
        testing::PdbDiffFixture::write(object_path, unique_data_comdat(coff({{".data", body, 0xc0500040, {}}, symbols, types}, {{"_char", 0, 1, 2}, {"_tail", 4, 1, 2}})));
        MainWindow mapper;
        mapper.open_project(path_text(root), path_text(image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_input(path_text(object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 30000);
        // Named for what it is, in the chip and in the Show list.
        const auto* chip = w.findChild<QLabel*>("imageDiffCountChip_layout_findings");
        QVERIFY(chip);
        QCOMPARE(chip->text(), QString("1 gap or overlap in the mapping"));
        QVERIFY(chip->isVisible());
        auto* show = w->findChild<QComboBox*>("imageDiffStateFilter");
        const auto entry = show->findText("Gaps and overlaps in the mapping (1)");
        QVERIFY(entry >= 0);
        const auto* model = w->findChild<QTableView*>("imageDiffSymbols")->model();
        const auto state_of_char = [&] {
            for (int n = 0; n < model->rowCount(); ++n)
                if (model->index(n, 0).data().toString() == "_char") return model->index(n, 1).data().toString();
            return QString{};
        };
        const auto ordinary = state_of_char();
        QVERIFY(!ordinary.isEmpty());
        QVERIFY2(!ordinary.contains("gap"), qPrintable(ordinary));
        // While the list shows them, the row says what was found, as plain text.
        // Only the row with the finding: _next has none and stays out.
        show->setCurrentIndex(entry);
        emit show->activated(entry);
        QCOMPARE(model->rowCount(), 1);
        QCOMPARE(state_of_char(), QString("23-byte gap before _next"));
        QVERIFY(model->index(0, 1).data(Qt::ToolTipRole).toString().contains("Mapping work"));
        show->setCurrentIndex(0);
        emit show->activated(0);
        QCOMPARE(state_of_char(), ordinary);
    }
    void coming_back_with_nothing_changed_keeps_the_comparison()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        w.open_input(path_text(f.object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY(status->text().contains("comparisons 0 reused / 1 computed"));
        const auto before = status->text();
        activation(Qt::ApplicationInactive);
        QCOMPARE(status->text(), before);
        QVERIFY(!w->findChild<QAction*>("imageDiffShowOriginal")->isEnabled());
        activation(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(w->findChild<QAction*>("imageDiffShowOriginal")->isEnabled(), 5000);
        QTest::qWait(600);
        // No new run: it would read inputs again, and its comparisons would count as reused.
        QCOMPARE(status->text(), before);
        // A rewritten input is still picked up.
        activation(Qt::ApplicationInactive);
        auto raw = read_binary(f.object_path);
        raw.push_back(std::byte{0});
        testing::PdbDiffFixture::write(f.object_path, raw);
        activation(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && status->text() != before, 15000);
    }
    void another_programs_compile_delays_a_read_until_it_ends()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        w.open_input(path_text(f.object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        bool compiling = true;
        output_reads().set_compile_probe([&] { return compiling; });
        const auto restore = qScopeGuard([] { output_reads().set_compile_probe({}); });
        auto* refresh = w->findChild<QPushButton*>("imageDiffRun");
        refresh->click();
        QVERIFY(status->text().contains("for the compile to finish"));
        // Not a read: another look finds it still going, and the button stays available to read regardless.
        QTest::qWait(700);
        QVERIFY(status->text().contains("for the compile to finish"));
        QVERIFY(refresh->isEnabled());
        compiling = false;
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        // Asked for by hand, it reads while the compile runs, and doesn't ask again for the same compile.
        compiling = true;
        refresh->click();
        QVERIFY(status->text().contains("for the compile to finish"));
        refresh->click();
        QVERIFY(!output_reads().waiting_for_outside_compile());
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        refresh->click();
        QVERIFY(!output_reads().waiting_for_outside_compile());
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        compiling = false;
    }
    void an_object_being_written_is_waited_for_and_a_finished_one_is_only_reported_data()
    {
        QTest::addColumn<QString>("writer");
        QTest::newRow("QFile with default sharing") << QString("qt");
        QTest::newRow("deny read sharing") << QString("locked");
        QTest::newRow("CRT fopen") << QString("crt");
    }
    void an_object_being_written_is_waited_for_and_a_finished_one_is_only_reported()
    {
        QFETCH(QString, writer);
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        w.open_input(path_text(f.object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        auto* changed = w->findChild<QLabel*>("imageDiffChipChanged");
        QVERIFY(changed && !changed->isVisible());
        // The current result returns automatically after an external write settles.
        QTest::qWait(600);
        auto raw = read_binary(f.object_path);
        row_output_reads = 0;
        detail::set_output_read_observer(count_row_output);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        testing::PdbDiffFixture::write(f.object_path, raw);
        // Read once, after the write has been unchanged for the settle time.
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:") && row_output_reads == 1, 15000);
#ifdef _WIN32
        {
            QFile qt(path_text(f.object_path));
            HANDLE locked = INVALID_HANDLE_VALUE;
            std::FILE *crt = nullptr;
            const auto release = qScopeGuard([&] {
                if (locked != INVALID_HANDLE_VALUE)
                    CloseHandle(locked);
                if (crt)
                    std::fclose(crt);
            });
            if (writer == "qt")
            {
                testing::PdbDiffFixture::write(f.object_path, raw);
                QVERIFY(qt.open(QIODevice::ReadWrite));
            }
            else if (writer == "locked")
            {
                locked = CreateFileW(f.object_path.c_str(), GENERIC_WRITE, FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                     nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                QVERIFY(locked != INVALID_HANDLE_VALUE);
            }
            else
            {
                crt = _wfsopen(f.object_path.c_str(), L"r+b", _SH_DENYNO);
                QVERIFY(crt);
            }
            w->findChild<QPushButton*>("imageDiffRun")->click();
            QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("being written"), 5000);
            QTest::qWait(300);
            if (writer == "qt")
                QTest::qWait(2100);
            QVERIFY(status->text().contains("being written"));
            QCOMPARE(row_output_reads.load(), 1u);
        }
#endif
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY(!changed->isVisible());
    }
    void focus_and_global_build_barrier_defer_input_reads()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        testing::DiffFixture f(native_path(dir.path()));
        MainWindow mapper;
        mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto w = overview(mapper);
        QVERIFY(w);
        w.open_input(path_text(f.object_path), "unit");
        auto* status = w->findChild<QLabel*>("imageDiffStatus");
        auto* show = w->findChild<QAction*>("imageDiffShowOriginal");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        activation(Qt::ApplicationInactive);
        w.open_input(dir.filePath("does-not-exist.obj"), "unit");
        QTest::qWait(350);
        QVERIFY(status->text().startsWith("Scores out of date."));
        QVERIFY(!show->isEnabled());
        QObject other_build;
        output_reads().set_build_active(&other_build, true);
        w.open_input(path_text(f.object_path), "unit");
        activation(Qt::ApplicationActive);
        QTest::qWait(350);
        QVERIFY(status->text().startsWith("Scores out of date."));
        QVERIFY(!w->findChild<QPushButton*>("imageDiffRun")->isEnabled());
        output_reads().set_build_active(&other_build, false);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().startsWith("Ready:"), 15000);
        QVERIFY(show->isEnabled());
        w.open_input(path_text(f.object_path), "unit");
        auto* cancel = w->findChild<QPushButton*>("imageDiffCancel");
        QVERIFY(cancel->isEnabled());
        testing::reachability::EffectReceipt cancel_button_effect(cancel);
        cancel->click();
        QVERIFY(status->text().startsWith("Scores out of date."));
        QVERIFY(!show->isEnabled());
        QCOMPARE(status->text(), QString("Scores out of date. Cancelled. Press Refresh to read your objects and compare again."));
        QVERIFY(!cancel->isEnabled());
        cancel_button_effect.write("Stopped the active comparison and disabled opening an out-of-date row.");
        w.open_input(path_text(f.object_path),"unit");
        auto* cancel_action=w->findChild<QAction*>("imageDiffCancelAction");QVERIFY(cancel_action && cancel_action->isEnabled());
        testing::reachability::EffectReceipt cancel_effect(cancel_action);
        cancel_action->trigger();QCOMPARE(status->text(),QString("Scores out of date. Cancelled. Press Refresh to read your objects and compare again."));QVERIFY(!show->isEnabled());
        cancel_effect.write("Cancelled the comparison and disabled opening a row from its out-of-date results.");
        compare::Access lifetime(w);
        w.open_input(path_text(f.object_path), "unit");
        w->close();
        QTRY_VERIFY_WITH_TIMEOUT(lifetime.isNull(), 10000);
        QVERIFY(output_reads().readers_idle());
        QVERIFY(!mapper.session().info().dirty);
    }
};
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("image-diff");
    QTemporaryDir settings;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    GuiImageDiffTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_image_diff_tests.moc"
