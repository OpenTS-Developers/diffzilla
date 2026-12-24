#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_archive_fixture.hpp"
#include <chrono>
#include <fstream>
#include "diff_link_symbol_fixture.hpp"
#include "gui_compare_access.hpp"
#include "gui_workspace_fixture.hpp"
#include "output_reads.hpp"
#include "gui/window.hpp"
#include "gui/symbol_page.hpp"
#include "gui/project_page.hpp"
#include "gui/pair_candidate_list.hpp"
#include "gui/linked_exe_page.hpp"
#include "gui/diff_rows.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/build_panel.hpp"
#include <QAction>
#include <QProcess>
#include <QJsonDocument>
#include <QApplication>
#include <QDialog>
#include <QCheckBox>
#include <QContextMenuEvent>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QFile>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QScopeGuard>
#include <QSemaphore>
#include <QStatusBar>
#include <QSettings>
#include <QTableView>
#include <QTableWidget>
#include <QJsonObject>
#include <QJsonArray>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>
#include <atomic>
#include <map>
#include <mutex>
using namespace diffzilla;
using namespace diffzilla::gui;
namespace {
std::mutex read_mutex;
std::map<std::filesystem::path,unsigned> paths;
void read(detail::OutputRead,const std::filesystem::path& path) {std::lock_guard lock(read_mutex);++paths[path.lexically_normal()];}
std::map<std::filesystem::path,unsigned> snapshot() {std::lock_guard lock(read_mutex);return paths;}
void touch(const std::filesystem::path& path) {std::filesystem::last_write_time(path,std::filesystem::last_write_time(path)+std::chrono::seconds(2));}
unsigned total() {std::lock_guard lock(read_mutex);unsigned result=0;for(const auto& [path,count]:paths)result+=count;return result;}
void reset() {std::lock_guard lock(read_mutex);paths.clear();}
QString path_text(const std::filesystem::path& path) {return QString::fromStdU16String(path.u16string());}
void activation(Qt::ApplicationState state) {QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,state));}
bool within(unsigned count,unsigned ceiling) {return count<=ceiling;}
unsigned most_reads_of_one_path(){std::lock_guard lock(read_mutex);unsigned result=0;for(const auto& [path,count]:paths)result=std::max(result,count);return result;}
int workspace_disk_open(const QString& project,const QString& image,const QString& output) {
    auto context=std::make_shared<ProjectContext>();context->session().open(project,image);
    testing::workspace::wait([&]{return context->session().info().loaded&&!context->session().busy();},"Disk-only project did not load");
    reset();detail::set_output_read_observer(read);const auto guard=qScopeGuard([]{detail::set_output_read_observer(nullptr);});
    DiffWorkspace workspace(context,[](Rva){});workspace.show();activation(Qt::ApplicationActive);
    testing::workspace::wait([&]{return workspace.frame()&&testing::compare::WorkerProbe::idle(*workspace.project_page())&&output_reads().readers_idle();},"Disk-only workspace did not settle");
    QJsonObject reads;for(const auto& [path,count]:snapshot())reads[path_text(path)]=static_cast<int>(count);
    const QJsonObject result{{"compiler_reads",static_cast<int>(total())},{"from_disk",workspace.frame()->from_disk},{"objects",workspace.frame()->document["inputs"].toArray().size()},{"paths",reads}};
    QFile file(output);if(!file.open(QIODevice::WriteOnly))return 2;file.write(QJsonDocument(result).toJson());return 0;
}
QJsonObject run_workspace_disk_open(const QString& project,const QString& image,const QString& output) {
    QProcess child;child.start(QCoreApplication::applicationFilePath(),{"--workspace-disk-open",project,image,output});
    testing::workspace::require(child.waitForFinished(30000)&&child.exitStatus()==QProcess::NormalExit&&child.exitCode()==0,"Disk-only workspace process failed");
    QFile file(output);testing::workspace::require(file.open(QIODevice::ReadOnly),"Disk-only workspace receipt is absent");return QJsonDocument::fromJson(file.readAll()).object();
}
void own_data(testing::DiffFixture& f) {
    const auto data=std::ranges::find_if(f.project.sections,[](const auto& section){return section.start.value==0x2000;});
    if(data==f.project.sections.end())throw std::runtime_error("Missing data section");
    f.project.contributions.push_back({"data","unit",data->id,Rva{0x2000},4,SectionKind::ReadOnlyData,4});
    auto symbol=std::ranges::find(f.project.symbols,StableId("external"),&ProjectSymbol::id);symbol->contribution_id="data";symbol->size=4;
    f.project.modules.front().object_path="rebuilt.obj";
    f.root=f.root.parent_path()/"three-objects-project";save_project_new(f.project,f.root);
}
void write_object(const testing::DiffFixture& fixture,const std::filesystem::path& path,const char* function="Entry",const char* data="_External") {
    const auto image=load_pe(fixture.image_path);
    Section code{"text",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{image.read(Rva{0x1000},6)}};
    Section value{"data",".rdata",Rva{0x2000},4,SectionKind::ReadOnlyData,InitializedData{image.read(Rva{0x2000},4)}};
    const auto object=emit_coff(ExportPlan({code,value},
        {{"entry",function,SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"text",0},6},
         {"external",data,SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"data",0},{}}},
        {{"field","text",1,RelocationKind::Dir32,"external",0}}));
    std::ofstream output(path,std::ios::binary);output.write(reinterpret_cast<const char*>(object.bytes.data()),static_cast<std::streamsize>(object.bytes.size()));
}
}
class OutputReadCountTests final : public QObject {
    Q_OBJECT
private slots:
    void workspace_open_uses_disk_results_in_a_new_process() {
        testing::workspace::Fixture f(false,true);const auto result=run_workspace_disk_open(path_text(f.data.root),path_text(f.data.image_path),f.directory.filePath("disk-open.json"));
        QCOMPARE(result["from_disk"].toBool(),true);QCOMPARE(result["objects"].toInteger(),2);QCOMPARE(result["compiler_reads"].toInteger(),0);QCOMPARE(result["paths"].toObject().size(),0);
    }
    void disk_open_receipt_detects_a_cold_process() {
        testing::workspace::Fixture f(false,true);const auto root=gui::native_path(f.directory.path())/"uncached-project";save_project_new(f.data.project,root);
        const auto result=run_workspace_disk_open(path_text(root),path_text(f.data.image_path),f.directory.filePath("cold-open.json"));
        QCOMPARE(result["from_disk"].toBool(),false);QCOMPARE(result["objects"].toInteger(),2);QCOMPARE(result["compiler_reads"].toInteger(),2);QCOMPARE(result["paths"].toObject().size(),2);
    }
    void unchanged_refresh_reuses_the_committed_comparison()
    {
        namespace fs = std::filesystem;
        using Probe = testing::compare::WorkerProbe;
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture f(native_path(directory.path()), true);
        auto context = std::make_shared<ProjectContext>();
        auto& session = context->session();
        session.open(path_text(f.root), path_text(f.image_path));
        testing::workspace::wait([&] { return session.info().loaded && !session.busy(); }, "Refresh fixture did not open");
        auto project = testing::compare::new_project(context, {});
        const auto cleanup = qScopeGuard([&] { project.destroy(); });
        project.show();
        activation(Qt::ApplicationActive);
        auto& page = project.project_page();
        const auto manifest = f.root / ".local/diffzilla/diff/cache/image/summary.json";
        bool observed_ready = false, store_at_ready = false;
        connect(context->project_scores().get(), &ProjectScores::changed, &page, [&] {
            if (!observed_ready && project.status()->text().startsWith("Ready:")) {
                observed_ready = true;
                store_at_ready = fs::exists(manifest);
            }
        });
        project.open_root(path_text(f.object_path.parent_path()));
        auto wait_for_result = [&](const std::shared_ptr<const ImageDiffFrame>& previous) {
            testing::workspace::wait([&] {
                const auto frame = page.published_frame();
                return frame && frame != previous && project.status()->text().startsWith("Ready:") && Probe::store_idle(page);
            }, "Project refresh did not finish");
            return page.published_frame();
        };
        const auto first = wait_for_result({});
        QVERIFY(observed_ready && !store_at_ready);
        QVERIFY(fs::is_regular_file(manifest));
        QVERIFY(first->comparisons_computed > 0);

        page.refresh_everything();
        const auto unchanged = wait_for_result(first);
        QVERIFY(unchanged->from_disk);
        QCOMPARE(unchanged->comparisons_computed, std::size_t{0});
        QCOMPARE(unchanged->document, first->document);

        session.rename_module("unit", "Renamed unit");
        const auto edited = wait_for_result(unchanged);
        QVERIFY(!edited->from_disk);
        QCOMPARE(edited->capture.generation, session.info().generation);

        {
            const auto object = diff::load_coff(f.object_path);
            const auto& code = object.sections().front();
            std::fstream file(f.object_path, std::ios::in | std::ios::out | std::ios::binary);
            file.seekp(code.raw_offset + code.size - 1);
            file.put(static_cast<char>(0x90));
            QVERIFY(file.good());
        }
        touch(f.object_path);
        page.refresh_everything();
        const auto changed = wait_for_result(edited);
        QVERIFY(!changed->from_disk);
        QVERIFY(changed->comparisons_computed > 0);
    }
    void disk_results_follow_discovered_type_pdbs_data()
    {
        QTest::addColumn<int>("change");
        QTest::newRow("missing") << 0;
        QTest::newRow("appeared") << 1;
        QTest::newRow("changed") << 2;
    }
    void disk_results_follow_discovered_type_pdbs()
    {
        QFETCH(int, change);
        QTemporaryDir directory; QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        testing::PdbDiffFixture f(root);
        const auto objects = root / "objects";
        const auto pdb = objects / "embedded.pdb";
        std::filesystem::create_directory(objects);
        std::filesystem::copy_file(f.comdat_path, objects / "server.obj");
        if (change == 2) std::filesystem::copy_file(f.pdb_path, pdb);

        const auto open = [&](const std::filesystem::path& project_root) {
            auto context = std::make_shared<ProjectContext>();
            auto& session = context->session();
            session.open(path_text(project_root), path_text(f.image_path));
            testing::workspace::wait([&] { return session.info().loaded && !session.busy(); }, "PDB fixture did not open");
            auto project = testing::compare::new_project(context, {});
            const auto cleanup = qScopeGuard([&] { project.destroy(); });
            project.show(); activation(Qt::ApplicationActive); project.open_root(path_text(objects));
            testing::workspace::wait([&] { return project.background_idle() && project.status()->text().startsWith("Ready:") &&
                testing::compare::WorkerProbe::store_idle(project.project_page()); },
                                     "PDB comparison did not finish");
            return project.project_page().published_frame();
        };
        const auto first = open(f.root);
        QVERIFY(first && !first->from_disk);
        QVERIFY(std::filesystem::is_regular_file(f.root / ".local/diffzilla/diff/cache/image/summary.json"));

        reset(); detail::set_output_read_observer(read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        const auto kept = open(f.root);
        QVERIFY(kept && kept->from_disk);
        QCOMPARE(total(), 0u);
        QCOMPARE(kept->comparisons_computed, std::size_t{0});
        QCOMPARE(kept->document, first->document);
        if (change == 0) return;

        if (change == 1) std::filesystem::copy_file(f.pdb_path, pdb);
        else {
            const auto before = std::filesystem::last_write_time(pdb);
            testing::PdbDiffFixture::write(pdb, testing::PdbDiffFixture::pdb(0x6ad81982, 2, "flag"));
            std::filesystem::last_write_time(pdb, before + std::chrono::seconds(2));
        }
        reset();
        const auto refreshed = open(f.root);
        QVERIFY(refreshed && !refreshed->from_disk);
        const auto reads = snapshot();
        QVERIFY(reads.contains((objects / "server.obj").lexically_normal()));
        QVERIFY(reads.contains(pdb.lexically_normal()));
        const auto evidence = [](const auto& frame) { return frame->document["inputs"].toArray().at(0).toObject(); };
        QCOMPARE(evidence(refreshed)["base_type_evidence"].toObject()["source"].toString(), QString("resolved-type-server"));
        QVERIFY(evidence(refreshed)["selected_pdb_sha256"] != evidence(first)["selected_pdb_sha256"]);

        const auto cold_root = root / "cold-project";
        save_project_new(load_project_snapshot(f.root).project(), cold_root);
        const auto cold = open(cold_root);
        QVERIFY(cold && !cold->from_disk);
        QCOMPARE(evidence(refreshed)["base_type_evidence"], evidence(cold)["base_type_evidence"]);
        QCOMPARE(refreshed->document["symbols"], cold->document["symbols"]);
    }
    void evicted_kept_row_finishes_and_rename_explains_refresh()
    {
        try {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture f(native_path(directory.path()));
        const auto folder = native_path(directory.path()) / "eviction-objects"; std::filesystem::create_directory(folder);
        std::filesystem::copy_file(f.object_path, folder / "unit.obj");
        const auto peer = emit_coff(ExportPlan({{"code", ".text", Rva{}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}}},
            {{"peer", "Peer", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 1}}, {}));
        testing::PdbDiffFixture::write(folder / "peer.obj", peer.bytes);
        const auto open = [&](const std::shared_ptr<ProjectContext>& context) {
            auto project = testing::compare::new_project(context, {}); project.show(); activation(Qt::ApplicationActive); project.open_root(path_text(folder)); return project;
        };
        {
            auto context = std::make_shared<ProjectContext>(); auto& session = context->session();
            session.open(path_text(f.root), path_text(f.image_path)); QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
            auto project = open(context); QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && project.status()->text().startsWith("Ready:"), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::store_idle(project.project_page()), 15000);
            project.destroy();
        }
        const auto capsule = f.root / ".local/diffzilla/diff/cache/image/inputs" / (diff::load_coff(f.object_path).sha256() + ".input");
        QVERIFY(std::filesystem::remove(capsule));
        auto context = std::make_shared<ProjectContext>(); auto& session = context->session();
        session.open(path_text(f.root), path_text(f.image_path)); QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        reset(); detail::set_output_read_observer(read); const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        auto project = open(context); const auto cleanup = qScopeGuard([&] { project.destroy(); });
        QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && project.status()->text().startsWith("Ready:"), 15000);
        QCOMPARE(total(), 0u);
        for (int n = 0; n < project.rows()->model()->rowCount(); ++n)
            if (project.rows()->model()->index(n, 0).data(Qt::UserRole).toJsonObject()["symbol_id"] == "entry") project.rows()->setCurrentIndex(project.rows()->model()->index(n, 0));
        project.findChild<QAction*>("imageDiffOpenInDiff")->trigger();
        auto* symbol = qobject_cast<DiffWorkspace*>(project.widget());
        QVERIFY(symbol);
        QCOMPARE(symbol->size(), DiffWorkspace::Symbol);
        QTRY_COMPARE_WITH_TIMEOUT(symbol->findChild<QLabel*>("diffScore")->text(), QString("100.00%"), 15000);
        QCOMPARE(total(), 1u); QCOMPARE(snapshot().begin()->first, (folder / "unit.obj").lexically_normal());
        reset(); SymbolEdit edit; edit.symbol_id = "entry"; edit.name = "Renamed"; edit.contribution_id = "code";
        edit.rva = Rva{0x1000}; edit.kind = SymbolKind::Function; edit.binding = SymbolBinding::External; edit.size = 6;
        session.update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && symbol->findChild<QLabel*>("diffStatus")->text().contains("Press Refresh"), 15000);
        QCOMPARE(total(), 0u); QVERIFY(symbol->findChild<QLabel*>("diffStatus")->property("outOfDate").toBool());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }
    void mapper_unit_scores_survive_partial_image_frames_and_refresh()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture f(native_path(directory.path()), true); own_data(f); write_object(f, f.object_path);
        write_object(f, f.object_path.parent_path() / "peer.obj", "PeerFunction", "_PeerData");
        f.project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='..'\n"}});
        f.root = native_path(directory.path()) / "mapper-scores"; save_project_new(f.project, f.root);
        MainWindow mapper; mapper.open_project(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* catalog = mapper.findChild<QTableView*>("symbolResults"); QVERIFY(catalog);
        const auto match = [&](const QString& id) {
            for (int n = 0; n < catalog->model()->rowCount(); ++n)
                if (catalog->model()->index(n, 0).data(Qt::UserRole).toString() == id)
                    return catalog->model()->index(n, catalog_match_column).data().toString();
            return QString("missing");
        };
        mapper.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(match("entry"), QString("100.00%"), 15000);
        QTRY_COMPARE_WITH_TIMEOUT(match("external"), QString("100.00%"), 15000);
        mapper.findChild<QAction*>("showImageDiffAction")->trigger(); activation(Qt::ApplicationActive);
        auto project = testing::compare::project(mapper);
        project.open_input(path_text(f.object_path.parent_path() / "peer.obj"));
        QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && project.status()->text().startsWith("Ready:"), 15000);
        QCOMPARE(match("entry"), QString("100.00%")); QCOMPARE(match("external"), QString("100.00%"));
        auto bytes = read_binary(f.object_path); const auto object = diff::parse_coff(bytes);
        bytes[object.sections().front().raw_offset] = std::byte{0xb9};
        testing::PdbDiffFixture::write(f.object_path, bytes); touch(f.object_path);
        project.close();
        mapper.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(match("entry") != "100.00%" && match("entry") != "-" && !match("entry").isEmpty(), 15000);
        QCOMPARE(match("external"), QString("100.00%"));
    }
    void kept_row_visits_one_object_and_closed_page_replays_metadata()
    {
        try {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture f(native_path(directory.path()));
        f.project.symbols.push_back({"unused", "Unused", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
        f.root = native_path(directory.path()) / "many-project"; save_project_new(f.project, f.root);
        const auto folder = native_path(directory.path()) / "many"; std::filesystem::create_directory(folder);
        std::filesystem::copy_file(f.object_path, folder / "unit.obj");
        for (unsigned n = 0; n < 31; ++n) {
            const auto name = "Peer" + std::to_string(n);
            const auto object = emit_coff(ExportPlan({{"code", ".text", Rva{}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}}},
                {{"peer", name, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 1}}, {}));
            testing::PdbDiffFixture::write(folder / (name + ".obj"), object.bytes);
        }
        const auto open = [&](const std::shared_ptr<ProjectContext>& context) {
            auto project = testing::compare::new_project(context, {}); project.show(); activation(Qt::ApplicationActive); project.open_root(path_text(folder)); return project;
        };
        {
            auto context = std::make_shared<ProjectContext>(); auto& session = context->session();
            session.open(path_text(f.root), path_text(f.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
            auto project = open(context);
            QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && project.status()->text().startsWith("Ready:"), 15000);
            // The saved results are written after Ready, and the second open below reads them.
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::store_idle(project.project_page()), 15000);
            project.destroy();
            reset(); detail::set_output_read_observer(read);
            const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
            SymbolEdit edit; edit.symbol_id = "unused"; edit.name = "UnusedAgain"; edit.kind = SymbolKind::Data; edit.binding = SymbolBinding::External;
            session.update_symbol(edit); QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 15000);
            std::optional<ImageContextCapture> capture; session.read_image_context([&](auto value) { capture = std::move(value); });
            QTRY_VERIFY_WITH_TIMEOUT(capture.has_value(), 15000);
            context->project_scores()->recompare(*capture);
            QTRY_VERIFY_WITH_TIMEOUT(context->project_scores()->frame()->capture.generation == session.info().generation, 15000);
            QCOMPARE(total(), 0u);
            QCOMPARE(context->project_scores()->frame()->comparisons_computed, std::size_t{0});
            QVERIFY(context->project_scores()->frame()->comparisons_reused > 0);
        }
        auto context = std::make_shared<ProjectContext>(); auto& session = context->session();
        session.open(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        reset(); detail::set_output_read_observer(read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        auto project = open(context); const auto cleanup = qScopeGuard([&] { project.destroy(); });
        QTRY_VERIFY_WITH_TIMEOUT(project.background_idle() && project.status()->text().startsWith("Ready:"), 15000);
        QVERIFY(context->project_scores()->frame()->from_disk); QCOMPARE(total(), 0u);
        auto* rows = project.rows();
        for (int n = 0; n < rows->model()->rowCount(); ++n)
            if (rows->model()->index(n, 0).data(Qt::UserRole).toJsonObject()["symbol_id"] == "entry") rows->setCurrentIndex(rows->model()->index(n, 0));
        {
            testing::compare::CompareHost host;
            auto* first = new SymbolPage(context, {}, host); auto* second = new SymbolPage(context, {}, host);
            host.add_page(*first, first->action_list()); host.add_page(*second, second->action_list()); host.show();
            const auto facts = rows->currentIndex().data(Qt::UserRole).toJsonObject();
            const auto selected = context->project_scores()->row(facts); QVERIFY(selected);
            first->compare_project_row(selected); second->compare_project_row(selected);
            QTRY_COMPARE_WITH_TIMEOUT(first->findChild<QLabel*>("diffScore")->text(), QString("100.00%"), 15000);
            QTRY_COMPARE_WITH_TIMEOUT(second->findChild<QLabel*>("diffScore")->text(), QString("100.00%"), 15000);
            for (const auto* page : {first, second}) {
                const auto* list = page->findChild<QListWidget*>("diffSymbols"); bool found = false;
                for (int n = 0; n < list->count(); ++n) if (list->item(n)->text() == "Entry") {
                    QCOMPARE(list->item(n)->data(SymbolListDelegate::score_role).toDouble(), 100.0); found = true;
                }
                QVERIFY(found);
            }
            QCOMPARE(total(), 0u);
        }
        project.findChild<QAction*>("imageDiffOpenInDiff")->trigger();
        auto* symbol = qobject_cast<DiffWorkspace*>(project.widget());
        QVERIFY(symbol);
        QCOMPARE(symbol->size(), DiffWorkspace::Symbol);
        QTRY_COMPARE_WITH_TIMEOUT(symbol->findChild<QLabel*>("diffScore")->text(), QString("100.00%"), 15000);
        QCOMPARE(total(), 0u);
        QCOMPARE(context->project_scores()->property("selectionObjectVisits").toULongLong(), qulonglong{2});
        qInfo() << "Kept selection: 32 objects, 2 collection visits, 0 compiler reads; closed replay: 0 computations";
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }
    void shared_rows_follow_compiler_and_mapping_renames_data()
    {
        QTest::addColumn<QString>("change");
        for (const auto* name : {"object-file", "function", "data", "ordinary-rename", "apply-names"})
            QTest::newRow(name) << QString(name);
    }
    void shared_rows_follow_compiler_and_mapping_renames()
    {
        QFETCH(QString, change);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()), true);
        own_data(fixture); write_object(fixture, fixture.object_path);
        const auto folder = fixture.object_path.parent_path();
        write_object(fixture, folder / "peer.obj", "PeerFunction", "_PeerData");
        MainWindow mapper;
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        auto& session = mapper.session();
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        activation(Qt::ApplicationActive);
        auto project = testing::compare::project(mapper);
        project.open_root(path_text(folder));
        const auto ready = [&] { return !session.busy() && project.background_idle() && project.status()->text().startsWith("Ready:"); };
        QTRY_VERIFY_WITH_TIMEOUT(ready(), 15000);
        const auto open_entry = [&] {
            auto* rows = project.rows();
            for (int n = 0; n < rows->model()->rowCount(); ++n) {
                const auto facts = rows->model()->index(n, 0).data(Qt::UserRole).toJsonObject();
                if (facts["name"] == "Entry") {
                    rows->setCurrentIndex(rows->model()->index(n, 0));
                    project.findChild<QAction*>("imageDiffOpenInDiff")->trigger(); return;
                }
            }
        };
        open_entry();
        auto symbol = testing::compare::object(mapper);
        QVERIFY(symbol);
        QTRY_VERIFY_WITH_TIMEOUT(symbol.background_idle() && symbol.status()->text().contains("strict"), 15000);
        if (change == "apply-names") {
            SymbolEdit edit; edit.symbol_id = "external"; edit.name = "_MappedName";
            edit.rva = Rva{0x2000}; edit.kind = SymbolKind::Data; edit.binding = SymbolBinding::External;
            session.update_symbol(edit);
            QTRY_VERIFY_WITH_TIMEOUT(ready() && symbol.background_idle(), 15000);
            open_entry();
            QTRY_VERIFY_WITH_TIMEOUT(symbol.findChild<QAction*>("diffApplyNames")->isEnabled() && symbol.background_idle(), 15000);
        }
        reset(); detail::set_output_read_observer(read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        const bool compiler = change == "object-file" || change == "function" || change == "data";
        auto changed = fixture.object_path;
        if (compiler) {
            if (change == "object-file") {
                changed = folder / "renamed.obj";
                std::filesystem::rename(fixture.object_path, changed);
            } else write_object(fixture, changed, change == "function" ? "RenamedFunction" : "Entry",
                                 change == "data" ? "_RenamedData" : "_External");
            touch(changed);
            project.findChild<QPushButton*>("imageDiffRun")->click();
        } else if (change == "ordinary-rename") {
            bool renamed = false;
            QTimer::singleShot(0, [&] {
                auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
                if (dialog) { renamed = true; dialog->setTextValue("RenamedEntry"); dialog->accept(); }
            });
            symbol.findChild<QAction*>("diffRenameSymbol")->trigger();
            QVERIFY(renamed);
        } else {
            bool applied = false;
            QTimer::singleShot(0, [&] {
                auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
                if (!dialog) return;
                auto* rows = dialog->findChild<QTableWidget*>("applyNamesRows");
                if (rows) for (int n = 0; n < rows->rowCount(); ++n)
                    if (rows->item(n, 0)->flags() & Qt::ItemIsEnabled) rows->item(n, 0)->setCheckState(Qt::Checked);
                auto* apply = dialog->findChild<QPushButton*>("applyNamesApply");
                if (apply && apply->isEnabled()) { applied = true; apply->click(); } else dialog->reject();
            });
            symbol.findChild<QAction*>("diffApplyNames")->trigger();
            QVERIFY(applied);
        }
        // The open object is missing under its old name, so the Symbol page still shows its last diff.
        if (change == "object-file")
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && project.background_idle() &&
                                         project.status()->text().contains("is missing from your objects folder"), 15000);
        else
            QTRY_VERIFY_WITH_TIMEOUT(ready() && symbol.background_idle(), 15000);
        auto* rows = project.rows();
        for (int n = 0; n < rows->model()->rowCount(); ++n) {
            const auto index = rows->model()->index(n, 0);
            const auto facts = index.data(Qt::UserRole).toJsonObject();
            if (!facts["base_symbol_index"].isDouble()) continue;
            // A definition that another object has now is not listed again for the missing object.
            QVERIFY2(!facts["missing"].toBool(), qPrintable(facts["name"].toString()));
            rows->setCurrentIndex(index);
            project.findChild<QAction*>("imageDiffOpenInDiff")->trigger();
            QTRY_VERIFY2_WITH_TIMEOUT(symbol.background_idle(), qPrintable(testing::compare::WorkerProbe::state(*mapper.comparison_workspace()->symbol_page()) + symbol.status()->text()), 15000);
            const auto score = facts["strict_percent"];
            const auto* list = testing::compare::WorkerProbe::scores(*mapper.comparison_workspace()->symbol_page());
            QVERIFY(list && list->by_name.contains(facts["name"].toString()));
            if (score.isDouble()) {
                QCOMPARE(symbol.findChild<QLabel*>("diffScore")->text(), rows->model()->index(n, 2).data().toString());
                QCOMPARE(list->by_name[facts["name"].toString()].strict.value(), score.toDouble());
            } else {
                QVERIFY(symbol.findChild<QLabel*>("diffScore")->text().isEmpty());
                QVERIFY(!list->by_name[facts["name"].toString()].strict);
            }
        }
        if (compiler) {
            // The project's run reads the changed object once. When the open object itself is rewritten, the Symbol
            // page also reads it once to compare the open function on its own, unless that run ends first.
            const auto most = change == "object-file" ? 1u : 2u;
            QCOMPARE(snapshot().size(), std::size_t{1});
            const auto reads = snapshot().at(changed.lexically_normal());
            QVERIFY2(reads >= 1u && reads <= most, qPrintable(QString::number(reads)));
        } else QCOMPARE(total(), 0u);
    }
    void workspace_instruction_name_review_data()
    {
        QTest::addColumn<QString>("action");
        for (const auto* action : {"apply", "automatic", "nonfirst", "rename", "collision", "unchecked", "retarget", "stale-mapping", "close-review", "close-after-apply",
                                  "owner-cleared", "promote-refresh", "build-invalidates-refresh", "criteria-after-capture",
                                  "changed-after-capture", "removed-after-capture", "worker-refusal", "worker-error", "worker-error-after-navigation"})
            QTest::newRow(action) << QString(action);
    }
    void workspace_instruction_name_review()
    {
        try {
        QFETCH(QString, action);
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture f(native_path(directory.path()), true);
        const auto folder = native_path(directory.path()) / "objects";
        std::filesystem::create_directory(folder);
        auto bytes = read_binary(f.image_path);
        const auto image = load_pe(f.image_path);
        const bool nonfirst = action == "nonfirst";
        const bool worker_error = action == "worker-error" || action == "worker-error-after-navigation";
        const bool automatic = action == "automatic" || nonfirst;
        const int reviewed_row = nonfirst ? 1 : 0, neighbour_row = 1 - reviewed_row;
        std::array<unsigned char, 11> body{0xa1,0,0x20,0x40,0,0xa1,4,0x20,0x40,0,0xc3};
        if (nonfirst) std::swap(body[1], body[6]);
        const auto offset = image.file_offset(Rva{0x1000}, body.size()).value();
        for (std::size_t n = 0; n < body.size(); ++n) bytes[offset + n] = std::byte(body[n]);
        bytes[image.file_offset(Rva{0x1020}, 1).value()] = std::byte{0xc3};
        f.project.image.sha256 = parse_pe(bytes).sha256();
        testing::PdbDiffFixture::write(f.image_path, bytes);
        f.project.contributions.front().size = body.size(); f.project.symbols.front().size = body.size();
        f.project.modules.push_back({"peer", "Peer", "peer.obj", "modules/peer.toml"});
        f.project.contributions.push_back({"peer-code", "peer", f.project.contributions.front().section_id, Rva{0x1020}, 1, SectionKind::Code, 1});
        f.project.symbols.push_back({"peer-symbol", "Peer", {}, "peer-code", Rva{0x1020}, SymbolBinding::External, SymbolKind::Function, 1});
        // An existing name also needs evidence from the other objects. The
        // refusal case changes one of those objects after review acceptance.
        const bool renaming = action == "rename" || action == "worker-refusal";
        if (!renaming) {
            std::erase_if(f.project.symbols, [](const auto& s) { return s.id == "external"; });
            f.project.references.front().target_id.clear();
        }
        f.project.symbols.push_back({"neighbour", "_Neighbour", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
        if (action == "collision")
            f.project.symbols.push_back({"collision", "_Reviewed", {}, {}, Rva{0x2008}, SymbolBinding::External, SymbolKind::Data});
        const auto reviewed_field = 1u + 5u * reviewed_row, neighbour_field = 1u + 5u * neighbour_row;
        f.project.references.front().source = Rva{0x1000 + reviewed_field};
        f.project.references.push_back({"second", "code", Rva{0x1000 + neighbour_field}, RelocationKind::Dir32, "neighbour", 0, Rva{0x2004}});
        f.project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n"}});
        f.root = native_path(directory.path()) / "row-review";
        save_project_new(f.project, f.root);
        auto code = parse_pe(bytes).read(Rva{0x1000}, body.size());
        for (const auto field : {1u, 6u}) std::fill_n(code.begin() + field, 4, std::byte{});
        const Section extra{"extra", ".text", Rva{0x1020}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}};
        auto unit = emit_coff(ExportPlan({{"code", ".text", Rva{}, 1, SectionKind::Code, InitializedData{code}}, extra},
            {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, body.size()},
             {"extra", "Unpaired", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"extra", 0}, 1},
             {"target", "_Reviewed", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}},
             {"neighbour", nonfirst ? "_Unselected" : "_Neighbour", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2004}}, {}}},
            {{"first", "code", reviewed_field, RelocationKind::Dir32, "target", 0}, {"second", "code", neighbour_field, RelocationKind::Dir32, "neighbour", 0}}));
        QString proposed = "_Reviewed";
        if (worker_error) {
            // The COFF reader accepts this spelling; the mapping rejects it as a multiline name.
            const auto spelling = std::as_bytes(std::span(std::string_view("_Reviewed")));
            const auto found = std::ranges::search(unit.bytes, spelling);
            QVERIFY(!found.empty());
            found.begin()[4] = std::byte{'\n'};
            proposed = "_Rev\newed";
        }
        std::vector<Section> peer_sections{extra};
        std::vector<Symbol> peer_symbols{{"peer", "Peer", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"extra", 0}, 1}};
        if (action == "owner-cleared") {
            peer_sections.push_back({"duplicate", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}});
            peer_symbols.push_back({"duplicate", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"duplicate", 0}, 1});
        }
        const auto peer = emit_coff(ExportPlan(std::move(peer_sections), std::move(peer_symbols), {}));
        testing::PdbDiffFixture::write(folder / "unit.obj", unit.bytes);
        testing::PdbDiffFixture::write(folder / "peer.obj", peer.bytes);
        testing::workspace::previously_written(folder / "unit.obj");
        testing::workspace::previously_written(folder / "peer.obj");

        auto context = std::make_shared<ProjectContext>(); auto& session = context->session();
        session.open(path_text(f.root), path_text(f.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        QPointer<DiffWorkspace> window = new DiffWorkspace(context, [](Rva) {});
        const auto close = qScopeGuard([&] { delete window.data(); });
        window->show(); activation(Qt::ApplicationActive);
        auto* project = window->project_page(); auto* symbol = window->symbol_page();
        const auto scores = context->project_scores();
        const auto idle = [&] { return window && !session.busy() && testing::compare::WorkerProbe::idle(*project) &&
                                       testing::compare::WorkerProbe::idle(*symbol) && output_reads().readers_idle(); };
        QTRY_VERIFY_WITH_TIMEOUT(window->frame() && idle(), 15000);
        const auto first = window->frame();
        QCOMPARE(first->document["inputs"].toArray().size(), 2);
        if (action != "owner-cleared") QCOMPARE(first->comparisons_computed, std::size_t{2});
        auto* auto_refresh = project->findChild<QCheckBox*>("imageDiffAutomatic"); QVERIFY(auto_refresh);
        // Exercise both the original default and a deliberate opt-out.
        QVERIFY(auto_refresh->isChecked());
        const auto restore_refresh = qScopeGuard([] { QSettings().remove("diff/refreshAfterMappingEdits"); });
        if (!automatic) auto_refresh->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(idle(), 15000);
        const auto before = window->frame();
        const auto generation = session.info().generation;
        const auto selections = testing::compare::WorkerProbe::selection_jobs(*scores);
        const auto detached = testing::compare::WorkerProbe::detached_recomparisons(*scores);
        const auto compared = testing::compare::WorkerProbe::selection_comparisons(*scores);
        unsigned jobs = 0;
        std::map<qsizetype, quint64> folder_work;
        QObject monitor;
        connect(project, &ProjectPage::comparisonActivityChanged, &monitor, [&](bool running) { if (running) ++jobs; });
        connect(project, &ProjectPage::inputCompared, &monitor, [&](quint64, qsizetype, qsizetype, qsizetype index, quint64 computed) {
            folder_work[index] += computed;
        });
        reset(); detail::set_output_read_observer(read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        auto* tree = window->findChild<QTreeView*>("workspaceTree"); QVERIFY(tree);
        auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
        auto* source = static_cast<ObjectTreeModel*>(filter->sourceModel());
        const auto unit_row = filter->mapFromSource(source->find("unit.obj", {}));
        QVERIFY(unit_row.isValid());
        const auto open_unit = [&] { emit tree->activated(unit_row); };
        open_unit();
        auto* object_rows = window->findChild<QTreeView*>("workspaceObjectRows"); QVERIFY(object_rows);
        const auto open = [&](const QString& name) {
            auto* model = object_rows->model();
            for (int group = 0; group < model->rowCount(); ++group) {
                const auto parent = model->index(group, 0);
                for (int row = 0; row < model->rowCount(parent); ++row) {
                    const auto index = model->index(row, 1, parent);
                    if (index.data().toString() != name) continue;
                    const auto destination = name == "Unpaired" ? index.siblingAtColumn(5) : index;
                    if (name == "Unpaired" && !destination.data().toString().contains("no pair")) return false;
                    object_rows->setCurrentIndex(destination);
                    emit object_rows->activated(destination);
                    return true;
                }
            }
            return false;
        };
        QVERIFY(open("Unpaired"));
        // An original symbol with no pair opens the pair list for it.
        auto* pairs = window->pair_list();
        QTRY_VERIFY_WITH_TIMEOUT(idle() && pairs->isVisible() && !pairs->scoring(), 15000);
        auto* status = window->findChild<QLabel*>("diffStatus"); QVERIFY(status);
        qInfo() << "No pair navigation: folder jobs" << jobs << "detached jobs" << testing::compare::WorkerProbe::detached_recomparisons(*scores) - detached
                << "object jobs" << testing::compare::WorkerProbe::selection_jobs(*scores) - selections
                << "new comparisons" << testing::compare::WorkerProbe::selection_comparisons(*scores) - compared << "compiler reads" << total();
        QCOMPARE(jobs, 0u); QCOMPARE(total(), 0u);
        QCOMPARE(testing::compare::WorkerProbe::detached_recomparisons(*scores), detached);
        QCOMPARE(testing::compare::WorkerProbe::selection_jobs(*scores), selections);
        QCOMPARE(testing::compare::WorkerProbe::selection_comparisons(*scores), compared);
        QCOMPARE(window->frame(), before);

        open_unit();
        QVERIFY(open("Entry"));
        auto* rows = symbol->findChild<QTableView*>("diffRows"); QVERIFY(rows);
        QTRY_VERIFY_WITH_TIMEOUT(idle() && rows->model()->rowCount() >= 3, 15000);
        const auto left = [&](int row) { return rows->model()->index(row, 0).data().toString(); };
        const auto reviewed = [&] { return left(reviewed_row); };
        const auto unchanged = [&] { return left(neighbour_row); };
        const auto before_operand = reviewed();
        QVERIFY2(!before_operand.isEmpty() && !before_operand.contains(proposed), qPrintable(before_operand));
        const auto neighbour = unchanged(); QVERIFY2(neighbour.contains("_Neighbour"), qPrintable(neighbour));
        const auto tail = left(2);
        using Probe = testing::compare::WorkerProbe;
        const auto workers_idle = [&] { return !session.busy() && Probe::idle(*project) && output_reads().readers_idle(); };
        if (action == "owner-cleared") {
            const auto shown = symbol->property("projectRowFacts").toJsonObject();
            QVERIFY(shown["symbol_id"] == "entry" && shown["strict_percent"].isDouble());
            SymbolPatch patch; patch.contribution_id = StableId{};
            session.edit_folds({SymbolOperation{"entry", EditMode::Update, patch}}, "Clear symbol owner");
            QTRY_VERIFY_WITH_TIMEOUT(workers_idle() && session.info().generation == generation + 1, 15000);
            QCOMPARE(window->frame(), before);
            QVERIFY(status->property("outOfDate").toBool());
            QVERIFY(!Probe::applied_generation(*symbol));
            QCOMPARE(symbol->property("projectRowFacts").toJsonObject(), shown);
            auto* next = symbol->findChild<QAction*>("diffNextUnmatchedSymbol"); QVERIFY(next);
            next->trigger();
            QVERIFY(window->statusBar()->currentMessage().contains("Refresh before stepping by score"));
            QCOMPARE(symbol->property("projectRowFacts").toJsonObject(), shown);
            QCOMPARE(jobs, 0u); QCOMPARE(total(), 0u);
            QCOMPARE(Probe::selection_jobs(*scores), selections);
            window->findChild<QPushButton*>("workspaceCompareEverything")->click();
            QTRY_VERIFY_WITH_TIMEOUT(workers_idle() && window->frame()->capture.generation == session.info().generation, 15000);
            QSet<QString> competitors;
            for (const auto& value : window->frame()->symbols) {
                const auto facts = value.toObject();
                if (facts["name"] != "Entry") continue;
                QCOMPARE(facts["state"].toString(), QString("several-objects"));
                QVERIFY(!facts["strict_percent"].isDouble());
                competitors.insert(facts["input"].toString());
            }
            QCOMPARE(competitors, (QSet<QString>{"unit.obj", "peer.obj"}));
            return;
        }
        if (action == "promote-refresh" || action == "build-invalidates-refresh") {
            auto* criterion = symbol->findChild<QCheckBox*>("diffCompareName"); QVERIFY(criterion);
            auto* refresh = symbol->findChild<QPushButton*>("diffRefresh"); QVERIFY(refresh);
            const auto entered = std::make_shared<std::atomic_bool>(false);
            const auto proceed = std::make_shared<QSemaphore>();
            auto release = qScopeGuard([proceed] { proceed->release(); });
            session.enqueue([entered, proceed] { *entered = true; proceed->acquire(); });
            QTRY_VERIFY_WITH_TIMEOUT(entered->load(), 15000);
            activation(Qt::ApplicationActive);
            QVERIFY(Probe::waiting_for_row_capture(*symbol, false));
            refresh->click();
            QVERIFY(Probe::waiting_for_row_capture(*symbol, true));
            criterion->setChecked(false);
            const bool build = action == "build-invalidates-refresh";
            QObject build_activity;
            const auto stop_build = qScopeGuard([&] { if (build) output_reads().set_build_active(&build_activity, false); });
            if (build) {
                output_reads().set_build_active(&build_activity, true);
                QVERIFY(!Probe::waiting_for_row_capture(*symbol, true));
            }
            proceed->release(); release.dismiss();
            if (build) {
                const auto drained = std::make_shared<std::atomic_bool>(false);
                session.enqueue([drained] { *drained = true; });
                QTRY_VERIFY_WITH_TIMEOUT(drained->load(), 15000);
                output_reads().set_build_active(&build_activity, false);
            }
            QTRY_VERIFY_WITH_TIMEOUT(idle() && window->frame() != before && !status->property("outOfDate").toBool(), 15000);
            QVERIFY(!criterion->isChecked());
            QCOMPARE(Probe::audit_effects(*symbol).value("symbol/request criteria/name"), QString("false"));
            return;
        }
        if (action == "criteria-after-capture" || action == "changed-after-capture" || action == "removed-after-capture") {
            auto started = std::make_shared<std::promise<void>>(); auto entered = started->get_future();
            std::promise<void> proceed;
            auto release = qScopeGuard([&] { proceed.set_value(); });
            Probe::delay_comparison(*symbol, proceed.get_future().share(), started);
            QTRY_VERIFY_WITH_TIMEOUT(entered.wait_for(std::chrono::seconds(0)) == std::future_status::ready, 15000);
            const auto frame = window->frame();
            QJsonObject entry;
            for (const auto& value : frame->symbols) {
                const auto facts = value.toObject();
                if (facts["name"] == "Entry" && facts["input"] == "unit.obj") entry = facts;
            }
            QVERIFY(!entry.isEmpty());
            window->open_row(scores->row(frame, entry));
            QVERIFY(Probe::waiting_for_row_render(*symbol));
            auto* criterion = symbol->findChild<QCheckBox*>("diffCompareName"); QVERIFY(criterion);
            if (action == "criteria-after-capture") criterion->setChecked(false);
            else {
                // Put the change between capture and publication without a separate watcher-triggered run.
                Probe::stop_input_watches(*symbol, *project);
                if (action == "changed-after-capture") touch(folder / "unit.obj");
                else QVERIFY(std::filesystem::remove(folder / "unit.obj"));
            }
            proceed.set_value(); release.dismiss();
            if (action == "criteria-after-capture") {
                QTRY_VERIFY_WITH_TIMEOUT(idle() && !criterion->isChecked(), 15000);
                QVERIFY(Probe::applied_generation(*symbol));
            } else {
                QTRY_VERIFY_WITH_TIMEOUT(workers_idle() && status->text().startsWith("This object changed."), 15000);
                QVERIFY(status->property("outOfDate").toBool());
                QVERIFY(!Probe::applied_generation(*symbol));
                QVERIFY(!symbol->findChild<QAction*>("diffApplyNames")->isEnabled());
            }
            QCOMPARE(jobs, 0u); QCOMPARE(total(), 0u);
            return;
        }
        const auto prior_selection_jobs = Probe::selection_jobs(*scores);
        const auto prior_comparisons = testing::compare::WorkerProbe::selection_comparisons(*scores);
        QSignalSpy errors(&session, &Session::errorOccurred);
        const auto at = rows->visualRect(rows->model()->index(reviewed_row, 0)).center();
        QVERIFY(rows->viewport()->rect().contains(at));
        QString review_problem;
        bool menu_seen = false, review_seen = false, accepted = false;
        const auto held = std::make_shared<QSemaphore>();
        const auto unblock_apply = std::make_shared<QSemaphore>();
        auto release_apply = qScopeGuard([unblock_apply] { unblock_apply->release(); });
        if (action == "worker-refusal" || worker_error) {
            session.enqueue([held, unblock_apply] { held->release(); unblock_apply->acquire(); });
            QTRY_VERIFY_WITH_TIMEOUT(held->available() != 0, 15000);
            Probe::stop_input_watches(*symbol, *project);
        }
        QTimer watchdog; watchdog.setSingleShot(true);
        connect(&watchdog, &QTimer::timeout, &monitor, [&] {
            if (auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget())) dialog->reject();
            if (auto* menu = QApplication::activePopupWidget()) menu->close();
        });
        watchdog.start(3000);
        QTimer::singleShot(0, &monitor, [&] {
            auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
            if (!menu) return;
            auto* entry = symbol->findChild<QAction*>("diffApplyNamesRow");
            menu_seen = entry && menu->actions().contains(entry) && entry->isEnabled() && entry->text().startsWith("Apply name in the mapping");
            if (!menu_seen) { menu->close(); return; }
            QTimer::singleShot(0, &monitor, [&] {
                auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
                if (!dialog) return;
                auto* table = dialog->findChild<QTableWidget*>("applyNamesRows");
                auto* apply = dialog->findChild<QPushButton*>("applyNamesApply");
                review_seen = table && apply && table->rowCount() == 1 && table->item(0, 1)->text() == "0x00402000" &&
                    table->item(0, 2)->text() == (renaming ? "_External" : "(no name)") && table->item(0, 3)->text() == proposed;
                if (!review_seen) { dialog->reject(); return; }
                watchdog.stop();
                if (action == "collision" || action == "unchecked") {
                    if (action == "unchecked") table->item(0, 0)->setCheckState(Qt::Unchecked);
                    review_problem = table->item(0, 5)->text(); accepted = apply->isEnabled(); dialog->reject(); return;
                }
                if (action == "close-review") { window->close(); return; }
                if (renaming && (table->item(0, 0)->flags() & Qt::ItemIsEnabled))
                    table->item(0, 0)->setCheckState(Qt::Checked);
                if (action == "retarget") rows->setCurrentIndex(rows->model()->index(1, 0));
                if (action == "stale-mapping") {
                    SymbolPatch patch; patch.display_name = "Reviewed peer";
                    session.edit_folds({SymbolOperation{"peer-symbol", EditMode::Update, patch}}, "Edit peer");
                    QVERIFY(QTest::qWaitFor([&] { return !session.busy() && session.info().generation != generation; }, 15000));
                }
                if (apply->isEnabled()) { accepted = true; apply->click(); } else dialog->reject();
            });
            QTest::mouseClick(menu, Qt::LeftButton, Qt::NoModifier, menu->actionGeometry(entry).center());
        });
        QContextMenuEvent context_menu(QContextMenuEvent::Mouse, at, rows->viewport()->mapToGlobal(at));
        QApplication::sendEvent(rows->viewport(), &context_menu);
        QVERIFY2(menu_seen, "The instruction-row context menu did not offer Apply name in the mapping");
        QVERIFY(review_seen);
        if (worker_error) {
            QVERIFY(accepted && session.busy());
            const bool moved = action == "worker-error-after-navigation";
            if (moved) {
                open_unit();
                QVERIFY(open("Unpaired"));
            }
            unblock_apply->release(); release_apply.dismiss();
            // The original symbol with no pair opens the pair list; the Symbol page behind it is compared when shown.
            const auto settled = [&] {
                return moved ? window && !session.busy() && testing::compare::WorkerProbe::idle(*project) &&
                                   output_reads().readers_idle() && window->pair_list()->isVisible()
                             : idle();
            };
            QTRY_VERIFY_WITH_TIMEOUT(settled() && errors.count() == 1, 15000);
            QVERIFY(errors.at(0).at(0).toString().contains("invalid empty or multiline name"));
            const auto* warning = symbol->findChild<QLabel*>("diffNamesWarning"); QVERIFY(warning);
            if (moved) {
                QVERIFY(!warning->text().contains("invalid empty or multiline name"));
            } else {
                QVERIFY2(warning->isVisible(), qPrintable(warning->text()));
                QVERIFY(warning->text().startsWith("Names were not applied:"));
                QVERIFY(warning->text().contains("invalid empty or multiline name"));
                QCOMPARE(reviewed(), before_operand);
                QCOMPARE(unchanged(), neighbour);
            }
            QVERIFY(!status->text().contains("Applied"));
            QCOMPARE(session.info().generation, generation);
            QVERIFY(!session.info().dirty && !session.info().can_undo);
            QCOMPARE(total(), 0u);
            return;
        }
        if (action == "worker-refusal") {
            QVERIFY(accepted && session.busy());
            touch(folder / "peer.obj");
            unblock_apply->release(); release_apply.dismiss();
            const auto refused = [&] {
                const auto* warning = symbol->findChild<QLabel*>("diffNamesWarning");
                return warning && warning->isVisible() && warning->text().contains("Names left alone:") &&
                    warning->text().contains("peer.obj") && warning->text().contains("changed or moved");
            };
            QTRY_VERIFY2_WITH_TIMEOUT(idle(), qPrintable(Probe::state(*symbol) + " · " + status->text()), 15000);
            QCOMPARE(session.info().generation, generation);
            QVERIFY(!session.info().dirty && !session.info().can_undo);
            QVERIFY(reviewed().contains("_External") && !reviewed().contains("_Reviewed"));
            QCOMPARE(unchanged(), neighbour); QCOMPARE(left(2), tail);
            QCOMPARE(errors.count(), 0); QCOMPARE(total(), 0u);
            QVERIFY(refused());
            const auto request = Probe::audit_effects(*symbol).value("symbol/comparison request").toULongLong();
            symbol->findChild<QCheckBox*>("diffCompareName")->setChecked(false);
            QTRY_VERIFY_WITH_TIMEOUT(idle() && Probe::audit_effects(*symbol).value("symbol/comparison request").toULongLong() > request, 15000);
            QVERIFY(refused());
            return;
        }
        if (action == "close-review" || action == "close-after-apply") {
            if (action == "close-after-apply") { QVERIFY(accepted); QVERIFY(session.busy()); window->close(); }
            QTRY_VERIFY_WITH_TIMEOUT(!window && !session.busy() && output_reads().readers_idle(), 15000);
            QCOMPARE(session.info().dirty, action == "close-after-apply");
            QCOMPARE(errors.count(), 0); QCOMPARE(total(), 0u);
            return;
        }
        if (action == "collision" || action == "unchecked" || action == "retarget" || action == "stale-mapping") {
            if (action == "collision" || action == "unchecked") QVERIFY(!accepted);
            if (action == "collision") QVERIFY(review_problem.contains("at another address"));
            QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && testing::compare::WorkerProbe::idle(*project) && output_reads().readers_idle(), 15000);
            QCOMPARE(session.info().generation, generation + (action == "stale-mapping" ? 1 : 0));
            QCOMPARE(session.info().undo_label, action == "stale-mapping" ? QString("Edit peer") : QString{});
            if (action == "retarget" || action == "stale-mapping") {
                auto* warning = symbol->findChild<QLabel*>("diffNamesWarning");
                QVERIFY(warning && warning->isVisible() && warning->text().contains("Open the name review again"));
            }
            QCOMPARE(total(), 0u);
            return;
        }
        QVERIFY(accepted);
        if (automatic) {
            QTRY_VERIFY2_WITH_TIMEOUT(idle() && reviewed().contains("_Reviewed"), qPrintable(status->text()), 15000);
        } else {
            QTRY_VERIFY2_WITH_TIMEOUT(workers_idle() && status->text().contains("Applied _Reviewed in the mapping."), qPrintable(status->text()), 15000);
            QVERIFY(status->property("outOfDate").toBool());
            QVERIFY(!reviewed().contains("_Reviewed") && !Probe::applied_generation(*symbol));
            QVERIFY(!symbol->findChild<QAction*>("diffApplyNames")->isEnabled());
        }
        QCOMPARE(unchanged(), neighbour); QCOMPARE(left(2), tail);
        QCOMPARE(session.info().generation, generation + 1);
        QCOMPARE(session.info().undo_label, QString("Apply names in the mapping"));
        QCOMPARE(errors.count(), 0);
        quint64 active_folder_comparisons = 0, peer_comparisons = 0;
        const auto published = window->frame();
        const auto inputs = published->document["inputs"].toArray();
        for (const auto& [index, computed] : folder_work) {
            QVERIFY(index >= 0 && index < inputs.size());
            const auto path = inputs[index].toObject()["path"].toString();
            (path == "unit.obj" ? active_folder_comparisons : peer_comparisons) += computed;
        }
        qInfo() << "Name edit: folder jobs" << jobs << "detached jobs" << testing::compare::WorkerProbe::detached_recomparisons(*scores) - detached
                << "object jobs" << testing::compare::WorkerProbe::selection_jobs(*scores) - prior_selection_jobs
                << "object comparisons" << testing::compare::WorkerProbe::selection_comparisons(*scores) - prior_comparisons
                << "active comparisons in folder" << active_folder_comparisons << "peer comparisons" << peer_comparisons
                << "compiler reads" << total();
        QCOMPARE(total(), 0u); QCOMPARE(peer_comparisons, quint64{0});
        if (automatic) {
            QCOMPARE(jobs, 1u);
            QCOMPARE(published->capture.generation, session.info().generation);
            QCOMPARE(published->comparisons_computed, active_folder_comparisons + peer_comparisons);
        } else {
            QCOMPARE(jobs, 0u);
            QCOMPARE(Probe::detached_recomparisons(*scores), detached);
            QCOMPARE(window->frame(), before);
            auto* stale = window->findChild<QToolButton*>("workspaceGlobalScoresOutOfDate");
            QTRY_VERIFY(stale && stale->isVisible());
            const auto draft = std::make_shared<std::optional<ImageContextCapture>>();
            session.read_image_context([draft](ImageContextCapture capture) { *draft = std::move(capture); });
            QTRY_VERIFY_WITH_TIMEOUT(draft->has_value(), 15000);
            const auto symbols = (*draft)->revision.symbols();
            const auto applied = std::ranges::find(symbols, "_Reviewed", &ProjectSymbol::name);
            QVERIFY(applied != symbols.end()); QCOMPARE(applied->rva, std::optional(Rva{0x2000}));
            const auto refs = (*draft)->revision.references();
            const auto field = std::ranges::find(refs, "field", &ProjectReference::id);
            QVERIFY(field != refs.end()); QCOMPARE(field->target_id, applied->id);
            QCOMPARE(total(), 0u);
            stale->click();
            QTRY_VERIFY_WITH_TIMEOUT(workers_idle() && window->frame()->capture.generation == session.info().generation, 15000);
            QCOMPARE(window->frame()->document["inputs"].toArray().size(), 2);
            window->set_size(DiffWorkspace::Symbol);
            QTRY_VERIFY_WITH_TIMEOUT(idle() && reviewed().contains("_Reviewed"), 15000);
        }
        QCOMPARE(Probe::selection_jobs(*scores), prior_selection_jobs);
        QCOMPARE(Probe::selection_comparisons(*scores), prior_comparisons);
        auto* refresh = symbol->findChild<QPushButton*>("diffRefresh"); QVERIFY(refresh);
        reset(); session.undo();
        QTRY_VERIFY_WITH_TIMEOUT(workers_idle() && !session.info().can_undo && !session.info().dirty, 15000);
        QCOMPARE(total(), 0u);
        if (!automatic) refresh->click();
        QTRY_VERIFY_WITH_TIMEOUT(idle() && !reviewed().contains("_Reviewed"), 15000);
        QCOMPARE(unchanged(), neighbour); QCOMPARE(left(2), tail);
        reset(); session.redo();
        QTRY_VERIFY_WITH_TIMEOUT(workers_idle() && session.info().dirty, 15000);
        QCOMPARE(total(), 0u);
        if (!automatic) refresh->click();
        QTRY_VERIFY_WITH_TIMEOUT(idle() && reviewed().contains("_Reviewed"), 15000);
        auto* save = window->findChild<QAction*>("workspaceSave"); QVERIFY(save && save->isEnabled()); save->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !session.info().dirty, 15000);
        std::optional<ProjectSnapshot> snapshot;
        QTRY_VERIFY_WITH_TIMEOUT(([&] {
            try { snapshot = load_project_snapshot(f.root); } catch (const ProjectBusyError&) {}
            return snapshot.has_value();
        })(), 15000);
        const auto& saved = snapshot->project();
        const auto stored = std::ranges::find(saved.symbols, "_Reviewed", &ProjectSymbol::name);
        QVERIFY(stored != saved.symbols.end()); QCOMPARE(stored->rva, std::optional(Rva{0x2000}));
        if (action == "rename") QCOMPARE(stored->id, std::string("external"));
        const auto first_field = std::ranges::find(saved.references, "field", &ProjectReference::id);
        const auto second_field = std::ranges::find(saved.references, "second", &ProjectReference::id);
        QVERIFY(first_field != saved.references.end() && second_field != saved.references.end());
        QCOMPARE(first_field->target_id, stored->id);
        QCOMPARE(second_field->target_id, std::string("neighbour"));
        QCOMPARE(second_field->observed_target, std::optional(Rva{0x2004}));
        const auto saved_neighbour = std::ranges::find(saved.symbols, "neighbour", &ProjectSymbol::id);
        QVERIFY(saved_neighbour != saved.symbols.end()); QCOMPARE(saved_neighbour->name, std::string("_Neighbour"));
        if (nonfirst) {
            const auto sources = std::ranges::find(saved.extra_tables, "sources.csv", &CsvDocument::path);
            QVERIFY(sources != saved.extra_tables.end());
            QCOMPARE(sources->rows.size(), std::size_t{1});
            QCOMPARE(sources->rows.front().at(3), std::string("1"));
            QCOMPARE(stored->provenance, sources->rows.front().at(0) + ":1");
        }
        if (action == "apply" || nonfirst) {
            window->close(); QTRY_VERIFY(!window);
            auto reopened = std::make_shared<ProjectContext>();
            reopened->session().open(path_text(f.root), path_text(f.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(reopened->session().info().loaded && !reopened->session().busy(), 15000);
            window = new DiffWorkspace(reopened, [](Rva) {});
            window->show(); activation(Qt::ApplicationActive);
            QTRY_VERIFY_WITH_TIMEOUT(window->frame() && testing::compare::WorkerProbe::idle(*window->project_page()), 15000);
            const auto reopened_frame = window->frame();
            QJsonObject entry;
            for (const auto& value : reopened_frame->symbols) if (value.toObject()["name"] == "Entry") entry = value.toObject();
            QVERIFY(!entry.isEmpty()); window->open_row(reopened->project_scores()->row(reopened_frame, entry));
            const auto* reopened_rows = window->symbol_page()->findChild<QTableView*>("diffRows"); QVERIFY(reopened_rows);
            QTRY_VERIFY_WITH_TIMEOUT(reopened_rows->model()->index(reviewed_row, 0).data().toString().contains("_Reviewed"), 15000);
            QCOMPARE(reopened_rows->model()->index(neighbour_row, 0).data().toString(), neighbour);
            QCOMPARE(reopened_rows->model()->index(2, 0).data().toString(), tail);
            QVERIFY(!reopened->session().info().dirty && !reopened->session().info().can_undo);
        }
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }
    void kept_image_results_open_without_compiler_output_reads_data()
    {
        QTest::addColumn<bool>("archive");
        QTest::newRow("object") << false;
        QTest::newRow("archive-member") << true;
    }
    void kept_image_results_open_without_compiler_output_reads()
    {
        QFETCH(bool, archive);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        if (archive) {
            std::vector<std::byte> bytes;
            for (const char c : std::string_view("!<arch>\n")) bytes.push_back(std::byte(c));
            testing::archive_append(bytes, "unit.obj/", read_binary(fixture.object_path));
            fixture.object_path = fixture.object_path.parent_path() / "objects.lib";
            std::ofstream output(fixture.object_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            output.close();
            fixture.project.schema_version=3;
            fixture.project.required_features["library-modules"]=1;
            fixture.project.extra_tables={
                {"sources.csv",{"id","label","sha256","records"},
                 {{"source","Synthetic library",fixture.project.image.sha256,"1"}}},
                {"evidence/idrange-00000000-100000000.csv",
                 {"id","kind","entity","source","record","detail"},
                 {{"library","library-module-v1","unit","source","1",
                   R"({"version":1,"archive":"objects.lib","member":"name:unit.obj"})"}}}};
            fixture.root=native_path(directory.path())/"archive-project";
            save_project_new(fixture.project,fixture.root);
        }
        const auto compare = [&](std::shared_ptr<ProjectContext> context) {
            auto window = testing::compare::new_project(context, [](Rva) {});
            window.show();
            activation(Qt::ApplicationActive);
            window.open_input(path_text(fixture.object_path), "unit", archive ? QString("name:unit.obj") : QString{});
            return window;
        };
        {
            auto context = std::make_shared<ProjectContext>();
            auto& session = context->session();
            session.open(path_text(fixture.root), path_text(fixture.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
            auto window = compare(context);
            QTRY_VERIFY_WITH_TIMEOUT(window.status()->text().startsWith("Ready:") && window.background_idle(), 15000);
            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::store_idle(window.project_page()), 15000);
            window.destroy();
        }
        auto context = std::make_shared<ProjectContext>();
        auto& session = context->session();
        session.open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        reset();
        detail::set_output_read_observer(read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        auto window = compare(context);
        const auto close = qScopeGuard([&] { window.destroy(); });
        QTRY_VERIFY_WITH_TIMEOUT(window.status()->text().startsWith("Ready:") && window.background_idle(), 15000);
        QCOMPARE(window.rows()->model()->rowCount(), 1);
        QCOMPARE(total(), 0u);
        window.rows()->setCurrentIndex(window.rows()->model()->index(0, 0));
        window.findChild<QAction*>("imageDiffOpenInDiff")->trigger();
        auto* opened = qobject_cast<DiffWorkspace*>(window.widget());
        QVERIFY(opened);
        QCOMPARE(opened->size(), DiffWorkspace::Symbol);
        QTRY_COMPARE_WITH_TIMEOUT(opened->findChild<QLabel*>("diffScore")->text(), window.rows()->model()->index(0, 2).data().toString(), 15000);
        QCOMPARE(total(), 0u);
        SymbolEdit edit; edit.symbol_id = "entry"; edit.name = "Renamed";
        edit.contribution_id = "code"; edit.rva = Rva{0x1000}; edit.binding = SymbolBinding::External;
        edit.kind = SymbolKind::Function; edit.size = 6;
        session.update_symbol(edit);
        // The Project page fills its table when it is in front, so the frame is read here.
        const auto renamed = [&] {
            const auto frame = window.project_page().published_frame();
            if (frame)
                for (const auto& value : frame->symbols) {
                    const auto facts = value.toObject();
                    if (facts["name"] == "Entry" && facts["state"] == "unpaired") return true;
                }
            return false;
        };
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && window.background_idle() && renamed(), 15000);
        QCOMPARE(total(), 0u);
    }
    void changed_output_matches_full_collection_data()
    {
        QTest::addColumn<bool>("focus");
        QTest::newRow("focus-return") << true;
        QTest::newRow("manual-refresh") << false;
    }
    void changed_output_matches_full_collection()
    {
        QFETCH(bool, focus);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()), true);
        own_data(fixture);
        // A name with no module owner competes across objects. Removing its
        // second definition must also change the unchanged object's row.
        fixture.project.symbols.front().contribution_id.clear();
        fixture.root = fixture.root.parent_path() / "unowned-function-project";
        save_project_new(fixture.project, fixture.root);
        write_object(fixture, fixture.object_path);
        const auto folder = fixture.object_path.parent_path();
        const auto changed = folder / "peer-b.obj";
        write_object(fixture, changed, "Entry", "_PeerB");
        write_object(fixture, folder / "peer-c.obj", "PeerC", "_PeerC");
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        testing::compare::Access window(testing::compare::Kind::Project, mapper.project_context(), [](Rva) {});
        window.show();
        activation(Qt::ApplicationActive);
        window.open_root(path_text(folder));
        const auto ready = [&] {
            return window.background_idle() && window.status()->text().startsWith("Ready:");
        };
        QTRY_VERIFY_WITH_TIMEOUT(ready(), 15000);
        const auto state_of_unchanged = [&] {
            auto* rows = window.project_rows();
            for (int n = 0; n < rows->model()->rowCount(); ++n) {
                const auto row = rows->model()->index(n, 0).data(Qt::UserRole).toJsonObject();
                if (row["input"] == "rebuilt.obj" && row["name"] == "Entry")
                    return row["state"].toString();
            }
            return QString{};
        };
        QCOMPARE(state_of_unchanged(), QString("several-objects"));
        if (focus)
            activation(Qt::ApplicationInactive);
        write_object(fixture, changed, "OtherEntry", "_PeerB");
        touch(changed);
        reset();
        detail::set_output_read_observer(read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        if (focus)
            activation(Qt::ApplicationActive);
        else
            window.findChild<QPushButton*>("imageDiffRun")->click();
        QTRY_VERIFY_WITH_TIMEOUT(ready(), 15000);
        const auto captured = snapshot();
        QCOMPARE(captured.size(), std::size_t{1});
        QCOMPARE(captured.at(changed.lexically_normal()), 1u);
        QCOMPARE(state_of_unchanged(), QString("matched"));
        // Compare the complete displayed rows, their native facts, and coverage
        // against a new window that has no retained inputs or comparison cache.
        const auto rows_of = [](QTableView* table) {
            QJsonArray rows;
            for (int row = 0; row < table->model()->rowCount(); ++row) {
                QJsonArray columns;
                for (int column = 0; column < table->model()->columnCount(); ++column)
                    columns.append(table->model()->index(row, column).data().toString());
                rows.append(QJsonObject{{"facts", table->model()->index(row, 0).data(Qt::UserRole).toJsonObject()},
                                        {"columns", columns}});
            }
            return rows;
        };
        const auto partial_rows = rows_of(window.project_rows());
        const auto partial_ranges = rows_of(window.findChild<QTableView*>("imageDiffRanges"));
        reset();
        auto cold = std::make_shared<ProjectContext>();
        cold->session().open(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(cold->session().info().loaded && !cold->session().busy(), 15000);
        testing::compare::WorkerProbe::cold_image(*cold);
        testing::compare::Access full(testing::compare::Kind::Project, cold, [](Rva) {});
        full.show();
        full.open_root(path_text(folder));
        QTRY_VERIFY_WITH_TIMEOUT(full.background_idle() && full.status()->text().startsWith("Ready:"), 15000);
        QCOMPARE(snapshot().size(), std::size_t{3});
        QCOMPARE(total(), 3u);
        QCOMPARE(partial_rows, rows_of(full.project_rows()));
        QCOMPARE(partial_ranges, rows_of(full.findChild<QTableView*>("imageDiffRanges")));
    }
    void current_user_events_stay_below_their_read_ceiling()
    {
        try {
        std::map<QString,unsigned> counts;
        std::map<QString,std::map<std::filesystem::path,unsigned>> per_path;
        const auto quiet=[&](Session& session) {
            QElapsedTimer stable;stable.start();auto previous=total();
            const bool finished=QTest::qWaitFor([&]{const auto current=total();
                bool workers=true;
                for(auto* w:QApplication::allWidgets()) {
                    if(auto* page=qobject_cast<SymbolPage*>(w))workers &= testing::compare::WorkerProbe::idle(*page);
                    if(auto* page=qobject_cast<ProjectPage*>(w))workers &= testing::compare::WorkerProbe::idle(*page) &&
                        testing::compare::WorkerProbe::store_idle(*page);
                    if(auto* page=qobject_cast<LinkedExePage*>(w))workers &= testing::compare::WorkerProbe::idle(*page);
                }
                if(session.busy()||!workers||!output_reads().readers_idle()||current!=previous){previous=current;stable.restart();return false;}
                return stable.elapsed()>=350;
            },15000);
            if(!finished){qWarning()<<"Idle timeout: session"<<session.busy()<<"global readers"<<output_reads().readers_idle();for(auto* w:QApplication::allWidgets())if(auto* diff=qobject_cast<SymbolPage*>(w))qWarning().noquote()<<testing::compare::WorkerProbe::state(*diff);}
            return finished;
        };
        const auto measure=[&](Session& session,const QString& name,const std::function<void()>& operation) {
            qInfo().noquote()<<"Read event"<<name;
            if(!quiet(session))QFAIL("Previous compiler-output reader did not finish");
            reset();operation();if(!quiet(session))QFAIL("Compiler-output reader did not finish");counts.emplace(name,most_reads_of_one_path());per_path[name]=snapshot();for(const auto& [path,count]:per_path.at(name))qInfo().noquote()<<name<<path_text(path)<<count;
        };
        detail::set_output_read_observer(read);
        const auto observer=qScopeGuard([]{detail::set_output_read_observer(nullptr);});
        {
            QTemporaryDir directory;testing::DiffFixture fixture(native_path(directory.path()),true);own_data(fixture);write_object(fixture,fixture.object_path);
            for(const auto* file:{"peer-b.obj","peer-c.obj"})write_object(fixture,fixture.object_path.parent_path()/file,"PeerFunction","_PeerData");
            MainWindow mapper;mapper.show();mapper.open_project(path_text(fixture.root),path_text(fixture.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
            auto& session=mapper.session();
            measure(session,"diff.open",[&]{mapper.findChild<QAction*>("showDiffAction")->trigger();activation(Qt::ApplicationActive);
                auto* window=mapper.comparison_workspace()->symbol_page();window->follow_symbol("entry","unit");window->open_base(path_text(fixture.object_path));});
            auto* window=mapper.comparison_workspace()->symbol_page();auto* rows=window->findChild<QTableView*>("diffRows");
            QTRY_VERIFY_WITH_TIMEOUT(static_cast<DiffModel*>(rows->model())->result,15000);
            measure(session,"diff.refresh",[&]{window->findChild<QAction*>("diffRefreshAction")->trigger();});
            measure(session,"diff.select",[&]{auto* symbols=window->findChild<QListWidget*>("diffSymbols");
                const auto matches=symbols->findItems("External",Qt::MatchContains);QVERIFY(!matches.empty());symbols->setCurrentItem(matches.front());});
            QTRY_COMPARE_WITH_TIMEOUT(window->findChild<QLabel*>("diffTargetName")->text(),QString("_External"),15000);
            measure(session,"diff.follow",[&]{window->follow_symbol("entry","unit");});QTRY_COMPARE_WITH_TIMEOUT(window->findChild<QLabel*>("diffTargetName")->text(),QString("Entry"),15000);
            measure(session,"diff.edit",[&]{SymbolEdit edit;edit.symbol_id="external";edit.name="_ChangedInMapping";edit.rva=Rva{0x2000};edit.kind=SymbolKind::Data;edit.binding=SymbolBinding::External;session.update_symbol(edit);});
            QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QAction*>("diffApplyNames")->isEnabled(),15000);
            bool applied=false;
            measure(session,"diff.apply-names-dialog",[&]{QTimer::singleShot(0,[&]{auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;auto* choices=dialog->findChild<QTableWidget*>("applyNamesRows");if(choices)for(int n=0;n<choices->rowCount();++n)if(choices->item(n,0)->flags()&Qt::ItemIsEnabled)choices->item(n,0)->setCheckState(Qt::Checked);auto* apply=dialog->findChild<QPushButton*>("applyNamesApply");if(apply&&apply->isEnabled()){applied=true;apply->click();}else dialog->reject();});window->findChild<QAction*>("diffApplyNames")->trigger();});QVERIFY(applied);
            session.undo();QVERIFY(quiet(session));rows->setCurrentIndex(rows->model()->index(0,0));
            QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QPushButton*>("diffApplyNameFix")->isVisible(),15000);applied=false;
            measure(session,"diff.apply-name-fix",[&]{QTimer::singleShot(0,[&]{auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;auto* choices=dialog->findChild<QTableWidget*>("applyNamesRows");if(choices)for(int n=0;n<choices->rowCount();++n)if(choices->item(n,0)->flags()&Qt::ItemIsEnabled)choices->item(n,0)->setCheckState(Qt::Checked);auto* apply=dialog->findChild<QPushButton*>("applyNamesApply");if(apply&&apply->isEnabled()){applied=true;apply->click();}else dialog->reject();});window->findChild<QPushButton*>("diffApplyNameFix")->click();});QVERIFY(applied);
            bool renamed=false;
            measure(session,"diff.rename",[&]{QTimer::singleShot(0,[&]{auto* dialog=qobject_cast<QInputDialog*>(QApplication::activeModalWidget());if(dialog){renamed=true;dialog->setTextValue("RenamedEntry");dialog->accept();}});window->findChild<QAction*>("diffRenameSymbol")->trigger();});QVERIFY(renamed);
            session.undo();QVERIFY(quiet(session));
            bool module=false;
            measure(session,"mapper.create-module",[&]{QTimer::singleShot(0,[&]{auto* dialog=mapper.findChild<QDialog*>("newModuleDialog");if(!dialog)return;dialog->findChild<QLineEdit*>("moduleName")->setText("SyntheticExtra");dialog->findChild<QLineEdit*>("moduleObjectPath")->setText("extra.obj");auto* buttons=dialog->findChild<QDialogButtonBox*>();module=true;buttons->button(QDialogButtonBox::Ok)->click();});mapper.findChild<QPushButton*>("createModuleButton")->click();});QVERIFY(module);
            measure(session,"diff.focus-out",[&]{activation(Qt::ApplicationInactive);});
            measure(session,"diff.focus-in",[&]{activation(Qt::ApplicationActive);});
            activation(Qt::ApplicationInactive);QVERIFY(quiet(session));touch(fixture.object_path);
            measure(session,"diff.focus-in-after-stamp-change",[&]{activation(Qt::ApplicationActive);});
            QCOMPARE(per_path.at("diff.focus-in-after-stamp-change").at(fixture.object_path.lexically_normal()),1u);QCOMPARE(per_path.at("diff.focus-in-after-stamp-change").size(),std::size_t{1});
            QObject producer;
            output_reads().set_build_active(&producer,true);QVERIFY(quiet(session));
            measure(session,"diff.build-finished",[&]{output_reads().set_build_active(&producer,false);auto* panel=mapper.comparison_workspace()->findChild<BuildPanel*>();QVERIFY(panel);QVERIFY(QMetaObject::invokeMethod(panel,"finished",Qt::DirectConnection,Q_ARG(bool,true)));});
            auto renamed_object=fixture.object_path.parent_path()/"renamed.obj";
            measure(session,"diff.compare-after-object-rename",[&]{std::filesystem::rename(fixture.object_path,renamed_object);window->open_base(path_text(renamed_object));});
            measure(session,"diff.compare-after-function-rename",[&]{write_object(fixture,renamed_object,"ChangedFunction");window->findChild<QAction*>("diffRefreshAction")->trigger();});
            measure(session,"diff.compare-after-data-rename",[&]{write_object(fixture,renamed_object,"Entry","_ChangedData");window->findChild<QAction*>("diffRefreshAction")->trigger();});
        }
        {
            QTemporaryDir directory;testing::DiffFixture fixture(native_path(directory.path()),true);own_data(fixture);write_object(fixture,fixture.object_path);
            const auto folder=fixture.object_path.parent_path();
            for(const auto* file:{"peer-b.obj","peer-c.obj"})write_object(fixture,folder/file,"PeerFunction","_PeerData");
            MainWindow mapper;mapper.show();QSignalSpy errors(&mapper.session(),&Session::errorOccurred);
            mapper.open_project(path_text(fixture.root),path_text(fixture.image_path));
            QVERIFY2(QTest::qWaitFor([&]{return mapper.session().info().loaded || !errors.isEmpty();},15000) &&
                         mapper.session().info().loaded,
                     errors.isEmpty() ? "The project did not open" : qPrintable(errors.first().first().toString()));
            auto& session=mapper.session();
            {
                MainWindow cold;
                cold.open_project(path_text(fixture.root),path_text(fixture.image_path));
                QTRY_VERIFY_WITH_TIMEOUT(cold.session().info().loaded&&!cold.session().busy(),15000);
                measure(cold.session(),"image.open-cold",[&]{cold.findChild<QAction*>("showImageDiffAction")->trigger();activation(Qt::ApplicationActive);cold.comparison_workspace()->project_page()->open_root(path_text(folder));});
            }
            measure(session,"image.open",[&]{mapper.findChild<QAction*>("showImageDiffAction")->trigger();activation(Qt::ApplicationActive);mapper.comparison_workspace()->project_page()->open_root(path_text(folder));});
            auto* window=mapper.comparison_workspace()->project_page();auto* rows=window->findChild<QTableView*>("imageDiffSymbols");
            QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount()>0,15000);
            measure(session,"image.refresh",[&]{window->findChild<QPushButton*>("imageDiffRun")->click();});
            const auto entry_row=[&](const QString& id){for(int n=0;n<rows->model()->rowCount();++n)if(rows->model()->index(n,0).data(Qt::UserRole).toJsonObject()["symbol_id"]==id)return n;return -1;};
            const auto original_selection=rows->currentIndex();const int data_row=entry_row("external");QVERIFY(data_row>=0);
            measure(session,"image.select",[&]{rows->setCurrentIndex(rows->model()->index(data_row,0));});QVERIFY(rows->currentIndex()!=original_selection);
            auto* follow=window->findChild<QAction*>("imageDiffShowOriginal");QVERIFY(follow->isEnabled());
            measure(session,"image.follow",[&]{follow->trigger();});
            QTRY_VERIFY_WITH_TIMEOUT(mapper.findChild<QTableView*>("listingView")->currentIndex().isValid(),15000);
            QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value,std::uint32_t{0x2000},15000);
            measure(session,"image.edit",[&]{SymbolEdit edit;edit.symbol_id="external";edit.name="_Changed";edit.rva=Rva{0x2000};edit.kind=SymbolKind::Data;edit.binding=SymbolBinding::External;session.update_symbol(edit);});
            measure(session,"image.refresh-after-stamp-change",[&]{touch(folder/"peer-b.obj");window->findChild<QPushButton*>("imageDiffRun")->click();});
            QCOMPARE(per_path.at("image.refresh-after-stamp-change").size(),std::size_t{1});
            QCOMPARE(per_path.at("image.refresh-after-stamp-change").at((folder/"peer-b.obj").lexically_normal()),1u);
            measure(session,"image.focus-out",[&]{activation(Qt::ApplicationInactive);});
            measure(session,"image.focus-in",[&]{activation(Qt::ApplicationActive);});
            activation(Qt::ApplicationInactive);QVERIFY(quiet(session));touch(fixture.object_path);
            measure(session,"image.focus-in-after-stamp-change",[&]{activation(Qt::ApplicationActive);});
            QCOMPARE(per_path.at("image.focus-in-after-stamp-change").at(fixture.object_path.lexically_normal()),1u);
            // A real GUI event must reject the extra read regression, per path as well as in total.
            touch(fixture.object_path);
            window->findChild<QPushButton*>("imageDiffRun")->click();QVERIFY(quiet(session));
            const auto extra=snapshot();QCOMPARE(extra.at(fixture.object_path.lexically_normal()),2u);
            QVERIFY(!within(extra.at(fixture.object_path.lexically_normal()),1));
            QObject producer;output_reads().set_build_active(&producer,true);QVERIFY(quiet(session));
            measure(session,"image.build-finished",[&]{touch(folder/"peer-c.obj");output_reads().set_build_active(&producer,false);});
            QCOMPARE(per_path.at("image.build-finished").size(), std::size_t{1});
            QCOMPARE(per_path.at("image.build-finished").at((folder/"peer-c.obj").lexically_normal()), 1u);
        }
        {
            QTemporaryDir directory;const auto root=native_path(directory.path())/"linked";testing::emit_link_symbol_fixture(root);
            for(const auto& [file,name]:{std::pair{"peer-b.obj","PeerB"},std::pair{"peer-c.obj","PeerC"}}) {
                const auto object=emit_coff(ExportPlan({{"peer",".data",Rva{0x3000},4,SectionKind::Data,InitializedData{std::vector<std::byte>(4)}}},
                    {{"peer",name,SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"peer",0},{}}},{}));
                std::ofstream output(root/file,std::ios::binary);output.write(reinterpret_cast<const char*>(object.bytes.data()),static_cast<std::streamsize>(object.bytes.size()));
            }
            {std::ofstream manifest(root/"inputs.json");manifest<<R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"unit","map_object":"unit.obj","path":"unit.obj"},{"id":"peer-b","map_object":"peer-b.obj","path":"peer-b.obj"},{"id":"peer-c","map_object":"peer-c.obj","path":"peer-c.obj"}]})";}
            MainWindow mapper;mapper.show();mapper.open_project(path_text(root/"project"),path_text(root/"original.exe"));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);auto& session=mapper.session();
            measure(session,"linked.open",[&]{mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();activation(Qt::ApplicationActive);mapper.comparison_workspace()->linked_page()->open_inputs(path_text(root/"linked.exe"),path_text(root/"linked.map"),path_text(root/"inputs.json"));});
            auto* window=mapper.comparison_workspace();
            QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QLabel*>("linkedDiffStatus")->text().startsWith("Ready:"),15000);
            measure(session,"linked.refresh",[&]{window->findChild<QPushButton*>("linkedDiffRefresh")->click();});
            auto* browser=window->findChild<QAbstractItemView*>("linkedSymbols");QVERIFY(browser->model()->rowCount()>1);
            const auto callee=browser->model()->match(browser->model()->index(0,0),Qt::DisplayRole,QString("Callee"),1,Qt::MatchExactly);QVERIFY(!callee.empty());
            const auto previous=browser->currentIndex();QVERIFY(previous!=callee.front());
            measure(session,"linked.select",[&]{browser->setCurrentIndex(callee.front());});QCOMPARE(browser->currentIndex(),callee.front());
            window->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(true);QVERIFY(quiet(session));
            measure(session,"linked.follow",[&]{window->linked_page()->follow_symbol("data");});
            QTRY_COMPARE_WITH_TIMEOUT(window->findChild<QLineEdit*>("linkedDiffTarget")->text(),QString("data"),15000);
            QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QLabel*>("linkedDiffSymbolStatus")->text().contains("Data"),15000);
            QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QTableView*>("linkedDiffRows")->model()->rowCount()>0,15000);
            measure(session,"linked.edit",[&]{SymbolEdit edit;edit.symbol_id="data";edit.name="ChangedData";edit.contribution_id="data-owner";edit.rva=Rva{0x3100};edit.kind=SymbolKind::Data;edit.binding=SymbolBinding::External;edit.size=8;session.update_symbol(edit);});
            measure(session,"linked.focus-out",[&]{activation(Qt::ApplicationInactive);});
            measure(session,"linked.focus-in",[&]{activation(Qt::ApplicationActive);});
            activation(Qt::ApplicationInactive);QVERIFY(quiet(session));touch(root/"linked.exe");
            measure(session,"linked.focus-in-after-stamp-change",[&]{activation(Qt::ApplicationActive);});
            QCOMPARE(per_path.at("linked.focus-in-after-stamp-change").size(),std::size_t{3});QCOMPARE(per_path.at("linked.focus-in-after-stamp-change").at((root/"unit.obj").lexically_normal()),1u);
            measure(session,"linked.refresh-after-stamp-change",[&]{window->findChild<QPushButton*>("linkedDiffRefresh")->click();});
            QCOMPARE(per_path.at("linked.refresh-after-stamp-change").size(),std::size_t{3});QCOMPARE(per_path.at("linked.refresh-after-stamp-change").at((root/"unit.obj").lexically_normal()),1u);
            QObject producer;output_reads().set_build_active(&producer,true);QVERIFY(quiet(session));
            measure(session,"linked.build-finished",[&]{output_reads().set_build_active(&producer,false);});
        }
        {
            namespace ws=testing::workspace;
            reset();auto f=std::make_unique<ws::Fixture>(false,true);
            counts["workspace.open-cold"]=most_reads_of_one_path();per_path["workspace.open-cold"]=snapshot();
            QCOMPARE(total(),2u);QCOMPARE(snapshot().size(),std::size_t{2});QCOMPARE(snapshot().at(f->data.object_path.lexically_normal()),1u);QCOMPARE(snapshot().at((f->objects/"two/item.obj").lexically_normal()),1u);
            auto& session=f->context->session();f->window.reset();
            const auto disk=run_workspace_disk_open(path_text(f->data.root),path_text(f->data.image_path),f->directory.filePath("matrix-disk-open.json"));
            QCOMPARE(disk["from_disk"].toBool(),true);QCOMPARE(disk["objects"].toInteger(),2);QCOMPARE(disk["paths"].toObject().size(),0);counts["workspace.open"]=static_cast<unsigned>(disk["compiler_reads"].toInteger());per_path["workspace.open"]={};
            f->window=std::make_unique<DiffWorkspace>(f->context,[](Rva){});f->window->show();activation(Qt::ApplicationActive);f->ready();
            measure(session,"workspace.row-open",[&]{f->open();});
            measure(session,"workspace.size-switch",[&]{f->window->set_size(DiffWorkspace::Object);f->window->set_size(DiffWorkspace::Symbol);f->window->set_size(DiffWorkspace::Project);});
            measure(session,"workspace.tab-switch",[&]{auto* tabs=f->window->findChild<QTabBar*>("workspaceProjectTabs");for(int n=0;n<tabs->count();++n)tabs->setCurrentIndex(n);});
            activation(Qt::ApplicationInactive);
            measure(session,"workspace.refocus",[&]{activation(Qt::ApplicationActive);});
            measure(session,"workspace.reload",[&]{session.reload();});f->ready();
            activation(Qt::ApplicationInactive);touch(f->data.object_path);
            measure(session,"workspace.refocus-changed",[&]{activation(Qt::ApplicationActive);});f->ready();
            QCOMPARE(per_path.at("workspace.refocus-changed").size(),std::size_t{1});QCOMPARE(per_path.at("workspace.refocus-changed").at(f->data.object_path.lexically_normal()),1u);QVERIFY(!per_path.at("workspace.refocus-changed").contains((f->objects/"two/item.obj").lexically_normal()));
            measure(session,"workspace.mapping-edit-unfocused",[&]{const auto previous=f->window->frame();activation(Qt::ApplicationInactive);const auto restore=qScopeGuard([]{activation(Qt::ApplicationActive);});SymbolEdit edit;edit.symbol_id="entry";edit.name="MappedEntry";edit.contribution_id="code";edit.rva=Rva{0x1000};edit.binding=SymbolBinding::External;edit.kind=SymbolKind::Function;edit.size=6;session.update_symbol(edit);ws::wait([&]{return !session.busy();},"Unfocused edit did not finish");QTest::qWait(100);QCOMPARE(total(),0u);QCOMPARE(f->window->frame(),previous);activation(Qt::ApplicationActive);f->ready();});
            measure(session,"workspace.reload-changed",[&]{touch(f->data.object_path);session.reload();});f->ready();
            QCOMPARE(per_path.at("workspace.reload-changed").size(),std::size_t{1});QCOMPARE(per_path.at("workspace.reload-changed").at(f->data.object_path.lexically_normal()),1u);QVERIFY(!per_path.at("workspace.reload-changed").contains((f->objects/"two/item.obj").lexically_normal()));
        }
        if(const auto output=qEnvironmentVariable("DIFFZILLA_READ_SNAPSHOT");!output.isEmpty()) {
            QFile out(output);QVERIFY(out.open(QIODevice::WriteOnly));
            for(const auto& [event,count]:counts){out.write((event+"\t"+QString::number(count)+"\n").toUtf8());for(const auto& [path,reads]:per_path.at(event))qInfo().noquote()<<event<<path_text(path)<<reads;}
        }
        QFile file(DIFFZILLA_OUTPUT_READ_BASELINE);QVERIFY(file.open(QIODevice::ReadOnly));std::map<QString,unsigned> ceilings;
        for(const auto& line:QString::fromUtf8(file.readAll()).split('\n'))if(!line.isEmpty()&&!line.startsWith('#')){const auto fields=line.split('\t');QCOMPARE(fields.size(),2);bool ok=false;const auto count=fields[1].toUInt(&ok);QVERIFY(ok);QVERIFY(ceilings.emplace(fields[0],count).second);}
        QCOMPARE(counts.size(),ceilings.size());
        for(const auto& [event,count]:counts){QVERIFY2(ceilings.contains(event),qPrintable(event));QVERIFY2(within(count,ceilings.at(event)),qPrintable(event+": "+QString::number(count)+" > "+QString::number(ceilings.at(event))));}
        for(const char* event:{"diff.edit","diff.apply-names-dialog","diff.apply-name-fix","diff.rename","mapper.create-module"})QCOMPARE(counts.at(event),0u);
        QCOMPARE(per_path.at("image.focus-in-after-stamp-change").size(),std::size_t{1});
        for(const auto& [event,reads]:per_path) {
            // Every admitted path is checked independently; peers cannot disappear in a total.
            if(event=="image.open-cold"||(event=="image.open"&&counts.at(event)>0)||event=="linked.open"||event=="linked.refresh"||event=="linked.build-finished"||event=="linked.focus-in-after-stamp-change"||event=="linked.refresh-after-stamp-change")QCOMPARE(reads.size(),std::size_t{3});
            else if(event=="workspace.open-cold")QCOMPARE(reads.size(),std::size_t{2});
            else if(counts.at(event)>0)QCOMPARE(reads.size(),std::size_t{1});
            else QVERIFY(reads.empty());
            for(const auto& [path,count]:reads)QCOMPARE(count,1u);
        }
        } catch(const std::exception& error) {QFAIL(error.what());}
    }
    void an_extra_compiler_output_read_exceeds_the_ceiling()
    {
        QTemporaryDir directory;testing::DiffFixture fixture(native_path(directory.path()));reset();detail::set_output_read_observer(read);
        const auto observer=qScopeGuard([]{detail::set_output_read_observer(nullptr);});
        (void)diff::load_coff(fixture.object_path);QCOMPARE(total(),1u);QVERIFY(within(total(),1));
        (void)diff::load_coff(fixture.object_path);QCOMPARE(total(),2u);QVERIFY(!within(total(),1));
        std::lock_guard lock(read_mutex);QCOMPARE(paths.size(),std::size_t{1});QCOMPARE(paths.begin()->first,fixture.object_path.lexically_normal());
    }
};
int main(int argc,char** argv){QApplication app(argc,argv);QTemporaryDir preferences;QCoreApplication::setOrganizationName("diffzilla-tests");QCoreApplication::setApplicationName("output-read-counts");QSettings::setDefaultFormat(QSettings::IniFormat);QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,preferences.path());if(argc==5&&QString::fromLocal8Bit(argv[1])=="--workspace-disk-open"){try{return workspace_disk_open(QString::fromLocal8Bit(argv[2]),QString::fromLocal8Bit(argv[3]),QString::fromLocal8Bit(argv[4]));}catch(const std::exception& error){qCritical()<<error.what();return 3;}}OutputReadCountTests tests;return QTest::qExec(&tests,argc,argv);}
#include "gui_output_read_count_tests.moc"
