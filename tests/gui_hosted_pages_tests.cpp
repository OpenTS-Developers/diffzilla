#include "gui_compare_access.hpp"
#include "diff_fixture.hpp"
#include "diff_name_proposals.hpp"
#include "diff_image_store.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/theme.hpp"
#include <QApplication>
#include <QCheckBox>
#include <QDialog>
#include <QFile>
#include <QInputDialog>
#include <QListWidget>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPushButton>
#include <QSettings>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QtTest>
namespace diffzilla::testing::compare::hosted {
void require(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
void wait(const std::function<bool()>& ready, const char* message) { require(QTest::qWaitFor(ready,15000),message); }
QString path(const std::filesystem::path& value) { return QString::fromStdU16String(value.u16string()); }
struct Fixture {
    QTemporaryDir directory;
    testing::DiffFixture inputs{gui::native_path(directory.path()),true};
    gui::MainWindow mapper;
    QPointer<gui::SymbolPage> window;
    void write_object(const char* function="Entry",const char* datum="_External") {
        const auto image=load_pe(inputs.image_path);
        Section code{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{image.read(Rva{0x1000},6)}};
        Section data{"data",".rdata",Rva{0x2000},4,SectionKind::ReadOnlyData,InitializedData{image.read(Rva{0x2000},4)}};
        const auto object=emit_coff(ExportPlan({code,data},{{"entry",function,SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},
            {"external",datum,SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"data",0},{}}},{{"field","code",1,RelocationKind::Dir32,"external",0}}));
        std::ofstream file(inputs.object_path,std::ios::binary);file.write(reinterpret_cast<const char*>(object.bytes.data()),static_cast<std::streamsize>(object.bytes.size()));
    }
    Fixture(bool changed = false, const std::vector<std::string>& others = {}, bool mapped_peer = false) {
        require(directory.isValid(),"Cannot create hosted-page fixture");
        const auto data=std::ranges::find_if(inputs.project.sections,[](const auto& section){return section.start.value==0x2000;});
        require(data!=inputs.project.sections.end(),"Missing hosted data section");
        inputs.project.contributions.push_back({"data","unit",data->id,Rva{0x2000},4,SectionKind::ReadOnlyData,4});
        auto symbol=std::ranges::find(inputs.project.symbols,StableId("external"),&ProjectSymbol::id);symbol->contribution_id="data";symbol->size=4;
        inputs.project.modules.front().object_path="rebuilt.obj";
        std::string configuration="schema_version=1\n";
        for(std::size_t i=0;i<others.size();++i) {
            const auto id="other"+std::to_string(i);
            inputs.project.modules.push_back({id,"Other "+std::to_string(i),id+".obj","modules/"+id+".toml"});
            configuration+="[units."+id+"]\nobject_path='"+others[i]+"'\n";
        }
        if(!others.empty())inputs.project.diff_configuration=diffzilla::parse_diff_configuration({{"diff.toml",configuration}});
        if(mapped_peer) {
            inputs.project.contributions.push_back({"peer-data","other0",data->id,Rva{0x2004},4,SectionKind::ReadOnlyData,4});
            inputs.project.symbols.push_back({"peer","_Peer",{},"peer-data",Rva{0x2004},SymbolBinding::External,SymbolKind::Data,4});
        }
        inputs.root=gui::native_path(directory.path())/"hosted-project";save_project_new(inputs.project,inputs.root);
        write_object("Entry",changed?"_Changed":"_External");
        mapper.show();mapper.open_project(path(inputs.root),path(inputs.image_path));
        wait([&]{return mapper.session().info().loaded&&!mapper.session().busy();},"Hosted-page project did not open");
        mapper.activate_symbol("entry", Rva{0x1000});
        mapper.findChild<QAction*>("showDiffAction")->trigger();window=mapper.comparison_workspace()->symbol_page();require(window,"No Diff host");
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
        window->follow_symbol("entry","unit");window->open_base(path(inputs.object_path));ready();
    }
    void ready() {
        QElapsedTimer stable;stable.start();
        const auto finished=QTest::qWaitFor([&]{auto* status=window?window->window()->findChild<QLabel*>("diffStatus"):nullptr;
            if(!status||mapper.session().busy()||!WorkerProbe::idle(*window)||!gui::output_reads().readers_idle()){stable.restart();return false;}
            return stable.elapsed()>=350;},15000);
        if(!finished&&window)qWarning().noquote()<<window->window()->findChild<QLabel*>("diffStatus")->text()<<WorkerProbe::state(*window);
        require(finished,"Hosted-page comparison did not finish");
    }
    QJsonObject snapshot() {
        ready();auto* rows=window->findChild<QTableView*>("diffRows");require(rows&&rows->model(),"Hosted page has no model");
        require(window->isAncestorOf(rows),"Rows left the hosted page");
        QJsonArray data;
        for(int row=0;row<rows->model()->rowCount();++row) {
            QJsonArray columns;for(int column=0;column<rows->model()->columnCount();++column)columns.append(rows->model()->index(row,column).data().toString());data.append(columns);
        }
        const auto* status = window->window()->findChild<QLabel*>("diffStatus");
        return {{"rows",data},{"status",status->text()},
            {"comparisonGeneration", static_cast<qint64>(WorkerProbe::applied_generation(*window).value_or(0))},
            {"original",window->findChild<QLabel*>("diffTargetName")->text()},{"yours",window->findChild<QLabel*>("diffBaseName")->text()},
            {"dirty",mapper.session().info().dirty},{"undo",mapper.session().info().undo_label},
            {"outOfDate",window->window()->findChild<QLabel*>("diffStatus")->property("outOfDate").toBool()}};
    }
    void apply(bool fix, bool close = false) {
        auto* action=window->findChild<QAction*>("diffApplyNames");wait([&]{return action->isEnabled();},"Apply names is unreachable");
        bool seen=false;
        QTimer::singleShot(0,&mapper,[&]{
            auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
            auto* rows=dialog->findChild<QTableWidget*>("applyNamesRows");if(!rows||rows->rowCount()!=1){dialog->reject();return;}
            seen=true;if(close){window->window()->close();return;}
            rows->item(0,0)->setCheckState(Qt::Checked);dialog->findChild<QPushButton*>("applyNamesApply")->click();
        });
        if(fix) {auto* button=window->findChild<QPushButton*>("diffApplyNameFix");require(button&&button->isVisible()&&button->isEnabled(),"Apply name fix line is unreachable");button->click();}
        else action->trigger();
        require(seen,"Apply names did not open its review");
        if(!close) {wait([&]{return !mapper.session().busy()&&mapper.session().info().dirty;},"Apply names did not edit the mapping");ready();}
    }
};
QJsonObject apply_name_fix_line() { Fixture f(true);f.apply(true);return f.snapshot(); }
QJsonObject apply_names_dialog() { Fixture f(true);f.apply(false);return f.snapshot(); }
QJsonObject ordinary_rename() {
    Fixture f;auto* action=f.window->findChild<QAction*>("diffRenameSymbol");require(action->isEnabled(),"Rename is unreachable");bool seen=false;
    QTimer::singleShot(0,&f.mapper,[&]{auto* dialog=qobject_cast<QInputDialog*>(QApplication::activeModalWidget());if(dialog){seen=true;dialog->setTextValue("RenamedEntry");dialog->accept();}});
    action->trigger();require(seen,"Rename dialog did not open");f.ready();return f.snapshot();
}
QJsonObject compare_after_object_file_rename() {
    Fixture f;const auto renamed=f.inputs.object_path.parent_path()/"renamed.obj";std::filesystem::rename(f.inputs.object_path,renamed);
    f.window->open_base(path(renamed));return f.snapshot();
}
QJsonObject compare_after_symbol_rename(bool data) {
    Fixture f;f.write_object(data?"Entry":"ChangedFunction",data?"_ChangedData":"_External");
    f.window->findChild<QAction*>("diffRefreshAction")->trigger();return f.snapshot();
}
void close_during_running_comparison() {
    Fixture f;f.window->open_base(path(f.inputs.object_path));
    require(!WorkerProbe::idle(*f.window),"Comparison was not running at close");f.window->window()->close();
    wait([&]{return !f.window&&gui::output_reads().readers_idle();},"Closing a comparison left a reader alive");
}
void close_during_reload() {
    Fixture f;f.mapper.session().reload();f.window->window()->close();
    wait([&]{return !f.window&&!f.mapper.session().busy()&&gui::output_reads().readers_idle();},"Closing during reload left a reader alive");
}
void close_during_apply_names() {
    Fixture f(true);f.apply(false,true);
    wait([&]{return !f.window&&gui::output_reads().readers_idle();},"Closing Apply names left its host alive");
    require(!f.mapper.session().info().dirty,"Closing Apply names changed the mapping");
}
void close_during_masks(bool edit) {
    Fixture f;bool seen=false;
    auto* rows=f.window->findChild<QTableView*>("diffRows");rows->setCurrentIndex(rows->model()->index(0,0));
    QTimer::singleShot(0,&f.mapper,[&]{if(qobject_cast<QDialog*>(QApplication::activeModalWidget())){seen=true;f.window->window()->close();}});
    if(edit) {auto* action=f.window->findChild<QAction*>("diffMaskBytes");require(action->isEnabled(),"Mask bytes is unreachable");action->trigger();}
    else f.window->findChild<QPushButton*>("diffManageMasks")->click();
    require(seen,"Masks dialog did not open");wait([&]{return !f.window&&gui::output_reads().readers_idle();},"Closing Masks left its host alive");
    require(!f.mapper.session().info().dirty,"Closing Masks changed the mapping");
}
} // namespace diffzilla::testing::compare::hosted

using namespace diffzilla::testing::compare::hosted;
class HostedPageTests : public QObject {
    Q_OBJECT
    void equal(const char* name, QJsonObject actual) {
        QFile file(DIFFZILLA_HOSTED_RENAMES);QVERIFY(file.open(QIODevice::ReadOnly));
        const auto expected=QJsonDocument::fromJson(file.readAll()).object();
        const auto expected_case = expected[name].toObject();
        if (!expected_case.contains("comparisonGeneration"))
            actual.remove("comparisonGeneration");
        QCOMPARE(actual, expected_case);
    }
private slots:
    void initTestCase() {
        QCoreApplication::setOrganizationName("diffzilla-tests");QCoreApplication::setApplicationName("hosted-pages");
        diffzilla::gui::apply_saved_theme();
    }
    void apply_name_fix() { equal("apply-name-fix",apply_name_fix_line()); }
    void apply_names_review() { equal("apply-names-dialog",apply_names_dialog()); }
    void rename() { equal("ordinary-rename",ordinary_rename()); }
    void renamed_object() { equal("object-file-renamed",compare_after_object_file_rename()); }
    void renamed_function() { equal("function-renamed",compare_after_symbol_rename(false)); }
    void renamed_data_symbol() { equal("data-renamed",compare_after_symbol_rename(true)); }
    void close_running_comparison() { close_during_running_comparison(); }
    void close_reload() { close_during_reload(); }
    void close_apply_names() { close_during_apply_names(); }
    void close_mask_picker() { close_during_masks(false); }
    void close_mask_editor() { close_during_masks(true); }
    void close_pair_definition() {
        Fixture f;
        wait([&]{return diffzilla::testing::compare::WorkerProbe::scores_current(*f.window);},"Object scores did not arrive before pairing");
        auto* list=f.window->findChild<QListWidget*>("diffSymbols");
        require(list,"Missing definition list");
        for(int row=0;row<list->count();++row)if(list->item(row)->data(Qt::UserRole).isValid()){list->setCurrentRow(row);break;}
        f.ready();QVERIFY(list->currentItem()&&list->currentItem()->data(Qt::UserRole).isValid());bool seen=false;
        QTimer::singleShot(0,&f.mapper,[&]{
            auto* dialog=QApplication::activeModalWidget();
            if(dialog&&dialog->objectName()=="diffPairDialog"){seen=true;f.window->window()->close();}
        });
        auto* action=f.window->findChild<QAction*>("diffPairDefinition");
        require(action&&action->isEnabled(),"Pair definition is unreachable");action->trigger();
        QVERIFY(seen);wait([&]{return !f.window&&diffzilla::gui::output_reads().readers_idle();},"Pair dialog retained a dead host");
        QVERIFY(!f.mapper.session().info().dirty);
    }
    void apply_names_never_calls_the_open_object_uncompared() {
        Fixture f(true,{"./rebuilt.obj","rebuilt.obj"});
        const auto plan=diffzilla::testing::compare::WorkerProbe::names(*f.window);
        QVERIFY(plan);QCOMPARE(plan->rows.size(),1u);QVERIFY(plan->rows.front().conflict.empty());
        QVERIFY(plan->rows.front().ticked);
    }
    void apply_names_lists_every_uncompared_object() {
        Fixture f(true,{"a.obj","b.obj","c.obj"});
        const auto plan=diffzilla::testing::compare::WorkerProbe::names(*f.window);
        QVERIFY(plan);QCOMPARE(plan->rows.size(),1u);const auto& row=plan->rows.front();
        QVERIFY(row.selectable);QVERIFY(!row.ticked);
        QVERIFY(row.conflict.find("3 objects were not compared: a.obj, b.obj, c.obj")!=std::string::npos);
    }
    void apply_names_matches_kept_results_with_backslash_paths() {
        using namespace diffzilla;
        Fixture f(true,{".\\objs\\peer.obj"},true);
        const auto peer=f.inputs.object_path.parent_path()/"objs/peer.obj";
        std::filesystem::create_directories(peer.parent_path());
        const auto original=load_pe(f.inputs.image_path);
        const auto object=emit_coff(ExportPlan({{"data",".rdata",Rva{0x2004},4,SectionKind::ReadOnlyData,InitializedData{original.read(Rva{0x2004},4)}}},
            {{"peer","_Peer",SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"data",0},{}}},{}));
        {std::ofstream output(peer,std::ios::binary);output.write(reinterpret_cast<const char*>(object.bytes.data()),static_cast<std::streamsize>(object.bytes.size()));}
        const auto folder=peer.parent_path().parent_path();const auto revision=load_project_read_view(f.inputs.root);
        diff::ImageModeOptions options;options.rebuilt_root=folder;options.dependency_proofs=true;options.detail_bytes=1024*1024;
        diff::ImageResultStore store(f.inputs.root,diff::image_store_context(revision,original,options,"hosted-name-review"));
        options.input_ready=[&](const diff::ImageInputUpdate& update){store.put(update);};
        const auto report=diff::image_mode_report(revision,original,options);store.finish(report);QCOMPARE(report.unreadable,0u);
        const auto kept=store.name_review_evidence(folder);
        QVERIFY(std::ranges::any_of(kept,[](const auto& entry){return entry.key.stamp.path=="objs/peer.obj";}));
        f.window->open_base(path(f.inputs.object_path));f.ready();
        const auto plan=testing::compare::WorkerProbe::names(*f.window);
        QVERIFY(plan);QCOMPARE(plan->rows.size(),1u);
        QVERIFY2(plan->rows.front().conflict.empty(),plan->rows.front().conflict.c_str());
        QVERIFY(plan->rows.front().ticked);
    }
};
QTEST_MAIN(HostedPageTests)
#include "gui_hosted_pages_tests.moc"
