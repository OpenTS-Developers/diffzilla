#include "gui_compare_access.hpp"
#include "gui/diff_chrome.hpp"
#include "gui/match_scores.hpp"
#include "gui/output_read_coordinator.hpp"
#include "diff_fixture.hpp"
#include "diff_report_project.hpp"
#include "diffzilla/edit.hpp"
#include "json.hpp"
#include <QApplication>
#include <QListWidget>
#include <QTemporaryDir>
#include <QScopeGuard>
#include <QtTest>

using namespace diffzilla;
using namespace diffzilla::gui;
using testing::compare::WorkerProbe;
namespace {
QString path(const std::filesystem::path& p) { return QString::fromStdU16String(p.u16string()); }
void wait(const std::function<bool()>& predicate) { if(!QTest::qWaitFor(predicate,15000))throw std::runtime_error("Numbered pairing did not settle"); }
struct Fixture {
    QTemporaryDir directory;
    testing::DiffFixture files{native_path(directory.path()),true};
    MainWindow mapper;
    QPointer<SymbolPage> window;
    ReportSymbolScores expected;
    Fixture(bool named_first=false,bool settle=true,bool conflict=false) {
        testing::SyntheticPe shape;shape.imports=false;shape.declare_table=false;auto bytes=shape.build();
        auto image=parse_pe(bytes);
        const auto put=[&](std::uint32_t rva,std::initializer_list<unsigned> values){auto at=image.file_offset(Rva{rva},values.size()).value();for(auto value:values)bytes[at++]=std::byte(value);};
        put(0x1000,{0xa1,0,0x20,0x40,0,0xc3});put(0x1010,{0xa1,4,0x20,0x40,0,0xc3});put(0x2000,{1,2,3,4,5,6,7,8,9,9,9,9});
        image=parse_pe(bytes);auto& project=files.project;project.image.sha256=image.sha256();
        project.modules.front().object_path="rebuilt.obj";project.contributions.front().size=0x16;
        const auto section=std::ranges::find_if(project.sections,[](const auto& s){return s.start.value==0x2000;});
        project.contributions.push_back({"data","unit",section->id,Rva{0x2000},12,SectionKind::ReadOnlyData,1});
        project.symbols={
            {"entry","Entry",{},"code",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,6},
            {"caller","Caller",{},"code",Rva{0x1010},SymbolBinding::External,SymbolKind::Function,6},
            {"first","$SG70",{},"data",Rva{0x2000},SymbolBinding::Local,SymbolKind::Data,4},
            {"second","$SG55",{},"data",Rva{0x2004},SymbolBinding::Local,SymbolKind::Data,4},
            {"original-decoy","$SG9",{},"data",Rva{0x2008},SymbolBinding::Local,SymbolKind::Data,4}};
        project.references={{"first-ref","code",Rva{0x1001},RelocationKind::Dir32,"first",0,Rva{0x2000}},
            {"second-ref","code",Rva{0x1011},RelocationKind::Dir32,"second",0,Rva{0x2004}}};
        project.diff_configuration=with_diff_pair({},"unit","entry","Foo2");
        files.root=native_path(directory.path())/"numbered-project";save_project_new(project,files.root);
        const auto write=[](const auto& p,const auto& b){std::ofstream stream(p,std::ios::binary);stream.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()));};
        write(files.image_path,bytes);
        auto data=image.read(Rva{0x2000},8);data.resize(16,std::byte{9});
        const auto artifact=emit_coff(ExportPlan({
            {"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{image.read(Rva{0x1000},0x16)}},
            {"data",".rdata",Rva{0x2000},1,SectionKind::ReadOnlyData,InitializedData{data}}},
            {{"entry","Foo2",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},
             {"caller","Caller",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0x10},6},
             {"first","$SG8",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",0},{}},
             {"second","$SG9",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",4},{}},
             {"decoy1","$SG70",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",8},{}},
             {"decoy2","$SG55",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",12},{}}},
            {{"first-ref","code",1,RelocationKind::Dir32,"first",0},{"second-ref","code",0x11,RelocationKind::Dir32,conflict?"first":"second",0}}));
        write(files.object_path,artifact.bytes);
        diff::ProjectReportOptions options;options.unit="unit";options.rebuilt_object=files.object_path;
        read_report_symbol_scores(nlohmann::json::parse(diff::project_report(load_project_read_view(files.root),image,options).json),expected);
        mapper.show();mapper.open_project(path(files.root),path(files.image_path));wait([&]{return mapper.session().info().loaded&&!mapper.session().busy();});
        mapper.findChild<QAction*>("showDiffAction")->trigger();window=mapper.comparison_workspace()->symbol_page();
        if(!window)throw std::runtime_error("Missing Diff host");
        window->set_match_scores(std::make_shared<const ReportSymbolScores>(expected));
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
        mapper.comparison_workspace()->open_mapper_selection(named_first?"entry":"first", "unit");
        window->open_base(path(files.object_path));if(settle)ready();
    }
    void ready() {
        QTest::qWait(400);
        if(!QTest::qWaitFor([&]{return !mapper.session().busy()&&WorkerProbe::idle(*window)&&output_reads().readers_idle()
            &&window->window()->findChild<QLabel*>("diffStatus")->text().contains("strict");},15000)) {
            qWarning().noquote()<<window->window()->findChild<QLabel*>("diffStatus")->text()<<WorkerProbe::state(*window);
            throw std::runtime_error("Numbered pairing did not produce its comparison");
        }
    }
    void click(const QString& name) {
        auto* list=window->findChild<QListWidget*>("diffSymbols");
        for(int row=0;row<list->count();++row)if(list->item(row)->toolTip().section('<',0,0)==name){list->setCurrentRow(row);ready();return;}
        throw std::runtime_error("Missing rebuilt symbol row");
    }
};
}
class NumberedPairingTests : public QObject {
    Q_OBJECT
private slots:
    void selected_fallback_and_list_share_one_report() {
        Fixture f(true,false);
        auto selected_started=std::make_shared<std::promise<void>>();auto selected_began=selected_started->get_future();
        std::promise<void> selected_released;auto selected_release=selected_released.get_future().share();
        auto finish_selected=qScopeGuard([&]{selected_released.set_value();});
        WorkerProbe::delay_comparison(*f.window,selected_release,selected_started);
        QVERIFY(selected_began.wait_for(std::chrono::seconds(5))==std::future_status::ready);
        wait([&]{return WorkerProbe::has_score_task(*f.window);});
        auto started=std::make_shared<std::promise<void>>();std::promise<void> released;auto began=started->get_future();auto release=released.get_future().share();
        auto finish=qScopeGuard([&]{released.set_value();});
        WorkerProbe::before_scores(*f.window,[started,release]{started->set_value();release.wait();});
        selected_released.set_value();finish_selected.dismiss();
        wait([&]{return began.wait_for(std::chrono::seconds(0))==std::future_status::ready;});
        f.window->follow_symbol("first","unit");
        wait([&]{return WorkerProbe::score_work(*f.window).first>=2;});
        QCOMPARE(WorkerProbe::score_work(*f.window).second,1u);
        released.set_value();finish.dismiss();f.ready();
        QCOMPARE(WorkerProbe::score_work(*f.window).second,1u);QVERIFY(WorkerProbe::scores_current(*f.window));
        QCOMPARE(f.window->findChild<QLabel*>("diffBaseName")->text(),QString("$SG8"));
    }
    void full_report_conflict_does_not_fall_back_to_the_numbered_decoy() {
        Fixture f(false,false,true);
        QVERIFY(!f.expected.units["unit"].linked.values().contains("first"));
        wait([&]{return f.window->window()->findChild<QLabel*>("diffStatus")->text().contains("does not define")&&WorkerProbe::idle(*f.window);});
        QCOMPARE(f.window->findChild<QLabel*>("diffTargetName")->text(),QString("$SG70"));
        QCOMPARE(f.window->findChild<QLabel*>("diffBaseName")->text(),QString("Not in this object"));
        QVERIFY(WorkerProbe::scores_current(*f.window));
    }
    void first_numbered_then_renamed() {
        Fixture f;QCOMPARE(f.window->findChild<QLabel*>("diffBaseName")->text(),QString("$SG8"));
        f.click("Foo2");QCOMPARE(f.window->findChild<QLabel*>("diffTargetName")->text(),QString("Entry"));
        QVERIFY(f.window->window()->findChild<QLabel*>("diffStatus")->text().contains("100.00% strict"));
    }
    void first_numbered_then_numbered_decoy() {
        Fixture f;f.click("$SG9");
        QCOMPARE(f.window->findChild<QLabel*>("diffTargetName")->text(),QString("$SG55"));
        QCOMPARE(f.window->findChild<QLabel*>("diffBaseName")->text(),QString("$SG9"));
        QCOMPARE(f.window->window()->findChild<QLabel*>("diffStatus")->toolTip(),QString("Pairing rule: link"));
    }
    void numbered_list_scores_equal_full_report() {
        Fixture f;QVERIFY(WorkerProbe::scores_current(*f.window));
        const auto* scores=WorkerProbe::scores(*f.window);const auto& expected=f.expected.units["unit"];
        QCOMPARE(scores->by_name.size(),expected.by_name.size());QCOMPARE(scores->linked,expected.linked);
        for(auto i=expected.by_name.begin();i!=expected.by_name.end();++i) {
            QVERIFY(scores->by_name.contains(i.key()));QCOMPARE(scores->by_name[i.key()].strict,i->strict);QCOMPARE(scores->by_name[i.key()].state,i->state);
        }
    }
    void numbered_selection_marks_previous_edit_scores() {
        Fixture f;bool checked=false;
        QObject::connect(&f.mapper.session(),&Session::infoChanged,&f.mapper,[&]{
            if(f.mapper.session().info().generation<=1||WorkerProbe::scores_current(*f.window))return;
            auto* list=f.window->findChild<QListWidget*>("diffSymbols");
            for(int row=0;row<list->count();++row)if(list->item(row)->data(SymbolListDelegate::score_role).isValid()) {
                if(list->item(row)->data(SymbolListDelegate::note_role).toString()!="out of date")throw std::runtime_error("Old list score is unmarked");
                checked=true;
            }
        });
        SymbolEdit edit;edit.symbol_id="first";edit.name="$SG71";edit.contribution_id="data";edit.rva=Rva{0x2000};edit.binding=SymbolBinding::Local;edit.kind=SymbolKind::Data;edit.size=4;
        f.mapper.session().update_symbol(edit);f.ready();QVERIFY(checked);QVERIFY(WorkerProbe::scores_current(*f.window));
    }
};
QTEST_MAIN(NumberedPairingTests)
#include "gui_numbered_pairing_tests.moc"
