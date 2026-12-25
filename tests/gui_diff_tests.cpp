#include "diff_generated_fixture.hpp"
#include "diff_replica_fixture.hpp"
#include "diff_record_fixture.hpp"
#include "diff_absolute_fixture.hpp"
#include "gui/output_read_coordinator.hpp"
#include "output_reads.hpp"
#include "diff_name_proposals.hpp"
#include "diff_image_store.hpp"
#include "project_read_access.hpp"
#include <QDockWidget>
#include <QInputDialog>
#include <QScopeGuard>
#include "diff_pdb_fixture.hpp"
#include "gui/window.hpp"
#include <QTreeView>
#include "gui/replicated_review_dialog.hpp"
#include "diff_replicated_adoption.hpp"
#include "replicated_group_review.hpp"
#include "revision_editor.hpp"
#include "diffzilla/replicated.hpp"
#include "gui/original_pair_window.hpp"
#include "gui/function_diff_view.hpp"
#include "gui/theme.hpp"
#include <QDir>
#include <QEventLoop>
#include "gui/diff_rows.hpp"
#include "gui/diff_chrome.hpp"
#include "gui/match_scores.hpp"
#include "diff_score_deltas.hpp"
#include "gui/symbol_inspector.hpp"
#include "diffzilla/scan.hpp"
#include "diffzilla/reference.hpp"
#include "diff_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "diff_padding_fixture.hpp"
#include "diff_rows_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diff_data_view_fixture.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/weak.hpp"
#include "diffzilla/diff_package.hpp"
#include <QTableWidget>
#include <QDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QGridLayout>
#include <QLayout>
#include <QLineEdit>
#include <QListWidget>
#include <QMenuBar>
#include <QMessageBox>
#include <QTabBar>
#include <QPointer>
#include <QPlainTextEdit>
#include <QTextBrowser>
#include <QPushButton>
#include <QTimer>
#include <QSettings>
#include <QSemaphore>
#include <QStatusBar>
#include <QTableView>
#include <QToolButton>
#include <QTemporaryDir>
#include <QtTest>
#include <chrono>
#include <atomic>
#include <thread>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;


using namespace diffzilla;
using namespace diffzilla::gui;

namespace {
void write_weak_base(testing::DiffFixture& fixture, std::int32_t addend = 0)
{
    const auto image=load_pe(fixture.image_path);
    Section section{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{image.read(Rva{0x1000},6)}};
    std::vector<Symbol> symbols{
        {"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},
        {"fallback","_External",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}},
        {"weak","_WeakData",SymbolBinding::External,SymbolKind::Data,WeakUndefinedSymbol{"fallback",2},{}}};
    const auto artifact=emit_coff(ExportPlan({section},std::move(symbols),{{"field","code",1,RelocationKind::Dir32,"weak",addend}}));
    std::ofstream output(fixture.object_path,std::ios::binary);output.exceptions(std::ios::failbit|std::ios::badbit);
    output.write(reinterpret_cast<const char*>(artifact.bytes.data()),static_cast<std::streamsize>(artifact.bytes.size()));
}

void keep_other_object_result(testing::DiffFixture& f,const std::filesystem::path& root,bool old_name=true,bool persist=true,bool reference=false,bool unused=false) {
    const auto image=load_pe(f.image_path);
    Section data{"data",".data",Rva{0x2000},4,SectionKind::Data,InitializedData{image.read(Rva{0x2000},4)}};
    std::vector<Section> sections{data};
    std::vector<Symbol> symbols{{"datum",old_name?"_External":"_Unrelated",SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"data",0},{}}};
    std::vector<Relocation> references;
    if(unused)symbols.push_back({"unused","_External",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}});
    if(reference) {
        auto body=image.read(Rva{0x1000},6);for(unsigned n=1;n<5;++n)body[n]=std::byte{0};
        sections={{"code",".text",Rva{},1,SectionKind::Code,InitializedData{body}}};
        symbols={{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},
            {"external","_External",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}}};
        references={{"field","code",1,RelocationKind::Dir32,"external",0}};
    }
    const auto other=emit_coff(ExportPlan(std::move(sections),std::move(symbols),std::move(references)));
    testing::PdbDiffFixture::write(f.object_path.parent_path()/"other.obj",other.bytes);
    if(!persist)return;
    const auto view=load_project_read_view(root);
    diff::ImageModeOptions options;options.rebuilt_root=f.object_path.parent_path();options.dependency_proofs=true;options.detail_bytes=1024*1024;
    diff::ImageResultStore store(root,diff::image_store_context(view,image,options,"synthetic-name-review"));
    options.input_ready=[&](diff::ImageInputUpdate update){store.put(update);};
    const auto report=diff::image_mode_report(view,image,options);store.finish(report);
    // A narrower completed run replaces the summary, but the other object's
    // completed per-object result remains on disk and still protects its name.
    options.rebuilt_root.reset();options.rebuilt_object=f.object_path;options.input_unit="unit";
    diff::ImageResultStore narrow(root,diff::image_store_context(view,image,options,"synthetic-name-review"));
    options.input_ready=[&](diff::ImageInputUpdate update){narrow.put(update);};
    narrow.finish(diff::image_mode_report(view,image,options));
    if(report.unreadable)throw std::runtime_error("Could not compare rename-evidence fixture");
}

ProjectSnapshot read_saved_snapshot(const std::filesystem::path& root)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        try { return load_project_snapshot(root); }
        catch (const ProjectBusyError&) {
            // GUI idle does not imply its independent filesystem check released
            // the root lock. Retry only this pre-transaction read admission.
            if (std::chrono::steady_clock::now() >= deadline) throw;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
}
class DiffReadGate {
public:
    explicit DiffReadGate(Session& session):state_(std::make_shared<State>()) {
        session.set_performance_tracing(true);
        connection_=QObject::connect(&session,&Session::requestStarted,&session,[state=state_](qulonglong,const QString& operation){
            if(operation!="diff-capture")return;
            state->thread.store(QThread::currentThread());
            if(state->starts.fetch_add(1)==0)state->release.acquire();
        },Qt::DirectConnection);
    }
    ~DiffReadGate(){QObject::disconnect(connection_);release();}
    bool entered()const{return state_->starts.load()!=0;}
    unsigned starts()const{return state_->starts.load();}
    QThread* thread()const{return state_->thread.load();}
    void release(){if(!released_){released_=true;state_->release.release();}}
private:
    struct State {std::atomic_uint starts{0};std::atomic<QThread*> thread{nullptr};QSemaphore release;};
    std::shared_ptr<State> state_;QMetaObject::Connection connection_;bool released_=false;
};
}

class DiffWindowTests final : public QObject {
    Q_OBJECT
private slots:
    void reference_inspection_retains_current_results_until_delivery()
    {
        QTemporaryDir directory;testing::DiffFixture fixture(native_path(directory.path()),true);
        Session session;session.open(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(),15000);
        session.inspect_reference("field");
        QTRY_VERIFY_WITH_TIMEOUT(session.reference() && !session.reference_pending(),15000);
        for(const bool presentation:{false,true}) {
            const auto previous=*session.reference();
            const auto entered=std::make_shared<std::atomic_bool>(false);
            const auto resume=std::make_shared<QSemaphore>();
            session.enqueue([entered,resume]{*entered=true;resume->acquire();});
            const auto release=qScopeGuard([resume]{resume->release();});
            QTRY_VERIFY_WITH_TIMEOUT(entered->load(),15000);
            QSignalSpy replies(&session,&Session::referenceChanged);
            if(presentation)session.inspect_reference("field");else session.inspect_reference_commands("field");
            QVERIFY(session.reference_pending());QVERIFY(session.reference());QCOMPARE(replies.count(),0);
            QCOMPARE(session.reference()->reference.id,previous.reference.id);
            QCOMPARE(session.reference()->request_id,previous.request_id);
            QCOMPARE(session.reference()->generation,previous.generation);
            QCOMPARE(session.reference()->presentation_ready,previous.presentation_ready);
            resume->release();
            QTRY_COMPARE_WITH_TIMEOUT(replies.count(),1,15000);
            QVERIFY(!session.reference_pending());QVERIFY(session.reference());
            QVERIFY(session.reference()->request_id>previous.request_id);
            QCOMPARE(session.reference()->generation,session.info().generation);
            QCOMPARE(session.reference()->presentation_ready,presentation);
        }
    }
    void mapper_reference_buttons_reject_another_retained_reference()
    {
        QTemporaryDir directory;testing::DiffFixture fixture(native_path(directory.path()),true);
        auto bytes=read_binary(fixture.image_path);const std::array<unsigned char,11> body{0xa1,0,0x20,0x40,0,0xa1,4,0x20,0x40,0,0xc3};
        const auto old=load_pe(fixture.image_path);const auto offset=old.file_offset(Rva{0x1000},body.size()).value();
        for(std::size_t n=0;n<body.size();++n)bytes[offset+n]=std::byte(body[n]);
        const auto image=parse_pe(bytes);auto project=fixture.project;project.image.sha256=image.sha256();
        project.contributions.front().size=body.size();project.symbols.front().size=body.size();
        project.symbols.push_back({"second","_Second",{},{},Rva{0x2004},SymbolBinding::External,SymbolKind::Data});
        project.references.push_back({"field2","code",Rva{0x1006},RelocationKind::Dir32,"second",0,Rva{0x2004}});
        const auto root=native_path(directory.path())/"reference-buttons";save_project_new(project,root);
        testing::PdbDiffFixture::write(fixture.image_path,bytes);
        MainWindow mapper;mapper.show();mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        auto& session=mapper.session();QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded&&!session.busy(),15000);
        mapper.activate_reference("field",Rva{0x1001});
        QTRY_VERIFY_WITH_TIMEOUT(session.reference()&&!session.reference_pending()&&session.reference()->reference.id=="field",15000);
        session.inspect_reference("field2");
        QTRY_VERIFY_WITH_TIMEOUT(session.reference()&&!session.reference_pending()&&session.reference()->reference.id=="field2",15000);
        const auto address=session.page().requested;const auto generation=session.info().generation;
        // Deliver a click that was queued before its reference became stale.
        auto* back=mapper.findChild<QPushButton*>("backToSourceButton");QVERIFY(back);
        QVERIFY(QMetaObject::invokeMethod(back,"clicked",Qt::DirectConnection,Q_ARG(bool,false)));
        QCOMPARE(session.page().requested,address);
        session.preview_rebind("field","second");
        QTRY_VERIFY_WITH_TIMEOUT(session.preview().rebound.has_value()&&session.preview().reference_id=="field",15000);
        QVERIFY(session.reference()&&session.reference()->reference.id=="field2");
        auto* apply=mapper.findChild<QPushButton*>("applyRebind");QVERIFY(apply);
        QVERIFY(QMetaObject::invokeMethod(apply,"clicked",Qt::DirectConnection,Q_ARG(bool,false)));
        QVERIFY(!session.busy());QCOMPARE(session.info().generation,generation);QVERIFY(!session.info().dirty);
        QCOMPARE(session.page().requested,address);
    }
    void session_generation_refuses_names_after_an_unrelated_mapping_edit()
    {
        QTemporaryDir directory;testing::DiffFixture fixture(native_path(directory.path()),true);
        Session session;QSignalSpy errors(&session,&Session::errorOccurred);
        session.open(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(),15000);
        const auto generation=session.info().generation,epoch=session.revision_epoch();
        auto plan=std::make_shared<diff::NameProposalPlan>();plan->image_sha256=load_pe(fixture.image_path).sha256();
        diff::NameProposal row;row.rva=0x2000;row.proposed="_Changed";row.current_name="_External";row.current="external";
        plan->rows.push_back(row);
        session.undo();
        QVERIFY(session.busy());
        std::optional<Session::NamesApplyResult> busy;
        session.apply_names(plan, {0}, generation, epoch, [&](auto outcome) { busy = std::move(outcome); });
        QVERIFY(busy && !busy->applied && busy->refused.isEmpty() && busy->error.contains("Wait for the mapping operation"));
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 15000);
        QCOMPARE(session.info().generation, generation);
        QVERIFY(!session.info().dirty && !session.info().can_undo);
        SymbolPatch patch;patch.display_name="Reviewed entry";
        session.edit_folds({SymbolOperation{"entry",EditMode::Update,patch}},"Edit the display name");
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && session.info().generation>generation,15000);
        const auto edited=session.info().generation;
        session.apply_names(plan,{0},generation,epoch);
        QTRY_VERIFY_WITH_TIMEOUT(!session.busy() && !errors.empty(),15000);
        QCOMPARE(errors.back().front().toString(),QString("The mapping changed. Compare again before applying names."));
        QCOMPARE(session.info().generation,edited);QCOMPARE(session.info().undo_label,QString("Edit the display name"));
    }
    void apply_names_refuses_when_kept_results_prove_another_object_needs_the_name()
    {
        QTemporaryDir directory;testing::DiffFixture f(native_path(directory.path()),true);
        f.project.modules.push_back({"other","Other","other.obj","modules/other.toml"});
        const auto root=native_path(directory.path())/"multi";save_project_new(f.project,root);
        const std::vector<std::byte> body{std::byte{0xa1},std::byte{0},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3}};
        Section section{"code",".text",Rva{},1,SectionKind::Code,InitializedData{body}};
        auto object=emit_coff(ExportPlan({section},{{"f","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},
            {"data","_Changed",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}}},{{"load","code",1,RelocationKind::Dir32,"data",0}}));
        testing::PdbDiffFixture::write(f.object_path,object.bytes);
        keep_other_object_result(f,root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(f.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(f.object_path.generic_string()));
        auto* apply=window->findChild<QAction*>("diffApplyNames");QTRY_VERIFY_WITH_TIMEOUT(apply && apply->isEnabled(),15000);
        bool refused=false;QTimer::singleShot(0,[&]{auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
            auto* rows=dialog->findChild<QTableWidget*>("applyNamesRows");if(rows && rows->rowCount()==1)refused=!(rows->item(0,0)->flags()&Qt::ItemIsEnabled)
                && rows->item(0,5)->text().contains("other.obj");dialog->reject();});apply->trigger();
        QVERIFY(refused);QVERIFY(!mapper.session().info().dirty);
    }
    void apply_names_uses_kept_evidence_and_allows_reviewed_unknowns_data()
    {
        QTest::addColumn<int>("kept");QTest::addColumn<bool>("new_name");QTest::addColumn<bool>("other_module");
        QTest::newRow("single-unit-with-other-files")<<0<<false<<false;
        QTest::newRow("new-name-always-allowed")<<0<<true<<true;
        QTest::newRow("no-kept-result-unticked-but-applicable")<<0<<false<<true;
        QTest::newRow("kept-result-proves-harm")<<1<<false<<true;
        QTest::newRow("kept-result-proves-no-harm")<<2<<false<<true;
        QTest::newRow("kept-reference-proves-harm")<<3<<false<<true;
        QTest::newRow("kept-unused-name-proves-no-harm")<<4<<false<<true;
    }
    void apply_names_uses_kept_evidence_and_allows_reviewed_unknowns()
    {
        QFETCH(int,kept);QFETCH(bool,new_name);QFETCH(bool,other_module);
        QTemporaryDir directory;testing::DiffFixture f(native_path(directory.path()),true);
        if(other_module)f.project.modules.push_back({"other","Other","other.obj","modules/other.toml"});
        if(new_name){std::erase_if(f.project.symbols,[](const auto& s){return s.id=="external";});f.project.references.front().target_id.clear();}
        const auto root=native_path(directory.path())/"rename-evidence";save_project_new(f.project,root);
        const auto image=load_pe(f.image_path);
        auto body=image.read(Rva{0x1000},6);for(unsigned n=1;n<5;++n)body[n]=std::byte{0};
        Section code{"code",".text",Rva{},1,SectionKind::Code,InitializedData{body}};
        const auto object=emit_coff(ExportPlan({code},{{"f","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},
            {"data","_Changed",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}}},{{"load","code",1,RelocationKind::Dir32,"data",0}}));
        testing::PdbDiffFixture::write(f.object_path,object.bytes);
        keep_other_object_result(f,root,kept==1||kept==3,kept!=0,kept==3,kept==4);
        MainWindow mapper;mapper.show();mapper.open_project(text(root.generic_string()),text(f.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
        window.follow_symbol("entry","unit");window.open_object(text(f.object_path.generic_string()));
        auto* action=window->findChild<QAction*>("diffApplyNames");QTRY_VERIFY2_WITH_TIMEOUT(action->isEnabled(),qPrintable(window.status()->text()),15000);
        bool reviewed=false,applied=false;
        QTimer::singleShot(0,[&]{auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
            auto* rows=dialog->findChild<QTableWidget*>("applyNamesRows");if(!rows || rows->rowCount()!=1){dialog->reject();return;}
            auto* tick=rows->item(0,0);const bool selectable=tick->flags()&Qt::ItemIsEnabled;
            const auto reason=rows->item(0,5)->text();
            const bool expected_selectable=new_name||(kept!=1&&kept!=3);
            const bool expected_ticked=new_name||kept==2||kept==4;
            reviewed=selectable==expected_selectable && (tick->checkState()==Qt::Checked)==expected_ticked;
            if(!reviewed)qWarning()<<"Name evidence"<<kept<<selectable<<tick->checkState()<<reason;
            if(!new_name && kept==0)reviewed &= reason.contains("_External")&&reason.contains("other.obj")&&reason.contains("not compared")&&reason.contains("tick");
            if(!new_name && (kept==1||kept==3))reviewed &= reason.contains("_External")&&reason.contains("other.obj")&&reason.contains("stop a name matching");
            if(!reviewed || !selectable){dialog->reject();return;}
            tick->setCheckState(Qt::Checked);auto* apply=dialog->findChild<QPushButton*>("applyNamesApply");applied=apply->isEnabled();apply->click();
        });action->trigger();QVERIFY(reviewed);
        if(new_name||(kept!=1&&kept!=3)) {
            QVERIFY(applied);QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy()&&mapper.session().info().dirty,15000);
            QCOMPARE(mapper.session().info().undo_label,QString("Apply names in the mapping"));
            mapper.session().undo();QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy()&&!mapper.session().info().dirty,15000);
            QVERIFY(!mapper.session().info().can_undo);
        } else {QVERIFY(!applied);QVERIFY(!mapper.session().info().dirty);}
        QTRY_VERIFY_WITH_TIMEOUT(window.background_idle(),15000);
    }
    // A function with two absolute references at +0x2 and +0x7. With renamed set, the object calls their targets
    // _ChangedX and _ChangedY, so rows 1 and 2 suggest a name and rows 0, 3 and 4 do not.
    static void write_two_name_fixture(testing::DiffFixture& fixture,const QTemporaryDir& directory,bool renamed)
    {
        auto image=load_pe(fixture.image_path);auto bytes=std::vector<std::byte>(image.bytes().begin(),image.bytes().end());
        const std::vector<std::byte> original{std::byte{0x55},std::byte{0xa1},std::byte{0},std::byte{0x20},std::byte{0x40},std::byte{0},
            std::byte{0xa1},std::byte{4},std::byte{0x20},std::byte{0x40},std::byte{0},std::byte{0x5d},std::byte{0xc3}};
        std::copy(original.begin(),original.end(),bytes.begin()+image.file_offset(Rva{0x1000},original.size()).value());
        image=parse_pe(bytes);fixture.project.image.sha256=image.sha256();fixture.project.contributions[0].size=13;fixture.project.symbols[0].size=13;
        fixture.project.symbols.push_back({"second","_Second",{},{},Rva{0x2004},SymbolBinding::External,SymbolKind::Data});
        fixture.project.references[0].source=Rva{0x1002};
        fixture.project.references.push_back({"field2","code",Rva{0x1007},RelocationKind::Dir32,"second",0,Rva{0x2004}});
        fixture.root=native_path(directory.path())/"names-project";save_project_new(fixture.project,fixture.root);
        std::ofstream file(fixture.image_path,std::ios::binary);file.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));
        file.close();
        write_two_name_object(fixture.object_path,renamed,false);
    }
    // The object for write_two_name_fixture. With extra set, it also defines Extra, a function the mapping does not have.
    static void write_two_name_object(const std::filesystem::path& path,bool renamed,bool extra)
    {
        std::vector<std::byte> body{std::byte{0x55},std::byte{0xa1},std::byte{0},std::byte{0},std::byte{0},std::byte{0},
            std::byte{0xa1},std::byte{0},std::byte{0},std::byte{0},std::byte{0},std::byte{0x5d},std::byte{0xc3}};
        if(extra)body.insert(body.end(),{std::byte{0x33},std::byte{0xc0},std::byte{0xc3}});
        Section section{"text",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{body}};
        std::vector<Symbol> symbols{{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"text",0},13},
            {"external",renamed?"_ChangedX":"_External",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}},
            {"second",renamed?"_ChangedY":"_Second",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2004}},{}}};
        if(extra)symbols.push_back({"extra","Extra",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"text",13},3});
        const auto bytes=emit_coff(ExportPlan({section},std::move(symbols),
            {{"one","text",2,RelocationKind::Dir32,"external",0},{"two","text",7,RelocationKind::Dir32,"second",0}})).bytes;
        std::ofstream file(path,std::ios::binary);file.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));
    }
    void name_suggestion_line_goes_with_another_object_or_a_symbol_with_no_pair()
    {
        const auto table_top=[](QTableView* table){return table->mapToGlobal(QPoint{}).y();};
        const auto view_of=[](QWidget* table){for(auto* widget=table;widget;widget=widget->parentWidget())
            if(auto* view=qobject_cast<FunctionDiffView*>(widget))return view;return static_cast<FunctionDiffView*>(nullptr);};
        QTemporaryDir directory;QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()),true);write_two_name_fixture(fixture,directory,true);
        // The object the mapping's unit builds suggests two names and defines Extra. The other object has the names.
        write_two_name_object(fixture.object_path,true,true);
        const auto other=native_path(directory.path())/"other.obj";write_two_name_object(other,false,false);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* table=window->findChild<QTableView*>("diffRows");QVERIFY(table);
        auto* model=static_cast<DiffModel*>(table->model());QVERIFY(model);
        auto* list=window->findChild<QListWidget*>("diffSymbols");QVERIFY(list);
        auto* rebuilt_only=window->findChild<QLabel*>("diffChipRebuiltOnly");QVERIFY(rebuilt_only);
        auto* view=view_of(table);QVERIFY(view);
        const auto select=[&](const QString& name){for(int row=0;row<list->count();++row)
            if(list->item(row)->text()==name){list->setCurrentRow(row);return true;}return false;};
        QTRY_VERIFY_WITH_TIMEOUT(model->result && view->name_fix_reserved(),15000);
        QTest::qWait(100);
        // The chips differ between these states, so the check is the height of the line's row in the header.
        auto* notice=view->findChild<QWidget*>("diffNameFix");QVERIFY(notice);
        auto* grid=qobject_cast<QGridLayout*>(notice->parentWidget()->layout());QVERIFY(grid);
        const auto line_height=[&]{int row=-1,column=-1,rows=0,columns=0;grid->getItemPosition(grid->indexOf(notice),&row,&column,&rows,&columns);
            return grid->cellRect(row,0).height();};
        QTRY_VERIFY(line_height()>0);
        const auto saved=table_top(table);
        // A symbol with no pair cannot have a suggestion.
        QTRY_VERIFY_WITH_TIMEOUT(select("Extra"),15000);
        QTRY_VERIFY_WITH_TIMEOUT(rebuilt_only->isVisibleTo(window),15000);
        QVERIFY(!view->name_fix_reserved());
        QTRY_COMPARE(line_height(),0);
        QVERIFY(select("Entry"));
        QTRY_VERIFY_WITH_TIMEOUT(!rebuilt_only->isVisibleTo(window) && view->name_fix_reserved(),15000);
        QTRY_COMPARE(table_top(table),saved);
        // The same original against an object with no suggestion.
        window.open_object(text(other.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(model->result && model->result->strict_percent==100.0,15000);
        QTRY_VERIFY_WITH_TIMEOUT(window.background_idle(),15000);
        QVERIFY(!view->name_fix_reserved());
        QTRY_COMPARE(line_height(),0);
        QVERIFY(table_top(table)<saved);
    }
    void name_suggestion_line_is_saved_only_for_a_function_with_a_suggestion()
    {
        const auto table_top=[](QTableView* table){return table->mapToGlobal(QPoint{}).y();};
        // The Symbol page's view: the one around the asm table.
        const auto view_of=[](QWidget* table){for(auto* widget=table;widget;widget=widget->parentWidget())
            if(auto* view=qobject_cast<FunctionDiffView*>(widget))return view;return static_cast<FunctionDiffView*>(nullptr);};
        {
            // No suggestion on any row: the hidden line takes no room.
            QTemporaryDir directory;QVERIFY(directory.isValid());
            testing::DiffFixture fixture(native_path(directory.path()),true);write_two_name_fixture(fixture,directory,false);
            MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
            mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
            QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
            window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
            auto* table=window->findChild<QTableView*>("diffRows");QVERIFY(table);
            auto* model=static_cast<DiffModel*>(table->model());QVERIFY(model);
            QTRY_VERIFY_WITH_TIMEOUT(model->result && model->result->strict_percent==100.0,15000);
            QTRY_VERIFY_WITH_TIMEOUT(window.background_idle(),15000);
            auto* view=view_of(table);QVERIFY(view);
            auto* notice=view->findChild<QWidget*>("diffNameFix");QVERIFY(notice);
            QVERIFY(notice->isHidden());QVERIFY(!view->name_fix_reserved());
            const auto top=table_top(table);
            for(int row=0;row<model->rowCount();++row){table->setCurrentIndex(model->index(row,0));QApplication::processEvents();
                QVERIFY(notice->isHidden());QCOMPARE(table_top(table),top);}
        }
        QTemporaryDir directory;QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()),true);write_two_name_fixture(fixture,directory,true);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* apply=window->findChild<QAction*>("diffApplyNames");QVERIFY(apply);
        auto* table=window->findChild<QTableView*>("diffRows");QVERIFY(table);
        auto* model=static_cast<DiffModel*>(table->model());QVERIFY(model);
        QTRY_VERIFY_WITH_TIMEOUT(model->result && apply->isEnabled(),15000);
        auto* view=view_of(table);QVERIFY(view);
        auto* notice=view->findChild<QWidget*>("diffNameFix");QVERIFY(notice);
        QTRY_VERIFY_WITH_TIMEOUT(view->name_fix_reserved(),15000);
        QTest::qWait(100);
        // Rows 1 and 2 have a suggestion, rows 0, 3 and 4 do not. The table does not move between them.
        table->setCurrentIndex(model->index(1,0));QApplication::processEvents();
        QVERIFY(notice->isVisible());
        const auto top=table_top(table);
        for(const int row:{0,2,3,1,4}) {
            table->setCurrentIndex(model->index(row,0));QApplication::processEvents();
            QCOMPARE(notice->isVisible(),row==1||row==2);
            QCOMPARE(table_top(table),top);
        }
        // When the last name is applied, the line stays for this function, so the rows do not move up under the pointer.
        QTimer::singleShot(0,[&]{auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
            auto* button=dialog->findChild<QPushButton*>("applyNamesApply");if(button&&button->isEnabled())button->click();else dialog->reject();});
        apply->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(model->result && model->result->strict_percent==100.0 && !mapper.session().busy(),15000);
        QTRY_VERIFY_WITH_TIMEOUT(window.background_idle(),15000);
        QVERIFY(notice->isHidden());QVERIFY(view->name_fix_reserved());
        QCOMPARE(table_top(table),top);
    }
    void names_differ_fix_line_applies_only_ticked_names_as_one_undo_step()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()),true);
        write_two_name_fixture(fixture,directory,true);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* apply=window->findChild<QAction*>("diffApplyNames");QVERIFY2(apply,"Apply names must be reachable from Mapping");
        auto* table=window->findChild<QTableView*>("diffRows");QVERIFY(table);
        auto* model=static_cast<DiffModel*>(table->model());QVERIFY(model);
        QTRY_VERIFY_WITH_TIMEOUT(model->result && apply->isEnabled(),15000);QCOMPARE(model->result->strict_percent,98.0);
        auto* fix=window->findChild<QLabel*>("diffNameFixText");QVERIFY(fix);
        QTRY_COMPARE_WITH_TIMEOUT(table->currentIndex().row(),1,15000);
        QVERIFY(fix->isVisible() && fix->text()=="At +0x1: the original calls this address _External, your object calls it _ChangedX.");
        QCOMPARE(apply->text(),QString("Apply 2 names in the mapping…"));
        auto* copy_name=window->findChild<QAction*>("diffCopyMappingName");QVERIFY(copy_name);copy_name->trigger();
        QCOMPARE(QApplication::clipboard()->text(),QString("_External"));
        table->setFocus();QTRY_VERIFY(table->hasFocus());const auto selection=table->currentIndex();
        table->setCurrentIndex(model->index(2,0));QCOMPARE(table->currentIndex().row(),2);QVERIFY(table->hasFocus());
        QVERIFY(fix->text().startsWith("At +0x6:"));table->setCurrentIndex(selection);QVERIFY(table->hasFocus());
        static std::atomic<std::size_t> reads=0;reads=0;detail::set_output_read_observer([](auto,const auto&){++reads;});
        const auto observer=qScopeGuard([]{detail::set_output_read_observer(nullptr);});
        bool saw_dialog=false;
        QTimer::singleShot(0,[&]{
            auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
            auto* rows=dialog->findChild<QTableWidget*>("applyNamesRows");if(!rows || rows->rowCount()!=2){dialog->reject();return;}
            saw_dialog=rows->item(0,0)->checkState()==Qt::Checked && rows->item(1,0)->checkState()==Qt::Checked;
            rows->item(1,0)->setCheckState(Qt::Unchecked);
            auto* button=dialog->findChild<QPushButton*>("applyNamesApply");if(button)button->click();else dialog->reject();
        });
        apply->trigger();QVERIFY(saw_dialog);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().undo_label=="Apply names in the mapping",15000);
        QTRY_VERIFY_WITH_TIMEOUT(model->result && model->result->strict_percent==99.0,15000);
        QCOMPARE(reads.load(),std::size_t{0});QCOMPARE(table->currentIndex().row(),selection.row());
        mapper.session().undo();QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().can_undo,15000);
        QTRY_VERIFY_WITH_TIMEOUT(model->result && model->result->strict_percent==98.0,15000);
        QCOMPARE(reads.load(),std::size_t{0});
        table->setCurrentIndex(model->index(selection.row(), selection.column()));
        auto* fix_button=window->findChild<QPushButton*>("diffApplyNameFix");QVERIFY(fix_button);
        QTRY_VERIFY_WITH_TIMEOUT(table->currentIndex().row()==selection.row() &&
                                 fix_button->isVisible() && fix_button->isEnabled() &&
                                 fix->text()=="At +0x1: the original calls this address _External, your object calls it _ChangedX.",15000);
        bool fixed_row=false;QTimer::singleShot(0,[&]{auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
            auto* rows=dialog->findChild<QTableWidget*>("applyNamesRows");fixed_row=rows && rows->rowCount()==1 && rows->item(0,1)->text()=="0x00402000";
            if(!fixed_row){dialog->reject();return;}dialog->findChild<QPushButton*>("applyNamesApply")->click();});
        fix_button->click();QVERIFY(fixed_row);
        QTRY_VERIFY_WITH_TIMEOUT(model->result && model->result->strict_percent==99.0 && !mapper.session().busy(),15000);
        QCOMPARE(reads.load(),std::size_t{0});
        table->setCurrentIndex(model->index(2,0));
        // The names to apply come from a review that runs after each result; the fix line shows it has arrived.
        QTRY_VERIFY_WITH_TIMEOUT(fix->isVisible() && fix->text().startsWith("At +0x6:"),15000);
        auto* row_action=window->findChild<QAction*>("diffApplyNamesRow");QVERIFY(row_action && row_action->isEnabled());
        bool fixed_second=false;QString second_dialog="no dialog";QTimer::singleShot(0,[&]{auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());if(!dialog)return;
            auto* rows=dialog->findChild<QTableWidget*>("applyNamesRows");fixed_second=rows && rows->rowCount()==1 && rows->item(0,1)->text()=="0x00402004";
            second_dialog=rows?QString("%1 rows").arg(rows->rowCount()):QString("no rows");
            for(int n=0;rows&&n<rows->rowCount();++n)second_dialog+=", "+(rows->item(n,1)?rows->item(n,1)->text():QString("?"));
            if(!fixed_second){dialog->reject();return;}dialog->findChild<QPushButton*>("applyNamesApply")->click();});
        row_action->trigger();
        QVERIFY2(fixed_second,qPrintable(QString("%1; selected row %2 of %3, result %4%").arg(second_dialog).arg(table->currentIndex().row())
            .arg(model->rowCount()).arg(model->result?model->result->strict_percent:-1)));
        QTRY_VERIFY_WITH_TIMEOUT(model->result && model->result->strict_percent==100.0 && !mapper.session().busy(),15000);
        QCOMPARE(reads.load(),std::size_t{0});
        mapper.session().undo();QTRY_VERIFY_WITH_TIMEOUT(model->result && model->result->strict_percent==99.0 && !mapper.session().busy(),15000);
    }
    void rows_keep_line_numbers_in_a_column_and_mark_both_ends_of_a_branch()
    {
        auto result = std::make_shared<diff::Result>();
        diff::Row jump, land;
        jump.target = diff::Line{0, 2, {{"jz", diff::TokenKind::Mnemonic}}};
        jump.target->branch_row = 1;
        jump.base = jump.target;
        jump.base->source_line = 1234;
        land.target = diff::Line{2, 1, {{"ret", diff::TokenKind::Mnemonic}}};
        land.base = land.target;
        land.base->source_line = 7;
        result->rows = {jump, land};
        result->row_count = 2;
        DiffModel model;
        model.install(result);
        QCOMPARE(model.line_digits(0), 0);
        QCOMPARE(model.line_digits(1), 4);
        QVERIFY(model.has_branch_targets(0));
        QCOMPARE(model.branch_source(1, 0), std::optional<int>(0));
        QVERIFY(!model.branch_source(0, 0));
    }
    void each_jump_destination_has_its_own_colour_on_both_sides()
    {
        auto result = std::make_shared<diff::Result>();
        const auto row_with = [](std::uint32_t at, std::optional<std::uint32_t> branch) {
            diff::Row row;
            row.target = diff::Line{at, 2, {{"jz", diff::TokenKind::Mnemonic}}};
            row.target->branch_row = branch;
            row.base = row.target;
            return row;
        };
        // Row 0 jumps to row 2 and row 1 to row 3. Row 4 goes to row 2 too.
        result->rows = {row_with(0, 2), row_with(2, 3), row_with(4, {}), row_with(6, {}), row_with(8, 2)};
        result->row_count = 5;
        DiffModel model;
        model.install(result);
        QVERIFY(model.branch_hue(2) >= 0);
        QVERIFY(model.branch_hue(3) >= 0);
        QVERIFY(model.branch_hue(2) != model.branch_hue(3));
        QCOMPARE(model.branch_hue(0), -1);
        // Only the rebuilt side jumps here, and the colour still belongs to this destination.
        result = std::make_shared<diff::Result>(*result);
        result->rows[1].target->branch_row.reset();
        DiffModel one_sided;
        one_sided.install(result);
        QVERIFY(one_sided.branch_hue(3) >= 0);
    }
    void a_differing_bracket_stays_plain_while_a_differing_value_is_coloured()
    {
        const auto painted = [](const char* token, bool differs) {
            auto result = std::make_shared<diff::Result>();
            diff::Row row;
            row.target = diff::Line{0, 1, {{token, diff::TokenKind::Number, differs}}};
            row.base = row.target;
            row.change = diff::Change::Arguments;
            result->rows = {row};
            result->row_count = 1;
            QTableView view;
            DiffModel model;
            model.install(result);
            view.setModel(&model);
            view.setItemDelegate(new DiffDelegate(model, view));
            configure_diff_rows(view);
            view.resize(480, 120);
            view.show();
            if (!QTest::qWaitForWindowExposed(&view)) return QImage{};
            return view.viewport()->grab().toImage();
        };
        for (const auto* punctuation : {"[", "+", "]", ", "}) {
            const auto plain = painted(punctuation, false);
            QVERIFY(!plain.isNull());
            QCOMPARE(painted(punctuation, true), plain);
        }
        QVERIFY(painted("esi", true) != painted("esi", false));
        QVERIFY(painted("0x54", true) != painted("0x54", false));
    }
    void trailing_padding_and_numbered_names_are_told_apart()
    {
        const auto row = [](const char* mnemonic, diff::Change change) {
            diff::Row value;
            value.target = diff::Line{0, 1, {{mnemonic, diff::TokenKind::Mnemonic}}};
            value.change = change;
            return value;
        };
        std::vector<diff::Row> rows{row("ret", diff::Change::Equal), row("nop", diff::Change::TargetOnly), row("int3", diff::Change::TargetOnly)};
        QCOMPARE(trailing_filler_rows(rows), std::size_t(2));
        rows.push_back(row("ret", diff::Change::TargetOnly));
        QCOMPARE(trailing_filler_rows(rows), std::size_t(0));
        diff::Row numbered;
        numbered.change = diff::Change::Arguments;
        numbered.target = diff::Line{0, 4, {{"fmul", diff::TokenKind::Mnemonic}, {"$T43391", diff::TokenKind::Text}}};
        numbered.base = diff::Line{0, 4, {{"fmul", diff::TokenKind::Mnemonic}, {"$T43398", diff::TokenKind::Text}}};
        numbered.target->tokens[1].differs = numbered.base->tokens[1].differs = true;
        std::vector<diff::Row> only{numbered};
        QVERIFY(only_numbered_differences(only));
        numbered.base->tokens[1].text = "_Other";
        only = {numbered};
        QVERIFY(!only_numbered_differences(only));
        QVERIFY(!only_numbered_differences(std::span<const diff::Row>{}));
    }
    void the_sidebar_lists_definitions_not_line_records()
    {
        QTemporaryDir directory;
        testing::DiffFixture fixture(native_path(directory.path()));
        // The /Zd layout: .bf, .lf and .ef are records about the function, not definitions.
        const std::uint8_t code[] = {0x33, 0xc0, 0x40, 0x40, 0x90, 0xc3};
        std::vector<std::byte> out(250);
        const auto put = [&](std::size_t at, std::uint32_t value, unsigned size = 4) {
            for (unsigned n = 0; n < size; ++n) out[at + n] = std::byte(value >> (8 * n));
        };
        put(0, 0x14c, 2); put(2, 1, 2); put(8, 84); put(12, 9);
        const char name[] = ".text";
        for (std::size_t n = 0; n < 5; ++n) out[20 + n] = std::byte(name[n]);
        put(36, 6); put(40, 60); put(48, 66); put(54, 3, 2); put(56, 0x60500020);
        for (std::size_t n = 0; n < 6; ++n) out[60 + n] = std::byte{code[n]};
        const std::uint32_t lines[][2] = {{2, 0}, {2, 1}, {5, 3}};
        for (std::size_t n = 0; n < 3; ++n) { put(66 + n * 6, lines[n][0]); put(70 + n * 6, lines[n][1], 2); }
        const auto symbol = [&](std::uint32_t index, const char* label, std::uint32_t value, std::uint16_t type, std::uint8_t storage, std::uint8_t aux) {
            const auto at = 84 + index * 18;
            for (std::size_t n = 0; label[n]; ++n) out[at + n] = std::byte(label[n]);
            put(at + 8, value); put(at + 12, 1, 2); put(at + 14, type, 2); put(at + 16, storage, 1); put(at + 17, aux, 1);
            return at + 18;
        };
        const auto section = symbol(0, ".text", 0, 0, 3, 1);
        put(section, 6); put(section + 6, 3, 2);
        const auto function = symbol(2, "_f", 0, 0x20, 2, 1);
        put(function, 4); put(function + 4, 6); put(function + 8, 66);
        put(symbol(4, ".bf", 0, 0, 101, 1) + 4, 10, 2);
        symbol(6, ".lf", 3, 0, 101, 0);
        put(symbol(7, ".ef", 6, 0, 101, 1) + 4, 13, 2);
        put(246, 4);
        const auto path = native_path(directory.path()) / "lines.obj";
        { std::ofstream file(path, std::ios::binary); file.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size())); }
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection, Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        window.open_object(text(path.generic_string()));
        auto* list = window->findChild<QListWidget*>("diffSymbols");
        QTRY_VERIFY_WITH_TIMEOUT(list->count() > 0, 15000);
        QStringList shown;
        for (int row = 0; row < list->count(); ++row)
            if (list->item(row)->data(Qt::UserRole).isValid()) shown << list->item(row)->text();
        QCOMPARE(shown, QStringList{"_f"});
    }
    void diff_rows_show_source_lines_only_when_present()
    {
        auto result = std::make_shared<diff::Result>();
        diff::Row row;
        row.target = diff::Line{0, 1, {{"ret", diff::TokenKind::Mnemonic}}};
        row.base = row.target;
        row.base->source_line = 37;
        result->rows = {row};
        result->row_count = 1;
        DiffModel model;
        model.install(result);
        QCOMPARE(model.data(model.index(0, 0), Qt::DisplayRole).toString(), QString("0: ret"));
        QCOMPARE(model.data(model.index(0, 1), Qt::DisplayRole).toString(), QString("0: ret  ; line 37"));
        QVERIFY(model.data(model.index(0, 1), Qt::ToolTipRole).toString().contains("Source line 37."));
    }
    void the_status_bar_counts_differences_the_same_in_every_window()
    {
        const std::vector<int> differences{1, 4};
        QCOMPARE(row_position_text(differences, 4, 9), QString("difference 2 of 2 · row 5 of 9"));
        QCOMPARE(row_position_text(differences, 2, 9), QString("2 differences · row 3 of 9"));
        QCOMPARE(row_position_text({}, -1, 9), QString("no differences"));
        QCOMPARE(row_position_text(differences, 0, 0), QString{});
        auto result = std::make_shared<diff::Result>();
        diff::Row equal, changed;
        equal.target = diff::Line{0, 1, {{"nop", diff::TokenKind::Mnemonic}}};
        changed.target = diff::Line{1, 1, {{"ret", diff::TokenKind::Mnemonic}}};
        changed.change = diff::Change::TargetOnly;
        result->rows = {equal, changed};
        result->row_count = 2;
        DiffModel model;
        QTableView view;
        view.setModel(&model);
        RowPositionLabel label(model, view, "position", nullptr);
        QCOMPARE(label.text(), QString{});
        model.install(result);
        QCOMPARE(label.text(), QString("1 difference"));
        view.setCurrentIndex(model.index(1, 0));
        QCOMPARE(label.text(), QString("difference 1 of 1 · row 2 of 2"));
    }
    void symbols_sort_by_score_and_stepping_can_skip_full_matches()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffRoutingFixture fixture(native_path(directory.path()));
        // This exercises supplied report scores. A live comparison has its own scores and takes precedence.
        QVERIFY(std::filesystem::remove(fixture.image_path));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        QVERIFY(!mapper.session().info().has_image);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols"); QVERIFY(list);
        auto* sort = window->findChild<QAction*>("diffSortByMatch"); QVERIFY(sort);
        sort->setChecked(false);
        window.follow_symbol("entry", "unit");
        window.open_object(text((fixture.package / "objects" / "unit.obj").generic_string()));
        // The first group's rows, which end at the next heading.
        const auto first_group = [list] {
            std::vector<int> rows;
            for (int row = 1; row < list->count() && list->item(row)->data(Qt::UserRole).isValid(); ++row) rows.push_back(row);
            return rows;
        };
        QTRY_VERIFY_WITH_TIMEOUT(first_group().size() >= 3, 15000);
        const auto before = first_group();
        const auto name = [list](int row) { return list->item(row)->toolTip().section("<br>", 0, 0); };
        const QString full_a = name(before[0]), full_b = name(before[1]), low = name(before[2]);
        auto scores = std::make_shared<ReportSymbolScores>();
        auto& unit_scores = scores->units["unit"].by_name;
        unit_scores.insert(full_a, MatchScore{100.0, "matched"});
        unit_scores.insert(full_b, MatchScore{100.0, "incomplete"});
        unit_scores.insert(low, MatchScore{40.0, "differing"});
        auto units = std::make_shared<std::vector<diff::UnitOverview>>();
        units->emplace_back().id = "unit";
        units->back().object_path = "objects/unit.obj";
        window.set_unit_scores(units);
        window.set_match_scores(scores);
        QVERIFY(list->item(first_group()[1])->data(SymbolListDelegate::uncertain_role).toBool());
        auto* next_unmatched = [&]() -> QAction* {
            for (auto* action : window->findChildren<QAction*>()) if (action->text() == "Next below 100%") return action;
            return nullptr;
        }();
        QVERIFY(next_unmatched);
        list->setCurrentRow(first_group()[0]);
        next_unmatched->trigger();
        QCOMPARE(list->currentRow(), first_group()[2]);
        sort->setChecked(true);
        QCOMPARE(list->item(first_group()[0])->data(SymbolListDelegate::score_role).toDouble(), 40.0);
        sort->setChecked(false);
        QCOMPARE(list->item(first_group()[0])->data(SymbolListDelegate::score_role).toDouble(), 100.0);
    }
    void the_symbol_buttons_skip_symbols_at_100_and_alt_down_still_steps_every_symbol()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffRoutingFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols"); QVERIFY(list);
        window->findChild<QAction*>("diffSortByMatch")->setChecked(false);
        window.follow_symbol("entry", "unit");
        window.open_object(text((fixture.package / "objects" / "unit.obj").generic_string()));
        const auto first_group = [list] {
            std::vector<int> rows;
            for (int row = 1; row < list->count() && list->item(row)->data(Qt::UserRole).isValid(); ++row) rows.push_back(row);
            return rows;
        };
        QTRY_VERIFY_WITH_TIMEOUT(first_group().size() >= 3, 15000);
        // Scores set on the rows themselves, with no event in between, so no score arriving later can race them.
        const auto rows = first_group();
        const auto score = [list](int row, double value, bool uncertain) {
            list->item(row)->setData(SymbolListDelegate::score_role, value);
            list->item(row)->setData(SymbolListDelegate::uncertain_role, uncertain);
            list->item(row)->setData(SymbolListDelegate::incomplete_role, false);
        };
        score(rows[0], 40.0, false); score(rows[1], 100.0, true); score(rows[2], 90.0, false);
        auto* previous = window->findChild<QToolButton*>("diffPreviousSymbol");
        auto* next = window->findChild<QToolButton*>("diffNextSymbol");
        QVERIFY(previous && next);
        QCOMPARE(previous->parentWidget(), window->findChild<QWidget*>("diffHeader"));
        // The second row reads 100%. It may change, but it scores 100%, so the buttons pass it.
        list->setCurrentRow(rows[0]);
        next->click();
        QCOMPARE(list->currentRow(), rows[2]);
        previous->click();
        QCOMPARE(list->currentRow(), rows[0]);
        // Alt+Down and Alt+Up keep their meaning: the next and previous symbol, exact or not.
        auto* next_symbol = window.findChild<QAction*>("diffNextSymbolAction");
        auto* previous_symbol = window.findChild<QAction*>("diffPreviousSymbolAction");
        QVERIFY(next_symbol && previous_symbol);
        QCOMPARE(next_symbol->shortcut(), QKeySequence(Qt::ALT | Qt::Key_Down));
        QCOMPARE(previous_symbol->shortcut(), QKeySequence(Qt::ALT | Qt::Key_Up));
        score(rows[0], 40.0, false); score(rows[1], 100.0, false); score(rows[2], 100.0, true);
        list->setCurrentRow(rows[0]);
        next_symbol->trigger();
        QCOMPARE(list->currentRow(), rows[1]);
        next_symbol->trigger();
        QCOMPARE(list->currentRow(), rows[2]);
        previous_symbol->trigger();
        QCOMPARE(list->currentRow(), rows[1]);
        // The buttons say what they step through, and no tooltip names another action's shortcut.
        QCOMPARE(previous->text(), QString("Previous below 100%"));
        QCOMPARE(next->text(), QString("Next below 100%"));
        QVERIFY(next->toolButtonStyle() != Qt::ToolButtonIconOnly);
        for (auto* button : {previous, next}) QVERIFY2(!button->toolTip().contains("Alt+"), qPrintable(button->toolTip()));
        auto* next_difference = window->findChild<QToolButton*>("diffNextDifference");
        auto* previous_difference = window->findChild<QToolButton*>("diffPreviousDifference");
        QVERIFY(next_difference && previous_difference);
        QVERIFY2(next_difference->toolTip().contains("differ") && next_difference->toolTip().contains("(Ctrl+Down)"), qPrintable(next_difference->toolTip()));
        QVERIFY2(previous_difference->toolTip().contains("differ") && previous_difference->toolTip().contains("(Ctrl+Up)"), qPrintable(previous_difference->toolTip()));
        // The View menu has the same two steps, next to the other symbol steps, and no not exact step.
        QAction *next_below = nullptr, *previous_below = nullptr;
        for (auto* action : window->findChild<QMenu*>("diffViewMenu")->actions()) {
            QVERIFY2(!action->text().contains("not exact"), qPrintable(action->text()));
            if (action->text() == "Next below 100%") next_below = action;
            if (action->text() == "Previous below 100%") previous_below = action;
        }
        QVERIFY(next_below && previous_below);
        score(rows[0], 40.0, false); score(rows[1], 100.0, true); score(rows[2], 90.0, false);
        list->setCurrentRow(rows[0]);
        next_below->trigger();
        QCOMPARE(list->currentRow(), rows[2]);
        previous_below->trigger();
        QCOMPARE(list->currentRow(), rows[0]);
        // At the ends of the list, and when every symbol scores 100%, the status bar says why nothing happened.
        for (int row = 0; row < list->count(); ++row)
            if (list->item(row)->data(Qt::UserRole).isValid() || list->item(row)->data(SymbolListDelegate::original_symbol_role).isValid())
                score(row, 100.0, false);
        score(rows[1], 40.0, false);
        list->setCurrentRow(rows[1]);
        next->click();
        QCOMPARE(list->currentRow(), rows[1]);
        QCOMPARE(window->statusBar()->currentMessage(), QString("Every symbol after this one scores 100%."));
        previous->click();
        QCOMPARE(list->currentRow(), rows[1]);
        QCOMPARE(window->statusBar()->currentMessage(), QString("Every symbol before this one scores 100%."));
        score(rows[1], 100.0, false);
        next->click();
        QCOMPARE(list->currentRow(), rows[1]);
        QCOMPARE(window->statusBar()->currentMessage(), QString("Every symbol in the list scores 100%."));
    }
    void below_100_steps_have_keys_and_say_why_at_the_end()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffRoutingFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols"); QVERIFY(list);
        window->findChild<QAction*>("diffSortByMatch")->setChecked(false);
        window.follow_symbol("entry", "unit");
        window.open_object(text((fixture.package / "objects" / "unit.obj").generic_string()));
        const auto first_group = [list] {
            std::vector<int> rows;
            for (int row = 1; row < list->count() && list->item(row)->data(Qt::UserRole).isValid(); ++row) rows.push_back(row);
            return rows;
        };
        QTRY_VERIFY_WITH_TIMEOUT(first_group().size() >= 3, 15000);
        const auto rows = first_group();
        const auto score = [list](int row, double value, bool uncertain) {
            list->item(row)->setData(SymbolListDelegate::score_role, value);
            list->item(row)->setData(SymbolListDelegate::uncertain_role, uncertain);
            list->item(row)->setData(SymbolListDelegate::incomplete_role, false);
        };
        auto* next_button = window->findChild<QToolButton*>("diffNextSymbol");
        auto* previous_button = window->findChild<QToolButton*>("diffPreviousSymbol");
        auto* next = window->findChild<QAction*>("diffNextUnmatchedSymbol");
        auto* previous = window->findChild<QAction*>("diffPreviousUnmatchedSymbol");
        QVERIFY(next_button && previous_button && next && previous);
        QVERIFY(!window->findChild<QAction*>("diffNextSymbolThatIsNotExactAction"));
        QVERIFY(!window->findChild<QAction*>("diffPreviousSymbolThatIsNotExactAction"));
        // Ctrl steps through differences and Alt through symbols; Ctrl+Shift steps to the next symbol below 100%.
        QCOMPARE(next->shortcut(), QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_Down));
        QCOMPARE(previous->shortcut(), QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_Up));
        QVERIFY2(next_button->toolTip().contains("(Ctrl+Shift+Down)"), qPrintable(next_button->toolTip()));
        QVERIFY2(previous_button->toolTip().contains("(Ctrl+Shift+Up)"), qPrintable(previous_button->toolTip()));
        // The keys do what the header buttons do, from the same place.
        window->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(window.data()));
        score(rows[0], 40.0, false); score(rows[1], 100.0, false); score(rows[2], 90.0, false);
        list->setCurrentRow(rows[0]);
        next_button->click();
        const auto by_button = list->currentRow();
        list->setCurrentRow(rows[0]);
        list->setFocus();
        QSignalSpy keyed(next, &QAction::triggered);
        QTest::keySequence(window.data(), next->shortcut());
        QCOMPARE(keyed.count(), 1);
        QCOMPARE(list->currentRow(), by_button);
        QCOMPARE(list->currentRow(), rows[2]);
        previous_button->click();
        const auto back_by_button = list->currentRow();
        list->setCurrentRow(rows[2]);
        QSignalSpy keyed_back(previous, &QAction::triggered);
        QTest::keySequence(window.data(), previous->shortcut());
        QCOMPARE(keyed_back.count(), 1);
        QCOMPARE(list->currentRow(), back_by_button);
        QCOMPARE(list->currentRow(), rows[0]);
        // At the end of the list, below 100% says why it did not move.
        auto* below = next;
        auto* above = previous;
        for (int row = 0; row < list->count(); ++row)
            if (list->item(row)->data(Qt::UserRole).isValid() || list->item(row)->data(SymbolListDelegate::original_symbol_role).isValid())
                score(row, 100.0, false);
        score(rows[1], 40.0, false);
        list->setCurrentRow(rows[1]);
        window->statusBar()->clearMessage();
        below->trigger();
        QCOMPARE(list->currentRow(), rows[1]);
        QCOMPARE(window->statusBar()->currentMessage(), QString("Every symbol after this one scores 100%."));
        above->trigger();
        QCOMPARE(list->currentRow(), rows[1]);
        QCOMPARE(window->statusBar()->currentMessage(), QString("Every symbol before this one scores 100%."));
        score(rows[1], 100.0, true);
        below->trigger();
        QCOMPARE(list->currentRow(), rows[1]);
        QCOMPARE(window->statusBar()->currentMessage(), QString("Every symbol in the list scores 100%."));
        // A 100% that may change still scores 100%, so below 100% passes it.
        window->statusBar()->clearMessage();
        list->setCurrentRow(rows[0]);
        next->trigger();
        QCOMPARE(list->currentRow(), rows[0]);
        QCOMPARE(window->statusBar()->currentMessage(), QString("Every symbol in the list scores 100%."));
        const auto listed = [list] {
            std::vector<int> found;
            for (int row = 0; row < list->count(); ++row)
                if (list->item(row)->data(Qt::UserRole).isValid() || list->item(row)->data(SymbolListDelegate::original_symbol_role).isValid())
                    found.push_back(row);
            return found;
        };
        const auto everything = listed();
        // A filter leaves out the symbols it does not match, so a step and its message count only the symbols listed.
        auto* filter = window->findChild<QLineEdit*>("diffSymbolFilter");
        QVERIFY(filter);
        filter->setText(list->item(rows[2])->text());
        const auto filtered = listed();
        QVERIFY(!filtered.empty());
        QVERIFY(filtered.size() < everything.size());
        for (const auto row : filtered) score(row, 100.0, false);
        list->setCurrentRow(filtered.front());
        window->statusBar()->clearMessage();
        below->trigger();
        QCOMPARE(list->currentRow(), filtered.front());
        QCOMPARE(window->statusBar()->currentMessage(), QString("Every symbol in the list scores 100%."));
        filter->clear();
        // With no current row and no row marked as shown, a backward step starts from the end of the list.
        const auto all = listed();
        QVERIFY(all.size() >= 3);
        for (const auto row : all) score(row, 100.0, false);
        score(all[0], 40.0, false); score(all[all.size() - 2], 40.0, false);
        for (int row = 0; row < list->count(); ++row) list->item(row)->setData(SymbolListDelegate::displayed_role, false);
        list->setCurrentRow(-1);
        QCOMPARE(list->currentRow(), -1);
        window->statusBar()->clearMessage();
        above->trigger();
        QCOMPARE(list->currentRow(), all[all.size() - 2]);
        list->setCurrentRow(-1);
        below->trigger();
        QCOMPARE(list->currentRow(), all[0]);
        list->setCurrentRow(-1);
        previous->trigger();
        QCOMPARE(list->currentRow(), all[all.size() - 2]);
    }
    void a_discarded_comdat_copy_and_a_marked_row_keep_their_own_words_and_no_score()
    {
        const auto report = nlohmann::json::parse(R"({
            "units": [{"id": "a", "name": "code/a"}, {"id": "b", "name": "code/b"}],
            "symbols": [
                {"unit_id": "b", "name": "?get@Foo@@QBEHXZ", "state": "discarded-duplicate", "discarded_duplicate": true, "owner_module_id": "mod-a", "strict_percent": null, "analysis_complete": true, "extent_confirmed": true},
                {"unit_id": "a", "name": "?get@Foo@@QBEHXZ", "base_name": "?get@Foo@@QBEHXZ", "state": "exact", "strict_percent": 100.0, "analysis_complete": true, "extent_confirmed": true, "symbol_id": "get"},
                {"unit_id": "b", "name": "?editor@@3HA", "state": "not-in-original", "own": true, "strict_percent": null, "analysis_complete": true, "extent_confirmed": true}
            ]})");
        ReportSymbolScores scores;
        read_report_symbol_scores(report, scores);
        // The copy b keeps is no score of b's and does not make b the owner, though its row comes first.
        QCOMPARE(scores.units["b"].by_name["?get@Foo@@QBEHXZ"].state, QString("discarded-duplicate"));
        QVERIFY(!scores.units["b"].by_name["?get@Foo@@QBEHXZ"].strict);
        QCOMPARE(scores.owners["?get@Foo@@QBEHXZ"].unit_id, QString("a"));
        QCOMPARE(scores.units["b"].by_name["?editor@@3HA"].state, QString("not-in-original"));
        QVERIFY(!scores.owners.contains("?editor@@3HA"));
        // Their own words, quiet like other rows that are not findings.
        QCOMPARE(state_label("discarded-duplicate"), QString("discarded COMDAT copy"));
        QCOMPARE(state_label("not-in-original", StateSides::LinkedExe), QString("not in the original"));
        QCOMPARE(state_tone("discarded-duplicate", ui::TextTone::Differs), ui::TextTone::Muted);
        QCOMPARE(state_tone("not-in-original", ui::TextTone::Differs), ui::TextTone::Muted);
    }
    void a_report_row_scores_only_the_unit_it_was_compared_in()
    {
        const auto report = nlohmann::json::parse(R"({
            "units": [{"id": "a", "name": "code/a"}, {"id": "b", "name": "code/b"}],
            "symbols": [
                {"unit_id": "a", "name": "shared", "base_name": "shared", "state": "exact", "strict_percent": 100.0, "analysis_complete": true, "extent_confirmed": true, "symbol_id": "s"},
                {"unit_id": "a", "name": "shared", "base_name": "shared", "state": "size-diff", "strict_percent": 33.0, "analysis_complete": true, "extent_confirmed": true, "derived": true},
                {"unit_id": "b", "name": "shared", "state": "base-only", "strict_percent": 0.0, "analysis_complete": true, "extent_confirmed": true},
                {"unit_id": "b", "name": "extra", "state": "base-only", "strict_percent": 0.0, "analysis_complete": true, "extent_confirmed": true},
                {"unit_id": "b", "name": "later", "state": "target-only", "strict_percent": 0.0, "analysis_complete": true, "extent_confirmed": true, "symbol_id": "later-id"},
                {"unit_id": "b", "name": "jpt_1", "state": "target-only", "disposition": "view", "strict_percent": 0.0, "analysis_complete": true, "extent_confirmed": true, "symbol_id": "view-id"}
            ]})");
        ReportSymbolScores scores;
        read_report_symbol_scores(report, scores);
        QCOMPARE(*scores.units["a"].by_name["shared"].strict, 100.0);
        QVERIFY(!scores.units["b"].by_name["shared"].strict);
        QCOMPARE(scores.units["b"].by_name["shared"].state, QString("base-only"));
        QCOMPARE(scores.owners["shared"].unit_name, QString("code/a"));
        QCOMPARE(*scores.owners["shared"].score.strict, 100.0);
        QVERIFY(!scores.owners.contains("extra"));
        QCOMPARE(scores.units["b"].original_only.size(), std::size_t(1));
        QCOMPARE(scores.units["b"].original_only[0].id, QString("later-id"));
    }
    void a_report_pairs_a_compilers_numbers_in_the_list()
    {
        const auto report = nlohmann::json::parse(R"({
            "units": [{"id": "a", "name": "code/a", "numbered_links": [{"name": "$T40", "base_name": "$T1"}]}, {"id": "b", "name": "code/b"}],
            "symbols": [
                {"unit_id": "a", "name": "$T40", "base_name": "$T1", "state": "exact", "pairing_rule": "link", "strict_percent": 100.0, "analysis_complete": true, "extent_confirmed": true, "symbol_id": "table"},
                {"unit_id": "a", "name": "$T7", "state": "incomplete", "numbered_unpaired": true, "strict_percent": 0.0, "analysis_complete": false, "extent_confirmed": false, "symbol_id": "unpaired"},
                {"unit_id": "a", "name": "$T8", "state": "base-only", "strict_percent": 0.0, "analysis_complete": true, "extent_confirmed": true, "linked": {"rva": 4096, "state": "matched", "symbol_name": "$T40", "unmapped": false}},
                {"unit_id": "b", "name": "$T1", "state": "exact", "strict_percent": 50.0, "analysis_complete": true, "extent_confirmed": true, "symbol_id": "other"}
            ]})");
        ReportSymbolScores scores;
        read_report_symbol_scores(report, scores);
        const auto& a = scores.units["a"];
        // Listed under the name the object has, and it opens as the mapped symbol.
        QCOMPARE(*a.by_name["$T1"].strict, 100.0);
        QCOMPARE(a.linked["$T1"], QString("table"));
        QCOMPARE(a.rebuilt_names.at("$T40"), std::string("$T1"));
        // A number nothing leads to has nothing to say which one it is: it's on the mapping's side.
        QVERIFY(!a.by_name.contains("$T7"));
        QCOMPARE(a.original_only.size(), std::size_t(1));
        QCOMPARE(a.original_only[0].id, QString("unpaired"));
        // Rebuilt, with a link that went elsewhere: that says where.
        QCOMPARE(a.elsewhere["$T8"].rva, std::uint32_t(4096));
        QCOMPARE(a.elsewhere["$T8"].symbol, QString("$T40"));
        QCOMPARE(a.by_name["$T8"].state, QString("base-only"));
        // A number means nothing outside its own object.
        QVERIFY(!scores.owners.contains("$T1"));
    }
    void a_numbered_row_opens_what_links_paired()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        // The entry pushes a cleanup. The original numbers it 70, and this object 8.
        std::vector<std::byte> bytes(std::filesystem::file_size(fixture.image_path));
        {
            std::ifstream input(fixture.image_path, std::ios::binary);
            input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        const auto code = [](std::initializer_list<unsigned> values) {
            std::vector<std::byte> out;
            for (const auto value : values) out.push_back(std::byte(value));
            return out;
        };
        const auto entry = code({0x68, 0x10, 0x10, 0x40, 0x00, 0xc3}), cleanup = code({0x33, 0xc0, 0xc3});
        std::ranges::copy(entry, bytes.begin() + 0x200);
        std::ranges::copy(cleanup, bytes.begin() + 0x210);
        {
            std::ofstream output(fixture.image_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        auto project = create_project(parse_pe(bytes), "Numbered", "original.exe");
        const auto section_id = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
        project.modules = fixture.project.modules;
        project.contributions = {{"code", "unit", section_id, Rva{0x1000}, 0x20, SectionKind::Code, 1}};
        project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
            {"later", "$L70", {}, "code", Rva{0x1010}, SymbolBinding::Local, SymbolKind::Function, 3}};
        project.references = {{"field", "code", Rva{0x1001}, RelocationKind::Dir32, "later", 0, Rva{0x1010}}};
        const auto root = native_path(directory.path()) / "numbered";
        save_project_new(project, root);
        // The object has a $L70 too, which is some other definition: its numbers are its own.
        testing::codeview::Bytes object_body, cleanups;
        for (const auto value : {0x68u, 0u, 0u, 0u, 0u, 0xc3u}) object_body.u(value, 1);
        for (const auto value : {0x33u, 0xc0u, 0xc3u, 0x33u, 0xc9u, 0xc3u}) cleanups.u(value, 1);
        testing::PdbDiffFixture::write(fixture.object_path, testing::codeview::coff(
            {{".text", object_body, 0x60500020, {{1, 1, 6}}}, {".text$x", cleanups, 0x60500020, {}}},
            {{"Entry", 0, 1, 2, 0x20}, {"$L8", 0, 2, 6}, {"$L70", 3, 2, 6}}));
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* left = window->findChild<QLabel*>("diffTargetName");
        auto* right = window->findChild<QLabel*>("diffBaseName");
        auto* rebuilt_only = window->findChild<QLabel*>("diffChipRebuiltOnly");
        QVERIFY(left && right && rebuilt_only);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_COMPARE_WITH_TIMEOUT(right->text(), QString("Entry"), 15000);
        // Following the mapped symbol lands on what the entry refers to, not on the object's $L70.
        window.follow_symbol("later", "unit");
        QTRY_COMPARE_WITH_TIMEOUT(right->text(), QString("$L8"), 15000);
        QCOMPARE(left->text(), QString("$L70"));
        QVERIFY(!rebuilt_only->isVisibleTo(window));
    }
    void padding_after_data_is_left_out_of_the_windows_score()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        std::vector<std::byte> bytes(std::filesystem::file_size(fixture.image_path));
        {
            std::ifstream input(fixture.image_path, std::ios::binary);
            input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        for (const auto n : {0u, 1u, 2u, 3u}) bytes[testing::SyntheticPe::at(0x2100) + n] = std::byte(n + 1);
        {
            std::ofstream output(fixture.image_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        auto project = create_project(parse_pe(bytes), "Padded", "original.exe");
        const auto section_id = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x2000; })->id;
        project.modules = fixture.project.modules;
        project.contributions = {{"named-data", "unit", section_id, Rva{0x2100}, 4, SectionKind::ReadOnlyData, 1}};
        project.symbols = {{"named", "_named", {}, "named-data", Rva{0x2100}, SymbolBinding::External, SymbolKind::Data, 4}};
        const auto root = native_path(directory.path()) / "padded";
        save_project_new(project, root);
        // Aligned to 8, so the next symbol can't start any sooner.
        testing::codeview::Bytes data;
        for (const auto value : {1u, 2u, 3u, 4u, 0u, 0u, 0u, 0u, 9u, 9u, 9u, 9u}) data.u(value, 1);
        testing::PdbDiffFixture::write(fixture.object_path, testing::codeview::coff(
            {{".rdata", data, 0x40400040, {}}}, {{"_named", 0, 1, 2}, {"_next", 8, 1, 2}}));
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        window.follow_symbol("named", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* explain = window->findChild<QPlainTextEdit*>("diffExplain");
        QVERIFY(status && explain);
        QTRY_VERIFY2_WITH_TIMEOUT(explain->toPlainText().contains("4 zero bytes of padding past the mapped size"), qPrintable(explain->toPlainText()), 15000);
        QVERIFY2(status->text().contains("100.00% strict"), qPrintable(status->text()));
        // Leaving padding out doesn't prove where a name ends.
        QVERIFY2(status->text().contains("size unconfirmed"), qPrintable(status->text()));
    }
    void the_details_give_a_note_about_a_row_once()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        std::vector<std::byte> bytes(std::filesystem::file_size(fixture.image_path));
        {
            std::ifstream input(fixture.image_path, std::ios::binary);
            input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        // An RTTI class hierarchy descriptor whose attributes differ in the repeated-base flag.
        for (unsigned n = 0; n < 16; ++n) bytes[testing::SyntheticPe::at(0x2100) + n] = std::byte(n == 4 ? 1 : n == 8 ? 3 : 0);
        {
            std::ofstream output(fixture.image_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        auto project = create_project(parse_pe(bytes), "Flag", "original.exe");
        project.schema_version = 3;
        project.required_features["toolchain"] = 1;
        project.toolchain = "msvc6";
        const auto section_id = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x2000; })->id;
        project.modules = fixture.project.modules;
        project.contributions = {{"record-data", "unit", section_id, Rva{0x2100}, 16, SectionKind::ReadOnlyData, 4}};
        project.symbols = {{"record", "??_R3Child@@8", {}, "record-data", Rva{0x2100}, SymbolBinding::External, SymbolKind::Data, 16}};
        const auto root = native_path(directory.path()) / "flag";
        save_project_new(project, root);
        testing::codeview::Bytes data;
        for (unsigned n = 0; n < 16; ++n) data.u(n == 4 ? 5u : n == 8 ? 3u : 0u, 1);
        testing::PdbDiffFixture::write(fixture.object_path, testing::codeview::coff(
            {{".rdata", data, 0x40300040, {}}}, {{"??_R3Child@@8", 0, 1, 2}}));
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        window.follow_symbol("record", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* explain = window->findChild<QPlainTextEdit*>("diffExplain");
        auto* rows = window->findChild<QTableView*>("diffRows");
        QVERIFY(explain && rows);
        const QString note = "Only value 4 differs";
        QTRY_VERIFY2_WITH_TIMEOUT(explain->toPlainText().contains(note), qPrintable(explain->toPlainText()), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        rows->setCurrentIndex({});
        rows->setCurrentIndex(rows->model()->index(0, 0));
        // The details of the selected row start with its bytes.
        QTRY_VERIFY2_WITH_TIMEOUT(explain->toPlainText().startsWith("Original: "), qPrintable(explain->toPlainText()), 15000);
        QVERIFY2(explain->toPlainText().count(note) == 1, qPrintable(explain->toPlainText()));
    }
    void a_symbol_the_object_lacks_names_its_module_and_not_the_objects_id()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto project = fixture.project; project.schema_version = 2;
        project.contributions.push_back({"later-code", "unit", project.contributions[0].section_id, Rva{0x1010}, 6, SectionKind::Code, 1});
        project.symbols.push_back({"later", "Later", {}, "later-code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6});
        // The module's object has an ID of its own.
        project.comparison_units = {{"unit-main", "unit", "Unit main", "unit.obj", {}, {}, {}}};
        const auto root = native_path(directory.path()) / "own-id";
        save_project_new(project, root);
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* original_only = window->findChild<QLabel*>("diffChipOriginalOnly");
        auto* status = window->findChild<QLabel*>("diffStatus");
        QVERIFY(original_only && status);
        // No project-wide scores yet: the window finds the module in the mapping.
        window.follow_symbol("later", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(original_only->isVisibleTo(window), 15000);
        QVERIFY2(original_only->toolTip().contains("to module Unit.") && !original_only->toolTip().contains("unit-main"),
                 qPrintable(original_only->toolTip()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("Module Unit owns it"), qPrintable(status->text()), 15000);
        QVERIFY2(!status->text().contains("unit-main"), qPrintable(status->text()));
    }
    void the_symbol_buttons_start_from_the_symbol_follow_displays()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto project = fixture.project; project.schema_version = 2;
        project.contributions[0].size = 0x20;
        project.symbols = {{"first", "First", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
            {"middle", "Middle", {}, "code", Rva{0x1008}, SymbolBinding::External, SymbolKind::Function, 6},
            {"last", "Last", {}, "code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6}};
        const auto root = native_path(directory.path()) / "three";
        save_project_new(project, root);
        std::vector<std::byte> body(18, std::byte{0xc3});
        Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
        std::vector<Symbol> defined{{"first", "First", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
            {"middle", "Middle", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 6}, 6},
            {"last", "Last", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 12}, 6}};
        const auto artifact = emit_coff(ExportPlan({section}, std::move(defined), {}));
        {
            std::ofstream output(fixture.object_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(artifact.bytes.data()), static_cast<std::streamsize>(artifact.bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols");
        auto* previous = window->findChild<QToolButton*>("diffPreviousSymbol");
        auto* next = window->findChild<QToolButton*>("diffNextSymbol");
        QVERIFY(list && previous && next);
        window->findChild<QAction*>("diffSortByMatch")->setChecked(false);
        const auto row_of = [list](const QString& name) {
            for (int row = 0; row < list->count(); ++row) if (list->item(row)->text() == name) return row;
            return -1;
        };
        const auto marked = [list] {
            for (int row = 0; row < list->count(); ++row) if (list->item(row)->data(SymbolListDelegate::displayed_role).toBool()) return row;
            return -1;
        };
        // None of the three is exact, so each button stops at the next one from the symbol Follow shows.
        const auto not_exact = [&] {
            for (const auto* name : {"First", "Middle", "Last"}) {
                auto* item = list->item(row_of(name));
                item->setData(SymbolListDelegate::score_role, 40.0);
                item->setData(SymbolListDelegate::uncertain_role, false);
                item->setData(SymbolListDelegate::incomplete_role, false);
            }
        };
        window.follow_symbol("middle", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(row_of("Last") > 0 && marked() == row_of("Middle"), 15000);
        QCOMPARE(list->currentRow(), -1);
        not_exact();
        previous->click();
        QCOMPARE(list->currentRow(), row_of("First"));
        // Back to Follow showing the middle one, with no row chosen.
        list->setCurrentRow(-1);
        window.follow_symbol("middle", "unit");
        QTRY_VERIFY_WITH_TIMEOUT(row_of("Last") > 0 && marked() == row_of("Middle") && list->currentRow() == -1, 15000);
        not_exact();
        next->click();
        QCOMPARE(list->currentRow(), row_of("Last"));
    }
    void a_definition_with_nothing_to_compare_says_so_instead_of_keeping_the_last_one()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto project = fixture.project; project.schema_version = 2;
        project.contributions.push_back({"later-code", "unit", project.contributions[0].section_id, Rva{0x1010}, 6, SectionKind::Code, 1});
        project.symbols.push_back({"later", "Later", {}, "later-code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6});
        const auto root = native_path(directory.path()) / "one-sided";
        save_project_new(project, root);
        // The object has what the mapping has at the start, and one more function.
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3},
            std::byte{0x33}, std::byte{0xc0}, std::byte{0xc3}};
        Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
        std::vector<Symbol> defined{{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
            {"extra", "Extra", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 6}, 3}};
        const auto artifact = emit_coff(ExportPlan({section}, std::move(defined), {}));
        {
            std::ofstream output(fixture.object_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(artifact.bytes.data()), static_cast<std::streamsize>(artifact.bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols");
        auto* score = window->findChild<QLabel*>("diffScore");
        auto* left = window->findChild<QLabel*>("diffTargetName");
        auto* right = window->findChild<QLabel*>("diffBaseName");
        auto* rebuilt_only = window->findChild<QLabel*>("diffChipRebuiltOnly");
        auto* original_only = window->findChild<QLabel*>("diffChipOriginalOnly");
        auto* banner = window->findChild<QWidget*>("diffBanner");
        auto* rows = window->findChild<QTableView*>("diffRows");
        QVERIFY(list && score && left && right && rebuilt_only && original_only && banner && rows);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_COMPARE_WITH_TIMEOUT(score->text(), QString("100.00%"), 15000);
        QCOMPARE(left->text(), QString("Entry"));
        const auto select = [&](const QString& name) {
            for (int row = 0; row < list->count(); ++row)
                if (list->item(row)->text() == name) { list->setCurrentRow(row); return true; }
            return false;
        };
        // In the object and not in the mapping: its own rows, no score and no complaint.
        QVERIFY(select("Extra"));
        QTRY_VERIFY_WITH_TIMEOUT(rebuilt_only->isVisibleTo(window), 15000);
        // Only what is known: nothing is paired with it. "Not in the original" is a mark you set.
        QCOMPARE(rebuilt_only->text(), QString("no pair"));
        QCOMPARE(left->text(), QString("No pair"));
        // The list may refill while the comparison lands, so the row is found again by its name.
        const auto extra_row = [&]() -> QListWidgetItem* {
            for (int row = 0; row < list->count(); ++row)
                if (list->item(row)->text() == "Extra") return list->item(row);
            return nullptr;
        };
        QTRY_VERIFY_WITH_TIMEOUT(extra_row() && extra_row()->data(SymbolListDelegate::note_role).toString() == "no pair", 15000);
        for (const auto& said : {rebuilt_only->toolTip(), extra_row()->toolTip()})
            QVERIFY2(!said.contains("not in the original", Qt::CaseInsensitive) && !said.contains("no such symbol"), qPrintable(said));
        QCOMPARE(right->text(), QString("Extra"));
        QVERIFY(score->text().isEmpty());
        QVERIFY(!banner->isVisibleTo(window));
        QVERIFY(rows->model()->rowCount() > 0);
        QVERIFY(rows->model()->index(0, 0).data(Qt::DisplayRole).toString().isEmpty());
        QVERIFY(!rows->model()->index(0, 1).data(Qt::DisplayRole).toString().isEmpty());
        // Coming back shows the pair again.
        QVERIFY(select("Entry"));
        QTRY_COMPARE_WITH_TIMEOUT(score->text(), QString("100.00%"), 15000);
        QVERIFY(!rebuilt_only->isVisibleTo(window));
        // In the mapping and not in the object: the original's rows, and no 0%.
        window.follow_symbol("later", "unit");
        QTRY_VERIFY_WITH_TIMEOUT(original_only->isVisibleTo(window), 15000);
        QCOMPARE(left->text(), QString("Later"));
        QCOMPARE(right->text(), QString("Not in this object"));
        QCOMPARE(original_only->text(), QString("not in your object"));
        const auto object_name = text(fixture.object_path.filename().generic_string());
        QCOMPARE(original_only->toolTip(),
                 QString("%1 does not define Later. The mapping gives Later to module Unit. It may be in another object.").arg(object_name));
        const auto heading = [&] {
            for (int row = 0; row < list->count(); ++row)
                if (list->item(row)->data(SymbolListDelegate::section_role).toBool() && list->item(row)->text().contains("in this object")) return list->item(row)->text();
            return QString{};
        };
        // A report that lists what the module owns and the object lacks heads its own group.
        auto report_scores = std::make_shared<ReportSymbolScores>();
        read_report_symbol_scores(nlohmann::json::parse(R"({"units": [{"id": "unit", "name": "unit"}], "symbols": [
            {"unit_id": "unit", "name": "Later", "state": "target-only", "strict_percent": 0.0, "analysis_complete": true, "extent_confirmed": true, "symbol_id": "later"}]})"),
            *report_scores);
        window.set_match_scores(report_scores);
        QTRY_VERIFY_WITH_TIMEOUT(!heading().isEmpty(), 15000);
        QVERIFY2(heading().contains("Not in this object") && !heading().contains("original"), qPrintable(heading()));
        QVERIFY(score->text().isEmpty());
        QVERIFY(rows->model()->rowCount() > 0);
        // A selection that really fails leaves nothing of the last comparison on screen.
        auto* target = window->findChild<QLineEdit*>("diffTargetSelector"); QVERIFY(target);
        target->setText("NoSuchSymbol"); QTest::keyClick(target, Qt::Key_Return);
        QTRY_COMPARE_WITH_TIMEOUT(left->text(), QString("No symbol selected"), 15000);
        QVERIFY(banner->isVisibleTo(window));
        QCOMPARE(rows->model()->rowCount(), 0);
        QVERIFY(score->text().isEmpty());
        QVERIFY(!mapper.session().info().dirty);
    }
    void the_window_names_the_original_and_your_object()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        const auto root = native_path(directory.path()) / "named";
        save_project_new(fixture.project, root);
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        // The sides by name, never target and base.
        QStringList labels;
        for (auto* label : window->findChildren<QLabel*>()) labels.push_back(label->text());
        QVERIFY(!labels.contains("Target") && !labels.contains("Base"));
        // The header's own labels, beside the names of the two sides: the Options window has a "Your object" heading too.
        auto* header = window->findChild<QWidget*>("diffBaseFile")->parentWidget();
        QCOMPARE(window->findChild<QWidget*>("diffTargetName")->parentWidget(), header);
        QStringList header_labels;
        for (auto* label : header->findChildren<QLabel*>(Qt::FindDirectChildrenOnly)) header_labels.push_back(label->text());
        QVERIFY2(header_labels.contains("Original") && header_labels.contains("Your object"), qPrintable(header_labels.join(", ")));
        QCOMPARE(window->findChild<QPushButton*>("chooseDiffObject")->text(), QString("Your object…"));
        QCOMPARE(window->findChild<QPushButton*>("diffBannerObject")->text(), QString("Your object…"));
        // An object is what was a unit.
        QCOMPARE(window->findChild<QTabBar*>("diffSidebarTabs")->tabText(1), QString("Objects"));
        QCOMPARE(window->findChild<QPushButton*>("diffUnitsCompare")->text(), QString("Compare everything"));
        QStringList menus;
        for (auto* action : window->menuBar()->actions()) menus.push_back(action->text());
        QVERIFY2(menus.contains("Build") && !menus.contains("Unit"), qPrintable(menus.join(", ")));
        QCOMPARE(window->findChild<QPushButton*>("diffManageMasks")->text(), QString("Masks…"));
        QCOMPARE(window->findChild<QPushButton*>("chooseDiffPackage")->text(), QString("Open export package…"));
        // The reasons a score may change gather in one indicator beside the score. A section difference stays a pill.
        QVERIFY(window->findChild<QLabel*>("diffMayChange"));
        QVERIFY(!window->findChild<QLabel*>("diffChipIncomplete") && !window->findChild<QLabel*>("diffChipNumbered"));
        QCOMPARE(window->findChild<QLabel*>("diffChipStorage")->text(), QString("section differs"));
        auto* rows = window->findChild<QTableView*>("diffRows"); QVERIFY(rows);
        QVERIFY(rows->model()->headerData(0, Qt::Horizontal).toString().startsWith("Original"));
        QVERIFY(rows->model()->headerData(1, Qt::Horizontal).toString().startsWith("Your object"));
    }
    void a_row_paired_through_an_old_name_opens_the_pair()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        // The mapping renamed Entry and keeps the old name as an alias. The object still uses the old name.
        auto project = fixture.project; project.schema_version = 2;
        project.symbols.front().name = "Renamed";
        const auto table = [&](const std::string& path, std::vector<std::string> header) -> CsvDocument& {
            for (auto& existing : project.extra_tables) if (existing.path == path) return existing;
            return project.extra_tables.emplace_back(CsvDocument{path, std::move(header), {}});
        };
        table("sources.csv", {"id", "label", "sha256", "records"}).rows.push_back({"source", "Synthetic alias", project.image.sha256, "1"});
        table("aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"}).rows.push_back({"alias", "entry", "Entry", "source", "1"});
        const auto root = native_path(directory.path()) / "renamed";
        save_project_new(project, root);
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3},
            std::byte{0x33}, std::byte{0xc0}, std::byte{0xc3}};
        Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
        std::vector<Symbol> defined{{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
            {"extra", "Extra", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 6}, 3}};
        const auto artifact = emit_coff(ExportPlan({section}, std::move(defined), {}));
        {
            std::ofstream output(fixture.object_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(artifact.bytes.data()), static_cast<std::streamsize>(artifact.bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols");
        auto* score = window->findChild<QLabel*>("diffScore");
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* left = window->findChild<QLabel*>("diffTargetName");
        auto* right = window->findChild<QLabel*>("diffBaseName");
        auto* rebuilt_only = window->findChild<QLabel*>("diffChipRebuiltOnly");
        auto* explain = window->findChild<QPlainTextEdit*>("diffExplain");
        QVERIFY(list && score && status && left && right && rebuilt_only && explain);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_COMPARE_WITH_TIMEOUT(score->text(), QString("100.00%"), 15000);
        const auto row_of = [&](const QString& name) {
            for (int row = 0; row < list->count(); ++row)
                if (list->item(row)->text() == name) return row;
            return -1;
        };
        // The list scores the old name, as the report pairs it.
        QTRY_VERIFY_WITH_TIMEOUT(row_of("Entry") >= 0 && list->item(row_of("Entry"))->data(SymbolListDelegate::score_role).toDouble() == 100.0, 15000);
        const auto settle = [&] {
            QTest::qWait(50);
            QTRY_VERIFY_WITH_TIMEOUT(!status->text().endsWith(u'…') && !mapper.session().busy(), 15000);
        };
        // Choosing the row opens the pair it was scored as, by the rule that paired it.
        list->setCurrentRow(row_of("Entry")); settle();
        QVERIFY2(!rebuilt_only->isVisibleTo(window), qPrintable(status->text()));
        QCOMPARE(left->text(), QString("Renamed"));
        QCOMPARE(right->text(), QString("Entry"));
        QCOMPARE(score->text(), QString("100.00%"));
        QVERIFY2(status->toolTip().contains("observed mapping alias"), qPrintable(status->toolTip()));
        QVERIFY(explain->toPlainText().contains("Pairing rule: observed mapping alias"));
        // A definition the mapping lacks stays one after the object is read again, and nothing calls it stale.
        list->setCurrentRow(row_of("Extra")); settle();
        QVERIFY(rebuilt_only->isVisibleTo(window));
        window->findChild<QPushButton*>("diffRefresh")->click(); settle();
        QVERIFY2(rebuilt_only->isVisibleTo(window), qPrintable(status->text()));
        QVERIFY2(!status->property("outOfDate").toBool(), qPrintable(status->text()));
        QCOMPARE(left->text(), QString("No pair"));
        QCOMPARE(right->text(), QString("Extra"));
        QVERIFY(!mapper.session().info().dirty);
    }
    void reviewed_pair_keeps_definition_in_list_and_follow()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        // Mapped X pairs with X in your object by name. Mapped C has a saved pair to the same X.
        auto project = fixture.project; project.schema_version = 2;
        project.symbols.front().name = "X";
        project.contributions.push_back({"later-code", "unit", project.contributions[0].section_id, Rva{0x1010}, 3, SectionKind::Code, 1});
        project.symbols.push_back({"c", "C", {}, "later-code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 3});
        project.diff_configuration = with_diff_pair({}, "unit", "c", "X");
        const auto root = native_path(directory.path()) / "saved-pair";
        save_project_new(project, root);
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
        Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
        const auto artifact = emit_coff(ExportPlan({section}, {{"x", "X", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}}, {}));
        {
            std::ofstream output(fixture.object_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(artifact.bytes.data()), static_cast<std::streamsize>(artifact.bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols");
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* left = window->findChild<QLabel*>("diffTargetName");
        QVERIFY(list && status && left);
        window.follow_symbol("c", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_COMPARE_WITH_TIMEOUT(left->text(), QString("C"), 15000);
        const auto row_of = [&](const QString& name) {
            for (int row = 0; row < list->count(); ++row)
                if (list->item(row)->text() == name) return row;
            return -1;
        };
        QTRY_VERIFY_WITH_TIMEOUT(row_of("X") >= 0 && list->item(row_of("X"))->data(SymbolListDelegate::score_role).isValid(), 15000);
        list->setCurrentRow(row_of("X"));
        QTest::qWait(50);
        QTRY_VERIFY_WITH_TIMEOUT(!status->text().endsWith(u'…') && !mapper.session().busy(), 15000);
        // The image engine keeps the reviewed C -> X pair. Choosing this
        // rebuilt definition opens that pair, as its list score says.
        QCOMPARE(left->text(), QString("C"));
        const auto* canonical = compare::WorkerProbe::scores(*mapper.comparison_workspace()->symbol_page());
        QVERIFY(canonical && canonical->by_name.contains("X") && canonical->by_name["X"].strict);
        QCOMPARE(*canonical->by_name["X"].strict, 26.666666666666668);
        QCOMPARE(window->findChild<QLabel*>("diffScore")->text(), QString("26.67%"));
        window.follow_symbol("entry", "unit");
        QTRY_VERIFY_WITH_TIMEOUT(window.background_idle(), 15000);
        QCOMPARE(left->text(), QString("X"));
        QCOMPARE(window->findChild<QLabel*>("diffScore")->text(), QString{});
        window.follow_symbol("c", "unit");
        QTRY_COMPARE_WITH_TIMEOUT(left->text(), QString("C"), 15000);
        QCOMPARE(window->findChild<QLabel*>("diffScore")->text(), QString("26.67%"));
        QVERIFY(!mapper.session().info().dirty);
    }
    void a_pair_by_a_number_alone_is_not_called_an_exact_name()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        std::vector<std::byte> bytes(std::filesystem::file_size(fixture.image_path));
        {
            std::ifstream input(fixture.image_path, std::ios::binary);
            input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        // The entry reads a numbered string. The original numbers it 70, and your object 8.
        const std::array code{0xa1u, 0x00u, 0x21u, 0x40u, 0x00u, 0xc3u};
        for (std::size_t n = 0; n < code.size(); ++n) bytes[0x200 + n] = std::byte(code[n]);
        for (const auto n : {0u, 1u, 2u, 3u}) bytes[testing::SyntheticPe::at(0x2100) + n] = std::byte(n + 1);
        {
            std::ofstream output(fixture.image_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        auto project = create_project(parse_pe(bytes), "Numbered data", "original.exe");
        const auto section_of = [&](std::uint32_t start) { return std::ranges::find_if(project.sections, [start](const auto& s) { return s.start.value == start; })->id; };
        project.modules = fixture.project.modules;
        project.contributions = {{"code", "unit", section_of(0x1000), Rva{0x1000}, 6, SectionKind::Code, 1},
            {"string", "unit", section_of(0x2000), Rva{0x2100}, 4, SectionKind::ReadOnlyData, 1}};
        project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
            {"numbered", "$SG70", {}, "string", Rva{0x2100}, SymbolBinding::Local, SymbolKind::Data, 4}};
        project.references = {{"field", "code", Rva{0x1001}, RelocationKind::Dir32, "numbered", 0, Rva{0x2100}}};
        const auto root = native_path(directory.path()) / "numbered-data";
        try { save_project_new(project, root); } catch (const std::exception& error) { QFAIL(error.what()); }
        // Your object has a $SG70 too, which is some other string: its numbers are its own.
        const std::vector<std::byte> body{std::byte{0xa1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
        std::vector<std::byte> strings;
        for (const auto value : {1u, 2u, 3u, 4u, 9u, 9u, 9u, 9u}) strings.push_back(std::byte(value));
        CoffArtifact artifact;
        try { artifact = emit_coff(ExportPlan({{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}},
                {"data", ".rdata", Rva{0x2000}, 4, SectionKind::ReadOnlyData, InitializedData{strings}}},
            {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
             {"own", "$SG8", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"data", 0}, {}},
             {"other", "$SG70", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"data", 4}, {}}},
            {{"field", "text", 1, RelocationKind::Dir32, "own", 0}})); } catch (const std::exception& error) { QFAIL(error.what()); }
        {
            std::ofstream output(fixture.object_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(artifact.bytes.data()), static_cast<std::streamsize>(artifact.bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols");
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* right = window->findChild<QLabel*>("diffBaseName");
        QVERIFY(list && status && right);
        window.follow_symbol("numbered", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_COMPARE_WITH_TIMEOUT(right->text(), QString("$SG8"), 15000);
        QVERIFY2(status->toolTip().contains("link"), qPrintable(status->toolTip()));
        int row = -1;
        for (int n = 0; n < list->count(); ++n) if (list->item(n)->text() == "$SG70") row = n;
        QVERIFY(row >= 0);
        // The same number in your object says nothing about which string it is.
        list->setCurrentRow(row);
        QTest::qWait(50);
        QTRY_VERIFY_WITH_TIMEOUT(!status->text().endsWith(u'…') && !mapper.session().busy(), 15000);
        QCOMPARE(right->text(), QString("$SG70"));
        QVERIFY2(!status->toolTip().contains("exact linkage name"), qPrintable(status->toolTip()));
        QVERIFY(!mapper.session().info().dirty);
    }
    void a_repeated_name_keeps_the_chosen_one_when_the_object_is_read_again()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        // Two local symbols of one name, and the mapping has neither.
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3},
            std::byte{0x33}, std::byte{0xc0}, std::byte{0xc3}, std::byte{0x33}, std::byte{0xc9}, std::byte{0x90}, std::byte{0xc3}};
        Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
        std::vector<Symbol> defined{{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
            {"first", "Twin", SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"text", 6}, 3},
            {"second", "Twin", SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"text", 9}, 4}};
        const auto artifact = emit_coff(ExportPlan({section}, std::move(defined), {}));
        {
            std::ofstream output(fixture.object_path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(artifact.bytes.data()), static_cast<std::streamsize>(artifact.bytes.size()));
        }
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* list = window->findChild<QListWidget*>("diffSymbols");
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* rebuilt_only = window->findChild<QLabel*>("diffChipRebuiltOnly");
        auto* rows = window->findChild<QTableView*>("diffRows");
        QVERIFY(list && status && rebuilt_only && rows);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        const auto settle = [&] {
            QTest::qWait(50);
            QTRY_VERIFY_WITH_TIMEOUT(!status->text().endsWith(u'…') && !mapper.session().busy(), 15000);
        };
        const auto twins = [&] {
            QList<int> found;
            for (int row = 0; row < list->count(); ++row) if (list->item(row)->text() == "Twin") found.push_back(row);
            return found;
        };
        QCOMPARE(twins().size(), 2);
        // The two differ in length, so the rows say which one is shown.
        list->setCurrentRow(twins().front()); settle();
        QVERIFY(rebuilt_only->isVisibleTo(window));
        const auto first = rows->model()->rowCount();
        list->setCurrentRow(twins().back()); settle();
        QVERIFY(rebuilt_only->isVisibleTo(window));
        const auto second = rows->model()->rowCount();
        QVERIFY(first != second);
        // Read again, the object still has both. The one chosen stays on screen, and nothing calls it stale.
        window->findChild<QPushButton*>("diffRefresh")->click(); settle();
        QVERIFY2(rebuilt_only->isVisibleTo(window), qPrintable(status->text()));
        QVERIFY2(!status->property("outOfDate").toBool(), qPrintable(status->text()));
        QCOMPARE(rows->model()->rowCount(), second);
        QVERIFY(!mapper.session().info().dirty);
    }
    void projection_of_the_same_bytes_preserves_the_model_indexes()
    {
        DiffModel model;
        QTableView view;
        view.setModel(&model);
        RowPositionLabel position(model, view, "position", nullptr);
        auto captured = std::make_shared<diff::Result>();
        diff::Line original, rebuilt;
        original.kind = rebuilt.kind = diff::Line::Kind::Data;
        original.length = rebuilt.length = 4;
        diff::Row row;
        row.target = original;
        row.base = rebuilt;
        captured->rows.push_back(row);
        model.install(captured);
        const QPersistentModelIndex first(model.index(0, 0));
        QSignalSpy resets(&model, &QAbstractItemModel::modelReset);
        QSignalSpy changes(&model, &QAbstractItemModel::dataChanged);
        auto projection = std::make_shared<diff::DataView>();
        projection->rows.push_back(row);
        projection->rows.front().change = diff::Change::Replace;
        view.setCurrentIndex(first);
        model.project(projection);
        QVERIFY(first.isValid());
        QCOMPARE(resets.size(), 0);
        QCOMPARE(changes.size(), 1);
        QCOMPARE(position.text(), row_position_text(std::array{0}, 0, 1));
        auto different = std::make_shared<diff::DataView>(*projection);
        different->rows.front().target->offset = 4;
        model.project(different);
        QVERIFY(!first.isValid());
        QCOMPARE(resets.size(), 1);
    }
    void the_units_tab_starts_a_run_shows_it_and_lists_in_binary_order()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto workspace = compare::project(mapper);
        auto* compare_all = workspace.findChild<QPushButton*>("workspaceCompareEverything");
        QVERIFY(compare_all && compare_all->isVisible());
        compare_all->click();
        auto* notice = workspace.findChild<QLabel*>("workspaceRowNotice");
        QVERIFY(notice && notice->isVisible() && notice->text().contains("Set the objects folder"));
        auto* host = mapper.comparison_workspace();
        QVERIFY(host);
        host->open_mapper_selection(fixture.project.symbols.front().id, fixture.project.modules.front().id);
        auto* page = host->symbol_page();
        QVERIFY(page);
        page->findChild<QAction*>("diffSidebarAction")->setChecked(true);
        auto* tabs = page->findChild<QTabBar*>("diffSidebarTabs");
        auto* list = page->findChild<QListWidget*>("diffUnits");
        auto* compare = page->findChild<QPushButton*>("diffUnitsCompare");
        auto* order = page->findChild<QComboBox*>("diffUnitOrder");
        QVERIFY(tabs && list && compare && order);
        tabs->setCurrentIndex(1);
        QVERIFY(compare->isVisible());
        QVERIFY(workspace.findChild<QAction*>("workspaceCompareEverythingAction"));
        QVERIFY2(!compare->toolTip().contains("saved"), qPrintable(compare->toolTip()));
        compare->click();
        const auto *activity = page->findChild<QLabel *>("diffScoresActivity");
        QVERIFY(activity && activity->isVisible());
        QVERIFY(activity->text().contains("Choose the objects folder to compare. Open settings."));
        const auto add = [](std::vector<diff::UnitOverview>& units, const char* name, std::optional<std::uint32_t> rva, double match) {
            auto& unit = units.emplace_back();
            unit.id = name; unit.name = name; unit.state = "differs"; unit.first_rva = rva;
            unit.measured.code_bytes = 100; unit.measured.matched_bytes = match;
        };
        auto units = std::make_shared<std::vector<diff::UnitOverview>>();
        add(*units, "code/zeta", 0x1000, 90);
        add(*units, "code/alpha", 0x3000, 50);
        add(*units, "movie/deep/first", 0x500, 100);
        add(*units, "loose", std::nullopt, 10);
        page->set_unit_scores(units);
        QTest::qWait(0);
        // Rows that are listed have somewhere to be drawn, on the tab that is open now.
        QVERIFY(list->count() > 0);
        QVERIFY(list->viewport()->isVisible());
        QVERIFY(list->visualItemRect(list->item(0)).height() > 0);
        QVERIFY(!compare->isVisible());
        const auto names = [list] {
            QStringList shown;
            for (int row = 0; row < list->count(); ++row) shown << list->item(row)->text();
            return shown;
        };
        order->setCurrentIndex(order->findData("binary"));
        QCOMPARE(names(), (QStringList{"▾ movie  1", "▾ deep  1", "first", "▾ code  2", "zeta", "alpha", "loose"}));
        QCOMPARE(list->item(2)->data(SymbolListDelegate::depth_role).toInt(), 2);
        order->setCurrentIndex(order->findData("name"));
        QCOMPARE(names(), (QStringList{"▾ code  2", "alpha", "zeta", "loose", "▾ movie  1", "▾ deep  1", "first"}));
        order->setCurrentIndex(order->findData("match"));
        QCOMPARE(names().first(), QString("loose"));
        order->setCurrentIndex(order->findData("binary"));
        // Collapsing a folder hides everything under it.
        emit list->itemClicked(list->item(0));
        QCOMPARE(names(), (QStringList{"▸ movie  1", "▾ code  2", "zeta", "alpha", "loose"}));
        emit list->itemClicked(list->item(0));
    }
    void diff_rows_list_their_bytes_within_each_input()
    {
        auto result = std::make_shared<diff::Result>();
        diff::Row row;
        row.target = diff::Line{1, 2, {{"mov", diff::TokenKind::Mnemonic}}};
        row.base = diff::Line{1, 2, {{"mov", diff::TokenKind::Mnemonic}}};
        row.change = diff::Change::Arguments;
        diff::Row past_the_end;
        past_the_end.target = diff::Line{9, 2, {{"nop", diff::TokenKind::Mnemonic}}};
        result->rows = {row, past_the_end};
        result->row_count = 2;
        diff::SymbolInput target, base;
        target.bytes = {std::byte{0x90}, std::byte{0x8b}, std::byte{0xc1}};
        base.bytes = {std::byte{0x90}, std::byte{0x89}, std::byte{0xc8}};
        DiffModel model;
        model.set_inputs(target, base);
        model.install(result);
        QVERIFY(model.data(model.index(0, 0), Qt::ToolTipRole).toString().contains("Bytes: 8B C1"));
        QVERIFY(model.data(model.index(0, 1), Qt::ToolTipRole).toString().contains("Bytes: 89 C8"));
        QVERIFY(!model.data(model.index(1, 0), Qt::ToolTipRole).toString().contains("Bytes:"));
        // The row text a copy gets stays as it was.
        QCOMPARE(model.data(model.index(0, 0), Qt::DisplayRole).toString(), QString("1: mov"));
        QVERIFY(!model.bytes_shown());
        model.show_bytes = true;
        QVERIFY(model.bytes_shown());
        // Data rows already show their bytes, and data inputs are not copied.
        result->data_statistics = diff::DataStatistics{};
        QVERIFY(!model.bytes_shown());
        target.storage = diff::Storage::Data;
        model.set_inputs(target, base);
        QVERIFY(!model.data(model.index(0, 0), Qt::ToolTipRole).toString().contains("Bytes:"));
    }
    void a_recorded_library_alias_is_in_the_row_details_and_selects_its_field()
    {
        auto result = std::make_shared<diff::Result>();
        diff::Row row;
        row.target = diff::Line{0, 10, {{"mov", diff::TokenKind::Mnemonic}}};
        row.base = row.target;
        result->rows = {row};
        result->row_count = 1;
        diff::SymbolInput target;
        for (const auto& [offset, name] : {std::pair{2u, "__open"}, std::pair{6u, "_other"}}) {
            diff::Reference reference;
            reference.offset = offset;
            reference.width = 4;
            reference.target_name = name;
            target.references.push_back(reference);
        }
        const auto base = target;
        target.references[0].recorded_alias = "_open";
        DiffModel model;
        model.set_inputs(target, base);
        model.install(result);
        QCOMPARE(model.code_field(row, "_open"), std::optional<std::uint32_t>(2));
        QCOMPARE(model.code_field(row, "__open"), std::optional<std::uint32_t>(2));
        QCOMPARE(model.code_field(row, "_other"), std::optional<std::uint32_t>(6));
        QVERIFY(!model.code_field(row, "_elsewhere"));
        // Data rows list their fields.
        for (auto* line : {&*row.target, &*row.base}) line->kind = diff::Line::Kind::Data;
        result->rows = {row};
        const auto tip = model.data(model.index(0, 0), Qt::ToolTipRole).toString();
        QVERIFY2(tip.count("library alias _open") == 1, qPrintable(tip));
    }
    void a_row_cut_by_its_column_ends_in_a_mark_that_says_if_a_difference_is_hidden()
    {
        const auto mark_is_amber = [](bool hidden_difference) {
            auto result = std::make_shared<diff::Result>();
            diff::Row row;
            row.target = diff::Line{0, 1, {{"mov eax, ", diff::TokenKind::Mnemonic}, {std::string(120, 'x'), diff::TokenKind::Number, hidden_difference}}};
            row.base = row.target;
            row.change = diff::Change::Arguments;
            result->rows = {row};
            result->row_count = 1;
            QTableView view;
            DiffModel model;
            model.install(result);
            view.setModel(&model);
            view.setItemDelegate(new DiffDelegate(model, view));
            configure_diff_rows(view);
            view.resize(480, 120);
            view.show();
            if (!QTest::qWaitForWindowExposed(&view)) return false;
            const auto image = view.viewport()->grab().toImage();
            const auto ratio = image.devicePixelRatio();
            const auto mark_width = qCeil(QFontMetricsF(ui::code_font()).horizontalAdvance(QStringLiteral("…"))) + ui::spacing_compact;
            // Only the mark is painted here. Amber is the one warm colour on this row's fill.
            for (int y = 0; y < static_cast<int>(ui::diff_row_height * ratio); ++y)
                for (int x = static_cast<int>((view.columnWidth(0) - mark_width) * ratio); x < static_cast<int>(view.columnWidth(0) * ratio); ++x)
                    if (const auto seen = image.pixelColor(x, y); seen.red() - seen.blue() > 40)
                        return true;
            return false;
        };
        QVERIFY(mark_is_amber(true));
        QVERIFY(!mark_is_amber(false));
    }
    void compiler_preimages_are_labeled_and_source_bound()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        auto project=fixture.project;testing::add_post_link_fixture(project);
        const auto root=native_path(directory.path())/"patched";save_project_new(project,root);
        const auto before=read_saved_snapshot(root);
        const auto object=diff::load_coff(fixture.object_path);
        {std::fstream stream(fixture.object_path,std::ios::binary|std::ios::in|std::ios::out);
         stream.exceptions(std::ios::badbit|std::ios::failbit);stream.seekp(object.sections().front().raw_offset+1);stream.put(char(2));}
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");auto* explain=window->findChild<QPlainTextEdit*>("diffExplain");QVERIFY(status&&explain);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict")&&status->text().contains("compiler preimages"),15000);
        QVERIFY(!status->text().contains("comparison unfinished"));QVERIFY(explain->toPlainText().contains("Compiler-preimage bytes"));
        QCOMPARE(read_saved_snapshot(root).project().digest,before.project().digest);
        QCOMPARE(load_pe(fixture.image_path).read(Rva{0x1001},4)[0],std::byte{1});
    }
    void replicated_constants_are_advisory_and_row_scoped()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffReplicaFixture fixture(native_path(directory.path()));
        const auto before=read_saved_snapshot(fixture.root);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","b");window.open_object(text(fixture.object_path.generic_string()));
        auto* rows=window->findChild<QTableView*>("diffRows");auto* explain=window->findChild<QPlainTextEdit*>("diffExplain");
        auto* status=window->findChild<QLabel*>("diffStatus");QVERIFY(rows&&explain&&status);
        // Without a policy, a reference to the module's own copy differs from the rebuilt external (Model D, D18).
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("% strict")&&!status->text().contains("100.00% strict"),15000);
        rows->setCurrentIndex(rows->model()->index(0,0));
        QTRY_VERIFY_WITH_TIMEOUT(explain->toPlainText().contains("Possible replicated constant ?ONE_RAD@@3MB"),10000);
        QVERIFY(explain->toPlainText().contains("requests an external definition"));
        QVERIFY(explain->toPlainText().contains("Scores, names, mapping and export are unchanged"));
        const auto screenshot=qEnvironmentVariable("DIFFZILLA_DIFF_REPLICA_CAPTURE");
        if(!screenshot.isEmpty())QVERIFY(window->grab().save(screenshot));
        QVERIFY(!mapper.session().info().dirty);
        rows->setCurrentIndex(rows->model()->index(1,0));
        QTRY_VERIFY_WITH_TIMEOUT(!explain->toPlainText().contains("Possible replicated constant"),10000);
        window.follow_symbol("copy-b","b");
        // This object doesn't define that copy, which isn't a fault, and the hint about the constant still shows.
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("does not define")&&explain->toPlainText().contains("Possible replicated constant"),15000);
        QVERIFY(explain->toPlainText().contains("requests an external definition"));
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest,before.project().digest);
        QVERIFY(!mapper.session().info().dirty);
    }
    void replicated_group_review_adopts_through_the_session()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffReplicaFixture fixture(native_path(directory.path()),true);
        const auto before=read_saved_snapshot(fixture.root);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        QVERIFY(mapper.findChild<QAction*>("replicatedGroupsAction")->isEnabled());
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("copy-b","b");window.open_object(text(fixture.object_path.generic_string()));
        auto* explain=window->findChild<QPlainTextEdit*>("diffExplain");auto* chip=window->findChild<QLabel*>("diffChipReplicated");
        QVERIFY(explain&&chip);
        // The Details suggestion: the selected symbol is a copy of a group with no policy, and the chip says so.
        QTRY_VERIFY_WITH_TIMEOUT(explain->toPlainText().contains("Replicated group ?ONE_RAD@@3MB: a copy, one of 2 copies"),15000);
        QVERIFY(explain->toPlainText().contains("No policy is recorded"));
        QTRY_VERIFY_WITH_TIMEOUT(!chip->isHidden(),5000);QVERIFY(chip->toolTip().contains("Review replicated group"));
        auto* review=window->findChild<QAction*>("diffReviewReplicated");QVERIFY(review&&review->isEnabled());
        review->trigger();
        auto* dialog=window->findChild<QDialog*>("replicatedReviewDialog");QVERIFY(dialog);
        auto* table=dialog->findChild<QTableWidget*>("replicatedGroups");auto* details=dialog->findChild<QPlainTextEdit*>("replicatedReviewDetails");
        auto* state=dialog->findChild<QLabel*>("replicatedReviewState");auto* banner=static_cast<SetupBanner*>(dialog->findChild<QFrame*>("replicatedReviewBanner"));
        auto* adopt=dialog->findChild<QPushButton*>("replicatedAdopt");auto* withdraw=dialog->findChild<QPushButton*>("replicatedWithdraw");
        auto* address=dialog->findChild<QCheckBox*>("replicatedAckAddress");auto* scope=dialog->findChild<QCheckBox*>("replicatedAckScope");
        auto* initialization=dialog->findChild<QCheckBox*>("replicatedAckInitialization");
        QVERIFY(table&&details&&state&&banner&&adopt&&withdraw&&address&&scope&&initialization);
        QTRY_VERIFY_WITH_TIMEOUT(details->toPlainText().contains("Group group ?ONE_RAD@@3MB: 2 copies"),15000);
        // What adopting would move is listed with the review: the other copy stands as the home.
        QVERIFY(details->toPlainText().contains("Rows adopting can move in the unit reports"));QVERIFY(details->toPlainText().contains("omitted, the home in"));
        QCOMPARE(table->rowCount(),1);QCOMPARE(table->item(0,3)->text(),QString("No"));
        // An unreviewed group is a visible warning, and adoption waits for its acknowledgements.
        QVERIFY(!banner->isHidden());QVERIFY(banner->message().contains("The copies of ?ONE_RAD@@3MB are compared separately."));
        QCOMPARE(state->text(),QString("This group can be compared as one."));
        QVERIFY(!adopt->isEnabled());QVERIFY(!withdraw->isEnabled());
        // This group has no initializers, so that acknowledgement is not asked for.
        QVERIFY(initialization->isHidden());QVERIFY(!address->isHidden()&&!scope->isHidden());
        address->setChecked(true);QVERIFY(!adopt->isEnabled());scope->setChecked(true);QVERIFY(adopt->isEnabled());
        const auto capture=qEnvironmentVariable("DIFFZILLA_REPLICATED_REVIEW_CAPTURE");
        if(!capture.isEmpty()){QVERIFY(dialog->grab().save(capture+"-dialog.png"));QVERIFY(window->grab().save(capture+"-diff.png"));}
        adopt->click();
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().dirty&&!mapper.session().busy(),15000);
        QTRY_VERIFY_WITH_TIMEOUT(table->rowCount()==1&&table->item(0,3)&&table->item(0,3)->text()=="Yes",15000);
        QTRY_COMPARE_WITH_TIMEOUT(state->text(),QString("The saved choice matches this review."),15000);
        QVERIFY(banner->isHidden());QVERIFY(!adopt->isEnabled());QVERIFY(withdraw->isEnabled());
        QVERIFY(mapper.session().info().undo_label.contains("replicated"));
        // Save stays a separate action.
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest,before.project().digest);
        mapper.findChild<QAction*>("undoAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().info().dirty&&!mapper.session().busy(),15000);
        QTRY_VERIFY_WITH_TIMEOUT(table->item(0,3)&&table->item(0,3)->text()=="No",15000);
        mapper.findChild<QAction*>("redoAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(table->item(0,3)&&table->item(0,3)->text()=="Yes"&&withdraw->isEnabled(),15000);
        withdraw->click();
        QTRY_VERIFY_WITH_TIMEOUT(table->item(0,3)&&table->item(0,3)->text()=="No"&&!mapper.session().busy(),15000);
        QVERIFY(mapper.session().info().undo_label.contains("Withdraw replicated policy for ?ONE_RAD@@3MB"));
        mapper.findChild<QAction*>("undoAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(table->item(0,3)&&table->item(0,3)->text()=="Yes"&&!mapper.session().busy(),15000);
        mapper.session().save("Adopt the replicated group");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().info().dirty&&!mapper.session().busy(),15000);
        const auto saved=replicated_definitions(read_saved_snapshot(fixture.root).project());
        QCOMPARE(saved.reviews.size(),std::size_t{1});QCOMPARE(saved.reviews.front().group,StableId("group"));
        // A mapping change the recorded policy relied on makes it stale: it is not applied, comparisons still run, and
        // a member's chip says the policy is stale and where to review it again (Model D, D20).
        mapper.session().edit_folds({RebindOperation{"load","copy-a"}},"Point the load at the home copy");
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().dirty&&!mapper.session().busy(),15000);
        QTRY_VERIFY_WITH_TIMEOUT(!banner->isHidden()&&banner->message().contains("no longer matches"),15000);
        QVERIFY(!adopt->isEnabled()||state->text().startsWith("This group can be compared as one"));
        dialog->close();
        auto* replicated_banner=window->findChild<QPushButton*>("diffBannerReplicated");QVERIFY(replicated_banner);
        auto* replicated_chip=window->findChild<QWidget*>("diffChipReplicated");QVERIFY(replicated_chip);
        window.follow_symbol("copy-b","b");
        QTRY_VERIFY_WITH_TIMEOUT(!replicated_chip->isHidden()&&replicated_chip->toolTip().contains("is stale"),15000);
        QVERIFY(replicated_chip->toolTip().contains("Review replicated group"));
        QVERIFY(replicated_banner->isHidden());
    }
    void replicated_refresh_rewrites_first_generation_fingerprints()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffReplicaFixture fixture(native_path(directory.path()),true);
        {
            // A saved choice with first-generation fingerprints, as a build before generation 2 wrote it.
            const auto image=std::make_shared<const PeImage>(load_pe(fixture.image_path));
            detail::RevisionEditor editor(load_project_snapshot(fixture.root));
            const auto records=replicated_definitions(editor.draft());
            const auto group=diff::replicated_group(records,"group");
            const auto review=diff::review_replicated_group(editor.draft(),image,records,group);
            QVERIFY(diff::apply_replicated_policy_adoption(editor,diff::prepare_replicated_policy_adoption(editor.draft(),image,review,
                diff::replicated_acknowledgements_needed(review)),image));
            const auto adopted=diff::review_replicated_group(editor.draft(),image,replicated_definitions(editor.draft()),group);
            editor.apply(diff::replicated_policy_reseal(editor.draft(),adopted,1),"Write first-generation fingerprints");
            auto changes=editor.prepare_save("Saved by an older build");
            (void)commit_project_changes(editor.base(),changes);
        }
        const auto before=read_saved_snapshot(fixture.root);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("replicatedGroupsAction")->trigger();
        auto* dialog=mapper.findChild<QDialog*>("replicatedReviewDialog");QVERIFY(dialog);
        auto* state=dialog->findChild<QLabel*>("replicatedReviewState");auto* refresh=dialog->findChild<QPushButton*>("replicatedRefresh");
        auto* table=dialog->findChild<QTableWidget*>("replicatedGroups");
        QVERIFY(state&&refresh&&table);
        QTRY_VERIFY_WITH_TIMEOUT(state->text().contains("Its fingerprints use the first form"),15000);
        QVERIFY(refresh->isEnabled());
        refresh->click();
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().dirty&&!mapper.session().busy(),15000);
        QVERIFY(mapper.session().info().undo_label.contains("Refresh replicated review fingerprints"));
        QTRY_COMPARE_WITH_TIMEOUT(state->text(),QString("The saved choice matches this review."),15000);
        QCOMPARE(table->item(0,3)->text(),QString("Yes"));
        // Save stays a separate action, and a second refresh has nothing to do.
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest,before.project().digest);
        auto* banner=static_cast<SetupBanner*>(dialog->findChild<QFrame*>("replicatedReviewBanner"));QVERIFY(banner);
        refresh->click();
        QTRY_VERIFY_WITH_TIMEOUT(!banner->isHidden()&&banner->message().contains("already has second-generation fingerprints"),15000);
        mapper.findChild<QAction*>("undoAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().info().dirty&&!mapper.session().busy(),15000);
        QTRY_VERIFY_WITH_TIMEOUT(state->text().contains("Its fingerprints use the first form"),15000);
        dialog->close();
    }
    void replicated_readopt_previews_then_adopts_stale_choices()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffReplicaFixture fixture(native_path(directory.path()),true);
        {
            // A saved choice made stale by a real change that leaves its review passing: both copies' allocations
            // now record 2-byte alignment.
            const auto image=std::make_shared<const PeImage>(load_pe(fixture.image_path));
            detail::RevisionEditor editor(load_project_snapshot(fixture.root));
            const auto records=replicated_definitions(editor.draft());
            const auto group=diff::replicated_group(records,"group");
            const auto review=diff::review_replicated_group(editor.draft(),image,records,group);
            QVERIFY(diff::apply_replicated_policy_adoption(editor,diff::prepare_replicated_policy_adoption(editor.draft(),image,review,
                diff::replicated_acknowledgements_needed(review)),image));
            editor.apply("Record 2-byte alignment",[](Project& p) {
                for(auto& c:p.contributions) if(c.id=="data-a"||c.id=="data-b") c.alignment=2;
            });
            auto changes=editor.prepare_save("Adopted, then changed");
            (void)commit_project_changes(editor.base(),changes);
        }
        const auto before=read_saved_snapshot(fixture.root);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("replicatedGroupsAction")->trigger();
        auto* dialog=mapper.findChild<QDialog*>("replicatedReviewDialog");QVERIFY(dialog);
        auto* state=dialog->findChild<QLabel*>("replicatedReviewState");auto* readopt=dialog->findChild<QPushButton*>("replicatedReadopt");
        QVERIFY(state&&readopt);
        QTRY_VERIFY_WITH_TIMEOUT(state->text().startsWith("This group can be compared as one."),15000);
        QVERIFY(readopt->isEnabled());
        // Cancel first: the preview changes nothing.
        readopt->click();
        QDialog* preview=nullptr;
        QTRY_VERIFY_WITH_TIMEOUT((preview=dialog->findChild<QDialog*>("replicatedReadoptPreview"))!=nullptr,15000);
        auto* lines=preview->findChild<QPlainTextEdit*>("replicatedReadoptLines");QVERIFY(lines);
        QVERIFY(lines->toPlainText().contains("group ?ONE_RAD@@3MB: stale ("));
        QVERIFY(lines->toPlainText().contains("would be re-adopted in pass 1"));
        QVERIFY(lines->toPlainText().contains("Would re-adopt 1 of 1 stale recorded policy in 1 pass; 0 left stale"));
        preview->reject();
        QTRY_VERIFY_WITH_TIMEOUT(dialog->findChild<QDialog*>("replicatedReadoptPreview")==nullptr,15000);
        QVERIFY(!mapper.session().info().dirty);
        // Confirm: one undoable edit, and Save stays a separate action.
        QTRY_VERIFY_WITH_TIMEOUT(readopt->isEnabled(),15000);
        readopt->click();
        QTRY_VERIFY_WITH_TIMEOUT((preview=dialog->findChild<QDialog*>("replicatedReadoptPreview"))!=nullptr,15000);
        auto* confirm=preview->findChild<QPushButton*>("replicatedReadoptConfirm");QVERIFY(confirm&&confirm->isEnabled());
        confirm->click();
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().dirty&&!mapper.session().busy(),15000);
        QVERIFY(mapper.session().info().undo_label.contains("Re-adopt 1 replicated policy"));
        QTRY_COMPARE_WITH_TIMEOUT(state->text(),QString("The saved choice matches this review."),15000);
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest,before.project().digest);
        // With nothing stale, the preview says so and offers no Re-adopt.
        QTRY_VERIFY_WITH_TIMEOUT(readopt->isEnabled(),15000);
        readopt->click();
        QTRY_VERIFY_WITH_TIMEOUT((preview=dialog->findChild<QDialog*>("replicatedReadoptPreview"))!=nullptr,15000);
        QVERIFY(preview->findChild<QPlainTextEdit*>("replicatedReadoptLines")->toPlainText().contains("No recorded policy is stale"));
        QVERIFY(preview->findChild<QPushButton*>("replicatedReadoptConfirm")==nullptr);
        preview->reject();
        mapper.findChild<QAction*>("undoAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().info().dirty&&!mapper.session().busy(),15000);
        QTRY_VERIFY_WITH_TIMEOUT(state->text().startsWith("This group can be compared as one."),15000);
        dialog->close();
    }
    void record_scope_retains_allocations_and_rebuilt_bounds()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffRecordFixture fixture(native_path(directory.path()));
        const auto before = read_saved_snapshot(fixture.root);
        MainWindow mapper; mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        window.follow_symbol("record", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* scope = window->findChild<QComboBox*>("diffDataScope");
        auto* scope_status = window->findChild<QLabel*>("diffRecordScopeStatus");
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* view_status = window->findChild<QLabel*>("diffDataViewStatus");
        QVERIFY(scope && scope_status && status && view_status);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict") && scope_status->text().startsWith("Record scope"), 15000);
        QVERIFY(scope_status->text().contains("comparing 16/16 bytes"));
        QVERIFY(scope_status->text().contains("allocation sizes 32/16 bytes"));
        QVERIFY(scope_status->text().contains("unclassified trailing 16/0 bytes"));
        QTRY_VERIFY_WITH_TIMEOUT(view_status->text().contains("data rows"), 10000);
        QVERIFY(!view_status->text().contains("unavailable"));
        auto* rows = window->findChild<QTableView*>("diffRows"); QVERIFY(rows);
        const auto has_tail = [&] {
            for (int row = 0; row < rows->model()->rowCount(); ++row) {
                const auto line = rows->model()->index(row, 0).data().toString();
                bool ok = false; const auto offset = line.section(':', 0, 0).toUInt(&ok, 16);
                if (ok && offset >= 16) return true;
            }
            return false;
        };
        QVERIFY(!has_tail());
        // The 16-byte Hex row contains the native field at +12.
        // Data with fields opens as Words, one line per field.
        int field_row = 0;
        for (int row = 0; row < rows->model()->rowCount(); ++row)
            if (rows->model()->index(row, 0).data().toString().contains("??")) { field_row = row; break; }
        rows->setCurrentIndex(rows->model()->index(field_row, 0));
        QVERIFY(window->findChild<QAction*>("diffRebindReference")->isEnabled());
        const auto generation = mapper.session().info().generation;
        scope->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("50.00% strict") && scope_status->text().startsWith("Full allocation"), 15000);
        QVERIFY(status->text().contains("size unconfirmed"));
        QVERIFY(scope_status->text().contains("comparing 32/16 bytes"));
        QTRY_VERIFY_WITH_TIMEOUT(has_tail(), 10000);
        scope->setCurrentIndex(0); scope->setCurrentIndex(1); scope->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict") && scope_status->text().startsWith("Record scope"), 15000);
        QCOMPARE(mapper.session().info().generation, generation);
        QVERIFY(!mapper.session().info().dirty);
        window.open_object(text(fixture.wide_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(scope_status->text().contains("comparing 16/24 bytes") && !scope_status->text().startsWith("Scores out of date"), 15000);
        QVERIFY(!status->text().contains("100.00% strict"));
        window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        window.open_package(text(fixture.package_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(" \u00b7 package ") && scope_status->text().startsWith("Whole symbol"), 15000);
        QVERIFY(scope_status->toolTip().contains("The current project's profile does not apply."));
        QVERIFY(!scope_status->text().contains("unclassified trailing"));
        scope->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(" \u00b7 package ") && status->text().contains("50.00% strict"), 15000);
        QVERIFY(scope_status->text().startsWith("Full allocation"));
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest, before.project().digest);
        QVERIFY(!mapper.session().info().dirty);
    }
    void record_tail_masks_keep_allocation_usefulness()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffRecordFixture fixture(native_path(directory.path()));
        auto project = load_project_snapshot(fixture.root).project();
        DiffMask mask; mask.id = "context"; mask.image_sha256 = project.image.sha256; mask.symbol = "record";
        mask.unit = "unit"; mask.offset = 16; mask.size = 16; mask.note = "Review unclassified allocation bytes";
        project.diff_configuration = with_diff_mask({}, mask);
        const auto root = native_path(directory.path()) / "masked-project"; save_project_new(project, root);
        MainWindow mapper; mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger(); auto window = compare::object(mapper); QVERIFY(window);
        window.follow_symbol("record", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus"); auto* scope_status = window->findChild<QLabel*>("diffRecordScopeStatus");
        auto* scope = window->findChild<QComboBox*>("diffDataScope"); QVERIFY(status && scope_status && scope);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict") && scope_status->text().startsWith("Record scope"), 15000);
        QVERIFY(status->text().contains("original 16 B / your object 0 B"));
        QVERIFY(!status->text().contains("no longer needed"));
        scope->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("50.00% strict") && status->text().contains("effective 100.00% strict"), 15000);
        QVERIFY(!status->text().contains("no longer needed"));
        QVERIFY(!mapper.session().info().dirty);
    }
    void original_pair_window_compares_two_definitions()
    {
        // Three original functions: the first and third are identical.
        QTemporaryDir directory; QVERIFY(directory.isValid()); const auto root = native_path(directory.path());
        testing::SyntheticPe builder; builder.imports = false; builder.declare_table = false;
        auto bytes = builder.build();
        const std::uint8_t bodies[3] = {1, 2, 1};
        for (std::size_t n = 0; n < 3; ++n) {
            const std::byte body[] = {std::byte{0xb8}, std::byte{bodies[n]}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
            std::copy(std::begin(body), std::end(body), bytes.begin() + 0x200 + 0x10 * n);
        }
        auto project = create_project(parse_pe(bytes), "Synthetic original pairs", "original.exe");
        const auto code = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; });
        QVERIFY(code != project.sections.end());
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
        const char* names[] = {"first", "second", "third"};
        for (std::uint32_t n = 0; n < 3; ++n) {
            project.contributions.push_back({std::string("code-") + names[n], "unit", code->id, Rva{0x1000 + 0x10 * n}, 6, SectionKind::Code, 1});
            project.symbols.push_back({names[n], std::string("_") + names[n], {}, std::string("code-") + names[n],
                                       Rva{0x1000 + 0x10 * n}, SymbolBinding::External, SymbolKind::Function, 6});
        }
        save_project_new(project, root / "project");
        { std::ofstream output(root / "original.exe", std::ios::binary); output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
        MainWindow mapper; mapper.open_project(text((root / "project").generic_string()), text((root / "original.exe").generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        const auto opened = [&](const char* other) -> OriginalPairWindow* {
            mapper.compare_original_pair("first", other);
            OriginalPairWindow* window = nullptr;
            [&] { QTRY_VERIFY_WITH_TIMEOUT((window = mapper.findChild<OriginalPairWindow*>()), 10000); }();
            return window;
        };
        auto* window = opened("third"); QVERIFY(window);
        auto* score = window->findChild<QLabel*>("originalPairScore"); QVERIFY(score);
        QTRY_VERIFY_WITH_TIMEOUT(score->text().contains("Match 100.00%"), 15000);
        QVERIFY2(score->text().startsWith("_first \u2194 _third"), qPrintable(score->text()));
        window->close(); QTRY_VERIFY(!mapper.findChild<OriginalPairWindow*>());

        window = opened("_second"); QVERIFY(window);
        score = window->findChild<QLabel*>("originalPairScore"); QVERIFY(score);
        QTRY_VERIFY_WITH_TIMEOUT(score->text().contains("Match"), 15000);
        QVERIFY2(!score->text().contains("Match 100.00%"), qPrintable(score->text()));
        auto* view = window->findChild<FunctionDiffView*>();
        QVERIFY(view);
        auto* rows = view->findChild<QTableView*>("originalPairRows");
        QVERIFY(rows);
        QCOMPARE(rows->model()->headerData(0, Qt::Horizontal).toString(), QString("First, _first"));
        QCOMPARE(rows->model()->headerData(1, Qt::Horizontal).toString(), QString("Second, _second"));
        const auto evidence = qEnvironmentVariable("DIFFZILLA_WORKSPACE_ACTION_EVIDENCE");
        if (!evidence.isEmpty()) {
            const auto theme = ui::theme().id;
            apply_theme("white");
            QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
            const auto saved = window->grab().save(QDir(evidence).filePath("original-pair.png"));
            apply_theme(QString::fromUtf8(theme));
            QVERIFY(saved);
        }
        auto* show = window->findChild<QPushButton*>("originalPairShowBase"); QVERIFY(show && show->isEnabled());
        mapper.navigate(Rva{0x1020});QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value,0x1020u,15000);
        auto* show_left=window->findChild<QPushButton*>("originalPairShowTarget");QVERIFY(show_left && show_left->isEnabled());
        show_left->click();QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value,0x1000u,15000);
        show->click();QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value,0x1010u,15000);
        auto* copy = window->findChild<QPushButton*>("originalPairCopyUnified"); QVERIFY(copy && copy->isEnabled());
        copy->click();
        const auto unified = QApplication::clipboard()->text();
        QVERIFY2(unified.startsWith("--- original/_first") && unified.contains("\n+++ original/_second") &&
                 unified.contains("\n-") && unified.contains("\n+"), qPrintable(unified));
        window->close(); QTRY_VERIFY(!mapper.findChild<OriginalPairWindow*>());

        window = opened("_first"); QVERIFY(window);
        score = window->findChild<QLabel*>("originalPairScore"); QVERIFY(score);
        QTRY_VERIFY_WITH_TIMEOUT(score->text().contains("Choose two different original definitions"), 15000);
        window->close(); QTRY_VERIFY(!mapper.findChild<OriginalPairWindow*>());

        // An address range stands in for either side: typed as RVA+SIZE, or
        // the bytes selected in the listing.
        window = opened("0x1020+6"); QVERIFY(window);
        score = window->findChild<QLabel*>("originalPairScore"); QVERIFY(score);
        QTRY_VERIFY_WITH_TIMEOUT(score->text().contains("Match 100.00%"), 15000);
        QVERIFY2(score->text().startsWith("_first \u2194 range_401020_6"), qPrintable(score->text()));
        window->close(); QTRY_VERIFY(!mapper.findChild<OriginalPairWindow*>());
        mapper.compare_original_range(Rva{0x1000}, 6, "second");
        [&] { QTRY_VERIFY_WITH_TIMEOUT((window = mapper.findChild<OriginalPairWindow*>()), 10000); }();
        QVERIFY(window);
        score = window->findChild<QLabel*>("originalPairScore"); QVERIFY(score);
        QTRY_VERIFY_WITH_TIMEOUT(score->text().contains("Match"), 15000);
        QVERIFY2(score->text().startsWith("range_401000_6 \u2194 _second") && !score->text().contains("Match 100.00%"),
                 qPrintable(score->text()));
        QVERIFY(!score->text().contains("size unconfirmed"));
        QVERIFY(!mapper.session().info().dirty);
        window->close();
    }
    // No explicit units: the unit of a static of your object is the module that owns the open symbol. The original calls
    // the mapping's only _Helper with no reference in the mapping, and your Entry calls its own static _Helper.
    void a_static_of_your_object_is_not_another_modules_symbol_data()
    {
        QTest::addColumn<bool>("own");QTest::addColumn<bool>("assembled");
        for(const bool own:{false,true})for(const bool assembled:{false,true})
            QTest::addRow("%s-%s",own?"own":"other",assembled?"assembled":"relocated")<<own<<assembled;
    }
    void a_static_of_your_object_is_not_another_modules_symbol()
    {
        QFETCH(bool,own);QFETCH(bool,assembled);
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        auto bytes=read_binary(fixture.image_path);
        const unsigned char call[]={0xe8,0x0b,0,0,0,0xc3};
        for(std::size_t n=0;n<sizeof call;++n)bytes[0x200+n]=std::byte{call[n]};
        testing::PdbDiffFixture::write(fixture.image_path,bytes);
        auto project=fixture.project;project.image.sha256=parse_pe(bytes).sha256();
        project.modules.push_back({"other","Other","other.obj","modules/other.toml"});
        project.contributions.push_back({"helper-code",own?"unit":"other",project.contributions.front().section_id,Rva{0x1010},1,SectionKind::Code,1});
        project.symbols.push_back({"helper","_Helper",{},"helper-code",Rva{0x1010},SymbolBinding::Local,SymbolKind::Function,1});
        const auto root=native_path(directory.path())/"static-scope";save_project_new(project,root);
        const std::vector<std::byte> body{std::byte{0xe8},std::byte{assembled?std::uint8_t{1}:std::uint8_t{0}},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3},std::byte{0xc3}};
        std::vector<Relocation> calls;if(!assembled)calls.push_back({"call","code",1,RelocationKind::Rel32,"helper",0});
        testing::PdbDiffFixture::write(fixture.object_path,emit_coff(ExportPlan({{"code",".text",Rva{},1,SectionKind::Code,InitializedData{body}}},
            {{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},
             {"helper","_Helper",SymbolBinding::Local,SymbolKind::Function,DefinedSymbol{"code",6},1}},std::move(calls))).bytes);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry",{});window.open_object(text(fixture.object_path.generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");QVERIFY(status);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("% code-only"),qPrintable(status->text()),15000);
        QVERIFY2(status->text().contains("100.00% code-only")==own,qPrintable(status->text()));
    }
    void missing_seh_reference_is_explained_with_profile_isolation()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffAbsoluteFixture fixture(native_path(directory.path()));
        const auto before=read_saved_snapshot(fixture.root);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* rows=window->findChild<QTableView*>("diffRows");auto* explain=window->findChild<QPlainTextEdit*>("diffExplain");
        auto* status=window->findChild<QLabel*>("diffStatus");QVERIFY(rows&&explain&&status);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% code-only"),15000);
        rows->setCurrentIndex(rows->model()->index(0,0));
        QTRY_VERIFY_WITH_TIMEOUT(explain->toPlainText().contains("Missing absolute reference to __except_list"),10000);
        QVERIFY(!status->text().contains("100.00% strict"));
        // The differing row reaches the clipboard as a unified diff hunk.
        auto* copy=window->findChild<QAction*>("diffCopyUnified");QVERIFY(copy&&copy->isEnabled());
        copy->trigger();
        const auto unified=QApplication::clipboard()->text();
        QVERIFY2(unified.startsWith("--- original/")&&unified.contains("\n+++ rebuilt/")&&unified.contains("\n@@ -1,")
            &&unified.contains("\n-")&&unified.contains("\n+"),qPrintable(unified));
        // A message in the status bar; the status line keeps the comparison.
        QVERIFY(window->statusBar()->currentMessage().startsWith("Copied"));
        QVERIFY(status->text().contains("100.00% code-only"));
        window.open_package(text(fixture.package_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(" \u00b7 package "),15000);
        QVERIFY(!status->text().contains("100.00% code-only"));
        window.open_object(text(fixture.absolute_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% code-only"),15000);
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest,before.project().digest);
    }
    void accepted_native_absolute_reference_matches_strictly()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid()); testing::DiffAbsoluteFixture fixture(native_path(directory.path()));
        const auto image = load_pe(fixture.image_path); auto project = load_project(fixture.root);
        ScanScope scope; scope.module_id = "unit"; QCOMPARE(scan_references(project,image,scope).added,std::size_t(1));
        ReferenceFilter filter; filter.ids = {project.references.front().id}; decide_references(project,filter,ReferenceState::Accepted);
        const auto absolute = project.references.front().target_id; const auto reference = project.references.front().id;
        const auto native = native_path(directory.path())/"native-project"; save_project_new(project,native);
        MainWindow mapper; mapper.open_project(text(native.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger(); auto window=compare::object(mapper); QVERIFY(window);
        window.follow_symbol("entry","unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus"); QVERIFY(status);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"),15000);
        mapper.session().inspect_reference(reference);
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().reference()&&!mapper.session().reference_pending(),15000);
        const auto& info=*mapper.session().reference(); QVERIFY(!info.anchor&&!info.intended&&!info.image_target);
        QVERIFY(info.absolute_anchor==0u&&info.absolute_intended==0u&&info.absolute_image_target==0u);
        SymbolInspector inspector(mapper.session()); inspector.show(); inspector.set_cursor({},absolute);
        auto* value=inspector.findChild<QLineEdit*>("symbolAbsoluteValueEdit"); QVERIFY(value);
        QTRY_COMPARE_WITH_TIMEOUT(value->text(),QStringLiteral("0x00000000"),15000);
        auto* summary=inspector.findChild<QTextBrowser*>("symbolSummary"); QVERIFY(summary);
        QVERIFY(summary->toPlainText().contains("Fixed value")); QVERIFY(!summary->toHtml().contains("rva:0"));
        QVERIFY(!mapper.session().info().dirty);
    }
    void generated_spelling_hints_are_read_only_data()
    {
        QTest::addColumn<QString>("linkage");QTest::addColumn<QString>("label");QTest::addColumn<bool>("package_hint");
        QTest::newRow("modern spelling")<<QString("??__Eglobal@@YAXXZ")<<QString("Dynamic initializer")<<true;
        QTest::newRow("profile-only helper")<<QString("_$E7")<<QString("initialization/cleanup helper")<<false;
    }
    void generated_spelling_hints_are_read_only()
    {
        QFETCH(QString,linkage);QFETCH(QString,label);QFETCH(bool,package_hint);
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffGeneratedFixture fixture(native_path(directory.path()),utf8(linkage));
        const auto before=read_saved_snapshot(fixture.root);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* explain=window->findChild<QPlainTextEdit*>("diffExplain");auto* status=window->findChild<QLabel*>("diffStatus");QVERIFY(explain&&status);
        QTRY_VERIFY_WITH_TIMEOUT(explain->toPlainText().contains(label)&&status->text().contains("100.00% strict"),15000);
        QVERIFY(explain->toPlainText().contains("Hint only: owner and extent read from the input are unchanged"));
        QVERIFY(status->text().contains(text(fixture.linkage)));QVERIFY(!mapper.session().info().dirty);
        window.open_package(text(fixture.package_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(" \u00b7 package "),15000);
        QCOMPARE(explain->toPlainText().contains(label),package_hint);
        QVERIFY(!mapper.session().info().dirty);
        const auto after=read_saved_snapshot(fixture.root);QCOMPARE(after.project().digest,before.project().digest);
        QCOMPARE(after.project().symbols.front().name,fixture.linkage);QCOMPARE(after.project().symbols.front().size,std::optional<std::uint64_t>{6});
    }
    void padding_tail_is_explained_without_changing_extent()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffPaddingFixture fixture(native_path(directory.path()));
        const auto before=read_saved_snapshot(fixture.root);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("chars","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* explain=window->findChild<QPlainTextEdit*>("diffExplain");auto* status=window->findChild<QLabel*>("diffStatus");QVERIFY(explain&&status);
        QTRY_VERIFY2_WITH_TIMEOUT(explain->toPlainText().contains("probable zero tail at offset 13"),qPrintable(explain->toPlainText()),15000);
        QVERIFY(explain->toPlainText().contains("size unconfirmed"));QVERIFY(status->text().contains("100.00% strict"));QVERIFY(status->text().contains("Counting padding, the match would be 81.25%."));
        QVERIFY(explain->toPlainText().contains("Original: 3 B probable zero tail"));
        auto* policy=window->findChild<QComboBox*>("diffPaddingPolicy");auto* show=window->findChild<QCheckBox*>("diffShowPadding");
        QVERIFY(policy&&show);show->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QLabel*>("diffDataViewStatus")->text().contains("Padding is visible and left out of the score."),15000);
        policy->setCurrentIndex(2);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("81.25% strict")&&!status->text().contains("physical 81.25"),qPrintable(status->text()),15000);
        policy->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict")&&status->text().contains("size unconfirmed"),15000);
        show->setChecked(false);
        QVERIFY(!mapper.session().info().dirty);
        const auto after=read_saved_snapshot(fixture.root);QCOMPARE(after.project().digest,before.project().digest);
        QVERIFY(!after.project().symbols.front().size.has_value());
    }
    void setup_details_and_sidebar_stay_quiet_until_needed()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const auto root=native_path(directory.path())/"quiet-project";save_project_new(fixture.project,root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        auto* banner=window->findChild<QWidget*>("diffBanner");auto* status=window->findChild<QLabel*>("diffStatus");QVERIFY(banner&&status);
        QVERIFY2(!banner->isHidden(), qPrintable(status->text()));QVERIFY(!window->findChild<QPushButton*>("diffBannerObject")->isHidden());
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        QVERIFY(banner->isHidden());
        auto* details=window->findChild<QWidget*>("diffDetails");QVERIFY(details&&details->isHidden());
        // Details can float beside the window, and closing it unticks the menu entry.
        auto* details_dock=window->findChild<QDockWidget*>("diffDetailsDock");auto* details_toggle=window->findChild<QAction*>("diffDetailsAction");
        QVERIFY(details_dock&&details_toggle&&details_dock->isHidden()&&details_dock->features().testFlag(QDockWidget::DockWidgetFloatable));
        details_toggle->setChecked(true);QVERIFY(details_dock->isVisible()&&details->isVisible());
        details_dock->setFloating(true);QVERIFY(details_dock->isVisible()&&details->isVisible());
        details_dock->close();QVERIFY(!details_toggle->isChecked()&&details->isHidden());
        details_dock->setFloating(false);
        window->findChild<QAction*>("diffDetailsAction")->trigger();QVERIFY(!details->isHidden());
        window->findChild<QAction*>("diffDetailsAction")->trigger();QVERIFY(details->isHidden());
        auto* options=window->findChild<QDialog*>("diffOptions");QVERIFY(options&&options->isHidden());
        QVERIFY(options->findChild<QLineEdit*>("diffTargetSelector"));
        window->findChild<QPushButton*>("diffOptionsButton")->click();QVERIFY(options->isVisible()&&!options->isModal());options->close();
        window->findChild<QAction*>("diffCopyId")->trigger();QVERIFY(QApplication::clipboard()->text().contains("entry"));
        // Section rows select nothing, and the compared definition is marked without choosing it.
        auto* list=window->findChild<QListWidget*>("diffSymbols");QVERIFY(list&&list->count()>1);
        QVERIFY(!list->item(0)->data(Qt::UserRole).isValid());QVERIFY(!(list->item(0)->flags()&Qt::ItemIsSelectable));
        QCOMPARE(list->currentRow(),-1);
        int marked=-1;for(int row=0;row<list->count();++row)if(list->item(row)->data(SymbolListDelegate::displayed_role).toBool())marked=row;
        QVERIFY(marked>0);
        const auto name=list->item(marked)->toolTip().section("<br>",0,0);
        // What it compared in this object itself says the same as the header, whatever a project report said.
        auto scores=std::make_shared<ReportSymbolScores>();scores->units["unit"].by_name.insert(name,MatchScore{64.0,"incomplete"});
        QTRY_COMPARE_WITH_TIMEOUT(list->item(marked)->data(SymbolListDelegate::score_role).toDouble(),100.0,15000);
        window.set_match_scores(scores);
        QTRY_VERIFY_WITH_TIMEOUT(list->count()>marked&&list->item(marked)->data(SymbolListDelegate::score_role).toDouble()==100.0,15000);
        window.set_match_scores(nullptr);
        auto* filter=window->findChild<QLineEdit*>("diffSymbolFilter");
        filter->setText(name.toUpper());QVERIFY(list->count()>1);filter->setText("no such definition");QCOMPARE(list->count(),0);filter->clear();
        const auto expanded=list->count();emit list->itemClicked(list->item(0));QVERIFY(list->count()<expanded);
        emit list->itemClicked(list->item(0));QCOMPARE(list->count(),expanded);
        QVERIFY(!mapper.session().info().dirty);
    }
    void every_header_pill_sits_in_the_header_row()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const auto root=native_path(directory.path())/"pills";save_project_new(fixture.project,root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        auto* workspace = qobject_cast<DiffWorkspace*>(window.widget());
        QVERIFY(workspace);
        workspace->open_mapper_selection("entry", "unit");
        auto* header=window->findChild<QWidget*>("diffHeader");QVERIFY(header);
        // A widget no layout manages sits at the header's top left, over the symbol name.
        const auto layouts=header->findChildren<QLayout*>();
        const auto managed=[&](QWidget* widget) {
            return std::ranges::any_of(layouts,[widget](QLayout* layout) { return layout->indexOf(widget)>=0; });
        };
        int pills=0;
        for(auto* widget:header->findChildren<QWidget*>(Qt::FindDirectChildrenOnly)) {
            if(dynamic_cast<StatusChip*>(widget))++pills;
            QVERIFY2(managed(widget),qPrintable(widget->objectName()+" is in no layout"));
        }
        QVERIFY(pills>=9);
        // A narrow window, a long name, a score and what the build did to it.
        window->show();window->resize(640,480);QApplication::processEvents();
        // Showing the page can start another comparison, and each one sets the chips when it finishes,
        // so the last one must finish before the chips are set here.
        QTRY_VERIFY_WITH_TIMEOUT(window.background_idle(),15000);
        auto* name=header->findChild<QLabel*>("diffBaseName");auto* score=header->findChild<QLabel*>("diffScore");
        auto* change=header->findChild<QLabel*>("diffScoreChange");QVERIFY(name&&score&&change);
        const QString long_name(240,u'n');
        const auto settle=[&] {
            for(int pass=0;pass<3;++pass) { window->layout()->activate();QApplication::processEvents(); }
            window->resize(640,480);
            for(int pass=0;pass<3;++pass) { window->layout()->activate();QApplication::processEvents(); }
        };
        // Three chips with their longest words.
        const std::vector<std::pair<const char*,QString>> shown{{"diffMayChange","may change: comparison unfinished"},
            {"diffChipReplicated","replicated, policy out of date"},{"diffChipObjectUnchanged","object unchanged"}};
        for(const auto& [chip_name,words]:shown) QVERIFY2(header->findChild<QLabel*>(chip_name),chip_name);
        // The page draws its header again from its own state whenever it updates, which can happen at any time,
        // so the texts are set again until they last through a whole settle, and only then measured.
        const auto hold=[&](bool chips) {
            return QTest::qWaitFor([&] {
                name->setText(long_name);score->setText("99.69%");change->setText("(was 100.00%)");change->show();
                for(const auto& [chip_name,words]:shown) {
                    auto* chip=header->findChild<QLabel*>(chip_name);chip->setText(words);chip->setVisible(chips);
                }
                settle();
                bool kept=name->text()==long_name&&score->text()=="99.69%"&&change->text()=="(was 100.00%)"&&change->isVisible();
                for(const auto& [chip_name,words]:shown) {
                    const auto* chip=header->findChild<QLabel*>(chip_name);kept=kept&&chip->text()==words&&chip->isVisible()==chips;
                }
                return kept;
            },15000);
        };
        QVERIFY(hold(false));
        const auto bare_width=window->minimumSizeHint().width();const auto bare_height=header->height();
        QVERIFY(hold(true));
        // The chips take a row of their own, so they never widen the window, and the window stays at its minimum.
        QVERIFY2(window->minimumSizeHint().width()<=bare_width,qPrintable(QString("%1 with chips, %2 without").arg(window->minimumSizeHint().width()).arg(bare_width)));
        QCOMPARE(window->width(),window->minimumSizeHint().width());
        // The name elides but keeps a readable width.
        QVERIFY2(name->width()<name->fontMetrics().horizontalAdvance(long_name),qPrintable(QString::number(name->width())));
        QVERIFY2(name->width()>=name->fontMetrics().averageCharWidth()*8,qPrintable(QString::number(name->width())));
        for(const auto& [chip_name,words]:shown) {
            auto* chip=header->findChild<QLabel*>(chip_name);
            QVERIFY2(chip->isVisible()&&chip->width()>=chip->sizeHint().width(),
                     qPrintable(QString("%1: %2 of %3, window %4").arg(chip_name).arg(chip->width()).arg(chip->sizeHint().width()).arg(window->width())));
            QVERIFY2(chip->geometry().top()>name->geometry().bottom(),chip_name);
            for(auto* other:{name,score,change}) QVERIFY2(!chip->geometry().intersects(other->geometry()),chip_name);
            QVERIFY2(chip->geometry().right()<header->width(),chip_name);
        }
        // With nothing to show, the row takes no room.
        QVERIFY(header->height()>bare_height);
        QVERIFY(hold(false));
        QCOMPARE(header->height(),bare_height);
    }
    void header_pills_group_into_may_change_needs_action_and_the_status_bar()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const auto root=native_path(directory.path())/"grouped";save_project_new(fixture.project,root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        auto* workspace = qobject_cast<DiffWorkspace*>(window.widget());
        QVERIFY(workspace);
        workspace->open_mapper_selection("entry", "unit");
        auto* header=window->findChild<QWidget*>("diffHeader");QVERIFY(header);
        // One indicator gathers the reasons a score may change; the chips it replaces are gone.
        QVERIFY(header->findChild<QLabel*>("diffMayChange",Qt::FindDirectChildrenOnly));
        for(const char* gone:{"diffChipBuildFailed","diffChipExtent","diffChipFiller","diffChipNumbered","diffChipIncomplete"})
            QVERIFY2(!window->findChild<QWidget*>(gone),gone);
        // What needs action stays a pill of its own in the header, never folded away.
        for(const char* pill:{"diffChipObjectChanged","diffChipObjectUnchanged","diffChipStale","diffChipStorage",
                              "diffChipReplicated","diffChipOriginalOnly","diffChipRebuiltOnly"})
            QVERIFY2(header->findChild<QLabel*>(pill,Qt::FindDirectChildrenOnly),pill);
        QCOMPARE(header->findChild<QLabel*>("diffChipStale")->text(),QString("stale"));
        // The states of this window move to the status bar, under the same names.
        const std::vector<std::pair<const char*,QString>> segments{{"diffChipBuild","Build in progress"},
            {"diffChipUnsaved","Mapping has unsaved changes"},{"diffChipCriteria","Custom criteria"},{"diffChipMasks",{}}};
        for(const auto& [segment,words]:segments) {
            auto* label=window->statusBar()->findChild<QLabel*>(segment);QVERIFY2(label,segment);
            QVERIFY2(!header->findChild<QWidget*>(segment),segment);
            if(!words.isEmpty())QCOMPARE(label->text(),words);
        }
        QVERIFY(!window->statusBar()->findChild<QLabel*>("diffChipCriteria")->toolTip().isEmpty());
    }
    void the_may_change_indicator_lists_each_reason_and_warns_while_unfinished()
    {
        QWidget parent;MayChangeIndicator indicator("testMayChange",&parent);
        indicator.set_reasons({});
        QVERIFY(indicator.isHidden()&&indicator.toolTip().isEmpty());
        indicator.set_reasons({{MayChange::SizeUnconfirmed,"Nothing proves where it ends."}});
        QVERIFY(!indicator.isHidden());
        QCOMPARE(indicator.text(),QString("may change: size unconfirmed"));
        QCOMPARE(indicator.level(),ChipLevel::Caution);
        QVERIFY2(indicator.toolTip().contains("Size unconfirmed: Nothing proves where it ends."),qPrintable(indicator.toolTip()));
        // Several reasons: a count, and every one of them in the tooltip in glossary words.
        indicator.set_reasons({{MayChange::SizeUnconfirmed,"a"},{MayChange::ComparisonUnfinished,"b"},{MayChange::TrailingPadding,"c"},{MayChange::NumberedNames,"d"}});
        QCOMPARE(indicator.text(),QString("may change: size unconfirmed +3"));
        QCOMPARE(indicator.reasons(),(QStringList{"size unconfirmed","comparison unfinished","trailing padding","only numbered names differ"}));
        for(auto word:indicator.reasons()) { word[0]=word[0].toUpper();QVERIFY2(indicator.toolTip().contains(word+": "),qPrintable(word)); }
        // An unfinished comparison can't be relied on, so the mark is a warning, not a caution.
        QCOMPARE(indicator.level(),ChipLevel::Warning);
        indicator.set_reasons({{MayChange::NumberedNames,"d"}});
        QCOMPARE(indicator.level(),ChipLevel::Caution);
        QCOMPARE(indicator.text(),QString("may change: only numbered names differ"));
    }
    void a_missing_object_is_named_by_a_clean_path()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const auto root=native_path(directory.path())/"missing-object";save_project_new(fixture.project,root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        auto* banner=dynamic_cast<SetupBanner*>(window->findChild<QWidget*>("diffBanner"));QVERIFY(banner);
        // A path joined from a root and a relative one keeps its dot parts and its mixed slashes. Messages show neither.
        window.follow_symbol("entry","unit");
        window.open_object(QDir::toNativeSeparators(directory.path())+"\\build/sub\\../missing.obj");
        QTRY_VERIFY2_WITH_TIMEOUT(banner->message().contains("is not in"),qPrintable(banner->message()),15000);
        const auto clean=QDir::toNativeSeparators(directory.path()+"/build");
        QVERIFY2(banner->message().startsWith("missing.obj is not in "+clean+". Build it (F7) or check the objects folder"),qPrintable(banner->message()));
        QVERIFY2(!banner->message().contains(".."),qPrintable(banner->message()));
    }
    void the_status_bar_says_when_the_object_was_built_and_what_a_rebuild_did()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const auto root=native_path(directory.path())/"built-project";save_project_new(fixture.project,root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        auto* status=window->findChild<QLabel*>("diffStatus");auto* summary=window->findChild<QLabel*>("diffStatusSummary");QVERIFY(status&&summary);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        QTRY_VERIFY2_WITH_TIMEOUT(summary->text().contains(" built "),qPrintable(summary->text()),15000);
        QVERIFY(summary->text().contains("Mapping saved"));
        QVERIFY(!summary->text().contains("unchanged"));
        // Refreshing an object nobody rewrote claims nothing.
        window->findChild<QPushButton*>("diffRefresh")->click();
        QTest::qWait(200);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        QVERIFY2(!summary->text().contains("unchanged"),qPrintable(summary->text()));
        auto* change=window->findChild<QLabel*>("diffScoreChange");QVERIFY(change&&!change->isVisibleTo(window));
        // A rewritten object with the same bytes keeps its score, and says so beside it.
        std::filesystem::last_write_time(fixture.object_path,std::filesystem::last_write_time(fixture.object_path)+std::chrono::seconds(5));
        window->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY2_WITH_TIMEOUT(change->isVisibleTo(window)&&change->text()=="unchanged by the build",qPrintable(change->text()),15000);
        QVERIFY2(!summary->text().contains("unchanged"),qPrintable(summary->text()));
    }
    void a_build_note_goes_when_an_export_package_is_compared()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffRecordFixture fixture(native_path(directory.path()));
        MainWindow mapper; mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        auto* status = window->findChild<QLabel*>("diffStatus"); auto* change = window->findChild<QLabel*>("diffScoreChange");
        QVERIFY(status && change);
        window.follow_symbol("record", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        std::filesystem::last_write_time(fixture.object_path, std::filesystem::last_write_time(fixture.object_path) + std::chrono::seconds(5));
        window->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY2_WITH_TIMEOUT(change->isVisibleTo(window) && change->text() == "unchanged by the build", qPrintable(change->text()), 15000);
        // The package's score was never built here, so no note about the build stays beside it.
        window.open_package(text(fixture.package_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains(" · package "), qPrintable(status->text()), 15000);
        QVERIFY2(!change->isVisibleTo(window), qPrintable(change->text()));
    }
    void clearing_the_objects_folder_marks_the_scores_on_screen_out_of_date()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid()); testing::DiffFixture fixture(native_path(directory.path()));
        ProjectEditor editor(load_project_snapshot(fixture.root));
        editor.apply("Configure objects folder", [&](Project& p) { p.diff_configuration = parse_diff_configuration({{"diff.toml",
            "schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='rebuilt.obj'\n"}}); });
        (void)commit_project_changes(editor.base(), editor.prepare_save("Configure objects folder"));
        MainWindow mapper; mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger(); auto window = compare::object(mapper); QVERIFY(window);
        window.follow_symbol("entry", "unit");
        auto* status = window.status();
        QVERIFY(status);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(!status->property("outOfDate").toBool());
        QPointer<SymbolPage> old_page(&window.symbol_page());
        // Removing the folder resets the pages and leaves the workspace open.
        mapper.session().update_diff_configuration(parse_diff_configuration({{"diff.toml", "schema_version=1\n"}}), mapper.session().info().generation);
        QTRY_VERIFY_WITH_TIMEOUT(old_page.isNull() && !mapper.session().busy(), 15000);
        QVERIFY(window && window->isVisible());
        QCOMPARE(mapper.comparison_workspace()->size(), DiffWorkspace::Project);
        mapper.activate_symbol("entry", Rva{0x1000});
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        status = window.status();
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("No objects folder is set"), qPrintable(status->text()), 15000);
        QVERIFY(status->property("outOfDate").toBool());
        QVERIFY(window.findChild<QLabel*>("diffChipStale")->isVisibleTo(window.widget()));
        QVERIFY(!status->text().contains("100.00% strict"));
    }
    void a_score_change_without_a_build_clears_what_the_build_did_and_shows_no_out_of_date_pill()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()),true);
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window->show();
        auto* status=window->findChild<QLabel*>("diffStatus");auto* change=window->findChild<QLabel*>("diffScoreChange");
        auto* stale=window->findChild<QLabel*>("diffChipStale");QVERIFY(status&&change&&stale);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        // A rewrite that leaves the score as it was says so beside it.
        std::filesystem::last_write_time(fixture.object_path,std::filesystem::last_write_time(fixture.object_path)+std::chrono::seconds(5));
        window->findChild<QPushButton*>("diffRefresh")->click();
        QTRY_VERIFY2_WITH_TIMEOUT(change->isVisibleTo(window)&&change->text()=="unchanged by the build",qPrintable(change->text()),15000);
        // A mapping edit then changes the score. The build did not, so nothing says it did.
        struct ShowSpy : QObject {
            bool shown=false;
            bool eventFilter(QObject*,QEvent* event) override { if(event->type()==QEvent::Show)shown=true;return false; }
        } spy;
        stale->installEventFilter(&spy);
        SymbolEdit edit;edit.symbol_id="external";edit.name="_ChangedFallback";edit.rva=Rva{0x2000};
        edit.binding=SymbolBinding::External;edit.kind=SymbolKind::Data;
        const auto generation=mapper.session().info().generation;
        mapper.session().update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy()&&mapper.session().info().generation>generation,15000);
        QTRY_VERIFY2_WITH_TIMEOUT(!status->text().contains("100.00% strict")&&status->text().contains("strict")&&!status->property("outOfDate").toBool(),
                                  qPrintable(status->text()),15000);
        // The edit is compared again at once, so the scores never read as out of date.
        QVERIFY(!spy.shown);
        QVERIFY2(!change->isVisibleTo(window),qPrintable(change->text()));
        // Undo is another edit, not a build.
        mapper.session().undo();
        QTRY_VERIFY2_WITH_TIMEOUT(!mapper.session().busy()&&status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        QVERIFY2(!change->isVisibleTo(window),qPrintable(change->text()));
        QVERIFY(!spy.shown);
    }
    void a_copy_or_a_missing_pdb_keeps_the_scores_out_of_date()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        auto* status=window->findChild<QLabel*>("diffStatus");auto* stale=window->findChild<QLabel*>("diffChipStale");QVERIFY(status&&stale);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict")&&!status->property("outOfDate").toBool(),qPrintable(status->text()),15000);
        // A PDB that can't be read leaves the old scores on screen, out of date.
        const auto bad=native_path(directory.path())/"bad.pdb";
        { std::ofstream output(bad,std::ios::binary);output<<"not a PDB"; }
        window.open_type_pdb(text(bad.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->property("outOfDate").toBool()&&stale->isVisibleTo(window),qPrintable(status->text()),15000);
        const auto failure=status->text();
        // Copying the rows changes nothing about the scores.
        auto* copy=window->findChild<QAction*>("diffCopyUnified");QVERIFY(copy&&copy->isEnabled());
        copy->trigger();
        QVERIFY2(window->statusBar()->currentMessage().startsWith("Copied "),qPrintable(window->statusBar()->currentMessage()));
        QCOMPARE(status->text(),failure);
        QVERIFY(status->property("outOfDate").toBool()&&stale->isVisibleTo(window));
        // Nor does a search for the object's own PDB that finds none.
        window.find_type_pdb();
        QVERIFY2(status->text().contains("PDB"),qPrintable(status->text()));
        QVERIFY(status->property("outOfDate").toBool()&&stale->isVisibleTo(window));
    }
    void the_modules_list_reads_in_binary_order_in_folders_and_a_unit_can_be_marked_complete()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        auto project=fixture.project;
        const auto section=project.contributions.front().section_id;
        project.modules.push_back({"later","z/later","later.obj","modules/later.toml"});
        project.modules.push_back({"earliest","a/empty","empty.obj","modules/empty.toml"});
        project.contributions.push_back({"later-code","later",section,Rva{0x1006},2,SectionKind::Code,1});
        const auto root=native_path(directory.path())/"folders";save_project_new(project,root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        auto* modules=mapper.findChild<QTreeView*>("modulesView");QVERIFY(modules);
        const auto* model=modules->model();
        // In the order they start, so z comes before a, whose module has no address and goes last.
        QCOMPARE(model->rowCount(),3);
        QCOMPARE(model->index(0,0).data().toString(),QString("Unit"));
        QCOMPARE(model->index(1,0).data().toString(),QString("z"));
        QCOMPARE(model->index(2,0).data().toString(),QString("a"));
        const auto folder=model->index(1,0);
        QCOMPARE(model->index(0,0,folder).data().toString(),QString("later"));
        QCOMPARE(model->index(0,0,folder).data(Qt::UserRole).toString(),QString("later"));
        // A folder is no module, so clicking it leaves the selector alone, and folds survive the list being rebuilt.
        auto* selector=mapper.findChild<QComboBox*>("moduleSelector");QVERIFY(selector);
        selector->setCurrentIndex(1);const auto chosen=selector->currentData();
        emit modules->clicked(folder);
        QCOMPARE(selector->currentData(),chosen);
        QVERIFY(modules->isExpanded(folder));
        modules->collapse(folder);
        mapper.session().rename_module("earliest","a/renamed");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy()&&modules->model()->index(2,0).isValid()&&modules->model()->index(0,0,modules->model()->index(2,0)).data().toString()==QString("renamed"),15000);
        QVERIFY(!modules->isExpanded(modules->model()->index(1,0)));
        // The flag goes into the project's settings, and comes off again without leaving anything behind.
        const auto before=mapper.session().info().diff_configuration;
        const auto marked=with_diff_unit_complete(before,"unit",true);
        QVERIFY(marked.units().at("unit").complete);
        const auto cleared=with_diff_unit_complete(marked,"unit",false);
        QVERIFY(!cleared.units().contains("unit"));
        QVERIFY(with_diff_unit_complete(marked,"unit",true).files()==marked.files());
        // The Units tab shows it, once the mark reaches the project.
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        diff::UnitOverview row;row.id="unit";row.name="Unit";window.set_unit_scores(std::make_shared<const std::vector<diff::UnitOverview>>(std::vector{row}));
        auto* units=window->findChild<QListWidget*>("diffUnits");QVERIFY(units);
        QCOMPARE(units->item(0)->text(),QString("Unit"));
        mapper.session().update_diff_configuration(marked,mapper.session().info().generation);
        QTRY_COMPARE_WITH_TIMEOUT(units->item(0)->text(),QStringLiteral("Unit ✓"),15000);
        QVERIFY(units->item(0)->toolTip().contains("Marked done"));
    }
    void a_compile_elsewhere_delays_the_object_and_a_changed_one_is_only_reported()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const auto root=native_path(directory.path())/"watched-project";save_project_new(fixture.project,root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        auto* status=window->findChild<QLabel*>("diffStatus");auto* changed=window->findChild<QLabel*>("diffChipObjectChanged");
        auto* refresh=window->findChild<QPushButton*>("diffRefresh");QVERIFY(status&&changed&&refresh);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        QVERIFY(!changed->isVisibleTo(window));
        // A rewrite while the workspace is active refreshes the selected object once.
        QTest::qWait(600);
        static std::atomic<unsigned> reads = 0;
        reads = 0;
        detail::set_output_read_observer([](auto, const auto&) { ++reads; });
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        testing::PdbDiffFixture::write(fixture.object_path,read_binary(fixture.object_path));
        QTRY_VERIFY_WITH_TIMEOUT(reads.load() == 1 && status->text().contains("100.00% strict"), 5000);
        QVERIFY(!changed->isVisibleTo(window));
        // F5 while another program compiles waits, keeps F5 available, and reads when it ends.
        bool compiling=true;
        output_reads().set_compile_probe([&]{return compiling;});
        const auto restore=qScopeGuard([]{output_reads().set_compile_probe({});});
        refresh->click();
        QVERIFY2(status->text().contains("Waiting for the compile to finish"),qPrintable(status->text()));
        QVERIFY(window->findChild<QLabel*>("diffChipBuild")->text().contains("compile", Qt::CaseInsensitive));
        QVERIFY(refresh->isEnabled());
        compiling=false;
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        QVERIFY(!changed->isVisibleTo(window));
        // F5 again while waiting reads regardless.
        compiling=true;
        refresh->click();
        QVERIFY(output_reads().waiting_for_outside_compile());
        refresh->click();
        QVERIFY(!output_reads().waiting_for_outside_compile());
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        compiling=false;
    }
    void masks_that_match_are_reported_without_mutation()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        auto project=fixture.project;DiffMask mask;mask.id="unused";mask.image_sha256=project.image.sha256;mask.symbol="entry";
        mask.offset=1;mask.size=1;mask.note="Review this matching range";project.diff_configuration=with_diff_mask({},mask);
        const auto root=native_path(directory.path())/"unused-project";save_project_new(project,root);const auto before=read_saved_snapshot(root);
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");auto* explanation=window->findChild<QPlainTextEdit*>("diffExplain");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("no longer needed: 1"),qPrintable(status->text()),15000);
        QVERIFY(status->text().contains("masked bytes by kind, original / your object: ")&&status->text().contains("unsolved 1 / 0 B"));
        QVERIFY(explanation->toPlainText().contains("no longer needed in this comparison"));
        window->findChild<QCheckBox*>("diffIgnoreMasks")->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("masks off")&&!status->text().contains("no longer needed"),15000);
        QVERIFY(!mapper.session().info().dirty);const auto after=read_saved_snapshot(root);
        QCOMPARE(after.project().digest,before.project().digest);QCOMPARE(after.project().diff_configuration.masks().size(),std::size_t{1});
    }
    void unknown_mask_unit_is_visible_above_the_single_comparison()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto project = fixture.project;
        DiffMask mask;
        mask.id = "misspelled"; mask.unit = "unti"; mask.symbol = "entry";
        mask.image_sha256 = project.image.sha256; mask.offset = 1; mask.size = 1; mask.note = "Reviewed";
        project.diff_configuration = with_diff_mask({}, mask);
        const auto root = native_path(directory.path()) / "unknown-mask-unit";
        save_project_new(project, root);
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("strict"), 15000);
        auto* banner = dynamic_cast<SetupBanner*>(window->findChild<QWidget*>("diffBanner"));
        QVERIFY(banner && !banner->isHidden());
        QCOMPARE(banner->message(), QString("Mask \"misspelled\" refers to unknown object \"unti\". Correct the mask's object in settings."));
        QVERIFY(!mapper.session().info().dirty);
    }
    void listed_masks_are_read_only_and_source_scoped()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const auto image=load_pe(fixture.image_path);auto project=fixture.project;
        DiffMask mask;mask.id="review";mask.symbol="entry";mask.unit="unit";mask.image_sha256=image.sha256();
        mask.offset=1;mask.size=1;mask.note="Reviewed GUI fixture difference";
        project.diff_configuration=with_diff_mask({},mask);
        const auto root=native_path(directory.path())/"masked-project",package=native_path(directory.path())/"package";
        save_project_new(project,root);const auto before=load_project_snapshot(root);
        (void)export_project(before,image,package);
        auto bytes=read_binary(fixture.object_path);const auto object=diff::parse_coff(bytes);const auto index=*diff::find_definition(object,"Entry");
        bytes[object.sections()[*object.symbols()[index].section].raw_offset+1]=std::byte{2};
        {std::ofstream out(fixture.object_path,std::ios::binary|std::ios::trunc);out.exceptions(std::ios::badbit|std::ios::failbit);
            out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));}
        MainWindow mapper;mapper.open_project(text(root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");auto* ignore=window->findChild<QCheckBox*>("diffIgnoreMasks");
        auto* rows=window->findChild<QTableView*>("diffRows");auto* explain=window->findChild<QPlainTextEdit*>("diffExplain");
        auto* source=window->findChild<QComboBox*>("diffTargetSource");QVERIFY(status&&ignore&&rows&&explain&&source);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("effective 100.00% strict")&&!status->text().contains("comparison unfinished"),qPrintable(status->text()),15000);
        QVERIFY(status->text().contains("99.50% strict"));
        const auto screenshot=qEnvironmentVariable("DIFFZILLA_DIFF_MASK_CAPTURE");
        if(!screenshot.isEmpty())QVERIFY(window->grab().save(screenshot));
        QVERIFY(rows->model()->index(0,0).data(Qt::ToolTipRole).toString().contains("Own mask bytes: original 1 / your object 0"));
        rows->setCurrentIndex(rows->model()->index(0,0));QTRY_VERIFY_WITH_TIMEOUT(explain->toPlainText().contains(text(mask.note)),5000);
        const auto generation=mapper.session().info().generation;const auto digest=mapper.session().info().digest;
        ignore->setChecked(true);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("masks off")&&!status->text().contains("effective"),qPrintable(status->text()),15000);
        QVERIFY(!status->text().contains("comparison unfinished"));QCOMPARE(mapper.session().info().generation,generation);QCOMPARE(mapper.session().info().digest,digest);
        QVERIFY(!mapper.session().info().dirty);
        source->setCurrentIndex(1);ignore->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("saved snapshot")&&status->text().contains("effective 100.00% strict"),15000);
        window.open_package(text(package.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("package ")&&!status->text().contains("effective"),15000);
        QVERIFY(!ignore->isEnabled());QVERIFY(!explain->toPlainText().contains(text(mask.note)));
        source->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(ignore->isEnabled()&&status->text().contains("effective 100.00% strict"),15000);
        QVERIFY(!mapper.session().info().dirty);QCOMPARE(read_saved_snapshot(root).project().digest,before.project().digest);
    }
    void data_presentations_data()
    {
        QTest::addColumn<bool>("bss");QTest::newRow("initialized")<<false;QTest::newRow("reserved")<<true;
    }
    void data_presentations()
    {
        QFETCH(bool,bss);
        QTemporaryDir directory;QVERIFY(directory.isValid());const auto root=native_path(directory.path());
        const auto image=[&]{
            const auto seed=testing::diff_data_view_image(bss);if(bss)return seed;
            auto bytes=std::vector<std::byte>(seed.bytes().begin(),seed.bytes().end());
            const std::array<unsigned,8> literal={65,0,66,0x82,0xa0,67,0,68};
            for(std::size_t i=0;i<literal.size();++i)bytes[testing::SyntheticPe::at(0x2100)+i]=std::byte(literal[i]);
            return parse_pe(std::move(bytes));
        }();
        const auto project_root=root/"project",image_path=root/"original.exe",packet=root/"package";
        save_project_new(testing::diff_data_view_project(image,bss),project_root);
        {std::ofstream output(image_path,std::ios::binary);output.write(reinterpret_cast<const char*>(image.bytes().data()),static_cast<std::streamsize>(image.bytes().size()));output.flush();QVERIFY(output.good());}
        (void)export_project(load_project_snapshot(project_root),image,packet);
        MainWindow mapper;mapper.open_project(text(project_root.generic_string()),text(image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        unsigned navigations=0;
        std::uint32_t last_visit=0;
        compare::Access window=compare::new_object(mapper.project_context(),[&](Rva rva){++navigations;last_visit=rva.value;},&mapper);window->show();
        window.follow_symbol("owner","owner-module");window.open_object(text((packet/"objects/owner.obj").generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");auto* statistics=window->findChild<QLabel*>("diffDataStatistics");
        auto* view_status=window->findChild<QLabel*>("diffDataViewStatus");auto* mode=window->findChild<QComboBox*>("diffDataMode");
        auto* encoding=window->findChild<QComboBox*>("diffStringEncoding");auto* width=window->findChild<QComboBox*>("diffWordSize");
        auto* rows=window->findChild<QTableView*>("diffRows");auto* rebind=window->findChild<QAction*>("diffRebindReference");
        auto* source=window->findChild<QComboBox*>("diffTargetSource");
        QVERIFY(status&&statistics&&view_status&&mode&&encoding&&width&&rows&&rebind&&source);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("_owner \u2194 _owner")&&!status->property("outOfDate").toBool(),15000);
        if(bss){QVERIFY(!mode->isEnabled()&&!encoding->isEnabled()&&!width->isEnabled());QVERIFY(view_status->text().contains("reserved geometry"));QVERIFY(statistics->text().contains("BSS geometry"));return;}
        // Data with a relocated field opens as Words until a mode is chosen.
        QTRY_VERIFY_WITH_TIMEOUT(view_status->text().contains("Showing 4/4")&&mode->currentIndex()==1,15000);
        const auto generation=mapper.session().info().generation;const auto header=status->text();const auto counts=statistics->text();
        mode->setCurrentIndex(3);
        QTRY_VERIFY_WITH_TIMEOUT(view_status->text().contains("Your object has no CodeView type")&&!view_status->text().contains("Rendering"),10000);
        QCOMPARE(mapper.session().info().generation,generation);QVERIFY(!mapper.session().info().dirty);
        mode->setCurrentIndex(1);QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(),4,10000);
        QVERIFY(width->isEnabled()&&!encoding->isEnabled());
        rows->setCurrentIndex(rows->model()->index(2,0));QVERIFY(rows->currentIndex().data().toString().startsWith("8:"));
        QTRY_VERIFY_WITH_TIMEOUT(rebind->isEnabled(),5000);auto visits=navigations;
        // The field's own row says what it points at, in its tooltip and in Details, and can be copied.
        QVERIFY(rows->currentIndex().data(Qt::DisplayRole).toString().contains("?? ?? ?? ??"));
        QVERIFY(rows->currentIndex().data(Qt::ToolTipRole).toString().contains("+0x8 ")&&rows->currentIndex().data(Qt::ToolTipRole).toString().contains("Original: "));
        QVERIFY(window->findChild<QPlainTextEdit*>("diffExplain")->toPlainText().contains("+0x8 "));
        QVERIFY(window->findChild<QAction*>("diffCopyFieldName")->isEnabled());
        auto* copy_field_name = window->findChild<QAction*>("diffCopyFieldName");
        testing::reachability::EffectReceipt copy_name_effect(copy_field_name);
        copy_field_name->trigger();
        QVERIFY(!QApplication::clipboard()->text().isEmpty());
        QCOMPARE(QApplication::clipboard()->text(),QString("_owner"));
        copy_name_effect.write("Copied the field target name _owner.");
        auto* copy_address=window->findChild<QAction*>("diffCopyFieldAddress");QVERIFY(copy_address && copy_address->isEnabled());
        testing::reachability::EffectReceipt copy_address_effect(copy_address);
        copy_address->trigger();QCOMPARE(QApplication::clipboard()->text(),QString("0x402100"));
        copy_address_effect.write("Copied the field target address 0x402100.");
        // In Hex a row holds several things, so clicking a field's bytes follows that field, and clicking elsewhere the row.
        mode->setCurrentIndex(0);QTRY_VERIFY_WITH_TIMEOUT(view_status->text().contains("Showing 1/1")&&!view_status->text().contains("Rendering"),10000);
        rows->setCurrentIndex(rows->model()->index(0,1));
        QTRY_VERIFY_WITH_TIMEOUT(navigations>visits,5000);const auto row_visit=last_visit;
        auto* row_delegate=static_cast<DiffDelegate*>(rows->itemDelegate());
        const auto first_cell=rows->model()->index(0,0);const auto cell=rows->visualRect(first_cell);
        int field_x=-1;
        for(int x=cell.left();x<cell.right()&&field_x<0;++x)
            if(const auto* token=row_delegate->token_at(first_cell,QPointF(x,cell.center().y()));token&&token->field)field_x=x;
        QVERIFY(field_x>=0);
        QTest::mouseClick(rows->viewport(),Qt::LeftButton,{},QPoint(field_x,cell.center().y()));
        QTRY_COMPARE_WITH_TIMEOUT(last_visit,row_visit+8,5000);
        QTest::mouseClick(rows->viewport(),Qt::LeftButton,{},QPoint(cell.left()+2,cell.center().y()));
        QTRY_COMPARE_WITH_TIMEOUT(last_visit,row_visit,5000);
        mode->setCurrentIndex(1);QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(),4,10000);
        rows->setCurrentIndex(rows->model()->index(2,0));QTRY_VERIFY_WITH_TIMEOUT(rebind->isEnabled(),5000);visits=navigations;
        mode->setCurrentIndex(2);QTRY_VERIFY_WITH_TIMEOUT(view_status->text().contains("Showing 1/1"),10000);
        QVERIFY(encoding->isEnabled()&&!width->isEnabled());QVERIFY(rebind->isEnabled());
        QCOMPARE(navigations,visits);QCOMPARE(rows->currentIndex().row(),0);
        mode->setCurrentIndex(1);QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(),4,10000);
        QCOMPARE(rows->currentIndex().row(),2);QCOMPARE(navigations,visits);
        width->setCurrentIndex(2);QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(),13,10000);
        width->setCurrentIndex(0);mode->setCurrentIndex(2);
        for(int value=0;value<4;++value)encoding->setCurrentIndex(value);
        QTRY_VERIFY_WITH_TIMEOUT(view_status->text().contains("Showing 1/1")&&!view_status->text().contains("Rendering"),10000);
        const auto evidence=qEnvironmentVariable("DIFFZILLA_DIFF_DATA_SCREENSHOT");
        if(!evidence.isEmpty()){
            encoding->setCurrentIndex(2);QTRY_VERIFY_WITH_TIMEOUT(!view_status->text().contains("Rendering"),10000);
            auto path=evidence;path.replace(".png","-strings.png");QVERIFY(window->grab().save(path));
        }
        window->findChild<QLineEdit*>("diffTargetSelector")->setFocus();const auto focus=QApplication::focusWidget();mode->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(view_status->text().contains("Showing 1/1")&&!view_status->text().contains("Rendering"),10000);
        QCOMPARE(QApplication::focusWidget(),focus);QCOMPARE(status->text(),header);QCOMPARE(statistics->text(),counts);
        QCOMPARE(mapper.session().info().generation,generation);QVERIFY(!mapper.session().info().dirty);
        source->setCurrentIndex(1);QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("saved snapshot")&&mode->isEnabled(),15000);
        mode->setCurrentIndex(1);QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(),4,10000);QVERIFY(!rebind->isEnabled());
        window.open_package(text(packet.generic_string()));
        auto* package_unit=window->findChild<QComboBox*>("diffPackageUnit");
        QTRY_VERIFY_WITH_TIMEOUT(package_unit->count()>0,15000);package_unit->setCurrentText("owner-module");
        auto* selector=window->findChild<QLineEdit*>("diffTargetSelector");
        QTRY_VERIFY_WITH_TIMEOUT(window->findChild<QListWidget*>("diffPackageSymbols")->count()>0,15000);
        selector->setText("owner");QTest::keyClick(selector,Qt::Key_Return);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("_owner \u2194 _owner")&&status->text().contains("package")&&mode->isEnabled(),15000);
        QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(),4,10000);QVERIFY(!rebind->isEnabled());
        const auto screenshot=qEnvironmentVariable("DIFFZILLA_DIFF_DATA_SCREENSHOT");
        if(!screenshot.isEmpty())QVERIFY(window->grab().save(screenshot));
        mode->setCurrentIndex(2);encoding->setCurrentIndex(2);window->close();QTRY_VERIFY_WITH_TIMEOUT(!window,10000);
        QVERIFY(!mapper.session().info().dirty);
    }
    void diff_capture_does_not_hold_editor_and_rejects_old_generation()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        Session session;session.open(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded&&!session.busy(),15000);
        auto editor=std::make_shared<std::atomic<QThread*>>(nullptr);
        session.enqueue([editor]{editor->store(QThread::currentThread());});
        QTRY_VERIFY_WITH_TIMEOUT(editor->load()!=nullptr,5000);
        DiffReadGate gate(session);bool received=false;DiffTargetCapture old;
        session.read_diff_target("entry","unit",[&](DiffTargetCapture value){old=std::move(value);received=true;},true);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(),5000);
        QVERIFY(gate.thread()!=QThread::currentThread());QVERIFY(gate.thread()!=editor->load());
        const auto generation=session.info().generation;
        session.rename_module("unit","Renamed unit");
        QTRY_VERIFY_WITH_TIMEOUT(session.info().generation>generation&&!session.busy(),5000);
        QVERIFY(!received);gate.release();
        QTRY_VERIFY_WITH_TIMEOUT(received,5000);
        QVERIFY(!old.input&&!old.symbol&&!old.revision.valid()&&!old.problem.isEmpty());
        bool fresh=false;DiffTargetCapture current;
        session.read_diff_target("entry","unit",[&](DiffTargetCapture value){current=std::move(value);fresh=true;},true);
        QTRY_VERIFY_WITH_TIMEOUT(fresh,5000);
        QVERIFY2(current.input!=nullptr,qPrintable(current.problem));
        QVERIFY(current.symbol&&current.symbol->id=="entry");
        QVERIFY(current.generation==session.info().generation&&current.revision.modules()[0].name=="Renamed unit");
        bool saved=false;DiffTargetCapture baseline;
        session.read_diff_target("entry","unit",[&](DiffTargetCapture value){baseline=std::move(value);saved=true;},true,DiffTargetSource::Saved);
        QTRY_VERIFY_WITH_TIMEOUT(saved,5000);
        QVERIFY2(baseline.input!=nullptr,qPrintable(baseline.problem));
        QVERIFY(!baseline.symbol&&baseline.source==DiffTargetSource::Saved&&baseline.revision.modules()[0].name=="Unit");
        QVERIFY(current.revision.work_stats().legacy_materializations==0&&baseline.revision.work_stats().legacy_materializations==0);
    }
    void diff_capture_keeps_only_latest_pending_selection()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        Session session;session.open(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded&&!session.busy(),15000);
        DiffReadGate gate(session);bool first=false,missing=false,latest=false;
        DiffTargetCapture old,bad,current;
        session.read_diff_target("entry","unit",[&](DiffTargetCapture value){old=std::move(value);first=true;},true);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(),5000);
        session.read_diff_target("missing","unit",[&](DiffTargetCapture value){bad=std::move(value);missing=true;},true);
        session.read_diff_target("entry","unit",[&](DiffTargetCapture value){current=std::move(value);latest=true;},true);
        QTRY_VERIFY_WITH_TIMEOUT(missing,5000);
        QVERIFY(!bad.input&&!bad.symbol&&!bad.problem.isEmpty());QVERIFY(!latest);
        gate.release();QTRY_VERIFY_WITH_TIMEOUT(first&&latest,5000);
        QVERIFY(!old.input&&!old.symbol&&!old.problem.isEmpty());
        QVERIFY2(current.input!=nullptr,qPrintable(current.problem));
        QVERIFY(current.input->name=="Entry"&&current.symbol&&current.symbol->id=="entry");
        QCOMPARE(gate.starts(),2u);
    }
    void diff_capture_destruction_discards_queued_delivery()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        auto session=std::make_unique<Session>();session->open(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(session->info().loaded&&!session->busy(),15000);
        DiffReadGate gate(*session);bool received=false;QPointer<Session> alive(session.get());
        session->read_diff_target("entry","unit",[&](DiffTargetCapture){received=true;},true);
        QTRY_VERIFY_WITH_TIMEOUT(gate.entered(),5000);
        gate.release();session.reset();QVERIFY(!alive);
        QCoreApplication::sendPostedEvents(nullptr,QEvent::MetaCall);QTest::qWait(10);QVERIFY(!received);
    }
    void focus_loss_defers_configured_reads_until_activation()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const auto configuration=[](const char* object) {return parse_diff_configuration({{"diff.toml",
            "schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='"+std::string(object)+"'\n"}});};
        ProjectEditor editor(load_project_snapshot(fixture.root));
        editor.apply("Configure rebuilt path",[&](Project& p){p.diff_configuration=configuration("rebuilt.obj");});
        (void)commit_project_changes(editor.base(),editor.prepare_save("Configure rebuilt path"));
        struct Resume {~Resume(){QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));}} resume;
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");auto* status=window->findChild<QLabel*>("diffStatus");QVERIFY(status);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
        mapper.session().set_performance_tracing(true);auto starts=std::make_shared<std::atomic_uint>(0);
        connect(&mapper.session(),&Session::requestStarted,&mapper.session(),[starts](qulonglong,const QString& op){if(op=="diff-capture")++*starts;},Qt::DirectConnection);
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationInactive));
        auto future=read_binary(fixture.object_path);const auto captured=diff::parse_coff(future);
        future[captured.sections()[0].raw_offset+1]=std::byte{2};
        { std::ofstream output(native_path(directory.path())/"future.obj",std::ios::binary);
          output.write(reinterpret_cast<const char*>(future.data()),static_cast<std::streamsize>(future.size()));output.close();QVERIFY(output.good()); }
        const auto generation=mapper.session().info().generation;bool observed=false,stale=true;
        const auto observation=connect(&mapper.session(),&Session::infoChanged,&mapper,[&]{if(mapper.session().info().generation>generation){observed=true;stale&=status->property("outOfDate").toBool();}});
        mapper.session().update_diff_configuration(configuration("future.obj"),generation);
        QTRY_VERIFY_WITH_TIMEOUT(observed&&!mapper.session().busy(),15000);
        QVERIFY(stale);QTest::qWait(50);QCOMPARE(starts->load(),0u);
        QObject::disconnect(observation);
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("99.50% strict"),qPrintable(status->text()),15000);
        QVERIFY(starts->load()>0);
    }
    void live_source_classification()
    {
        const auto fixture = qEnvironmentVariable("DIFFZILLA_SOURCE_GUI_FIXTURE");
        if (fixture.isEmpty())
            QSKIP("Run through source_classification_gui_workflow for generated source-role inputs");
        const auto root = native_path(fixture);
        MainWindow mapper;
        mapper.open_project(text((root / "native").generic_string()), text((root / "original.exe").generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("view", "module");
        window.open_object(text((root / "package/objects/module.obj").generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* rows = window->findChild<QTableView*>("diffRows");
        auto* explanation = window->findChild<QPlainTextEdit*>("diffExplain");
        QVERIFY(status && rows && explanation);
        const auto expected = qEnvironmentVariable("DIFFZILLA_SOURCE_GUI_HEX");
        const auto current = [&] {
            return status->text().contains("_event_names") && rows->model() && rows->model()->rowCount() > 1 &&
                   rows->model()->index(1, 0).data().toString().simplified().contains(expected, Qt::CaseInsensitive);
        };
        QTRY_VERIFY2_WITH_TIMEOUT(current(), qPrintable(status->text() + " " + explanation->toPlainText()), 15000);
        if (qEnvironmentVariable("DIFFZILLA_SOURCE_GUI_COMPILER") == "1")
            QVERIFY(status->text().contains("compiler preimages"));
        QVERIFY(!explanation->toPlainText().contains("post-link-proof-basis"));
        auto* names = window->findChild<QCheckBox*>("diffCompareName");
        auto* preferences = window->findChild<QPushButton*>("diffRememberPreferences");
        QVERIFY(names && preferences);
        names->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(preferences->isEnabled(), 15000);
        auto generation = mapper.session().info().generation;
        preferences->click();
        QTRY_VERIFY_WITH_TIMEOUT(
            !mapper.session().busy() && mapper.session().info().generation > generation && current(), 15000);
        generation = mapper.session().info().generation;
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation &&
                                     names->isChecked() && current(),
                                 15000);
        const auto saved = read_saved_snapshot(root / "native").project();
        const auto field = std::ranges::find(saved.references, std::string("hint"), &ProjectReference::id);
        QVERIFY(field != saved.references.end());
        QCOMPARE(field->state, ReferenceState::Rejected);
    }
    void live_data_view_bounds_survive_settings_history_data()
    {
        QTest::addColumn<bool>("rejected");
        QTest::addColumn<bool>("compiler");
        QTest::newRow("accepted pointer") << false << false;
        QTest::newRow("rejected numeric field") << true << false;
        QTest::newRow("compiler accepted pointer") << false << true;
        QTest::newRow("compiler rejected numeric field") << true << true;
    }
    void live_data_view_bounds_survive_settings_history()
    {
        QFETCH(bool,rejected);
        QFETCH(bool, compiler);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        const auto image = testing::diff_data_view_image();
        const auto project_root = root / "project", image_path = root / "original.exe", packet = root / "package";
        auto project = testing::diff_data_view_project(image, false, rejected);
        if (compiler) {
            testing::add_post_link_fixture(project);
            const std::array<std::byte, 4> payload{std::byte{0x78}, std::byte{0x56}, std::byte{0x34}, std::byte{0x12}};
            project.extra_tables.back().rows = {
                {"gui-patch", "post-link-patch-v1", project.image.id, "patch-source", "1",
                 "{\"version\":1,\"location\":\"rva\",\"offset\":8448,\"size\":4,\"preimage_sha256\":\"" +
                     sha256(payload) + "\",\"note\":\"Compiler data GUI fixture\"}"},
                {"gui-bytes", "post-link-preimage-v1", "gui-patch", "patch-source", "2",
                 "{\"version\":1,\"offset\":0,\"bytes\":\"78563412\"}"}};
            for (auto& table : project.extra_tables)
                for (auto& row : table.rows) {
                    if (row.size() != 6 || row[1] != "ordinary-data-view-v1")
                        continue;
                    auto descriptor = QJsonDocument::fromJson(QByteArray::fromStdString(row[5])).object();
                    descriptor["dependency_digest"] = "";
                    row[5] = detail::prepare_ordinary_data_view_v1(
                        project, image, "owner",
                        QJsonDocument(descriptor).toJson(QJsonDocument::Compact).toStdString());
                }
        }
        save_project_new(project, project_root);
        {
            std::ofstream output(image_path,std::ios::binary);
            output.write(reinterpret_cast<const char*>(image.bytes().data()),static_cast<std::streamsize>(image.bytes().size()));
            output.flush(); QVERIFY(output.good());
        }
        (void)export_project(load_project_snapshot(project_root),image,packet);
        MainWindow mapper;
        mapper.open_project(text(project_root.generic_string()),text(image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* explanation = window->findChild<QPlainTextEdit*>("diffExplain");
        auto* names = window->findChild<QCheckBox*>("diffCompareName");
        auto* preferences = window->findChild<QPushButton*>("diffRememberPreferences");
        QVERIFY(status && explanation && names && preferences);
        window.follow_symbol("unknown","owner-module");
        window.open_object(text((packet / "objects/owner.obj").generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_unknown \u2194 _unknown")
            && explanation->toPlainText().contains("Mapping-declared ordinary data view of owner at byte offset 1"),
            qPrintable(status->text()),15000);
        QVERIFY(status->text().contains("size unconfirmed"));
        if (compiler) {
            QVERIFY(status->text().contains("compiler preimages"));
            QVERIFY(explanation->toPlainText().contains("Compiler-preimage bytes"));
            auto* rows = window->findChild<QTableView*>("diffRows");
            QVERIFY(rows && rows->model() && rows->model()->rowCount() > 0);
            window->findChild<QComboBox*>("diffDataMode")->setCurrentIndex(0);
            QTRY_VERIFY_WITH_TIMEOUT(rows->model()->index(0, 0).data(Qt::DisplayRole).toString().contains("56 34 12"), 10000);
        }
        auto* statistics = window->findChild<QLabel*>("diffDataStatistics");
        QVERIFY(statistics && !statistics->isHidden());
        QVERIFY(statistics->text().contains("size unconfirmed") && statistics->text().contains("values "));
        QVERIFY(explanation->toPlainText().contains("preview limited to the owner"));
        names->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(preferences->isEnabled(),15000);
        auto generation = mapper.session().info().generation;
        preferences->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation,15000);
        QTRY_VERIFY_WITH_TIMEOUT(preferences->isEnabled() && status->text().contains("_unknown \u2194 _unknown"),15000);
        QVERIFY(explanation->toPlainText().contains("preview limited to the owner"));
        generation = mapper.session().info().generation;
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation && names->isChecked(),15000);
        window.follow_symbol("same","owner-module");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("_same \u2194 _same") && explanation->toPlainText().contains("at byte offset 0"),15000);
        QVERIFY(status->text().contains("size unconfirmed"));
        window.follow_symbol("owner","owner-module");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("_owner \u2194 _owner")
            && explanation->toPlainText().contains("Mapping-declared ordinary data owner: 5 views"),15000);
        window.follow_symbol("view","owner-module");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("_view \u2194 _view") && explanation->toPlainText().contains("declared extent 4"),15000);
        window.follow_symbol("partial","owner-module");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("_partial \u2194 _partial")
            && status->text().contains("comparison unfinished") != rejected,15000);
        QCOMPARE(explanation->toPlainText().contains("Crossing or competing reference field"),!rejected);
    }
    void live_and_saved_owned_storage_rows_data()
    {
        QTest::addColumn<bool>("compiler");
        QTest::addColumn<bool>("absolute");
        QTest::addColumn<int>("patch_mode");
        QTest::newRow("strict-v2")<<false<<false<<0;
        QTest::newRow("strict-v2-compiler-equal")<<true<<false<<1;
        QTest::newRow("strict-v2-seh")<<false<<true<<0;
        QTest::newRow("strict-v2-seh-compiler-equal")<<true<<true<<1;
        QTest::newRow("strict-v2-compiler-restored-code")<<true<<false<<2;
        QTest::newRow("strict-v2-compiler-unknown-header")<<true<<false<<3;
        QTest::newRow("strict-v2-seh-compiler-restored-code")<<true<<true<<2;
        QTest::newRow("strict-v2-seh-compiler-restored-slot")<<true<<true<<4;
    }
    void live_and_saved_owned_storage_rows()
    {
        try {
            QFETCH(bool,compiler);
            QFETCH(bool,absolute);
            QFETCH(int,patch_mode);
            QTemporaryDir directory;QVERIFY(directory.isValid());const auto root=native_path(directory.path());
            auto image_bytes=testing::lifecycle_switch_bytes();
            if(absolute) {
                // Eight-byte SIB form of MOV ESI,FS:[0] preserves the existing table alignment.
                const std::vector<std::byte> body(image_bytes.begin()+0x200,image_bytes.begin()+0x22c);
                const unsigned char prefix[]={0x64,0x8b,0x34,0x25,0,0,0,0};
                for(std::size_t i=0;i<sizeof(prefix);++i)image_bytes.at(0x200+i)=std::byte{prefix[i]};
                std::copy(body.begin(),body.end(),image_bytes.begin()+0x208);
                testing::put32(image_bytes,0x214,0x40102c);
                testing::put32(image_bytes,0x22c,0x401018);testing::put32(image_bytes,0x230,0x40101e);
            }
            std::vector<std::byte> restored;
            if(patch_mode==2) {
                restored={image_bytes.at(0x200)};
                image_bytes.at(0x200)=std::byte{0xcc};
            } else if(patch_mode==4) {
                restored.resize(4,std::byte{0});
                testing::put32(image_bytes,0x204,4);
            }
            const auto image=parse_pe(std::move(image_bytes));
            const auto project_root=root / "project",image_path=root / "original.exe",packet=root / "package";
            auto project=testing::lifecycle_switch_project(image);
            if(absolute) {
                project.schema_version=3;project.required_features["absolute-references"]=1;
                project.contributions[0].size+=8;project.symbols[0].size=42;project.symbols[1].rva=Rva{0x102c};
                for(auto& reference:project.references) {
                    reference.source.value+=8;
                    if(reference.observed_target)reference.observed_target->value+=8;
                    if(reference.target_id=="function")reference.addend+=8;
                }
                ProjectSymbol fixed;fixed.id="absolute";fixed.name="__except_list";fixed.kind=SymbolKind::Data;
                fixed.binding=SymbolBinding::External;fixed.absolute_value=0;project.symbols.push_back(std::move(fixed));
                ProjectReference field{"seh-field","allocation",Rva{0x1004},RelocationKind::Dir32,"absolute",0,{},ReferenceState::Accepted};
                field.observed_absolute_value=patch_mode==4?4:0;project.references.push_back(std::move(field));
            }
            if(compiler) {
                testing::add_post_link_fixture(project);
                const auto at=patch_mode==2?0x1000u:patch_mode==3?0u:patch_mode==4?0x1004u:absolute?0x102cu:0x1024u;
                const auto bytes=patch_mode==1?image.read(Rva{at},4):restored;
                const bool known=patch_mode!=3;
                const auto size=known?static_cast<int>(bytes.size()):1;
                const auto hex=QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(bytes.data()),
                                                             static_cast<qsizetype>(bytes.size())).toHex());
                const QJsonObject declaration{{"version",1},{"location","rva"},{"offset",static_cast<int>(at)},{"size",size},
                    {"preimage_sha256",known?QJsonValue(text(sha256(bytes))):QJsonValue(QJsonValue::Null)},
                    {"note","Synthetic compiler storage input"}};
                // Legacy already has an evidence table. Keep the patch records
                // separate instead of replacing that proof or duplicating its path.
                auto& patch_document=project.extra_tables.back();
                patch_document.path="evidence/gui-storage-compiler.csv";
                auto& evidence=patch_document.rows;
                evidence={{"slot","post-link-patch-v1",project.image.id,"patch-source","1",
                           QJsonDocument(declaration).toJson(QJsonDocument::Compact).toStdString()}};
                if(known) {
                    const QJsonObject preimage{{"version",1},{"offset",0},{"bytes",hex}};
                    evidence.push_back({"slot-bytes","post-link-preimage-v1","slot","patch-source","2",
                        QJsonDocument(preimage).toJson(QJsonDocument::Compact).toStdString()});
                }
            }
            save_project_new(project,project_root);
            auto snapshot=load_project_snapshot(project_root);
            ProjectEditor editor(snapshot);
            auto proposal=testing::lifecycle_switch_detail(image);
            if(absolute) {
                auto detail=QJsonDocument::fromJson(QByteArray::fromStdString(proposal)).object();
                detail["owner_size"]="42";detail["executable_size"]="42";detail["storage_end"]="0x1034";
                detail["code"]=QJsonArray{QJsonObject{{"rva","0x1000"},{"size","42"}}};
                auto tables=detail["tables"].toArray();auto table=tables[0].toObject();table["rva"]="0x102c";
                tables[0]=table;detail["tables"]=tables;
                proposal=QJsonDocument(detail).toJson(QJsonDocument::Compact).toStdString();
            }
            const auto proof=prepare_function_switch_storage_v2(editor.draft(),image,"function",proposal);
            (void)apply_operations(editor,testing::lifecycle_switch_adoption(proof),"Adopt live envelope",std::nullopt,&image);
            snapshot=commit_project_changes(snapshot,editor.prepare_save("Save live envelope")).snapshot;
            (void)export_project(snapshot,image,packet);
            {std::ofstream output(image_path,std::ios::binary);
                output.write(reinterpret_cast<const char*>(image.bytes().data()),static_cast<std::streamsize>(image.bytes().size()));
                output.flush();QVERIFY(output.good());}
            MainWindow mapper;mapper.open_project(text(project_root.generic_string()),text(image_path.generic_string()));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
            mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
            window.follow_symbol("function","module");window.open_object(text((packet / "objects/module.obj").generic_string()));
            auto* source=window->findChild<QComboBox*>("diffTargetSource");
            auto* status=window->findChild<QLabel*>("diffStatus");auto* rows=window->findChild<QTableView*>("diffRows");
            auto* explanation=window->findChild<QPlainTextEdit*>("diffExplain");QVERIFY(source && status && rows && explanation);
            for(int mode=0;mode<2;++mode) {
                source->setCurrentIndex(mode);
                QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict") && !status->text().contains("comparison unfinished")
                    && explanation->toPlainText().contains("Native checked function storage"),qPrintable(status->text()),15000);
                if(mode)QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("saved snapshot"),15000);
                if(compiler) {
                    QVERIFY(status->text().contains("compiler preimages"));
                    QVERIFY(explanation->toPlainText().contains("Compiler-preimage bytes"));
                }
                if(absolute) {
                    bool named=false;
                    for(int row=0;row<rows->model()->rowCount();++row)
                        named|=rows->model()->index(row,0).data().toString().contains("__except_list");
                    QVERIFY(named);
                }
                int pointers=0,padding=0;
                for(int row=0;row<rows->model()->rowCount();++row) {
                    const auto line=rows->model()->index(row,0).data().toString();
                    pointers+=line.contains(".dword");padding+=line.contains(".padding");
                }
                QCOMPARE(pointers,2);QCOMPARE(padding,0);
                auto* show=window->findChild<QCheckBox*>("diffShowPadding");QVERIFY(show);show->setChecked(true);
                padding=0;for(int row=0;row<rows->model()->rowCount();++row)
                    padding+=rows->model()->index(row,0).data().toString().contains(".padding");
                QCOMPARE(padding,2);show->setChecked(false);
                QVERIFY(explanation->toPlainText().contains("COFF-derived storage layout"));
                auto* definitions=window->findChild<QListWidget*>("diffSymbols");
                auto* target=window->findChild<QLineEdit*>("diffTargetSelector");QVERIFY(definitions && target && definitions->count());
                definitions->setCurrentRow(1);target->setText("table");QTest::keyClick(target,Qt::Key_Return);
                QTRY_VERIFY2_WITH_TIMEOUT(explanation->toPlainText().contains("Native checked storage member")
                    && status->text().contains("opaque-switch") && !status->text().contains("100.00% strict"),qPrintable(status->text()),15000);
                pointers=0;padding=0;
                for(int row=0;row<rows->model()->rowCount();++row) {
                    const auto line=rows->model()->index(row,0).data().toString();
                    pointers+=line.contains(".dword");padding+=line.contains(".padding");
                }
                QCOMPARE(pointers,2);QCOMPARE(padding,0);QCOMPARE(target->text(),QString("table"));
                target->setText("function");QTest::keyClick(target,Qt::Key_Return);
                QTRY_VERIFY_WITH_TIMEOUT(explanation->toPlainText().contains("Native checked function storage"),15000);

            }
        } catch(const std::exception& error) { QFAIL(error.what()); }
    }
    void weak_package_contracts_remain_conditional()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());
        const auto root=native_path(directory.path());
        testing::DiffFixture fixture(root,true);
        auto project=fixture.project;project.schema_version=3;project.required_features["weak-externals"]=1;
        project.extra_tables={
            {"sources.csv",metadata_schema(MetadataKind::Source).header,
                {{"weak-source","Synthetic reviewed weak object",std::string(64,'c'),"2"}}},
            {"evidence/weak.csv",metadata_schema(MetadataKind::Evidence).header,{
                {"weak-declaration","weak-external-v1","external","weak-source","1",
                    R"({"version":1,"unit_kind":"module","unit":"unit","name":"_WeakData","fallback_kind":"symbol","search":2})"},
                {"weak-projection","weak-reference-v1","field","weak-source","2",
                    R"({"version":1,"declaration":"weak-declaration","context":"canonical","source":"","addend":0})"}
            }}
        };
        const auto project_root=root/"weak-project",packet=root/"weak-package";
        save_project_new(project,project_root);
        const auto image=load_pe(fixture.image_path);
        QVERIFY(export_module(load_project_snapshot(project_root),image,"unit",packet).exported==1);
        MainWindow mapper;mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window=compare::object(mapper);QVERIFY(window);
        window.open_package(text(packet.generic_string()));
        window.open_object(text((packet/"objects/unit.obj").generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");
        auto* rows=window->findChild<QTableView*>("diffRows");
        QVERIFY(status && rows);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict") && status->text().contains("package ")
            && !status->text().contains("comparison unfinished"),qPrintable(status->text()),15000);
        bool caption=false;
        for(int row=0;row<rows->model()->rowCount();++row) {
            const auto line=rows->model()->index(row,0).data().toString();
            caption|=line.contains("_WeakData") && line.contains("_External") && line.contains("search 2");
        }
        QVERIFY(caption);
        QVERIFY(!window->findChild<QAction*>("diffRebindReference")->isEnabled());
        QVERIFY(!mapper.session().info().loaded);

        const auto object=diff::load_coff(packet/"objects/unit.obj");
        auto weak=std::ranges::find_if(object.symbols(),[](const auto& symbol){return symbol.weak.has_value();});
        QVERIFY(weak!=object.symbols().end());
        std::ifstream input(packet/"objects/unit.obj",std::ios::binary);
        std::vector<char> bytes((std::istreambuf_iterator<char>(input)),{});
        std::uint32_t table=0;for(unsigned b=0;b<4;++b)table|=std::uint32_t(static_cast<unsigned char>(bytes.at(8+b)))<<(8*b);
        bytes.at(table+weak->raw_index*18+22)=3;
        const auto changed=root/"different-search.obj";
        {std::ofstream output(changed,std::ios::binary);output.write(bytes.data(),static_cast<std::streamsize>(bytes.size()));
            output.flush();QVERIFY(output.good());}
        window.open_object(text(changed.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("Entry \u2194 Entry") && status->text().contains("package ")
            && !status->text().contains("100.00% strict") && !status->text().contains("comparison unfinished"),
            qPrintable(status->text()),15000);
        bool changed_caption=false;
        for(int row=0;row<rows->model()->rowCount();++row)
            changed_caption|=rows->model()->index(row,1).data().toString().contains("search 3");
        QVERIFY(changed_caption);
        QVERIFY(!window->findChild<QAction*>("diffRebindReference")->isEnabled());
    }

    void ordinary_package_keeps_the_function_ordinary_and_read_only()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        testing::DiffFixture fixture(root, true);
        auto project = fixture.project;
        project.schema_version = 3;
        project.required_features["weak-externals"] = 1;
        project.extra_tables = {
            {"sources.csv", metadata_schema(MetadataKind::Source).header,
                {{"weak-source", "Synthetic reviewed ordinary field", std::string(64, 'c'), "2"}}},
            {"evidence/weak.csv", metadata_schema(MetadataKind::Evidence).header, {
                {"weak-declaration", "weak-external-v1", "external", "weak-source", "1",
                    R"({"version":1,"unit_kind":"module","unit":"unit","name":"_WeakData","fallback_kind":"symbol","search":2})"},
                {"ordinary-expression", "weak-reference-v2", "field", "weak-source", "2",
                    R"({"version":2,"expression":"ordinary","unit_kind":"module","unit":"unit","context":"canonical","source":""})"}
            }}
        };
        const auto project_root = root / "ordinary-project", packet = root / "ordinary-package";
        save_project_new(project, project_root);
        const auto image = load_pe(fixture.image_path);
        QCOMPARE(export_module(load_project_snapshot(project_root), image, "unit", packet).exported, std::size_t{1});
        const auto capture = diff::load_package(packet);
        QVERIFY(capture.identity().weak_externals);
        const auto input = capture.input(capture.select("unit", "entry", true));
        QVERIFY(input.references.size() == 1);
        QCOMPARE(input.references.front().native_ordinary_override, std::string("ordinary-expression"));
        QVERIFY(!input.references.front().weak_target);

        MainWindow mapper;
        auto* open_diff = mapper.findChild<QAction*>("showDiffAction");
        QVERIFY(open_diff);
        open_diff->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.open_package(text(packet.generic_string()));
        window.open_object(text((packet / "objects/unit.obj").generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* rows = window->findChild<QTableView*>("diffRows");
        QVERIFY(status && rows);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict") && status->text().contains("package ")
            && !status->text().contains("comparison unfinished"), qPrintable(status->text()), 15000);
        bool external = false;
        for (int row = 0; row < rows->model()->rowCount(); ++row) {
            const auto line = rows->model()->index(row, 0).data().toString();
            external |= line.contains("_External");
            QVERIFY(!line.contains("_WeakData"));
        }
        QVERIFY(external);
        for (const auto* name : {"diffRebindReference", "diffWeakRepair", "diffWeakDecisions"}) {
            auto* action = window->findChild<QAction*>(name);
            QVERIFY(action);
            QVERIFY(!action->isEnabled());
        }
        QVERIFY(!mapper.session().info().loaded);
        auto* unit_button = window->findChild<QAction*>("diffUnitWeak");
        QVERIFY(unit_button && unit_button->isEnabled());
        unit_button->trigger();
        auto* dialog = window->findChild<QDialog*>("diffUnitWeakDialog");
        QVERIFY(dialog);
        auto* unit_status = dialog->findChild<QLabel*>("unitWeakStatus");
        QVERIFY(unit_status);
        QTRY_VERIFY2_WITH_TIMEOUT(unit_status->text().contains("1 matched"), qPrintable(unit_status->text()), 15000);
        auto* show_equal = dialog->findChild<QCheckBox*>("unitWeakShowEqual");
        auto* unit_rows = dialog->findChild<QTableWidget*>("unitWeakRows");
        QVERIFY(show_equal && unit_rows);
        show_equal->setChecked(true);
        QCOMPARE(unit_rows->rowCount(), 1);
        dialog->close();
    }

    void weak_live_contracts_follow_current_revision_data()
    {
        QTest::addColumn<int>("compiler");
        QTest::newRow("raw") << 0;
        QTest::newRow("compiler-equal") << 1;
        QTest::newRow("compiler-changed") << 2;
    }
    void weak_live_contracts_follow_current_revision()
    {
        QFETCH(int,compiler);
        QTemporaryDir directory;QVERIFY(directory.isValid());
        const auto root=native_path(directory.path());
        testing::DiffFixture fixture(root,true);
        auto project=fixture.project;project.schema_version=3;project.required_features["weak-externals"]=1;
        project.extra_tables={
            {"sources.csv",metadata_schema(MetadataKind::Source).header,
                {{"weak-source","Synthetic reviewed live weak object",std::string(64,'c'),"2"}}},
            {"evidence/weak.csv",metadata_schema(MetadataKind::Evidence).header,{
                {"weak-declaration","weak-external-v1","external","weak-source","1",
                    R"({"version":1,"unit_kind":"module","unit":"unit","name":"_WeakData","fallback_kind":"symbol","search":2})"},
                {"weak-projection","weak-reference-v1","field","weak-source","2",
                    R"({"version":1,"declaration":"weak-declaration","context":"canonical","source":"","addend":0})"}
            }}
        };
        const auto project_root=root/"weak-project",packet=root/"weak-package";
        const auto image=load_pe(fixture.image_path);
        if(compiler) {
            testing::add_post_link_fixture(project);
            auto& document=project.extra_tables.back();document.path="evidence/gui-weak-compiler.csv";
            auto bytes=image.read(Rva{0x1001},4);
            if(compiler==2) {
                bytes[0]=std::byte{4};project.references.front().addend=4;
                project.extra_tables[1].rows[1][5]=
                    R"({"version":1,"declaration":"weak-declaration","context":"canonical","source":"","addend":4})";
            }
            const auto hex=QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(bytes.data()),4).toHex());
            const QJsonObject declaration{{"version",1},{"location","rva"},{"offset",0x1001},{"size",4},
                {"preimage_sha256",text(sha256(bytes))},{"note","Synthetic weak compiler input"}};
            const QJsonObject preimage{{"version",1},{"offset",0},{"bytes",hex}};
            document.rows={{"weak-compiler-patch","post-link-patch-v1",project.image.id,"patch-source","1",
                QJsonDocument(declaration).toJson(QJsonDocument::Compact).toStdString()},
                {"weak-compiler-bytes","post-link-preimage-v1","weak-compiler-patch","patch-source","2",
                QJsonDocument(preimage).toJson(QJsonDocument::Compact).toStdString()}};
        }
        save_project_new(project,project_root);
        const auto before=load_project_snapshot(project_root);
        QVERIFY(export_module(load_project_snapshot(project_root),image,"unit",packet).exported==1);
        MainWindow mapper;
        mapper.open_project(text(project_root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");
        window.open_object(text((packet/"objects/unit.obj").generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");
        auto* rows=window->findChild<QTableView*>("diffRows");
        auto* source=window->findChild<QComboBox*>("diffTargetSource");
        QVERIFY(status && rows && source);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict") && !status->text().contains("comparison unfinished"),
            qPrintable(status->text()),15000);
        if(compiler) QVERIFY(status->text().contains("compiler preimages"));
        rows->setCurrentIndex(rows->model()->index(0,0));
        QVERIFY(!window->findChild<QAction*>("diffRebindReference")->isEnabled());
        bool caption=false;
        for(int row=0;row<rows->model()->rowCount();++row)
            caption|=rows->model()->index(row,0).data().toString().contains("weak -> _External");
        QVERIFY(caption);
        SymbolEdit edit;edit.symbol_id="external";edit.name="_ChangedFallback";edit.rva=Rva{0x2000};
        edit.binding=SymbolBinding::External;edit.kind=SymbolKind::Data;
        const auto generation=mapper.session().info().generation;
        mapper.session().update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation>generation,15000);
        QTRY_VERIFY2_WITH_TIMEOUT(!status->text().contains("100.00% strict") && !status->property("outOfDate").toBool()
            && !status->text().contains("comparison unfinished"),qPrintable(status->text()),15000);
        source->setCurrentIndex(1);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("saved snapshot") && status->text().contains("100.00% strict"),
            qPrintable(status->text()),15000);
        source->setCurrentIndex(0);
        mapper.session().undo();
        QTRY_VERIFY2_WITH_TIMEOUT(!mapper.session().busy() && status->text().contains("100.00% strict")
            && !status->text().contains("saved snapshot"),qPrintable(status->text()),15000);
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(read_saved_snapshot(project_root).project().mapping_digest,before.project().mapping_digest);
    }

    void weak_repair_is_reviewed_atomic_and_saved_explicitly_data()
    {
        QTest::addColumn<bool>("ordinary");QTest::addColumn<bool>("compiler");
        QTest::newRow("version1") << false << false;
        QTest::newRow("version2-ordinary-replacement") << true << false;
        QTest::newRow("compiler-version1") << false << true;
        QTest::newRow("compiler-ordinary-replacement") << true << true;
    }
    void weak_repair_is_reviewed_atomic_and_saved_explicitly()
    {
        QFETCH(bool, ordinary);QFETCH(bool, compiler);
        QTemporaryDir directory;QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()),true);write_weak_base(fixture,compiler ? 4 : 0);
        if(ordinary) {
            ProjectEditor source(load_project_snapshot(fixture.root));
            source.apply("Store explicit ordinary control",[](Project& p){
                p.schema_version=3;p.required_features["weak-externals"]=1;
                p.extra_tables={
                    {"sources.csv",metadata_schema(MetadataKind::Source).header,
                        {{"manual-source","Synthetic ordinary decision",sha256("ordinary GUI"),"1"}}},
                    {"evidence/ordinary.csv",metadata_schema(MetadataKind::Evidence).header,
                        {{"ordinary","weak-reference-v2","field","manual-source","1",
                          R"({"version":2,"expression":"ordinary","unit_kind":"module","unit":"unit","context":"canonical","source":""})"}}}};
            });
            (void)commit_project_changes(source.base(),source.prepare_save("Store ordinary fixture"));
        }
        if(compiler) {
            const auto image=load_pe(fixture.image_path);
            ProjectEditor source(load_project_snapshot(fixture.root));
            source.apply("Store changed compiler weak input",[&](Project& p){
                p.schema_version=3;p.references.front().addend=4;
                testing::add_post_link_fixture(p);
                auto& table=p.extra_tables.back();table.path="evidence/gui-weak-repair-compiler.csv";
                auto bytes=image.read(Rva{0x1001},4);bytes[0]=std::byte{4};
                const auto hex=QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(bytes.data()),4).toHex());
                const QJsonObject declaration{{"version",1},{"location","rva"},{"offset",0x1001},{"size",4},
                    {"preimage_sha256",text(sha256(bytes))},{"note","Changed compiler weak repair input"}};
                const QJsonObject preimage{{"version",1},{"offset",0},{"bytes",hex}};
                table.rows={{"repair-compiler-patch","post-link-patch-v1",p.image.id,"patch-source","1",
                    QJsonDocument(declaration).toJson(QJsonDocument::Compact).toStdString()},
                    {"repair-compiler-bytes","post-link-preimage-v1","repair-compiler-patch","patch-source","2",
                    QJsonDocument(preimage).toJson(QJsonDocument::Compact).toStdString()}};
            });
            (void)commit_project_changes(source.base(),source.prepare_save("Store compiler repair fixture"));
        }
        const auto before=read_saved_snapshot(fixture.root);
        const auto object_hash=diff::load_coff(fixture.object_path).sha256();
        MainWindow mapper;mapper.show();
        mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");
        auto* rows=window->findChild<QTableView*>("diffRows");QVERIFY(status && rows);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("Entry") && !status->property("outOfDate").toBool()
            && rows->model()->rowCount()>0,15000);
        // Require the reviewed weak expression, without the unreviewed fallback-name equivalence.
        auto* names = window->findChild<QCheckBox*>("diffCompareName"); QVERIFY(names); names->setChecked(false);
        QTRY_VERIFY_WITH_TIMEOUT(!status->property("outOfDate").toBool() && status->text().contains(" strict")
            && !status->text().contains("100.00% strict"), 15000);
        const auto initial_strict = status->text().section(" strict", 0, 0).section(" \u00b7 ", -1);
        const bool initial_unfinished = status->text().contains("comparison unfinished");
        QVERIFY(initial_strict.endsWith('%'));
        QVERIFY(initial_strict != "100.00%" || initial_unfinished);
        rows->setCurrentIndex(rows->model()->index(0,0));
        auto* repair=window->findChild<QAction*>("diffWeakRepair");QVERIFY(repair);
        QTRY_VERIFY_WITH_TIMEOUT(repair->isEnabled(),15000);
        bool approved=false;QString problem;
        QTimer poll;poll.setInterval(10);
        connect(&poll,&QTimer::timeout,&mapper,[&] {
            auto* dialog=window->findChild<QDialog*>("weakRepairDialog");if(!dialog)return;
            auto* details=dialog->findChild<QPlainTextEdit*>("weakRepairDetails");
            auto* apply=dialog->findChild<QPushButton*>("weakRepairApply");
            if(details && details->toPlainText().startsWith("Review refused:")) {
                problem=details->toPlainText();poll.stop();dialog->reject();return;
            }
            if(apply && apply->isEnabled()) {
                approved=details && details->toPlainText().contains("Object ID: unit")
                    && details->toPlainText().contains("Weak primary: _WeakData")
                    && details->toPlainText().contains("mapped identity external");
                auto* effects=dialog->findChild<QTableView*>("weakRepairEffects");
                approved=approved && effects && effects->model()->rowCount()==1;
                if(ordinary) approved=approved &&
                    details->toPlainText().contains("Replaced saved not-weak decision: ordinary") &&
                    effects->model()->index(0,3).data().toString().contains("saved not-weak decision [ordinary]");
                const auto capture=qEnvironmentVariable("DIFFZILLA_WEAK_REPAIR_CAPTURE");
                if(!capture.isEmpty())QVERIFY(dialog->grab().save(capture));
                poll.stop();apply->click();
            }
        });
        QTimer::singleShot(15000,&mapper,[&] {
            if(!poll.isActive())return;problem="Review did not finish";poll.stop();
            if(auto* dialog=window->findChild<QDialog*>("weakRepairDialog"))dialog->reject();
        });
        testing::reachability::EffectReceipt weak_effect(repair);
        poll.start();repair->trigger();poll.stop();
        QVERIFY2(approved,qPrintable(problem));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty,15000);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict") && !status->text().contains("comparison unfinished")
            && (compare::WorkerProbe::applied_generation(window.symbol_page()) == mapper.session().info().generation)
            && !status->property("outOfDate").toBool(), qPrintable(status->text()),15000);
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest,before.project().digest);
        weak_effect.write("Applied the reviewed weak expression for _WeakData and obtained a current 100.00% strict comparison.");
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty,15000);
        QTRY_VERIFY2_WITH_TIMEOUT((compare::WorkerProbe::applied_generation(window.symbol_page()) == mapper.session().info().generation)
            && status->text().section(" strict", 0, 0).section(" \u00b7 ", -1) == initial_strict
            && status->text().contains("comparison unfinished") == initial_unfinished
            && !status->property("outOfDate").toBool(),qPrintable(status->text()),15000);
        mapper.session().redo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty,15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"),15000);
        mapper.session().save("Save reviewed weak expression");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty,15000);
        const auto saved=read_saved_snapshot(fixture.root);
        QCOMPARE(saved.project().schema_version,3u);
        QCOMPARE(weak_externals(saved.project()).projections.size(),std::size_t{1});
        QVERIFY(weak_externals(saved.project()).ordinary_overrides.empty());
        // The ordinary override became a projection, which needs only weak-externals version 1.
        if(ordinary) QCOMPARE(saved.project().required_features.at("weak-externals"),1u);
        QCOMPARE(saved.project().references.front().target_id,std::string("external"));
        QCOMPARE(saved.project().references.front().addend,std::int64_t{compiler ? 4 : 0});
        QCOMPARE(saved.project().references.front().observed_target,std::optional<Rva>(Rva{0x2000}));
        QCOMPARE(diff::load_coff(fixture.object_path).sha256(),object_hash);
    }
    void weak_review_loses_authority_after_edit_or_parent_close()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()),true);write_weak_base(fixture);
        MainWindow mapper;mapper.show();
        mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* rows=window->findChild<QTableView*>("diffRows");QVERIFY(rows);
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount()>0,15000);
        rows->setCurrentIndex(rows->model()->index(0,0));
        auto* repair=window->findChild<QAction*>("diffWeakRepair");QVERIFY(repair);
        QTRY_VERIFY_WITH_TIMEOUT(repair->isEnabled(),15000);
        bool edited=false,disabled=false;
        QTimer poll;poll.setInterval(10);
        connect(&poll,&QTimer::timeout,&mapper,[&] {
            auto* dialog=window->findChild<QDialog*>("weakRepairDialog");if(!dialog)return;
            auto* apply=dialog->findChild<QPushButton*>("weakRepairApply");if(!apply)return;
            if(!edited && apply->isEnabled()) {
                SymbolEdit edit;edit.symbol_id="external";edit.name="_External";edit.display_name="Changed during review";
                edit.rva=Rva{0x2000};edit.binding=SymbolBinding::External;edit.kind=SymbolKind::Data;
                edited=true;mapper.session().update_symbol(edit);return;
            }
            if(edited && !mapper.session().busy()) {disabled=!apply->isEnabled();poll.stop();dialog->reject();}
        });
        QTimer::singleShot(15000,&mapper,[&] {if(poll.isActive()){poll.stop();if(auto* dialog=window->findChild<QDialog*>("weakRepairDialog"))dialog->reject();}});
        poll.start();repair->trigger();poll.stop();
        QVERIFY(edited && disabled);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty,15000);
        auto* refreshed_status=window->findChild<QLabel*>("diffStatus");QVERIFY(refreshed_status);
        QTRY_VERIFY2_WITH_TIMEOUT((compare::WorkerProbe::applied_generation(window.symbol_page()) == mapper.session().info().generation)
            && !refreshed_status->property("outOfDate").toBool(),qPrintable(refreshed_status->text()),15000);
        rows->setCurrentIndex(rows->model()->index(0,0));QTRY_VERIFY_WITH_TIMEOUT(repair->isEnabled(),15000);
        compare::Access live(window);
        bool closed=false;
        QTimer close_poll;close_poll.setInterval(10);
        connect(&close_poll,&QTimer::timeout,&mapper,[&]{
            if(live && live->findChild<QDialog*>("weakRepairDialog")) {
                closed=true;
                close_poll.stop();
                mapper.findChild<QAction*>("mapperQuitAction")->trigger();
            }
        });
        QTimer::singleShot(15000,&mapper,[&]{if(close_poll.isActive()){close_poll.stop();if(live)if(auto* dialog=live->findChild<QDialog*>("weakRepairDialog"))dialog->reject();}});
        close_poll.start();repair->trigger();close_poll.stop();
        QVERIFY(closed);QTRY_VERIFY_WITH_TIMEOUT(live.isNull(),15000);
        QVERIFY(!mapper.session().info().dirty);
        QCOMPARE(read_saved_snapshot(fixture.root).project().schema_version,1u);
    }

    void package_owned_storage_rows_and_rebuilt_evidence()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = native_path(directory.path());
        const auto image = parse_pe(testing::lifecycle_switch_bytes());
        const auto project_root = root / "project", package_root = root / "package";
        save_project_new(testing::lifecycle_switch_project(image),project_root);
        const auto before = load_project_snapshot(project_root); ProjectEditor editor(before);
        const auto proof = prepare_function_switch_storage_v2(editor.draft(),image,"function",testing::lifecycle_switch_detail(image));
        (void)apply_operations(editor,testing::lifecycle_switch_adoption(proof),"Adopt storage fixture",std::nullopt,&image);
        const auto saved = commit_project_changes(before,editor.prepare_save("Save storage fixture"));
        (void)export_project(saved.snapshot,image,package_root);
        MainWindow mapper;
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.open_package(text(package_root.generic_string()));
        window.open_object(text((package_root / "objects/module.obj").generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* rows = window->findChild<QTableView*>("diffRows");
        auto* explanation = window->findChild<QPlainTextEdit*>("diffExplain");
        QVERIFY(status && rows && explanation);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict") && !status->text().contains("comparison unfinished"), qPrintable(status->text()), 15000);
        int pointers = 0, padding = 0;
        for (int row = 0; row < rows->model()->rowCount(); ++row) {
            const auto line = rows->model()->index(row,0).data().toString();
            pointers += line.contains(".dword"); padding += line.contains(".padding");
        }
        QCOMPARE(pointers,2); QCOMPARE(padding,0);
        auto* show=window->findChild<QCheckBox*>("diffShowPadding");QVERIFY(show);show->setChecked(true);
        padding=0;for(int row=0;row<rows->model()->rowCount();++row)
            padding+=rows->model()->index(row,0).data().toString().contains(".padding");
        QCOMPARE(padding,2);show->setChecked(false);
        rows->setCurrentIndex(rows->model()->index(rows->model()->rowCount() - 1,0));
        QVERIFY(explanation->toPlainText().contains("Package-declared function-storage-v2"));
        QVERIFY(!window->findChild<QAction*>("diffRebindReference")->isEnabled());
        QVERIFY(!mapper.session().info().loaded);
        const auto changed = root / "different.obj";
        {
            std::ifstream input(package_root / "objects/module.obj",std::ios::binary);
            std::vector<char> bytes((std::istreambuf_iterator<char>(input)),{});
            QVERIFY(bytes.size() > 4); bytes[4] = static_cast<char>(bytes[4] ^ 1);
            std::ofstream output(changed,std::ios::binary); output.write(bytes.data(),static_cast<std::streamsize>(bytes.size()));
            output.flush(); QVERIFY(output.good());
        }
        window.open_object(text(changed.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict") && !status->text().contains("comparison unfinished"), 15000);
        QVERIFY(explanation->toPlainText().contains("COFF-derived storage layout"));
    }
    void explicit_physical_unit_and_cleared_target()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        auto project = fixture.project; project.schema_version = 2;
        project.comparison_units = {
            {"primary-tu", "unit", "Primary TU", "unit.obj", {}, {}, {}},
            {"secondary-tu", "unit", "Secondary TU", "secondary.obj", {}, {}, {}}};
        const auto root = native_path(directory.path()) / "multiple-project";
        save_project_new(project, root);
        MainWindow mapper;
        mapper.open_project(text(root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* unit = window->findChild<QLineEdit*>("diffComparisonUnit");
        auto* target = window->findChild<QLineEdit*>("diffTargetSelector");
        auto* rename = window->findChild<QAction*>("diffRenameSymbol");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("several TUs"), 15000);
        QVERIFY(unit && target && rename && !rename->isEnabled());
        unit->setText("primary-tu"); QTest::keyClick(unit, Qt::Key_Return);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict") && status->text().contains("object primary-tu"), qPrintable(status->text()), 15000);
        QVERIFY(rename->isEnabled());
        const auto screenshot = qEnvironmentVariable("DIFFZILLA_DIFF_UNIT_TEST_CAPTURE");
        if (!screenshot.isEmpty()) QVERIFY(window->grab().save(screenshot));
        target->clear(); QTest::keyClick(target, Qt::Key_Return);
        QVERIFY(status->property("outOfDate").toBool()); QVERIFY(!rename->isEnabled());
        target->setText("entry"); QTest::keyClick(target, Qt::Key_Return);
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(), 15000);
        unit->setText("secondary-tu"); QTest::keyClick(unit, Qt::Key_Return);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("does not own"), 15000);
        QVERIFY(!rename->isEnabled());
        unit->setText("Primary TU"); QTest::keyClick(unit, Qt::Key_Return);
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(), 15000);
        window->findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("saved snapshot") && status->text().contains("object primary-tu"), 15000);
        QVERIFY(!rename->isEnabled());
        QVERIFY(!mapper.session().info().dirty);
        window->findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(), 15000);
        QCOMPARE(unit->text(), QString("primary-tu"));
        const auto generation = mapper.session().info().generation;
        ComparisonUnitPatch replacement;
        replacement.name = "primary-tu"; replacement.object_path = "unit.obj";
        mapper.session().edit_folds({ComparisonUnitOperation{"primary-tu", EditMode::Remove, {}},
            ComparisonUnitOperation{"secondary-tu", EditMode::Update, replacement}}, "Replace selected TU with a namesake");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("No comparison object has that ID"), qPrintable(status->text()), 15000);
        QVERIFY(!rename->isEnabled());
        QCOMPARE(unit->text(), QString("primary-tu"));
        window->findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("saved snapshot") && status->text().contains("object primary-tu"), 15000);
        QVERIFY(!rename->isEnabled());
        window->findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("No comparison object has that ID"), 15000);
        QTest::keyClick(unit, Qt::Key_Return); // A fresh name lookup is an explicit selection.
        QTRY_VERIFY_WITH_TIMEOUT(rename->isEnabled(), 15000);
        QCOMPARE(unit->text(), QString("secondary-tu"));
    }
    void package_without_project_and_concurrent_inputs()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffRoutingFixture fixture(native_path(directory.path()));
        const auto package = diff::load_package(fixture.package);
        MainWindow mapper;
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        compare::Access window = compare::object(mapper);
        QVERIFY(window);
        window.open_package(text(fixture.package.generic_string()));
        window.open_object(text((fixture.package / "objects" / "other.obj").generic_string()));
        auto* unit = window->findChild<QComboBox*>("diffPackageUnit");
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* target = window->findChild<QLineEdit*>("diffTargetSelector");
        auto* targets = window->findChild<QListWidget*>("diffPackageSymbols");
        auto* rows = window->findChild<QTableView*>("diffRows");
        QVERIFY(unit && status && target && targets && rows);
        QVERIFY(window.symbol_page().isVisible());
        QTRY_COMPARE_WITH_TIMEOUT(unit->count(), 2, 15000);
        unit->setEditText("unit-b");
        target->setText("caller-b-copy"); QTest::keyClick(target, Qt::Key_Return);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_caller-b \u2194 _caller-b") && status->text().contains("100.00% strict")
            && status->text().contains("object unit-b"), qPrintable(status->text()), 15000);
        QVERIFY(status->text().contains(text(package.identity().export_id).left(12)));
        QTRY_VERIFY_WITH_TIMEOUT(targets->count() > 0, 15000);
        for (const auto* name : {"diffRenameSymbol", "diffAcceptReference", "diffRebindReference", "diffRememberPreferences", "diffRememberPair"}) {
            const auto* control = window->findChild<QObject*>(name);
            QVERIFY(control && !control->property("enabled").toBool());
        }
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QVERIFY(!mapper.session().info().loaded);
        QVERIFY(!window->findChild<QAction*>("diffShowInMapper")->isEnabled());
        QVERIFY(window->findChild<QCheckBox*>("diffRelaxExternals")->isChecked());
        const auto screenshot = qEnvironmentVariable("DIFFZILLA_DIFF_TEST_CAPTURE");
        if (!screenshot.isEmpty()) QVERIFY(window->grab().save(screenshot));
        QVERIFY(QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
            Q_ARG(Qt::ApplicationState, Qt::ApplicationInactive)));
        // Switching away leaves the comparison on screen, and coming back with nothing changed keeps it.
        QVERIFY(status->text().contains("_caller-b \u2194 _caller-b"));
        QVERIFY(QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
            Q_ARG(Qt::ApplicationState, Qt::ApplicationActive)));
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("_caller-b \u2194 _caller-b") && status->text().contains("100.00% strict"), 15000);
        // Missing units must not reuse the previous unit's target or result.
        unit->setEditText("missing-unit");
        QTRY_VERIFY_WITH_TIMEOUT(status->property("outOfDate").toBool(), 15000);
        QCOMPARE(target->text(), QString{});
        unit->setEditText("unit-b");
        target->setText("caller-b-copy"); QTest::keyClick(target, Qt::Key_Return);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("_caller-b \u2194 _caller-b"), 15000);
        // A failed package read cannot become current again after a criteria change.
        window.open_package(text((fixture.package / "absent").generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(status->property("outOfDate").toBool(), 15000);
        window->findChild<QCheckBox*>("diffCompareName")->setChecked(false);
        QVERIFY(status->property("outOfDate").toBool());
        window.open_package(text(fixture.package.generic_string()));
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(!window, 15000);
    }
    void a_build_folder_chosen_as_a_package_says_how_to_compare_your_objects()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto build = native_path(directory.path()) / "build-out";
        std::filesystem::create_directories(build);
        { std::ofstream(build / "unit.obj", std::ios::binary) << "x"; }
        MainWindow mapper;
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        compare::Access window = compare::object(mapper);
        QVERIFY(window);
        window.open_package(text(build.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* source = window->findChild<QComboBox*>("diffTargetSource");
        QVERIFY(status && source);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("is not an export package"), 15000);
        // The window names the folder and adds the way back: the source beside Original, then the objects folder.
        QVERIFY2(status->text().contains("build-out is not an export package: it has no export.toml. To compare your objects, "
                                         "choose Applied mapping in the list beside Original, then set the objects folder in "
                                         "Settings and press Apply."),
                 qPrintable(status->text()));
        QVERIFY(source->findText("Applied mapping") >= 0);
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(!window, 15000);
    }
    void package_is_independent_of_draft_and_restores_mapping_source()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        const auto original = load_project_snapshot(fixture.root);
        ProjectEditor editor(original);
        editor.apply("Different project criteria", [](Project& p) {
            p.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\n[criteria]\nname=false\nrelax_externals=false\n"}});
        });
        const auto saved = commit_project_changes(original, editor.prepare_save("Save criteria"));
        const auto package_path = native_path(directory.path()) / "package";
        (void)export_project(saved.snapshot, load_pe(fixture.image_path), package_path);
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* names = window->findChild<QCheckBox*>("diffCompareName");
        auto* externs = window->findChild<QCheckBox*>("diffRelaxExternals");
        auto* source = window->findChild<QComboBox*>("diffTargetSource");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        QVERIFY(!names->isChecked() && !externs->isChecked());
        auto* padding=window->findChild<QComboBox*>("diffPaddingPolicy");QVERIFY(padding);padding->setCurrentIndex(2);
        window.open_package(text(package_path.generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("package ") && status->text().contains("Entry \u2194 Entry"), qPrintable(status->text()), 15000);
        QVERIFY(names->isChecked() && externs->isChecked());
        QCOMPARE(padding->currentIndex(),0);
        auto* rows = window->findChild<QTableView*>("diffRows");
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QVERIFY(window->findChild<QAction*>("diffShowInMapper")->isEnabled());
        auto* package_target = window->findChild<QLineEdit*>("diffTargetSelector");
        package_target->clear(); QTest::keyClick(package_target, Qt::Key_Return);
        QVERIFY(status->property("outOfDate").toBool());
        QVERIFY(!window->findChild<QAction*>("diffShowInMapper")->isEnabled());
        package_target->setText("entry"); QTest::keyClick(package_target, Qt::Key_Return);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("package ") && status->text().contains("Entry \u2194 Entry"), 15000);
        const auto package_status = status->text();
        const auto generation = mapper.session().info().generation;
        SymbolEdit edit;
        edit.symbol_id = "entry"; edit.name = "Renamed"; edit.contribution_id = "code";
        edit.rva = Rva{0x1000}; edit.binding = SymbolBinding::External; edit.kind = SymbolKind::Function; edit.size = 6;
        mapper.session().update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QCOMPARE(status->text(), package_status);
        window.follow_symbol("absent", "unit"); // Follow mapper cannot change a package target.
        QCOMPARE(status->text(), package_status);
        QVERIFY(!window->findChild<QAction*>("diffRenameSymbol")->isEnabled());
        source->setCurrentIndex(0);
        QTRY_VERIFY_WITH_TIMEOUT(!names->isChecked() && !externs->isChecked(), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("does not define"), 15000); // Draft now names Renamed, base still Entry.
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("Entry \u2194 Entry") && compare::WorkerProbe::applied_generation(window.symbol_page()).has_value(), 15000);
        const auto other_directory = native_path(directory.path()) / "other-source";
        std::filesystem::create_directory(other_directory);
        testing::DiffRoutingFixture other(other_directory);
        window.open_package(text(other.package.generic_string()));
        window.open_object(text((other.package / "objects" / "unit.obj").generic_string()));
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("package ") && status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QVERIFY(!window->findChild<QAction*>("diffShowInMapper")->isEnabled()); // Same base, different image hash.
    }
    void anonymous_namespace_pairing_keeps_raw_names()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        const std::string original="?Check@?A0x1234abcd@@YAXXZ",rebuilt="?Check@?A0xABCD9876@@YAXXZ";
        ProjectEditor editor(load_project_snapshot(fixture.root));
        editor.apply("Original namespace",[&](Project& p){p.symbols.front().name=original;});
        (void)commit_project_changes(editor.base(),editor.prepare_save("Save namespace"));
        Section section{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{{
            std::byte{0xb8},std::byte{1},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3}}}};
        const auto artifact=emit_coff(ExportPlan({section},{{"entry",rebuilt,SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6}},{}));
        { std::ofstream stream(fixture.object_path,std::ios::binary|std::ios::trunc);
          stream.write(reinterpret_cast<const char*>(artifact.bytes.data()),static_cast<std::streamsize>(artifact.bytes.size()));stream.close();QVERIFY(stream.good()); }
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");auto* explanation=window->findChild<QPlainTextEdit*>("diffExplain");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict") && status->text().contains(text(original))
            && status->text().contains(text(rebuilt)),qPrintable(status->text()),15000);
        QVERIFY(explanation->toPlainText().contains("Pairing rule: MSVC anonymous namespace"));
        QVERIFY(status->toolTip().contains("MSVC anonymous namespace"));QVERIFY(!mapper.session().info().dirty);
    }
    void bounded_filler_row_explains_without_masking()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffFixture fixture(native_path(directory.path()));
        // Filler a jump skips stays in the function: only what follows the last instruction is left out.
        Section section{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{{
            std::byte{0xb8},std::byte{1},std::byte{0},std::byte{0},std::byte{0},std::byte{0xeb},std::byte{2},std::byte{0x90},std::byte{0x90},std::byte{0xc3}}}};
        auto artifact=emit_coff(ExportPlan({section},{{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},{}}},{}));
        std::uint32_t symbols=0;for(unsigned n=0;n<4;++n)symbols|=std::uint32_t(std::to_integer<unsigned char>(artifact.bytes[8+n]))<<(8*n);
        artifact.bytes[20+37]|=std::byte{0x10};artifact.bytes[symbols+18+14]=std::byte{1};
        { std::ofstream stream(fixture.object_path,std::ios::binary|std::ios::trunc);
          stream.write(reinterpret_cast<const char*>(artifact.bytes.data()),static_cast<std::streamsize>(artifact.bytes.size()));stream.close();QVERIFY(stream.good()); }
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* rows=window->findChild<QTableView*>("diffRows");auto* status=window->findChild<QLabel*>("diffStatus");
        auto* explanation=window->findChild<QPlainTextEdit*>("diffExplain");QVERIFY(rows&&status&&explanation);
        QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(),5,15000);
        QVERIFY2(!status->text().contains("100.00% strict"),qPrintable(status->text()));
        rows->setCurrentIndex(rows->model()->index(3,1));
        QTRY_VERIFY_WITH_TIMEOUT(explanation->toPlainText().contains("Your object: likely filler at +0x7 (2 bytes)"),15000);
        rows->setCurrentIndex(rows->model()->index(0,0));
        QVERIFY(!explanation->toPlainText().contains("Your object: likely filler"));
        QVERIFY(!mapper.session().info().dirty);
    }
    void live_draft_loop_data()
    {
        QTest::addColumn<bool>("comdat");
        QTest::newRow("function auxiliary") << false;
        QTest::newRow("COMDAT control-flow extent") << true;
    }
    void live_draft_loop()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        QFETCH(bool,comdat);
        if(comdat) {
            const auto object=diff::load_coff(fixture.object_path);
            const auto selected=*diff::find_definition(object,"Entry");
            auto raw=[&] { std::ifstream stream(fixture.object_path,std::ios::binary);
                return std::string((std::istreambuf_iterator<char>(stream)),{}); }();
            std::uint32_t table=0;
            for(unsigned n=0;n<4;++n)table|=std::uint32_t(static_cast<unsigned char>(raw[8+n]))<<(8*n);
            raw[20+36+1]=static_cast<char>(static_cast<unsigned char>(raw[20+36+1])|0x10);
            raw[table+18+14]=1;
            std::fill_n(raw.begin()+table+object.symbols()[selected].raw_index*18+18+4,4,0);
            std::ofstream output(fixture.object_path,std::ios::binary|std::ios::trunc);
            output.write(raw.data(),static_cast<std::streamsize>(raw.size()));output.close();QVERIFY(output.good());
        }

        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        auto* action = mapper.findChild<QAction*>("showDiffAction");
        QVERIFY(action); action->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* rows = window->findChild<QTableView*>("diffRows");
        auto* status = window->findChild<QLabel*>("diffStatus");
        QVERIFY(rows && status);
        QTRY_COMPARE_WITH_TIMEOUT(rows->model()->rowCount(), 2, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        QVERIFY2(!status->text().contains("size unconfirmed") && !status->text().contains("comparison unfinished"),qPrintable(status->text()));
        if(comdat)QVERIFY(window->findChild<QPlainTextEdit*>("diffExplain")->toPlainText().contains("COMDAT"));
        QVERIFY(!mapper.session().reference()); // independent capture channel
        const auto generation = mapper.session().info().generation;
        SymbolEdit edit;
        edit.symbol_id = "entry"; edit.name = "Renamed"; edit.contribution_id = "code";
        edit.rva = Rva{0x1000}; edit.binding = SymbolBinding::External; edit.kind = SymbolKind::Function; edit.size = 6;
        mapper.session().update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation != generation, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("does not define"), 15000);
        // Select the old base definition explicitly, then use stable target ID.
        auto* symbols = window->findChild<QListWidget*>("diffSymbols");
        auto* target = window->findChild<QLineEdit*>("diffTargetSelector");
        QVERIFY(symbols && target && symbols->count());
        symbols->setCurrentRow(1);
        target->setText("entry"); QTest::keyClick(target, Qt::Key_Return);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("Renamed \u2194 Entry") && status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(mapper.session().info().dirty);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("Entry \u2194 Entry"), 15000);
        compare::Access guard(window);
        window.open_object(text(fixture.object_path.generic_string()));
        window->close();
        QTRY_VERIFY_WITH_TIMEOUT(!guard, 15000);
        QVERIFY(mapper.session().info().loaded);
    }
    void shared_defaults_do_not_copy_or_silently_override_this_machine()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        std::filesystem::create_directories(fixture.root / ".local");
        { std::ofstream out(fixture.root / ".local/diff.toml"); out << "schema_version=1\n[criteria]\nname=false\n"; }
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        window.follow_symbol("entry", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* defaults = window->findChild<QPushButton*>("diffRememberPreferences");
        auto* names = window->findChild<QCheckBox*>("diffCompareName");
        QTRY_VERIFY_WITH_TIMEOUT(defaults->isEnabled(), 15000);
        QVERIFY(!names->isChecked());
        defaults->click();
        // The settings edit finishes before the comparison refresh applies its defaults.
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && defaults->isEnabled(), 15000);
        QVERIFY(parse_diff_configuration(mapper.session().info().diff_configuration.files()).preferences().name);
        const auto before = mapper.session().info().diff_configuration;
        names->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(defaults->isEnabled(), 15000);
        QVERIFY(names->isChecked());
        QString warning;
        QTimer dialog_probe;
        dialog_probe.setSingleShot(true);
        connect(&dialog_probe, &QTimer::timeout, &dialog_probe, [&] {
            QPointer<QMessageBox> dialog;
            QTRY_VERIFY_WITH_TIMEOUT((dialog = window->findChild<QMessageBox*>()) && dialog->isVisible()
                && QApplication::activeModalWidget() == dialog, 15000);
            warning = dialog->text();
            dialog->accept();
        });
        dialog_probe.start(0);
        defaults->click();
        QVERIFY(warning.contains("This machine"));
        QCOMPARE(mapper.session().info().diff_configuration, before);
    }
    void configured_defaults_and_shared_history()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        const auto original = load_project_snapshot(fixture.root);
        ProjectEditor editor(original);
        editor.apply("Configure diff", [](Project& p) {
            p.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\n[units.unit]\nobject_path='../rebuilt.obj'\n[criteria]\nname=false\n"}});
        });
        const auto saved = commit_project_changes(original, editor.prepare_save("Configure diff"));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit"); // No explicit file choice.
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* names = window->findChild<QCheckBox*>("diffCompareName");
        auto* defaults = window->findChild<QPushButton*>("diffRememberPreferences");
        auto* pair = window->findChild<QPushButton*>("diffRememberPair");
        QVERIFY(status && names && defaults && pair);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(!names->isChecked());
        names->setChecked(true);
        auto* padding=window->findChild<QComboBox*>("diffPaddingPolicy");QVERIFY(padding);padding->setCurrentIndex(1);
        QTRY_VERIFY_WITH_TIMEOUT(defaults->isEnabled(), 15000);
        auto generation = mapper.session().info().generation;
        defaults->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QVERIFY(mapper.session().info().dirty);
        mapper.session().save("Save diff defaults");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        auto snapshot = read_saved_snapshot(fixture.root);
        QVERIFY(snapshot.project().diff_configuration.preferences().name);
        QCOMPARE(snapshot.project().diff_configuration.preferences().padding,std::string("report"));
        QCOMPARE(snapshot.project().mapping_digest, saved.snapshot.project().mapping_digest);
        QTRY_VERIFY_WITH_TIMEOUT(pair->isEnabled(), 15000);
        generation = mapper.session().info().generation;
        pair->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        mapper.session().save("Save remembered pair");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QCOMPARE(read_saved_snapshot(fixture.root).project().diff_configuration.pairs().size(), std::size_t{1});
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        mapper.session().save("Undo remembered pair");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QVERIFY(read_saved_snapshot(fixture.root).project().diff_configuration.pairs().empty());
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !names->isChecked() && padding->currentIndex()==0, 15000);
    }
    void pair_these_two_symbols_is_disabled_once_the_shown_pair_is_saved()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        // Reached by Follow mapper, with nothing saved: the pair on screen can be saved in one step.
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path.generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* pair = window->findChild<QPushButton*>("diffRememberPair");
        auto* entry = window->findChild<QAction*>("diffRememberPairAction");
        auto* rename = window->findChild<QAction*>("diffRenameSymbol");
        QVERIFY(status && pair && entry && rename);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(pair->isEnabled() && entry->isEnabled(), 15000);
        QVERIFY(mapper.session().info().diff_configuration.pairs().empty());
        // Its menu home is the Mapping menu, directly under Pair with.
        auto* mapping = window->findChild<QMenu*>("diffMappingMenu");
        QVERIFY(mapping);
        const auto entries = mapping->actions();
        const auto at = entries.indexOf(window->findChild<QAction*>("diffPairDefinition"));
        QVERIFY(at >= 0 && at + 1 < entries.size());
        QCOMPARE(entries[at + 1], entry);
        const auto settle = [&](std::uint64_t generation) {
            QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
            QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::idle(window.symbol_page()) && rename->isEnabled(), 15000);
        };
        // A saved pair for another symbol of the same module differs from the pair on screen.
        auto generation = mapper.session().info().generation;
        mapper.session().update_diff_configuration(
            with_diff_pair(mapper.session().info().diff_configuration, "unit", "OtherTarget", "OtherBase"), generation);
        settle(generation);
        QCOMPARE(mapper.session().info().diff_configuration.pairs().size(), std::size_t{1});
        QTRY_VERIFY_WITH_TIMEOUT(pair->isEnabled() && entry->isEnabled(), 15000);
        generation = mapper.session().info().generation;
        entry->trigger();
        settle(generation);
        QCOMPARE(mapper.session().info().diff_configuration.pairs().size(), std::size_t{2});
        const QString saved("These two symbols are already paired.");
        QTRY_VERIFY_WITH_TIMEOUT(!pair->isEnabled() && !entry->isEnabled(), 15000);
        QCOMPARE(pair->toolTip(), saved);
        QCOMPARE(entry->toolTip(), saved);
        // A module renamed in the mapper keeps its ID, so the saved pair is still the one shown.
        generation = mapper.session().info().generation;
        mapper.session().rename_module("unit", "Renamed unit");
        settle(generation);
        QVERIFY(!pair->isEnabled());
        QCOMPARE(pair->toolTip(), saved);
        // The original symbol renamed in the mapping keeps its ID too; the rename entry follows the new name.
        generation = mapper.session().info().generation;
        SymbolEdit edit;
        edit.symbol_id = "entry"; edit.name = "RenamedEntry"; edit.contribution_id = "code";
        edit.rva = Rva{0x1000}; edit.binding = SymbolBinding::External; edit.kind = SymbolKind::Function; edit.size = 6;
        mapper.session().update_symbol(edit);
        settle(generation);
        QVERIFY(!pair->isEnabled());
        QCOMPARE(pair->toolTip(), saved);
        QTRY_COMPARE_WITH_TIMEOUT(rename->text(), QString("Rename RenamedEntry in the mapping…"), 15000);
        // A long name is cut in the middle, and the tooltip has all of it.
        const auto long_name = QString("Long") + QString(80, QChar('x')) + "Tail";
        generation = mapper.session().info().generation;
        edit.name = long_name;
        mapper.session().update_symbol(edit);
        settle(generation);
        QTRY_VERIFY_WITH_TIMEOUT(rename->text().startsWith("Rename Long") && rename->text().endsWith("Tail in the mapping…"), 15000);
        const auto shown = rename->text().mid(7, rename->text().size() - 7 - QString(" in the mapping…").size());
        QCOMPARE(shown.size(), ui::menu_name_characters);
        QVERIFY(shown.contains(QChar(0x2026)));
        QVERIFY2(rename->toolTip().contains(long_name), qPrintable(rename->toolTip()));
        QVERIFY(!pair->isEnabled());
        // A cut never splits a character outside the BMP: one at the cut on each side is left out whole.
        const auto clef = QString::fromUcs4(U"\U0001D11E", 1);
        const auto wide_name = QString("Long") + QString(18, QChar('x')) + clef + QString(40, QChar('y')) + clef
            + QString(19, QChar('z')) + "Tail";
        QCOMPARE(wide_name.indexOf(clef), (ui::menu_name_characters - 1) / 2 - 1);
        QCOMPARE(wide_name.size() - wide_name.lastIndexOf(clef) - 1, ui::menu_name_characters - 1 - (ui::menu_name_characters - 1) / 2);
        generation = mapper.session().info().generation;
        edit.name = wide_name;
        mapper.session().update_symbol(edit);
        settle(generation);
        QTRY_VERIFY_WITH_TIMEOUT(rename->text().startsWith("Rename Longxx") && rename->text().endsWith("zzTail in the mapping…"), 15000);
        const auto wide_shown = rename->text().mid(7, rename->text().size() - 7 - QString(" in the mapping…").size());
        QVERIFY(wide_shown.size() <= ui::menu_name_characters);
        QVERIFY(wide_shown.contains(QChar(0x2026)));
        QVERIFY2(wide_shown.isValidUtf16(), qPrintable(wide_shown));
        QVERIFY2(rename->toolTip().contains(wide_name), qPrintable(rename->toolTip()));
        // A readable name that differs from the raw one: the tooltip has the readable name, then the raw name.
        generation = mapper.session().info().generation;
        edit.name = "_ReadableEntry@8";
        mapper.session().update_symbol(edit);
        settle(generation);
        QTRY_COMPARE_WITH_TIMEOUT(rename->text(), QString("Rename ReadableEntry in the mapping…"), 15000);
        const auto lines = rename->toolTip().split('\n');
        QVERIFY2(lines.size() >= 2, qPrintable(rename->toolTip()));
        QCOMPARE(lines[0], QString("ReadableEntry"));
        QCOMPARE(lines[1], QString("_ReadableEntry@8"));
        QVERIFY(!pair->isEnabled());
        // Taking the saved pairs back makes the pair on screen differ from what is saved, so it can be saved again.
        for (int n = 0; n < 7; ++n) {
            generation = mapper.session().info().generation;
            mapper.session().undo();
            QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation != generation, 15000);
        }
        QVERIFY(mapper.session().info().diff_configuration.pairs().empty());
        QTRY_VERIFY_WITH_TIMEOUT(compare::WorkerProbe::idle(window.symbol_page()) && pair->isEnabled() && entry->isEnabled(), 15000);
        QVERIFY(pair->toolTip() != saved);
    }
    void saved_snapshot_is_read_only_and_refreshes_after_save()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* source = window->findChild<QComboBox*>("diffTargetSource");
        auto* status = window->findChild<QLabel*>("diffStatus");
        QVERIFY(source && status);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        const auto generation = mapper.session().info().generation;
        SymbolEdit edit;
        edit.symbol_id = "entry"; edit.name = "Renamed"; edit.contribution_id = "code";
        edit.rva = Rva{0x1000}; edit.binding = SymbolBinding::External; edit.kind = SymbolKind::Function; edit.size = 6;
        mapper.session().update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        source->setCurrentIndex(1);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("saved snapshot") && status->text().contains("Entry \u2194 Entry"), qPrintable(status->text()), 15000);
        for (const auto* name : {"diffRenameSymbol", "diffAcceptReference", "diffRebindReference", "diffRememberPreferences", "diffRememberPair"}) {
            const auto* control = window->findChild<QObject*>(name);
            QVERIFY(control && !control->property("enabled").toBool());
        }
        auto first = std::make_shared<std::optional<DiffTargetCapture>>();
        mapper.session().read_diff_target("entry", {}, [first](auto capture) { *first = std::move(capture); }, true, DiffTargetSource::Saved);
        QTRY_VERIFY_WITH_TIMEOUT(first->has_value(), 15000);
        QVERIFY((*first)->input && !(*first)->symbol && (*first)->source == DiffTargetSource::Saved);
        QCOMPARE((*first)->input->name, std::string("Entry"));
        const auto old_digest = (*first)->revision.digest();
        mapper.session().save("Save changed mapping while viewing saved source");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        auto second = std::make_shared<std::optional<DiffTargetCapture>>();
        mapper.session().read_diff_target("entry", {}, [second](auto capture) { *second = std::move(capture); }, true, DiffTargetSource::Saved);
        QTRY_VERIFY_WITH_TIMEOUT(second->has_value(), 15000);
        QVERIFY((*second)->input && (*second)->revision.digest() != old_digest);
        QCOMPARE((*second)->input->name, std::string("Renamed"));
        QCOMPARE((*first)->input->name, std::string("Entry"));
    }
    void changing_a_target_is_disabled_without_a_target()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()), true);
        auto project = fixture.project; project.references.front().target_id.clear();
        const auto path = native_path(directory.path()) / "targetless"; save_project_new(project, path);
        MainWindow mapper;
        mapper.open_project(text(path.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper); QVERIFY(window);
        window.follow_symbol("entry", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* rows = window->findChild<QTableView*>("diffRows");
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        auto* status = window->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("strict"), 15000);
        QVERIFY(!window->findChild<QAction*>("diffRebindReference")->isEnabled());
    }

    void restore_relocation_has_its_name_and_restores_a_strike_out()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()), true);
        auto project = fixture.project;
        project.references.front().state = ReferenceState::Rejected;
        const auto struck = native_path(directory.path()) / "struck";
        save_project_new(project, struck);
        MainWindow mapper;
        mapper.open_project(text(struck.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* restore = window->findChild<QAction*>("diffAcceptReference");
        auto* change = window->findChild<QAction*>("diffRebindReference");
        QVERIFY(restore && change);
        QCOMPARE(restore->text(), QStringLiteral("Restore relocation"));
        QCOMPARE(change->text(), QStringLiteral("Change relocation target\u2026"));
        QVERIFY(restore->toolTip().contains("struck out", Qt::CaseInsensitive));
        auto* rows = window->findChild<QTableView*>("diffRows");
        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        QTRY_VERIFY_WITH_TIMEOUT(restore->isEnabled(), 15000);
        QTimer::singleShot(0, window, [] {
            if (auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget())) dialog->accept();
        });
        testing::reachability::EffectReceipt restoration_effect(restore);
        restore->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        mapper.session().inspect_reference("field");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().reference_pending() && mapper.session().reference()
            && mapper.session().reference()->generation == mapper.session().info().generation
            && mapper.session().reference()->reference.id == "field", 15000);
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().reference().has_value(), 15000);
        QCOMPARE(mapper.session().reference()->reference.state, ReferenceState::Accepted);
        restoration_effect.write("Restored the rejected field relocation to Accepted.");
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
    }

    void saved_unresolved_field_cannot_reopen_current_rejection()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        const auto original = load_project_snapshot(fixture.root);
        ProjectEditor editor(original);
        editor.apply("Saved struck-out relocation", [](Project& p) {
            p.references.push_back({"field", "code", Rva{0x1001}, RelocationKind::Dir32, "entry", 0, {}, ReferenceState::Rejected});
        });
        (void)commit_project_changes(original, editor.prepare_save("Save observation"));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        // A saved struck-out field would enable Restore in an editable view.
        // Keep the current rejection and make the draft dirty independently.
        mapper.session().rename_module(fixture.project.modules.front().id, "Current draft");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        window->findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(1);
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* rows = window->findChild<QTableView*>("diffRows");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("saved snapshot"), qPrintable(status->text()), 15000);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        const auto generation = mapper.session().info().generation;
        auto* accept = window->findChild<QAction*>("diffAcceptReference");
        QVERIFY(!accept->isEnabled()); accept->trigger();
        mapper.session().inspect_reference("field");
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().reference().has_value(), 15000);
        QCOMPARE(mapper.session().reference()->reference.state, ReferenceState::Rejected);
        QCOMPARE(mapper.session().info().generation, generation);
    }
    void verified_emission_selection_and_pair_identity_survive_refresh()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffEmissionFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.physical.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("copy-b", "other");
        window.open_object(text((fixture.package / "objects" / "other.obj").generic_string()));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* pair = window->findChild<QPushButton*>("diffRememberPair");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_B \u2194 _B") && status->text().contains("emission copy-b")
            && status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(!window->findChild<QAction*>("diffRenameSymbol")->isEnabled());
        QVERIFY(!window->findChild<QAction*>("diffAcceptReference")->isEnabled());
        QVERIFY(!window->findChild<QAction*>("diffRebindReference")->isEnabled());
        QTRY_VERIFY_WITH_TIMEOUT(pair->isEnabled(), 15000);
        const auto generation = mapper.session().info().generation;
        pair->click();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_B \u2194 _B") && status->text().contains("emission copy-b"), qPrintable(status->text()), 15000);
        mapper.session().save("Remember logical declaration pair");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        const auto saved = read_saved_snapshot(fixture.root);
        const auto pairs = saved.project().diff_configuration.pairs();
        QCOMPARE(pairs.size(), std::size_t{1});
        QCOMPARE(pairs.front().unit, std::string("unit-b"));
        QCOMPARE(pairs.front().target, std::string("member-b"));
        auto* target = window->findChild<QLineEdit*>("diffTargetSelector");
        target->setText("copy-a-other"); QTest::keyClick(target, Qt::Key_Return);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_A \u2194 _A") && status->text().contains("emission copy-a-other"), qPrintable(status->text()), 15000);
    }
    void routed_call_occurrences_use_the_selected_unit()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffRoutingFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("caller-b-copy", "other");
        auto* status = window->findChild<QLabel*>("diffStatus");
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_caller-b \u2194 _caller-b")
            && status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        auto* selector = window->findChild<QLineEdit*>("diffTargetSelector");
        selector->setText("load-b-copy"); QTest::keyClick(selector, Qt::Key_Return);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_load-b \u2194 _load-b")
            && status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        selector->setText("target-b-copy"); QTest::keyClick(selector, Qt::Key_Return);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_target-b \u2194 _target-b")
            && status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(!window->findChild<QAction*>("diffRebindReference")->isEnabled());
        selector->setText("incoming"); QTest::keyClick(selector, Qt::Key_Return);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_Incoming \u2194 _Incoming")
            && status->text().contains("100.00% strict"), qPrintable(status->text()), 15000);
        QVERIFY(window->findChild<QAction*>("diffRenameSymbol")->isEnabled());
        selector->setText("data-symbol"); QTest::keyClick(selector, Qt::Key_Return);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("_Data \u2194 _Data") && status->text().contains("100.00% strict")
            && status->text().contains("bytes match (size unknown)"), qPrintable(status->text()), 15000);
        auto* may_change = window->findChild<QLabel*>("diffMayChange");
        auto* bytes_match = window->findChild<QLabel*>("diffChipBytesMatch");
        QVERIFY(may_change && may_change->isHidden());
        QVERIFY(bytes_match && bytes_match->isVisibleTo(window));
        QCOMPARE(bytes_match->text(), state_label("bytes-match"));
        QVERIFY(bytes_match->toolTip().contains("Every byte"));
    }
    void displayed_prefix_keeps_full_analysis_and_bounded_branch_navigation()
    {
        QTemporaryDir directory;QVERIFY(directory.isValid());testing::DiffRowsFixture fixture(native_path(directory.path()));
        MainWindow mapper;mapper.open_project(text(fixture.root.generic_string()),text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded&&!mapper.session().busy(),15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);QVERIFY(window);
        window.follow_symbol("entry","unit");window.open_object(text(fixture.object_path.generic_string()));
        auto* status=window->findChild<QLabel*>("diffStatus");auto* rows=window->findChild<QTableView*>("diffRows");QVERIFY(status&&rows);
        QTRY_VERIFY2_WITH_TIMEOUT(status->text().contains("99.99% strict")&&status->text().contains("showing 8192/8997 rows"),qPrintable(status->text()),15000);
        QVERIFY(!status->text().contains("comparison unfinished"));QCOMPARE(rows->model()->rowCount(),8192);
        QVERIFY(rows->model()->index(0,0).data(Qt::ToolTipRole).toString().contains("outside displayed rows"));
        for(int row=0;row<rows->model()->rowCount();++row)
            QCOMPARE(rows->model()->index(row,0).data().toString(),rows->model()->index(row,1).data().toString());
        QVERIFY(!mapper.session().info().dirty);
    }
    void close_during_modal_rename()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()));
        MainWindow mapper;
        mapper.open_project(text(fixture.root.generic_string()), text(fixture.image_path.generic_string()));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        compare::Access window = compare::object(mapper);
        QVERIFY(window);
        window.follow_symbol("entry", "unit"); window.open_object(text(fixture.object_path.generic_string()));
        auto* button = window->findChild<QAction*>("diffRenameSymbol");
        QVERIFY(button);
        QTRY_VERIFY_WITH_TIMEOUT(button->isEnabled(), 15000);
        QTimer::singleShot(0, &mapper, [window] { if (window) window->close(); });
        button->trigger(); // Close the parent while the nested dialog event loop runs.
        QTRY_VERIFY_WITH_TIMEOUT(!window, 15000);
        QVERIFY(!mapper.session().info().dirty);
    }
};
int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("live-diff");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    DiffWindowTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_diff_tests.moc"
