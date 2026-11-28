#include "gui/window.hpp"
#include "gui/archive_member_dialog.hpp"
#include "gui/theme.hpp"
#include "diff_archive_fixture.hpp"
#include "diff_latency_fixture.hpp"
#include "json.hpp"
#include "diff_report_project.hpp"
#include "project_read_access.hpp"
#include "gui/diff_rows.hpp"
#include <QAbstractItemModel>
#include <QAction>
#include <QApplication>
#include <QEventLoop>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QTableView>
#include <QTemporaryDir>
#include <QTimer>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <iostream>
#include <fstream>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;

namespace {
using namespace diffzilla;using namespace diffzilla::gui;using Json=nlohmann::json;using Clock=std::chrono::steady_clock;
void require(bool value,const char* why){if(!value)throw std::runtime_error(why);}
std::int64_t ticks(){return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();}
void wait_until(const std::function<bool()>& ready)
{
    QEventLoop loop;QTimer poll,timeout;poll.setInterval(1);timeout.setSingleShot(true);timeout.setInterval(30000);bool expired=false;
    QObject::connect(&poll,&QTimer::timeout,&loop,[&]{if(ready())loop.quit();});
    QObject::connect(&timeout,&QTimer::timeout,&loop,[&]{expired=true;if(auto* dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget()))dialog->reject();loop.quit();});
    if(!ready()){poll.start();timeout.start();loop.exec();}
    require(!expired,"GUI diff latency control timed out");
}
class PaintProbe final:public QObject {
public:
    std::function<void()> completed;
    bool eventFilter(QObject*,QEvent* event)override{
        if(event->type()==QEvent::Paint&&completed){QTimer::singleShot(0,this,std::move(completed));completed={};}
        return false;
    }
};
Json run(bool use_archive)
{
    QTemporaryDir directory;require(directory.isValid(),"Cannot create GUI latency fixture");
    const auto fixture=testing::make_diff_latency_fixture(native_path(directory.path()),true,ReferenceState::Accepted);
    const auto digest=load_project_snapshot(fixture.project).project().digest;
    const auto object_hash=diff::load_coff(fixture.object).sha256(),image_hash=load_pe(fixture.image).sha256();
    const auto library=native_path(directory.path())/"rebuilt.lib";std::string archive_hash,member_identity;
    if(use_archive){
        const auto object=read_binary(fixture.object);const std::string magic="!<arch>\n";
        const auto prefix=std::as_bytes(std::span(magic.data(),magic.size()));std::vector<std::byte> bytes(prefix.begin(),prefix.end());
        for(unsigned n=0;n<500;++n)testing::archive_append(bytes,n==250?"selected.obj/":"member"+std::to_string(n)+".obj/",object);
        const auto archive=diff::parse_archive(bytes);archive_hash=archive.sha256();member_identity=archive.members()[250].identity;
        std::ofstream output(library,std::ios::binary);output.exceptions(std::ios::badbit|std::ios::failbit);
        output.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));output.close();
    }
    Json samples=Json::array();std::vector<double> times;
    {
        MainWindow mapper;auto& session=mapper.session();QString problem;QObject errors;
        QObject::connect(&session,&Session::errorOccurred,&errors,[&](const QString& error){problem=error;});
        mapper.show();mapper.open_project(text(fixture.project.generic_string()),text(fixture.image.generic_string()));
        wait_until([&]{return !problem.isEmpty()||(session.info().loaded&&!session.busy());});
        require(problem.isEmpty(),"GUI latency mapping open failed");
        require(session.info().symbol_count==20001&&session.info().reference_count==100001,"GUI latency fixture lost its dimensions");
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);
        require(window!=nullptr,"Missing diff window");window.follow_symbol("entry","unit");
        bool chosen=false;QTimer chooser;chooser.setInterval(1);
        if(use_archive){
            QObject::connect(&chooser,&QTimer::timeout,&chooser,[&]{
                auto* picker=qobject_cast<ArchiveMemberDialog*>(QApplication::activeModalWidget());if(!picker)return;
                auto* table=picker->findChild<QTableView*>("archiveMembers");if(!table->isEnabled())return;
                picker->findChild<QLineEdit*>("archiveMemberSelector")->setText("name:selected.obj");
                auto* open=picker->findChild<QPushButton*>("openArchiveMember");if(open->isEnabled()){chosen=true;chooser.stop();open->click();}
            });chooser.start();window.open_archive(text(library.generic_string()));
        }else window.open_object(text(fixture.object.generic_string()));
        auto* status=window.status();auto* rows=window.rows();
        require(status&&rows,"Missing diff latency widgets");
        wait_until([&]{return !problem.isEmpty()||status->text().contains("100.00% strict");});
        require(problem.isEmpty()&&rows->model()->rowCount()==2000,"GUI latency baseline lost its instruction rows");
        if(use_archive)require(chosen&&window.member_tip().contains(text(member_identity)),
            "Archive latency baseline did not select the captured member");
        session.set_performance_tracing(true);
        for(unsigned n=0;n<12;++n){
            const bool changed=n%2==0;const auto name=changed?QStringLiteral("_mapped_s0"):QStringLiteral("_s0");
            const auto generation=session.info().generation+1;bool painted=false;std::int64_t modeled=0,finished=0;
            std::optional<RequestTiming> mutation;Json captures=Json::array();PaintProbe probe;QObject connections;
            rows->viewport()->installEventFilter(&probe);
            QObject::connect(&session,&Session::requestMeasured,&connections,[&](const RequestTiming& t){
                if(t.operation.contains("Session::update_symbol"))mutation=t;
                if(t.operation=="diff-capture")captures.push_back({{"outcome",utf8(t.outcome)},{"queue_ms",t.queue_ms},
                    {"operation_ms",t.operation_ms},{"delivery_queue_ms",t.delivery_queue_ms},{"delivery_ms",t.delivery_ms}});
            });
            QObject::connect(rows->model(),&QAbstractItemModel::modelReset,&connections,[&]{
                const auto rendered=rows->model()->index(0,0).data().toString();
                if(session.info().generation!=generation||rows->model()->rowCount()!=2000
                    ||!rendered.contains(name)||(!changed&&rendered.contains("_mapped_s0")))return;
                modeled=ticks();probe.completed=[&]{
                    if(session.info().generation!=generation||session.busy()
                        ||compare::WorkerProbe::applied_generation(window.symbol_page()) != generation)return;
                    finished=ticks();painted=true;
                };
                rows->viewport()->update();
            });
            SymbolEdit edit;edit.symbol_id="s0";edit.name=name;edit.contribution_id="c0";edit.rva=Rva{0x3000};
            const auto requested=ticks();session.update_symbol(edit);
            wait_until([&]{return !problem.isEmpty()||(painted&&mutation.has_value());});
            require(problem.isEmpty()&&painted&&modeled>=requested&&finished>=modeled,"GUI diff edit did not repaint the expected generation");
            require(mutation->native_outcome=="completed"&&mutation->flat_materializations==0,"GUI latency edit flattened the mapping or failed");
            require(changed!=status->text().contains("100.00% strict"),"GUI diff repaint used an earlier comparison");
            require(std::ranges::any_of(captures,[](const Json& capture){return capture.at("outcome")=="delivered";}),
                "GUI latency receipt lost its delivered capture trace");
            const auto total=(finished-requested)/1.0e6;times.push_back(total);
            samples.push_back({{"iteration",n},{"generation",generation},{"changed",changed},{"input_to_paint_ms",total},
                {"input_to_model_ms",(modeled-requested)/1.0e6},{"model_to_paint_ms",(finished-modeled)/1.0e6},
                {"mutation_ms",mutation->operation_ms},{"capture",captures}});
        }
        bool captured=false,valid=false;session.read_diff_target("entry","unit",[&](DiffTargetCapture value){
            valid=value.input&&value.revision.work_stats().legacy_materializations==0;captured=true;
        },true);
        wait_until([&]{return captured;});require(valid,"GUI latency capture failed or materialized the project");
        for(unsigned n=0;n<12;++n){const auto generation=session.info().generation;session.undo();
            wait_until([&]{return !problem.isEmpty()||(!session.busy()&&session.info().generation>generation);});
            require(problem.isEmpty(),"GUI latency Undo failed");}
        require(!session.info().dirty,"GUI latency Undo did not restore the saved position");
    }
    require(load_project_snapshot(fixture.project).project().digest==digest,"GUI latency control changed saved metadata");
    require(diff::load_coff(fixture.object).sha256()==object_hash&&load_pe(fixture.image).sha256()==image_hash,"GUI latency control changed compiler inputs");
    if(use_archive)require(diff::load_archive(library).sha256()==archive_hash,"GUI archive latency control changed its container");
    std::ranges::sort(times);const auto p95=times[static_cast<std::size_t>(std::ceil(times.size()*0.95))-1];
    const auto scale_text=qgetenv("DIFFZILLA_TIMING_GATE_SCALE").toStdString();double scale=1;
    if(!scale_text.empty()){std::size_t used=0;scale=std::stod(scale_text,&used);require(used==scale_text.size()&&std::isfinite(scale)&&scale>=1,"Invalid timing scale");}
#ifdef NDEBUG
    constexpr bool gate=true;
#else
    constexpr bool gate=false;
#endif
    return {{"schema_version",1},{"samples",samples},{"p95_ms",p95},{"maximum_ms",times.back()},{"limit_ms",250},
        {"scale",scale},{"gate_active",gate},{"passed",!gate||p95<250*scale},{"instructions",2000},{"symbols",20001},
        {"references",100001},{"contributions",10001},{"unchanged_inputs",true},
        {"rebuilt_source",use_archive?"archive-member":"object"},{"archive_members",use_archive?500:0},
        {"archive_sha256",use_archive?Json(archive_hash):Json(nullptr)},{"member_identity",use_archive?Json(member_identity):Json(nullptr)},
        {"scope","Input through edit processing, capture, comparison, model adoption and first Qt viewport paint completion; includes edit work, excludes fixture/startup/file refresh and physical screen presentation"}};
}
Json run_numbered(double limit,double scale,bool gate)
{
    QTemporaryDir directory;require(directory.isValid(),"Cannot create numbered-name latency fixture");
    auto fixture=testing::make_diff_latency_fixture(native_path(directory.path()),true,ReferenceState::Accepted);
    auto project=load_project(fixture.project);auto bytes=read_binary(fixture.image);
    constexpr std::uint32_t numbered_rva=0x2100,rebuilt_offset=0x20;
    const auto original_image=load_pe(fixture.image);
    testing::put32(bytes,original_image.file_offset(Rva{0x1001},4).value(),original_image.image_base()+numbered_rva);
    const auto data_at=original_image.file_offset(Rva{numbered_rva},4).value();
    for(unsigned n=0;n<4;++n)bytes[data_at+n]=std::byte(n+1);
    const auto section=std::ranges::find_if(project.sections,[](const auto& value){return value.start.value==0x2000;});
    require(section!=project.sections.end(),"Missing numbered-data section");
    project.contributions.push_back({"numbered-data","unit",section->id,Rva{numbered_rva},4,SectionKind::ReadOnlyData,1});
    project.symbols.push_back({"numbered","$SG70",{},"numbered-data",Rva{numbered_rva},SymbolBinding::Local,SymbolKind::Data,4});
    const auto field=std::ranges::find_if(project.references,[](const auto& value){return value.id=="entry-field";});
    require(field!=project.references.end(),"Missing numbered-data caller field");
    field->target_id="numbered";field->observed_target=Rva{numbered_rva};
    const auto image=parse_pe(bytes);project.image.sha256=image.sha256();fixture.project=native_path(directory.path())/"numbered-project";save_project_new(project,fixture.project);
    const auto write=[](const auto& path,const auto& data){std::ofstream output(path,std::ios::binary);output.exceptions(std::ios::failbit|std::ios::badbit);output.write(reinterpret_cast<const char*>(data.data()),static_cast<std::streamsize>(data.size()));};
    write(fixture.image,bytes);
    auto data=std::vector<std::byte>(rebuilt_offset+8);
    for(unsigned n=0;n<4;++n){data[rebuilt_offset+n]=std::byte(n+1);data[rebuilt_offset+4+n]=std::byte{9};}
    const auto artifact=emit_coff(ExportPlan(
        {{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{image.read(Rva{0x1000},2004)}},
         {"data",".rdata",Rva{0x2000},1,SectionKind::ReadOnlyData,InitializedData{data}}},
        {{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},2004},
         {"numbered","$SG8",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",rebuilt_offset},{}},
         {"decoy","$SG70",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"data",rebuilt_offset+4},{}}},
        {{"field","code",1,RelocationKind::Dir32,"numbered",0}}));
    write(fixture.object,artifact.bytes);
    const auto digest=load_project_snapshot(fixture.project).project().digest;
    const auto object=diff::load_coff(fixture.object);const auto definition=diff::find_definition(object,"$SG8");
    require(definition&&object.symbols()[*definition].value==rebuilt_offset,"Numbered-name fixture lost its distinct COFF offset");
    const auto object_hash=object.sha256(),image_hash=image.sha256();
    const auto saved=load_project_snapshot(fixture.project);
    diff::ProjectReportOptions oracle_options;oracle_options.unit="unit";oracle_options.rebuilt_object=fixture.object;
    oracle_options.rebuilt_capture=std::make_shared<const diff::Object>(object);oracle_options.keep_document=true;oracle_options.data_view_symbol="numbered";
    const auto oracle=diff::project_report(load_project_read_view(fixture.project),image,oracle_options);
    const auto& oracle_rows=oracle.document->at("symbols");
    const auto expected=std::ranges::find_if(oracle_rows,[](const auto& row){return row.value("symbol_id",std::string{})=="numbered";});
    require(expected!=oracle_rows.end()&&expected->at("pairing_rule")=="link"&&expected->at("base_symbol_index")==*definition,"Narrow pairing differs from the full report");
    const auto expected_rows=expected->at("data_view").at("rows");
    Json samples=Json::array();std::vector<double> times;
    {
        MainWindow mapper;auto& session=mapper.session();QString problem;QObject errors;
        QObject::connect(&session,&Session::errorOccurred,&errors,[&](const QString& error){problem=error;});
        mapper.show();mapper.open_project(text(fixture.project.generic_string()),text(fixture.image.generic_string()));
        wait_until([&]{return !problem.isEmpty()||(session.info().loaded&&!session.busy());});
        require(problem.isEmpty(),"Numbered-name latency mapping open failed");
        require(session.info().symbol_count==20002&&session.info().reference_count==100001,"Numbered-name latency fixture lost its dimensions");
        mapper.findChild<QAction*>("showDiffAction")->trigger();auto window=compare::object(mapper);
        require(bool(window),"Missing numbered-name comparison");
        QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,Qt::ApplicationActive));
        window.follow_symbol("numbered","unit");window->findChild<QAction*>("diffFollowMapper")->setChecked(false);
        window.open_object(text(fixture.object.generic_string()));
        auto* rows=window.rows();auto* status=window.status();auto* title=window->findChild<QLabel*>("diffTargetName");
        require(rows&&status&&title,"Missing numbered-name comparison controls");
        wait_until([&]{return !problem.isEmpty()||(status->text().contains("strict")&&!status->property("outOfDate").toBool());});
        if(!problem.isEmpty()||!status->text().contains("100.00% strict")||status->toolTip()!="Pairing rule: link")
            throw std::runtime_error("Numbered-name baseline: "+utf8(problem+"; "+status->text()+"; "+status->toolTip()));
        require(rows->model()->rowCount()==1,"Numbered-name baseline lost its data row");
        require(title->text()=="$SG70"&&window->findChild<QLabel*>("diffBaseName")->text()=="$SG8","Numbered-name latency selected the same-name decoy");
        wait_until([&]{return window.background_idle();});
        const auto* rendered=static_cast<const DiffModel*>(rows->model());
        require(rendered->rows().size()==expected_rows.size(),"Selected-row text differs from the full report's row count");
        for(std::size_t n=0;n<rendered->rows().size();++n) {
            const auto text_of=[](const std::optional<diff::Line>& line){std::string out;if(line)for(const auto& token:line->tokens)out+=token.text;return out;};
            require(text_of(rendered->rows()[n].target)==expected_rows[n].at("target").at("text").get<std::string>()
                &&text_of(rendered->rows()[n].base)==expected_rows[n].at("base").at("text").get<std::string>(),"Selected numbered row text differs from the full report");
        }
        session.set_performance_tracing(true);
        for(unsigned n=0;n<12;++n){
            const auto name=n%2==0?QStringLiteral("$SG71"):QStringLiteral("$SG70");
            const auto generation=session.info().generation+1;bool painted=false;std::int64_t modeled=0,finished=0;
            std::optional<RequestTiming> mutation;PaintProbe probe;QObject connections;
            rows->viewport()->installEventFilter(&probe);
            QObject::connect(&session,&Session::requestMeasured,&connections,[&](const RequestTiming& timing){if(timing.operation.contains("Session::update_symbol"))mutation=timing;});
            QObject::connect(rows->model(),&QAbstractItemModel::modelReset,&connections,[&]{
                if(session.info().generation!=generation||rows->model()->rowCount()!=1)return;
                modeled=ticks();probe.completed=[&]{
                    if(session.info().generation!=generation||session.busy()||title->text()!=name||status->property("outOfDate").toBool()
                        ||compare::WorkerProbe::applied_generation(window.symbol_page()) != generation)return;
                    finished=ticks();painted=true;
                };rows->viewport()->update();
            });
            SymbolEdit edit;edit.symbol_id="numbered";edit.name=name;edit.contribution_id="numbered-data";edit.rva=Rva{numbered_rva};
            edit.binding=SymbolBinding::Local;edit.kind=SymbolKind::Data;edit.size=4;
            const auto requested=ticks();session.update_symbol(edit);
            wait_until([&]{return !problem.isEmpty()||(painted&&mutation.has_value());});
            require(problem.isEmpty()&&painted&&modeled>=requested&&finished>=modeled,"Numbered-name edit did not paint the current generation");
            require(mutation->native_outcome=="completed"&&mutation->flat_materializations==0,"Numbered-name latency edit failed or flattened the mapping");
            require(status->text().contains("100.00% strict"),"Renumbering a reference-paired symbol changed its score");
            require(status->toolTip()=="Pairing rule: link"&&window->findChild<QLabel*>("diffBaseName")->text()=="$SG8","Numbered-name repaint lost its reference-based pair");
            const auto elapsed=(finished-requested)/1.0e6;times.push_back(elapsed);samples.push_back({{"iteration",n},{"generation",generation},{"input_to_paint_ms",elapsed},{"input_to_model_ms",(modeled-requested)/1.0e6},{"model_to_paint_ms",(finished-modeled)/1.0e6}});
        }
        for(unsigned n=0;n<12;++n){const auto generation=session.info().generation;session.undo();wait_until([&]{return !problem.isEmpty()||(!session.busy()&&session.info().generation>generation);});require(problem.isEmpty(),"Numbered-name latency Undo failed");}
        require(!session.info().dirty,"Numbered-name latency Undo did not restore the saved position");
    }
    require(load_project_snapshot(fixture.project).project().digest==digest,"Numbered-name latency changed saved metadata");
    require(diff::load_coff(fixture.object).sha256()==object_hash&&load_pe(fixture.image).sha256()==image_hash,"Numbered-name latency changed compiler inputs");
    std::ranges::sort(times);const auto p95=times[static_cast<std::size_t>(std::ceil(times.size()*0.95))-1];
    return {{"case","numbered-name-paired-by-reference"},{"pairing_rule","link"},{"original_name","$SG70"},{"object_name","$SG8"},{"same_name_decoy","$SG70"},
        {"object_offset",rebuilt_offset},{"original_rva",numbered_rva},{"samples",samples},{"p95_ms",p95},{"maximum_ms",times.back()},{"limit_ms",limit},{"scale",scale},{"gate_active",gate},{"passed",!gate||p95<limit*scale},
        {"rows",1},{"caller_instructions",2000},{"symbols",20002},{"references",100001},{"unchanged_inputs",true}};
}

}
int main(int argc,char** argv)
{
    if(!qEnvironmentVariableIsSet("QT_QPA_PLATFORM"))qputenv("QT_QPA_PLATFORM","offscreen");
    QApplication app(argc,argv);
    try{
        QTemporaryDir settings;require(settings.isValid(),"Cannot isolate GUI latency preferences");
        QCoreApplication::setOrganizationName("diffzilla-tests");QCoreApplication::setApplicationName("diff-latency");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settings.path());
        QSettings::setPath(QSettings::IniFormat,QSettings::SystemScope,settings.path());
    // The gate measures the rendering users get.
    apply_saved_theme();
        const bool archive=argc==2&&std::string_view(argv[1])=="--archive";
        require(argc==1||archive,"GUI latency accepts only --archive");
        auto result=run(archive);
        if(!archive){const auto numbered=run_numbered(result.at("limit_ms").get<double>(),result.at("scale").get<double>(),result.at("gate_active").get<bool>());
            result["numbered_name"]=numbered;result["passed"]=result.at("passed").get<bool>()&&numbered.at("passed").get<bool>();}
        std::cout<<result.dump(2)<<'\n';return result.at("passed").get<bool>()?0:1;
    }
    catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
