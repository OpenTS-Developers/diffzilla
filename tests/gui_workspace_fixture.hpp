#pragma once
#include "gui_compare_access.hpp"
#include "gui/diff_workspace.hpp"
#include "gui/object_tree_model.hpp"
#include "diff_fixture.hpp"
#include "gui/output_read_coordinator.hpp"
#include <QApplication>
#include <QTemporaryDir>
#include <QTreeView>
#include <QTabBar>
#include <QToolButton>
#include <QJsonArray>
#include <QtTest>
#include <chrono>
namespace diffzilla::testing::workspace {
inline QString path(const std::filesystem::path& p){return QString::fromStdU16String(p.u16string());}
inline void active(Qt::ApplicationState state=Qt::ApplicationActive){QMetaObject::invokeMethod(qApp,"applicationStateChanged",Qt::DirectConnection,Q_ARG(Qt::ApplicationState,state));}
inline void require(bool value,const char* message){if(!value)throw std::runtime_error(message);}
inline void wait(const std::function<bool()>& ready,const char* message){require(QTest::qWaitFor(ready,15000),message);}
inline void previously_written(const std::filesystem::path& file)
{
    using Clock = std::filesystem::file_time_type::clock;
    static const auto before_test = Clock::now() - std::chrono::minutes(5);
    static unsigned write = 0;
    std::filesystem::last_write_time(file, before_test + std::chrono::milliseconds(++write));
}
struct Fixture {
    QTemporaryDir directory;
    DiffFixture data{gui::native_path(directory.path()),true};
    std::filesystem::path objects;
    std::shared_ptr<gui::ProjectContext> context=std::make_shared<gui::ProjectContext>();
    std::unique_ptr<gui::DiffWorkspace> window;
    std::vector<Rva> navigated;
    bool settled_fixture;
    // With paired false the mapping has no explicit pair, so Entry pairs by its name only.
    // With source the object has a source file, src/unit.cpp, through source_root and source_path.
    explicit Fixture(bool decisions=false,bool duplicate=false,bool settled=false,bool paired=true,bool source=false):settled_fixture(settled){
        require(directory.isValid(),"Cannot create workspace fixture");objects=gui::native_path(directory.path())/"objects";
        std::filesystem::create_directories(objects/"one");data.object_path=objects/"one/item.obj";
        const auto section=std::ranges::find_if(data.project.sections,[](const auto& s){return s.start.value==0x2000;});
        data.project.contributions.push_back({"data","unit",section->id,Rva{0x2000},4,SectionKind::ReadOnlyData,4});
        data.project.symbols.back().contribution_id="data";data.project.symbols.back().size=4;
        data.project.modules.front().object_path="one/item.obj";
        if(source){std::filesystem::create_directories(gui::native_path(directory.path())/"src");std::ofstream(gui::native_path(directory.path())/"src/unit.cpp")<<"int entry() { return 0; }\n";}
        auto config=parse_diff_configuration({{"diff.toml",std::string("schema_version=1\nrebuilt_root='../objects'\n")+(source?"source_root='../src'\n":"")+
            "[units.unit]\nobject_path='one/item.obj'\n"+(source?"source_path='unit.cpp'\n":"")}});
        if(!decisions&&paired)config=with_diff_pair(config,"unit","entry","Entry");
        if(decisions){
            config=with_diff_pair(config,"object:one/item.obj","entry","Entry");
            config=with_diff_own(config,"object:one/item.obj","OldOwn","Reviewed synthetic mark");
            DiffMask mask;mask.id="old-path-mask";mask.image_sha256=data.project.image.sha256;mask.unit="object:one/item.obj";mask.symbol="entry";mask.offset=1;mask.size=1;mask.note="Reviewed synthetic mask";
            config=with_diff_mask(config,mask);
        }
        data.project.diff_configuration=config;data.root=gui::native_path(directory.path())/"workspace-project";save_project_new(data.project,data.root);
        write();if(duplicate){std::filesystem::create_directory(objects/"two");write("PeerFunction","_PeerData",objects/"two/item.obj");}
        context->session().open(path(data.root),path(data.image_path));wait([&]{return context->session().info().loaded&&!context->session().busy();},"Workspace project did not open");
        window=std::make_unique<gui::DiffWorkspace>(context,[this](Rva rva){navigated.push_back(rva);});window->show();active();ready();
    }
    // shifted adds a section with no symbols, which moves every symbol in the symbol table, as a rebuild that adds an
    // earlier symbol does. The code and data stay the same.
    void write(const char* function="Entry",const char* datum="_External",std::filesystem::path output={},bool shifted=false){
        const auto image=load_pe(data.image_path);
        std::vector<Section> sections{{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{image.read(Rva{0x1000},6)}},{"data",".rdata",Rva{0x2000},4,SectionKind::ReadOnlyData,InitializedData{image.read(Rva{0x2000},4)}}};
        if(shifted)sections.push_back({"spare",".bss",Rva{0x3000},4,SectionKind::Bss,UninitializedData{4}});
        const auto object=emit_coff(ExportPlan(std::move(sections),
          {{"entry",function,SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},{"external",datum,SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"data",0},{}}},{{"field","code",1,RelocationKind::Dir32,"external",0}}));
        if(output.empty())output=data.object_path;std::ofstream file(output,std::ios::binary);file.write(reinterpret_cast<const char*>(object.bytes.data()),static_cast<std::streamsize>(object.bytes.size()));
        file.close();
        if (settled_fixture)
            previously_written(output);
    }
    void ready(){wait([&]{const auto frame=window->frame();return frame&&frame->capture.generation==context->session().info().generation&&frame->capture.epoch==context->session().revision_epoch()&&!context->session().busy()&&compare::WorkerProbe::idle(*window->project_page())&&compare::WorkerProbe::store_idle(*window->project_page())&&gui::output_reads().readers_idle();},"Workspace results did not settle");}
    QJsonObject facts(const QString& name){for(const auto& v:window->frame()->symbols){const auto row=v.toObject();if(row["name"]==name&&row["input"]=="one/item.obj")return row;}return {};}
    void open(const QString& name="Entry"){const auto row=facts(name);require(!row.isEmpty(),"Missing workspace row");window->open_row(context->project_scores()->row(window->frame(),row));}
    void refresh(){window->project_page()->findChild<QAction*>("imageDiffRefreshAction")->trigger();ready();}
    gui::ObjectTreeModel& tree(){return *static_cast<gui::ObjectTreeModel*>(static_cast<gui::ObjectTreeFilter*>(window->findChild<QTreeView*>("workspaceTree")->model())->sourceModel());}
};
}
