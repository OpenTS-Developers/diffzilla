#pragma once
#include "resource_inputs_fixture.hpp"
#include "diff_pe_imports_fixture.hpp"
#include "gui/linked_import_view.hpp"
#include "gui/linked_resource_view.hpp"
#include "gui/linked_resource_inputs_view.hpp"
#include "gui_reachability.hpp"
#include "gui/project_page.hpp"
#include "gui/linked_symbol_model.hpp"
#include "gui/linked_image_view.hpp"
#include "gui/linked_todo_view.hpp"
#include "gui_workspace_fixture.hpp"
#include <QCheckBox>
#include <QLineEdit>
#include <QTableWidget>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QTabWidget>
#include <QTemporaryDir>
namespace diffzilla::testing::reachability {
using gui::DiffWorkspace;
// Component fixtures supply retained inputs without changing control enablement.
struct NativeEffectViews {
    QTemporaryDir temporary;
    std::optional<Rva> navigated;
    gui::LinkedResourceView resources{[this](Rva rva){navigated=rva;}};
    gui::LinkedImportView imports{[this](Rva rva){navigated=rva;}};
    gui::LinkedImageView image_rows;
    gui::LinkedTodoView todo_rows;
    QString opened_scope,opened_todo;bool opened_unexplained=false;
    std::shared_ptr<const diff::LinkedWorkbenchSource> source;
    std::shared_ptr<gui::ProjectContext> project_context=std::make_shared<gui::ProjectContext>();
    std::unique_ptr<gui::DiffWorkspace> project_view;
    NativeEffectViews() {
        const auto root=gui::native_path(temporary.path());
        const auto original=resource_inputs_image_fixture();auto linked=original;
        linked[synthetic_at(0x2380)]^=std::byte{1};
        const auto write=[](const auto& path,const auto& bytes){std::ofstream out(path,std::ios::binary);out.exceptions(std::ios::badbit|std::ios::failbit);out.write(reinterpret_cast<const char*>(bytes.data()),std::streamsize(bytes.size()));};
        write(root/"actual.res",resource_file_fixture());write(root/"linked.exe",linked);
        {std::ofstream manifest(root/"resources.json");manifest<<R"({"schema":"diffzilla.resource-inputs","schema_version":1,"inputs":[{"id":"actual","path":"actual.res"}]})";}
        source=std::make_shared<diff::LinkedWorkbenchSource>(diff::capture_linked_workbench(parse_pe(original),{root/"linked.exe",{},{},root/"resources.json"}));
        auto report=std::make_shared<diff::LinkedTodoReport>();
        report->rows.push_back({"range:audit:0","Owned resource bytes","unit","data","value-diff","actual",0x2380,0x2380,{},16,16,93.75});
        diff::LinkedTodoSection section;section.name=".rsrc";section.target_rva=section.base_rva=0x2000;section.target_size=section.base_size=0x1000;
        section.pieces.push_back({0x2380,16,0x2380,16,diff::LinkedTodoPieceKind::Symbol,0,0,1});report->sections.push_back(std::move(section));
        report->differences.push_back({0x2380,1,0x2380,diff::LinkedByteClass::Cause,{}});
        report->bytes[static_cast<std::size_t>(diff::LinkedByteClass::Unexplained)]=1;
        diff::LinkedTodoItem item;item.group=diff::LinkedTodoGroup::DataDiffers;item.kind=diff::LinkedTodoKind::DataDiffers;item.name="Owned resource bytes";item.row_id="range:audit:0";item.target_rva=item.base_rva=0x2380;
        report->items.push_back(std::move(item));report->group_counts[static_cast<std::size_t>(diff::LinkedTodoGroup::DataDiffers)]=1;
        image_rows.on_open_row=[this](const std::string& id){opened_scope=QString::fromStdString(id);};image_rows.install(gui::build_linked_image_pages(report,source->original(),source->image(),source));image_rows.set_current(true);image_rows.resize(1100,800);image_rows.show();
        todo_rows.on_unexplained=[this]{opened_unexplained=true;};
        todo_rows.on_open=[this](const diff::LinkedTodoItem& value){if(value.kind==diff::LinkedTodoKind::DataDiffers)opened_todo=QString::fromStdString(value.row_id);};todo_rows.install(report,{});todo_rows.set_current(true);todo_rows.resize(1100,800);todo_rows.show();
        resources.install(source);resources.set_current(true);resources.resize(1100,800);resources.show();
        auto bytes=pe_imports_fixture();const auto target=parse_pe(bytes);put32(bytes,SyntheticPe::kernel_descriptor,0);put32(bytes,SyntheticPe::kernel_descriptor+4,1);const auto base=parse_pe(bytes);
        diff::PeImportEvidence evidence;evidence.target.layout=diff::inspect_pe_imports(target);evidence.base.layout=diff::inspect_pe_imports(base);evidence.order=diff::compare_pe_imports(*evidence.target.layout,*evidence.base.layout);
        imports.install(evidence,target.sha256(),base.sha256());imports.set_current(true);imports.resize(1100,800);imports.show();
    }
    void project_inputs() {
        const auto root=gui::native_path(temporary.path())/"image-controls";std::filesystem::create_directory(root);
        testing::DiffFixture fixture(root);auto bytes=read_binary(fixture.image_path);bytes[0x206]=bytes[0x207]=std::byte{0x90};bytes[0x208]=std::byte{0xc3};
        const auto image=parse_pe(bytes);auto project=fixture.project;project.image.sha256=image.sha256();project.symbols[0].name="OldEntry";
        project.contributions.push_back({"tail-allocation","unit",project.contributions[0].section_id,Rva{0x1008},1,SectionKind::Code,1});
        project.symbols.push_back({"tail","Tail",{},"tail-allocation",Rva{0x1008},SymbolBinding::External,SymbolKind::Function,1});
        Section section{"text",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{image.read(Rva{0x1000},9)}};
        testing::PdbDiffFixture::write(fixture.object_path,emit_coff(ExportPlan({section},{{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"text",0},6},{"tail-symbol","Tail",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"text",8},1}},{})).bytes);
        const auto mapping=root/"mapping";save_project_new(project,mapping);testing::PdbDiffFixture::write(fixture.image_path,bytes);
        project_context->session().open(testing::workspace::path(mapping),testing::workspace::path(fixture.image_path));
        testing::workspace::wait([&]{return project_context->session().info().loaded&&!project_context->session().busy();},"Native image audit mapping did not open");
        project_view = std::make_unique<gui::DiffWorkspace>(project_context, [this](Rva value) { navigated = value; });
        project_view->set_size(gui::DiffWorkspace::Project);
        project_view->resize(1200, 800);
        project_view->show();
        testing::workspace::active();
        project_view->findChild<QCheckBox*>("imageDiffLocate")->setChecked(true);
        project_view->project_page()->open_input(testing::workspace::path(fixture.object_path), "unit");
        testing::workspace::wait([&]{return project_view->findChild<QLabel*>("imageDiffStatus")->text().startsWith("Ready:");},"Native image audit capture did not complete");
    }
    static void scope_rows(gui::LinkedExePage& page,bool units=false) {
        const gui::LinkedSymbolIdentity identity{"audit","revision","original","linked"};
        const auto row=[](const char* id,const char* name,bool logical){return QJsonObject{{"id",id},{"unit_id",std::string_view(id)=="definition:peer"?"peer":"unit"},{"name",name},{"symbol_id","entry"},{"linked_input_id","unit"},{"state",std::string_view(id)=="definition:peer"?"value-diff":"exact"},{"kind",logical?"code":"padding"},{"count_symbol",logical},{"strict_percent",100},{"code_only_percent",100},{"coverage_target_bytes",16},{"coverage_base_bytes",16},{"extent_confirmed",true},{"analysis_complete",true},{"disposition","included"}};};
        const QJsonObject document{{"schema","diffzilla.diff-report"},{"schema_version",5},{"mode","linked"},{"project",QJsonObject{{"id","audit"},{"project_digest","revision"}}},{"image",QJsonObject{{"sha256","original"}}},{"linked_inputs",QJsonObject{{"image_sha256","linked"}}},{"units",QJsonArray{QJsonObject{{"id","unit"}},QJsonObject{{"id","peer"}}}},{"symbols",QJsonArray{row("definition:entry","Entry",true),units?row("definition:peer","Peer",true):row("range:entry:0","Owned bytes",false)}}};
        auto* proxy=dynamic_cast<gui::LinkedSymbolFilter*>(page.findChild<QTableView*>("linkedSymbols")->model());
        auto* model=dynamic_cast<gui::LinkedSymbolModel*>(proxy->sourceModel());model->install(gui::capture_linked_symbol_rows(QJsonDocument(document).toJson(QJsonDocument::Compact).toStdString(),identity));
        page.findChild<QComboBox*>("linkedSymbolsUnit")->setCurrentIndex(0);page.findChild<QComboBox*>("linkedSymbolsState")->setCurrentIndex(0);page.findChild<QComboBox*>("linkedSymbolsKind")->setCurrentIndex(0);page.findChild<QLineEdit*>("linkedSymbolsSearch")->clear();page.findChild<QCheckBox*>("linkedSymbolsScopes")->setChecked(false);
    }
    std::filesystem::path package(Project project,const PeImage& image) {
        const auto root=gui::native_path(temporary.path());
        project.modules.push_back({"peer","Peer","peer.obj","modules/peer.toml"});
        project.contributions.push_back({"peer-code","peer",project.sections.front().id,Rva{0x1010},6,SectionKind::Code,1});
        project.symbols.push_back({"peer-fn","PeerFunction",{},{"peer-code"},Rva{0x1010},SymbolBinding::External,SymbolKind::Function,6});
        save_project_new(project,root/"package-project");
        (void)export_project(load_project_snapshot(root/"package-project"),image,root/"package");
        return root/"package";
    }
    void replace_controls(Inventory& inventory, bool project) {
        Inventory live;
        if (project) {
            project_inputs();
            Inventory image;
            auto* tabs = project_view->findChild<QTabBar*>("workspaceProjectTabs");
            for (const auto index : {DiffWorkspace::AllSymbolsTab, DiffWorkspace::CoverageTab}) {
                tabs->setCurrentIndex(index);
                observe(image, *project_view, "project");
            }
            for (const auto& entry : image)
                if (entry.name == "imageDiffShowGaps" || entry.name == "imageDiffCandidates" || entry.name == "imageDiffStateFilter")
                    live.push_back(entry);
        } else {
            observe(live, resources, "linked");
            observe(live, imports, "linked");
            Inventory scopes;
            observe(scopes, image_rows, "linked");
            observe(scopes, todo_rows, "linked");
            for (const auto& entry : scopes)
                if (entry.name == "linkedImageRows" || entry.name == "linkedTodo" || entry.name == "linkedTodoOpenUnexplained")
                    live.push_back(entry);
        }
        for(auto& row:inventory)for(const auto& entry:live)if(row.surface==entry.surface && row.kind==entry.kind && row.name==entry.name) {
            row.control=entry.control;row.enabled=entry.enabled;row.visible=entry.visible;break;
        }
    }
    bool owns(QWidget* widget) const {return widget==&image_rows || image_rows.isAncestorOf(widget) || widget==&todo_rows || todo_rows.isAncestorOf(widget) || widget==&resources || widget==&imports || resources.isAncestorOf(widget) || imports.isAncestorOf(widget) || (project_view && (widget==project_view.get() || project_view->isAncestorOf(widget)));}
    static int key_row(QTableWidget* rows,const QString& key) {for(int n=0;n<rows->rowCount();++n)if(rows->item(n,0)->text().contains(key))return n;return -1;}
    void prepare(QWidget* widget) {
        if(!owns(widget))return;
        navigated.reset();widget->window()->activateWindow();
        const auto name=widget->objectName();
        if(image_rows.isAncestorOf(widget)){opened_scope.clear();image_rows.show_place(0x2380,0x2380);image_rows.findChild<QTableView*>("linkedImageRows")->setCurrentIndex({});return;}
        if(todo_rows.isAncestorOf(widget)){opened_unexplained=false;opened_todo.clear();auto* rows=todo_rows.findChild<QTreeWidget*>("linkedTodo");rows->expandAll();rows->setCurrentItem(nullptr);return;}
        if(project_view && (widget==project_view.get() || project_view->isAncestorOf(widget))) {
            auto* tabs=project_view->findChild<QTabBar*>("workspaceProjectTabs");
            if(name=="imageDiffStateFilter"){tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);project_view->project_page()->set_workspace_filter({},0);}
            if(name=="imageDiffShowGaps"){tabs->setCurrentIndex(DiffWorkspace::CoverageTab);project_view->findChild<QCheckBox*>("imageDiffShowGaps")->setChecked(false);}
            if(name=="imageDiffCandidates") {
                tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);project_view->project_page()->set_workspace_filter({},0);auto* symbols=project_view->findChild<QTableView*>("imageDiffSymbols");
                for(int n=0;n<symbols->model()->rowCount();++n)if(symbols->model()->index(n,0).data().toString()=="Entry")symbols->setCurrentIndex(symbols->model()->index(n,0));
                project_view->findChild<QTableWidget*>("imageDiffCandidates")->setCurrentCell(-1,-1);
            }return;
        }
        if(widget==&imports || imports.isAncestorOf(widget)) {
            auto* all=imports.findChild<QCheckBox*>("linkedDiffImportAllRecords");
            auto* query=imports.findChild<QLineEdit*>("linkedDiffImportFilter");query->clear();
            all->setChecked(name!="linkedDiffImportPairs" && name!="linkedDiffImportAllRecords");
            auto* records=imports.findChild<QTreeWidget*>("linkedDiffImports");
            auto* pairs=imports.findChild<QTreeWidget*>("linkedDiffImportPairs");
            if(name=="linkedDiffImports" || name=="linkedDiffImportPairs") {records->setCurrentItem(nullptr);pairs->setCurrentItem(nullptr);}
            else for(QTreeWidgetItemIterator it(records);*it;++it)if((*it)->data(0,Qt::UserRole).toString()=="target/normal/0/0"){records->setCurrentItem(*it);break;}
            return;
        }
        auto* root_tabs=resources.findChild<QTabWidget*>("linkedResourceTabs");
        auto* rows=resources.findChild<QTableWidget*>("linkedDiffResources");
        auto* input=dynamic_cast<gui::LinkedResourceInputsView*>(resources.findChild<QWidget*>("linkedResourceInputsView"));
        auto* matches=input->findChild<QTableWidget*>("linkedDiffResourceInputMatches");
        auto* records=input->findChild<QTreeWidget*>("linkedDiffResourceInputRecords");
        auto* tabs=input->findChild<QTabWidget*>("linkedResourceInputTabs");
        resources.findChild<QLineEdit*>("linkedDiffResourceFilter")->clear();input->findChild<QLineEdit*>("linkedDiffResourceInputsFilter")->clear();
        if(input==widget || input->isAncestorOf(widget)) {
            root_tabs->setCurrentWidget(input);
            matches->setCurrentCell(key_row(matches,"#302"),0);
            if(records->topLevelItemCount() && records->topLevelItem(0)->childCount())records->setCurrentItem(records->topLevelItem(0)->child(0));
            if(name=="linkedResourceInputTabs") {matches->setCurrentCell(key_row(matches,"#101"),0);tabs->setCurrentWidget(matches);}
            if(name=="linkedResourceInputNextDifference" || name=="linkedResourceInputPreviousDifference" || name=="linkedDiffResourceInputMatches"){tabs->setCurrentWidget(matches);matches->setCurrentCell(-1,-1);}
            if(name=="linkedDiffResourceInputRecords") {tabs->setCurrentWidget(records);records->setCurrentItem(nullptr);}
        } else {
            if(name=="linkedDiffResourcePreview")root_tabs->setCurrentIndex(0);
            if(name=="linkedResourceTabs" || name=="linkedDiffResourceFilter" || name=="linkedDiffResourceShow" || name=="linkedDiffResourceExport" || name=="linkedDiffResources")root_tabs->setCurrentIndex(0);
            rows->setCurrentCell(key_row(rows,"#302"),0);
            if(name=="linkedDiffResources")rows->setCurrentCell(-1,-1);
        }
    }
};
}
