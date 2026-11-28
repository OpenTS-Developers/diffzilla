#include "gui/fold_editor.hpp"
#include "diffzilla/edit.hpp"
#include "diff_emission_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include <QTemporaryDir>
#include <QPlainTextEdit>
#include <QTextDocument>
#include <QApplication>
#include <QComboBox>
#include <QTableWidget>
#include <QPushButton>
#include <QSignalSpy>
#include <QTest>
#include <chrono>
#include <iostream>
using namespace diffzilla;
using namespace diffzilla::gui;
void require(bool v,const char* message) {if(!v) throw std::runtime_error(message);}
template<class F> void until(F fn) {
    // Only a hang reaches this limit. A loaded machine can take many seconds.
    for(int i=0;i<12000 && !fn();++i) QTest::qWait(10);
    require(fn(),"GUI worker did not finish");
}
// The session's background check holds the project lock, and reading the saved project would be refused during it.
void wait_to_read(Session& session) {until([&]{return !session.busy()&&!session.external_check_pending();});}
void compiler_preview_and_adoption() {
    QTemporaryDir directory;require(directory.isValid(),"Cannot create compiler GUI fixture");
    const auto root=std::filesystem::path(directory.path().toStdWString());
    testing::DiffEmissionFixture fixture(root);auto project=load_project(fixture.root);
    testing::add_post_link_fixture(project);project.extra_tables.back().path="evidence/compiler.csv";
    const auto patched=root/"compiler-project";save_project_new(project,patched);
    const auto before=load_project_snapshot(patched).project().digest;
    const auto path=[](const std::filesystem::path& p){return QString::fromStdWString(p.wstring());};
    Session session;QSignalSpy errors(&session,&Session::errorOccurred);
    session.open(path(patched),path(fixture.physical.image_path));
    until([&]{return session.info().loaded&&!session.busy();});
    FoldEditor inspector(session);inspector.show();
    session.preview_fold("group");until([&]{return session.fold_view().verification.has_value()&&!session.busy();});
    const auto proof=*session.fold_view().verification;
    require(proof.valid&&!proof.compiler_patch_set_sha256.empty(),"GUI did not replay compiler-byte fold");
    auto* details=inspector.findChild<QPlainTextEdit*>("foldDetails");
    require(details&&details->toPlainText().contains("Byte basis: compiler preimages")&&
        details->toPlainText().contains(QString::fromStdString(proof.compiler_patch_set_sha256)),"GUI hid compiler proof provenance");
    QPushButton* adopt=nullptr;
    for(auto* button:inspector.findChildren<QPushButton*>())if(button->text()=="Save review")adopt=button;
    require(adopt&&adopt->isEnabled(),"Compiler proof could not be adopted");
    const auto generation=session.info().generation;adopt->click();
    until([&]{return !session.busy()&&session.info().generation>generation;});
    require(session.info().dirty&&errors.empty(),"GUI proof adoption failed");
    wait_to_read(session);
    require(load_project_snapshot(patched).project().digest==before,"Preview/adoption saved without explicit Save");
    session.undo();wait_to_read(session);
    require(!session.info().dirty&&load_project_snapshot(patched).project().digest==before,"GUI proof Undo changed saved files");
    require(load_pe(fixture.physical.image_path).read(Rva{0x1001},1)[0]==std::byte{1},"GUI changed raw image");
}
void compiler_diagnostics_keep_identity() {
    QTemporaryDir directory;require(directory.isValid(),"Cannot create diagnostic GUI fixture");
    const auto root=std::filesystem::path(directory.path().toStdWString());
    testing::DiffEmissionFixture fixture(root);auto project=load_project(fixture.root);
    testing::add_post_link_fixture(project);project.extra_tables.back().path="evidence/compiler.csv";
    for(unsigned i=0;i<4200;++i) {
        const auto id="diagnostic-"+std::to_string(i);
        project.symbols.push_back({id,id,{},"code",Rva{0x1001+(i%4)},SymbolBinding::External,SymbolKind::Data,1});
    }
    const auto patched=root/"diagnostic-project";save_project_new(project,patched);
    const auto before=load_project_snapshot(patched).project().digest;
    const auto path=[](const std::filesystem::path& p){return QString::fromStdWString(p.wstring());};
    Session session;session.open(path(patched),path(fixture.physical.image_path));
    until([&]{return session.info().loaded&&!session.busy();});
    FoldEditor inspector(session);inspector.show();session.preview_fold("group");
    until([&]{return session.fold_view().verification.has_value()&&!session.busy();});
    const auto& proof=*session.fold_view().verification;
    require(!proof.valid&&proof.diagnostics.size()>1000&&!proof.compiler_patch_set_sha256.empty(),"Missing bounded invalid preview");
    auto* details=inspector.findChild<QPlainTextEdit*>("foldDetails");require(details,"Missing preview details");
    const auto shown=details->toPlainText();
    require(details->document()->blockCount()<=256&&shown.contains("Byte basis: compiler preimages")&&
        shown.contains(QString::fromStdString(proof.compiler_patch_set_sha256)),"Large error list discarded proof identity");
    require(shown.contains("collected diagnostics")&&shown.contains("diagnostic collection limit"),"GUI hid incomplete diagnostic coverage");
    for(auto* button:inspector.findChildren<QPushButton*>())if(button->text()=="Save review")
        require(!button->isEnabled(),"Incomplete GUI proof remained actionable");
    wait_to_read(session);
    require(!session.info().dirty&&load_project_snapshot(patched).project().digest==before,"Diagnostic display changed saved mapping");
}
int main(int argc,char** argv) {
    QApplication application(argc,argv);
    try {
        compiler_preview_and_adoption();
        compiler_diagnostics_keep_identity();
        require(argc==3,"Expected project and executable fixture paths");
        auto project=load_project_snapshot(argv[1]);
        ProjectEditor seed(project);std::vector<diffzilla::Operation> additions;
        for(int i=0;i<270;++i) {
            ComparisonUnitPatch p;p.module_id="module-a";p.name="Page "+std::to_string(i);
            p.provenance="";p.translation_unit="page-"+std::to_string(i);p.object_path="page-"+std::to_string(i)+".obj";
            additions.emplace_back(ComparisonUnitOperation{"page-"+std::to_string(i),EditMode::Add,p});
        }
        (void)apply_operations(seed,additions,"Page fixture");
        (void)commit_project_changes(seed.base(),seed.prepare_save("Page fixture"));
        Session session;QSignalSpy errors(&session,&Session::errorOccurred);
        session.open(QString::fromLocal8Bit(argv[1]),QString::fromLocal8Bit(argv[2]));
        until([&]{return session.info().loaded && !session.busy();});
        const auto generation=session.info().generation;
        {
            FoldEditor inspector(session);inspector.show();
            auto* family=inspector.findChild<QComboBox*>("foldFamily");require(family,"Missing GUI fold family selector");
            family->setCurrentIndex(2);
            until([&]{return session.fold_view().family=="comparison-unit" && session.fold_view().page.entries.size()==128;});
            auto* table=inspector.findChild<QTableWidget*>("foldRecords");
            require(table && table->rowCount()==128,"Fold GUI rendered an unbounded page");
            require(session.fold_view().page.total==272 && session.fold_view().page.next_offset==128,"Fold GUI paging totals");
            inspector.reject();
        }
        require(session.info().generation==generation && !session.info().dirty,"Cancelled inspector changed draft");
        FoldMember verified_member;
        session.query_folds("fold-member",FoldQuery{"member-a"});
        until([&]{return session.fold_view().family=="fold-member" && session.fold_view().page.entries.size()==1;});
        verified_member=std::get<FoldMember>(session.fold_view().page.entries.front());
        const auto neutral=fold_form_operation("fold-member",fold_cells(FoldRecord{verified_member}),EditMode::Update);
        session.edit_folds({neutral},"Unchanged verified declaration");
        until([&]{return !session.busy();});
        require(session.info().generation==generation && !session.info().dirty,"Unchanged GUI form revoked verification");
        session.preview_fold("group");until([&]{return session.fold_view().verification.has_value();});
        const auto proof=*session.fold_view().verification;require(proof.valid,"GUI verification preview failed");
        session.edit_folds({fold_form_operation("fold-member",{"member-a","group","A","_GUI_A","","external","3","documented","reviewed","proof-a",""},EditMode::Update)},"GUI member edit");
        until([&]{return !session.busy();});
        require(session.info().dirty && session.info().generation>generation,"GUI fold edit not adopted");
        const auto edited_generation=session.info().generation;
        session.edit_folds({FoldVerifyOperation{"group",proof.dependency_digest}},"Stale GUI review");
        until([&]{return !session.busy();});
        require(session.info().generation==edited_generation && !errors.empty(),"GUI stale proof did not refuse atomically");
        session.undo();until([&]{return !session.busy();});
        require(!session.info().dirty,"GUI fold Undo did not restore saved state");
        session.redo();until([&]{return !session.busy();});
        require(session.info().dirty,"GUI fold Redo failed");
        std::cout<<"Paged fold GUI and atomic editing passed\n";return 0;
    }catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
