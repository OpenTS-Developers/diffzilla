#include "project_data_problem.hpp"
#include "fold_editor.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QTimer>
#include <algorithm>
namespace diffzilla::gui {
namespace {
std::string plural(std::string family) { return family + "s"; }
template<class T> void append(Project& p, const T& r) {
    if constexpr(std::is_same_v<T,FoldGroup>) p.fold_groups.push_back(r);
    else if constexpr(std::is_same_v<T,FoldMember>) p.fold_members.push_back(r);
    else if constexpr(std::is_same_v<T,ComparisonUnit>) p.comparison_units.push_back(r);
    else if constexpr(std::is_same_v<T,FoldEmission>) p.fold_emissions.push_back(r);
    else p.fold_choices.push_back(r);
}
StableId record_id(const FoldRecord& r) { return std::visit([](const auto& x){return x.id;},r); }
}
std::vector<std::string> fold_cells(const FoldRecord& r) {
    Project p; std::visit([&](const auto& x){append(p,x);},r);
    return detail::fold_rows(p).begin()->second.front();
}
diffzilla::Operation fold_form_operation(std::string family, std::vector<std::string> cells, EditMode mode) {
    Project p;
    if (cells.size() != detail::fold_headers().at(plural(family)).size()) throw ValidationError(internal_error("Wrong fold form field count"));
    if (family == "fold-group") cells.back().clear(); // A proof is only written by guarded verification.
    if (family == "fold-member" && cells[8] == "verified" && mode == EditMode::Add)
        throw ValidationError("New declarations require guarded correspondence verification");
    detail::read_fold_row(p, plural(family), cells);
    if(family=="fold-group") {
        const auto& r=p.fold_groups.front();
        FoldGroupPatch patch; patch.body_symbol_id=r.body_symbol_id;patch.contribution_id=r.contribution_id;
        patch.start=r.start;patch.size=r.size;patch.evidence_id=r.evidence_id;patch.provenance=r.provenance;
        return FoldGroupOperation{r.id,mode,mode==EditMode::Remove?FoldGroupPatch{}:patch};
    }
    if(family=="fold-member") {
        const auto& r=p.fold_members.front();
        FoldMemberPatch patch;patch.group_id=r.group_id;patch.declaration_key=r.declaration_key;patch.name=r.name;
        patch.scope=r.scope;patch.binding=r.binding;patch.size=r.size;patch.name_evidence=r.name_evidence;
        if (r.declaration != DeclarationStatus::Verified) patch.declaration=r.declaration;
        patch.evidence_id=r.evidence_id;patch.provenance=r.provenance;
        return FoldMemberOperation{r.id,mode,mode==EditMode::Remove?FoldMemberPatch{}:patch};
    }
    if(family=="comparison-unit") {
        const auto& r=p.comparison_units.front();
        ComparisonUnitPatch patch;patch.module_id=r.module_id;patch.name=r.name;patch.object_path=r.object_path;
        patch.translation_unit=r.translation_unit;patch.source_view=r.source_view;patch.provenance=r.provenance;
        return ComparisonUnitOperation{r.id,mode,mode==EditMode::Remove?ComparisonUnitPatch{}:patch};
    }
    if(family=="fold-emission") {
        const auto& r=p.fold_emissions.front();FoldEmissionPatch patch;
        patch.member_id=r.member_id;patch.unit_id=r.unit_id;patch.source_view=r.source_view;
        patch.enabled=r.enabled;patch.required=r.required;patch.provenance=r.provenance;
        return FoldEmissionOperation{r.id,mode,mode==EditMode::Remove?FoldEmissionPatch{}:patch};
    }
    const auto& r=p.fold_choices.front();FoldReferenceChoicePatch patch;
    patch.reference_id=r.reference_id;patch.unit_id=r.unit_id;patch.context=r.context;patch.source_id=r.source_id;
    patch.target_member_id=r.target_member_id;patch.evidence_id=r.evidence_id;patch.provenance=r.provenance;
    return FoldReferenceChoiceOperation{r.id,mode,mode==EditMode::Remove?FoldReferenceChoicePatch{}:patch};
}
FoldEditor::FoldEditor(Session& session, QWidget* parent, const StableId& reference)
    :QDialog(parent),session_(session) {
    setObjectName("foldEditor");setWindowTitle("Reviewed folded functions");resize(1120,760);
    auto* layout=new QVBoxLayout(this);
    auto* note=new QLabel("Review functions that the original's linker folded into one body. Preview checks the original's bytes before you save the review.",this);
    note->setWordWrap(true);layout->addWidget(note);
    family_=new QComboBox(this);family_->setObjectName("foldFamily");
    family_->addItem("Groups","fold-group");family_->addItem("Functions in groups","fold-member");
    family_->addItem("Objects","comparison-unit");family_->addItem("Copies from the compiler","fold-emission");
    family_->addItem("Folded function relocations","fold-choice");layout->addWidget(family_);
    search_=new QLineEdit(this);search_->setObjectName("foldSearch");search_->setPlaceholderText("Filter");
    layout->addWidget(search_);
    auto* advanced = new QWidget(this);
    auto* filters=new QFormLayout(advanced);
    group_=new QLineEdit(advanced);filters->addRow("Group ID",group_);
    unit_=new QLineEdit(advanced);filters->addRow("Object ID",unit_);
    reference_=new QLineEdit(advanced);reference_->setText(text(reference));filters->addRow("Relocation ID",reference_);
    layout->addWidget(make_disclosure("Technical details", "foldFilterDetails", *advanced, this), 0, Qt::AlignLeft);
    layout->addWidget(advanced);
    table_=new QTableWidget(this);table_->setObjectName("foldRecords");
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);configure_result_table(*table_);
    set_empty_text(*table_, "No folded functions reviewed yet. Press Add to review one.");
    layout->addWidget(table_,1);
    auto* paging=new QHBoxLayout;previous_=new QPushButton("Previous page",this);next_=new QPushButton("Next page",this);
    status_=new QLabel(this);paging->addWidget(previous_);paging->addWidget(next_);paging->addWidget(status_,1);layout->addLayout(paging);
    details_=new QPlainTextEdit(this);details_->setObjectName("foldDetails");details_->setReadOnly(true);details_->setMaximumBlockCount(256);layout->addWidget(details_);
    auto* commands=new QHBoxLayout;add_=new QPushButton("Add…",this);edit_=new QPushButton("Edit…",this);
    remove_=new QPushButton("Remove",this);verify_=new QPushButton("Preview…",this);adopt_=new QPushButton("Save review",this);
    for(auto* b:{add_,edit_,remove_,verify_,adopt_}) commands->addWidget(b);
    layout->addLayout(commands);auto* close=new QDialogButtonBox(QDialogButtonBox::Close,this);layout->addWidget(close);
    connect(close,&QDialogButtonBox::rejected,this,&QDialog::reject);
    auto* debounce=new QTimer(this);debounce->setSingleShot(true);debounce->setInterval(200);
    for(auto* field:{search_,group_,unit_,reference_}) connect(field,&QLineEdit::textChanged,debounce,[debounce]{debounce->start();});
    connect(debounce,&QTimer::timeout,this,[this]{query();});
    connect(family_,&QComboBox::currentIndexChanged,this,[this]{query();});
    connect(previous_,&QPushButton::clicked,this,[this]{query(session_.fold_view().page.offset-128);});
    connect(next_,&QPushButton::clicked,this,[this]{query(session_.fold_view().page.offset+128);});
    connect(add_,&QPushButton::clicked,this,[this]{edit(true);});connect(edit_,&QPushButton::clicked,this,[this]{edit(false);});
    connect(remove_,&QPushButton::clicked,this,[this]{remove();});connect(verify_,&QPushButton::clicked,this,[this]{verify();});
    connect(adopt_,&QPushButton::clicked,this,[this]{
        if(review_ && review_->valid) session_.edit_folds({FoldVerifyOperation{review_->group_id,review_->dependency_digest}},"Verify fold correspondence");
    });
    connect(&session_,&Session::foldChanged,this,[this]{refresh();});
    connect(&session_,&Session::infoChanged,this,[this]{review_.reset();query();});
    const auto update_selection = [this] {
        const int row = table_->currentRow();
        const bool selected = row >= 0 && std::size_t(row) < records_.size();
        for (auto* button : {edit_, remove_, verify_})
            button->setEnabled(selected && !session_.busy());
        details_->setVisible(selected);
    };
    connect(&session_,&Session::busyChanged,this,[this,update_selection](bool busy){
        add_->setEnabled(!busy);
        update_selection();
        adopt_->setEnabled(!busy && review_ && review_->valid);
        if(!busy) query(session_.fold_view().page.offset);
    });
    connect(table_,&QTableWidget::currentCellChanged,this,[this,update_selection](int row,int,int,int){
        update_selection();
        if(row<0 || std::size_t(row)>=records_.size()) return;
        review_.reset(); adopt_->setEnabled(false);
        QStringList fields;const auto header=detail::fold_headers().at(plural(utf8(family_->currentData().toString())));
        const auto cells=fold_cells(records_[row]);
        for(std::size_t i=0;i<cells.size();++i) fields.push_back(text(header[i])+": "+text(cells[i]));
        details_->setPlainText(fields.join('\n')+"\n"+session_.fold_view().details);
    });
    if(!reference.empty()) family_->setCurrentIndex(4);
    update_selection();
    adopt_->setEnabled(false);query();
}
void FoldEditor::query(std::size_t offset) {
    if(session_.busy()) return;
    review_.reset(); adopt_->setEnabled(false);
    FoldQuery q;q.text=utf8(search_->text());q.group=utf8(group_->text());q.unit=utf8(unit_->text());q.reference=utf8(reference_->text());
    session_.query_folds(utf8(family_->currentData().toString()),q,offset);
}
void FoldEditor::refresh() {
    const auto& view=session_.fold_view();
    if(view.verification) {
        review_=view.verification;QStringList lines;
        lines << "Group: "+text(review_->group_id);
        lines << "Dependency digest: "+(review_->dependency_digest.empty() ? QStringLiteral("unavailable (incomplete preview)") : text(review_->dependency_digest));
        lines << (review_->compiler_patch_set_sha256.empty() ? "Byte basis: original image" : "Byte basis: compiler preimages");
        if(!review_->compiler_patch_set_sha256.empty()) lines << "Patch set: "+text(review_->compiler_patch_set_sha256);
        const auto shown=std::min<std::size_t>(240,review_->diagnostics.size());
        bool collection_limited=false;
        for(const auto& d:review_->diagnostics) if(d.code=="fold-diagnostic-limit") collection_limited=true;
        for(std::size_t i=0;i<shown;++i) {
            const auto& d=review_->diagnostics[i];
            auto line=text(d.code)+": "+text(d.message);
            line.replace('\r',"\\r").replace('\n',"\\n").replace(QChar(0x2028),"\\u2028").replace(QChar(0x2029),"\\u2029");
            lines << line;
        }
        if(review_->diagnostics.size()>shown)
            lines << "Showing first "+QString::number(qulonglong(shown))+" of "+QString::number(qulonglong(review_->diagnostics.size()))+" collected diagnostics.";
        if(collection_limited) lines << "Preview incomplete: diagnostic collection limit reached.";
        if(review_->valid) lines << (review_->compiler_patch_set_sha256.empty()
            ? "Original image checks passed. Apply only after reviewing declaration correspondence."
            : "Compiler-preimage checks passed. Apply only after reviewing declaration correspondence.");
        details_->setPlainText(lines.join('\n'));adopt_->setEnabled(!session_.busy() && review_->valid);
        return;
    }
    if(!view.problem.isEmpty()) {details_->setPlainText(view.problem);return;}
    if(view.family!=utf8(family_->currentData().toString())) return;
    records_=view.page.entries;
    const auto& header=detail::fold_headers().at(plural(view.family));
    const auto column_title = [](const std::string& field) {
        if (field == "reference") return QString("Relocation");
        if (field == "unit") return QString("Object");
        if (field == "target_member") return QString("Points to");
        if (field == "member" || field == "symbol") return QString("Function");
        if (field == "evidence") return QString("Reason");
        if (field == "provenance") return QString("Source");
        if (field == "id") return QString("Record ID");
        auto title = text(field).replace(u'_', u' ');
        if (!title.isEmpty()) title[0] = title.at(0).toUpper();
        return title;
    };
    table_->setColumnCount(int(header.size()));
    QStringList titles;
    for (const auto& field : header)
        titles << column_title(field);
    table_->setHorizontalHeaderLabels(titles);table_->setRowCount(int(records_.size()));
    const auto id = std::ranges::find(header, "id");
    if (id != header.end()) {
        auto* headings = table_->horizontalHeader();
        headings->moveSection(headings->visualIndex(static_cast<int>(id - header.begin())), headings->count() - 1);
    }
    for(std::size_t row=0;row<records_.size();++row) {
        const auto cells=fold_cells(records_[row]);for(std::size_t col=0;col<cells.size();++col)
            table_->setItem(int(row),int(col),new QTableWidgetItem(text(cells[col])));
    }
    table_->resizeColumnsToContents();
    previous_->setEnabled(view.page.offset>=128);next_->setEnabled(view.page.next_offset.has_value());
    status_->setText(records_.empty() ? QString{} :
        QString("Page %1 · %2 of %3 records").arg(view.page.offset/128+1).arg(records_.size()).arg(view.page.total));
    if(records_.size()==1) details_->setPlainText(view.details);
}
void FoldEditor::edit(bool add) {
    const int row=table_->currentRow();if(!add && (row<0 || std::size_t(row)>=records_.size())) return;
    const auto family=utf8(family_->currentData().toString());const auto& header=detail::fold_headers().at(plural(family));
    std::vector<std::string> cells=add?std::vector<std::string>(header.size()):fold_cells(records_[row]);
    if(add) for(std::size_t i=0;i<header.size();++i) {
        if(header[i]=="size" || header[i]=="start") cells[i]="0";
        else if(header[i]=="binding") cells[i]="external";
        else if(header[i]=="name_evidence") cells[i]="unknown";
        else if(header[i]=="declaration") cells[i]="provisional";
        else if(header[i]=="enabled" || header[i]=="required") cells[i]="true";
        else if(header[i]=="context") cells[i]="canonical";
        else if(header[i]=="reference") cells[i]=utf8(reference_->text());
        else if(header[i]=="group") cells[i]=utf8(group_->text());
        else if(header[i]=="unit") cells[i]=utf8(unit_->text());
    }
    QDialog dialog(this);dialog.setWindowTitle(add?"Add reviewed record":"Edit reviewed record");QFormLayout form(&dialog);
    std::vector<QWidget*> fields;
    const std::map<std::string,QStringList> enums{{"binding",{"external","local"}},
        {"name_evidence",{"unknown","documented","inferred","compiler_generated"}},{"declaration",{"provisional","reviewed"}},
        {"enabled",{"true","false"}},{"required",{"true","false"}},{"context",{"canonical","member","emission"}}};
    for(std::size_t i=0;i<header.size();++i) {
        QWidget* field;
        if(enums.contains(header[i])) {
            auto* combo=new QComboBox(&dialog);combo->addItems(enums.at(header[i]));
            if(header[i]=="declaration" && cells[i]=="verified") combo->addItem("verified");
            combo->setCurrentText(text(cells[i]));field=combo;
        } else {
            auto* line=new QLineEdit(text(cells[i]),&dialog);field=line;
            if(header[i]=="verification_digest" || (header[i]=="id" && !add)) line->setReadOnly(true);
            if(header[i]=="id" && add) line->setPlaceholderText("Optional. diffzilla assigns an ID if blank");
        }
        fields.push_back(field);form.addRow(text(header[i]),field);
    }
    QLabel error(&dialog);error.setWordWrap(true);form.addRow(&error);
    QDialogButtonBox buttons(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,&dialog);form.addRow(&buttons);
    connect(&buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    connect(&buttons,&QDialogButtonBox::accepted,&dialog,[&]{
        try {
            for(std::size_t i=0;i<fields.size();++i) cells[i]=qobject_cast<QLineEdit*>(fields[i])?utf8(qobject_cast<QLineEdit*>(fields[i])->text()):utf8(qobject_cast<QComboBox*>(fields[i])->currentText());
            auto op=fold_form_operation(family,cells,add?EditMode::Add:EditMode::Update);
            session_.edit_folds({op},add?"Add fold record":"Edit fold record");dialog.accept();
        } catch(const std::exception& e) {error.setText(text(e.what()));}
    });
    dialog.exec();
}
void FoldEditor::remove() {
    const int row=table_->currentRow();if(row<0 || std::size_t(row)>=records_.size()) return;
    const auto id=record_id(records_[row]);
    if(QMessageBox::question(this,"Remove fold record","Remove "+text(id)+"? Dependent records must be removed or repaired first.")!=QMessageBox::Yes) return;
    session_.edit_folds({fold_form_operation(utf8(family_->currentData().toString()),fold_cells(records_[row]),EditMode::Remove)},"Remove fold record");
}
void FoldEditor::verify() {
    const int row=table_->currentRow();if(row<0 || std::size_t(row)>=records_.size()) return;
    StableId group=utf8(group_->text());
    std::visit([&](const auto& r){using T=std::decay_t<decltype(r)>;
        if constexpr(std::is_same_v<T,FoldGroup>) group=r.id;
        else if constexpr(std::is_same_v<T,FoldMember>) group=r.group_id;
    },records_[row]);
    if(group.empty()) {details_->setPlainText("Select a physical group or logical declaration, or enter its group ID.");return;}
    session_.preview_fold(group);
}
}
