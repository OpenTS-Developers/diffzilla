#include "function_diff_view.hpp"
#include "diff_chrome.hpp"
#include "diff_rows.hpp"
#include "diff_project.hpp"
#include "diff_replicas.hpp"
#include "project_read_access.hpp"
#include "diffzilla/diff_thunks.hpp"
#include "diffzilla/diff_unified.hpp"
#include <QApplication>
#include <QClipboard>
#include <QCheckBox>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QHelpEvent>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QGridLayout>
#include <QVBoxLayout>
#include <QSplitter>
#include "symbol_names.hpp"
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QMenu>
#include <QPushButton>
#include <QToolButton>
#include <QSettings>
#include <QPointer>
#include <QSignalBlocker>
#include <QScopeGuard>
#include <QScrollBar>
#include <QTableView>
#include <QToolTip>
#include <algorithm>
namespace diffzilla::gui {
namespace {
QString text(std::string_view value) { return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size())); }
using diff_rows_detail::side_line;
using diff_rows_detail::line_text;
QString content_score(const diff::Result& physical)
{
    const auto value=diff::strict_score(physical,false);
    return value?text(diff::format_percent(*value))+"%":QString("n/a");
}
bool verified_original_image(const FunctionDiffFrame& frame)
{
    return frame.image && frame.original && frame.revision.structurally_validated() &&
        frame.revision.image().sha256 == frame.image->sha256();
}
std::span<const std::byte> original_call_bytes(const diff::SymbolInput& original, const diff::Line& line)
{
    if (line.kind != diff::Line::Kind::Code || line.length != 5 ||
        std::uint64_t{line.offset} + line.length > original.bytes.size() || original.bytes[line.offset] != std::byte{0xe8}) return {};
    return std::span<const std::byte>(original.bytes).subspan(line.offset, line.length);
}
std::optional<Rva> original_line_rva(const PeImage& image, const diff::SymbolInput& original, const diff::Line& line)
{
    const auto base = image.image_base();
    if (original.address < base || original.address - base >= image.image_size()) return {};
    const auto rva = original.address - base + line.offset;
    if (rva >= image.image_size()) return {};
    return Rva{static_cast<std::uint32_t>(rva)};
}
bool outside_original_symbol(const PeImage& image, const diff::SymbolInput& original, Rva rva)
{
    const auto va = std::uint64_t{image.image_base()} + rva.value;
    return va < original.address || va - original.address >= original.size;
}
QString original_va(const PeImage& image, Rva rva)
{
    return "0x" + QString::number(std::uint64_t{image.image_base()} + rva.value, 16);
}
template<class Update>
void batch_call_row_layout(QTableView& table, Update update)
{
    auto* header = table.verticalHeader();
    const bool enabled = header->updatesEnabled();
    const auto restore = qScopeGuard([=] {
        if (header->updatesEnabled() != enabled) header->setUpdatesEnabled(enabled);
    });
    // Even with signals blocked, resizeSection computes viewport positions
    // for redraw when header updates are enabled. Do that layout work once.
    if (enabled) header->setUpdatesEnabled(false);
    update();
    table.doItemsLayout();
}
}
struct FunctionDiffView::CallTableCache {
    std::string image_sha256;
    std::optional<diff::IncrementalLinkTableCandidate> candidate;
    detail::ProjectReadAccess::WeakRows name_rows;
    std::unordered_map<std::uint32_t, QString> names;

    void refresh_names(const ProjectRecords<ProjectSymbol>& symbols)
    {
        if (name_rows.matches(symbols)) return;
        name_rows = detail::ProjectReadAccess::weak_rows(symbols);
        names.clear();
        for (const auto destination : candidate->destinations()) names.try_emplace(destination.value);
        std::unordered_map<std::uint32_t, const ProjectSymbol*> exact;
        for (const auto& symbol : symbols) {
            if (symbol.kind != SymbolKind::Function || !symbol.rva || !names.contains(symbol.rva->value)) continue;
            auto [at, inserted] = exact.emplace(symbol.rva->value, &symbol);
            if (!inserted) at->second = nullptr;
        }
        for (const auto& [rva, symbol] : exact)
            if (symbol) names.at(rva) = printable_symbol_name(text(symbol->name)).left(256);
    }
};
QString mask_details(const diff::ProjectMaskBinding* binding,const diff::Row* row)
{
    if(!binding || binding->decisions.empty())return {};
    QStringList lines;std::size_t shown=0;
    if(!binding->base_member_identity.empty()&&binding->base_file_offset)
        lines.push_back("Masks on your object's file use library-container offsets. This symbol starts at 0x"+QString::number(*binding->base_file_offset,16)+".");
    if(row)lines.push_back(QString("Own mask bytes: original %1 / your object %2. Raw differences are still shown.").arg(row->target_masked_bytes).arg(row->base_masked_bytes));
    else lines.push_back("Masks change effective scores only. Raw scores and validation findings are still shown.");
    for(const auto& [label,resolution]:{std::pair{"Original",&binding->target},std::pair{"Your object",&binding->base}}) {
        for(const auto& applied:resolution->applied) {
            if(row) {
                const auto* line=side_line(*row,label==std::string_view("Original")?0:1);
                if(!line || applied.span.offset>=std::uint64_t(line->offset)+line->length || applied.span.offset+applied.span.size<=line->offset)continue;
            }
            if(shown++>=64)break;
            auto note=QString::fromLatin1(label)+" mask "+text(applied.decision.id).left(128)+" ("+text(diff_mask_kind_name(applied.decision.kind))+"): "+text(applied.decision.note).left(1024);
            if(const auto use=binding->usefulness.find(applied.decision.id);use!=binding->usefulness.end()) {
                if(use->second.state==diff::MaskDecisionState::NoLongerNeeded)note+=" [no longer needed in this comparison]";
                else if(use->second.state==diff::MaskDecisionState::MatchesHere)note+=" [matches here; complete decision not assessed]";
                else if(use->second.state==diff::MaskDecisionState::Unknown)note+=" [usefulness unknown]";
            }
            lines.push_back(std::move(note));
        }
        if(!row)for(const auto& finding:resolution->findings) {
            if(finding.state==diff::MaskResolutionState::Applied || finding.state==diff::MaskResolutionState::OtherSide
                || finding.state==diff::MaskResolutionState::OutsideScope || finding.state==diff::MaskResolutionState::OtherUnit)continue;
            if(shown++>=64)break;
            lines.push_back(QString::fromLatin1(label)+" mask "+text(finding.id).left(128)+": "+text(diff::mask_resolution_state_name(finding.state)));
        }
    }
    if(shown>64)lines.push_back("This view shows only some mask details. The CLI JSON report lists every decision and finding.");
    return lines.join('\n');
}
FunctionDiffView::FunctionDiffView(FunctionDiffHost host, QWidget* parent, FunctionDiffMode mode)
    : QWidget(parent), host_(std::move(host)), mode_(mode), view_runner_(std::make_unique<LatestTaskRunner>("diff-data-presentation"))
{
    layout_=new QVBoxLayout(this);layout_->setContentsMargins(ui::flush_margins);layout_->setSpacing(ui::no_spacing);
    if (mode_ == FunctionDiffMode::Object) {
        layout_->addWidget(make_header());
        source_ = new QComboBox(this); source_->setObjectName("diffTargetSource");
        source_->addItem("Applied mapping", static_cast<int>(FunctionDiffSource::Applied));
        source_->addItem("Saved mapping (read-only)", static_cast<int>(FunctionDiffSource::Saved));
        source_->addItem("Export package (read-only)", static_cast<int>(FunctionDiffSource::Package));
        source_->setSizeAdjustPolicy(QComboBox::AdjustToContents);
        source_->setToolTip("Compare against: choose the mapping the original side reads. Leave it on Applied mapping for everyday work: it includes edits not saved yet, and it is the only source that can change the mapping.");
        source_->setItemData(0, "The current mapping, with any edits you have not saved. Mapping menu edits apply to it.", Qt::ToolTipRole);
        source_->setItemData(1, "The last saved mapping, ignoring edits since. Use it to see what your edits changed.", Qt::ToolTipRole);
        source_->setItemData(2, "An export package from disk, chosen with File > Open export package…. It needs no open project or executable.", Qt::ToolTipRole);
        refresh_=new QPushButton("Refresh",this);refresh_->setObjectName("diffRefresh");
        refresh_->setToolTip("Reads your object and the mapping again (F5).");
        build_=new QPushButton("Build",this);build_->setObjectName("diffBuild");
        connect(source_,&QComboBox::currentIndexChanged,this,[this]{const auto callback=host_.source_changed;if(callback)callback();});
        connect(refresh_,&QPushButton::clicked,this,[this]{const auto callback=host_.reload;if(callback)callback();});
        connect(build_,&QPushButton::clicked,this,[this]{const auto callback=host_.build;if(callback)callback();});
    }
    table_ = new QTableView(this); table_->setObjectName(mode_ == FunctionDiffMode::Object ? "diffRows" :
                          mode_ == FunctionDiffMode::OriginalPair ? "originalPairRows" : "linkedDiffRows");
    model_ = new DiffModel(table_); table_->setModel(model_);
    delegate_ = new DiffDelegate(*model_, *table_, mode_ == FunctionDiffMode::LinkedExe); table_->setItemDelegate(delegate_);
    delegate_->token_clicked = [this](int row, int column, const diff::Token* token) { choose_field(row, column, token); };
    table_->setSelectionBehavior(QAbstractItemView::SelectRows); table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers); configure_diff_rows(*table_);
    // The header's columns are the table's only if the scrollbar always takes its width.
    table_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOn);
    set_empty_text(*table_, "Nothing to compare yet");
    if (mode_ != FunctionDiffMode::OriginalPair) {
        inspect_call_target_ = new QAction("Inspect original call target…", this);
        inspect_call_target_->setObjectName(table_->objectName() + "InspectCallTarget");
        connect(inspect_call_target_, &QAction::triggered, this, &FunctionDiffView::inspect_call_target);
    }
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    table_->viewport()->installEventFilter(this);
    table_->installEventFilter(this);
    connect(table_, &QWidget::customContextMenuRequested, this, [this](const QPoint& at) { show_context_menu(at); });
    connect(table_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] {
        if(restoring_view_)return;
        view_selection_offset_.reset();model_->selected_field.reset();original_operand_hit_ = {};
        const auto index=table_->currentIndex();
        if(index.row()>=0 && index.row()<model_->rowCount())
            if(const auto* line=side_line(model_->rows()[static_cast<std::size_t>(index.row())],index.column())) {
                view_selection_offset_=line->offset;view_selection_column_=index.column();
            }
        const auto callback = host_.row_changed; if (callback) callback();
    });
    if (mode_ == FunctionDiffMode::Object) {
        build_data_controls(this);
        build_header();
        layout_->addWidget(data_.panel);
    }
    if (mode_ != FunctionDiffMode::Object) table_->horizontalHeader()->show();
    auto* body = new QSplitter(Qt::Vertical, this);
    body->setObjectName("diffRowsSplit");
    body->setChildrenCollapsible(false);
    body->addWidget(table_);
    layout_->addWidget(body, 1);
}
HeaderBar* FunctionDiffView::make_header()
{
    auto* header = new HeaderBar(this); header->setObjectName("diffHeader");
    // No column spacing, so the right half starts where the table's right column does.
    auto* header_grid = new QGridLayout(header); header_grid->setContentsMargins(ui::compare_header_margins);
    header_grid->setHorizontalSpacing(ui::no_spacing); header_grid->setVerticalSpacing(ui::spacing_compact);
    header_grid->setRowMinimumHeight(0, ui::control_height); header_grid->setRowMinimumHeight(1, ui::control_height);
    header_grid->setColumnStretch(0, 1); header_grid->setColumnStretch(1, 1);
    header_widget_ = header; header_grid_ = header_grid;
    return header;
}
void FunctionDiffView::build_header()
{
    auto* header = header_widget_; auto* header_grid = header_grid_;
    auto* reload = refresh_; auto* build_button = build_;
    // One header above both columns, target on the left and rebuilt on the right.
    auto* target_row = new QHBoxLayout; target_row->setSpacing(ui::spacing_row); target_row->setContentsMargins(ui::header_text_margins);
    build_button->setToolTip("Runs the approved build command (F7). With none approved, opens the Build panel to review one.");
    auto* target_label = new QLabel("Compare against", header);
    ui::set_text_tone(*target_label, ui::TextTone::Secondary);
    target_label->setBuddy(source_);
    target_row->addWidget(target_label); target_row->addWidget(source_); target_row->addStretch();
    header_.target_name = new ElidedLabel(header); header_.target_name->setObjectName("diffTargetName"); header_.target_name->setTextFormat(Qt::PlainText); header_.target_name->setFont(ui::title_font(font()));
    header_.target_name->setContentsMargins(ui::header_text_margins);
    header_.base_name = new ElidedLabel(header); header_.base_name->setObjectName("diffBaseName"); header_.base_name->setTextFormat(Qt::PlainText); header_.base_name->setFont(ui::title_font(font()));
    header_.base_file = new ElidedLabel(header); header_.base_file->setObjectName("diffBaseFile"); header_.base_file->setTextFormat(Qt::PlainText);
    header_.score = new ScoreLabel("diffScore", header);
    header_.score_change_label = new QLabel(header); header_.score_change_label->setObjectName("diffScoreChange");
    header_.score_change_label->setTextFormat(Qt::PlainText); ui::set_text_tone(*header_.score_change_label, ui::TextTone::Muted); header_.score_change_label->hide();
    // Every reason the score may still change, in one mark beside it.
    header_.may_change = new MayChangeIndicator("diffMayChange", header);
    header_.bytes_match_chip = new StatusChip(state_label("bytes-match"), "diffChipBytesMatch", header, ChipLevel::Info);
    header_.bytes_match_chip->setToolTip(bytes_match_tip);
    header_.storage_chip = new StatusChip("section differs", "diffChipStorage", header);
    header_.storage_chip->setToolTip("The original and your object use different sections for this symbol. They may differ by kind (code, read-only, "
                              "writable, uninitialized) or by grouped section such as .CRT$XCU. Details shows both.");
    // Its tooltip says why; update_chrome sets it.
    header_.stale_chip = new StatusChip("stale", "diffChipStale", header);
    header_.build_failed_chip = new StatusChip("build failed", "diffChipBuildFailed", header, ChipLevel::Error);
    header_.build_failed_chip->setToolTip("The last build failed, so this comparison still uses the object from before it. The Build panel has the output (Build > Build panel…).");
    header_.object_unchanged_chip = new StatusChip("object unchanged", "diffChipObjectUnchanged", header, ChipLevel::Caution);
    header_.object_changed_chip = new StatusChip("object changed", "diffChipObjectChanged", header, ChipLevel::Caution);
    header_.object_changed_chip->setToolTip("Your object changed on disk. Nothing has been read: press F5 to compare it.");
    header_.object_unchanged_chip->setToolTip("The last build finished without changing this object. Either nothing needed compiling, or it wrote somewhere else: check your object under Options.");
    header_.original_only_chip = new StatusChip("not in your object", "diffChipOriginalOnly", header, ChipLevel::Info);
    header_.rebuilt_only_chip = new StatusChip("no pair", "diffChipRebuiltOnly", header, ChipLevel::Info);
    header_.replicated_chip = new StatusChip("replicated, no policy", "diffChipReplicated", header, ChipLevel::Caution);
    header_.rebuilt_only_chip->setToolTip("Nothing in the original is paired with this, so there is nothing to score. If the original has it under another name, choose Pair with….");
    // A long name elides, but never so far that it can't be read.
    for (auto* name : {header_.target_name, header_.base_name}) name->setMinimumWidth(name->fontMetrics().averageCharWidth() * ui::name_min_characters);
    auto* name_row = new QHBoxLayout; name_row->setSpacing(ui::spacing_row); name_row->setContentsMargins(ui::header_text_margins); name_row->addWidget(header_.base_name, 1);
    name_row->addWidget(header_.score); name_row->addWidget(header_.score_change_label);
    // What needs action, and every reason the score may change, on a row of their own under the names.
    // A row with nothing shown takes no room, and a pill that appears moves no button.
    auto* pill_row = new QHBoxLayout; pill_row->setSpacing(ui::spacing_row); pill_row->setContentsMargins(ui::header_text_margins);
    for (auto* chip : std::initializer_list<QWidget*>{header_.may_change, header_.bytes_match_chip, header_.original_only_chip, header_.rebuilt_only_chip, header_.build_failed_chip, header_.object_changed_chip,
                                                       header_.stale_chip, header_.object_unchanged_chip, header_.replicated_chip, header_.storage_chip})
        pill_row->addWidget(chip);
    pill_row->addStretch();
    auto* options_button = new QPushButton("Options…", header); options_button->setObjectName("diffOptionsButton");
    options_button->setToolTip("Your object, what to compare against, comparison criteria and project defaults (Ctrl+,).");
    connect(options_button, &QPushButton::clicked, this, [this] { const auto callback = host_.show_options; if (callback) callback(); });
    auto* base_row = new QHBoxLayout; base_row->setSpacing(ui::spacing_row); base_row->setContentsMargins(ui::header_text_margins);
    auto* base_label = new QLabel("Your object", header);
    base_label->setObjectName("diffBaseSideLabel");
    base_label->setForegroundRole(QPalette::PlaceholderText);
    base_label->setToolTip(QString(diff_row_legend));
    base_row->addWidget(base_label); base_row->addWidget(header_.base_file, 1);
    const auto steps = add_step_buttons(*base_row, header, [this](bool forward) { next_difference(forward); }, "diffPreviousDifference", "diffNextDifference");
    steps.previous->setToolTip("Goes to the previous row where the two sides differ (Ctrl+Up).");
    steps.next->setToolTip("Goes to the next row where the two sides differ (Ctrl+Down).");
    header_.difference_buttons = {steps.previous, steps.next};
    // The symbols still to work on, beside the symbol's name and score. Words, not arrows: here left and right are the two sides.
    QToolButton* symbol_steps[2] = {};
    for (const bool forward : {false, true}) {
        auto* step = new QToolButton(header); step->setToolButtonStyle(Qt::ToolButtonTextOnly);
        step->setText(forward ? "Next below 100%" : "Previous below 100%");
        step->setObjectName(forward ? "diffNextSymbol" : "diffPreviousSymbol");
        // The page that owns the View menu adds the key to the tooltip.
        step->setToolTip(forward ? "Goes to the next symbol in the list that scores below 100% or has no score."
                                 : "Goes to the previous symbol in the list that scores below 100% or has no score.");
        connect(step, &QToolButton::clicked, this, [this, forward] { const auto callback = host_.step_symbol; if (callback) callback(forward); });
        name_row->addWidget(step); symbol_steps[forward ? 1 : 0] = step;
    }
    for (auto* value : {reload, build_button, options_button}) base_row->addWidget(value);
    // Reading order: the symbol list, the header left to right and top to bottom, then the table.
    header_tab_order_={symbol_steps[0], symbol_steps[1], source_, steps.previous, steps.next, reload, build_button, options_button, table_};
    for (qsizetype n = 1; n < header_tab_order_.size(); ++n) setTabOrder(header_tab_order_[n - 1], header_tab_order_[n]);
    auto* original_name_row = new QHBoxLayout;
    original_name_row->setSpacing(ui::spacing_row);
    auto* original_label = new QLabel("Original", header);
    original_label->setForegroundRole(QPalette::PlaceholderText);
    original_name_row->addWidget(original_label);
    original_name_row->addWidget(header_.target_name, 1);
    header_grid->addLayout(original_name_row, 0, 0); header_grid->addLayout(name_row, 0, 1);
    header_grid->addLayout(target_row, 1, 0); header_grid->addLayout(base_row, 1, 1);
    header_grid->addLayout(pill_row, 2, 0, 1, 2);
    header_.name_fix=new QWidget(header);header_.name_fix->setObjectName("diffNameFix");
    // A suggestion belongs to the current instruction. reserve_name_fix() saves its line for a function that has one,
    // so moving between rows does not scroll that instruction away. Other functions get no empty line.
    auto* fix_layout=new QHBoxLayout(header_.name_fix);fix_layout->setContentsMargins(ui::cell_margins);fix_layout->setSpacing(ui::spacing_row);
    header_.name_fix_text=new ElidedLabel(header_.name_fix);header_.name_fix_text->setObjectName("diffNameFixText");header_.name_fix_text->setTextFormat(Qt::PlainText);
    header_.name_fix_apply=new QPushButton("Apply this name in the mapping…",header_.name_fix);header_.name_fix_apply->setObjectName("diffApplyNameFix");
    fix_layout->addWidget(header_.name_fix_text,1);fix_layout->addWidget(header_.name_fix_apply);
    connect(header_.name_fix_apply,&QPushButton::clicked,this,[this]{const auto callback = host_.apply_name; if (callback) callback();});
    header_grid->addWidget(header_.name_fix,3,0,1,2);header_.name_fix->hide();
    header_.name_warning=new QLabel(header);header_.name_warning->setObjectName("diffNamesWarning");header_.name_warning->setTextFormat(Qt::PlainText);header_.name_warning->setWordWrap(true);
    ui::set_text_tone(*header_.name_warning,ui::TextTone::Warning);header_grid->addWidget(header_.name_warning,4,0,1,2);header_.name_warning->hide();
}
FunctionDiffView::~FunctionDiffView() { shutdown(); }
void FunctionDiffView::cancel() { if (view_runner_) view_runner_->cancel(); }
void FunctionDiffView::shutdown() { host_ = {}; view_runner_.reset(); }
void FunctionDiffView::clear()
{
    cancel(); frame_ = {}; difference_rows_.clear(); branch_trail_.clear();
    restoring_view_ = true;
    if (call_row_heights_.tall_by_default || !call_row_heights_.exceptions.empty())
        batch_call_row_layout(*table_, [&] { set_call_row_heights({}); model_->install(nullptr); });
    else model_->install(nullptr);
    restoring_view_ = false;
    reset_selection();
    if (mode_ == FunctionDiffMode::Object) {
        name_apply_warning_.clear();
        set_name_warning({});
    }
}
const FunctionDiffView::DataControls& FunctionDiffView::build_data_controls(QWidget* label_parent)
{
    data_.panel = new QWidget(this); data_.panel->setObjectName("diffDataControls");
    auto* data_controls = new QHBoxLayout(data_.panel); data_controls->setContentsMargins(ui::bar_margins);
    data_.scope = new QComboBox(label_parent); data_.scope->setObjectName("diffDataScope");
    data_.scope->addItems({"Use record bounds", "Full allocation"});
    data_.scope->setToolTip("Uses a known record boundary when available. Full allocation compares all the available data bytes.");
    data_controls->addWidget(data_.scope);
    connect(data_.scope, &QComboBox::currentIndexChanged, this, [this] { const auto callback = host_.request_recompare; if (callback) callback(); });
    data_.mode=new QComboBox(label_parent);data_.mode->setObjectName("diffDataMode");
    data_.mode->addItems({"Hex","Words","Strings","Typed"});data_controls->addWidget(data_.mode);
    data_.mode->setToolTip("How the data rows are shown. A view change does not change comparison measures.");
    data_.word_size=new QComboBox(label_parent);data_.word_size->setObjectName("diffWordSize");
    data_.word_size->addItem("dd (4 bytes)",4);data_.word_size->addItem("dw (2 bytes)",2);data_.word_size->addItem("db (1 byte)",1);
    data_controls->addWidget(data_.word_size);
    data_.encoding=new QComboBox(label_parent);data_.encoding->setObjectName("diffStringEncoding");
    data_.encoding->addItems({"ASCII","Windows-1252","Shift JIS","UTF-16LE"});data_controls->addWidget(data_.encoding);
    data_.realign=new QCheckBox("Line up equal bytes",label_parent);data_.realign->setObjectName("diffDataRealign");
    data_.realign->setToolTip("Lines up data that was inserted or removed, so one added slot marks one row. Display only: scores still compare by position, so a realigned symbol can still score low. Hex and Words.");
    data_.realign->setChecked(QSettings().value("diff/realignData",true).toBool());data_controls->addWidget(data_.realign);
    connect(data_.realign,&QCheckBox::toggled,this,[this](bool on){QSettings().setValue("diff/realignData",on);render_data();});
    data_.status=new QLabel(label_parent);data_.status->setObjectName("diffDataViewStatus");data_.status->setTextFormat(Qt::PlainText);
    data_.status->setWordWrap(true);data_.status->setTextInteractionFlags(Qt::TextSelectableByMouse);
    data_.trailing = new StatusChip({}, "diffChipTrailing", data_.panel, ChipLevel::Caution); data_controls->addWidget(data_.trailing);
    data_.summary = new ElidedLabel(data_.panel); data_.summary->setObjectName("diffDataSummary"); data_.summary->setTextFormat(Qt::PlainText);
    data_.summary->setForegroundRole(QPalette::PlaceholderText);
    data_controls->addWidget(data_.summary,1);data_.panel->hide();
    // Until one is chosen, data with relocated fields opens as Words. The window's own updates block this signal.
    connect(data_.mode,&QComboBox::currentIndexChanged,this,[this]{data_mode_chosen_=true;});
    for(auto* choice:{data_.mode,data_.word_size,data_.encoding})
        connect(choice,&QComboBox::currentIndexChanged,this,&FunctionDiffView::render_data);
    return data_;
}
OriginalCallNotes FunctionDiffView::describe_original_calls(const diff::Result& result, std::vector<int>& expanded)
{
    OriginalCallNotes notes;
    if (mode_ == FunctionDiffMode::OriginalPair || result.data_statistics || !verified_original_image(frame_)) return notes;
    const auto& image = *frame_.image;
    if (!call_table_cache_ || call_table_cache_->image_sha256 != image.sha256()) {
        call_table_cache_ = std::make_unique<CallTableCache>();
        call_table_cache_->candidate = diff::detect_incremental_link_table(image);
        call_table_cache_->image_sha256 = image.sha256();
    }
    const auto& table = call_table_cache_->candidate;
    if (!table) return notes;
    for (std::size_t row = 0; row < result.rows.size(); ++row) {
        const auto& line = result.rows[row].target;
        if (!line) continue;
        const auto bytes = original_call_bytes(*frame_.original, *line);
        if (bytes.empty()) continue;
        const auto at = original_line_rva(image, *frame_.original, *line);
        if (!at) continue;
        const auto jump = table->inspect_call(image, *at, bytes);
        if (!jump || !outside_original_symbol(image, *frame_.original, jump->call_target)) continue;
        if (notes.by_offset.empty()) {
            call_table_cache_->refresh_names(frame_.revision.symbols());
            const auto range = table->slot_range();
            notes.evidence = QString("Candidate incremental-link table: [%1, %2), %3 slots, %4 distinct destinations.\n"
                "The original call targets the first address; that address jumps to the second. "
                "This does not confirm the other side's destination or change the comparison.")
                .arg(original_va(image, range.start), original_va(image, Rva{static_cast<std::uint32_t>(range.end)}))
                .arg(table->slot_count()).arg(table->distinct_destinations());
        }
        auto label = original_va(image, jump->call_target) + QStringLiteral(" → ") + original_va(image, jump->jump_destination);
        const auto& name = call_table_cache_->names.at(jump->jump_destination.value);
        if (!name.isEmpty()) label += "  " + name;
        notes.by_offset.try_emplace(line->offset, std::move(label));
        expanded.push_back(static_cast<int>(row));
    }
    return notes;
}
FunctionDiffView::CallRowHeights FunctionDiffView::CallRowHeights::from_annotated(int row_count,
                                                                               std::vector<int> annotated)
{
    if (annotated.size() <= static_cast<std::size_t>(row_count) / 2) return {false, std::move(annotated)};
    CallRowHeights out{true};
    out.exceptions.reserve(static_cast<std::size_t>(row_count) - annotated.size());
    std::ranges::set_difference(std::views::iota(0, row_count), annotated, std::back_inserter(out.exceptions));
    return out;
}
void FunctionDiffView::set_call_row_heights(CallRowHeights heights)
{
    auto* header = table_->verticalHeader();
    const QSignalBlocker batch(header);
    const auto previous = header->defaultSectionSize();
    for (auto row : call_row_heights_.exceptions) header->resizeSection(row, previous);
    // Only the minority height needs individual sections. Both columns share
    // these heights, and the view updates its geometry after the batch.
    const auto height = heights.tall_by_default ? ui::diff_call_row_height : ui::diff_row_height;
    if (previous != height) header->setDefaultSectionSize(height);
    const auto exception = heights.tall_by_default ? ui::diff_row_height : ui::diff_call_row_height;
    for (auto row : heights.exceptions) header->resizeSection(row, exception);
    call_row_heights_ = std::move(heights);
}
const diff::Line* FunctionDiffView::original_call_line() const
{
    if (!verified_original_image(frame_) || !host_.is_current || !host_.is_current()) return nullptr;
    const auto row = table_->currentIndex().row();
    if (row < 0 || row >= model_->rowCount()) return nullptr;
    const auto& line = model_->rows()[static_cast<std::size_t>(row)].target;
    return line && !original_call_bytes(*frame_.original, *line).empty() ? &*line : nullptr;
}
QAction* FunctionDiffView::call_target_action()
{
    return original_call_line() ? inspect_call_target_ : nullptr;
}
void FunctionDiffView::inspect_call_target()
{
    const auto* line = original_call_line();
    if (!line) return;
    const auto at = original_line_rva(*frame_.image, *frame_.original, *line);
    if (!at) return;
    auto jump = diff::inspect_original_call_jump(*frame_.image, *at, original_call_bytes(*frame_.original, *line));
    // An intra-function branch is not a separate call target to inspect here.
    if (jump && !outside_original_symbol(*frame_.image, *frame_.original, jump->call_target)) jump.reset();
    auto* dialog = new QMessageBox(this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setObjectName("originalCallTargetInspection");
    dialog->setWindowTitle("Original call target");
    dialog->setTextFormat(Qt::PlainText);
    dialog->setStandardButtons(QMessageBox::Close);
    if (!jump) {
        dialog->setText("No single direct jump was verified at this call's target in the original executable.");
        dialog->open();
        return;
    }
    const auto va = [&](Rva at) { return original_va(*frame_.image, at); };
    const auto* destination = static_cast<const ProjectSymbol*>(nullptr);
    // Name only an exact, unambiguous mapped entry. The rebuilt operand supplies no name here.
    for (const auto& symbol : frame_.revision.symbols()) {
        if (symbol.kind != SymbolKind::Function || symbol.rva != jump->jump_destination) continue;
        if (destination) { destination = nullptr; break; }
        destination = &symbol;
    }
    const auto name = destination ? printable_symbol_name(text(destination->name)).left(256) : QString{};
    dialog->setText(QString("The original call goes to %1. That address starts with a direct jump to %2.")
        .arg(va(jump->call_target), name.isEmpty() ? va(jump->jump_destination)
                                                 : name + " (" + va(jump->jump_destination) + ")"));
    dialog->setInformativeText(model_->original_call_note(line->offset) ? model_->original_call_evidence() +
        " The mapping is unchanged." : "These are separate addresses. This inspection does not change the comparison or the mapping.");
    if (host_.navigate_original) {
        auto* target = dialog->addButton("Show call target", QMessageBox::ActionRole);
        auto* body = dialog->addButton("Show jump destination", QMessageBox::ActionRole);
        target->setObjectName("showOriginalCallTarget");
        body->setObjectName("showOriginalJumpDestination");
        const std::weak_ptr<const diff::Result> result = frame_.result;
        const auto offset = line->offset;
        connect(dialog, &QMessageBox::buttonClicked, this, [this, result, offset, target, body, jump](auto* clicked) {
            const auto* current = original_call_line();
            if (!current || current->offset != offset || result.lock() != frame_.result) return;
            if (clicked == target) host_.navigate_original(jump->call_target);
            else if (clicked == body) host_.navigate_original(jump->jump_destination);
        });
    }
    dialog->open();
}
const diff::Reference* FunctionDiffView::current_field() const
{
    const auto index = table_->currentIndex().row();
    if (index < 0 || index >= model_->rowCount()) return nullptr;
    const auto& row = model_->rows()[static_cast<std::size_t>(index)];
    const auto fields = model_->row_fields(row);
    for (const auto& field : fields)
        if (model_->selected_field && DiffModel::target_offset(field, row) == model_->selected_field) return field.target ? field.target : field.base;
    return fields.size() == 1 ? (fields.front().target ? fields.front().target : fields.front().base) : nullptr;
}
void FunctionDiffView::choose_field(int row, int column, const diff::Token* token)
{
    if (row < 0 || row >= model_->rowCount()) return;
    const auto& shown = model_->rows()[static_cast<std::size_t>(row)];
    std::optional<std::uint32_t> field;
    if (token && token->field)
        field = column && shown.target && shown.base ? shown.target->offset + (*token->field - shown.base->offset) : *token->field;
    else if (token && token->kind == diff::TokenKind::Symbol)
        field = model_->code_field(shown, QString::fromUtf8(token->text.data(), static_cast<qsizetype>(token->text.size())));
    OperandHit operand;
    if (column == 0 && shown.target && token && (token->field || token->operand_field)) {
        operand.explicit_hit = true;
        operand.field = token->field;
        if (!operand.field && token->operand_field && *token->operand_field != diff::Token::no_field)
            operand.field = shown.target->offset + *token->operand_field;
    }
    if (field == model_->selected_field && operand == original_operand_hit_) return;
    model_->selected_field = field;
    original_operand_hit_ = operand;
    table_->viewport()->update();
    const auto callback = host_.row_changed; if (callback) callback();
}
void FunctionDiffView::copy_field(bool address)
{
    const auto* reference = current_field();
    if (!reference) return;
    if (address) {
        if (!reference->target_address) {
            if (host_.message) host_.message("The mapping has no address for this field's target.", 3000);
            return;
        }
        QApplication::clipboard()->setText("0x" + QString::number(*reference->target_address, 16));
    } else
        QApplication::clipboard()->setText(text(reference->target_name));
    if (host_.message) host_.message(address ? "Copied the field's target address." : "Copied the field's target name.", 3000);
}
void FunctionDiffView::copy_unified_diff()
{
    if (!frame_.result || !model_->rowCount()) return;
    const auto name = [](const std::shared_ptr<const diff::SymbolInput>& input, const char* fallback) {
        return input && !input->name.empty() ? input->name : std::string(fallback);
    };
    const auto target_label = "original/" + name(frame_.original, "target");
    const auto other_prefix = mode_ == FunctionDiffMode::OriginalPair ? "original/" :
                              mode_ == FunctionDiffMode::LinkedExe ? "linked/" : "rebuilt/";
    const auto base_label = other_prefix + name(frame_.yours, "rebuilt");
    diff::UnifiedDiffOptions options;
    options.target_label = target_label;
    options.base_label = base_label;
    const auto rows = model_->rows();
    options.row_count = model_->projection ? rows.size() : frame_.result->row_count;
    const auto text = diff::unified_diff(rows, options);
    QApplication::clipboard()->setText(QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())));
    // A message, not a state: the status line and its flag stay as they are.
    if (host_.message) host_.message(QString("Copied %1 rows as a unified diff.").arg(rows.size()), 3000);
}
void FunctionDiffView::next_difference(bool forward)
{
    if (!frame_.result || model_->rows().empty()) return;
    const auto count = static_cast<int>(model_->rows().size());
    const auto step = forward ? 1 : -1;
    auto row = table_->currentIndex().row();
    if (mode_ != FunctionDiffMode::Object && row < 0 && !forward) row = count;
    for (int n = 0; n < count; ++n) {
        row += step;
        if (mode_ == FunctionDiffMode::Object)
            row = (row + count) % count;
        else if (row < 0 || row >= count)
            return;
        const auto& candidate=model_->rows()[static_cast<std::size_t>(row)];
        if (candidate.masked_change.value_or(candidate.change) != diff::Change::Equal) {
            table_->setCurrentIndex(model_->index(row, 0)); table_->scrollTo(table_->currentIndex(), QAbstractItemView::PositionAtCenter); break;
        }
    }
}
QStringList FunctionDiffView::row_lines(int index) const
{
    const auto& row = model_->rows()[static_cast<std::size_t>(index)];
    QStringList lines;
    const auto left = mode_ == FunctionDiffMode::OriginalPair ? "First" : "Original";
    const auto right = mode_ == FunctionDiffMode::OriginalPair ? "Second" :
                       mode_ == FunctionDiffMode::LinkedExe ? "Linked exe" : "Your object";
    if (row.target) lines.push_back(QString::fromLatin1(left) + ": " + line_text(*row.target));
    if (row.base) lines.push_back(QString::fromLatin1(right) + ": " + line_text(*row.base));
    const auto filler = [&](const char* side, const diff::SymbolInput* input, const std::optional<diff::Line>& line) {
        if (!input || !line) return;
        const auto after = std::ranges::upper_bound(input->unreachable_filler, line->offset, {}, &diff::FillerRange::offset);
        if (after == input->unreachable_filler.begin()) return;
        const auto& range = *(after - 1);
        if (std::uint64_t(line->offset) < std::uint64_t(range.offset) + range.size)
            lines.push_back(QString::fromLatin1(side) + ": likely filler at +0x" + QString::number(range.offset,16)
                    + QString(" (%1 bytes), based on COFF analysis.").arg(range.size));
    };
    filler(left, frame_.original.get(), row.target);
    filler(right, frame_.yours.get(), row.base);
    if(frame_.replicas && row.target)for(const auto& hint:diff::replica_descriptions(
        *frame_.replicas,diff::MaskSpan{row.target->offset,row.target->length}))lines.push_back(text(hint));
    for (const auto& cause : row.causes) lines.push_back(text(cause));
    if (!row.encoding.empty()) lines.push_back("Same instruction, different encoding: " + text(row.encoding));
    const auto masks=mask_details(frame_.masks.get(),&row);if(!masks.isEmpty())lines.push_back(masks);
    if(diff::scored_result(*frame_.result).masked)for(const auto& cause:row.masked_causes)lines.push_back("Effective cause: "+text(cause));
    return lines;
}
namespace {
QString hex_text(std::uint64_t value) { return "0x" + QString::number(value, 16); }
// An immediate's text as a number: "0x40", "-0x18" or "+0x8". Plain words and decimals are not.
std::optional<std::int64_t> immediate(const std::string& token)
{
    QString value = QString::fromStdString(token).trimmed();
    bool negative = false;
    if (value.startsWith('+') || value.startsWith('-')) { negative = value.startsWith('-'); value.remove(0, 1); }
    if (!value.startsWith("0x", Qt::CaseInsensitive)) return {};
    bool ok = false;
    const auto magnitude = value.mid(2).toULongLong(&ok, 16);
    if (!ok || magnitude > std::uint64_t(INT64_MAX)) return {};
    return negative ? -std::int64_t(magnitude) : std::int64_t(magnitude);
}
}
QString FunctionDiffView::side_name(int column) const
{
    if (!column) return mode_ == FunctionDiffMode::OriginalPair ? "First" : "Original";
    return mode_ == FunctionDiffMode::OriginalPair ? "Second" : mode_ == FunctionDiffMode::LinkedExe ? "Linked exe" : "Your object";
}
std::optional<FunctionDiffView::RowPlace> FunctionDiffView::row_place(int index, int column) const
{
    if (index < 0 || index >= model_->rowCount()) return {};
    const auto& row = model_->rows()[static_cast<std::size_t>(index)];
    const auto& line = column ? row.base : row.target;
    const auto& input = column ? frame_.yours : frame_.original;
    if (!line || !input) return {};
    const auto value = hex_text(input->address + line->offset);
    if (column && mode_ == FunctionDiffMode::Object) {
        // A common or BSS symbol has no section in the object, so no offset to give.
        const auto section = text(input->section_name);
        if (section.isEmpty()) return {};
        return RowPlace{section + "+" + value, value, true};
    }
    return RowPlace{value, value, false};
}
QStringList FunctionDiffView::place_lines(int index) const
{
    QStringList lines;
    for (const int column : {0, 1})
        if (const auto place = row_place(index, column))
            lines.push_back(side_name(column) + (place->section ? " section offset " : " address ") + place->shown);
    return lines;
}
QStringList FunctionDiffView::decimal_lines(int index) const
{
    if (index < 0 || index >= model_->rowCount()) return {};
    const auto& row = model_->rows()[static_cast<std::size_t>(index)];
    QStringList sides[2];
    for (const int column : {0, 1}) {
        const auto* line = side_line(row, column);
        if (!line || line->kind != diff::Line::Kind::Code) continue;
        // The operation's width, from its first register or its memory operand's size: and al, -0x10 works on 8 bits.
        int bits = 32;
        for (const auto& token : line->tokens) {
            const auto word = QString::fromStdString(token.text).trimmed().toLower();
            if (token.kind == diff::TokenKind::Register) {
                static const QStringList bytes{"al", "ah", "bl", "bh", "cl", "ch", "dl", "dh"};
                static const QStringList words{"ax", "bx", "cx", "dx", "si", "di", "sp", "bp"};
                bits = bytes.contains(word) ? 8 : words.contains(word) ? 16 : 32;
                break;
            }
            if (word.startsWith("byte ptr")) { bits = 8; break; }
            if (word.startsWith("word ptr")) { bits = 16; break; }
            if (word.contains("ptr")) break;
        }
        int depth = 0;
        for (const auto& token : line->tokens) {
            if (token.kind == diff::TokenKind::Text) {
                depth += int(std::ranges::count(token.text, '[')) - int(std::ranges::count(token.text, ']'));
                continue;
            }
            if (token.kind != diff::TokenKind::Number) continue;
            const auto value = immediate(token.text);
            // 0x0 to 0x9 read the same in decimal.
            if (!value || (*value >= 0 && *value < 10) || (*value < 0 && *value > -10)) continue;
            auto shown = QString::fromStdString(token.text).trimmed() + " = " + QString::number(*value);
            // Immediates show signed. A mask such as and eax, -0x10 reads better as its bit pattern. A displacement
            // such as [ebp-0x18] is an offset, so it has none.
            const auto lowest = -(std::int64_t(1) << (bits - 1));
            if (!depth && *value < 0 && *value >= lowest)
                shown += " (" + hex_text(std::uint64_t(*value) & ((std::uint64_t(1) << bits) - 1)) + " unsigned)";
            if (!sides[column].contains(shown)) sides[column].push_back(shown);
        }
    }
    if (sides[0] == sides[1])
        return sides[0].isEmpty() ? QStringList{} : QStringList{"Decimal: " + sides[0].join(", ")};
    QStringList lines;
    for (const int column : {0, 1})
        if (!sides[column].isEmpty()) lines.push_back(side_name(column) + " decimal: " + sides[column].join(", "));
    return lines;
}
int FunctionDiffView::copy_side() const
{
    const auto index = table_->currentIndex();
    if (!index.isValid() || index.row() >= model_->rowCount()) return -1;
    const auto& row = model_->rows()[static_cast<std::size_t>(index.row())];
    const int column = index.column() ? 1 : 0;
    if (side_line(row, column)) return column;
    return side_line(row, 1 - column) ? 1 - column : -1;
}
bool FunctionDiffView::can_copy_row() const { return frame_.result && copy_side() >= 0; }
void FunctionDiffView::copy_bytes()
{
    const auto column = copy_side();
    if (!frame_.result || column < 0) return;
    const auto* line = side_line(model_->rows()[static_cast<std::size_t>(table_->currentIndex().row())], column);
    QStringList bytes;
    for (const auto byte : model_->line_bytes(*line, column)) bytes.push_back(diff_rows_detail::byte_text(byte));
    if (bytes.isEmpty()) {
        if (host_.message) host_.message("This row has no bytes to copy.", 3000);
        return;
    }
    QApplication::clipboard()->setText(bytes.join(' '));
    if (host_.message) host_.message(QString("Copied %1 %2 from the %3 side.").arg(bytes.size()).arg(bytes.size() == 1 ? "byte" : "bytes", side_name(column).toLower()), 3000);
}
void FunctionDiffView::copy_address()
{
    const auto column = copy_side();
    if (!frame_.result || column < 0) return;
    const auto place = row_place(table_->currentIndex().row(), column);
    if (!place) {
        if (host_.message) host_.message("This row has no address.", 3000);
        return;
    }
    QApplication::clipboard()->setText(place->copied);
    if (host_.message)
        host_.message(QString("Copied %1 %2: %3.").arg(side_name(column).toLower(), place->section ? "section offset" : "address", place->shown), 3000);
}
std::optional<std::uint32_t> FunctionDiffView::selected_source_line() const
{
    if (!frame_.result) return {};
    const auto rows = model_->rows();
    const auto index = table_->currentIndex().row();
    // The selected row's own instruction in your object, never a neighbour's across a gap.
    if (index >= 0 && index < static_cast<int>(rows.size())) {
        const auto& line = rows[static_cast<std::size_t>(index)].base;
        return line ? line->source_line : std::nullopt;
    }
    // With no row selected, the function's first line.
    for (const auto& row : rows)
        if (row.base && row.base->source_line) return row.base->source_line;
    return {};
}
bool FunctionDiffView::selected_original_only() const
{
    const auto index = table_->currentIndex().row();
    return frame_.result && index >= 0 && index < model_->rowCount() &&
           !model_->rows()[static_cast<std::size_t>(index)].base;
}
void FunctionDiffView::install(FunctionDiffFrame frame, bool show_padding)
{
    const bool same_view = frame.original && frame_.original && frame.image && frame_.image &&
        frame.image->sha256() == frame_.image->sha256() && frame.original->address == frame_.original->address &&
        diff::selection_id(*frame.original) == diff::selection_id(*frame_.original) && show_padding == show_padding_;
    const auto scroll = same_view ? std::optional{table_->verticalScrollBar()->value()} : std::nullopt;
    // After a refresh of the same function, the instruction at the top of the view stays there, found by its offset in the
    // function: on the original's side if the row has one, else on the other side.
    // The part of that row scrolled out of view above stays out of view.
    struct Anchor { int column; std::uint32_t offset; int hidden; };
    std::optional<Anchor> anchor;
    // Scrolled by item, the scroll bar's value is the top row; by pixel, the row at the top edge is.
    const bool per_pixel = table_->verticalScrollMode() == QAbstractItemView::ScrollPerPixel;
    if (same_view)
        if (const auto top = per_pixel ? table_->rowAt(0) : table_->verticalScrollBar()->value();
            top >= 0 && top < model_->rowCount()) {
            const auto& row = model_->rows()[static_cast<std::size_t>(top)];
            const auto hidden = per_pixel ? -table_->rowViewportPosition(top) : 0;
            if (const auto* line = side_line(row, 0)) anchor = Anchor{0, line->offset, hidden};
            else if (const auto* other = side_line(row, 1)) anchor = Anchor{1, other->offset, hidden};
        }
    const auto kept_hit = same_view ? original_operand_hit_ : OperandHit{};
    frame_ = std::move(frame); show_padding_ = show_padding;
    if(frame_.original&&frame_.yours)model_->set_inputs(*frame_.original,*frame_.yours);
    if(!frame_.result)return;
    const auto offset=view_selection_offset_;const auto column=view_selection_column_;
    original_operand_hit_ = kept_hit;
    restoring_view_=true;
    branch_trail_.clear();
    const auto result = !show_padding_ && frame_.result->policy ? frame_.result->policy : frame_.result;
    std::vector<int> expanded;
    auto notes = describe_original_calls(*result, expanded);
    const bool call_heights = !expanded.empty() || call_row_heights_.tall_by_default || !call_row_heights_.exceptions.empty();
    auto heights = CallRowHeights::from_annotated(static_cast<int>(result->rows.size()), std::move(expanded));
    const bool keep_scroll = call_heights && scroll && heights == call_row_heights_ &&
        diff_rows_detail::same_alignment(model_->rows(), result->rows);
    const auto install_model = [&] { model_->install(result, std::move(notes)); };
    if (call_heights)
        batch_call_row_layout(*table_, [&] {
            set_call_row_heights({});
            install_model();
            set_call_row_heights(std::move(heights));
        });
    else install_model();
    difference_rows_.clear();
    for(int row=0;row<model_->rowCount();++row) {
        const auto& candidate=model_->rows()[static_cast<std::size_t>(row)];
        if(candidate.masked_change.value_or(candidate.change)!=diff::Change::Equal)difference_rows_.push_back(row);
    }
    if(offset)for(int row=0;row<model_->rowCount();++row) {
        const auto* line=side_line(model_->rows()[static_cast<std::size_t>(row)],column);
        if(line && *offset>=line->offset && *offset<std::uint64_t(line->offset)+line->length) {
            table_->setCurrentIndex(model_->index(row,column));break;
        }
    }
    if (mode_ != FunctionDiffMode::Object && !offset && !same_view)
        select_row(0);
    else if(!offset && !same_view && !difference_rows_.empty())table_->setCurrentIndex(model_->index(difference_rows_.front(),0));
    // The new rows' scroll range is set only when the view lays them out, which it would do later; without it the
    // position set below would be cut to 0.
    if (same_view && !keep_scroll && table_->isVisible()) table_->doItemsLayout();
    std::optional<int> anchored;
    if (anchor)
        for (int row = 0; row < model_->rowCount(); ++row) {
            const auto* line = side_line(model_->rows()[static_cast<std::size_t>(row)], anchor->column);
            if (line && anchor->offset >= line->offset && anchor->offset < std::uint64_t(line->offset) + std::max<std::uint32_t>(line->length, 1)) {
                anchored = row;
                break;
            }
        }
    if (keep_scroll) table_->verticalScrollBar()->setValue(*scroll);
    else if (anchored) {
        table_->scrollTo(model_->index(*anchored, 0), QAbstractItemView::PositionAtTop);
        if (anchor->hidden > 0)
            table_->verticalScrollBar()->setValue(table_->verticalScrollBar()->value() + anchor->hidden);
    }
    else if (same_view && scroll) table_->verticalScrollBar()->setValue(*scroll);
    else if (call_heights && offset && table_->currentIndex().isValid())
        table_->scrollTo(table_->currentIndex(), QAbstractItemView::EnsureVisible);
    restoring_view_=false;view_selection_offset_=offset;view_selection_column_=column;
    if(!offset && table_->currentIndex().isValid()) {
        const auto* line=side_line(model_->rows()[static_cast<std::size_t>(table_->currentIndex().row())],0);
        if(line)view_selection_offset_=line->offset;
    }
    if (mode_ == FunctionDiffMode::OriginalPair) {
        const bool show_data = frame_.result->data_statistics && !frame_.result->data_statistics->bss_geometry;
        if (show_data && !data_.panel) {
            build_data_controls(this);
            data_.scope->hide();
            layout_->insertWidget(0, data_.panel);
            layout_->insertWidget(1, data_.status);
        }
        if (data_.panel) {
            data_.panel->setVisible(show_data);
            data_.status->setVisible(show_data);
        }
        if (show_data) render_data();
    }
}
void FunctionDiffView::select_row(int row)
{
    if (row >= 0 && row < model_->rowCount()) table_->setCurrentIndex(model_->index(row, 0));
}
void FunctionDiffView::select_first_row()
{
    // Choosing a row here must not move the view: a refresh has already put it where the user was.
    if (table_->currentIndex().isValid() || !model_->rowCount()) return;
    const auto scroll = table_->verticalScrollBar()->value();
    table_->setCurrentIndex(model_->index(0, 0));
    table_->verticalScrollBar()->setValue(scroll);
}
void FunctionDiffView::render_data()
{
    const auto serial=++view_request_;view_runner_->cancel();if (host_.presentation_changed) host_.presentation_changed({}, false);
    if (!host_.is_current || !host_.is_current() || host_.suspended() || !frame_.result || !frame_.original || !frame_.result->data_statistics || !frame_.yours
        || frame_.original->storage==diff::Storage::Bss || frame_.yours->storage==diff::Storage::Bss)return;
    diff::DataViewOptions options;
    options.mode=data_mode_chosen_?static_cast<diff::DataViewMode>(data_.mode->currentIndex()):diff::DataViewMode::Hex;
    options.prefer_fields=!data_mode_chosen_;options.realign=data_.realign->isChecked();options.row_limit=100000;
    options.encoding=static_cast<diff::StringEncoding>(data_.encoding->currentIndex());
    options.word_size=static_cast<std::uint8_t>(data_.word_size->currentData().toUInt());
    options.show_padding=show_padding_;
    const auto result=frame_.result;const auto target=frame_.original;const auto base=frame_.yours;
    const auto request=host_.request ? host_.request() : 0;
    auto rendered=std::make_shared<std::shared_ptr<const diff::DataView>>();QPointer<FunctionDiffView> self(this);
    data_.status->setText("Drawing data rows…");
    view_runner_->submit([target,base,result,options,rendered](std::stop_token stop){
        NativeTaskControl control;control.stop_token=stop;
        *rendered=std::make_shared<const diff::DataView>(diff::render_data_view(*target,*base,*result,options,&control));
    },[self,serial,request,target,base,result,rendered](std::exception_ptr error,auto){
        if(!self || self->host_.suspended() || serial!=self->view_request_
            || (self->host_.request && request!=self->host_.request())
            || result!=self->frame_.result || target!=self->frame_.original || base!=self->frame_.yours || !self->host_.is_current())return;
        if(error){try{std::rethrow_exception(error);}catch(const std::exception& e){self->data_.status->setText("Presentation unavailable: "+text(e.what())
            +QString(" · showing %1/%2 rows").arg(self->model_->rows().size())
                .arg(self->model_->projection ? self->model_->projection->row_count : self->model_->result->row_count));self->host_.show_details();}return;}
        const auto index=self->table_->currentIndex();const auto column=index.isValid()?index.column():0;
        auto offset=self->view_selection_column_==column ? self->view_selection_offset_ : std::optional<std::uint32_t>{};
        if(!offset && index.row()>=0 && index.row()<self->model_->rowCount())
            if(const auto* line=side_line(self->model_->rows()[static_cast<std::size_t>(index.row())],column))offset=line->offset;
        {const QSignalBlocker quiet(self->data_.mode);self->data_.mode->setCurrentIndex(static_cast<int>((*rendered)->mode));}
        self->original_operand_hit_ = {};
        self->restoring_view_=true;self->model_->project(*rendered);
        if(offset){
            for(int row=0;row<self->model_->rowCount();++row){
                const auto* line=side_line(self->model_->rows()[static_cast<std::size_t>(row)],column);
                if(line && *offset>=line->offset && *offset<std::uint64_t(line->offset)+line->length){self->table_->setCurrentIndex(self->model_->index(row,column));break;}
            }
        }
        self->restoring_view_=false;
        if(!self->table_->currentIndex().isValid())self->view_selection_offset_.reset();
        QStringList messages{QString("Showing %1/%2 data rows.").arg((*rendered)->rows.size()).arg((*rendered)->row_count)};
        QStringList notes;for(const auto& annotation:(*rendered)->annotations)notes.push_back(text(annotation));
        messages+=notes;
        messages.push_back("View changes do not change comparison measures.");
        self->data_.status->setText(messages.join(' '));
        self->host_.presentation_changed(notes.join(' '), self->table_->currentIndex().isValid());
    });
}
void FunctionDiffView::follow_branch()
{
    const auto at = table_->currentIndex();
    const auto* line = at.isValid() ? side_line(model_->rows()[static_cast<std::size_t>(at.row())], at.column()) : nullptr;
    if (!line || !line->branch_row || *line->branch_row >= static_cast<unsigned>(model_->rowCount())) return;
    branch_trail_.push_back(at.row());
    table_->setCurrentIndex(model_->index(static_cast<int>(*line->branch_row), at.column()));
    table_->scrollTo(table_->currentIndex(), QAbstractItemView::PositionAtCenter);
}
void FunctionDiffView::branch_back()
{
    if (branch_trail_.empty()) return;
    table_->setCurrentIndex(model_->index(branch_trail_.back(), std::max(table_->currentIndex().column(), 0)));
    table_->scrollTo(table_->currentIndex(), QAbstractItemView::PositionAtCenter);
    branch_trail_.pop_back();
}
bool FunctionDiffView::eventFilter(QObject* watched, QEvent* event)
{
    if ((watched == table_ || watched == table_->viewport()) && event->type() == QEvent::ContextMenu &&
        static_cast<QContextMenuEvent*>(event)->reason() == QContextMenuEvent::Keyboard) {
        show_context_menu({}, true);
        return true;
    }
    if (watched == table_->viewport() && event->type() == QEvent::ToolTip && frame_.result) {
        const auto* help = static_cast<QHelpEvent*>(event);
        const auto index = table_->indexAt(help->pos());
        const auto row = index.row();
        if (row >= 0 && row < model_->rowCount()) {
            // A row of relocated fields says what each one is, the one under the pointer first.
            const auto& shown = model_->rows()[static_cast<std::size_t>(row)];
            std::optional<std::uint32_t> first;
            if (const auto* token = delegate_->token_at(index, help->pos()); token && token->field)
                first = index.column() && shown.target && shown.base ? shown.target->offset + (*token->field - shown.base->offset) : *token->field;
            auto lines = model_->field_lines(shown, first);
            if (lines.isEmpty()) lines = row_lines(row);
            else {
                for (const auto& cause : shown.causes) lines.push_back(text(cause));
                if (!shown.encoding.empty()) lines.push_back("Same instruction, different encoding: " + text(shown.encoding));
            }
            if (!index.column() && shown.target)
                if (const auto* note = model_->original_call_note(shown.target->offset))
                    lines << *note << model_->original_call_evidence();
            lines += decimal_lines(row);
            lines += place_lines(row);
            QToolTip::showText(help->globalPos(), "<span style='white-space:pre-wrap'>" + lines.join('\n').left(4096).toHtmlEscaped() + "</span>", table_->viewport());
        }
        return true;
    }
    return QWidget::eventFilter(watched, event);
}
} // namespace diffzilla::gui

namespace diffzilla::gui {
void FunctionDiffView::compose(QWidget* banner,QWidget* package,QWidget* types)
{
    layout_->insertWidget(1,banner);layout_->insertWidget(2,package);layout_->insertWidget(3,types);
}
void FunctionDiffView::present(const FunctionDiffFrame& frame,const FunctionDiffPresentation& state)
{
    const bool active=state.active;
    std::pair<QString, QString> names{frame.original ? text(frame.original->name) : QString{}, frame.yours ? text(frame.yours->name) : QString{}};
    if (!state.raw_names) names = readable_symbol_names(names.first, names.second);
    const auto original_name = printable_symbol_name(names.first), your_name = printable_symbol_name(names.second);
    const auto signature = [](const std::string& raw) {
        const auto name = text(raw);
        const auto full = full_symbol_signature(name);
        return full == name ? name : name + "\n" + full;
    };
    const bool original_only = state.original_only, rebuilt_only = state.rebuilt_only;
    header_.target_name->setText(rebuilt_only ? QString("No pair") : frame.original ? original_name : QString("No symbol selected"));
    ui::set_text_tone(*header_.target_name, frame.original && !rebuilt_only ? ui::TextTone::Default : ui::TextTone::Muted);
    header_.target_name->setToolTip(frame.original && !rebuilt_only ? signature(frame.original->name) : QString{});
    header_.base_name->setText(original_only ? QString("Not in this object") : frame.yours ? your_name : QString{});
    ui::set_text_tone(*header_.base_name, original_only ? ui::TextTone::Muted : ui::TextTone::Default);
    header_.base_name->setToolTip(frame.yours && !original_only ? signature(frame.yours->name) : QString{});
    const auto file = state.file;
    header_.base_file->setText(file);
    header_.base_file->setToolTip(state.path);
    if (original_only && frame.original)
        header_.original_only_chip->setToolTip(QString("%1 does not define %2. The mapping gives %2 to module %3. It may be in another object.")
                                            .arg(file, original_name, state.module));
    // With one side there is nothing to score, and a 0% would read as a bad match.
    const auto* scored = frame.result && !state.original_only && !state.rebuilt_only ? &diff::scored_result(*frame.result) : nullptr;
    const bool previous_build = state.build_failed && !state.build_active;
    header_.score->set_score(scored ? diff::strict_score(*frame.result, false) : std::nullopt, scored ? content_score(*frame.result) : QString{}, active && !previous_build, scored && !scored->complete);
    header_.original_only_chip->setVisible(original_only); header_.rebuilt_only_chip->setVisible(rebuilt_only);
    header_.score->setToolTip(state.status);
    // It stays until another symbol is compared, so the effect of a build is still there when you look.
    header_.score_change_label->setText(state.score_change);
    header_.score_change_label->setToolTip(state.score_change.startsWith(u'(') ? QString("The score before %1 was last written.").arg(file)
                                                                   : QString("%1 was written again. The score is unchanged.").arg(file));
    header_.score_change_label->setVisible(scored && !state.score_change.isEmpty());
    // The reasons stay while the rows they describe are on screen: a warning that vanishes reads as resolved.
    std::vector<MayChangeReason> reasons;
    if (scored && !frame.extent_settled_by_layout && !scored->extent_confirmed && !scored->bytes_match_size_unknown) reasons.push_back({MayChange::SizeUnconfirmed, extent_unconfirmed_tip});
    if (scored && !scored->complete) reasons.push_back({MayChange::ComparisonUnfinished, incomplete_tip(*scored)});
    // Both explain a score without changing it: the rows that cost it are still on screen.
    const auto filler = active && scored && !scored->data_statistics ? trailing_filler_rows(model_->rows()) : 0;
    if (filler && filler * 100 < scored->maximum_penalty) {
        // Each row costs the most a row can: 100 of the penalty and 100 of its maximum.
        const std::uint64_t spared = filler * 100, penalty = scored->penalty - std::min(scored->penalty, spared);
        const auto without = 100.0 * (1.0 - static_cast<double>(penalty) / static_cast<double>(scored->maximum_penalty - spared));
        reasons.push_back({MayChange::TrailingPadding, QString(trailing_filler_tip).arg(filler).arg(text(diff::format_percent(without)))});
    }
    if (active && scored && !scored->data_statistics && only_numbered_differences(model_->rows()))
        reasons.insert(reasons.begin(), {MayChange::NumberedNames, numbered_names_tip});
    header_.may_change->set_reasons(reasons);
    header_.bytes_match_chip->setToolTip(bytes_match_tip_with(frame.size_missing, frame.image ? frame.image->image_base() : 0));
    header_.bytes_match_chip->setVisible(scored && !frame.extent_settled_by_layout && scored->bytes_match_size_unknown);
    header_.build_failed_chip->setVisible(state.build_failed && !state.build_active);
    header_.object_unchanged_chip->setVisible(active && state.object_unchanged && !state.build_active);
    header_.storage_chip->setVisible(scored && !scored->placement_matches);
    // Scores still on screen after what they describe changed.
    header_.stale_chip->setVisible(state.stale && !rebuilt_only);
    header_.stale_chip->setToolTip("<p>" + state.status.toHtmlEscaped() + "</p>");
    header_.object_changed_chip->setVisible(state.object_changed && !state.build_active && !state.loading);
    for(auto* button:header_.difference_buttons)button->setEnabled(model_->rowCount()>0);
    data_.panel->setVisible(frame.result && frame.result->data_statistics);
    const bool stale = active && frame.original && !frame.original->stale_replica_reason.empty();
    header_.replicated_chip->setVisible((active && state.has_replica && !state.replica_recorded) || stale);
    header_.replicated_chip->setText(stale ? QStringLiteral("replicated, policy out of date") : QStringLiteral("replicated, no policy"));
    if (stale) {
        header_.replicated_chip->setToolTip(text(frame.original->stale_replica_reason) +
            ". Mapping > Review replicated group… reviews it again.");
    } else if (state.has_replica) header_.replicated_chip->setToolTip(QString("This is one of the %1 copies of %2, and no policy is recorded for that group, so each copy compares as built separately. Mapping > Review replicated group… reviews it.").arg(state.replica_copies).arg(state.replica_name));
}
void FunctionDiffView::set_name_fix(int row,const QString& description,bool enabled)
{
    header_.name_fix->setVisible(row>=0);
    if(row<0)return;
    header_.name_fix_text->setText(QString("At +0x%1: %2").arg(row, 0, 16).arg(description));
    header_.name_fix_apply->setEnabled(enabled);
    header_.name_fix_apply->setToolTip(enabled?QString("Reviews only the name on this row. Mapping > Apply names in the mapping reviews all names."):QString("No name change is available for this difference."));
}
void FunctionDiffView::reserve_name_fix(bool reserve)
{
    auto policy = header_.name_fix->sizePolicy();
    if (policy.retainSizeWhenHidden() == reserve) return;
    policy.setRetainSizeWhenHidden(reserve);
    header_.name_fix->setSizePolicy(policy);
    if (auto* parent = header_.name_fix->parentWidget(); parent && parent->layout()) parent->layout()->invalidate();
}
bool FunctionDiffView::name_fix_reserved() const { return header_.name_fix->sizePolicy().retainSizeWhenHidden(); }
void FunctionDiffView::set_name_warning(const QString& warning)
{
    name_warning_ = warning;
    const auto message = name_apply_warning_.isEmpty() ? warning
        : warning.isEmpty() ? name_apply_warning_ : name_apply_warning_ + '\n' + warning;
    header_.name_warning->setText(message); header_.name_warning->setVisible(!message.isEmpty());
}
void FunctionDiffView::set_name_apply_warning(const QString& warning)
{
    name_apply_warning_ = warning;
    set_name_warning(name_warning_);
}
} // namespace diffzilla::gui

namespace diffzilla::gui {
void FunctionDiffView::present_data(const FunctionDiffFrame& frame,const QString& statistics,const QString& scope,const QString& scope_tip,const QString& note)
{
    if (!frame.result || !frame.result->data_statistics) { data_.summary->clear(); data_.trailing->hide(); return; }
    const auto& scored = diff::scored_result(*frame.result);
    const auto& stats = scored.data_statistics ? *scored.data_statistics : *frame.result->data_statistics;
    QStringList parts;
    const auto skipped = [](const auto& ranges) {
        std::uint64_t bytes = 0;
        for (const auto& range : ranges)
            bytes += range.size;
        return bytes;
    };
    if (scored.masked || scored.scored_data) {
        const auto equal = scored.masked ? scored.masked->equal_bytes : scored.scored_data->equal_bytes;
        const auto compared = scored.masked ? scored.masked->compared_bytes : scored.scored_data->compared_bytes;
        parts.push_back(QString("%1 of %2 scored bytes equal")
            .arg(equal).arg(compared));
        const auto original_padding = skipped(scored.padding_target_excluded);
        const auto object_padding = skipped(scored.padding_base_excluded);
        if (original_padding)
            parts.push_back(QString("The original's last %1 bytes are padding and are left out of the score.").arg(original_padding));
        if (object_padding)
            parts.push_back(QString("Your object's last %1 bytes are padding and are left out of the score.").arg(object_padding));
    } else {
        parts.push_back(stats.target_bytes == stats.base_bytes ? QString("%1 bytes").arg(stats.target_bytes)
            : QString("Original %1 bytes · your object %2 bytes").arg(stats.target_bytes).arg(stats.base_bytes));
        if (stats.bss_geometry) parts.push_back(QString("reserved %1/%2 bytes").arg(stats.equal_reserved_bytes).arg(stats.reserved_bytes));
        else {
            parts.push_back(QString("%1 of %2 equal").arg(stats.equal_value_bytes).arg(stats.value_bytes));
            if (stats.fields) parts.push_back(QString("relocations %1/%2").arg(stats.equal_fields).arg(stats.fields));
        }
        if (stats.target_only_bytes) parts.push_back(QString("original only %1 bytes").arg(stats.target_only_bytes));
        if (stats.base_only_bytes) parts.push_back(QString("your object only %1 bytes").arg(stats.base_only_bytes));
    }
    // Fields that differ only because the mapping lacks them: say so, not just that they differ.
    const auto observed = frame.original ? observed_reference_count(*frame.original) : 0;
    if (observed) parts.push_back(observed_reference_summary(observed));
    if (model_->projection && model_->projection->rows.size() < model_->projection->row_count)
        parts.push_back(QString("showing %1 of %2 rows").arg(model_->projection->rows.size()).arg(model_->projection->row_count));
    if (!note.isEmpty() && !scored.scored_data) parts.push_back(note);
    data_.summary->setText(parts.join(" · "));
    QStringList tips{statistics, scope, data_.status->text()};
    if (observed)
        tips.push_back("The original's bytes point at mapped symbols where the mapping has no reference, so those fields "
                       "never compare equal. Mapping > Add the missing references… adds the ones that point where your "
                       "relocations point.");
    data_.summary->setToolTip(tips.join('\n'));
    // Trailing bytes are not classified as padding or as another definition, so they stay visible.
    const auto target_trailing = frame.records ? frame.records->inputs.target().trailing_size() : 0;
    const auto base_trailing = frame.records ? frame.records->inputs.base().trailing_size() : 0;
    data_.trailing->setText(QString("trailing %1/%2 bytes unclassified").arg(target_trailing).arg(base_trailing));
    data_.trailing->setToolTip(scope_tip);
    data_.trailing->setVisible(target_trailing || base_trailing);
}
}

namespace diffzilla::gui {
void FunctionDiffView::set_focus_anchors(QWidget& tabs,QWidget& filter,QWidget& symbols)
{
    QList<QWidget*> order{&tabs,&filter,&symbols};order.append(header_tab_order_);
    for(qsizetype n=1;n<order.size();++n)setTabOrder(order[n-1],order[n]);
}
void FunctionDiffView::clear_highlight() { delegate_->clear_highlight(); }
QModelIndex FunctionDiffView::selection() const { return table_->currentIndex(); }
int FunctionDiffView::row_count() const { return model_->rowCount(); }
std::span<const diff::Row> FunctionDiffView::projected_rows() const { return model_->rows(); }
std::optional<std::uint32_t> FunctionDiffView::selected_field() const { return model_->selected_field; }
std::shared_ptr<const diff::Result> FunctionDiffView::rendered_result() const { return model_->result; }
QStringList FunctionDiffView::field_lines(int row) const { return model_->field_lines(model_->rows()[static_cast<std::size_t>(row)],model_->selected_field); }
void FunctionDiffView::set_side_titles(const QString& original, const QString& other)
{
    model_->target_title = original;
    model_->base_title = other;
    emit model_->headerDataChanged(Qt::Horizontal, 0, 1);
}
QLabel* FunctionDiffView::make_row_position(QWidget& parent, const char* name)
{
    return new RowPositionLabel(*model_, *table_, name, &parent);
}
void FunctionDiffView::project_rows(std::shared_ptr<const diff::DataView> projection)
{
    model_->project(std::move(projection));
}
void FunctionDiffView::copy_row() const
{
    const auto row = table_->currentIndex().row();
    if (row >= 0 && row < model_->rowCount())
        QApplication::clipboard()->setText(model_->instruction_text(model_->index(row, 0)) + '\t' +
                                          model_->instruction_text(model_->index(row, 1)));
}
void FunctionDiffView::set_original_title(const QString& title) { model_->target_title=title;emit model_->headerDataChanged(Qt::Horizontal,0,0); }
bool FunctionDiffView::rows_have_focus() const { return table_->hasFocus(); }
void FunctionDiffView::focus_rows() { table_->setFocus(); }
void FunctionDiffView::show_context_menu(QPoint point, bool keyboard)
{
    if (!host_.row_menu && mode_ == FunctionDiffMode::Object) return;
    const auto index = keyboard ? table_->currentIndex() : table_->indexAt(point);
    if (!index.isValid()) {
        const auto current = table_->currentIndex();
        choose_field(current.row(), current.column(), nullptr);
        return;
    }
    table_->setCurrentIndex(index);
    if (keyboard) {
        table_->scrollTo(index);
        point = table_->visualRect(index).center();
    }
    choose_field(index.row(), index.column(), keyboard ? nullptr : delegate_->token_at(index, point));
    if (const auto callback = host_.row_menu) {
        callback(point);
        return;
    }
    QMenu menu(this);
    const QString prefix = table_->objectName();
    menu.addAction("Copy row", this, [this] { copy_row(); })->setObjectName(prefix + "CopyRow");
    menu.addAction("Copy as unified diff", this, &FunctionDiffView::copy_unified_diff)->setObjectName(prefix + "CopyUnified");
    auto* ids = menu.addAction("Copy ID", this, [this] {
        QStringList values;
        for (const auto& input : {frame_.original, frame_.yours})
            if (input)
                if (const auto id = diff::selection_id(*input); !id.empty()) values.push_back(text(id));
        QApplication::clipboard()->setText(values.join('\n'));
    });
    ids->setObjectName(prefix + "CopyId");
    ids->setEnabled((frame_.original && !diff::selection_id(*frame_.original).empty()) ||
                    (frame_.yours && !diff::selection_id(*frame_.yours).empty()));
    menu.addAction("Copy bytes", this, &FunctionDiffView::copy_bytes)->setObjectName(prefix + "CopyBytes");
    menu.addAction("Copy address", this, &FunctionDiffView::copy_address)->setObjectName(prefix + "CopyAddress");
    if (const auto* field = current_field()) {
        menu.addAction("Copy field's target name", this, [this] { copy_field(false); })->setObjectName(prefix + "CopyFieldName");
        auto* address = menu.addAction("Copy field's target address", this, [this] { copy_field(true); });
        address->setObjectName(prefix + "CopyFieldAddress");
        address->setEnabled(field->target_address.has_value());
    }
    if (auto* inspect = call_target_action()) menu.addAction(inspect);
    if (!frame_.result || !frame_.result->data_statistics) {
        menu.addSeparator();
        menu.addAction("Follow branch", this, &FunctionDiffView::follow_branch)->setObjectName(prefix + "FollowBranch");
        auto* back = menu.addAction("Back from branch", this, &FunctionDiffView::branch_back);
        back->setObjectName(prefix + "BranchBack");
        back->setEnabled(!branch_trail_.empty());
    }
    menu.addSeparator();
    auto* bytes = add_bytes_action(menu);
    bytes->setObjectName(prefix + "ShowBytes");
    if (mode_ == FunctionDiffMode::LinkedExe) bytes->setShortcut({});
    menu.exec(global_point(point));
}
QPoint FunctionDiffView::global_point(const QPoint& point) const { return table_->viewport()->mapToGlobal(point); }
void FunctionDiffView::set_empty_message(const QString& message) { set_empty_text(*table_,message); }
QAction* FunctionDiffView::add_bytes_action(QMenu& menu) { return add_show_bytes_action(menu,*model_,*table_); }
}

namespace diffzilla::gui {
int FunctionDiffView::source() const { return source_->currentData().toInt(); }
void FunctionDiffView::set_source(int source, bool notify) {
    if (notify) source_->setCurrentIndex(source_->findData(source));
    else { const QSignalBlocker blocked(source_); source_->setCurrentIndex(source_->findData(source)); }
}
void FunctionDiffView::set_io_enabled(bool refresh,bool build) { refresh_->setEnabled(refresh);build_->setEnabled(build); }
QAction* FunctionDiffView::refresh_action(QObject* owner) { return mirror_button(*refresh_,owner); }
}

namespace diffzilla::gui {
bool FunctionDiffView::automatic_scope() const { return data_.scope->currentIndex()==0; }
QLabel* FunctionDiffView::data_details() const { return data_.status; }
void FunctionDiffView::update_data_controls(const FunctionDiffFrame &frame, bool active, bool suspended)
{
    const bool has_statistics = frame.result && frame.result->data_statistics;
    const bool data_available = active && has_statistics && frame.original && frame.yours &&
                                frame.original->storage != diff::Storage::Bss &&
                                frame.yours->storage != diff::Storage::Bss;
    data_.scope->setEnabled(
        !suspended && has_statistics && frame.original && frame.yours &&
        ((frame.records && frame.records->inputs.record_view_available()) ||
         (frame.original->storage != diff::Storage::Bss && frame.yours->storage != diff::Storage::Bss)));
    data_.scope->setToolTip(
        data_.scope->isEnabled()
            ? QString("Automatic uses a supported record boundary when available. Full allocation shows all "
                      "bytes read from the allocation without inferring padding. This view choice is not saved.")
            : QString("Compare data with a supported extent before changing its scope."));
    data_.mode->setEnabled(data_available);
    data_.mode->setToolTip(
        data_.mode->isEnabled()
            ? QString("How the data rows are shown. A view change does not change comparison measures.")
            : QString("Choose data with initialized bytes to change its view."));
    data_.word_size->setEnabled(data_available && data_.mode->currentIndex() == 1);
    data_.encoding->setEnabled(data_available && data_.mode->currentIndex() == 2);
    // Reserved bytes have nothing to decode, and each sub-choice belongs to one mode.
    data_.mode->setVisible(
        !(frame.original && frame.yours &&
          (frame.original->storage == diff::Storage::Bss || frame.yours->storage == diff::Storage::Bss)));
    data_.word_size->setVisible(data_.mode->currentIndex() == 1 && data_.mode->isVisibleTo(data_.panel));
    data_.encoding->setVisible(data_.mode->currentIndex() == 2 && data_.mode->isVisibleTo(data_.panel));
    data_.realign->setEnabled(data_available);
    data_.realign->setToolTip(
        data_.realign->isEnabled()
            ? QString("Lines up data that was inserted or removed, so one added slot marks one row. Display only: "
                      "scores still compare by position, so a realigned symbol can still score low. Hex and Words.")
            : QString("Choose data with initialized bytes before realigning its rows."));
    data_.realign->setVisible(data_.mode->currentIndex() <= 1 && data_.mode->isVisibleTo(data_.panel));
    if (!data_available)
        data_.status->setText(!active          ? "Data views require a current comparison."
                              : has_statistics ? "BSS: reserved geometry; no initialized bytes to decode."
                                               : "Function and mixed storage: instruction rows.");
}
} // namespace diffzilla::gui
