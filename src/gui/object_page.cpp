#include "object_page.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "object_tree_model.hpp"
#include "project_scores.hpp"
#include "row_action_delegate.hpp"
#include <QAction>
#include <QDateTime>
#include <QHeaderView>
#include <QJsonArray>
#include <QPushButton>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QStandardItemModel>
#include <QTreeView>
#include <QVBoxLayout>
#include <filesystem>
namespace diffzilla::gui
{
namespace
{
QString ordinal(qint64 value, qint64 total)
{
    if (value == total && total > 1)
        return "last";
    switch (value)
    {
    case 1:
        return "first";
    case 2:
        return "second";
    case 3:
        return "third";
    default:
        return QString::number(value) + (value % 100 >= 11 && value % 100 <= 13 ? "th"
                                         : value % 10 == 1                      ? "st"
                                         : value % 10 == 2                      ? "nd"
                                         : value % 10 == 3                      ? "rd"
                                                                                : "th");
    }
}
QStringList row_notes(const QJsonObject &row, std::uint32_t image_base)
{
    QStringList notes;
    if (row.contains("writing_problem"))
        notes << "Last comparison, out of date" << row["writing_problem"].toString();
    const auto state = row["state"].toString();
    if (row["out_of_order"].toBool())
    {
        notes << "out of order";
        const auto position = row["order_positions"].toObject();
        notes << QString("%1 in your object, %2 in the original")
                     .arg(ordinal(position["object"].toInteger(), position["total"].toInteger()),
                          ordinal(position["original"].toInteger(), position["total"].toInteger()));
    }
    if (row["comdat"].toBool())
    {
        notes << "COMDAT";
        QStringList carriers;
        for (const auto &value : row["comdat_elsewhere"].toArray())
            carriers << value.toString();
        if (!carriers.isEmpty())
            notes << "also in " + carriers.join(", ") +
                         (row["comdat_original_copy"].toBool() ? QString("; the original has one copy") : QString{});
        if (row["comdat_elsewhere_more"].toInteger())
            notes << QString("%1 more objects have this copy").arg(row["comdat_elsewhere_more"].toInteger());
    }
    if (row["may_change"].toBool())
    {
        QStringList reasons;
        for (const auto &value : row["diagnostics"].toArray())
            reasons << value.toString();
        notes << "May change" + (reasons.isEmpty() ? QString{} : QString(": ") + reasons.join("; "));
    }
    for (const auto &value : row["linked_elsewhere"].toArray())
    {
        const auto address = value.isObject() ? value.toObject()["rva"].toInteger() : value.toInteger();
        const auto name = value.toObject()["name"].toString();
        notes << QString("Relocations to this symbol point to %1, where %2 starts")
                     .arg(address + image_base, 8, 16, QChar('0'))
                     .arg(name.isEmpty() ? QString("unnamed code") : name);
    }
    if (const auto finding = row["layout_finding"].toObject(); !finding.isEmpty())
    {
        const auto name = finding["next_name"].toString("the next symbol");
        if (finding["kind"] == "overlap")
            notes << QString("overlaps %1 by %2 bytes").arg(name).arg(finding["bytes"].toInteger());
        else
            notes << QString("%1 bytes before %2 in the mapping").arg(finding["bytes"].toInteger()).arg(name);
    }
    if (state == "unpaired" && !row["own"].toBool())
    {
        notes << "no pair";
        for (const auto &value : row["diagnostics"].toArray())
            if (const auto reason = value.toString(); !reason.startsWith("No pair."))
                notes << reason;
        const auto candidates = row["locate"].toArray();
        if (!candidates.isEmpty())
        {
            const auto best = candidates.first().toObject();
            notes << QString("best: %1 at %2, %3% similar")
                         .arg(best["name"].toString().isEmpty() ? QString("unnamed code") : best["name"].toString())
                         .arg(best["rva"].toInteger() + image_base, 8, 16, QChar('0'))
                         .arg(best["similarity"].toDouble(), 0, 'f', 0);
        }
        else if (!row["referenced_in_objects"].toBool())
            notes << "nothing in your objects refers to it";
    }
    else if (row["own"].toBool())
        notes << "Not in the original";
    else if (state != "matched" && state != "differing")
        notes << state_label(state);
    if (const auto summary = row["difference_summary"].toString(); !summary.isEmpty() && state != "matched")
        notes << summary;
    if (!row["name_proposals"].toArray().isEmpty() && !row.contains("writing_problem"))
        notes << "Apply name in the mapping";
    return notes;
}
} // namespace
ObjectPage::ObjectPage(QMainWindow &host) : QWidget(&host), chrome_(std::make_unique<CompareActionList>(host, *this))
{
    setObjectName("workspaceObjectPage");
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::panel_margins);
    layout->setSpacing(ui::spacing_row);
    score_ = new ScoreLabel("workspaceObjectScore", this);
    layout->addWidget(score_);
    quiet_ = new QLabel(this);
    quiet_->setObjectName("workspaceNoModule");
    quiet_->setWordWrap(true);
    layout->addWidget(quiet_);
    auto *fixes = new QHBoxLayout;
    layout->addLayout(fixes);
    apply_all_ = new QPushButton(this);
    apply_all_->setObjectName("workspaceObjectApplyNames");
    fixes->addWidget(apply_all_);
    create_ = new QPushButton("Create module…", this);
    create_->setObjectName("workspaceObjectCreateModule");
    fixes->addWidget(create_);
    fixes->addStretch();
    names_notice_ = new StatusLine(this);
    names_notice_->setObjectName("workspaceObjectNamesNotice");
    names_notice_->setTextFormat(Qt::PlainText);
    ui::set_text_tone(*names_notice_, ui::TextTone::Warning);
    names_notice_->hide();
    layout->addWidget(names_notice_);
    connect(apply_all_, &QPushButton::clicked, this,
            [this]
            {
                if (apply_names)
                    apply_names();
            });
    connect(create_, &QPushButton::clicked, this,
            [this]
            {
                if (create_module)
                    create_module();
            });
    order_ = new QLabel(this);
    order_->setObjectName("workspaceObjectOrder");
    order_->setWordWrap(true);
    module_reason_ = new QLabel(this);
    module_reason_->setTextFormat(Qt::PlainText);
    module_reason_->setWordWrap(true);
    ui::set_text_tone(*module_reason_, ui::TextTone::Secondary);
    module_reason_->hide();
    layout->addWidget(module_reason_);
    layout->addWidget(order_);
    rows_ = new QTreeView(this);
    rows_->setObjectName("workspaceObjectRows");
    configure_result_tree(*rows_);
    layout->addWidget(rows_, 1);
    model_ = new QStandardItemModel(this);
    rows_->setModel(model_);
    // Sized once per fill: a section that fits its contents measures every row again for each changed cell.
    rows_->header()->setSectionResizeMode(QHeaderView::Interactive);
    rows_->header()->setStretchLastSection(true);
    // One click on Pair with\u2026 opens the list of what the row can pair with; one click there pairs.
    const auto original_without_definition = [](const QJsonObject &row) {
        return row["state"] == "not-built" && !row["scores_out_of_date"].toBool() &&
               !row["symbol_id"].toString().isEmpty();
    };
    rows_->setItemDelegateForColumn(6, new RowActionDelegate("Pair with\u2026",
        [original_without_definition](const QJsonObject &row) {
            return (can_mark_own(row) && !row["own"].toBool()) || original_without_definition(row);
        },
        [this, original_without_definition](const QJsonObject &row) {
            if (original_without_definition(row))
            {
                if (choose_pair)
                    choose_pair(row);
            }
            else if (review)
                review("diffPairDefinition", row);
        }, rows_));
    rows_->setItemDelegateForColumn(7, new RowActionDelegate(mark_own_text(), can_mark_own,
        [this](const QJsonObject &row) { if (review) review("workspaceOwn", row); }, rows_,
        [](const QJsonObject &row) { return row["own"].toBool(); }));
    empty_ = new QLabel(this);
    empty_->setObjectName("workspaceObjectEmpty");
    empty_->setWordWrap(true);
    empty_->setTextInteractionFlags(Qt::LinksAccessibleByMouse | Qt::LinksAccessibleByKeyboard);
    layout->addWidget(empty_);
    notes_ = new QLabel(this);
    notes_->setObjectName("workspaceObjectNotes");
    notes_->setTextFormat(Qt::RichText);
    notes_->setTextInteractionFlags(Qt::LinksAccessibleByMouse | Qt::LinksAccessibleByKeyboard);
    notes_->setWordWrap(true);
    layout->addWidget(notes_);
    caution_ = new StatusChip("may change", "workspaceObjectCaution", this, ChipLevel::Caution);
    info_ = new StatusChip("COMDAT", "workspaceObjectInfo", this, ChipLevel::Info);
    layout->addWidget(caution_);
    layout->addWidget(info_);
    caution_->hide();
    info_->hide();
    const auto current = [this] { return rows_->currentIndex().siblingAtColumn(0).data(Qt::UserRole).toJsonObject(); };
    connect(rows_, &QTreeView::activated, this,
            [this, current](const QModelIndex &)
            {
                const auto facts = current();
                // A symbol with no pair on one side opens the list of what it can pair with, as Pair with… does.
                const bool unpaired = (facts["state"] == "unpaired" && !facts["own"].toBool()) ||
                                      facts["state"] == "not-built";
                if (unpaired && choose_pair && choose_pair(facts))
                    return;
                if (!facts.isEmpty() && open)
                    open(facts);
            });
    connect(rows_->selectionModel(), &QItemSelectionModel::currentChanged, this,
            [this] { update_current_row(); });
    connect(notes_, &QLabel::linkActivated, this,
            [this, current](const QString &link)
            {
                if (link == "own")
                {
                    if (review)
                        review("workspaceOwn", current());
                }
                else if (apply_name)
                    apply_name(current());
            });
    auto *file = chrome_->menu("File");
    file->setObjectName("workspaceObjectFileMenu");
    file->addAction("Refresh", QKeySequence(Qt::Key_F5), this,
                    [this]
                    {
                        if (refresh)
                            refresh();
                    })
        ->setObjectName("workspaceObjectRefresh");
    file->addAction("Close", QKeySequence::Close, &host, &QWidget::close)->setObjectName("workspaceObjectClose");
    chrome_->menu("Edit")->setObjectName("workspaceObjectEditMenu");
    auto *mapping = chrome_->menu("Mapping");
    mapping->setObjectName("workspaceObjectMappingMenu");
    auto *view = chrome_->menu("View");
    view->setObjectName("workspaceObjectViewMenu");
    chrome_->menu("Compare")->setObjectName("workspaceObjectCompareMenu");
    const auto step = [this](bool forward)
    {
        const auto selected = selected_facts();
        const auto position = selected["object_position"].toInteger();
        QModelIndex target;
        qint64 closest = std::numeric_limits<qint64>::max();
        for (int group = 0; group < model_->rowCount(); ++group)
        {
            const auto parent = model_->index(group, 0);
            for (int row = 0; row < model_->rowCount(parent); ++row)
            {
                const auto index = model_->index(row, 0, parent);
                const auto next = index.data(Qt::UserRole).toJsonObject()["object_position"].toInteger();
                const auto distance = forward ? next - position : position - next;
                if (distance > 0 && distance < closest)
                {
                    target = index;
                    closest = distance;
                }
            }
        }
        if (target.isValid())
        {
            rows_->setCurrentIndex(target);
            rows_->scrollTo(target);
        }
    };
    view->addAction("Previous symbol", QKeySequence(Qt::ALT | Qt::Key_Up), this, [step] { step(false); })
        ->setObjectName("workspaceObjectPreviousSymbol");
    view->addAction("Next symbol", QKeySequence(Qt::ALT | Qt::Key_Down), this, [step] { step(true); })
        ->setObjectName("workspaceObjectNextSymbol");
    auto *bulk = mapping->addAction("Apply names in the mapping\u2026", QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_N),
                                    apply_all_, &QPushButton::click);
    bulk->setObjectName("workspaceObjectApplyNamesAction");
    auto *apply = mapping->addAction("Apply name in the mapping", this,
                                     [this, current]
                                     {
                                         if (apply_name)
                                             apply_name(current());
                                     });
    apply->setObjectName("workspaceObjectApplyName");
    auto *open_action = new QAction("Open", this);
    open_action->setObjectName("workspaceObjectOpen");
    connect(open_action, &QAction::triggered, this,
            [this, current]
            {
                if (open && !current().isEmpty())
                    open(current());
            });
    const auto route = [&](const char *words, const char *name, const char *destination)
    {
        auto *action = new QAction(words, this);
        action->setObjectName(name);
        mapping->addAction(action);
        connect(action, &QAction::triggered, this,
                [this, current, destination]
                {
                    if (review && !current().isEmpty())
                        review(QString::fromLatin1(destination), current());
                });
        return action;
    };
    auto *pair = route("Pair with…", "workspaceObjectPair", "diffPairDefinition");
    auto *own = route("Not in the original", "workspaceObjectOwn", "workspaceOwn");
    own->setCheckable(true);
    auto *add = route("Add to module…", "workspaceObjectAddModule", "imageDiffAssign");
    auto *replicated = route("Review replicated group…", "workspaceObjectReplicated", "diffReviewReplicated");
    auto *ownership = route("Review allocation ownership…", "workspaceObjectOwnership", "imageDiffOwnership");
    auto *partial = route("Review partial allocation…", "workspaceObjectPartialOwnership", "imageDiffPartialOwnership");
    auto *show = route("Show in mapper", "workspaceObjectShowMapper", "imageDiffShowOriginal");
    auto *copy = route("Copy ID", "workspaceObjectCopyId", "imageDiffCopyId");
    // The bulk Apply names acts on the whole object, so the row menu leaves it to the Mapping menu and the header.
    chrome_->context(*rows_, {open_action, show, chrome_->separator(), apply, pair, own,
                             chrome_->separator(), add, replicated, ownership, partial,
                             chrome_->separator(), copy});
    connect(empty_, &QLabel::linkActivated, this,
            [this, pair]
            {
                if (!selected_facts().isEmpty())
                    pair->trigger();
                else if (model_->rowCount())
                {
                    const auto group = model_->index(2, 0);
                    rows_->setCurrentIndex(model_->index(0, 0, group));
                    pair->trigger();
                }
            });
    const auto enabled = [this, current, apply, pair, own, add, replicated, ownership, partial, show, copy]
    {
        const auto row = current();
        const bool selected = !row.isEmpty();
        // A row of an object that is missing, unreadable or being written shows its last comparison and changes nothing.
        const auto problem = !edit_problem_.isEmpty() ? edit_problem_ : row["writing_problem"].toString();
        const bool can_edit = selected && problem.isEmpty();
        apply->setEnabled(can_edit && !row["name_proposals"].toArray().isEmpty());
        pair->setEnabled(can_edit);
        replicated->setEnabled(can_edit);
        own->setEnabled(can_edit && can_mark_own(row));
        own->setChecked(row["own"].toBool());
        own->setToolTip(own->isEnabled()
                            ? QString{}
                            : QString("Choose a current symbol with no pair."));
        const auto availability =
            module_availability
                ? module_availability(row)
                : std::pair<bool, QString>{false, "Choose a function with no module before adding it."};
        add->setEnabled(can_edit && availability.first);
        add->setToolTip(availability.second);
        const bool disagreement = can_edit && row["ownership"].toObject()["finding"] == "ownership-disagreement" &&
                                  row["external"].toBool() && !row["comdat"].toBool();
        ownership->setEnabled(disagreement);
        partial->setEnabled(disagreement);
        show->setEnabled(selected && !row["symbol_id"].toString().isEmpty());
        copy->setEnabled(selected);
        apply->setToolTip(apply->isEnabled() ? QString("Review the names for this symbol.")
                                             : QString("This symbol has no names to apply in the mapping."));
        show->setToolTip(show->isEnabled() ? QString("Shows this symbol in the mapper.")
                                           : QString("Choose a symbol with an address in the original."));
        copy->setToolTip(copy->isEnabled() ? QString("Copies this symbol's ID.") : QString("Choose a symbol first."));
        pair->setToolTip(selected ? QString{} : QString("Choose a symbol in this object first."));
        replicated->setToolTip(selected ? QString{}
                                        : QString("Choose a symbol before reviewing its replicated group."));
        const auto why = QString("This symbol has no allocation ownership disagreement to review.");
        ownership->setToolTip(disagreement ? QString{} : why);
        partial->setToolTip(disagreement ? QString{} : why);
        if (selected && !problem.isEmpty())
            for (auto* action : {apply, pair, own, add, replicated, ownership, partial})
                action->setToolTip(problem);
    };
    update_actions_ = enabled;
    connect(rows_->selectionModel(), &QItemSelectionModel::currentChanged, this, enabled);
    connect(model_, &QAbstractItemModel::modelReset, this, enabled);
    enabled();
    status_ = new ElidedLabel(this);
    status_->setObjectName("workspaceObjectStatus");
    status_->setContentsMargins(ui::status_item_margins);
    chrome_->status(status_, 1);
    clear();
}
ObjectPage::~ObjectPage() = default;
QJsonObject ObjectPage::selected_facts() const
{
    return rows_->currentIndex().siblingAtColumn(0).data(Qt::UserRole).toJsonObject();
}
void ObjectPage::update_current_row()
{
    const auto facts = selected_facts();
    caution_->setVisible(facts["may_change"].toBool() || facts["out_of_order"].toBool());
    caution_->setText(facts["out_of_order"].toBool() ? QString("out of order") : QString("may change"));
    info_->setVisible(facts["comdat"].toBool());
    caution_->setToolTip(facts["out_of_order"].toBool()
        ? "This symbol's order relative to other symbols differs between your object and the original. See Notes for its position on each side."
        : "The result is provisional. For example, confirming the symbol's size can change its score. See Notes for this row.");
    const auto summary = rows_->currentIndex().siblingAtColumn(5).data().toString().toHtmlEscaped();
    notes_->setText(summary +
                    (facts["state"] == "unpaired" && !facts.contains("writing_problem")
                         ? (facts["own"].toBool()
                                ? QString(" \u00B7 <a href='own'>%1</a>").arg(clear_own_text())
                                : QString(" \u00B7 <a href='own'>%1</a>").arg(mark_own_text()))
                         : QString{}) +
                    (facts["name_proposals"].toArray().isEmpty() || facts.contains("writing_problem")
                         ? QString{}
                         : QString(" \u00B7 <a href='apply'>Apply name in the mapping</a>")));
    status_->setText(built_ + (facts.isEmpty() ? QString{}
                                               : QString(" \u00B7 %1 of %2")
                                                     .arg(facts["object_position"].toInteger())
                                                     .arg(facts["object_total"].toInteger())));
}
void ObjectPage::clear()
{
    set_names_notice({});
    model_->clear();
    shown_path_.clear();
    shown_member_.clear();
    score_text_.clear();
    score_percent_.reset();
    update_score();
    quiet_->clear();
    order_->clear();
    notes_->clear();
    set_empty_text(*rows_, "Choose an object in the tree to see its symbols.");
    empty_->hide();
    apply_all_->setText("Apply names in the mapping…");
    apply_all_->setProperty("currentProposals", false);
    apply_all_->setEnabled(false);
    apply_all_->hide();
    if (auto* action = findChild<QAction*>("workspaceObjectApplyNamesAction")) {
        action->setText(apply_all_->text());
        action->setEnabled(false);
        action->setToolTip("Choose an object with names to apply.");
    }
    create_->setEnabled(false);
    create_->hide();
    module_reason_->hide();
    status_->clear();
    built_.clear();
}
namespace
{
// A row's identity across refills: its group and its symbol, by stable ID when it has one.
QString object_row_identity(const QModelIndex& index)
{
    if (!index.isValid())
        return {};
    const auto cell = index.siblingAtColumn(0);
    if (!cell.parent().isValid())
        return "group:" + cell.data().toString().section(',', 0, 0);
    const auto facts = cell.data(Qt::UserRole).toJsonObject();
    const auto id = facts["emission_id"].isString() ? facts["emission_id"].toString() : facts["symbol_id"].toString();
    return cell.parent().data().toString().section(',', 0, 0) + ':' +
           (id.isEmpty() ? "name:" + facts["name"].toString() + ':' + QString::number(facts["base_symbol_index"].toInteger(-1)) : id);
}
} // namespace

void ObjectPage::show_object(std::shared_ptr<const ImageDiffFrame> frame, QString path, QString member)
{
    set_empty_text(*rows_, QString{});
    // After a refresh of the same object, the row at the top of the view and the current row stay as they were.
    const bool same_object = shown_path_ == path && shown_member_ == member;
    const auto top_identity = same_object ? object_row_identity(rows_->indexAt(QPoint(0, 0))) : QString{};
    const auto current_identity = same_object ? object_row_identity(rows_->currentIndex()) : QString{};
    const auto previous_scroll = rows_->verticalScrollBar()->value();
    shown_path_ = path;
    shown_member_ = member;
    const bool reuse_candidate = same_object && model_->rowCount() > 0;
    if (!reuse_candidate) {
        model_->clear();
        model_->setHorizontalHeaderLabels({"Original", "Name", "Kind", "Match", "Size (your object)", "Notes", "Pair", "Not in the original"});
    }
    rows_->header()->setStretchLastSection(false);
    rows_->header()->setSectionResizeMode(5, QHeaderView::Stretch);
    for (int column : {6, 7})
    {
        rows_->header()->setSectionResizeMode(column, QHeaderView::Fixed);
        rows_->setColumnWidth(column, column == 6
            ? rows_->fontMetrics().horizontalAdvance("Pair with…") + 2 * ui::spacing_group
            : own_column_width(rows_->fontMetrics()));
    }
    notes_->clear();
    QJsonObject input;
    for (const auto &value : frame->document["inputs"].toArray())
    {
        const auto candidate = value.toObject();
        if (candidate["path"].toString() == path && candidate["member_identity"].toString() == member)
        {
            input = candidate;
            break;
        }
    }
    const auto figures = input["figures"].toObject();
    const auto measured = figures["measured"].toObject();
    const auto measured_data = figures["measured_data"].toObject();
    const auto code = measured["match_percent"];
    const auto data = measured_data["percent"];
    const auto percent = code.isDouble() ? code : data;
    const auto stamp = input["stamp"].toObject();
    built_ = input.isEmpty() ? path : object_display_name(input);
    if (stamp["valid"].toBool())
    {
        const auto instant =
            std::filesystem::file_time_type{std::filesystem::file_time_type::duration{stamp["write_time"].toInteger()}};
        const auto system = std::chrono::clock_cast<std::chrono::system_clock>(instant);
        built_ +=
            " built " + QDateTime::fromMSecsSinceEpoch(
                            std::chrono::duration_cast<std::chrono::milliseconds>(system.time_since_epoch()).count())
                            .toString("HH:mm");
    }
    status_->setText(input.contains("writing_problem") ? input["writing_problem"].toString() : built_);
    status_->setToolTip(path);
    const bool writing = input.contains("writing_problem");
    score_percent_ = percent.isDouble() ? std::optional(percent.toDouble()) : std::nullopt;
    score_text_ = code.isDouble() ? QString("Code fuzzy %1").arg(QString::fromStdString(diff::format_percent(std::clamp(code.toDouble(), 0.0, 100.0))) + '%')
                      : data.isDouble() ? QString("No code · Data %1").arg(QString::fromStdString(diff::format_percent(std::clamp(data.toDouble(), 0.0, 100.0))) + '%')
                      : input["missing"].toBool() ? QString("Missing") : input["unreadable"].toBool() ? QString("Unreadable")
                      : writing ? QString("Being written") : QString("Defined, no score");
    update_score();
    const auto paired = figures["counts"].toObject()["paired"].toInteger();
    quiet_->setText(
        input["module_id"].toString().isEmpty() && paired
            ? (paired == 1 ? QString("This object has no module yet. Its one paired symbol is paired by name.")
                            : QString("This object has no module yet. Its %1 paired symbols are paired by name.").arg(paired))
            : QString{});
    quiet_->setVisible(!quiet_->text().isEmpty());
    const auto names_to_apply = input["apply_names_count"].toInteger();
    apply_all_->setText(names_to_apply == 0 ? QString("Apply names in the mapping…") :
                       names_to_apply == 1 ? QString("Apply 1 name in the mapping…")
                                           : QString("Apply %1 names in the mapping…").arg(names_to_apply));
    apply_all_->setProperty("currentProposals", !writing && names_to_apply > 0);
    apply_all_->setEnabled(edit_problem_.isEmpty() && apply_all_->property("currentProposals").toBool());
    apply_all_->setVisible(apply_all_->property("currentProposals").toBool());
    apply_all_->setToolTip(edit_problem_);
    const auto module = input["module_name"].toString();
    const auto indices = frame->object_rows.constFind({path, member});
    const auto count = indices == frame->object_rows.cend() ? 0 : std::ranges::count_if(*indices, [&](auto index) {
        const auto row = frame->symbols[index].toObject();
        return row["no_module"].toBool() && row["symbol_id"].isString();
    });
    // Data the module already owns can have relocations your object proves; the review counts them.
    const auto module_id = input["module_id"].toString();
    const bool owned_data = !module.isEmpty() && indices != frame->object_rows.cend() &&
        std::ranges::any_of(*indices, [&](auto index) {
            const auto row = frame->symbols[index].toObject();
            return row["symbol_id"].isString() && row["module_id"].toString() == module_id && row["kind"] != "code" &&
                   !row.contains("emission_id");
        });
    // Functions of the module can show where its constants without a name are; the review counts those too.
    const bool constants = !module.isEmpty() && paired > 0 && frame->capture.revision.valid() &&
        toolchain_profile(frame->capture.revision.toolchain()).names == NameScheme::Watcom;
    const bool can_add = !writing && (module.isEmpty() || count > 0 || owned_data || constants);
    set_module_action(module.isEmpty() ? QString("Create module…") :
        count == 0 ? QString("Add symbols to module %1…").arg(module) :
        count == 1 ? QString("Add 1 symbol to module %1…").arg(module)
                   : QString("Add %1 symbols to module %2…").arg(count).arg(module), can_add,
        writing ? input["writing_problem"].toString() :
        module.isEmpty() && paired == 0 ? QString("Create module can review an empty module. Pair a symbol before adding it.") :
        can_add ? QString{} : QString("All paired symbols that can be added are already in the mapping."));
    apply_all_->setToolTip(!edit_problem_.isEmpty() ? edit_problem_ : apply_all_->isEnabled() ? QString{}
                                                   : QString("This object has no names to apply in the mapping."));
    if (auto *action = findChild<QAction *>("workspaceObjectApplyNamesAction"))
    {
        action->setText(apply_all_->text());
        action->setEnabled(apply_all_->isEnabled());
        action->setToolTip(apply_all_->toolTip());
    }
    const auto intruders = input["order"].toObject()["not_one_block"].toArray();
    QStringList names;
    for (const auto &value : intruders)
        names.append(value.toObject()["name"].toString());
    order_->setText(input["order"].toObject().contains("complete") && !input["order"].toObject()["complete"].toBool()
                        ? QString("Order is not complete. Some original ranges overlap or some objects have not been "
                                  "compared. Review overlapping ranges in the mapper, then choose Compare everything.")
                    : names.isEmpty() ? QString{}
                                      : QString("%1's symbols are separated in the original by %2.")
                                            .arg(object_display_name(input), names.join(", ")));
    order_->setVisible(!order_->text().isEmpty());
    const auto headings = figures["workspace"].toObject();
    const std::array<const char *, 4> keys{"code", "data", "no_pair", "not_in_original"};
    const std::array<const char *, 4> titles{"Code, %1 functions", "Data, %1 symbols", "No pair, %1",
                                             "Not in the original, %1"};
    const auto address = [](const QJsonObject &facts)
    {
        return facts["original_rva"].isDouble() ? facts["original_rva"].toInteger()
                                                : facts["captured_target_rva"].toInteger();
    };
    const auto group_title = [&](int group, qint64 count) {
        return count == 1 && group == 0 ? QString("Code, 1 function")
             : count == 1 && group == 1 ? QString("Data, 1 symbol")
                                        : QString::fromLatin1(titles[group]).arg(count);
    };
    const auto try_reuse_rows = [&]() -> bool
    {
        if (!reuse_candidate)
            return false;
        int group_count = 0;
        for (int group = 0; group < 4; ++group)
            if (!(group == 3 && headings[keys[group]].toObject()["count"].toInteger() == 0))
                ++group_count;
        if (model_->rowCount() != group_count)
            return false;
        const auto top_index = rows_->indexAt(QPoint(0, 0));
        const auto current_index = rows_->currentIndex();
        const auto font_key = rows_->font().key();
        const bool font_changed = rows_->property("objectFitFont").toString() != font_key;
        const bool image_base_changed = !rows_->property("objectImageBase").isValid() ||
                                        rows_->property("objectImageBase").toUInt() != frame->image_base;
        std::array<bool, 5> refit{};
        if (font_changed || image_base_changed)
            refit.fill(true);
        int at = 0;
        for (int group = 0; group < 4; ++group) {
            const auto facts = headings[keys[group]].toObject();
            const auto rows = facts["rows"].toArray();
            if (group == 3 && facts["count"].toInteger() == 0)
                continue;
            auto* heading = model_->item(at++);
            if (!heading || heading->rowCount() != rows.size())
                return false;
            const auto title = group_title(group, facts["count"].toInteger());
            if (heading->text() != title) {
                heading->setText(title);
                refit[0] = true;
            }
            int n = 0;
            for (const auto& index : rows) {
                const auto row = frame->symbols[index.toInteger()].toObject();
                auto* first = heading->child(n, 0);
                if (!first)
                    return false;
                const auto old_row = first->data(Qt::UserRole).toJsonObject();
                const auto old_id = old_row["emission_id"].isString() ? old_row["emission_id"].toString()
                                                                      : old_row["symbol_id"].toString();
                const auto new_id = row["emission_id"].isString() ? row["emission_id"].toString()
                                                                  : row["symbol_id"].toString();
                if (old_row["input"] != row["input"] || old_row["member_identity"] != row["member_identity"] ||
                    old_row["base_symbol_index"] != row["base_symbol_index"] || old_id != new_id)
                    return false;
                if (!image_base_changed && old_row == row) {
                    ++n;
                    continue;
                }
                refit[3] = true;
                const auto notes = row_notes(row, frame->image_base);
                const auto name = row["original_name"].toString(row["name"].toString());
                const std::array<QString, 8> values{
                    group >= 2 ? QString{}
                               : QString("0x%1").arg(address(row) + frame->image_base, 8, 16, QChar('0')),
                    name,
                    row["display_kind"].toString(row["kind"].toString()) == "code" ? QString("function")
                                                                                   : QString("data"),
                    row["strict_percent"].isDouble()
                        ? QString::fromStdString(diff::format_percent(std::clamp(row["strict_percent"].toDouble(), 0.0, 100.0))) + '%'
                        : QString{},
                    row["base_bytes"].isDouble() ? QString::number(row["base_bytes"].toInteger()) : QString{},
                    notes.join(QStringLiteral(" \u00b7 ")), {}, {}};
                const auto tone = !score_problem_.isEmpty() && !values[3].isEmpty() ? ui::TextTone::Warning
                    : score_tone(row["strict_percent"].isDouble()
                                     ? std::optional(row["strict_percent"].toDouble())
                                     : std::nullopt,
                                 row["state"] == "incomplete");
                for (int column = 0; column < 8; ++column) {
                    auto* cell = heading->child(n, column);
                    if (!cell)
                        return false;
                    const auto& value = values[static_cast<std::size_t>(column)];
                    const auto old_text = cell->text();
                    if (old_text != value) {
                        if (column < static_cast<int>(refit.size()))
                            refit[static_cast<std::size_t>(column)] = true;
                        cell->setText(value);
                    }
                    if (column == 3)
                        static_cast<ToneStandardItem*>(cell)->set_tone(tone);
                }
                auto* match = heading->child(n, 3);
                first->setData(row, Qt::UserRole);
                const auto name_tip = name_tooltip(name);
                if (heading->child(n, 1)->toolTip() != name_tip)
                    heading->child(n, 1)->setToolTip(name_tip);
                const auto match_tip = match->text().isEmpty() ? QString{} : score_problem_;
                if (match->toolTip() != match_tip)
                    match->setToolTip(match_tip);
                emit model_->dataChanged(first->index(), heading->child(n, 7)->index());
                ++n;
            }
        }
        bool layout_changed = false;
        for (int group = 0; group < model_->rowCount(); ++group) {
            const auto index = model_->index(group, 0);
            if (!rows_->isExpanded(index)) {
                rows_->expand(index);
                layout_changed = true;
            }
        }
        const std::array<int, 5> columns{0, 1, 2, 3, 4};
        bool fitted = false;
        for (const int column : columns) {
            const QByteArray property = QByteArray("objectFitWidth") + QByteArray::number(column);
            const auto stored = rows_->property(property.constData());
            const bool size_changed = !stored.isValid() ||
                                      rows_->columnWidth(column) != stored.toInt() ||
                                      rows_->header()->sectionResizeMode(column) != QHeaderView::Interactive;
            if (!refit[static_cast<std::size_t>(column)] && !size_changed)
                continue;
            // A column fits to the rows near the top, as after a full rebuild; the position is set again below.
            if (!fitted)
                rows_->verticalScrollBar()->setValue(0);
            fitted = true;
            layout_changed = true;
            if (column == 1)
                fit_name_column(*rows_, 1);
            else {
                rows_->header()->setSectionResizeMode(column, QHeaderView::Interactive);
                rows_->resizeColumnToContents(column);
            }
        }
        rows_->setProperty("objectFitFont", font_key);
        rows_->setProperty("objectImageBase", frame->image_base);
        for (const int column : columns) {
            const QByteArray property = QByteArray("objectFitWidth") + QByteArray::number(column);
            rows_->setProperty(property.constData(), rows_->columnWidth(column));
        }
        if (layout_changed)
            rows_->doItemsLayout();
        if (!top_identity.isEmpty() || !current_identity.isEmpty()) {
            if (current_index.isValid())
                rows_->selectionModel()->setCurrentIndex(current_index,
                    QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
            else {
                rows_->selectionModel()->clearSelection();
                rows_->selectionModel()->setCurrentIndex({}, QItemSelectionModel::NoUpdate);
            }
            if (top_index.isValid())
                rows_->scrollTo(top_index, QAbstractItemView::PositionAtTop);
            else
                rows_->verticalScrollBar()->setValue(previous_scroll);
        } else {
            rows_->selectionModel()->clearSelection();
            rows_->selectionModel()->setCurrentIndex({}, QItemSelectionModel::NoUpdate);
            rows_->verticalScrollBar()->setValue(0);
        }
        return true;
    };
    // Both ways of filling the rows end here: the current row, or none, decides the chips, Notes and status.
    const auto finish = [&] {
        empty_->setText(paired ? QString{}
                               : QString("No symbol of %1 has a name in the original yet. <a href='pair'>Pair "
                                         "with\u2026</a> for one, or import a names list.")
                                     .arg(path.section('/', -1).toHtmlEscaped()));
        empty_->setVisible(!empty_->text().isEmpty());
        update_current_row();
        // With no row chosen, the status says why the results are old.
        if (writing && selected_facts().isEmpty())
            status_->setText(input["writing_problem"].toString());
        update_actions();
    };
    if (try_reuse_rows()) {
        finish();
        return;
    }
    if (same_object) {
        model_->clear();
        model_->setHorizontalHeaderLabels({"Original", "Name", "Kind", "Match", "Size (your object)", "Notes", "Pair", "Not in the original"});
    }
    for (int group = 0; group < 4; ++group)
    {
        const auto facts = headings[keys[group]].toObject();
        if (group == 3 && facts["count"].toInteger() == 0)
            continue;
        auto *heading = new QStandardItem(facts["count"].toInteger() == 1 && group == 0 ? QString("Code, 1 function")
                                          : facts["count"].toInteger() == 1 && group == 1
                                              ? QString("Data, 1 symbol")
                                              : QString::fromLatin1(titles[group]).arg(facts["count"].toInteger()));
        heading->setEditable(false);
        model_->appendRow(heading);
        for (const auto &index : facts["rows"].toArray())
        {
            const auto row = frame->symbols[index.toInteger()].toObject();
            const auto notes = row_notes(row, frame->image_base);
            const auto name = row["original_name"].toString(row["name"].toString());
            QList<QStandardItem *> cells;
            for (const auto &value : QStringList{
                     group >= 2 ? QString{}
                                : QString("0x%1").arg(address(row) + frame->image_base, 8, 16, QChar('0')),
                     name,
                     row["display_kind"].toString(row["kind"].toString()) == "code" ? QString("function")
                                                                                    : QString("data"),
                     row["strict_percent"].isDouble() ? QString::fromStdString(diff::format_percent(std::clamp(row["strict_percent"].toDouble(), 0.0, 100.0))) + '%'
                                                      : QString{},
                     row["base_bytes"].isDouble() ? QString::number(row["base_bytes"].toInteger()) : QString{},
                     notes.join(" · "), {}, {}})
            {
                auto *cell = cells.size() == 3
                                 ? static_cast<QStandardItem *>(new ToneStandardItem(
                                       value, !score_problem_.isEmpty() && !value.isEmpty() ? ui::TextTone::Warning
                                           : score_tone(row["strict_percent"].isDouble()
                                                             ? std::optional(row["strict_percent"].toDouble())
                                                             : std::nullopt,
                                                         row["state"] == "incomplete")))
                                 : new QStandardItem(value);
                cell->setEditable(false);
                cells.append(cell);
            }
            cells[0]->setData(row, Qt::UserRole);
            cells[1]->setToolTip(name_tooltip(name));
            heading->appendRow(cells);
            cells[3]->setTextAlignment(number_alignment);
            if (!cells[3]->text().isEmpty())
                cells[3]->setToolTip(score_problem_);
            cells[4]->setTextAlignment(number_alignment);
        }
    }
    rows_->expandAll();
    fit_columns_once(*rows_, {0, 2, 3, 4});
    fit_name_column(*rows_, 1);
    rows_->setProperty("objectFitFont", rows_->font().key());
    rows_->setProperty("objectImageBase", frame->image_base);
    for (const int column : {0, 1, 2, 3, 4}) {
        const QByteArray property = QByteArray("objectFitWidth") + QByteArray::number(column);
        rows_->setProperty(property.constData(), rows_->columnWidth(column));
    }
    if (same_object && (!top_identity.isEmpty() || !current_identity.isEmpty()))
    {
        QModelIndex top, current;
        for (int group = 0; group < model_->rowCount(); ++group)
        {
            const auto heading = model_->index(group, 0);
            for (int n = -1; n < model_->rowCount(heading); ++n)
            {
                const auto index = n < 0 ? heading : model_->index(n, 0, heading);
                const auto identity = object_row_identity(index);
                if (!top.isValid() && identity == top_identity) top = index;
                if (!current.isValid() && identity == current_identity) current = index;
            }
        }
        // Lay the rows out now, so the scroll range is there for the position set below.
        rows_->doItemsLayout();
        if (current.isValid())
            rows_->selectionModel()->setCurrentIndex(current, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        if (top.isValid())
            rows_->scrollTo(top, QAbstractItemView::PositionAtTop);
        else
            rows_->verticalScrollBar()->setValue(previous_scroll);
    }
    finish();
}
void ObjectPage::update_score()
{
    const bool stale = score_percent_ && !score_problem_.isEmpty();
    score_->set_score(score_percent_, stale ? score_text_ + " · out of date" : score_text_);
    if (stale)
        ui::set_text_tone(*score_, ui::TextTone::Warning);
    score_->setToolTip(stale ? score_problem_ : QString{});
}

void ObjectPage::set_edit_problem(const QString& problem)
{
    if (edit_problem_ == problem)
        return;
    edit_problem_ = problem;
    apply_all_->setEnabled(edit_problem_.isEmpty() && apply_all_->property("currentProposals").toBool());
    apply_all_->setToolTip(edit_problem_);
    if (auto* action = findChild<QAction*>("workspaceObjectApplyNamesAction")) {
        action->setEnabled(apply_all_->isEnabled());
        action->setToolTip(edit_problem_.isEmpty() ? apply_all_->toolTip() : edit_problem_);
    }
    if (create_->isVisibleTo(this))
        set_module_action(create_->text(), create_->property("moduleEnabled").toBool(),
                          create_->property("moduleReason").toString(), create_->property("showModuleReason").toBool());
    update_actions();
}

void ObjectPage::set_score_problem(const QString& problem)
{
    if (score_problem_ == problem)
        return;
    score_problem_ = problem;
    update_score();
    // One change signal per group, not two per cell: each signal makes the view look up the cell again.
    for (int group = 0; group < model_->rowCount(); ++group) {
        auto* heading = model_->item(group);
        if (!heading->rowCount())
            continue;
        QSignalBlocker quiet(model_);
        for (int n = 0; n < heading->rowCount(); ++n) {
            auto* match = static_cast<ToneStandardItem*>(heading->child(n, 3));
            if (!match || match->text().isEmpty())
                continue;
            const auto row = heading->child(n, 0)->data(Qt::UserRole).toJsonObject();
            const auto score = row["strict_percent"].isDouble() ? std::optional(row["strict_percent"].toDouble()) : std::nullopt;
            match->set_tone(problem.isEmpty() ? score_tone(score, row["state"] == "incomplete")
                                             : ui::TextTone::Warning);
            match->setToolTip(problem);
        }
        quiet.unblock();
        emit model_->dataChanged(heading->child(0, 3)->index(), heading->child(heading->rowCount() - 1, 3)->index(),
                                 {Qt::ForegroundRole, Qt::ToolTipRole});
    }
}

void ObjectPage::set_names_notice(const QString& notice)
{
    names_notice_->setText(notice);
    names_notice_->setVisible(!notice.isEmpty());
}

void ObjectPage::set_module_action(const QString& label, bool enabled, const QString& reason, bool show_reason)
{
    create_->setText(label);
    create_->setProperty("moduleEnabled", enabled);
    create_->setProperty("moduleReason", reason);
    create_->setProperty("showModuleReason", show_reason);
    const bool available = enabled && edit_problem_.isEmpty();
    const auto why = edit_problem_.isEmpty() ? reason : edit_problem_;
    create_->setEnabled(available);
    create_->setToolTip(why);
    create_->setVisible(!label.isEmpty());
    module_reason_->setText(why);
    module_reason_->setVisible(show_reason && !label.isEmpty() && !available && !why.isEmpty());
}
} // namespace diffzilla::gui
