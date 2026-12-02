#include "replicated_review_dialog.hpp"
#include "../diff_replicated_adoption.hpp"
#include "../replicated_group_review.hpp"
#include "diff_chrome.hpp"
#include "latest_task_runner.hpp"
#include "theme.hpp"
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>
namespace diffzilla::gui
{
namespace
{
QString display(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
} // namespace
struct ReplicatedReviewDialog::Groups {
    std::uint64_t generation = 0, epoch = 0;
    ReplicatedDefinitions records;
    std::vector<diff::ReplicatedGroupRow> rows;
};
struct ReplicatedReviewDialog::Reviewed {
    std::uint64_t generation = 0, epoch = 0;
    StableId group;
    std::string linkage;
    std::size_t copies = 0;
    bool recorded = false, current = false;
    int fingerprints = 0; // The generation the current record matched: 1 is the first formula, which Refresh rewrites.
    std::optional<diff::ReplicatedPolicyReview> review;
    ReplicatedPolicyAcknowledgements needed;
    QString text, refusal;
};

ReplicatedReviewDialog::ReplicatedReviewDialog(Session& session, StableId group, QWidget* parent)
    : QDialog(parent), session_(session), wanted_(std::move(group)),
      runner_(std::make_unique<LatestTaskRunner>("replicated-review")),
      readopt_runner_(std::make_unique<LatestTaskRunner>("replicated-readopt"))
{
    setObjectName("replicatedReviewDialog");
    setWindowTitle("Replicated groups");
    setWindowFlag(Qt::Window);
    resize(1100, 760);
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::header_margins);
    layout->setSpacing(ui::spacing_row);
    auto* intro = new QLabel("Each group is one symbol the original repeats in several modules. Compare as one scores the group against a single copy and leaves the other copies out of the score. Undo reverses the change.",
                             this);
    intro->setTextFormat(Qt::PlainText);
    intro->setWordWrap(true);
    layout->addWidget(intro);
    banner_ = new SetupBanner("replicatedReviewBanner", this);
    banner_->hide();
    layout->addWidget(banner_);
    auto* split = new QSplitter(Qt::Vertical, this);
    table_ = new QTableWidget(0, 4, split);
    table_->setObjectName("replicatedGroups");
    table_->setHorizontalHeaderLabels({"Group", "Copies", "Compared", "In the mapping"});
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->verticalHeader()->hide();
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    configure_result_table(*table_);
    set_empty_text(*table_, "This mapping has no replicated groups.");
    auto* lower = new QWidget(split);
    auto* lower_layout = new QVBoxLayout(lower);
    lower_layout->setContentsMargins({});
    lower_layout->setSpacing(ui::spacing_row);
    state_ = new QLabel(lower);
    state_->setObjectName("replicatedReviewState");
    state_->setTextFormat(Qt::PlainText);
    state_->setWordWrap(true);
    lower_layout->addWidget(state_);
    details_ = new QPlainTextEdit(lower);
    details_->setObjectName("replicatedReviewDetails");
    details_->setReadOnly(true);
    details_->setLineWrapMode(QPlainTextEdit::NoWrap);
    lower_layout->addWidget(details_, 1);
    acknowledge_ = new QLabel("Check these statements before choosing Compare as one.", lower);
    lower_layout->addWidget(acknowledge_);
    const auto check = [&](const char* name, const QString& label, const QString& tip) {
        auto* box = new QCheckBox(label, lower);
        box->setObjectName(name);
        box->setToolTip(tip);
        lower_layout->addWidget(box);
        connect(box, &QCheckBox::toggled, this, [this] { actions(); });
        return box;
    };
    address_ = check("replicatedAckAddress", "The copies will share one address",
                     "References to every copy go to the home copy, so code that compares the copies' addresses "
                     "behaves differently.");
    scope_ = check("replicatedAckScope", "The review covers only the uses the mapping knows",
                   "Uses of a copy the mapping does not record are not checked.");
    initialization_ = check("replicatedAckInitialization", "The other copies' initializers are left out",
                            "Only the home copy's initializer runs, so the other copies are not set at startup.");
    destruction_ = check("replicatedAckDestruction", "The other copies' destructors are left out",
                         "Only the home copy's destructor runs at exit.");
    split->addWidget(table_);
    split->addWidget(lower);
    lower->hide();
    split->setStretchFactor(0, 1);
    split->setStretchFactor(1, 2);
    layout->addWidget(split, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    withdraw_ = buttons->addButton("Compare separately", QDialogButtonBox::ActionRole);
    withdraw_->setObjectName("replicatedWithdraw");
    withdraw_->setToolTip("Compares each copy on its own again. You can undo this change.");
    refresh_ = buttons->addButton("Refresh fingerprints", QDialogButtonBox::ActionRole);
    refresh_->setObjectName("replicatedRefresh");
    refresh_->setToolTip("Rewrites the fingerprints of saved choices that still match, in the form that ignores "
                         "renames and unrelated allocation edits. No choice changes, so no report row moves. Stale "
                         "choices are left as they are. You can undo this change.");
    readopt_ = buttons->addButton("Re-adopt stale choices…", QDialogButtonBox::ActionRole);
    readopt_->setObjectName("replicatedReadopt");
    readopt_->setToolTip("Reviews each stale saved choice again, with its saved home and statements, and shows which "
                         "ones pass. A group is adopted after the groups it reads. Nothing changes until you confirm; "
                         "then it is one mapping edit you can undo. Groups without a saved choice are left out.");
    adopt_ = buttons->addButton("Compare as one", QDialogButtonBox::ActionRole);
    adopt_->setObjectName("replicatedAdopt");
    adopt_->setToolTip("Applies this review as one mapping edit. You can undo it. Use Save to write it to disk.");
    ui::set_primary(*adopt_);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);
    connect(adopt_, &QPushButton::clicked, this, &ReplicatedReviewDialog::adopt);
    connect(withdraw_, &QPushButton::clicked, this, &ReplicatedReviewDialog::withdraw);
    connect(refresh_, &QPushButton::clicked, this, &ReplicatedReviewDialog::refresh);
    connect(readopt_, &QPushButton::clicked, this, &ReplicatedReviewDialog::readopt);
    connect(table_, &QTableWidget::itemSelectionChanged, this, [this] {
        if (reading_)
            return;
        const auto row = table_->currentRow();
        if (groups_ && row >= 0 && static_cast<std::size_t>(row) < groups_->rows.size())
            wanted_ = groups_->rows[static_cast<std::size_t>(row)].id;
        review();
    });
    connect(&session_, &Session::infoChanged, this, [this] {
        if (!groups_ || session_.info().generation != groups_->generation || session_.revision_epoch() != groups_->epoch)
            reload();
    });
    connect(&session_, &Session::busyChanged, this, [this] { actions(); });
    // A refused adoption or withdrawal says why here, where it was asked for.
    connect(&session_, &Session::errorOccurred, this, [this](const QString& message) {
        if (!editing_)
            return;
        editing_ = false;
        banner_->set_error(true);
        banner_->set_message("The mapping edit was refused: " + message);
        banner_->show();
        actions();
    });
    reload();
}
ReplicatedReviewDialog::~ReplicatedReviewDialog()
{
    readopt_runner_.reset();
    runner_.reset();
}
void ReplicatedReviewDialog::select_group(const StableId& group)
{
    if (group.empty())
        return;
    wanted_ = group;
    if (!groups_)
        return;
    for (std::size_t i = 0; i < groups_->rows.size(); ++i)
        if (groups_->rows[i].id == group || groups_->rows[i].linkage_name == group)
            table_->selectRow(static_cast<int>(i));
}
void ReplicatedReviewDialog::reload()
{
    editing_ = false;
    ++serial_;
    runner_->cancel();
    // A re-adoption preview of the old revision no longer applies.
    ++readopt_serial_;
    readopt_runner_->cancel();
    planning_ = false;
    if (auto* preview = findChild<QDialog*>("replicatedReadoptPreview"))
        preview->reject();
    reviewed_.reset();
    details_->clear();
    state_->setText("Reading the mapping's replicated groups…");
    actions();
    const auto serial = serial_;
    QPointer<ReplicatedReviewDialog> self(this);
    session_.read_image_context([self, serial](ImageContextCapture capture) {
        if (!self || serial != self->serial_)
            return;
        if (!capture.problem.isEmpty()) {
            self->state_->parentWidget()->show();
            self->state_->setText(capture.problem);
            return;
        }
        self->context_ = std::move(capture);
        auto groups = std::make_shared<Groups>();
        groups->generation = self->context_.generation;
        groups->epoch = self->context_.epoch;
        const auto model = self->context_.revision;
        self->runner_->submit(
            [groups, model](std::stop_token stop) {
                NativeTaskControl control;
                control.stop_token = stop;
                groups->records = replicated_definitions(model, {}, &control);
                groups->rows = diff::replicated_group_rows(groups->records);
            },
            [self, serial, groups](std::exception_ptr error, auto) {
                if (!self || serial != self->serial_)
                    return;
                if (error) {
                    try {
                        std::rethrow_exception(error);
                    } catch (const TaskCancelled&) {
                        return;
                    } catch (const std::exception& e) {
                        self->state_->parentWidget()->show();
                        self->state_->setText("Could not read the replicated groups. Reopen this dialog.\nDetails: " + display(e.what()));
                    }
                    return;
                }
                self->groups_ = groups;
                self->reading_ = true;
                self->table_->clearContents();
                self->table_->setRowCount(static_cast<int>(groups->rows.size()));
                int selected = groups->rows.empty() ? -1 : 0;
                for (std::size_t i = 0; i < groups->rows.size(); ++i) {
                    const auto& g = groups->rows[i];
                    const auto row = static_cast<int>(i);
                    auto* name = new QTableWidgetItem(display(g.linkage_name));
                    name->setToolTip(display(g.id));
                    self->table_->setItem(row, 0, name);
                    auto* copies = new QTableWidgetItem(QString::number(g.copies));
                    copies->setTextAlignment(number_alignment);
                    self->table_->setItem(row, 1, copies);
                    self->table_->setItem(
                        row, 2,
                        new QTableWidgetItem(g.policy == ReplicatedPolicy::Single ? "as one" : "separately"));
                    self->table_->setItem(row, 3, new QTableWidgetItem(g.recorded ? "Yes" : "No"));
                    if (g.id == self->wanted_ || g.linkage_name == self->wanted_)
                        selected = row;
                }
                if (selected >= 0)
                    self->table_->selectRow(selected);
                self->reading_ = false;
                if (selected >= 0)
                    self->wanted_ = groups->rows[static_cast<std::size_t>(selected)].id;
                self->state_->clear();
                self->state_->parentWidget()->setVisible(!groups->rows.empty());
                self->review();
            });
    });
}
void ReplicatedReviewDialog::review()
{
    ++serial_;
    runner_->cancel();
    reviewed_.reset();
    banner_->hide();
    actions();
    const auto row = table_->currentRow();
    if (!groups_ || row < 0 || static_cast<std::size_t>(row) >= groups_->rows.size())
        return;
    if (!context_.image) {
        state_->setText("Open the original image to review a group: the review reads its bytes.");
        details_->clear();
        return;
    }
    const auto& chosen = groups_->rows[static_cast<std::size_t>(row)];
    state_->setText("Reviewing " + display(chosen.linkage_name) + "…");
    details_->clear();
    auto result = std::make_shared<Reviewed>();
    result->generation = groups_->generation;
    result->epoch = groups_->epoch;
    result->group = chosen.id;
    result->linkage = chosen.linkage_name;
    result->copies = chosen.copies;
    result->recorded = chosen.recorded;
    const auto groups = groups_;
    const auto model = context_.revision;
    const auto image = context_.image;
    const auto serial = serial_;
    QPointer<ReplicatedReviewDialog> self(this);
    runner_->submit(
        [groups, model, image, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            const auto& group = diff::replicated_group(groups->records, result->group);
            auto review = diff::review_replicated_group(model, image, groups->records, group, &control);
            QStringList lines;
            for (const auto& line : diff::replicated_review_lines(model, review, groups->records, group, 20))
                lines.push_back(display(line));
            // What adopting it would move, so the review shows it before anything is adopted.
            const auto moved = diff::replicated_preview_lines(model, review);
            if (!moved.empty())
                lines.push_back(QString{});
            for (const auto& line : moved)
                lines.push_back(display(line));
            result->text = lines.join('\n');
            result->needed = diff::replicated_acknowledgements_needed(review);
            if (result->recorded) {
                result->fingerprints = diff::stored_replicated_policy_generation(model, image, review, &control);
                result->current = result->fingerprints != 0;
                if (result->current)
                    diff::remember_replicated_review_facts(model, review);
                else {
                    // Why the saved choice is stale, with each value that changed when this machine saved them.
                    lines.push_front(QString{});
                    for (auto line = diff::replicated_policy_stale_details(model, review, groups->records, 5);
                         !line.empty(); line.pop_back())
                        lines.push_front("  " + display(line.back()));
                    lines.push_front("The saved choice is stale: " +
                                     display(diff::replicated_policy_stale_reason(model, review, groups->records)));
                    result->text = lines.join('\n');
                }
            }
            // Whether adoption would be admitted, with every acknowledgement it asks for given.
            try {
                (void)diff::prepare_replicated_policy_adoption(model, image, review, result->needed, &control);
            } catch (const ValidationError& e) {
                result->refusal = display(e.what());
            }
            result->review = std::move(review);
        },
        [self, serial, result](std::exception_ptr error, auto) {
            if (!self || serial != self->serial_)
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const TaskCancelled&) {
                    return;
                } catch (const std::exception& e) {
                    self->state_->setText("The review failed: " + display(e.what()));
                }
                return;
            }
            self->reviewed_ = result;
            self->details_->setPlainText(result->text);
            const auto name = display(result->linkage);
            if (!result->recorded) {
                self->banner_->set_error(false);
                self->banner_->set_message("The copies of " + name + " are compared separately. "
                                           "Review the group below before choosing Compare as one.");
                self->banner_->show();
            } else if (!result->current) {
                self->banner_->set_error(false);
                self->banner_->set_message(
                    "The saved choice for " + name +
                    " no longer matches the mapping or original. Review the group again or choose Compare separately.");
                self->banner_->show();
            }
            self->state_->setText(!result->refusal.isEmpty() ? "Cannot compare as one. " + result->refusal
                                  : result->recorded && result->current
                                      ? result->fingerprints == 1
                                            ? "The saved choice matches this review. Its fingerprints use the first "
                                              "form, which a rename makes stale: choose Refresh fingerprints."
                                            : "The saved choice matches this review."
                                      : "This group can be compared as one.");
            self->actions();
        });
}
void ReplicatedReviewDialog::actions()
{
    const auto info = session_.info();
    const bool editable = info.loaded && !session_.busy() && groups_ && info.generation == groups_->generation &&
                          session_.revision_epoch() == groups_->epoch;
    const auto needed = reviewed_ ? reviewed_->needed : ReplicatedPolicyAcknowledgements{};
    // Only what this review asks for is shown; a per-unit policy asks for nothing.
    address_->setVisible(needed.address_identity);
    scope_->setVisible(needed.runtime_scope);
    initialization_->setVisible(needed.initialization);
    destruction_->setVisible(needed.destruction);
    acknowledge_->setVisible(needed.address_identity || needed.runtime_scope || needed.initialization ||
                             needed.destruction);
    const bool acknowledged = (!needed.address_identity || address_->isChecked()) &&
                              (!needed.runtime_scope || scope_->isChecked()) &&
                              (!needed.initialization || initialization_->isChecked()) &&
                              (!needed.destruction || destruction_->isChecked());
    adopt_->setEnabled(editable && reviewed_ && reviewed_->review && reviewed_->refusal.isEmpty() &&
                       !(reviewed_->recorded && reviewed_->current) && acknowledged);
    withdraw_->setEnabled(editable && reviewed_ && reviewed_->recorded);
    refresh_->setEnabled(editable && context_.image &&
                         std::ranges::any_of(groups_->rows, [](const auto& row) { return row.recorded; }));
    readopt_->setEnabled(editable && context_.image && !planning_ &&
                         std::ranges::any_of(groups_->rows, [](const auto& row) { return row.recorded; }));
}
void ReplicatedReviewDialog::readopt()
{
    if (!readopt_->isEnabled() || !groups_)
        return;
    planning_ = true;
    banner_->hide();
    actions();
    const auto serial = ++readopt_serial_;
    const auto model = context_.revision;
    const auto image = context_.image;
    auto plan = std::make_shared<std::shared_ptr<const diff::ReplicatedReadoption>>();
    QPointer<ReplicatedReviewDialog> self(this);
    // The plan the person confirms is the one the session applies, so the edit is what the preview showed (D21).
    readopt_runner_->submit(
        [model, image, plan](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            *plan = std::make_shared<const diff::ReplicatedReadoption>(
                diff::plan_replicated_policy_readoption(model, image, &control));
        },
        [self, serial, plan](std::exception_ptr error, auto) {
            if (!self || serial != self->readopt_serial_)
                return;
            self->planning_ = false;
            self->actions();
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const TaskCancelled&) {
                    return;
                } catch (const std::exception& e) {
                    self->banner_->set_error(true);
                    self->banner_->set_message("The stale saved choices could not be reviewed: " + display(e.what()));
                    self->banner_->show();
                }
                return;
            }
            self->confirm_readoption(*plan);
        });
}
void ReplicatedReviewDialog::confirm_readoption(std::shared_ptr<const diff::ReplicatedReadoption> plan)
{
    if (!groups_ || !plan)
        return;
    const bool adoptable = plan->adopted() > 0;
    const auto lines = diff::replicated_readoption_lines(*plan, false);
    auto* preview = new QDialog(this);
    preview->setObjectName("replicatedReadoptPreview");
    preview->setWindowTitle("Re-adopt stale choices");
    preview->setAttribute(Qt::WA_DeleteOnClose);
    preview->resize(900, 520);
    auto* layout = new QVBoxLayout(preview);
    layout->setContentsMargins(ui::header_margins);
    layout->setSpacing(ui::spacing_row);
    auto* intro = new QLabel(adoptable
                                 ? "Each group with a saved choice is listed with its state. The ones marked "
                                   "\"would be re-adopted\" pass their review again with their saved home and "
                                   "statements, each after the groups it reads. Re-adopt applies them as one mapping "
                                   "edit, which you can undo. Use Save to write it to disk."
                             : plan->current_again()
                                 ? "No stale saved choice needs re-adopting: the ones marked \"current again\" match "
                                   "their saved choice again, so there is nothing to change. Each line gives the state."
                                 : "No stale saved choice passes its review again. Each line gives the reason.",
                             preview);
    intro->setTextFormat(Qt::PlainText);
    intro->setWordWrap(true);
    layout->addWidget(intro);
    auto* text = new QPlainTextEdit(preview);
    text->setObjectName("replicatedReadoptLines");
    text->setReadOnly(true);
    text->setLineWrapMode(QPlainTextEdit::NoWrap);
    QStringList shown;
    for (const auto& line : lines)
        shown.push_back(display(line));
    text->setPlainText(shown.join(QLatin1Char('\n')));
    layout->addWidget(text, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, preview);
    if (adoptable) {
        auto* confirm = buttons->addButton("Re-adopt", QDialogButtonBox::AcceptRole);
        confirm->setObjectName("replicatedReadoptConfirm");
        ui::set_primary(*confirm);
    }
    layout->addWidget(buttons);
    const auto generation = groups_->generation, epoch = groups_->epoch;
    connect(buttons, &QDialogButtonBox::rejected, preview, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, preview, [this, preview, plan, generation, epoch] {
        editing_ = true;
        session_.readopt_replicated_policies(plan, generation, epoch);
        preview->accept();
    });
    preview->open();
}
void ReplicatedReviewDialog::refresh()
{
    if (!refresh_->isEnabled() || !groups_)
        return;
    editing_ = true;
    session_.refresh_replicated_policies(groups_->generation, groups_->epoch);
}
void ReplicatedReviewDialog::adopt()
{
    if (!adopt_->isEnabled() || !reviewed_ || !reviewed_->review)
        return;
    ReplicatedPolicyAcknowledgements given{address_->isChecked(), initialization_->isChecked(),
                                           destruction_->isChecked(), scope_->isChecked()};
    wanted_ = reviewed_->group;
    editing_ = true;
    session_.adopt_replicated_policy(*reviewed_->review, given, reviewed_->generation, reviewed_->epoch);
}
void ReplicatedReviewDialog::withdraw()
{
    if (!withdraw_->isEnabled() || !reviewed_)
        return;
    wanted_ = reviewed_->group;
    editing_ = true;
    session_.withdraw_replicated_policy(reviewed_->group, reviewed_->generation, reviewed_->epoch);
}
} // namespace diffzilla::gui
