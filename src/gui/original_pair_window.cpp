#include "original_pair_window.hpp"
#include "settings_window.hpp"
#include "theme.hpp"
#include "diff_project.hpp"
#include "diff_chrome.hpp"
#include "function_diff_view.hpp"
#include "output_read_coordinator.hpp"
#include <QAction>
#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QVBoxLayout>
namespace diffzilla::gui
{
struct OriginalPairFrame {
    diff::OriginalPair pair;
};
namespace
{
QString score(const diff::Result& r, bool code = false)
{
    const auto value = code ? diff::code_only_score(r, false) : diff::strict_score(r, false);
    return value ? text(diff::format_percent(*value)) + "%" : QString("n/a");
}
} // namespace
OriginalPairWindow::OriginalPairWindow(std::shared_ptr<ProjectContext> context, ImageContextCapture source,
                                       diff::OriginalSelection target, diff::OriginalSelection base,
                                       std::function<void(Rva)> navigate, QWidget* parent)
    : QMainWindow(parent, Qt::Window), context_(std::move(context)), session_(context_->session()),
      source_(std::move(source)), target_(std::move(target)), base_(std::move(base)), navigate_(std::move(navigate)),
      runner_(std::make_unique<LatestTaskRunner>("original-pair"))
{
    setObjectName("originalPairWindow");
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle("diffzilla — Compare original symbols");
    resize(1400, 850);
    auto* central = new QWidget(this);
    setCentralWidget(central);
    auto* layout = new QVBoxLayout(central);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    auto* header = new HeaderBar(central);
    auto* header_layout = new QVBoxLayout(header);
    header_layout->setContentsMargins(ui::header_margins);
    header_layout->setSpacing(ui::spacing_compact);
    layout->addWidget(header);
    status_ = new QLabel(this);
    status_->setObjectName("originalPairStatus");
    status_->setWordWrap(true);
    status_->setTextFormat(Qt::PlainText);
    header_layout->addWidget(status_);
    score_ = new QLabel(this);
    score_->setObjectName("originalPairScore");
    score_->setWordWrap(true);
    score_->setTextFormat(Qt::PlainText);
    header_layout->addWidget(score_);
    auto* controls = new QHBoxLayout;
    controls->setSpacing(ui::spacing_row);
    header_layout->addLayout(controls);
    add_step_buttons(*controls, this, [this](bool forward) { difference(forward); }, "originalPairPreviousDifference", "originalPairNextDifference");
    show_target_ = new QPushButton("Show first in mapper", this);
    show_target_->setObjectName("originalPairShowTarget");
    show_base_ = new QPushButton("Show second in mapper", this);
    show_base_->setObjectName("originalPairShowBase");
    copy_ = new QPushButton("Copy as unified diff", this);
    copy_->setObjectName("originalPairCopyUnified");
    for (auto* button : {show_target_, show_base_, copy_})
        controls->addWidget(button);
    auto* settings=new QPushButton("Settings\u2026",this);settings->setObjectName("originalPairSettings");controls->addWidget(settings);
    connect(settings,&QPushButton::clicked,this,[this]{open_settings(session_,this);});
    controls->addStretch();
    auto* split = new QSplitter(Qt::Vertical, this);
    layout->addWidget(split, 1);
    FunctionDiffHost host;
    host.is_current = [this] { return current(); };
    host.suspended = [this] { return closing_; };
    host.row_changed = [this] { explain(); update_status(); };
    host.message = [this](const QString& message, int) { score_->setToolTip(message); };
    host.show_details = [split] { split->setSizes({1, 1}); };
    host.presentation_changed = [this](const QString&, bool) { explain(); update_status(); };
    view_ = new FunctionDiffView(std::move(host), split, FunctionDiffMode::OriginalPair);
    split->addWidget(view_);
    explain_ = new QPlainTextEdit(this);
    explain_->setObjectName("originalPairExplain");
    explain_->setReadOnly(true);
    explain_->setMaximumHeight(ui::tall_text_height);
    split->addWidget(explain_);
    split->setSizes({1, 0});
    split->handle(1)->setToolTip("Drag up to show the technical details.");
    connect(show_target_, &QPushButton::clicked, this, [this] { show_side(false); });
    connect(show_base_, &QPushButton::clicked, this, [this] { show_side(true); });
    connect(copy_, &QPushButton::clicked, this, &OriginalPairWindow::copy_unified_diff);
    connect(&session_, &Session::infoChanged, this, &OriginalPairWindow::update_status);
    connect(&session_, &Session::busyChanged, this, &OriginalPairWindow::update_status);
    connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, this, &OriginalPairWindow::update_status);
    const auto action = [&](const QKeySequence& key, auto callback) {
        auto* a = new QAction(this);
        a->setObjectName("originalPairShortcut_" + key.toString(QKeySequence::PortableText));
        a->setShortcut(key);
        addAction(a);
        connect(a, &QAction::triggered, this, callback);
    };
    action(QKeySequence(Qt::CTRL | Qt::Key_Up), [this] { difference(false); });
    action(QKeySequence(Qt::CTRL | Qt::Key_Down), [this] { difference(true); });
    action(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_C), [this] { copy_unified_diff(); });
    action(QKeySequence(Qt::Key_Escape), [this] { view_->clear_highlight(); });
    render();
}
OriginalPairWindow::~OriginalPairWindow()
{
    closing_ = true;
    disconnect(&session_, nullptr, this, nullptr);
    disconnect(&output_reads(), nullptr, this, nullptr);
    for (auto* child : findChildren<QObject*>())
        disconnect(child, nullptr, this, nullptr);
    view_->shutdown();
    runner_.reset();
}
bool OriginalPairWindow::current() const
{
    return !closing_ && !session_.busy() && frame_ && request_ == displayed_ && source_.revision.valid() &&
           source_.image && source_.epoch == session_.revision_epoch() &&
           source_.generation == session_.info().generation &&
           source_.revision.root() == native_path(session_.info().root);
}
void OriginalPairWindow::render()
{
    const auto request = ++request_;
    runner_->cancel();
    if (!source_.problem.isEmpty() || !source_.image) {
        status_->setText(source_.problem.isEmpty() ? "Attach the original image first" : source_.problem);
        return;
    }
    auto frame = std::make_shared<OriginalPairFrame>();
    const auto revision = source_.revision;
    const auto image = source_.image;
    const auto target = target_, base = base_;
    QPointer<OriginalPairWindow> self(this);
    update_status();
    runner_->submit(
        [frame, revision, image, target, base](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            auto options = diff::configured_options(revision.diff_configuration());
            options.toolchain = revision.toolchain();
            options.row_limit = 8192;
            frame->pair = diff::compare_original_pair(revision, *image, target, base, {}, options, false, &control);
        },
        [self, frame, request](std::exception_ptr error, auto) {
            if (!self || self->closing_ || request != self->request_)
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const TaskCancelled&) {
                    return;
                } catch (const std::exception& e) {
                    self->score_->setText("Comparison unavailable: " + text(e.what()));
                    ui::set_text_tone(*self->score_, ui::TextTone::Error);
                }
                self->displayed_ = request;
                self->update_status();
                return;
            }
            self->frame_ = frame;
            self->displayed_ = request;
            const auto& pair = frame->pair;
            self->view_->set_side_titles("First, " + text(pair.target.name).left(256),
                                         "Second, " + text(pair.base.name).left(256));
            FunctionDiffFrame shown;
            shown.original = std::shared_ptr<const diff::SymbolInput>(frame, &pair.target);
            shown.yours = std::shared_ptr<const diff::SymbolInput>(frame, &pair.base);
            shown.result = std::shared_ptr<const diff::Result>(frame, &pair.result);
            self->view_->install(std::move(shown), true);
            const auto& result = diff::scored_result(pair.result);
            auto message = text(pair.target.name).left(256) + " ↔ " + text(pair.base.name).left(256) +
                           " · Match " + score(pair.result) + " · Code only " + score(pair.result, true);
            if (result.bytes_match_size_unknown)
                message += " \u00b7 " + state_label("bytes-match");
            else if (!result.extent_confirmed)
                message += " \u00b7 size unconfirmed";
            if (!result.complete)
                message += " · comparison unfinished";
            self->score_->setToolTip(QString("Showing %1 of %2 rows.").arg(self->view_->row_count()).arg(pair.result.row_count));
            self->score_->setText(message);
            self->explain();
            self->update_status();
        });
}
void OriginalPairWindow::update_status()
{
    auto message = source_.source == DiffTargetSource::Saved ? QString("Saved mapping") : QString("Applied mapping");
    if (frame_ && !current())
        message += " · " + QString(output_reads().building() ? "build in progress"
                                   : session_.busy()         ? "mapping operation in progress"
                                                             : "mapping changed; reopen to compare again");
    else if (!frame_ && request_ != displayed_)
        message += " · comparing";
    status_->setText(message);
    const auto row = view_->selection().row();
    const bool valid = current() && row >= 0 && row < view_->row_count();
    show_target_->setEnabled(valid && view_->projected_rows()[static_cast<std::size_t>(row)].target.has_value());
    show_base_->setEnabled(valid && view_->projected_rows()[static_cast<std::size_t>(row)].base.has_value());
    for(auto* button:{show_target_,show_base_})button->setToolTip(button->isEnabled()?QString("Show this row in the mapper."):QString("Choose a row with bytes on this side while the comparison is current."));
    copy_->setEnabled(frame_ && view_->row_count() > 0);
}
void OriginalPairWindow::show_side(bool base)
{
    if (!current())
        return;
    const auto row = view_->selection().row();
    if (row < 0 || row >= view_->row_count())
        return;
    const auto& value = view_->projected_rows()[static_cast<std::size_t>(row)];
    const auto& line = base ? value.base : value.target;
    if (!line)
        return;
    const auto address = (base ? frame_->pair.base.address : frame_->pair.target.address) + line->offset;
    const auto image_base = std::uint64_t(source_.image->image_base());
    if (address >= image_base && address - image_base < source_.image->image_size() && navigate_)
        navigate_(Rva{static_cast<std::uint32_t>(address - image_base)});
}
void OriginalPairWindow::explain()
{
    if (!frame_) {
        explain_->clear();
        return;
    }
    const auto& r = frame_->pair.result;
    QStringList lines;
    lines.push_back(QString("Both sides are read from the original image%1, with the project's diff criteria. "
                            "Masks and your objects do not apply.")
                        .arg(frame_->pair.compiler_bytes ? " as compiler-preimage bytes" : ""));
    for (const auto& s : r.diagnostics)
        lines.push_back(text(s));
    for (const auto& s : r.annotations)
        lines.push_back(text(diff::annotation_text(s)));
    const auto row = view_->selection().row();
    if (row >= 0 && row < view_->row_count())
        lines += view_->row_lines(row);
    explain_->setPlainText(pane_text(lines.join('\n'), 256 * 1024));
}
void OriginalPairWindow::difference(bool forward)
{
    view_->next_difference(forward);
}
void OriginalPairWindow::copy_unified_diff()
{
    view_->copy_unified_diff();
}
} // namespace diffzilla::gui
