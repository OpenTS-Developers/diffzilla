#include "build_panel.hpp"
#include "build_approval_settings.hpp"
#include "gui/build_diagnostics.hpp"
#include "gui/diff_chrome.hpp"
#include "gui/theme.hpp"
#include "image_locations.hpp"
#include "final_outputs.hpp"
#include "output_read_coordinator.hpp"
#include "settings_path_choice.hpp"
#include "source_change_plan.hpp"
#include "source_change_watcher.hpp"
#include <QAction>
#include <QApplication>
#include <QButtonGroup>
#include <QClipboard>
#include <QGuiApplication>
#include <QStyle>
#include <QStyleOptionFocusRect>
#include <QCheckBox>
#include <QCryptographicHash>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLockFile>
#include <QMenu>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRadioButton>
#include <QSignalBlocker>
#include <QStringDecoder>
#include <QTabWidget>
#include <QTextCursor>
#include <QTime>
#include <QTimer>
#include <QToolButton>
#include <QUuid>
#include <QVBoxLayout>
#include <algorithm>
#include <chrono>
#include <exception>
#include <iterator>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <utility>
namespace diffzilla::gui
{
namespace
{
namespace fs = std::filesystem;
void need(bool good, const char* message)
{
    if (!good)
        throw std::invalid_argument(message);
}
fs::path native_path(const QString& value)
{
#ifdef _WIN32
    return fs::path(value.toStdWString());
#else
    return fs::path(value.toUtf8().toStdString());
#endif
}
QString text(const fs::path& path)
{
#ifdef _WIN32
    return QString::fromStdWString(path.native());
#else
    return QString::fromUtf8(path.native());
#endif
}
QString qtext(std::string_view value) { return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size())); }
std::string bytes(const QString& value)
{
    const auto raw = value.toUtf8();
    return {raw.constData(), static_cast<std::size_t>(raw.size())};
}
QString error_text(std::exception_ptr error)
{
    try {
        if (error)
            std::rethrow_exception(error);
    } catch (const std::exception& e) {
        return QString::fromUtf8(e.what()).left(4096);
    } catch (...) {
        return "Unknown build failure";
    }
    return {};
}
std::shared_ptr<build::LocalCommandApprovals> local_registry(const QString& root)
{
    static std::map<QString, std::weak_ptr<build::LocalCommandApprovals>> registries;
    auto& weak = registries[root];
    auto registry = weak.lock();
    if (!registry) {
        registry = std::make_shared<build::LocalCommandApprovals>();
        weak = registry;
    }
    for (auto it = registries.begin(); it != registries.end();)
        if (it->second.expired())
            it = registries.erase(it);
        else
            ++it;
    return registry;
}
QString lock_key(const fs::path& path)
{
    auto canonical = QFileInfo(text(path)).canonicalFilePath();
    need(!canonical.isEmpty(), "Build directory is not available");
#ifdef _WIN32
    canonical = canonical.toCaseFolded();
#endif
    return QString::fromLatin1(QCryptographicHash::hash(canonical.toUtf8(), QCryptographicHash::Sha256).toHex());
}
std::optional<fs::path> placeholder_path(std::span<const build::PlaceholderValue> values, std::string_view name)
{
    for (const auto& value : values)
        if (value.name == name && value.value)
            return fs::path(std::u8string(value.value->begin(), value.value->end()));
    return {};
}
QString run_in_folder(const QString& root, const std::string& run_in)
{
    try {
        return QDir::toNativeSeparators(
            text(resolve_settings_path(native_path(root), run_in.empty() ? "." : run_in).lexically_normal()));
    } catch (const std::exception&) {
        return qtext(run_in);
    }
}
const QString cancel_tip = "Stops the command and the processes it started. The command stays approved.";
} // namespace

// What Build runs for the open object: the command and its folder on one framed line, each cut in the middle when
// the panel is narrow. text() is the command, a line break, and "in" with the folder. A problem shows as wrapped text.
class BuildCommandLine final : public QLabel
{
  public:
    explicit BuildCommandLine(QWidget* parent) : QLabel(parent)
    {
        setTextFormat(Qt::PlainText);
        // The right mouse button and the context-menu key open the menu; Tab reaches the strip for the key.
        setFocusPolicy(Qt::TabFocus);
        setContextMenuPolicy(Qt::ActionsContextMenu);
        const auto add_copy = [this](const char* name, const QString& label, const QString* value) {
            auto* action = new QAction(label, this);
            action->setObjectName(name);
            connect(action, &QAction::triggered, this, [value] { QGuiApplication::clipboard()->setText(*value); });
            addAction(action);
            return action;
        };
        copy_command_ = add_copy("diffBuildCopyCommand", "Copy command", &command_);
        copy_folder_ = add_copy("diffBuildCopyFolder", "Copy folder", &folder_);
        set_message({});
    }
    void set_command(const QString& command, const QString& folder)
    {
        command_ = command;
        folder_ = folder;
        copy_command_->setEnabled(!command_.isEmpty());
        copy_folder_->setEnabled(!folder_.isEmpty());
        shows_command_ = true;
        setWordWrap(false);
        setContentsMargins(ui::code_block_margins);
        setText(command + "\nin " + folder);
        updateGeometry();
        update();
    }
    void set_message(const QString& message)
    {
        command_.clear();
        folder_.clear();
        copy_command_->setEnabled(false);
        copy_folder_->setEnabled(false);
        shows_command_ = false;
        setWordWrap(true);
        setContentsMargins(ui::flush_margins);
        setText(message);
        updateGeometry();
        update();
    }
    QSize sizeHint() const override
    {
        if (!shows_command_)
            return QLabel::sizeHint();
        const QFontMetrics code(ui::code_font());
        return QSize(code.horizontalAdvance(command_ + "  " + folder_), std::max(code.height(), fontMetrics().height()))
            .grownBy(contentsMargins());
    }
    QSize minimumSizeHint() const override
    {
        if (!shows_command_)
            return QLabel::minimumSizeHint();
        return {0, sizeHint().height()};
    }

  protected:
    void paintEvent(QPaintEvent* event) override
    {
        if (!shows_command_) {
            QLabel::paintEvent(event);
            return;
        }
        QPainter painter(this);
        paint_code_block(painter, rect());
        const auto& colors = ui::colors();
        const auto area = contentsRect();
        const auto code = ui::code_font();
        const QFontMetrics code_metrics(code), label_metrics(font());
        const QString runs = "Runs", in = "in";
        const int runs_width = label_metrics.horizontalAdvance(runs), in_width = label_metrics.horizontalAdvance(in);
        const int room = std::max(0, area.width() - runs_width - in_width - 2 * ui::spacing_row - ui::spacing_section);
        const int command_need = code_metrics.horizontalAdvance(command_);
        const int folder_need = code_metrics.horizontalAdvance(folder_);
        int command_width = command_need, folder_width = folder_need;
        // The command comes first; the folder keeps at least two fifths of the room when both are long.
        if (command_need + folder_need > room) {
            folder_width = std::min(folder_need, std::max(room * 2 / 5, room - command_need));
            command_width = room - folder_width;
        }
        const int baseline = area.top() + (area.height() - code_metrics.height()) / 2 + code_metrics.ascent();
        int x = area.left();
        const auto draw = [&](const QString& value, const QFont& face, const QColor& color, int width, int gap) {
            painter.setFont(face);
            painter.setPen(color);
            painter.drawText(QPoint(x, baseline), QFontMetrics(face).elidedText(value, Qt::ElideMiddle, width));
            x += width + gap;
        };
        draw(runs, font(), colors.text_muted, runs_width, ui::spacing_row);
        draw(command_, code, colors.text, command_width, ui::spacing_section);
        draw(in, font(), colors.text_muted, in_width, ui::spacing_row);
        draw(folder_, code, colors.text_secondary, folder_width, 0);
        if (hasFocus()) {
            QStyleOptionFocusRect option;
            option.initFrom(this);
            option.rect = rect();
            style()->drawPrimitive(QStyle::PE_FrameFocusRect, &option, &painter, this);
        }
    }

  private:
    QAction *copy_command_ = nullptr, *copy_folder_ = nullptr;
    QString command_, folder_;
    bool shows_command_ = false;
};
struct BuildRunState {
    struct Chunk {
        detail::ProcessStream stream;
        std::string bytes;
    };
    std::mutex mutex;
    std::vector<Chunk> chunks;
    std::size_t queued = 0;
    std::uint64_t dropped = 0;
    std::uint64_t display_dropped = 0, display_trimmed = 0;
    std::optional<detail::ProcessResult> result;
    std::exception_ptr error;
    bool done = false;
    bool keep_failure_message = false;
    QStringDecoder out{QStringConverter::System}, err{QStringConverter::System};
    bool out_cr = false, err_cr = false;
    void append(const detail::ProcessOutput& output)
    {
        std::lock_guard lock(mutex);
        constexpr std::size_t budget = 256 * 1024;
        auto bytes = output.bytes;
        if (bytes.size() > budget) {
            dropped += bytes.size() - budget;
            bytes.remove_prefix(bytes.size() - budget);
        }
        while (!chunks.empty() && (queued + bytes.size() > budget || chunks.size() >= 256)) {
            queued -= chunks.front().bytes.size();
            dropped += chunks.front().bytes.size();
            chunks.erase(chunks.begin());
        }
        chunks.push_back({output.stream, std::string(bytes)});
        queued += bytes.size();
    }
};
struct SourceScanState {
    std::mutex mutex;
    std::shared_ptr<const build::SourceWatchIndex> index;
    std::string error;
};

void forget_build_approvals(const QString& project_root)
{
    SettingsApprovalStore store;
    auto approvals = build_approvals(store, project_root);
    std::exception_ptr failure;
    try {
        approvals.forget_all(bytes(QUuid::createUuid().toString(QUuid::WithoutBraces)));
    } catch (...) {
        failure = std::current_exception();
    }
    // Builds that are running stop even when the settings could not be written.
    local_registry(project_root)->revoke_all();
    for (auto* widget : QApplication::allWidgets())
        if (auto* panel = qobject_cast<BuildPanel*>(widget); panel && panel->root_ == project_root)
            panel->approvals_forgotten();
    if (failure)
        std::rethrow_exception(failure);
}

BuildPanel::BuildPanel(QString root, std::function<bool()> ready, QWidget* parent)
    : QWidget(parent), root_(std::move(root)), ready_(std::move(ready)), approvals_(local_registry(root_))
{
    setObjectName("diffBuildPanel");
    connect(this, &BuildPanel::activeChanged, &output_reads(),
            [this](bool active) { output_reads().set_build_active(this, active); });
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::compact_margins);
    layout->setSpacing(ui::spacing_row);

    auto* controls = new QHBoxLayout;
    auto* split = new QHBoxLayout;
    split->setSpacing(0);
    run_ = new QPushButton("Build", this);
    run_->setObjectName("runDiffBuild");
    run_menu_ = new QToolButton(this);
    ui::set_primary_split(*run_, *run_menu_);
    run_menu_->setArrowType(Qt::DownArrow);
    run_menu_->setPopupMode(QToolButton::InstantPopup);
    run_menu_->setObjectName("diffBuildMenu");
    run_menu_->setToolTip("Build the open object, build everything, or set up the build commands.");
    run_menu_->setAccessibleName("Build options");
    auto* menu = new QMenu(run_menu_);
    menu->setObjectName("diffBuildMenuList");
    build_object_action_ = menu->addAction("Build the open object");
    build_object_action_->setObjectName("diffBuildObjectAction");
    build_object_action_->setShortcut(QKeySequence(Qt::Key_F7));
    build_object_action_->setShortcutContext(Qt::WidgetShortcut);
    build_everything_action_ = menu->addAction("Build everything");
    build_everything_action_->setObjectName("diffBuildEverythingAction");
    build_everything_action_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_F7));
    build_everything_action_->setShortcutContext(Qt::WidgetShortcut);
    menu->addSeparator();
    auto* set_up_action = menu->addAction("Set up build commands…");
    set_up_action->setObjectName("diffBuildSetUpAction");
    // The menu repeats the Object menu's build entries.
    build_object_action_->setProperty("workspaceActionAlias", QString("diffBuildNow"));
    build_everything_action_->setProperty("workspaceActionAlias", QString("diffBuildEverything"));
    set_up_action->setProperty("workspaceActionAlias", QString("diffBuildSetUp"));
    run_menu_->setMenu(menu);
    split->addWidget(run_);
    split->addWidget(run_menu_);
    controls->addLayout(split);
    cancel_ = new QPushButton("Cancel", this);
    cancel_->setObjectName("cancelDiffBuild");
    controls->addWidget(cancel_);
    on_change_ = new QCheckBox("Build when a source file changes", this);
    on_change_->setObjectName("buildOnSourceChange");
    controls->addWidget(on_change_);
    controls->addStretch();
    set_up_ = new QPushButton("Set up…", this);
    set_up_->setObjectName("setUpDiffBuild");
    set_up_->setToolTip("Opens Build commands: the commands, Run in, where they are saved, and approvals.");
    controls->addWidget(set_up_);
    layout->addLayout(controls);

    line_ = new BuildCommandLine(this);
    line_->setObjectName("diffBuildLine");
    layout->addWidget(line_);

    // No command yet: the Build one object field of the setup window, in a group under the buttons.
    auto* strip_box = new QGroupBox(this);
    strip_ = strip_box;
    strip_->setObjectName("diffBuildSetupStrip");
    auto* strip = new QGridLayout(strip_);
    strip->setHorizontalSpacing(ui::spacing_group);
    strip->setVerticalSpacing(ui::spacing_row);
    strip->setColumnStretch(1, 1);
    strip_hint_ = new QLabel("No build command yet. Type the command that builds one object.", strip_);
    strip_hint_->setObjectName("diffBuildSetupHint");
    strip_hint_->setTextFormat(Qt::PlainText);
    strip_hint_->setWordWrap(true);
    strip_hint_->setFont(ui::bold_font(strip_hint_->font()));
    ui::set_text_tone(*strip_hint_, ui::TextTone::Secondary);
    strip->addWidget(strip_hint_, 0, 0, 1, 3);
    strip->addWidget(new QLabel("Command", strip_), 1, 0);
    strip_command_ = new QLineEdit(strip_);
    strip_command_->setObjectName("diffBuildSetupCommand");
    strip_command_->setFont(ui::code_font());
    strip_command_->setMaxLength(32000);
    strip_command_->setPlaceholderText("Such as: nmake {object_rel}");
    strip_command_->setToolTip("Runs through cmd.exe in Run in. {object_id}, {object_name}, {object}, {object_rel}, "
                               "{source}, {source_rel} and {source_noext} are replaced for the open object.");
    strip->addWidget(strip_command_, 1, 1);
    auto* more = new QPushButton("More options…", strip_);
    more->setObjectName("diffBuildSetupMore");
    more->setToolTip("Opens Build commands with this command in Build one object.");
    strip->addWidget(more, 1, 2);
    strip->addWidget(new QLabel("Run in", strip_), 2, 0);
    strip_run_in_ = new QLineEdit(strip_);
    strip_run_in_->setObjectName("diffBuildSetupRunIn");
    strip_run_in_->setPlaceholderText("Project folder");
    strip_run_in_->setMaxLength(4096);
    strip->addWidget(strip_run_in_, 2, 1);
    auto* choose = new QPushButton("Choose…", strip_);
    choose->setObjectName("diffBuildSetupRunInChoose");
    strip->addWidget(choose, 2, 2);
    match_widths({more, choose});
    // A refused field: its reason, under the fields.
    strip_problem_ = new QLabel(strip_);
    strip_problem_->setObjectName("diffBuildSetupProblem");
    strip_problem_->setTextFormat(Qt::PlainText);
    strip_problem_->setWordWrap(true);
    strip->addWidget(strip_problem_, 3, 1, 1, 2);
    // What the command runs for the open object, or why it cannot run yet.
    strip_preview_label_ = new QLabel("Preview", strip_);
    strip_preview_label_->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    strip->addWidget(strip_preview_label_, 4, 0, Qt::AlignTop);
    strip_preview_ = new QLabel(strip_);
    strip_preview_->setObjectName("diffBuildSetupPreview");
    strip_preview_->setTextFormat(Qt::PlainText);
    strip_preview_->setWordWrap(true);
    strip_preview_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    strip_preview_->setFont(ui::code_font());
    strip->addWidget(strip_preview_, 4, 1, 1, 2);
    auto* save_in = new QHBoxLayout;
    save_in->setSpacing(ui::spacing_section);
    strip_this_machine_ = new QRadioButton("This machine (.local/diff.toml)", strip_);
    strip_this_machine_->setObjectName("diffBuildSetupThisMachine");
    strip_shared_ = new QRadioButton("Shared with the project (diff.toml)", strip_);
    strip_shared_->setObjectName("diffBuildSetupShared");
    auto* save_group = new QButtonGroup(strip_);
    save_group->addButton(strip_this_machine_);
    save_group->addButton(strip_shared_);
    strip_this_machine_->setChecked(true);
    save_in->addWidget(strip_this_machine_);
    save_in->addWidget(strip_shared_);
    save_in->addStretch();
    strip->addWidget(new QLabel("Save in", strip_), 5, 0);
    strip->addLayout(save_in, 5, 1, 1, 2);
    strip_->hide();
    layout->addWidget(strip_);
    connect(strip_command_, &QLineEdit::textChanged, this, [this] { update_strip(); });
    connect(strip_run_in_, &QLineEdit::textChanged, this, [this] { update_strip(); });
    connect(strip_command_, &QLineEdit::returnPressed, this, &BuildPanel::run);
    connect(more, &QPushButton::clicked, this, [this] { open_setup_at(BuildSetupField::OneObject); });
    connect(choose, &QPushButton::clicked, this, [this] {
        QPointer<BuildPanel> self(this);
        QString start = root_;
        if (!strip_run_in_->text().isEmpty())
            start = run_in_folder(root_, bytes(strip_run_in_->text()));
        const auto chosen = directory_picker_ ? directory_picker_(start)
                                              : QFileDialog::getExistingDirectory(this, "Choose Run in", start);
        if (!self || chosen.isEmpty())
            return;
        const auto relative = QDir(root_).relativeFilePath(chosen);
        strip_run_in_->setText(relative == "." ? QString{}
                               : QDir::isAbsolutePath(relative) ? QDir::fromNativeSeparators(chosen)
                                                                : relative);
    });

    status_ = new QLabel(this);
    status_->setObjectName("diffBuildStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    output_ = new QPlainTextEdit(this);
    output_->setObjectName("diffBuildOutput");
    output_->setReadOnly(true);
    output_->setUndoRedoEnabled(false);
    output_->setLineWrapMode(QPlainTextEdit::NoWrap);
    output_->setFont(ui::code_font());
    output_->setPlaceholderText("Build output appears here.");
    output_->setMaximumBlockCount(4000);
    auto* output_tabs = new QTabWidget(this);
    output_tabs->setObjectName("buildOutputTabs");
    diagnostics_ = new BuildDiagnosticPane(this);
    output_tabs->addTab(output_, "Output");
    output_tabs->addTab(diagnostics_, "Issues");
    connect(diagnostics_, &BuildDiagnosticPane::countChanged, output_tabs, [output_tabs](int count) {
        output_tabs->setTabText(1, count ? QString("Issues (%1)").arg(count) : QString("Issues"));
    });
    layout->addWidget(output_tabs, 1);
    timer_ = new QTimer(this);
    timer_->setInterval(40);
    connect(timer_, &QTimer::timeout, this, &BuildPanel::poll);
    connect(run_, &QPushButton::clicked, this, &BuildPanel::run);
    connect(build_object_action_, &QAction::triggered, this, &BuildPanel::run);
    connect(build_everything_action_, &QAction::triggered, this, &BuildPanel::run_everything);
    connect(set_up_action, &QAction::triggered, this, &BuildPanel::open_setup);
    connect(cancel_, &QPushButton::clicked, this, &BuildPanel::cancel);
    connect(set_up_, &QPushButton::clicked, this, &BuildPanel::open_setup);
    // Editors save in bursts; act once the sources have been quiet.
    source_quiet_ = new QTimer(this);
    source_quiet_->setSingleShot(true);
    // A file that a tool writes again is short or empty for a moment. That is not another version of it.
    source_during_timer_ = new QTimer(this);
    source_during_timer_->setSingleShot(true);
    source_during_timer_->setInterval(100);
    connect(source_during_timer_, &QTimer::timeout, this, &BuildPanel::check_changes_during_build);
    connect(source_quiet_, &QTimer::timeout, this, &BuildPanel::act_on_source_changes);
    connect(on_change_, &QCheckBox::toggled, this, &BuildPanel::set_source_watch);
    connect(this, &BuildPanel::finished, this, &BuildPanel::after_build);
    update_actions();
}
QSize BuildPanel::minimumSizeHint() const
{
    return QWidget::minimumSizeHint().expandedTo(QSize(ui::build_panel_min_width, ui::build_panel_min_height));
}
BuildPanel::~BuildPanel()
{
    timer_->stop();
    source_watcher_.reset();
    for (auto& worker : source_threads_)
        worker.thread.request_stop();
    source_threads_.clear();
    if (worker_.joinable()) {
        worker_.request_stop();
        approvals_->revoke_all();
        worker_.join();
    }
    release_locks();
}
const build::SharedBuildUnit* BuildPanel::open_object() const
{
    return project_ready_ && project_.unit ? &*project_.unit : nullptr;
}
QString BuildPanel::status_text() const { return status_->text(); }
std::optional<FirstBuildError> BuildPanel::first_error() const
{
    return exit_code_failure_ ? diagnostics_->first_error() : std::nullopt;
}
QString BuildPanel::output_text() const { return output_->toPlainText(); }
std::optional<std::string> BuildPanel::open_unit() const
{
    if (const auto* unit = open_object()) return unit->id;
    return {};
}
std::optional<fs::path> BuildPanel::source_file(QString* problem) const
{
    const auto* object = open_object();
    if (!object) {
        if (problem)
            *problem = "No object is open.";
        return {};
    }
    const auto values = build::placeholder_values(project_.configuration, native_path(root_), object);
    for (const auto& value : values)
        if (value.name == "{source}") {
            if (value.value)
                return fs::path(std::u8string(value.value->begin(), value.value->end()));
            if (problem)
                *problem = "No source file: " + qtext(value.reason) + ".";
        }
    return {};
}
void BuildPanel::set_object_list(std::function<std::vector<BuildSetupObject>()> objects) { objects_ = std::move(objects); }
void BuildPanel::set_project_context(BuildProjectContext context)
{
    const bool changed = !project_ready_ || context.configuration.digest() != project_.configuration.digest() ||
                         context.project_epoch != project_.project_epoch;
    project_ = std::move(context);
    if (!project_ready_ && status_->text() == "The project is still loading.")
        status_->clear();
    project_ready_ = true;
    if (changed && strip_->isVisible() && !strip_command_->hasFocus() && strip_command_->text().isEmpty()) {
        const QSignalBlocker blocker(strip_run_in_);
        strip_run_in_->setText(qtext(project_.configuration.run_in()));
    }
    // Save and build: build once the project has the saved settings. The session may write them in its own
    // form, so the build settings are compared, not the files.
    // With an object open at the save, wait until the open object is read again for the new settings.
    const bool object_ready = !build_after_save_object_ || project_.unit;
    if (build_after_save_ && project_.generation > build_after_save_generation_ && project_.stable && object_ready) {
        const bool saved = same_diff_build_settings(project_.configuration, *build_after_save_);
        build_after_save_.reset();
        if (saved)
            QTimer::singleShot(0, this, [self = QPointer<BuildPanel>(this), action = build_after_save_action_] {
                if (self)
                    self->build(action);
            });
    }
    update_actions();
}
void BuildPanel::update_actions()
{
    const auto* object = open_object();
    const auto label = object ? qtext(build::build_object_label(*object, project_.configuration)) : QString{};
    run_->setText(object ? "Build " + label : QString("Build everything"));
    const bool idle = !active_ && !asking_;
    run_->setEnabled(idle && project_ready_);
    run_menu_->setEnabled(idle && project_ready_);
    run_->setToolTip(!project_ready_ ? QString("The project is still loading.")
                     : active_       ? QString("A build is running. Cancel stops it.")
                     : asking_       ? QString("Answer the question about the command first.")
                     : object        ? QString("Builds %1, the object open on the Object or Symbol page (F7).").arg(label)
                                     : QString("No object is open, so Build runs Build everything (F7)."));
    build_object_action_->setText(object ? "Build " + label : QString("Build the open object"));
    build_object_action_->setEnabled(object != nullptr);
    build_object_action_->setToolTip(object ? QString{} : QString("Open an object on the Object or Symbol page."));
    cancel_->setEnabled(active_);
    cancel_->setToolTip(active_ ? cancel_tip : QString("No build is running."));
    ui::set_text_tone(*status_, state_ && state_->keep_failure_message && !active_ ? ui::TextTone::Error
                                                                                   : ui::TextTone::Default);
    if (on_change_->isChecked() && source_watch_settled() && source_watch_key() != std::optional(source_key_))
        stop_source_watch("Build when a source file changes stopped: the command, the open object or its approval "
                          "changed.");
    QString watch_problem;
    const bool can_watch = source_watch_possible(watch_problem);
    on_change_->setEnabled(!asking_ && (on_change_->isChecked() || can_watch));
    on_change_->setToolTip(on_change_->isChecked() || can_watch
                               ? QString("Runs the approved command when the open object's source, or a header it "
                                         "includes, changes.")
                               : watch_problem);
    update_line();
}
void BuildPanel::update_line()
{
    const auto* object = open_object();
    const auto& configuration = project_.configuration;
    const auto commands = build::build_commands(configuration, object);
    const bool any = commands.object_only || commands.one_object || commands.everything;
    strip_->setVisible(project_ready_ && !any);
    line_->setVisible(project_ready_ && any);
    if (!project_ready_) {
        if (status_->text().isEmpty())
            status_->setText("The project is still loading.");
        return;
    }
    if (!any) {
        line_->set_message({});
        const bool earlier = !configuration.build_commands().empty() || earlier_commands_found();
        strip_hint_->setText(earlier ? "No build command yet. Set up… shows a command saved by an earlier version, "
                                       "or type the command that builds one object."
                                     : "No build command yet. Type the command that builds one object.");
        update_strip();
        return;
    }
    const auto choice = build::select_build_command(commands, object != nullptr, build::BuildAction::OpenObject);
    if (!choice.selected) {
        line_->set_message(qtext(choice.problem));
        line_->setToolTip({});
        ui::set_text_tone(*line_, ui::TextTone::Warning);
        return;
    }
    const auto& selected = *choice.selected;
    const auto* filler = selected.uses_object ? object : nullptr;
    const auto values = build::placeholder_values(configuration, native_path(root_), filler);
    const auto label = filler ? build::build_object_label(*filler, configuration) : std::string{};
    const auto expanded = build::expand_build_command(selected.command.text, values, label, selected.slot);
    if (!expanded.line) {
        line_->set_message(qtext(expanded.problem));
        line_->setToolTip({});
        ui::set_text_tone(*line_, ui::TextTone::Warning);
        return;
    }
    const auto command = qtext(*expanded.line), folder = run_in_folder(root_, configuration.run_in());
    line_->set_command(command, folder);
    ui::set_text_tone(*line_, ui::TextTone::Default);
    // The whole line, which the panel may cut, and where the command comes from.
    line_->setToolTip(QString("%1\nin %2\n%3, from %4.")
                          .arg(command, folder, qtext(build::build_command_slot_label(selected.slot)),
                               build_command_source_text(selected.command.source)));
}
bool BuildPanel::earlier_commands_found() const
{
    if (earlier_checked_root_ != root_) {
        earlier_checked_root_ = root_;
        SettingsApprovalStore store;
        const auto approvals = build_approvals(store, root_);
        if (store.value(approvals.group() + "/earlierOffered"))
            earlier_found_ = false;
        else {
            const auto earlier = read_earlier_build_commands(root_);
            earlier_found_ = earlier.project || !earlier.objects.empty();
        }
    }
    return earlier_found_;
}
void BuildPanel::update_strip()
{
    const auto value = strip_command_->text();
    auto problem = build_command_refusal(value);
    QString run_in_problem = settings_path_problem(strip_run_in_->text(),
                                                   strip_shared_->isChecked() ? DiffSettingsFile::Shared
                                                                              : DiffSettingsFile::ThisMachine);
    strip_command_->setProperty("invalidInput", !problem.isEmpty());
    strip_command_->update();
    strip_run_in_->setProperty("invalidInput", !run_in_problem.isEmpty());
    strip_run_in_->update();
    if (problem.isEmpty())
        problem = run_in_problem;
    strip_problem_->setText(problem);
    ui::set_text_tone(*strip_problem_, ui::TextTone::Error);
    strip_problem_->setVisible(!problem.isEmpty());
    strip_preview_->clear();
    const bool previewed = problem.isEmpty() && !value.isEmpty() && project_ready_;
    strip_preview_label_->setVisible(previewed);
    strip_preview_->setVisible(previewed);
    if (!previewed)
        return;
    const auto* object = open_object();
    const auto& configuration = project_.configuration;
    const auto root = native_path(root_);
    const auto preview = build::preview_build_command(
        bytes(value), build::BuildCommandSlot::OneObject, bytes(strip_run_in_->text()), configuration, root, object,
        build::live_build_file_system(configuration.build_environment(), root));
    if (!preview.expanded.line) {
        strip_preview_->setText(qtext(preview.expanded.problem));
        ui::set_text_tone(*strip_preview_, ui::TextTone::Warning);
        return;
    }
    QString found;
    switch (preview.program.place) {
    case build::ProgramPlace::RunIn: found = " (in Run in)"; break;
    case build::ProgramPlace::Path: found = " (on PATH)"; break;
    case build::ProgramPlace::NotFound: found = " (" + qtext(preview.program.word) + " was not found in Run in or on PATH)"; break;
    default: break;
    }
    strip_preview_->setText((object ? "Runs for " + qtext(build::build_object_label(*object, configuration)) + ": "
                                    : QString("Runs: ")) +
                            qtext(*preview.expanded.line) + found);
    ui::set_text_tone(*strip_preview_, preview.program.place == build::ProgramPlace::NotFound ? ui::TextTone::Warning
                                                                                               : ui::TextTone::Secondary);
}
std::optional<DiffConfiguration> BuildPanel::save_strip()
{
    update_strip();
    if (!strip_problem_->text().isEmpty()) {
        status_->setText(strip_problem_->text());
        return {};
    }
    if (!project_.editable) {
        status_->setText("The project is busy. Build again when the edit has finished.");
        return {};
    }
    const auto& configuration = project_.configuration;
    DiffBuildSetup setup;
    setup.run_in = bytes(strip_run_in_->text());
    setup.object_command = bytes(strip_command_->text());
    setup.command = configuration.command();
    setup.timeout_minutes = configuration.build_timeout_minutes();
    setup.environment = configuration.build_environment();
    try {
        auto next = with_diff_build_setup(
            configuration, setup, strip_shared_->isChecked() ? DiffSettingsFile::Shared : DiffSettingsFile::ThisMachine);
        SettingsApprovalStore store;
        auto approvals = build_approvals(store, root_);
        approvals.approve("object_command", next.object_command(), next.run_in());
        return next;
    } catch (const std::exception& error) {
        status_->setText(QString::fromUtf8(error.what()).left(4096));
        return {};
    }
}
void BuildPanel::apply_settings(DiffConfiguration configuration, std::uint64_t generation, std::optional<build::BuildAction> then)
{
    if (then) {
        build_after_save_ = configuration;
        build_after_save_generation_ = generation;
        build_after_save_object_ = *then == build::BuildAction::OpenObject && open_object() != nullptr;
        build_after_save_action_ = *then;
    }
    QPointer<BuildPanel> self(this);
    emit projectConfigurationChanged(std::move(configuration), generation);
    if (self)
        update_actions();
}
void BuildPanel::open_setup() { open_setup_at(BuildSetupField::OneObject); }
void BuildPanel::open_setup_at(BuildSetupField field)
{
    if (setup_) {
        setup_->raise();
        setup_->activateWindow();
        setup_->focus_field(field);
        return;
    }
    if (!project_ready_) {
        status_->setText("The project is still loading.");
        return;
    }
    BuildSetupInputs inputs;
    inputs.root = root_;
    inputs.configuration = project_.configuration;
    inputs.generation = project_.generation;
    inputs.editable = project_.editable;
    if (const auto* object = open_object())
        inputs.open_object = *object;
    inputs.objects = objects_;
    inputs.can_build = true;
    auto* window = new BuildSetupWindow(std::move(inputs), this->window());
    if (strip_->isVisible() && !strip_command_->text().isEmpty())
        window->set_typed(strip_command_->text(), strip_run_in_->text(), strip_shared_->isChecked());
    setup_ = window;
    connect(window, &BuildSetupWindow::saved, this,
            [this](DiffConfiguration configuration, std::uint64_t generation, bool then_build) {
                earlier_checked_root_.clear();
                if (generation != project_.generation) {
                    status_->setText("The project changed while Build commands was open. Open it again.");
                    return;
                }
                apply_settings(std::move(configuration), generation,
                               then_build ? std::optional(build::BuildAction::OpenObject) : std::nullopt);
            });
    window->show();
    window->focus_field(field);
}
void BuildPanel::run()
{
    if (open_object())
        build(build::BuildAction::OpenObject);
    else
        build(build::BuildAction::Everything);
}
void BuildPanel::run_everything() { build(build::BuildAction::Everything); }
std::optional<build::ApprovedBuildCommand> BuildPanel::approve_for_use(const build::SelectedBuildCommand& selected,
                                                                      bool automatic)
{
    const auto& configuration = project_.configuration;
    SettingsApprovalStore store;
    auto approvals = build_approvals(store, root_);
    if (auto approved = approvals.approved(selected, configuration.run_in()))
        return approved;
    if (automatic)
        return {};
    const auto* object = selected.uses_object ? open_object() : nullptr;
    const auto values = build::placeholder_values(configuration, native_path(root_), object);
    const auto label = object ? build::build_object_label(*object, configuration) : std::string{};
    const auto expanded = build::expand_build_command(selected.command.text, values, label, selected.slot);
    if (!expanded.line) {
        status_->setText(qtext(expanded.problem));
        return {};
    }
    BuildApprovalRequest request;
    request.slot = selected.slot;
    request.source = selected.command.source;
    request.text = qtext(selected.command.text);
    request.line = qtext(*expanded.line);
    request.object_label = qtext(label);
    request.run_in = qtext(configuration.run_in());
    request.resolved_run_in = run_in_folder(root_, configuration.run_in());
    if (const auto earlier = approvals.earlier_text(selected.approval_slot, selected.command.text))
        request.earlier = qtext(*earlier);
    const auto digest = configuration.digest();
    QPointer<BuildPanel> self(this);
    asking_ = true;
    update_actions();
    const bool run = ask_ ? ask_(request) : ask_build_approval(this, request);
    if (!self)
        return {};
    asking_ = false;
    update_actions();
    if (!run) {
        status_->setText("Nothing ran. The command is not approved on this machine.");
        return {};
    }
    if (project_.configuration.digest() != digest) {
        status_->setText("The build settings changed while the question was open. Build again to see the command.");
        return {};
    }
    try {
        return approvals.approve(selected, configuration.run_in());
    } catch (const std::exception& error) {
        status_->setText(QString::fromUtf8(error.what()).left(4096));
        return {};
    }
}
void BuildPanel::build(build::BuildAction action)
{
    if (active_ || asking_)
        return;
    const bool automatic = property("automaticSourceBuild").toBool();
    // A build the user asks for shows the panel, so its output and any question are in view.
    if (!automatic)
        emit showRequested();
    if (!project_ready_) {
        status_->setText("The project is still loading.");
        return;
    }
    const auto* object = open_object();
    auto commands = build::build_commands(project_.configuration, object);
    const bool any = commands.object_only || commands.one_object || commands.everything;
    if (!any && !automatic) {
        if (!strip_command_->text().isEmpty()) {
            const auto next = save_strip();
            if (!next)
                return;
            strip_command_->clear();
            apply_settings(*next, project_.generation, build::BuildAction::OpenObject);
            status_->setText("Saved. Building…");
            return;
        }
        if (!project_.configuration.build_commands().empty() || earlier_commands_found()) {
            open_setup_at(BuildSetupField::OneObject);
            return;
        }
        status_->setText("No build command yet. Type the command that builds one object, then press Build.");
        strip_command_->setFocus(Qt::OtherFocusReason);
        return;
    }
    const auto choice = build::select_build_command(commands, object != nullptr, action);
    if (!choice.selected) {
        if (automatic) {
            stop_source_watch("Build when a source file changes stopped: " + qtext(choice.problem));
            update_actions();
            return;
        }
        if (action == build::BuildAction::Everything && !commands.everything) {
            status_->setText("Build everything is not set. Enter it in Build commands.");
            open_setup_at(BuildSetupField::Everything);
        } else
            status_->setText(qtext(choice.problem));
        return;
    }
    const auto selected = *choice.selected;
    const auto approved = approve_for_use(selected, automatic);
    if (!approved) {
        if (automatic) {
            stop_source_watch("Build when a source file changes stopped: the command is not approved on this machine. "
                              "Press Build to see it.");
            update_actions();
        }
        return;
    }
    const auto* filler = selected.uses_object ? open_object() : nullptr;
    std::optional<build::BuildLaunch> prepared;
    try {
        prepared = build::prepare_build_launch(*approved, project_.configuration, native_path(root_), filler);
    } catch (const std::exception& error) {
        if (automatic) {
            stop_source_watch({});
            emit showRequested();
        }
        status_->setText(QString::fromUtf8(error.what()).left(4096));
        state_.reset();
        update_actions();
        return;
    }
    Launch launch{std::move(*prepared), approved->command().command.text, approved->run_in(), {}, {}, {}};
    // Only a command for one object builds one unit. Build everything is project-wide, also when F7 fell back to it.
    if (selected.slot != build::BuildCommandSlot::Everything && filler)
        launch.unit = filler->id;
    if (filler) {
        const auto values = build::placeholder_values(project_.configuration, native_path(root_), filler);
        launch.object_file = placeholder_path(values, "{object}");
        if (launch.object_file)
            launch.before = build::object_file_state(*launch.object_file);
    }
    try {
        acquire_locks(launch.launch.proposal);
        state_ = std::make_shared<BuildRunState>();
        output_->clear();
        diagnostics_->reset(*launch.launch.proposal.specification().process.working_directory);
        launch_ = std::move(launch);
        active_ = true;
        build_started_ = fs::file_time_type::clock::now();
        if (!automatic) {
            source_repeats_ = 0;
            source_wait_status_.clear();
            source_middle_build_ = false;
            const auto watched = build::select_build_command(commands, object != nullptr, build::BuildAction::OpenObject);
            if (selected.slot == build::BuildCommandSlot::Everything || (watched.selected && watched.selected->slot == selected.slot)) {
                // This build reads the changes that wait. A change after this moment counts as new.
                for (const auto& path : source_pending_.changes)
                    source_contents_.erase(detail::include_scan_key(path));
                if (source_pending_.untrusted)
                    source_contents_.clear();
                source_pending_ = {};
                source_quiet_->stop();
            }
        }
        pending_ = true;
        status_->setText("Preparing build: waiting for diff output readers…");
        update_actions();
        QPointer<BuildPanel> self(this);
        emit activeChanged(true);
        if (!self)
            return;
        timer_->start();
        poll();
    } catch (const std::exception& error) {
        if (worker_.joinable()) {
            worker_.request_stop();
            worker_.join();
        }
        timer_->stop();
        const bool was_active = active_;
        active_ = false;
        pending_ = false;
        launch_.reset();
        release_locks();
        status_->setText(QString::fromUtf8(error.what()).left(4096));
        update_actions();
        if (was_active)
            emit activeChanged(false);
    }
}
void BuildPanel::release_locks()
{
    locks_.clear();
    build_gate_.reset();
}
QString BuildPanel::coordination_directory() const
{
    if (!coordination_root_.isEmpty())
        return coordination_root_ + "/build-locks";
    // Test executables may supply a private directory in-process. It is never
    // persisted or hashed into approval. Child builders receive the resolved path.
    const auto injected = qApp->property("_diffzillaBuildCoordinationLocation").toString();
    if (!injected.isEmpty())
        return injected + "/build-locks";
    return QString::fromStdU16String(build::default_coordination_directory().generic_u16string());
}
void BuildPanel::acquire_locks(const build::CommandProposal& proposal)
{
    need(locks_.empty() && !build_gate_, "A build lock is already in use");
    try {
        const auto directory = coordination_directory();
        need(!directory.isEmpty(), "Local build-lock storage is unavailable");
        need(QDir().mkpath(directory), "Cannot prepare local build locks");
        auto gate = build::try_acquire_build_gate(native_path(directory), build::BuildGateMode::RealBuild);
        need(gate.has_value(), "An isolated type build is running; wait for it to finish.");
        build_gate_ = std::move(gate);
        QStringList keys = {lock_key(proposal.specification().project_root),
                            lock_key(*proposal.specification().process.working_directory)};
        keys.removeDuplicates();
        keys.sort();
        for (const auto& key : keys) {
            auto lock = std::make_unique<QLockFile>(directory + "/" + key + ".lock");
            lock->setStaleLockTime(0);
            need(lock->tryLock(0), "Another build is using this project or the folder under Run in.");
            locks_.push_back(std::move(lock));
        }
    } catch (...) {
        release_locks();
        throw;
    }
}
void BuildPanel::launch()
{
    need(launch_.has_value(), "No build to start");
    {
        // Forget approvals, or a change of the command in a file, between Build and the launch.
        SettingsApprovalStore store;
        const auto approvals = build_approvals(store, root_);
        need(approvals.approved(launch_->text, launch_->run_in),
             "The command's approval was forgotten before it started. Nothing ran.");
    }
    const auto proposal = launch_->launch.proposal;
    const auto grant = approvals_->approve(proposal);
    const auto approvals = approvals_;
    const auto state = state_;
    const auto deadline = std::chrono::steady_clock::now() + launch_->launch.timeout;
    pending_ = false;
    output_->appendPlainText("> " + qtext(launch_->launch.line));
    output_->appendPlainText({}); // the program's output starts on its own line
    status_->setText("Build running…");
    worker_ = std::jthread([proposal, grant, approvals, state, deadline](std::stop_token stop) {
        try {
            const auto output = [state](const auto& chunk) { state->append(chunk); };
            auto result = approvals->run(proposal, &grant, stop, deadline, output);
            std::lock_guard lock(state->mutex);
            state->result.emplace(std::move(result));
            state->done = true;
        } catch (...) {
            std::lock_guard lock(state->mutex);
            state->error = std::current_exception();
            state->done = true;
        }
    });
}
void BuildPanel::cancel()
{
    if (!active_)
        return;
    if (pending_) {
        pending_ = false;
        std::lock_guard lock(state_->mutex);
        detail::ProcessResult result;
        result.status = detail::ProcessStatus::Cancelled;
        state_->result = std::move(result);
        state_->done = true;
    } else
        worker_.request_stop();
    status_->setText("Cancelling build…");
}
void BuildPanel::approvals_forgotten()
{
    stop_source_watch({});
    cancel();
    if (!active_)
        status_->setText("Approvals forgotten on this machine. Each command asks again at its next build.");
    update_actions();
}
bool BuildPanel::source_watch_possible(QString& problem) const
{
    if (!project_ready_) {
        problem = "The project is still loading.";
        return false;
    }
    const auto* object = open_object();
    const auto commands = build::build_commands(project_.configuration, object);
    const auto choice = build::select_build_command(commands, object != nullptr, build::BuildAction::OpenObject);
    if (!choice.selected) {
        problem = "Set up a build command first.";
        return false;
    }
    if (choice.selected->uses_object) {
        const auto values = build::placeholder_values(project_.configuration, native_path(root_), object);
        if (!placeholder_path(values, "{source}")) {
            problem = "The open object has no source path. Set one in Settings > Objects.";
            return false;
        }
        return true;
    }
    const auto& units = project_.object_settings ? project_.object_settings->units : project_.configuration.units();
    if (std::ranges::none_of(units, [](const auto& unit) { return !unit.second.source_path.empty(); })) {
        problem = "No object has a source path. Set them in Settings > Objects.";
        return false;
    }
    return true;
}
std::optional<std::string> BuildPanel::source_watch_key() const
{
    QString problem;
    if (!source_watch_possible(problem))
        return {};
    const auto* object = open_object();
    const auto& configuration = project_.configuration;
    const auto commands = build::build_commands(configuration, object);
    const auto selected = *build::select_build_command(commands, object != nullptr, build::BuildAction::OpenObject).selected;
    SettingsApprovalStore store;
    if (!build_approvals(store, root_).approved(selected.command.text, configuration.run_in()))
        return {};
    auto key = selected.approval_slot + "\n" + selected.command.text + "\n" + configuration.run_in() + "\n";
    if (selected.uses_object) {
        const auto values = build::placeholder_values(configuration, native_path(root_), object);
        return key + "object\n" + object->id + "\n" + bytes(text(*placeholder_path(values, "{source}")));
    }
    key += "project\n" + configuration.source_root();
    for (const auto& [id, settings] :
         (project_.object_settings ? project_.object_settings->units : configuration.units()))
        if (!settings.source_path.empty())
            key += "\n" + id + "=" + settings.source_path;
    return key;
}
bool BuildPanel::source_watch_settled() const
{
    // Mapping edits make the context briefly unstable; that is not a change.
    return !project_ready_ || project_.stable;
}
void BuildPanel::set_source_watch(bool on)
{
    if (!on) {
        stop_source_watch("Build when a source file changes is off.");
        update_actions();
        return;
    }
    if (!blocked_network_paths(project_.configuration, root_).isEmpty()) {
        stop_source_watch("Network path from the settings file. Open Settings and press Use it.");
        update_actions();
        return;
    }
    QString problem;
    if (!source_watch_possible(problem)) {
        stop_source_watch(problem);
        update_actions();
        return;
    }
    // Turning it on asks about a command from a file, as Build does.
    const auto* object = open_object();
    const auto commands = build::build_commands(project_.configuration, object);
    const auto selected = *build::select_build_command(commands, object != nullptr, build::BuildAction::OpenObject).selected;
    QPointer<BuildPanel> self(this);
    const auto approved = approve_for_use(selected, false);
    if (!self)
        return;
    const auto key = source_watch_key();
    if (!approved || !key) {
        stop_source_watch(approved ? QString("Build when a source file changes needs an approved command.") : status_->text());
        update_actions();
        return;
    }
    source_key_ = *key;
    source_object_ = selected.uses_object;
    if (!on_change_->isChecked()) {
        const QSignalBlocker blocker(on_change_);
        on_change_->setChecked(true);
    }
    start_source_scan();
    update_actions();
}
void BuildPanel::stop_source_watch(const QString& why)
{
    ++source_generation_;
    source_worker_.request_stop();
    source_watcher_.reset();
    source_index_.reset();
    source_scan_.reset();
    source_key_.clear();
    source_pending_ = {};
    source_contents_.clear();
    source_repeats_ = 0;
    source_wait_status_.clear();
    source_middle_build_ = false;
    source_scan_build_.reset();
    source_during_.clear();
    ++source_read_;
    source_reading_ = false;
    source_reader_.request_stop();
    source_known_.clear();
    source_during_timer_->stop();
    source_quiet_->stop();
    if (on_change_->isChecked()) {
        const QSignalBlocker blocker(on_change_);
        on_change_->setChecked(false);
    }
    if (!why.isEmpty() && !active_)
        status_->setText(why);
}
void BuildPanel::start_source_scan()
{
    if (!blocked_network_paths(project_.configuration, root_).isEmpty()) {
        stop_source_watch("Network path from the settings file. Open Settings and press Use it.");
        return;
    }
    const auto& configuration = project_.configuration;
    const auto root = native_path(root_);
    // INCLUDE as the command sees it: this process's, with the derived toolchain variables over it.
    const auto files = build::live_build_file_system(configuration.build_environment(), root);
    std::optional<std::string> include = files.variable ? files.variable("INCLUDE") : std::nullopt;
    std::function<std::vector<build::SourceWatchUnit>(std::stop_token)> units;
    // No compiler options are known: quoted names, INCLUDE and then the source root, which also finds
    // "dir/name.h" spelled from it.
    if (source_object_) {
        const auto* object = open_object();
        need(object != nullptr, "No object is open");
        units = [configuration, root, include, unit = *object](std::stop_token stop) {
            auto search = detail::compile_search({}, root, include);
            search.directories.push_back(resolve_settings_path(root, configuration.source_root()).lexically_normal());
            const auto resolved = build::resolve_build_unit(configuration, root, unit, stop);
            need(resolved.source.has_value(), "The open object's source could not be resolved");
            return std::vector{build::SourceWatchUnit{unit.id, *resolved.source, search}};
        };
    } else
        units = [configuration, resolved = project_.object_settings, root, include](std::stop_token stop) {
            auto search = detail::compile_search({}, root, include);
            search.directories.push_back(resolve_settings_path(root, configuration.source_root()).lexically_normal());
            std::vector<build::SourceWatchUnit> out;
            for (const auto& [id, settings] : (resolved ? resolved->units : configuration.units())) {
                if (settings.source_path.empty())
                    continue;
                build::SharedBuildUnit request{id, {}, {}};
                if (resolved) {
                    request.settings = settings;
                    request.settings_resolved = true;
                }
                if (const auto unit = build::resolve_build_unit(configuration, root, request, stop); unit.source)
                    out.push_back({id, *unit.source, search});
            }
            need(!out.empty(), "No object source could be resolved");
            return out;
        };
    source_worker_.request_stop();
    const auto generation = ++source_generation_;
    auto state = std::make_shared<SourceScanState>();
    source_scan_ = state;
    if (!state_ || !state_->keep_failure_message)
        status_->setText(source_object_ ? "Scanning the object's includes…" : "Scanning the objects' includes…");
    source_worker_ = start_source_thread([this, state, generation, units = std::move(units)](std::stop_token stop) {
        try {
            auto index = std::make_shared<const build::SourceWatchIndex>(build::index_source_watch(units(stop), stop));
            const std::lock_guard lock(state->mutex);
            state->index = std::move(index);
        } catch (const std::exception& error) {
            const std::lock_guard lock(state->mutex);
            state->error = error.what();
        } catch (...) {
            const std::lock_guard lock(state->mutex);
            state->error = "The include scan failed";
        }
        // The destructor joins this thread before the panel goes away.
        QMetaObject::invokeMethod(this, [this, generation] { source_scan_done(generation); }, Qt::QueuedConnection);
    });
}
void BuildPanel::source_scan_done(std::uint64_t generation)
{
    if (generation != source_generation_ || !source_scan_)
        return;
    std::shared_ptr<const build::SourceWatchIndex> index;
    std::string error;
    {
        const std::lock_guard lock(source_scan_->mutex);
        index = source_scan_->index;
        error = source_scan_->error;
    }
    source_scan_.reset();
    if (!index) {
        stop_source_watch("Build when a source file changes stopped: " + QString::fromUtf8(error).left(1024));
        update_actions();
        return;
    }
    auto watcher = std::make_unique<SourceChangeWatcher>(
        index->directories, [this](std::vector<fs::path> paths, bool rescan) { source_changed(std::move(paths), rescan); },
        nullptr, source_watch_rearm_);
    if (!watcher->problem().isEmpty()) {
        stop_source_watch("Build when a source file changes stopped: " + watcher->problem());
        update_actions();
        return;
    }
    source_watcher_ = std::move(watcher);
    const QPointer<SourceChangeWatcher> current_watch(source_watcher_.get());
    connect(
        source_watcher_.get(), &SourceChangeWatcher::problemChanged, this,
        [this, current_watch](const QString& problem) {
            if (!current_watch || source_watcher_.get() != current_watch.data())
                return;
            stop_source_watch("Build when a source file changes stopped: " + problem);
            update_actions();
        },
        Qt::QueuedConnection);
    source_index_ = std::move(index);
    std::set<std::string> files, known, pending;
    // Changed since the last automatic build started, and the watcher before this one did not say so.
    std::vector<fs::path> missed;
    bool complete = true;
    for (const auto& unit : source_index_->units) {
        files.insert(unit.inputs.begin(), unit.inputs.end());
        known.insert(unit.shadows.begin(), unit.shadows.end());
        known.insert(unit.pch_inputs.begin(), unit.pch_inputs.end());
        complete = complete && unit.complete;
    }
    source_known_ = files;
    source_known_.insert(known.begin(), known.end());
    // A file that a build started with has that content still; the scan came after the build.
    if (complete)
        std::erase_if(source_contents_,
                      [&](const auto& entry) { return !files.contains(entry.first) && !known.contains(entry.first); });
    for (const auto& path : source_pending_.changes)
        pending.insert(detail::include_scan_key(path));
    const auto after_build = std::exchange(source_scan_build_, std::nullopt);
    if (!source_pending_.untrusted)
        for (const auto& [key, file] : source_index_->contents) {
            if (pending.contains(key))
                continue;
            const auto before = source_contents_.find(key);
            // A file that no scan before this one found may have changed during the build, in a folder that was not
            // watched. File times can be some milliseconds behind the clock.
            const bool changed = before == source_contents_.end()
                ? after_build && file.written >= *after_build - std::chrono::milliseconds(50)
                : before->second != file.content;
            if (changed)
                missed.push_back(file.path);
            else
                source_contents_.emplace(key, file.content);
        }
    if (!missed.empty())
        source_changed(std::move(missed), false, after_build.has_value());
    look_at_source_changes();
    // A file can also change after the scan read it and before its folder was watched.
    const auto check_late = [this, generation, from_build = after_build.has_value()] {
        if (generation != source_generation_ || !source_index_)
            return;
        source_worker_ = start_source_thread([this, generation, from_build, index = source_index_](std::stop_token stop) {
            auto late = build::changed_since_scan(*index, stop);
            if (late.empty() || stop.stop_requested())
                return;
            QMetaObject::invokeMethod(this, [this, generation, from_build, late = std::move(late)]() mutable {
                if (generation == source_generation_)
                    source_changed(std::move(late), false, from_build);
            }, Qt::QueuedConnection);
        });
    };
    if (source_watcher_->opening())
        connect(source_watcher_.get(), &SourceChangeWatcher::opened, this, check_late);
    else
        check_late();
    const auto* object = open_object();
    if (!active_ && (!state_ || !state_->keep_failure_message))
        status_->setText(QString("Watching %1 files in %2 folders for %3%4.")
                             .arg(files.size())
                             .arg(source_index_->directories.size())
                             .arg(source_object_ && object
                                      ? qtext(build::build_object_label(*object, project_.configuration))
                                      : QString("%1 objects").arg(source_index_->units.size()))
                             .arg(std::ranges::all_of(source_index_->units, [](const auto& u) { return u.complete; })
                                      ? ""
                                      : "; a macro #include leaves some inputs unknown"));
}
void BuildPanel::source_changed(std::vector<fs::path> paths, bool untrusted, bool from_build)
{
    if (!source_index_)
        return;
    auto& pending = source_pending_;
    untrusted = untrusted || pending.changes.size() + paths.size() > 4096;
    pending.untrusted = pending.untrusted || untrusted;
    // A notification can arrive just after the build that wrote the file, and the clock of a share can differ from this
    // one, so the file time does not always say so.
    constexpr std::chrono::seconds just_after{2};
    if (active_ || from_build || (build_end_ && std::chrono::steady_clock::now() - *build_end_ < just_after)) {
        pending.untrusted_inside = pending.untrusted_inside || untrusted;
        for (const auto& path : paths) {
            auto key = detail::include_scan_key(path);
            if (active_ && source_known_.contains(key))
                source_during_.emplace(key, path);
            pending.inside.insert(std::move(key));
        }
        if (!source_during_.empty() && !source_during_timer_->isActive())
            source_during_timer_->start();
    }
    if (pending.untrusted)
        pending.changes.clear();
    else
        pending.changes.insert(pending.changes.end(), std::make_move_iterator(paths.begin()),
                               std::make_move_iterator(paths.end()));
    look_at_source_changes();
}
void BuildPanel::look_at_source_changes()
{
    if (!source_pending_.empty())
        source_quiet_->start(750);
}
std::stop_source BuildPanel::start_source_thread(std::function<void(std::stop_token)> work)
{
    std::erase_if(source_threads_, [](const SourceThread& worker) { return worker.done->load(); });
    auto& added = source_threads_.emplace_back(SourceThread{std::make_shared<std::atomic<bool>>(false), {}});
    added.thread = std::jthread([done = added.done, work = std::move(work)](std::stop_token stop) {
        work(stop);
        *done = true;
    });
    return added.thread.get_stop_source();
}
void BuildPanel::forget_source_changes()
{
    source_pending_ = {};
    if (const auto shown = std::exchange(source_wait_status_, {}); !shown.isEmpty() && status_->text() == shown)
        status_->setText("No watched file differs from the last build.");
}
void BuildPanel::show_source_wait(const QString& status)
{
    source_wait_status_ = status;
    status_->setText(status);
}
void BuildPanel::read_sources(std::map<std::string, fs::path> files, std::function<void(const SourceContents&)> done)
{
    source_reading_ = true;
    source_reader_.request_stop();
    source_reader_ = start_source_thread([this, read = ++source_read_, files = std::move(files), done = std::move(done)](std::stop_token stop) {
        SourceContents contents;
        for (const auto& [key, path] : files) {
            if (stop.stop_requested())
                return;
            std::error_code error;
            const auto written = fs::last_write_time(path, error);
            contents.emplace(key, SourceFile{detail::read_file_content(path), error ? std::nullopt : std::optional(written)});
        }
        // The destructor joins this thread before the panel goes away.
        QMetaObject::invokeMethod(this, [this, read, contents = std::move(contents), done] {
            if (read != source_read_)
                return;
            source_reading_ = false;
            done(contents);
        }, Qt::QueuedConnection);
    });
}
void BuildPanel::check_changes_during_build()
{
    if (source_reading_) {
        source_during_timer_->start();
        return;
    }
    read_sources(std::exchange(source_during_, {}), [this](const SourceContents& contents) {
        for (const auto& [key, now] : contents)
            if (const auto before = source_contents_.find(key);
                before != source_contents_.end() && now.content && now.content->size && before->second != *now.content)
                source_pending_.middle.insert(key);
        if (!active_)
            look_at_source_changes();
    });
}
void BuildPanel::act_on_source_changes()
{
    if (!source_index_ || source_pending_.empty())
        return;
    // The end of a build, of the scan after it and of a read each look at the changes again.
    if (active_ || source_scan_ || source_reading_ || !source_during_.empty())
        return;
    if (!source_watch_settled() || asking_) {
        look_at_source_changes();
        return;
    }
    if (source_watch_key() != std::optional(source_key_)) {
        stop_source_watch("Build when a source file changes stopped: the command, the open object or its approval "
                          "changed.");
        update_actions();
        return;
    }
    std::map<std::string, fs::path> files;
    if (!source_pending_.untrusted) {
        const auto all = build::plan_source_changes(*source_index_, source_pending_.changes);
        std::set<std::string> unread;
        if (all.uncertain.empty())
            for (const auto& path : all.unmatched)
                unread.insert(detail::include_scan_key(path));
        for (const auto& path : source_pending_.changes)
            if (auto key = detail::include_scan_key(path); !unread.contains(key))
                files.emplace(std::move(key), path);
        if (files.empty()) {
            forget_source_changes();
            return;
        }
    }
    read_sources(std::move(files), [this](const SourceContents& contents) { start_source_build(contents); });
}
void BuildPanel::start_source_build(const SourceContents& contents)
{
    if (!source_index_ || source_pending_.empty() || active_ || source_scan_)
        return;
    // More changes arrived during the read, or the project is not ready for a build.
    if (source_quiet_->isActive() || !source_watch_settled() || asking_) {
        look_at_source_changes();
        return;
    }
    const auto& pending = source_pending_;
    const bool untrusted = pending.untrusted;
    // The files that differ from what the last automatic build started with.
    std::map<std::string, fs::path> changed;
    // A change during a build may come from the build itself.
    bool inside = pending.untrusted_inside, only_middle = !untrusted;
    QString names = "Watched files";
    QString reason;
    const auto settle = [&] {
        for (const auto& [key, path] : changed)
            source_contents_.erase(key);
        source_repeats_ = 0;
        forget_source_changes();
    };
    if (untrusted)
        reason = "Started because a folder notification could not be read; any watched file may have changed.";
    else {
        std::set<std::string> own;
        for (const auto& unit : source_index_->units)
            own.insert(detail::include_scan_key(unit.source));
        std::vector<fs::path> paths;
        for (const auto& path : pending.changes) {
            const auto key = detail::include_scan_key(path);
            const auto now = contents.find(key);
            if (now == contents.end() || changed.contains(key))
                continue;
            const auto before = source_contents_.find(key);
            const auto& [content, written] = now->second;
            const bool differs = !content || before == source_contents_.end() || before->second != *content;
            // A build that writes a file in steps ends with the content it started with. It costs one more build only.
            if (!differs && !(pending.middle.contains(key) && (own.contains(key) || !source_middle_build_)))
                continue;
            only_middle = only_middle && !differs;
            changed.emplace(key, path);
            paths.push_back(path);
            inside = inside || pending.inside.contains(key) || (written && *written >= build_started_ && *written <= build_ended_);
        }
        const auto plan = build::plan_source_changes(*source_index_, paths);
        // A command for one object cannot rebuild a PCH; Build everything builds the creator and its users.
        if (source_object_ && !plan.pch_waiting.empty()) {
            settle();
            status_->setText("A precompiled-header input changed. The object that creates the PCH must build first; "
                             "use Build everything.");
            return;
        }
        if (plan.units.empty() && plan.pch_waiting.empty()) {
            settle();
            return;
        }
        std::set<std::string> read;
        for (const auto& unit : source_index_->units)
            read.insert(unit.inputs.begin(), unit.inputs.end());
        QStringList files;
        for (const auto& path : paths)
            if (read.contains(detail::include_scan_key(path)) && !files.contains(text(path.filename())))
                files.push_back(text(path.filename()));
        if (!files.isEmpty())
            names = files.mid(0, 4).join(", ").left(1024);
        reason = files.isEmpty() ? QString("Started by a change on an include search path.")
                                 : QString("Started by a change to %1.").arg(names);
        if (!source_object_) {
            const auto count = plan.units.size() + plan.pch_waiting.size();
            reason += (count == 1 ? QString(" It affects one object.") : QString(" It affects %1 objects.").arg(count));
        }
        if (!plan.uncertain.empty())
            reason += " A macro #include leaves some inputs unknown, so the change may not affect the build.";
    }
    // A build that writes its own inputs differently each time starts the next one without end, and nothing says
    // whether the build or the user changed a file. So the builds go on, with a longer wait between them.
    const int repeats = inside ? source_repeats_ + 1 : 0;
    const auto now = std::chrono::steady_clock::now();
    const auto next = build_end_.value_or(now) + source_build_wait(repeats);
    if (next > now) {
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(next - now);
        show_source_wait(QString("%1 changed. Files changed during several builds in a row, so the next build starts at %2. "
                                 "Press Build to start it now.")
                             .arg(names, QTime::currentTime().addMSecs(static_cast<int>(wait.count())).toString("HH:mm:ss")));
        source_quiet_->start(wait);
        return;
    }
    source_wait_status_.clear();
    auto taken = std::exchange(source_pending_, {});
    const auto last_start = build_started_;
    QPointer<BuildPanel> self(this);
    setProperty("automaticSourceBuild", true);
    build(build::BuildAction::OpenObject);
    if (!self)
        return;
    setProperty("automaticSourceBuild", false);
    if (!source_index_)
        return;
    if (build_started_ == last_start) {
        // Another program has the build lock, for example. The changes wait for the next try.
        source_pending_ = std::move(taken);
        show_source_wait(status_->text() + QString(" The change to %1 is built after that.").arg(untrusted ? "watched files" : names));
        const auto retry = property("sourceBuildRetryWait");
        source_quiet_->start(retry.isValid() ? retry.toInt() : 5000);
        return;
    }
    source_repeats_ = repeats;
    source_middle_build_ = only_middle;
    if (untrusted)
        source_contents_.clear();
    for (const auto& [key, file] : contents)
        if (file.content)
            source_contents_.insert_or_assign(key, *file.content);
        else
            source_contents_.erase(key);
    output_->appendPlainText(reason);
}
std::chrono::milliseconds BuildPanel::source_build_wait(int repeats) const
{
    // Three builds in a row come from ordinary saves during a build. After that the wait doubles from 5 s, to 30 s:
    // a build that never settles then runs about twice a minute, and an edit still waits half a minute at most.
    constexpr int without_wait = 3;
    if (repeats <= without_wait)
        return {};
    const auto setting = [this](const char* name, int fallback) {
        const auto value = property(name); // set by tests
        return value.isValid() ? value.toInt() : fallback;
    };
    const int first = setting("sourceBuildFirstWait", 5000), longest = setting("sourceBuildLongestWait", 30000);
    return std::chrono::milliseconds(std::min<std::int64_t>(std::int64_t{first} << std::min(repeats - without_wait - 1, 16), longest));
}
void BuildPanel::after_build()
{
    if (!source_index_ && !source_scan_)
        return;
    // A build may have changed which files the sources include.
    if (source_watch_key() == std::optional(source_key_)) {
        source_scan_build_ = build_started_;
        start_source_scan();
    }
    look_at_source_changes();
}
void BuildPanel::poll()
{
    if (!active_ || !state_)
        return;
    if (pending_) {
        try {
            if (output_reads().readers_idle() && (!ready_ || ready_()))
                launch();
        } catch (...) {
            std::lock_guard lock(state_->mutex);
            state_->error = std::current_exception();
            state_->done = true;
            pending_ = false;
        }
    }
    std::vector<BuildRunState::Chunk> chunks;
    std::optional<detail::ProcessResult> result;
    std::exception_ptr error;
    bool done = false;
    std::uint64_t dropped = 0;
    {
        std::lock_guard lock(state_->mutex);
        chunks.swap(state_->chunks);
        state_->queued = 0;
        dropped = std::exchange(state_->dropped, 0);
        done = state_->done;
        if (done) {
            result = std::move(state_->result);
            error = state_->error;
        }
    }
    // Decode each stream independently, then update the document once per tick.
    // Inserting every pipe chunk separately repeatedly lays out the same tail.
    QString batch;
    if (dropped) {
        state_->display_dropped += dropped;
        state_->out.resetState();
        state_->err.resetState();
        state_->out_cr = state_->err_cr = false;
        diagnostics_->gap();
        batch = QString("\n[display omitted %1 bytes]\n").arg(dropped);
    }
    for (const auto& chunk : chunks) {
        auto& decoder = chunk.stream == detail::ProcessStream::Stdout ? state_->out : state_->err;
        const QString decoded = decoder(QByteArrayView(chunk.bytes.data(), static_cast<qsizetype>(chunk.bytes.size())));
        diagnostics_->append(chunk.stream == detail::ProcessStream::Stderr, decoded);
        QString visible = decoded;
        auto& previous_cr = chunk.stream == detail::ProcessStream::Stdout ? state_->out_cr : state_->err_cr;
        if (!decoded.isEmpty()) {
            if (previous_cr && visible.startsWith('\n'))
                visible.remove(0, 1);
            previous_cr = decoded.endsWith('\r');
            visible.replace("\r\n", "\n");
            visible.replace('\r', '\n');
        }
        batch += visible;
    }
    diagnostics_->flush();
    if (!batch.isEmpty()) {
        constexpr int retained = 192 * 1024;
        const auto incoming = batch.size();
        if (batch.size() > retained) {
            auto cut = batch.size() - retained;
            if (batch.at(cut).isLowSurrogate())
                ++cut;
            batch.remove(0, cut);
        }
        const auto before = output_->document()->characterCount() - 1;
        QTextCursor cursor(output_->document());
        cursor.beginEditBlock();
        const auto excess = before + batch.size() - retained;
        if (excess > 0) {
            cursor.setPosition(0);
            cursor.setPosition(static_cast<int>(std::min<qsizetype>(before, excess)), QTextCursor::KeepAnchor);
            cursor.removeSelectedText();
        }
        cursor.movePosition(QTextCursor::End);
        cursor.insertText(batch);
        cursor.endEditBlock();
        output_->setTextCursor(cursor);
        const auto after = output_->document()->characterCount() - 1;
        state_->display_trimmed += static_cast<std::uint64_t>(std::max<qsizetype>(0, before + incoming - after));
    }
    if (!done)
        return;
    diagnostics_->finish();
    if (worker_.joinable())
        worker_.join();
    timer_->stop();
    active_ = false;
    build_ended_ = fs::file_time_type::clock::now();
    build_end_ = std::chrono::steady_clock::now();
    pending_ = false;
    release_locks();
    const bool success = result && result->status == detail::ProcessStatus::Completed && result->exit_code == 0;
    // The runner reports a non-zero exit code as Failed with the code; a cancelled or timed-out build has none.
    exit_code_failure_ = !error && result &&
                         (result->status == detail::ProcessStatus::Completed ||
                          result->status == detail::ProcessStatus::Failed) &&
                         result->exit_code && *result->exit_code != 0;
    state_->keep_failure_message = !success;
    cancelled_ = !error && result && result->status == detail::ProcessStatus::Cancelled;
    const auto check = result ? result->program_check : detail::ProgramCheckFailure::None;
    if (error)
        status_->setText("Build failed: " + error_text(error));
    else if (success)
        status_->setText("Build succeeded.");
    else if (result && result->status == detail::ProcessStatus::Cancelled)
        status_->setText("Build cancelled.");
    else if (result && result->status == detail::ProcessStatus::TimedOut)
        status_->setText(QString("Build timed out after %1 minutes. Build commands sets the timeout.")
                             .arg(launch_ ? launch_->launch.timeout.count() : 0));
    else if (check != detail::ProgramCheckFailure::None)
        status_->setText("cmd.exe changed or could not be checked before the build started. Nothing ran.");
    else if (result)
        status_->setText(result->exit_code
                             ? QString("Build failed with exit code %1.").arg(*result->exit_code) +
                                   (result->message.empty() || result->message == "process exited unsuccessfully"
                                        ? QString{}
                                        : " " + QString::fromUtf8(result->message))
                             : "Build failed: " + QString::fromUtf8(result->message));
    else
        status_->setText("Build failed.");
    bool unchanged = false;
    // The object a successful build of the open object changed is complete now that the build has exited.
    std::vector<fs::path> final_objects;
    if (success && launch_ && launch_->object_file) {
        const auto after = build::object_file_state(*launch_->object_file);
        if (const auto message = build::unchanged_object_message(true, launch_->before, after, *launch_->object_file)) {
            status_->setText(qtext(*message));
            unchanged = true;
        } else if (after.exists && after != launch_->before)
            final_objects.push_back(*launch_->object_file);
    }
    if (state_->display_dropped || state_->display_trimmed)
        status_->setText(status_->text() + QString(" Output view omitted %1 bytes and trimmed %2 characters.")
                                               .arg(state_->display_dropped)
                                               .arg(state_->display_trimmed));
    if (!success)
        diagnostics_->add_build_failure(status_->text());
    built_unit_ = launch_ ? launch_->unit : std::nullopt;
    launch_.reset();
    update_actions();
    if (unchanged)
        ui::set_text_tone(*status_, ui::TextTone::Warning);
    // Marked before the build ends, so a read that starts when it ends already skips the stable check.
    mark_outputs_final(final_objects);
    QPointer<BuildPanel> self(this);
    emit activeChanged(false);
    if (self)
        emit finished(success);
}
} // namespace diffzilla::gui
