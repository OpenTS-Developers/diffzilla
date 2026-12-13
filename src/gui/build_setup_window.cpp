#include "build_setup_window.hpp"
#include "build_approval_settings.hpp"
#include "build_panel.hpp"
#include "gui/diff_chrome.hpp"
#include "gui/disclosure.hpp"
#include "gui/theme.hpp"
#include "settings_path_choice.hpp"
#include "simple_run_in.hpp"
#include <QButtonGroup>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QRadioButton>
#include <QScreen>
#include <QScrollArea>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QToolButton>
#include <QUuid>
#include <QVBoxLayout>
#include <algorithm>
#include <set>

namespace diffzilla::gui
{
namespace
{
namespace fs = std::filesystem;
QString qtext(std::string_view value) { return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size())); }
std::string bytes(const QString& value)
{
    const auto raw = value.toUtf8();
    return {raw.constData(), static_cast<std::size_t>(raw.size())};
}
QString path_text(const fs::path& path) { return QDir::toNativeSeparators(QString::fromStdU16String(path.u16string())); }
fs::path native_path(const QString& value)
{
#ifdef _WIN32
    return fs::path(value.toStdWString());
#else
    return fs::path(bytes(value));
#endif
}
QLabel* plain_label(QWidget* parent, const char* name = nullptr, bool code = false)
{
    auto* label = new QLabel(parent);
    if (name)
        label->setObjectName(name);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    if (code)
        label->setFont(ui::code_font());
    return label;
}
// A template mistake refuses the field. A value the preview object cannot fill only warns.
QString template_problem(std::string_view text)
{
    std::vector<build::command_detail::TemplatePart> parts;
    try {
        parts = build::command_detail::template_parts(text);
    } catch (const std::invalid_argument&) {
        return "The command has a { without a closing }. Write {{ and }} for a literal brace.";
    }
    static const std::set<std::string> known{"object_id", "unit",   "object_name", "unit_name",   "object",
                                             "object_rel", "source", "source_rel",  "source_noext"};
    for (const auto& part : parts) {
        if (part.kind == build::command_detail::TemplatePart::Kind::StrayClose)
            return "The command has a } without an opening {. Write {{ and }} for a literal brace.";
        if (part.kind == build::command_detail::TemplatePart::Kind::Placeholder && !known.contains(part.text))
            return "The command has an unknown placeholder {" + qtext(part.text) + "}. Write {{ and }} for a literal brace.";
    }
    return {};
}
QString program_text(const build::ProgramLookup& program, ui::TextTone& tone)
{
    tone = ui::TextTone::Secondary;
    const auto word = qtext(program.word);
    switch (program.place) {
    case build::ProgramPlace::RunIn: return word + " \u2192 " + path_text(program.file) + " (in Run in)";
    case build::ProgramPlace::Path: return word + " \u2192 " + path_text(program.file) + " (on PATH)";
    case build::ProgramPlace::Given: return word + " \u2192 " + path_text(program.file);
    case build::ProgramPlace::BuiltIn: return word + " is a cmd.exe command.";
    case build::ProgramPlace::NotFound:
        tone = ui::TextTone::Warning;
        return word + " was not found in Run in or on PATH. You can still save; the build fails until it is found.";
    default: return {};
    }
}
std::string unit_file_command(const DiffConfiguration& configuration, const std::string& key)
{
    const auto found = configuration.units().find(key);
    return found == configuration.units().end() ? std::string{} : found->second.build_command;
}
} // namespace

QString build_command_refusal(const QString& value)
{
    if (value.isEmpty())
        return {};
    const auto text = bytes(value);
    try {
        if (QString::fromUtf8(text) != value)
            return "The command has a character that is not valid Unicode. Delete it and type it again.";
        build::validate_simple_command_text(text);
        return template_problem(text);
    } catch (const std::exception& error) {
        return QString::fromUtf8(error.what());
    }
}
QString build_command_source_text(build::BuildCommandSource source)
{
    switch (source) {
    case build::BuildCommandSource::Shared: return "Shared settings (diff.toml)";
    case build::BuildCommandSource::ThisMachine: return "This machine's settings (.local/diff.toml)";
    default: return "Typed in diffzilla";
    }
}

BuildSetupWindow::BuildSetupWindow(BuildSetupInputs inputs, QWidget* parent)
    : QDialog(parent), inputs_(std::move(inputs)),
      files_(build::live_build_file_system(inputs_.configuration.build_environment(), native_path(inputs_.root)))
{
    setObjectName("buildSetupWindow");
    setWindowTitle("Build commands");
    setAttribute(Qt::WA_DeleteOnClose);
    const auto& configuration = inputs_.configuration;
    if (inputs_.objects)
        objects_ = inputs_.objects();
    auto* outer = new QVBoxLayout(this);
    outer->setSpacing(ui::spacing_row);
    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* body = new QWidget(scroll);
    scroll->setWidget(body);
    outer->addWidget(scroll, 1);
    auto* layout = new QVBoxLayout(body);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::spacing_group);
    add_earlier_offers(*layout);

    auto* form = new QFormLayout;
    form->setSpacing(ui::spacing_row);
    form->setLabelAlignment(Qt::AlignLeft | Qt::AlignTop);
    layout->addLayout(form);
    const auto column = [this](QWidget*& box) {
        box = new QWidget(this);
        auto* rows = new QVBoxLayout(box);
        rows->setContentsMargins(ui::flush_margins);
        rows->setSpacing(ui::spacing_tight);
        return rows;
    };

    // Run in
    QWidget* run_in_box = nullptr;
    auto* run_in_rows = column(run_in_box);
    auto* run_in_line = new QHBoxLayout;
    run_in_ = new QLineEdit(qtext(configuration.run_in()), run_in_box);
    run_in_->setObjectName("buildSetupRunIn");
    run_in_->setPlaceholderText("Project folder");
    run_in_->setMaxLength(4096);
    run_in_initial_ = run_in_->text();
    auto* choose = new QPushButton("Choose\u2026", run_in_box);
    choose->setObjectName("buildSetupRunInChoose");
    run_in_line->addWidget(run_in_, 1);
    run_in_line->addWidget(choose);
    run_in_rows->addLayout(run_in_line);
    run_in_resolved_ = plain_label(run_in_box, "buildSetupRunInResolved");
    run_in_rows->addWidget(run_in_resolved_);
    form->addRow("Run in", run_in_box);
    connect(choose, &QPushButton::clicked, this, [this] {
        QPointer<BuildSetupWindow> self(this);
        auto start = inputs_.root;
        try {
            const auto value = run_in_text();
            start = path_text(resolve_settings_path(native_path(inputs_.root), value.empty() ? "." : value));
        } catch (const std::exception&) {
        }
        const auto chosen = QFileDialog::getExistingDirectory(this, "Choose Run in", start);
        if (!self || chosen.isEmpty())
            return;
        // Relative to the project folder when it can be, so the setting travels with the project.
        const auto relative = QDir(inputs_.root).relativeFilePath(chosen);
        run_in_->setText(relative == "." ? QString{}
                         : QDir::isAbsolutePath(relative) ? QDir::fromNativeSeparators(chosen)
                                                          : relative);
    });

    // Preview for
    preview_for_ = new QComboBox(this);
    preview_for_->setObjectName("buildSetupPreviewFor");
    preview_for_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    preview_for_->setMinimumContentsLength(ui::name_column_max_characters / 2);
    if (inputs_.open_object)
        preview_for_->addItem(qtext(build::build_object_label(*inputs_.open_object, configuration)) + " (open)", -1);
    else
        preview_for_->addItem("No object is open", -2);
    for (int n = 0; n < static_cast<int>(objects_.size()); ++n)
        if (!inputs_.open_object || objects_[n].unit.id != inputs_.open_object->id)
            preview_for_->addItem(objects_[n].label, n);
    form->addRow("Preview for", preview_for_);

    const auto command_row = [&](CommandRow& row, const char* name, const char* label, build::BuildCommandSlot slot,
                                 const std::string& value) {
        QWidget* box = nullptr;
        auto* rows = column(box);
        row.slot = slot;
        row.field = new QLineEdit(qtext(value), box);
        row.field->setObjectName(QString("buildSetup%1Command").arg(name));
        row.field->setFont(ui::code_font());
        row.field->setMaxLength(32000);
        row.initial = row.field->text();
        rows->addWidget(row.field);
        row.problem = plain_label(box, nullptr);
        row.problem->setObjectName(QString("buildSetup%1Problem").arg(name));
        rows->addWidget(row.problem);
        row.preview = plain_label(box, nullptr, true);
        row.preview->setObjectName(QString("buildSetup%1Preview").arg(name));
        rows->addWidget(row.preview);
        row.program = plain_label(box, nullptr);
        row.program->setObjectName(QString("buildSetup%1Program").arg(name));
        rows->addWidget(row.program);
        if (label)
            form->addRow(label, box);
        insert_target_ = insert_target_ ? insert_target_ : row.field;
        row.field->installEventFilter(this);
        connect(row.field, &QLineEdit::textChanged, this, [this] { update_preview(); });
        return box;
    };
    command_row(one_, "Object", "Build one object (F7)", build::BuildCommandSlot::OneObject, configuration.object_command());
    command_row(all_, "Everything", "Build everything (Ctrl+F7)", build::BuildCommandSlot::Everything, configuration.command());

    // Placeholders
    auto* placeholder_box = new QWidget(this);
    placeholder_box->setObjectName("buildSetupPlaceholders");
    auto* placeholder_rows = new QVBoxLayout(placeholder_box);
    placeholder_rows->setContentsMargins(ui::flush_margins);
    placeholder_rows->setSpacing(ui::spacing_tight);
    placeholder_title_ = plain_label(placeholder_box);
    ui::set_text_tone(*placeholder_title_, ui::TextTone::Secondary);
    placeholder_rows->addWidget(placeholder_title_);
    auto* grid = new QGridLayout;
    grid->setHorizontalSpacing(ui::spacing_group);
    grid->setVerticalSpacing(ui::spacing_tight);
    placeholder_rows->addLayout(grid);
    const auto names = build::placeholder_values(configuration, native_path(inputs_.root), nullptr);
    for (int n = 0; n < static_cast<int>(names.size()); ++n) {
        const auto name = qtext(names[n].name);
        auto* button = new QPushButton(name, placeholder_box);
        button->setObjectName("buildSetupPlaceholder_" + name.mid(1, name.size() - 2));
        button->setFont(ui::code_font());
        button->setToolTip(names[n].alias.empty() ? QString("Inserts %1 at the cursor.").arg(name)
                                                  : QString("Inserts %1 at the cursor. %2 means the same.")
                                                        .arg(name, qtext(names[n].alias)));
        button->setFocusPolicy(Qt::NoFocus);
        button->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
        // One line each: a long path is shortened, with the whole value in the tooltip.
        auto* value = new ElidedLabel(placeholder_box);
        value->setTextFormat(Qt::PlainText);
        value->setFont(ui::code_font());
        grid->addWidget(button, n, 0);
        grid->addWidget(value, n, 1);
        placeholders_.emplace_back(button, value);
        connect(button, &QPushButton::clicked, this, [this, name] { insert_placeholder(name); });
    }
    grid->setColumnStretch(1, 1);
    auto* values_note = plain_label(placeholder_box);
    values_note->setText("Values are worked out on each machine at each build and never saved. A value with \" % ! ^ "
                         "& | < > is refused at build time.");
    ui::set_text_tone(*values_note, ui::TextTone::Secondary);
    placeholder_rows->addWidget(values_note);
    form->addRow("Placeholders", placeholder_box);

    // Save in
    QWidget* save_box = nullptr;
    auto* save_rows = column(save_box);
    this_machine_ = new QRadioButton("This machine (.local/diff.toml)", save_box);
    this_machine_->setObjectName("buildSetupSaveThisMachine");
    shared_ = new QRadioButton("Shared with the project (diff.toml)", save_box);
    shared_->setObjectName("buildSetupSaveShared");
    auto* save_group = new QButtonGroup(save_box);
    save_group->addButton(this_machine_);
    save_group->addButton(shared_);
    (diff_build_setup_file(configuration) == DiffSettingsFile::Shared ? shared_ : this_machine_)->setChecked(true);
    save_rows->addWidget(this_machine_);
    save_rows->addWidget(shared_);
    save_note_ = plain_label(save_box, "buildSetupSaveNote");
    save_rows->addWidget(save_note_);
    form->addRow("Save in", save_box);
    connect(save_group, &QButtonGroup::buttonToggled, this, [this](QAbstractButton*, bool on) {
        if (on)
            update_preview();
    });

    // This object only
    auto* only_body = new QWidget(this);
    auto* only_rows = new QVBoxLayout(only_body);
    only_rows->setContentsMargins(ui::flush_margins);
    only_rows->setSpacing(ui::spacing_tight);
    object_only_title_ = plain_label(only_body, "buildSetupObjectOnlyTitle");
    ui::set_text_tone(*object_only_title_, ui::TextTone::Secondary);
    only_rows->addWidget(object_only_title_);
    only_rows->addWidget(command_row(only_, "ObjectOnly", nullptr, build::BuildCommandSlot::ObjectOnly, {}));
    object_only_toggle_ = make_disclosure("This object only", "buildSetupObjectOnlyToggle", *only_body, this);
    layout->addWidget(object_only_toggle_);
    layout->addWidget(only_body);

    // Environment
    auto* environment_body = new QWidget(this);
    auto* environment_rows = new QVBoxLayout(environment_body);
    environment_rows->setContentsMargins(ui::flush_margins);
    environment_rows->setSpacing(ui::spacing_tight);
    inherit_ = new QRadioButton("Use the environment diffzilla started with", environment_body);
    inherit_->setObjectName("buildSetupInherit");
    derive_ = new QRadioButton("Add the compiler's PATH, INCLUDE and LIB from", environment_body);
    derive_->setObjectName("buildSetupDerive");
    auto* environment_group = new QButtonGroup(environment_body);
    environment_group->addButton(inherit_);
    environment_group->addButton(derive_);
    environment_rows->addWidget(inherit_);
    auto* derive_line = new QHBoxLayout;
    derive_line->addWidget(derive_);
    toolchain_ = new QComboBox(environment_body);
    toolchain_->setObjectName("buildSetupToolchain");
    toolchain_->addItem("Visual C++ 6", "msvc6");
    toolchain_->addItem("Visual C++ 5", "msvc5");
    derive_line->addWidget(toolchain_);
    toolchain_root_ = new QLineEdit(environment_body);
    toolchain_root_->setObjectName("buildSetupToolchainRoot");
    toolchain_root_->setPlaceholderText("Install root, such as C:/Program Files/Microsoft Visual Studio");
    derive_line->addWidget(toolchain_root_, 1);
    auto* toolchain_choose = new QPushButton("Choose\u2026", environment_body);
    toolchain_choose->setObjectName("buildSetupToolchainChoose");
    derive_line->addWidget(toolchain_choose);
    environment_rows->addLayout(derive_line);
    toolchain_problem_ = plain_label(environment_body, "buildSetupToolchainProblem");
    environment_rows->addWidget(toolchain_problem_);
    auto* environment_note = plain_label(environment_body);
    environment_note->setText("Saved on this machine only (.local/diff.toml).");
    ui::set_text_tone(*environment_note, ui::TextTone::Secondary);
    environment_rows->addWidget(environment_note);
    if (const auto& environment = configuration.build_environment()) {
        derive_->setChecked(true);
        toolchain_->setCurrentIndex(std::max(0, toolchain_->findData(qtext(environment->toolchain))));
        toolchain_root_->setText(qtext(environment->root));
    } else
        inherit_->setChecked(true);
    environment_toggle_ = make_disclosure("Environment", "buildSetupEnvironmentToggle", *environment_body, this);
    layout->addWidget(environment_toggle_);
    layout->addWidget(environment_body);
    connect(environment_group, &QButtonGroup::buttonToggled, this, [this](QAbstractButton*, bool on) {
        if (on)
            update_preview();
    });
    connect(toolchain_, &QComboBox::currentIndexChanged, this, [this] { update_preview(); });
    connect(toolchain_root_, &QLineEdit::textChanged, this, [this] {
        if (!toolchain_root_->text().isEmpty())
            derive_->setChecked(true);
        update_preview();
    });
    connect(toolchain_choose, &QPushButton::clicked, this, [this] {
        QPointer<BuildSetupWindow> self(this);
        const auto chosen = QFileDialog::getExistingDirectory(this, "Choose the install root", toolchain_root_->text());
        if (self && !chosen.isEmpty())
            toolchain_root_->setText(QDir::fromNativeSeparators(chosen));
    });

    // Timeout
    auto* timeout_line = new QHBoxLayout;
    timeout_line->addWidget(new QLabel("Timeout", this));
    timeout_ = new QSpinBox(this);
    timeout_->setObjectName("buildSetupTimeout");
    timeout_->setRange(1, 1440);
    timeout_->setSuffix(" minutes");
    timeout_->setValue(static_cast<int>(build::build_timeout(configuration).count()));
    timeout_->setToolTip("A build that runs longer is stopped.");
    timeout_line->addWidget(timeout_);
    timeout_line->addStretch();
    layout->addLayout(timeout_line);

    // Approvals
    auto* approvals_line = new QHBoxLayout;
    approve_all_ = new QPushButton("Approve all shared commands\u2026", this);
    approve_all_->setObjectName("buildSetupApproveAll");
    forget_ = new QPushButton("Forget approvals on this machine", this);
    forget_->setObjectName("buildSetupForget");
    forget_->setToolTip("Every command asks again at its next build. Builds of this project that are running stop.");
    approvals_line->addWidget(approve_all_);
    approvals_line->addWidget(forget_);
    approvals_line->addStretch();
    layout->addLayout(approvals_line);
    forget_done_ = plain_label(this, "buildSetupApprovalMessage");
    layout->addWidget(forget_done_);
    layout->addStretch();
    connect(approve_all_, &QPushButton::clicked, this, &BuildSetupWindow::approve_all);
    connect(forget_, &QPushButton::clicked, this, &BuildSetupWindow::forget);

    footer_ = plain_label(this, "buildSetupFooter");
    outer->addWidget(footer_);
    auto* buttons = new QDialogButtonBox(this);
    auto* cancel = buttons->addButton(QDialogButtonBox::Cancel);
    cancel->setObjectName("buildSetupCancel");
    save_ = buttons->addButton("Save", QDialogButtonBox::AcceptRole);
    save_->setObjectName("buildSetupSave");
    save_build_ = buttons->addButton("Save and build", QDialogButtonBox::AcceptRole);
    save_build_->setObjectName("buildSetupSaveAndBuild");
    save_build_->setVisible(inputs_.can_build);
    // The button that finishes the usual task: build with the new commands when this window can.
    ui::set_primary(inputs_.can_build ? *save_build_ : *save_);
    outer->addWidget(buttons);
    connect(cancel, &QPushButton::clicked, this, &QDialog::reject);
    connect(save_, &QPushButton::clicked, this, [this] { save(false); });
    connect(save_build_, &QPushButton::clicked, this, [this] { save(true); });
    connect(run_in_, &QLineEdit::textChanged, this, [this] { update_preview(); });
    connect(preview_for_, &QComboBox::currentIndexChanged, this, &BuildSetupWindow::choose_preview);
    choose_preview(0);
    update_approval_actions();
    // As tall as the content at the window's width, so nothing scrolls, unless the screen is smaller.
    const auto margins = outer->contentsMargins();
    const auto inner = ui::wide_review_width - margins.left() - margins.right();
    body->adjustSize();
    auto body_height = std::max(body->sizeHint().height(), body->minimumSizeHint().height());
    if (body->layout()->hasHeightForWidth())
        body_height = std::max(body_height, body->layout()->totalHeightForWidth(inner));
    const auto content = body_height + footer_->sizeHint().height() + buttons->sizeHint().height() + margins.top() +
                         margins.bottom() + 2 * outer->spacing();
    auto height = content;
    if (const auto* place = screen())
        height = std::min(height, place->availableGeometry().height() * 9 / 10);
    resize(ui::wide_review_width, height);
}
bool BuildSetupWindow::eventFilter(QObject* watched, QEvent* event)
{
    if (event->type() == QEvent::FocusIn)
        for (auto* row : {&one_, &all_, &only_})
            if (watched == row->field)
                insert_target_ = row->field;
    return QDialog::eventFilter(watched, event);
}
void BuildSetupWindow::set_file_system(build::BuildFileSystem files)
{
    files_ = std::move(files);
    update_preview();
}
void BuildSetupWindow::set_typed(const QString& command, const QString& run_in, bool shared)
{
    run_in_->setText(run_in);
    (shared ? shared_ : this_machine_)->setChecked(true);
    one_.field->setText(command);
}
void BuildSetupWindow::focus_field(BuildSetupField field)
{
    auto* target = field == BuildSetupField::Everything ? all_.field : one_.field;
    target->setFocus(Qt::OtherFocusReason);
    insert_target_ = target;
}
void BuildSetupWindow::add_earlier_offers(QVBoxLayout& layout)
{
    const auto& configuration = inputs_.configuration;
    struct Offer {
        QString title;
        build::BuildCommandOffer offer;
        std::vector<std::pair<QString, std::optional<build::BuildCommandSlot>>> uses;
        // The file of an old table; the offer saves there by default, so Save removes the table.
        std::optional<DiffSettingsFile> file;
    };
    std::vector<Offer> offers;
    QStringList problems;
    if (!configuration.build_commands().empty()) {
        const auto moved = build::move_shared_build_commands(configuration);
        const auto origin = [&](const char* scope) { return configuration.origin(std::string("build.") + scope); };
        const auto file = [&](const char* scope) {
            return origin(scope) == DiffSettingsFile::ThisMachine ? QString(".local/diff.toml") : QString("diff.toml");
        };
        if (!moved.object_command.empty() && configuration.object_command().empty())
            offers.push_back({"Build one object, from [build.unit] in " + file("unit"),
                              {moved.object_command, moved.run_in, {}, {}, {}, {}},
                              {{"Use", build::BuildCommandSlot::OneObject}},
                              origin("unit")});
        if (!moved.command.empty() && configuration.command().empty())
            offers.push_back({"Build everything, from [build.all] in " + file("all"),
                              {moved.command, moved.run_in, {}, {}, {}, {}},
                              {{"Use", build::BuildCommandSlot::Everything}},
                              origin("all")});
        for (const auto& problem : moved.problems)
            problems << qtext(problem);
    }
    SettingsApprovalStore store;
    const auto approvals = build_approvals(store, inputs_.root);
    if (!store.value(approvals.group() + "/earlierOffered")) {
        const auto earlier = read_earlier_build_commands(inputs_.root);
        const auto root = native_path(inputs_.root);
        if (earlier.project)
            offers.push_back({"A command saved on this machine by an earlier version",
                              build::offer_earlier_command(*earlier.project, root, nullptr),
                              {{"Use for Build one object", build::BuildCommandSlot::OneObject},
                               {"Use for Build everything", build::BuildCommandSlot::Everything}},
                              {}});
        for (const auto& command : earlier.objects) {
            const auto found = std::ranges::find_if(objects_, [&](const auto& object) { return object.unit.id == command.object_id; });
            std::optional<build::EarlierObjectFacts> facts;
            QString label = qtext(command.object_id);
            if (found != objects_.end()) {
                facts = build::EarlierObjectFacts{found->unit.id, found->unit.name, {}, {}};
                for (const auto& value : build::placeholder_values(configuration, root, &found->unit))
                    if (value.value && value.name == "{object}")
                        facts->object = fs::path(std::u8string(value.value->begin(), value.value->end()));
                    else if (value.value && value.name == "{source}")
                        facts->source = fs::path(std::u8string(value.value->begin(), value.value->end()));
                label = found->label;
            } else
                facts = build::EarlierObjectFacts{command.object_id, {}, {}, {}};
            offers.push_back({"This object only for " + label + ", saved on this machine by an earlier version",
                              build::offer_earlier_command(command, root, facts ? &*facts : nullptr),
                              {{"Use", std::nullopt}},
                              {}});
        }
        for (const auto& problem : earlier.problems)
            problems << problem;
        earlier_shown_ = earlier.project || !earlier.objects.empty() || !earlier.problems.empty();
    }
    if (offers.empty() && problems.isEmpty())
        return;
    auto* box = new QGroupBox("Found a command saved by an earlier version", this);
    box->setObjectName("buildSetupEarlier");
    earlier_rows_ = new QVBoxLayout(box);
    earlier_rows_->setSpacing(ui::spacing_row);
    auto* note = plain_label(box);
    note->setText("Nothing changes until you save. A command used from here asks once before its first build.");
    ui::set_text_tone(*note, ui::TextTone::Secondary);
    earlier_rows_->addWidget(note);
    int n = 0;
    for (const auto& offer : offers) {
        auto* title = plain_label(box);
        title->setText(offer.title);
        earlier_rows_->addWidget(title);
        if (!offer.offer.line.empty()) {
            auto* line = plain_label(box, nullptr, true);
            line->setObjectName(QString("buildSetupEarlierLine_%1").arg(n));
            line->setText(qtext(offer.offer.line));
            earlier_rows_->addWidget(line);
            if (!offer.offer.run_in.empty()) {
                auto* run_in = plain_label(box);
                run_in->setText("Run in: " + qtext(offer.offer.run_in));
                earlier_rows_->addWidget(run_in);
            }
        }
        if (offer.offer.environment) {
            auto* environment = plain_label(box);
            environment->setText(QString("Environment: %1 variables from %2")
                                     .arg(offer.offer.environment->toolchain == "msvc5" ? "Visual C++ 5" : "Visual C++ 6",
                                          qtext(offer.offer.environment->root)));
            earlier_rows_->addWidget(environment);
        }
        for (const auto& dropped : offer.offer.dropped) {
            auto* label = plain_label(box);
            label->setText("Not carried over: " + qtext(dropped));
            ui::set_text_tone(*label, ui::TextTone::Warning);
            earlier_rows_->addWidget(label);
        }
        if (!offer.offer.problem.empty()) {
            auto* label = plain_label(box);
            label->setText("Can't be used: " + qtext(offer.offer.problem));
            ui::set_text_tone(*label, ui::TextTone::Error);
            earlier_rows_->addWidget(label);
        } else {
            auto* buttons = new QHBoxLayout;
            int b = 0;
            for (const auto& [text, slot] : offer.uses) {
                auto* use = new QPushButton(text, box);
                use->setObjectName(QString("buildSetupEarlierUse_%1_%2").arg(n).arg(b++));
                buttons->addWidget(use);
                connect(use, &QPushButton::clicked, this,
                        [this, offer = offer.offer, slot, file = offer.file] { use_offer(offer, slot, file); });
            }
            buttons->addStretch();
            earlier_rows_->addLayout(buttons);
        }
        ++n;
    }
    for (const auto& problem : problems) {
        auto* label = plain_label(box);
        label->setText(problem);
        ui::set_text_tone(*label, ui::TextTone::Error);
        earlier_rows_->addWidget(label);
    }
    layout.addWidget(box);
}
void BuildSetupWindow::use_offer(const build::BuildCommandOffer& offer, std::optional<build::BuildCommandSlot> slot,
                                 std::optional<DiffSettingsFile> file)
{
    // Saving in the old table's file removes the table there.
    if (file)
        (*file == DiffSettingsFile::Shared ? shared_ : this_machine_)->setChecked(true);
    auto line = qtext(offer.line);
    const auto offered_run_in = qtext(offer.run_in);
    if (run_in_->text().isEmpty() || run_in_->text() == offered_run_in)
        run_in_->setText(offered_run_in);
    else {
        // One Run in serves every command, so this one changes folder first.
        try {
            const auto folder = resolve_settings_path(native_path(inputs_.root), offer.run_in.empty() ? "." : offer.run_in)
                                    .lexically_normal();
            line = "cd /d \"" + path_text(folder) + "\" && " + line;
        } catch (const std::exception& error) {
            footer_->setText(QString::fromUtf8(error.what()));
            return;
        }
    }
    if (offer.environment && inherit_->isChecked()) {
        derive_->setChecked(true);
        toolchain_->setCurrentIndex(std::max(0, toolchain_->findData(qtext(offer.environment->toolchain))));
        toolchain_root_->setText(qtext(offer.environment->root));
    }
    if (slot) {
        auto& row = *slot == build::BuildCommandSlot::Everything ? all_ : one_;
        row.initial = line;
        row.field->setText(line);
        return;
    }
    // This object only for the earlier command's object.
    const auto found = std::ranges::find_if(objects_, [&](const auto& object) { return object.unit.id == offer.object_id; });
    const auto key = found != objects_.end()
                         ? build::build_commands(inputs_.configuration, &found->unit).object_only_key
                         : offer.object_id;
    unit_commands_[key] = line;
    unit_initial_[key] = line;
    if (key == only_key_) {
        only_.initial = line;
        only_.field->setText(line);
    }
    object_only_toggle_->setChecked(true);
    footer_->setText(QString("This object only for %1 is set. Save to keep it.")
                         .arg(found != objects_.end() ? found->label : qtext(offer.object_id)));
}
void BuildSetupWindow::choose_preview(int index)
{
    if (!only_key_.empty())
        unit_commands_[only_key_] = only_.field->text();
    const auto choice = preview_for_->itemData(index).toInt();
    preview_.reset();
    if (choice == -1)
        preview_ = inputs_.open_object;
    else if (choice >= 0 && choice < static_cast<int>(objects_.size()))
        preview_ = objects_[choice].unit;
    only_key_.clear();
    QString file_text;
    if (preview_) {
        only_key_ = build::build_commands(inputs_.configuration, &*preview_).object_only_key;
        file_text = qtext(unit_file_command(inputs_.configuration, only_key_));
    }
    const QSignalBlocker blocker(only_.field);
    only_.initial = unit_initial_.contains(only_key_) ? unit_initial_[only_key_] : file_text;
    only_.field->setText(unit_commands_.contains(only_key_) ? unit_commands_[only_key_] : file_text);
    only_.field->setEnabled(preview_.has_value());
    if (!preview_)
        only_.field->setToolTip("Open an object, or choose one in Preview for.");
    else
        only_.field->setToolTip({});
    update_preview();
}
std::string BuildSetupWindow::run_in_text() const { return bytes(run_in_->text()); }
DiffSettingsFile BuildSetupWindow::target() const
{
    return shared_->isChecked() ? DiffSettingsFile::Shared : DiffSettingsFile::ThisMachine;
}
void BuildSetupWindow::update_row(CommandRow& row)
{
    const auto value = row.field->text();
    row.refusal.clear();
    row.preview->hide();
    row.program->hide();
    if (value.isEmpty()) {
        set_input_problem(*row.field, *row.problem, {});
        row.problem->hide();
        return;
    }
    const auto text = bytes(value);
    row.refusal = build_command_refusal(value);
    if (!row.refusal.isEmpty()) {
        set_input_problem(*row.field, *row.problem, row.refusal);
        row.problem->show();
        return;
    }
    set_input_problem(*row.field, *row.problem, {});
    // Build everything runs without an object on Ctrl+F7, and for the open object only when it is the one command.
    const bool with_object = row.slot != build::BuildCommandSlot::Everything || one_.field->text().isEmpty();
    const auto* object = with_object && preview_ ? &*preview_ : nullptr;
    const auto preview = build::preview_build_command(text, row.slot, run_in_text(), inputs_.configuration,
                                                      native_path(inputs_.root), object, files_);
    if (preview.expanded.line) {
        row.problem->hide();
        row.preview->setText("Runs: " + qtext(*preview.expanded.line));
        row.preview->show();
    } else {
        row.problem->setText(qtext(preview.expanded.problem));
        ui::set_text_tone(*row.problem, ui::TextTone::Warning);
        row.problem->show();
    }
    ui::TextTone tone = ui::TextTone::Secondary;
    const auto program = program_text(preview.program, tone);
    if (!program.isEmpty() && preview.run_in_problem.empty()) {
        row.program->setText(program);
        ui::set_text_tone(*row.program, tone);
        row.program->show();
    }
}
void BuildSetupWindow::update_preview()
{
    const auto root = native_path(inputs_.root);
    // Run in
    run_in_refusal_ = settings_path_problem(run_in_->text(), target());
    QString resolved;
    bool absolute = false;
    if (run_in_refusal_.isEmpty())
        try {
            const auto value = run_in_text();
            absolute = !value.empty() && native_path(run_in_->text()).is_absolute();
            const auto folder = resolve_settings_path(root, value.empty() ? "." : value).lexically_normal();
            build::validate_simple_run_in(folder, files_.remote_drive, value.empty());
            if (files_.is_directory && !files_.is_directory(folder))
                run_in_refusal_ = "Folder not found: " + path_text(folder);
            else
                resolved = "From the project folder: " + path_text(folder) + " (exists)";
        } catch (const std::exception& error) {
            run_in_refusal_ = QString::fromUtf8(error.what());
        }
    if (run_in_refusal_.isEmpty()) {
        set_input_problem(*run_in_, *run_in_resolved_, {});
        run_in_resolved_->setText(resolved);
        ui::set_text_tone(*run_in_resolved_, ui::TextTone::Secondary);
    } else
        set_input_problem(*run_in_, *run_in_resolved_, run_in_refusal_);
    // Placeholders
    const auto* object = preview_ ? &*preview_ : nullptr;
    const auto label = object ? qtext(build::build_object_label(*object, inputs_.configuration)) : QString{};
    placeholder_title_->setText(object ? QString("Values for %1. Click one to put it in the command at the cursor.").arg(label)
                                       : QString("No object to show values for. Click one to put it in the command at "
                                                 "the cursor."));
    const auto values = build::placeholder_values(inputs_.configuration, root, object);
    for (std::size_t n = 0; n < values.size() && n < placeholders_.size(); ++n) {
        auto* value = placeholders_[n].second;
        if (values[n].value) {
            value->setText(qtext(*values[n].value));
            ui::set_text_tone(*value, ui::TextTone::Default);
        } else {
            value->setText("Not set: " + qtext(values[n].reason));
            ui::set_text_tone(*value, ui::TextTone::Muted);
        }
        value->setToolTip(value->text());
    }
    object_only_title_->setText(object ? QString("A command used in place of Build one object when %1 is built.").arg(label)
                                       : QString("Open an object, or choose one in Preview for."));
    for (auto* row : {&one_, &all_, &only_})
        update_row(*row);
    // Save in
    QStringList note;
    if (shared_->isChecked()) {
        note << "Everyone who opens the project gets these commands. Each person confirms them once before the first build.";
        if (absolute)
            note << "Other people may not have this path.";
    }
    save_note_->setText(note.join(' '));
    save_note_->setVisible(!note.isEmpty());
    ui::set_text_tone(*save_note_, ui::TextTone::Secondary);
    // Environment
    toolchain_refusal_.clear();
    QString toolchain_warning;
    if (derive_->isChecked()) {
        if (toolchain_root_->text().trimmed().isEmpty())
            toolchain_refusal_ = "Enter the install root, or choose Use the environment diffzilla started with.";
        else
            try {
                const auto folder = resolve_settings_path(root, bytes(toolchain_root_->text().trimmed()));
                if (files_.is_directory && !files_.is_directory(folder))
                    toolchain_warning = "Folder not found: " + path_text(folder) + ". Builds fail until it exists.";
            } catch (const std::exception& error) {
                toolchain_refusal_ = QString::fromUtf8(error.what());
            }
    }
    set_input_problem(*toolchain_root_, *toolchain_problem_, toolchain_refusal_);
    if (toolchain_refusal_.isEmpty() && !toolchain_warning.isEmpty()) {
        toolchain_problem_->setText(toolchain_warning);
        ui::set_text_tone(*toolchain_problem_, ui::TextTone::Warning);
    }
    toolchain_problem_->setVisible(!toolchain_problem_->text().isEmpty());
    update_actions();
}
void BuildSetupWindow::update_actions()
{
    QString refusal;
    for (const auto* reason : {&run_in_refusal_, &one_.refusal, &all_.refusal, &only_.refusal, &toolchain_refusal_})
        if (refusal.isEmpty() && !reason->isEmpty())
            refusal = *reason;
    if (!refusal.isEmpty())
        refusal = "Fix the field marked in red first: " + refusal;
    else if (!inputs_.editable)
        refusal = "The project is busy. Close this window and open it again when the edit has finished.";
    save_->setEnabled(refusal.isEmpty());
    save_->setToolTip(refusal);
    const bool any = !one_.field->text().isEmpty() || !all_.field->text().isEmpty() || !only_.field->text().isEmpty();
    save_build_->setEnabled(refusal.isEmpty() && any);
    save_build_->setToolTip(!refusal.isEmpty() ? refusal
                            : any            ? QString{}
                                             : QString("Enter Build one object or Build everything to build."));
}
void BuildSetupWindow::update_approval_actions()
{
    SettingsApprovalStore store;
    const auto approvals = build_approvals(store, inputs_.root);
    const auto commands = build::file_build_commands(inputs_.configuration);
    const auto waiting = approvals.unapproved(commands, inputs_.configuration.run_in());
    approve_all_->setEnabled(!waiting.empty());
    approve_all_->setToolTip(waiting.empty()
                                 ? QString("Every command in the settings files is approved on this machine.")
                                 : QString("Lists %1 commands from the settings files that have not run on this machine, "
                                           "and approves them together.")
                                       .arg(waiting.size()));
}
void BuildSetupWindow::insert_placeholder(const QString& name)
{
    auto* field = insert_target_ ? insert_target_ : one_.field;
    if (!field->isEnabled())
        field = one_.field;
    field->insert(name);
    field->setFocus(Qt::OtherFocusReason);
}
void BuildSetupWindow::approve_all()
{
    SettingsApprovalStore store;
    auto approvals = build_approvals(store, inputs_.root);
    const auto& configuration = inputs_.configuration;
    const auto commands = build::file_build_commands(configuration);
    const auto waiting = approvals.unapproved(commands, configuration.run_in());
    if (waiting.empty())
        return;
    QPointer<BuildSetupWindow> self(this);
    QDialog dialog(this);
    dialog.setObjectName("buildApproveAllDialog");
    dialog.setWindowTitle("Approve shared commands");
    auto* layout = new QVBoxLayout(&dialog);
    layout->setSpacing(ui::spacing_row);
    auto* intro = plain_label(&dialog);
    QString run_in = qtext(configuration.run_in());
    try {
        run_in = path_text(resolve_settings_path(native_path(inputs_.root),
                                                 configuration.run_in().empty() ? "." : configuration.run_in()));
    } catch (const std::exception&) {
    }
    intro->setText(QString("These commands have not run on this machine. Approving them lets Build run them without "
                           "asking. Each runs in %1.")
                       .arg(run_in));
    layout->addWidget(intro);
    auto* scroll = new QScrollArea(&dialog);
    scroll->setWidgetResizable(true);
    auto* list = new QWidget(scroll);
    auto* rows = new QVBoxLayout(list);
    rows->setSpacing(ui::spacing_row);
    for (const auto& command : waiting) {
        auto* title = plain_label(list);
        auto heading = qtext(build::build_command_slot_label(command.slot));
        if (command.slot == build::BuildCommandSlot::ObjectOnly)
            heading += " (" + qtext(command.approval_slot.substr(5)) + ")";
        title->setText(heading + ", from " + build_command_source_text(command.source));
        rows->addWidget(title);
        auto* text = plain_label(list, "buildApproveAllCommand", true);
        text->setText(qtext(command.text));
        rows->addWidget(text);
    }
    rows->addStretch();
    scroll->setWidget(list);
    layout->addWidget(scroll, 1);
    auto* buttons = new QDialogButtonBox(&dialog);
    auto* approve = buttons->addButton("Approve all", QDialogButtonBox::AcceptRole);
    approve->setObjectName("buildApproveAllConfirm");
    approve->setAutoDefault(false);
    auto* cancel = buttons->addButton(QDialogButtonBox::Cancel);
    cancel->setObjectName("buildApproveAllCancel");
    cancel->setDefault(true);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(ui::wide_review_width, ui::dialog_min_width);
    const auto outcome = dialog.exec();
    if (!self || outcome != QDialog::Accepted)
        return;
    try {
        for (const auto& command : waiting)
            approvals.approve(command.approval_slot, command.text, configuration.run_in());
        forget_done_->setText(QString("Approved %1 commands on this machine.").arg(waiting.size()));
        ui::set_text_tone(*forget_done_, ui::TextTone::Default);
    } catch (const std::exception& error) {
        forget_done_->setText(QString::fromUtf8(error.what()));
        ui::set_text_tone(*forget_done_, ui::TextTone::Error);
    }
    update_approval_actions();
}
void BuildSetupWindow::forget()
{
    try {
        forget_build_approvals(inputs_.root);
        forget_done_->setText("Approvals forgotten on this machine. Each command asks again at its next build.");
        ui::set_text_tone(*forget_done_, ui::TextTone::Default);
    } catch (const std::exception& error) {
        forget_done_->setText(QString::fromUtf8(error.what()));
        ui::set_text_tone(*forget_done_, ui::TextTone::Error);
    }
    update_approval_actions();
}
void BuildSetupWindow::save(bool build)
{
    update_preview();
    if (!save_->isEnabled())
        return;
    const auto& configuration = inputs_.configuration;
    if (!only_key_.empty())
        unit_commands_[only_key_] = only_.field->text();
    DiffBuildSetup setup;
    setup.run_in = run_in_text();
    setup.object_command = bytes(one_.field->text());
    setup.command = bytes(all_.field->text());
    if (configuration.build_timeout_minutes() || timeout_->value() != 30)
        setup.timeout_minutes = timeout_->value();
    for (const auto& [key, value] : unit_commands_)
        if (bytes(value) != unit_file_command(configuration, key))
            setup.unit_commands[key] = bytes(value);
    if (derive_->isChecked())
        setup.environment =
            DiffBuildEnvironment{bytes(toolchain_->currentData().toString()), bytes(toolchain_root_->text().trimmed())};
    DiffConfiguration next;
    try {
        next = with_diff_build_setup(configuration, setup, target());
    } catch (const std::exception& error) {
        footer_->setText(QString::fromUtf8(error.what()));
        ui::set_text_tone(*footer_, ui::TextTone::Error);
        return;
    }
    // Saving approves what was typed here. A command left as a file or an earlier version had it asks at its
    // first build, unless this machine approved that text before.
    try {
        SettingsApprovalStore store;
        auto approvals = build_approvals(store, inputs_.root);
        const auto before = configuration.run_in(), after = next.run_in();
        const auto approve = [&](const std::string& slot, const std::string& text, const QString& initial) {
            if (!text.empty() && (qtext(text) != initial || approvals.approved(text, before)))
                approvals.approve(slot, text, after);
        };
        approve("object_command", next.object_command(), one_.initial);
        approve("command", next.command(), all_.initial);
        for (const auto& [key, value] : unit_commands_) {
            const auto found = next.units().find(key);
            if (found == next.units().end())
                continue;
            const auto initial = unit_initial_.contains(key) ? unit_initial_[key] : qtext(unit_file_command(configuration, key));
            approve("unit:" + key, found->second.build_command, initial);
        }
        if (earlier_shown_) {
            store.set(approvals.group() + "/earlierOffered", "1");
            store.sync();
        }
    } catch (const std::exception& error) {
        footer_->setText("The settings were not saved: " + QString::fromUtf8(error.what()));
        ui::set_text_tone(*footer_, ui::TextTone::Error);
        return;
    }
    QPointer<BuildSetupWindow> self(this);
    emit saved(next, inputs_.generation, build);
    if (self)
        accept();
}

bool ask_build_approval(QWidget* parent, const BuildApprovalRequest& request)
{
    QPointer<QWidget> owner(parent);
    QDialog dialog(parent);
    dialog.setObjectName("buildApprovalDialog");
    dialog.setWindowTitle(request.earlier ? "Run the changed build command?" : "Run this build command from the project?");
    auto* layout = new QVBoxLayout(&dialog);
    layout->setSpacing(ui::spacing_group);
    auto* source = plain_label(&dialog, "buildApprovalSource");
    const auto slot = qtext(build::build_command_slot_label(request.slot));
    const auto where = request.source == build::BuildCommandSource::ThisMachine
                           ? QString("this machine's settings (.local/diff.toml)")
                           : QString("the shared project settings (diff.toml)");
    if (request.earlier)
        source->setText(QString("The %1 command in %2 changed since you approved it.").arg(slot, where));
    else
        source->setText(QString("This command comes from %1. It has not run on this machine before.").arg(where));
    layout->addWidget(source);
    // Each heading sits close above its command; the gaps separate one block from the next.
    const auto block = [&](const QString& heading, const char* name, const QString& value, bool muted = false) {
        auto* pair = new QVBoxLayout;
        pair->setSpacing(ui::spacing_tight);
        auto* title = new QLabel(heading, &dialog);
        title->setTextFormat(Qt::PlainText);
        ui::set_text_tone(*title, ui::TextTone::Secondary);
        pair->addWidget(title);
        auto* text = plain_label(&dialog, name, true);
        text->setText(value);
        if (muted)
            ui::set_text_tone(*text, ui::TextTone::Secondary);
        pair->addWidget(text);
        layout->addLayout(pair);
    };
    if (request.earlier)
        block("Approved before", "buildApprovalEarlier", *request.earlier, true);
    block(request.earlier ? QString("Now") : slot, "buildApprovalCommand", request.text);
    block(request.object_label.isEmpty() ? QString("Runs:") : "For " + request.object_label + ":", "buildApprovalLine",
          request.line);
    auto* run_in = plain_label(&dialog, "buildApprovalRunIn");
    run_in->setText(request.run_in.isEmpty() ? "Run in: " + request.resolved_run_in + " (the project folder)"
                                             : QString("Run in: %1 (%2 from the project)").arg(request.resolved_run_in, request.run_in));
    layout->addWidget(run_in);
    layout->addStretch();
    auto* buttons = new QDialogButtonBox(&dialog);
    auto* run = buttons->addButton("Run", QDialogButtonBox::AcceptRole);
    run->setObjectName("buildApprovalRun");
    run->setAutoDefault(false);
    auto* cancel = buttons->addButton(QDialogButtonBox::Cancel);
    cancel->setObjectName("buildApprovalCancel");
    cancel->setDefault(true);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    // Enter never runs a command, whichever button has focus.
    for (const auto key : {Qt::Key_Return, Qt::Key_Enter}) {
        auto* shortcut = new QShortcut(QKeySequence(key), &dialog);
        shortcut->setContext(Qt::WidgetWithChildrenShortcut);
        QObject::connect(shortcut, &QShortcut::activated, &dialog, &QDialog::reject);
    }
    cancel->setFocus();
    dialog.setMinimumWidth(ui::dialog_min_width);
    dialog.adjustSize();
    // Wrapped text makes the first guess too tall: fit the height to the text at the width the dialog has.
    if (layout->hasHeightForWidth())
        dialog.resize(dialog.width(), layout->totalHeightForWidth(dialog.width()));
    return dialog.exec() == QDialog::Accepted && owner;
}
} // namespace diffzilla::gui
