#include "project_data_problem.hpp"
#include "simple_run_in.hpp"
#include "build_panel.hpp"
#include "build_compile_picker.hpp"
#include "build_project_editor.hpp"
#include "build_unit_binding_review.hpp"
#include "compile_records.hpp"
#include "build_input_history.hpp"
#include "gui/build_diagnostics.hpp"
#include "gui/diff_chrome.hpp"
#include "gui/disclosure.hpp"
#include "gui/theme.hpp"
#include "image_locations.hpp"
#include "output_read_coordinator.hpp"
#include "process_environment.hpp"
#include "source_change_plan.hpp"
#include "source_change_watcher.hpp"
#include "toolchain_capture.hpp"
#include "toolchain_environment.hpp"
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLockFile>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStandardPaths>
#include <QStringDecoder>
#include <QSysInfo>
#include <QTabWidget>
#include <QTextCursor>
#include <QTimer>
#include <QToolButton>
#include <QUuid>
#include <QVBoxLayout>
#include <algorithm>
#include <exception>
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
using namespace std::chrono_literals;
void need(bool good, const char* message)
{
    if (!good)
        throw std::invalid_argument(message);
}
fs::path native_path(const QString& text)
{
#ifdef _WIN32
    return fs::path(text.toStdWString());
#else
    const auto raw = text.toUtf8();
    return fs::path(std::string(raw.constData(), static_cast<std::size_t>(raw.size())));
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
QByteArray key_bytes(const build::CommandProposal& proposal)
{
    const auto& value = proposal.configuration_key();
    return QByteArray(value.data(), static_cast<qsizetype>(value.size()));
}
QJsonArray arguments_json(const detail::ProcessCommand& command)
{
    QJsonArray result;
    for (const auto& value : command.arguments)
        result.append(text(value));
    return result;
}
QJsonArray variables_json(const detail::ProcessEnvironment& environment)
{
    QJsonArray result;
    for (const auto& value : environment.variables) {
        QJsonArray row;
        row.append(text(fs::path(value.name)));
        row.append(value.value ? QJsonValue(text(fs::path(*value.value))) : QJsonValue(QJsonValue::Null));
        result.append(row);
    }
    return result;
}
QJsonArray parse_array(const QString& input)
{
    const auto raw = input.toUtf8();
    need(raw.size() <= 2 * 1024 * 1024, "Local command text exceeds 2 MiB");
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(raw, &error);
    need(error.error == QJsonParseError::NoError && document.isArray(), "Enter a JSON array");
    return document.array();
}
detail::ProcessEnvironment environment(bool inherit, const QJsonArray& values)
{
    need(values.size() <= 4096, "Too many environment variables");
    detail::ProcessEnvironment result;
    result.inherit = inherit;
    for (const auto& item : values) {
        need(item.isArray(), "Environment entries must be [name, value] arrays");
        const auto row = item.toArray();
        need(row.size() == 2 && row[0].isString() && (row[1].isNull() || row[1].isString()),
             "Environment entry needs a name and string or null value");
        result.variables.push_back(
            {native_path(row[0].toString()).native(),
             row[1].isNull() ? std::nullopt : std::optional{native_path(row[1].toString()).native()}});
    }
    return result;
}
std::vector<fs::path> arguments(const QJsonArray& values)
{
    need(values.size() <= 4096, "Too many command arguments");
    std::vector<fs::path> out;
    for (const auto& value : values) {
        need(value.isString(), "Every argument must be a string");
        out.push_back(native_path(value.toString()));
    }
    return out;
}
QByteArray encode(const build::CommandProposal& proposal, std::string_view scope = {}, std::string_view inputs = {},
                  std::string_view paths = {}, bool program_override = false)
{
    const auto& p = proposal.specification();
    const auto& c = p.process;
    QJsonObject row{{"version", c.environment.snapshot ? 4
                                : scope.empty()        ? 1
                                                       : 3},
                    {"root", text(p.project_root)},
                    {"program", text(c.executable)},
                    {"cwd", text(*c.working_directory)},
                    {"arguments", arguments_json(c)},
                    {"inherit", c.environment.inherit},
                    {"variables", variables_json(c.environment)},
                    {"stdout_limit", static_cast<qint64>(c.stdout_limit)},
                    {"stderr_limit", static_cast<qint64>(c.stderr_limit)},
                    {"tail", c.output_policy == detail::ProcessOutputPolicy::RetainTail}};
    if (c.environment.snapshot) {
        const auto& captured = c.environment.snapshot->encoded();
        row.insert(
            "environment_snapshot",
            QString::fromLatin1(QByteArray(captured.data(), static_cast<qsizetype>(captured.size())).toBase64()));
    }
    if (!scope.empty()) {
        row.insert("shared_scope", QString::fromUtf8(scope.data(), static_cast<qsizetype>(scope.size())));
        row.insert("shared_inputs", QString::fromUtf8(inputs.data(), static_cast<qsizetype>(inputs.size())));
        row.insert("shared_paths",
                   QString::fromLatin1(QByteArray(paths.data(), static_cast<qsizetype>(paths.size())).toBase64()));
        row.insert("shared_program_override", program_override);
    }
    return QJsonDocument(row).toJson(QJsonDocument::Compact);
}
build::CommandProposal decode(const QString& root, const QByteArray& raw, std::string& scope, std::string& inputs,
                              std::string& paths, bool& program_override)
{
    const auto require = [](bool valid, const char* detail) {
        if (!valid)
            throw std::invalid_argument(std::string(detail));
    };
    require(raw.size() <= 16 * 1024 * 1024, "The stored build command is too large.");
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(raw, &error);
    require(error.error == QJsonParseError::NoError && document.isObject(), "The stored build command could not be read.");
    const auto row = document.object();
    // The three shapes encode() writes: 1 plain, 3 shared with bound paths, 4 with a captured environment.
    require(row["version"].isDouble() &&
             (row["version"].toDouble() == 1 || row["version"].toDouble() == 3 || row["version"].toDouble() == 4),
         "Invalid stored build version");
    const auto version = row["version"].toInt();
    const bool captured = version >= 4;
    const bool shared = version == 3 || (version == 4 && row.contains("shared_scope"));
    const bool bound_paths = version == 3 || (captured && shared);
    QStringList expected = {"version", "root",      "program",      "cwd",          "arguments",
                            "inherit", "variables", "stdout_limit", "stderr_limit", "tail"};
    if (captured)
        expected += QStringList{"environment_snapshot"};
    if (shared)
        expected += QStringList{"shared_scope", "shared_inputs"};
    if (bound_paths)
        expected += QStringList{"shared_paths", "shared_program_override"};
    require(row.size() == expected.size(), "Invalid stored build fields");
    for (const auto& field : expected)
        require(row.contains(field), "Missing stored build field");
    require(row["root"].isString() && row["root"].toString() == root && row["program"].isString() &&
             row["cwd"].isString() && row["arguments"].isArray() && row["inherit"].isBool() &&
             row["variables"].isArray() && row["tail"].isBool(),
         "Invalid stored build configuration");
    scope.clear();
    inputs.clear();
    paths.clear();
    program_override = false;
    if (shared) {
        require(row["shared_scope"].isString() && row["shared_inputs"].isString(), "Missing shared command binding");
        scope = row["shared_scope"].toString().toUtf8().toStdString();
        inputs = row["shared_inputs"].toString().toUtf8().toStdString();
        require((scope == "all" || scope == "unit") && !inputs.empty() && inputs.size() <= 128 * 1024,
             "Invalid shared command binding");
    }
    if (bound_paths) {
        require(row["shared_paths"].isString() && row["shared_program_override"].isBool(),
             "Missing resolved path binding");
        const auto encoded = row["shared_paths"].toString().toLatin1();
        require(!encoded.isEmpty() && encoded.size() <= 512 * 1024, "Invalid resolved path binding size");
        const auto decoded = QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
        require(!decoded.isEmpty() && decoded.size() <= 256 * 1024 && decoded.toBase64() == encoded,
             "Invalid resolved path binding");
        paths = decoded.toStdString();
        program_override = row["shared_program_override"].toBool();
    }
    build::CommandSpecification specification;
    specification.project_root = native_path(root);
    auto& command = specification.process;
    command.executable = native_path(row["program"].toString());
    command.working_directory = native_path(row["cwd"].toString());
    command.arguments = arguments(row["arguments"].toArray());
    command.environment = environment(row["inherit"].toBool(), row["variables"].toArray());
    if (captured) {
        require(!command.environment.inherit && row["environment_snapshot"].isString(),
             "Invalid frozen environment policy");
        const auto encoded = row["environment_snapshot"].toString().toLatin1();
        require(!encoded.isEmpty() && encoded.size() <= 4 * 1024 * 1024, "Invalid frozen environment size");
        const auto decoded = QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
        require(!decoded.isEmpty() && decoded.toBase64() == encoded, "Invalid frozen environment encoding");
        if (const auto failed = detail::read_process_environment_snapshot(
                std::string_view(decoded.constData(), static_cast<std::size_t>(decoded.size())),
                command.environment.snapshot))
            throw std::invalid_argument(failed->message);
    }
    const auto limit = [&](const char* name) {
        const auto value = row[name].toDouble(-1);
        require(row[name].isDouble() && value >= 0 && value <= 16 * 1024 * 1024 && value == static_cast<qint64>(value),
             "Invalid stored output limit");
        return static_cast<std::size_t>(value);
    };
    command.stdout_limit = limit("stdout_limit");
    command.stderr_limit = limit("stderr_limit");
    command.output_policy =
        row["tail"].toBool() ? detail::ProcessOutputPolicy::RetainTail : detail::ProcessOutputPolicy::HardLimit;
    return build::propose_command(std::move(specification));
}
// A shared command as written, before its placeholders are replaced.
QString command_template(const DiffBuildCommand& command)
{
    QStringList words{QString::fromUtf8(command.program)};
    for (const auto& argument : command.arguments) {
        const auto word = QString::fromUtf8(argument);
        words << (word.isEmpty() || word.contains(' ') ? QString("\"%1\"").arg(word) : word);
    }
    return words.join(' ');
}
QString file_sha256(const QString& path)
{
    QFile file(path);
    need(file.open(QIODevice::ReadOnly), "Cannot read the setup script");
    QCryptographicHash hash(QCryptographicHash::Sha256);
    need(hash.addData(&file), "Cannot read the setup script");
    return QString::fromLatin1(hash.result().toHex());
}
// The setup script whose captured variables a local command holds. Stored with
// the command, so a later change to the script blocks the build until the
// environment is captured again.
struct ScriptCaptureRecord {
    QString script, arguments, sha256;
    std::vector<detail::ProcessEnvironmentVariable> overrides;
};
class ReviewDialog final : public QDialog
{
  public:
    ReviewDialog(const QString& root, const std::optional<build::CommandProposal>& initial, QWidget* parent,
                 std::optional<CompilePickerUnit> unit = {}, bool unit_role = false,
                 std::optional<build::UnitCommandBinding> binding = {})
        : QDialog(parent), root_(root), unit_(std::move(unit)), unit_role_(unit_role)
    {
        setObjectName("buildReviewDialog");
        setWindowTitle("Review build command");
        resize(820, 540);
        auto* layout = new QVBoxLayout(this);
        auto* form = new QFormLayout;
        program_ = new QLineEdit(this);
        program_->setObjectName("buildProgram");
        cwd_ = new QLineEdit(root, this);
        cwd_->setObjectName("buildWorkingDirectory");
        auto* program_row = new QWidget(this);
        auto* program_layout = new QHBoxLayout(program_row);
        program_layout->setContentsMargins(ui::flush_margins);
        program_layout->addWidget(program_);
        auto* browse = new QPushButton("Choose\u2026", this);
        program_layout->addWidget(browse);
        form->addRow("Program", program_row);
        form->addRow("Run in", cwd_);
        layout->addLayout(form);
        bound_unit_ = new QLabel(this);
        bound_unit_->setObjectName("buildReviewedUnitPaths");
        bound_unit_->setTextFormat(Qt::PlainText);
        bound_unit_->setWordWrap(true);
        bound_unit_->setVisible(unit_role_);
        layout->addWidget(bound_unit_);

        auto* arguments_row = new QHBoxLayout;
        auto* hint = new QLabel("Arguments (JSON array). Each string is one argument. For a script, choose its interpreter as the program.",
                                this);
        hint->setWordWrap(true);
        arguments_row->addWidget(hint, 1);
        auto* import = new QPushButton("Import compilation database\u2026", this);
        import->setObjectName("buildImportDatabase");
        arguments_row->addWidget(import);
        layout->addLayout(arguments_row);
        arguments_ = new QPlainTextEdit("[]", this);
        arguments_->setObjectName("buildArguments");
        layout->addWidget(arguments_, 1);
        auto* environment_body = new QWidget(this);
        environment_body->setObjectName("buildEnvironmentDetails");
        auto* environment_layout = new QVBoxLayout(environment_body);
        environment_layout->setContentsMargins(ui::flush_margins);
        auto* environment_row = new QHBoxLayout;
        environment_row->addWidget(make_disclosure("Environment", "buildEnvironmentToggle", *environment_body, this));
        environment_summary_ = new QLabel(this);
        environment_summary_->setObjectName("buildEnvironmentSummary");
        environment_summary_->setTextFormat(Qt::PlainText);
        environment_summary_->setWordWrap(true);
        environment_row->addWidget(environment_summary_, 1);
        layout->addLayout(environment_row);
        inherit_ = new QCheckBox("Inherit the environment used to start diffzilla", this);
        inherit_->setObjectName("buildInheritEnvironment");
        inherit_->setChecked(true);
        environment_layout->addWidget(inherit_);
        auto* capture_row = new QHBoxLayout;
        auto* freeze = new QPushButton("Freeze effective environment", this);
        freeze->setObjectName("buildFreezeEnvironment");
        frozen_label_ = new QLabel(this);
        frozen_label_->setObjectName("buildFrozenEnvironment");
        frozen_label_->setTextFormat(Qt::PlainText);
        frozen_label_->setWordWrap(true);
        capture_row->addWidget(freeze);
        capture_row->addWidget(frozen_label_, 1);
        environment_layout->addLayout(capture_row);
        connect(freeze, &QPushButton::clicked, this, [this] { freeze_environment(); });
        auto* toolchain_row = new QHBoxLayout;
        toolchain_profile_ = new QComboBox(this);
        toolchain_profile_->setObjectName("buildToolchainProfile");
        toolchain_profile_->addItems({"msvc6", "msvc5"});
        toolchain_root_ = new QLineEdit(this);
        toolchain_root_->setObjectName("buildToolchainRoot");
        toolchain_root_->setPlaceholderText("Install root: Microsoft Visual Studio (VC6) or DEVSTUDIO (VC5)");
        auto* derive = new QPushButton("Derive toolchain environment", this);
        derive->setObjectName("buildDeriveEnvironment");
        derive->setToolTip("Adds PATH, INCLUDE and LIB from the install root without running the setup script.");
        toolchain_row->addWidget(toolchain_profile_);
        toolchain_row->addWidget(toolchain_root_, 1);
        toolchain_row->addWidget(derive);
        environment_layout->addLayout(toolchain_row);
        connect(derive, &QPushButton::clicked, this, [this] { derive_environment(); });
        auto* script_row = new QHBoxLayout;
        setup_script_ = new QLineEdit(this);
        setup_script_->setObjectName("buildSetupScript");
        setup_script_->setPlaceholderText("Setup script (.bat or .cmd), such as VCVARS32.BAT or vsvars32.bat");
        setup_arguments_ = new QLineEdit(this);
        setup_arguments_->setObjectName("buildSetupArguments");
        setup_arguments_->setPlaceholderText("Script arguments");
        auto* capture_button = new QPushButton("Run setup script", this);
        capture_button->setObjectName("buildCaptureScriptEnvironment");
        capture_button->setToolTip("Runs the script once through cmd, over the environment this command would get, "
                                   "and adds the variables it sets or removes. A build refuses to start after the "
                                   "script changes.");
        script_row->addWidget(setup_script_, 2);
        script_row->addWidget(setup_arguments_, 1);
        script_row->addWidget(capture_button);
        environment_layout->addLayout(script_row);
        connect(capture_button, &QPushButton::clicked, this, [this] { capture_script(); });
        auto* env_hint = new QLabel("Local environment overrides: [[\"NAME\", \"value\"], [\"REMOVE_NAME\", null]]. An "
                                    "empty string sets an empty variable.",
                                    this);
        env_hint->setWordWrap(true);
        environment_layout->addWidget(env_hint);
        variables_ = new QPlainTextEdit("[]", this);
        variables_->setObjectName("buildEnvironment");
        variables_->setMaximumHeight(ui::compact_text_height);
        environment_layout->addWidget(variables_);
        layout->addWidget(environment_body);
        preview_ = new QPlainTextEdit(this);
        preview_->setObjectName("buildCommandPreview");
        preview_->setReadOnly(true);
        preview_->setFont(ui::code_font());
        preview_->setMaximumHeight(ui::compact_text_height);
        layout->addWidget(make_disclosure("Technical details", "buildCommandPreviewToggle", *preview_, this));
        layout->addWidget(preview_, 1);
        unit_binding = unit_role_ ? std::optional<build::UnitCommandBinding>{} : std::move(binding);
        validate_unit_ = new QPushButton("Validate object paths", this);
        validate_unit_->setObjectName("buildValidateUnitPaths");
        validate_unit_->setVisible(unit_role_);
        layout->addWidget(validate_unit_);
        connect(validate_unit_, &QPushButton::clicked, this, [this] { validate_unit_paths(); });

        issue_ = new QLabel(this);
        issue_->setObjectName("buildReviewProblem");
        issue_->setTextFormat(Qt::PlainText);
        issue_->setWordWrap(true);
        layout->addWidget(issue_);
        launch_line_ = new QLabel(this);
        launch_line_->setObjectName("buildLaunchLine");
        launch_line_->setTextFormat(Qt::PlainText);
        launch_line_->setWordWrap(true);
        launch_line_->setTextInteractionFlags(Qt::TextSelectableByMouse);
        layout->addWidget(launch_line_);
        auto* note = new QLabel("Approval for this configuration is stored on this machine. Changes require "
                                "another approval. Opening a project does not run a build.",
                                this);
        note->setWordWrap(true);
        layout->addWidget(note);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
        save_ = buttons->addButton("Save without running", QDialogButtonBox::ActionRole);
        save_->setObjectName("buildSaveProposal");
        approve_ = buttons->addButton("Approve and run", QDialogButtonBox::AcceptRole);
        approve_->setObjectName("buildApproveRun");
        approve_->setAutoDefault(false);
        approve_->setDefault(false);
        save_->setDefault(true);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(save_, &QPushButton::clicked, this, [this] {
            approved_ = false;
            accept();
        });
        connect(approve_, &QPushButton::clicked, this, [this] {
            approved_ = true;
            accept();
        });
        connect(browse, &QPushButton::clicked, this, [this] {
            QPointer<ReviewDialog> self(this);
            auto selected = QFileDialog::getOpenFileName(this, "Choose build program", program_->text());
            if (self && !selected.isEmpty())
                program_->setText(selected);
        });
        connect(import, &QPushButton::clicked, this, [this] { import_database(); });
        if (initial) {
            const auto& c = initial->specification().process;
            program_->setText(text(c.executable));
            cwd_->setText(text(*c.working_directory));
            arguments_->setPlainText(QString::fromUtf8(QJsonDocument(arguments_json(c)).toJson()));
            frozen_ = c.environment.snapshot;
            inherit_->setChecked(c.environment.inherit);
            variables_->setPlainText(QString::fromUtf8(QJsonDocument(variables_json(c.environment)).toJson()));
        }
        for (auto* edit : {program_, cwd_})
            connect(edit, &QLineEdit::textChanged, this, [this] { validate(); });
        for (auto* edit : {arguments_, variables_})
            connect(edit, &QPlainTextEdit::textChanged, this, [this] { validate(); });
        connect(inherit_, &QCheckBox::toggled, this, [this](bool inherit) {
            if (inherit)
                frozen_.reset();
            validate();
        });
        validate();
    }
    std::optional<build::CommandProposal> proposal;
    bool approved_ = false;
    std::optional<build::UnitCommandBinding> unit_binding;
    // The last capture, while the reviewed variables still hold all of its values.
    std::optional<ScriptCaptureRecord> script_capture() const
    {
        if (!script_capture_ || !proposal)
            return {};
        const auto& variables = proposal->specification().process.environment.variables;
        for (const auto& wanted : script_capture_->overrides)
            if (std::ranges::find_if(variables, [&](const auto& v) {
                    return v.name == wanted.name && v.value == wanted.value;
                }) == variables.end())
                return {};
        return script_capture_;
    }
    // Pre-fills the script of an earlier capture, so recapturing is one click.
    void offer_script(const QString& script, const QString& arguments)
    {
        setup_script_->setText(script);
        setup_arguments_->setText(arguments);
    }

  private:
    // Variables the setup script sets replace same-named overrides; it runs over
    // the environment this command would get, overrides included.
    void capture_script()
    {
        try {
            const auto script = setup_script_->text().trimmed();
            const auto arguments = setup_arguments_->text().trimmed();
            need(!script.isEmpty(), "Choose a setup script to run");
            auto base = environment(inherit_->isChecked(), parse_array(variables_->toPlainText()));
            if (!base.inherit)
                base.snapshot = frozen_;
            const auto sha256 = file_sha256(script);
            const auto captured = detail::capture_script_environment(
                native_path(script), arguments.toStdString(), base, {},
                std::chrono::steady_clock::now() + std::chrono::minutes(2));
            auto overrides = detail::captured_environment_overrides(captured);
            const auto same = [](const detail::ProcessString& left, const detail::ProcessString& right) {
                return text(fs::path(left)).compare(text(fs::path(right)), Qt::CaseInsensitive) == 0;
            };
            std::erase_if(base.variables, [&](const auto& old) {
                return std::ranges::any_of(overrides, [&](const auto& v) { return same(v.name, old.name); });
            });
            for (const auto& value : overrides)
                base.variables.push_back(value);
            variables_->setPlainText(QString::fromUtf8(QJsonDocument(variables_json(base)).toJson()));
            script_capture_ = ScriptCaptureRecord{script, arguments, sha256, std::move(overrides)};
            validate();
            auto message = QString("Variables read from the setup script: %1")
                               .arg(static_cast<qulonglong>(script_capture_->overrides.size()));
            if (captured.exit_code && *captured.exit_code != 0)
                message += QString("; it exited with %1").arg(*captured.exit_code);
            issue_->setText(message + ".");
        } catch (const std::exception& error) {
            issue_->setText(QString::fromUtf8(error.what()).left(4096));
        }
    }
    void validate_unit_paths()
    {
        if (!proposal || !unit_)
            return;
        QPointer<ReviewDialog> self(this);
        try {
            const auto selected = *proposal;
            auto binding = capture_unit_command_binding(selected, *unit_, this);
            if (!self)
                return;
            if (binding && proposal && proposal->fingerprint() == selected.fingerprint()) {
                unit_binding = *binding;
                validate();
            }
        } catch (const std::exception& error) {
            if (self)
                issue_->setText(QString::fromUtf8(error.what()).left(4096));
        }
    }
    void freeze_environment()
    {
        try {
            auto policy = environment(inherit_->isChecked(), parse_array(variables_->toPlainText()));
            if (!policy.inherit)
                policy.snapshot = frozen_;
            detail::ProcessEnvironment captured;
            if (const auto failed = detail::freeze_process_environment(policy, captured))
                throw std::invalid_argument(failed->message);
            frozen_ = std::move(captured.snapshot);
            {
                const QSignalBlocker inherit_signal(inherit_), variables_signal(variables_);
                inherit_->setChecked(false);
                variables_->setPlainText("[]");
            }
            validate();
        } catch (const std::exception& error) {
            issue_->setText(QString::fromUtf8(error.what()).left(4096));
        }
    }
    // Derived values replace same-named overrides; other overrides stay. The
    // inherited part comes from the environment the command would inherit.
    void derive_environment()
    {
        try {
            const auto profile =
                detail::toolchain_environment_profile(toolchain_profile_->currentText().toStdString());
            need(profile.has_value(), "Unknown toolchain profile");
            const auto derived =
                detail::derive_toolchain_environment(*profile, native_path(toolchain_root_->text().trimmed()));
            const bool inherit = inherit_->isChecked();
            const auto snapshot = frozen_;
            const auto same = [](const detail::ProcessString& left, const detail::ProcessString& right) {
                return text(fs::path(left)).compare(text(fs::path(right)), Qt::CaseInsensitive) == 0;
            };
            const detail::InheritedEnvironment inherited =
                [&](const detail::ProcessString& name) -> std::optional<detail::ProcessString> {
                if (inherit)
                    return detail::current_process_variable(name);
                if (!snapshot)
                    return std::nullopt;
                for (const auto& entry : snapshot->entries()) {
                    const auto at = entry.find(static_cast<detail::ProcessString::value_type>('='), 1);
                    if (at != entry.npos && same(entry.substr(0, at), name))
                        return entry.substr(at + 1);
                }
                return std::nullopt;
            };
            auto values = detail::resolve_toolchain_environment(derived, inherited);
            auto current = environment(inherit, parse_array(variables_->toPlainText()));
            std::erase_if(current.variables, [&](const auto& old) {
                return std::ranges::any_of(values, [&](const auto& v) { return same(v.name, old.name); });
            });
            for (auto& value : values)
                current.variables.push_back(std::move(value));
            QStringList missing;
            for (const auto& variable : derived.variables)
                for (const auto& entry : variable.entries)
                    if (!entry.exists)
                        missing.append(text(entry.path));
            variables_->setPlainText(QString::fromUtf8(QJsonDocument(variables_json(current)).toJson()));
            validate();
            if (!missing.isEmpty())
                issue_->setText(("Derived directories that do not exist: " + missing.join("; ")).left(4096));
        } catch (const std::exception& error) {
            issue_->setText(QString::fromUtf8(error.what()).left(4096));
        }
    }
    // What the command will run with stays in view while its controls are collapsed.
    void update_environment_summary()
    {
        auto summary = inherit_->isChecked() ? QString("Inherits the environment used to start diffzilla")
                       : frozen_ ? QString("Frozen: %1 entries").arg(static_cast<qulonglong>(frozen_->entries().size()))
                                 : QString("No inherited environment");
        try {
            QStringList names;
            for (const auto& entry : parse_array(variables_->toPlainText()))
                names << entry.toArray().at(0).toString();
            if (!names.isEmpty())
                summary += " \u00b7 overrides: " + names.join(", ");
        } catch (const std::exception&) {
            summary += " \u00b7 overrides need fixing";
        }
        environment_summary_->setText(summary);
    }
    void validate()
    {
        frozen_label_->setText(frozen_ ? QString("Frozen environment: %1 entries in this local command")
                                             .arg(static_cast<qulonglong>(frozen_->entries().size()))
                                       : QString{});
        update_environment_summary();
        proposal.reset();
        try {
            for (const auto& value : {program_->text(), cwd_->text(), arguments_->toPlainText()})
                if (const auto token = build::placeholder_in(value.toUtf8().toStdString()))
                    throw std::invalid_argument(
                        "This command would pass " + *token +
                        " to the program as text. Placeholders are replaced only in Command line mode and in "
                        "Shared commands. Use one of those, or write the value itself.");
            build::CommandSpecification input;
            input.project_root = native_path(root_);
            auto& c = input.process;
            c.executable = native_path(program_->text());
            c.working_directory = native_path(cwd_->text());
            c.arguments = arguments(parse_array(arguments_->toPlainText()));
            c.environment = environment(inherit_->isChecked(), parse_array(variables_->toPlainText()));
            if (!c.environment.inherit)
                c.environment.snapshot = frozen_;
            c.output_policy = detail::ProcessOutputPolicy::RetainTail;
            proposal = build::propose_command(std::move(input));
            if (unit_binding &&
                (!unit_ || unit_binding->command_fingerprint() != proposal->fingerprint() ||
                 unit_binding->input_key() != build::unit_command_input_key(unit_->configuration, unit_->unit)))
                unit_binding.reset();
            auto preview = QJsonDocument::fromJson(encode(*proposal)).object();
            if (unit_binding) {
                const auto& paths = unit_binding->paths();
                QJsonObject bound{{"unit", QString::fromStdString(paths.unit.id)},
                                  {"object", text(*paths.unit.object)},
                                  {"resolved_program", text(paths.program)},
                                  {"resolved_directory", text(paths.working_directory)},
                                  {"binding", QString::fromStdString(unit_binding->fingerprint())}};
                if (paths.unit.source)
                    bound.insert("source", text(*paths.unit.source));
                preview.insert("reviewed_unit_paths", bound);
            }

            if (frozen_) {
                preview.remove("environment_snapshot");
                QJsonArray entries;
                for (const auto& entry : frozen_->entries())
                    entries.append(text(fs::path(entry)));
                preview.insert("captured_environment_entries", entries);
            }
            preview_->setPlainText(QString::fromUtf8(QJsonDocument(preview).toJson(QJsonDocument::Indented)));
            const auto& process = proposal->specification().process;
#ifdef _WIN32
            const auto command_line = QString::fromStdWString(detail::windows_process_command_line(process));
#else
            QStringList words{text(process.executable)};
            for (const auto& argument : process.arguments)
                words.push_back(text(argument));
            const auto command_line = QString::fromUtf8(QJsonDocument(QJsonArray::fromStringList(words)).toJson(QJsonDocument::Compact));
#endif
            launch_line_->setText(QString("Runs: %1\nRun in: %2").arg(command_line, text(*process.working_directory)));
            launch_line_->show();
            issue_->clear();
        } catch (const std::exception& error) {
            issue_->setText(QString::fromUtf8(error.what()).left(4096));
            preview_->clear();
            launch_line_->hide();
        }
        if (unit_role_) {
            if (unit_binding) {
                const auto& paths = unit_binding->paths();
                bound_unit_->setText(
                    QString("Object ID: %1\nSource file: %2\nObject file: %3\nProgram: %4\nRun in: %5")
                        .arg(QString::fromStdString(paths.unit.id).left(256),
                             paths.unit.source ? text(*paths.unit.source).left(512) : "not configured",
                             text(*paths.unit.object).left(512), text(paths.program).left(512),
                             text(paths.working_directory).left(512)));
            } else
                bound_unit_->setText("Object paths await validation.");
        }
        save_->setEnabled(proposal.has_value() && !response_files_ && (!unit_role_ || unit_binding.has_value()));
        approve_->setEnabled(proposal.has_value() && !response_files_ && (!unit_role_ || unit_binding.has_value()));
        validate_unit_->setEnabled(unit_role_ && unit_ && proposal &&
                                   !proposal->specification().process.environment.inherit &&
                                   proposal->specification().process.environment.snapshot);
        if (unit_role_ && proposal && !unit_binding && !response_files_)
            issue_->setText(
                "Freeze the complete environment, then validate the object paths before saving or approving.");
        if (response_files_ && proposal)
            issue_->setText("This record reads response files, which MSDEV deletes after each build. Record the "
                            "build with record-build and import the compile records record-log writes instead.");
    }
    void import_database()
    {
        QPointer<ReviewDialog> self(this);
        const auto path =
            QFileDialog::getOpenFileName(this, "Choose compile_commands.json", {}, "Compilation databases (*.json)");
        if (!self || path.isEmpty())
            return;
        try {
            const auto selected = choose_compile_record(native_path(path), native_path(root_), unit_, this);
            if (!self || !selected)
                return;
            const auto& record = selected->record;
            response_files_ = record.response_files;
            QJsonArray argv;
            for (std::size_t i = 1; i < record.arguments.size(); ++i)
                argv.append(QString::fromUtf8(record.arguments[i]));
            program_->setText(QString::fromUtf8(record.arguments.front()));
            cwd_->setText(QString::fromUtf8(record.directory));
            arguments_->setPlainText(QString::fromUtf8(QJsonDocument(argv).toJson()));
            validate();
            if (!response_files_)
                issue_->setText("Imported arguments unchanged. Resolve a bare program name and review the local "
                                "environment; the database does not record it.");
        } catch (const std::exception& error) {
            if (self)
                issue_->setText(QString::fromUtf8(error.what()).left(4096));
        }
    }
    QString root_;
    std::optional<CompilePickerUnit> unit_;
    QLineEdit *program_, *cwd_;
    QPlainTextEdit *arguments_, *variables_, *preview_;
    QCheckBox* inherit_;
    std::shared_ptr<const detail::CapturedProcessEnvironment> frozen_;
    QLabel* frozen_label_;
    QLabel* environment_summary_;
    QLabel* issue_;
    QLabel* launch_line_;
    QLabel* bound_unit_;
    QPushButton *save_, *approve_, *validate_unit_;
    bool unit_role_ = false;
    QComboBox* toolchain_profile_;
    QLineEdit* toolchain_root_;
    QLineEdit *setup_script_, *setup_arguments_;
    std::optional<ScriptCaptureRecord> script_capture_;
    bool response_files_ = false;
};
QByteArray approval_authority()
{
    static const auto authority = [] {
        auto machine = QSysInfo::machineUniqueId();
        // No persistent identity means no cross-restart approval restoration.
        if (machine.isEmpty())
            machine = QUuid::createUuid().toRfc4122();
        QByteArray input("diffzilla/local-build-approval/v1");
        input.append('\0');
        input.append(machine);
        input.append('\0');
        // Approvals follow the user profile across launches with different build-lock locations.
        input.append(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation).toUtf8());
        return QCryptographicHash::hash(input, QCryptographicHash::Sha256);
    }();
    return authority;
}
std::set<QString>& blocked_local_restores()
{
    // A failed persistent revocation must still hold for this app session.
    static std::set<QString> roots;
    return roots;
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
} // namespace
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
struct BuildResolveState {
    std::mutex mutex;
    std::optional<build::CommandProposal> proposal;
    std::exception_ptr error;
    std::string scope, input_key, expected_paths;
    bool done = false, for_launch = false, include_program = true;
    std::optional<build::UnitCommandBinding> unit_binding;
    bool unit_validation = false;
    std::string unit_slot;
    std::uint64_t generation = 0;
};
BuildPanel::BuildPanel(QString root, std::function<bool()> ready, QWidget* parent)
    : QWidget(parent), root_(std::move(root)), ready_(std::move(ready)), approvals_(local_registry(root_))
{
    setObjectName("diffBuildPanel");
    root_group_ =
        "localBuild/v1/" +
        QString::fromLatin1(QCryptographicHash::hash(root_.toUtf8(), QCryptographicHash::Sha256).toHex());
    simple_approval_stored_ = !QSettings().value(root_group_ + "/simple/approved").toByteArray().isEmpty();
    connect(this, &BuildPanel::activeChanged, &output_reads(),
            [this](bool active) { output_reads().set_build_active(this, active); });
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::compact_margins);
    layout->setSpacing(ui::spacing_row);
    simple_form_ = new QWidget(this);
    auto *simple_layout = new QFormLayout(simple_form_);
    simple_layout->setContentsMargins(ui::flush_margins);
    simple_command_ = new QLineEdit(simple_form_);
    simple_command_->setObjectName("simpleBuildCommand");
    simple_command_->setMaxLength(32001);
    simple_command_->setFont(ui::code_font());
    simple_command_->setToolTip("Runs the command through the system cmd.exe. {object_id}, {object_name}, "
                                "{source} and {object} are replaced for the open object. A build runs "
                                "files in Run in, including makefiles and batch files.");
    simple_layout->addRow("Command", simple_command_);
    simple_directory_ = new QLineEdit(simple_form_);
    simple_directory_->setObjectName("simpleBuildRunIn");
    simple_directory_->setPlaceholderText("Project folder");
    simple_directory_->setMaxLength(4096);
    auto *directory_row = new QHBoxLayout;
    directory_row->addWidget(simple_directory_, 1);
    auto *browse = new QPushButton("Choose…", simple_form_);
    browse->setObjectName("simpleBuildBrowse");
    directory_row->addWidget(browse);
    simple_layout->addRow("Run in", directory_row);
    simple_resolved_ = new QLabel(simple_form_);
    simple_resolved_->setObjectName("simpleBuildResolvedDirectory");
    simple_resolved_->setTextFormat(Qt::PlainText);
    simple_resolved_->setWordWrap(true);
    simple_layout->addRow(simple_resolved_);
    simple_expanded_ = new QLabel(simple_form_);
    simple_expanded_->setObjectName("simpleBuildExpandedCommand");
    simple_expanded_->setTextFormat(Qt::PlainText);
    simple_expanded_->setWordWrap(true);
    simple_expanded_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    simple_expanded_->hide();
    simple_layout->addRow(simple_expanded_);
    layout->addWidget(simple_form_);
    command_receipt_ = new QLabel(this);
    command_receipt_->setObjectName("diffBuildCommandReceipt");
    command_receipt_->setTextFormat(Qt::PlainText);
    command_receipt_->setWordWrap(true);
    command_receipt_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    command_receipt_->hide();
    layout->addWidget(command_receipt_);
    const auto track = [this](QLineEdit *field, TypedField &typed, const QSet<QString> &file_values) {
        connect(field, &QLineEdit::textEdited, this, [field, &typed, &file_values](const QString &value) {
            const bool untrusted_history = typed.untrusted_history || !typed.eligible ||
                                           (!value.isEmpty() && file_values.contains(value));
            if (untrusted_history)
            {
                // QLineEdit records Delete/Undo as edits too. Remove the pre-edit program/file
                // value from history before an empty field can begin a new typing record.
                const auto cursor = field->cursorPosition();
                const QSignalBlocker blocker(field);
                field->setText(value);
                field->setCursorPosition(cursor);
                if (typed.eligible && !file_values.contains(value))
                    typed.untrusted_history = false;
            }
            if (value.isEmpty())
            {
                typed.eligible = true;
                typed.untrusted_history = false;
            }
            else if (file_values.contains(value))
            {
                typed.eligible = false;
                typed.untrusted_history = true;
            }
            if (typed.eligible && !file_values.contains(value))
                typed.edited = value;
            else
                typed.edited.reset();
        });
        connect(field, &QLineEdit::textChanged, this, [this, &typed](const QString &value) {
            if (!typed.edited || *typed.edited != value)
            {
                typed.edited.reset();
                typed.eligible = value.isEmpty();
                typed.untrusted_history = !value.isEmpty();
            }
            update_simple_directory();
            update_actions();
        });
        connect(field, &QLineEdit::returnPressed, this, &BuildPanel::run);
    };
    track(simple_command_, simple_command_typed_, file_commands_);
    track(simple_directory_, simple_directory_typed_, file_directories_);
    connect(browse, &QPushButton::clicked, this, [this] {
        auto initial = root_;
        QSettings settings;
        try
        {
            if (!simple_directory_->text().isEmpty())
            {
                const auto path = resolve_settings_path(native_path(root_),
                                                        simple_directory_->text().toUtf8().toStdString());
                if (may_probe_network_path(settings, root_, text(path)))
                    initial = text(path);
            }
            const auto chosen = simple_directory_picker_ ? simple_directory_picker_(initial)
                                                        : QFileDialog::getExistingDirectory(this, "Choose Run in", initial);
            if (!chosen.isEmpty())
            {
                simple_directory_typed_ = {false, {}, true};
                simple_directory_->setText(QDir::fromNativeSeparators(chosen));
            }
        }
        catch (const std::exception &error)
        {
            status_->setText(QString::fromUtf8(error.what()));
        }
    });
    auto* controls = new QHBoxLayout;
    run_ = new QPushButton("Build", this);
    run_->setObjectName("runDiffBuild");
    ui::set_primary(*run_);
    cancel_ = new QPushButton("Cancel", this);
    cancel_->setObjectName("cancelDiffBuild");
    cancel_->setToolTip("Stops the command and the processes it started within the build. You do not need to approve it again.");
    on_change_ = new QCheckBox("Build when a source file changes", this);
    on_change_->setObjectName("buildOnSourceChange");
    auto *settings = new QPushButton("Settings…", this);
    settings->setObjectName("buildSettings");
    connect(settings, &QPushButton::clicked, this, &BuildPanel::settingsRequested);
    for (auto *button : {run_, cancel_, settings})
        controls->addWidget(button);
    controls->addWidget(on_change_);
    controls->addStretch();
    layout->addLayout(controls);
    status_ = new QLabel("Enter a command, or open Settings.", this);
    status_->setObjectName("diffBuildStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    auto *advanced = new QWidget(this);
    auto *advanced_layout = new QVBoxLayout(advanced);
    advanced_layout->setContentsMargins(ui::compact_margins);
    advanced_layout->setSpacing(ui::spacing_row);
    layout->addWidget(make_disclosure("Advanced", "buildAdvanced", *advanced, this));
    layout->addWidget(advanced);
    command_scope_ = new QComboBox(advanced);
    command_scope_->setObjectName("buildCommandScope");
    command_scope_->addItems({"Command line", "Project command", "Object command"});
    command_scope_->setToolTip(
        "Choose the command line, a project command, or a command for the selected object.");
    advanced_layout->addWidget(command_scope_);
    connect(command_scope_, &QComboBox::currentIndexChanged, this, [this](int index) {
        if (active_ || resolving_ || reviewing_)
        {
            const QSignalBlocker blocker(command_scope_);
            command_scope_->setCurrentIndex(simple_mode_ ? 0 : unit_mode_ ? 2 : 1);
            return;
        }
        simple_mode_ = index == 0;
        simple_form_->setVisible(simple_mode_);
        set_command_scope(index == 2);
    });
    auto *local = new QHBoxLayout;
    configure_ = new QPushButton("Configure…", advanced);
    configure_->setObjectName("configureDiffBuild");
    configure_->setToolTip(
        "Imports or enters a local build command for review. Saving it does not approve it.");
    revoke_ = new QPushButton("Revoke approval", advanced);
    revoke_->setObjectName("revokeDiffBuild");
    timeout_ = new QSpinBox(advanced);
    timeout_->setObjectName("diffBuildTimeout");
    timeout_->setRange(1, 1440);
    timeout_->setValue(30);
    timeout_->setSuffix(" min");
    local->addWidget(configure_);
    local->addWidget(revoke_);
    local->addStretch();
    local->addWidget(new QLabel("Timeout", advanced));
    local->addWidget(timeout_);
    advanced_layout->addLayout(local);
    auto* project_controls = new QHBoxLayout;
    project_edit_ = new QPushButton("Shared commands…", advanced);
    project_edit_->setObjectName("editProjectBuild");
    project_edit_->setToolTip("Edits Shared commands. Paths are in Settings. Apply uses the commands now; "
                              "File > Save saves them. Neither builds nor approves a command.");
    project_all_ = new QPushButton("Review full project build…", advanced);
    project_all_->setObjectName("reviewProjectBuildAll");
    project_unit_ = new QPushButton("Review object command…", advanced);
    project_unit_->setObjectName("reviewProjectBuildUnit");
    select_unit_ = new QPushButton("Choose object…", advanced);
    select_unit_->setObjectName("selectProjectBuildUnit");
    select_unit_->setToolTip("Chooses a current-project object by ID or unique name. Clear the choice to follow the mapping selection again.");
    for (auto *button : {project_edit_, select_unit_, project_all_, project_unit_})
        project_controls->addWidget(button);
    project_controls->addStretch();
    advanced_layout->addLayout(project_controls);
    unit_label_ = new ElidedLabel("No object selected for object commands.", advanced);
    unit_label_->setObjectName("projectBuildUnit");
    unit_label_->setTextFormat(Qt::PlainText);
    advanced_layout->addWidget(unit_label_);
    source_label_ = new QLabel("Command to run", advanced);
    source_label_->setObjectName("diffBuildSource");
    source_label_->setTextFormat(Qt::PlainText);
    source_label_->setWordWrap(true);
    source_label_->setBuddy(command_scope_);
    advanced_layout->insertWidget(0, source_label_);
    output_ = new QPlainTextEdit(this);
    output_->setObjectName("diffBuildOutput");
    output_->setReadOnly(true);
    output_->setUndoRedoEnabled(false);
    output_->setLineWrapMode(QPlainTextEdit::NoWrap);
    output_->setFont(ui::code_font());
    output_->setPlaceholderText("Build output appears here.");
    output_->setMaximumBlockCount(4000);
    auto *output_tabs = new QTabWidget(this);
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
    connect(configure_, &QPushButton::clicked, this, &BuildPanel::configure);
    connect(run_, &QPushButton::clicked, this, &BuildPanel::run);
    connect(cancel_, &QPushButton::clicked, this, &BuildPanel::cancel);
    connect(revoke_, &QPushButton::clicked, this, &BuildPanel::revoke);
    connect(project_edit_, &QPushButton::clicked, this, &BuildPanel::edit_project);
    connect(select_unit_, &QPushButton::clicked, this, &BuildPanel::select_project_unit);
    connect(project_all_, &QPushButton::clicked, this, [this] { review_shared("all"); });
    connect(project_unit_, &QPushButton::clicked, this, [this] { review_shared("unit"); });
    // Editors save in bursts; act once the sources have been quiet.
    source_quiet_ = new QTimer(this);
    source_quiet_->setSingleShot(true);
    source_quiet_->setInterval(750);
    connect(source_quiet_, &QTimer::timeout, this, &BuildPanel::act_on_source_changes);
    connect(on_change_, &QCheckBox::toggled, this, &BuildPanel::set_source_watch);
    connect(this, &BuildPanel::finished, this, &BuildPanel::after_build);
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state == Qt::ApplicationActive)
        {
            simple_approval_stored_ =
                !QSettings().value(root_group_ + "/simple/approved").toByteArray().isEmpty();
            update_actions();
        }
    });
    load_local();
    update_actions();
}
QSize BuildPanel::minimumSizeHint() const
{
    return QWidget::minimumSizeHint().expandedTo(
        QSize(ui::build_panel_min_width, ui::build_panel_min_height));
}
BuildPanel::~BuildPanel()
{
    timer_->stop();
    source_watcher_.reset();
    if (source_worker_.joinable()) {
        source_worker_.request_stop();
        source_worker_.join();
    }
    if (resolver_.joinable()) {
        resolver_.request_stop();
        resolver_.join();
    }
    if (worker_.joinable()) {
        worker_.request_stop();
        approvals_->revoke_all();
        worker_.join();
    }
    release_locks();
}
void BuildPanel::update_simple_directory()
{
    if (!simple_resolved_)
        return;
    try
    {
        const auto value = simple_directory_->text().toUtf8().toStdString();
        simple_resolved_->setText(QDir::toNativeSeparators(
            QDir::cleanPath(text(resolve_settings_path(native_path(root_), value.empty() ? "." : value)))));
    }
    catch (const std::exception &error)
    {
        simple_resolved_->setText(QString::fromUtf8(error.what()));
    }
    update_simple_expansion();
}
void BuildPanel::update_simple_expansion()
{
    if (!simple_expanded_)
        return;
    const auto command = simple_command_->text();
    simple_expanded_->setVisible(command.contains('{') || command.contains('}'));
    if (simple_expanded_->isHidden())
        return;
    try
    {
        const auto unit = project_ready_ && project_.unit ? &*project_.unit : nullptr;
        simple_expanded_->setText("Runs: " + QString::fromUtf8(build::expand_simple_command(
                                                 command.toUtf8().toStdString(), project_.configuration,
                                                 native_path(root_), unit)));
    }
    catch (const std::exception &error)
    {
        simple_expanded_->setText(QString::fromUtf8(error.what()).left(4096));
    }
}
void BuildPanel::sync_simple_fields()
{
    const auto command = QString::fromUtf8(project_.configuration.command());
    auto directory = QString::fromUtf8(project_.configuration.run_in());
    if (!simple_applied_settings_.empty() &&
        project_.configuration.digest() == simple_applied_settings_ &&
        (simple_captured_directory_.isEmpty() ? std::string{}
             : settings_path(simple_captured_directory_.toUtf8().toStdString(), DiffSettingsFile::ThisMachine)) ==
            project_.configuration.run_in())
        directory = simple_captured_directory_;
    const bool approved = simple_mode_ && proposal_ && approval_ && locally_approved() &&
                          simple_captured_command_ == command && simple_captured_directory_ == directory;
    const QSignalBlocker command_blocker(simple_command_), directory_blocker(simple_directory_);
    simple_command_typed_ = {command.isEmpty() || approved, {}, !command.isEmpty()};
    simple_directory_typed_ = {directory.isEmpty() || approved, {}, !directory.isEmpty()};
    simple_command_->setText(command);
    simple_directory_->setText(directory);
    if (simple_mode_ && !active_ && !reviewing_)
        status_->setText(command.isEmpty() ? "Enter a command, or open Settings."
                         : approved        ? "Command approved on this machine."
                                           : "The command needs approval on this machine before it runs.");
    update_simple_directory();
}
void BuildPanel::remember_file_values()
{
    auto &history = build_input_history(root_);
    history.remember(project_.configuration, project_.settings_unsaved);
    file_commands_ = history.commands;
    file_directories_ = history.directories;
}
void BuildPanel::save_simple_approval()
{
    need(simple_mode_ && proposal_.has_value(), "No Command to approve.");
    QSettings settings;
    const auto key = group();
    settings.setValue(key + "/approved", approval_key());
    settings.setValue(key + "/fingerprint", QByteArray::fromStdString(proposal_->fingerprint()));
    settings.setValue(key + "/authority", approval_authority());
    settings.setValue(key + "/revoked", false);
    settings.setValue(key + "/approved_epoch",
                      settings.value(root_group() + "/revocation_epoch").toByteArray());
    settings.sync();
    need(settings.status() == QSettings::NoError, "Cannot save local build settings");
    blocked_local_restores().erase(root_);
    local_problem_.clear();
    approval_ = approvals_->approve(*proposal_, approval_context());
    simple_approval_stored_ = true;
    for (auto *widget : QApplication::allWidgets())
        if (auto *panel = qobject_cast<BuildPanel *>(widget); panel && panel != this && panel->root_ == root_)
        {
            panel->simple_approval_stored_ = true;
            panel->update_actions();
        }
}
build::CommandProposal BuildPanel::propose_simple(const QString &command, const QString &directory) const
{
    // Placeholders are replaced for the object open now, at each build.
    const auto unit = project_ready_ && project_.unit ? &*project_.unit : nullptr;
    const auto expanded = build::expand_simple_command(command.toUtf8().toStdString(), project_.configuration,
                                                       native_path(root_), unit);
    if (simple_proposer_)
        return simple_proposer_(QString::fromUtf8(expanded), directory);
    return build::simple_command_proposal(expanded, directory.toUtf8().toStdString(), native_path(root_));
}
bool BuildPanel::prepare_simple()
{
    try
    {
        remember_file_values();
        const auto command = simple_command_->text(), directory = simple_directory_->text();
        const auto command_bytes = command.toUtf8();
        need(QString::fromUtf8(command_bytes) == command, "The command has a character that is not valid Unicode. Delete it and type it again.");
        build::validate_simple_command_text(command_bytes.toStdString());
        const auto working = resolve_settings_path(
            native_path(root_), directory.isEmpty() ? "." : directory.toUtf8().toStdString());
        build::validate_simple_run_in(working, {}, directory.isEmpty());
        const auto prepare_settings = [&]() -> std::optional<DiffConfiguration> {
            const auto &current = project_.configuration;
            const auto command_text = command_bytes.toStdString();
            const auto directory_text = directory.toUtf8().toStdString();
            if (!project_ready_ || !project_.editable ||
                (current.command() == command_text && current.run_in() == directory_text))
                return {};
            const auto local_value = [&](const char *key) {
                const auto entries = detail::diff_build_file_values(current, key);
                return std::ranges::any_of(entries, [](const auto &entry) {
                    return entry.file == DiffSettingsFile::ThisMachine;
                });
            };
            // A This machine command supplies the whole pair, including an absent Run in.
            const auto file = current.command().empty() || local_value("command") || local_value("run_in")
                                  ? DiffSettingsFile::ThisMachine
                                  : current.origin("build.command");
            auto config = with_diff_setting(current, {"build", "command"}, command_text, file);
            config = with_diff_setting(config, {"build", "run_in"},
                                       directory.isEmpty() ? DiffSettingValue{} : DiffSettingValue{directory_text},
                                       file);
            const auto normalized_directory = directory.isEmpty() ? std::string{} : settings_path(directory_text, file);
            if (config.command() != command_text || config.run_in() != normalized_directory)
            {
                std::string message = "Cannot save Command and Run in as the effective values. No settings were changed.";
                const auto problems = config.problems();
                const auto problem = std::ranges::find_if(problems, [](const auto &entry) {
                    return entry.message.starts_with("build") || entry.message.starts_with("malformed TOML");
                });
                if (problem != problems.end())
                    message += " " + problem->file + ", line " + std::to_string(problem->line) + ". " + problem->message;
                throw std::invalid_argument(message);
            }
            return config;
        };
        auto configuration = prepare_settings();
        QSettings settings;
        const bool approved_directory =
            proposal_ && approval_ && locally_approved() && simple_captured_directory_ == directory;
        const bool exact_command = !file_commands_.contains(command) && simple_command_typed_.edited &&
                                   *simple_command_typed_.edited == command;
        const bool exact_directory =
            (!file_directories_.contains(directory) &&
             ((simple_directory_typed_.edited && *simple_directory_typed_.edited == directory) ||
              directory.isEmpty())) ||
            approved_directory;
        const bool previous_program_changed =
            proposal_ &&
            build::propose_command(proposal_->specification()).fingerprint() != proposal_->fingerprint();
        auto candidate = propose_simple(command, directory);
        const auto stored = settings.value(group() + "/approved").toByteArray();
        const bool changed =
            previous_program_changed || (stored == key_bytes(candidate) && !stored.isEmpty() &&
                                         settings.value(group() + "/fingerprint").toByteArray() !=
                                             QByteArray::fromStdString(candidate.fingerprint()));
        simple_captured_command_ = command;
        simple_captured_directory_ = directory;
        adopt_proposal(candidate, {}, {});
        if (!locally_approved())
        {
            const bool typed = exact_command && exact_directory && !changed;
            if (!typed)
            {
                QPointer<BuildPanel> self(this);
                QPointer<QDialog> dialog = new QDialog(this);
                dialog->setObjectName("simpleBuildReview");
                dialog->setWindowTitle("Review the command");
                auto *layout = new QVBoxLayout(dialog);
                layout->setContentsMargins(ui::header_margins);
                layout->setSpacing(ui::spacing_row);
                const auto &history = build_input_history(root_);
                auto origin_bits = exact_command ? history.directory_origins.value(directory)
                                                 : history.command_origins.value(command);
                if (!origin_bits)
                {
                    if (exact_command && !simple_directory_typed_.eligible &&
                        !project_.configuration.run_in().empty())
                        origin_bits = history.directory_origins.value(
                            QString::fromUtf8(project_.configuration.run_in()));
                    else if (!exact_command && !simple_command_typed_.eligible &&
                             !project_.configuration.command().empty())
                        origin_bits = history.command_origins.value(
                            QString::fromUtf8(project_.configuration.command()));
                }
                const auto origin = changed            ? QString("The program changed since you approved it")
                                    : origin_bits == 4 ? QString("First seen with unsaved project changes")
                                    : origin_bits == 3 ? QString("Shared and This machine settings")
                                    : origin_bits == 0 ? QString("Entered in this window; review is required")
                                    : origin_bits == 1
                                        ? QString("Shared settings")
                                        : QString("This machine's settings (.local/diff.toml)");
                auto *source = new QLabel(origin, dialog);
                source->setObjectName("simpleBuildOrigin");
                source->setWordWrap(true);
                source->setTextFormat(Qt::PlainText);
                layout->addWidget(source);
                auto *warning =
                    new QLabel("A build runs files in Run in, including makefiles and batch files.", dialog);
                warning->setWordWrap(true);
                layout->addWidget(warning);
                const auto preview = [&](const char *label, const char *name, const QString &value) {
                    layout->addWidget(new QLabel(label, dialog));
                    auto *box = new QPlainTextEdit(value, dialog);
                    box->setObjectName(name);
                    box->setReadOnly(true);
                    box->setFont(ui::code_font());
                    box->setLineWrapMode(QPlainTextEdit::WidgetWidth);
                    layout->addWidget(box);
                    return box;
                };
                preview("Command", "simpleBuildCommandPreview", command);
                auto *resolved = new QLabel(
                    "Run in: " + text(*candidate.specification().process.working_directory), dialog);
                resolved->setObjectName("simpleBuildResolvedRunIn");
                resolved->setWordWrap(true);
                resolved->setTextFormat(Qt::PlainText);
                layout->addWidget(resolved);
                preview("Launched command line", "simpleBuildLaunchedLine",
                        text(fs::path(*candidate.specification().process.command_line)));
                auto *buttons = new QDialogButtonBox(dialog);
                auto *run = buttons->addButton("Run", QDialogButtonBox::AcceptRole);
                run->setObjectName("simpleBuildRun");
                run->setAutoDefault(false);
                run->setDefault(false);
                auto *cancel = buttons->addButton(QDialogButtonBox::Cancel);
                cancel->setObjectName("simpleBuildCancel");
                cancel->setDefault(true);
                layout->addWidget(buttons);
                connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
                connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
                for (const auto key : {Qt::Key_Return, Qt::Key_Enter})
                {
                    auto *shortcut = new QShortcut(QKeySequence(key), dialog);
                    shortcut->setContext(Qt::WidgetWithChildrenShortcut);
                    connect(shortcut, &QShortcut::activated, dialog, &QDialog::reject);
                }
                dialog->resize(800, 600);
                reviewing_ = true;
                update_actions();
                const auto outcome = dialog->exec();
                if (dialog)
                    dialog->deleteLater();
                if (!self)
                    return false;
                reviewing_ = false;
                update_actions();
                if (outcome != QDialog::Accepted)
                    return false;
                need(simple_mode_ && simple_command_->text() == command &&
                         simple_directory_->text() == directory,
                     "Command or Run in changed during review. Build again.");
                const auto checked = propose_simple(command, directory);
                need(checked.configuration_key() == candidate.configuration_key() &&
                         checked.fingerprint() == candidate.fingerprint(),
                     "The program changed during review. Build again.");
                configuration = prepare_settings();
            }
            save_simple_approval();
        }
        simple_command_typed_.eligible = true;
        simple_directory_typed_.eligible = true;
        if (configuration)
        {
            simple_applied_settings_ = configuration->digest();
            QPointer<BuildPanel> self(this);
            emit projectConfigurationChanged(*configuration, project_.generation);
            if (!self)
                return false;
        }
        return true;
    }
    catch (const std::exception &error)
    {
        approval_.reset();
        status_->setText(QString::fromUtf8(error.what()));
        update_actions();
        return false;
    }
}
QString BuildPanel::root_group() const
{
    return root_group_;
}
QString BuildPanel::group() const
{
    if (simple_mode_)
        return root_group() + "/simple";
    if (!unit_mode_)
        return root_group();
    need(!unit_slot_.empty(), "Choose an object in this project first.");
    return root_group() + "/unitCommands/v1/" +
           QString::fromLatin1(
               QCryptographicHash::hash(QByteArray::fromStdString(unit_slot_), QCryptographicHash::Sha256).toHex());
}
void BuildPanel::clear_command()
{
    proposal_.reset();
    approval_.reset();
    unit_binding_.reset();
    unit_launch_checked_ = false;
    shared_scope_.clear();
    shared_inputs_.clear();
    shared_paths_.clear();
    shared_invalidated_ = false;
    shared_program_override_ = false;
    launch_paths_checked_ = false;
}
void BuildPanel::set_command_scope(bool unit)
{
    if (active_ || resolving_ || reviewing_) {
        const QSignalBlocker blocker(command_scope_);
        command_scope_->setCurrentIndex(simple_mode_ ? 0 : unit_mode_ ? 2 : 1);
        return;
    }
    unit_mode_ = unit;
    unit_slot_.clear();
    clear_command();
    if (unit_mode_)
        sync_unit_slot();
    else
        load_local();
    update_actions();
}
void BuildPanel::sync_unit_slot()
{
    if (!unit_mode_ || active_ || resolving_ || reviewing_ || !project_ready_ || !project_.stable)
        return;
    const auto selected = project_ready_ && project_.stable && project_.unit ? project_.unit->id : std::string{};
    if (selected != unit_slot_) {
        unit_slot_ = selected;
        clear_command();
        if (!unit_slot_.empty())
            load_local();
    }
    if (unit_slot_.empty())
        status_->setText("Choose an object in this project to configure its command.");
}
std::optional<std::string> BuildPanel::current_unit_key() const
{
    if (!unit_mode_ || !project_ready_ || !project_.stable || !project_.unit || project_.unit->id != unit_slot_)
        return {};
    try {
        return build::unit_command_input_key(project_.configuration, *project_.unit);
    } catch (const std::exception&) {
        return {};
    }
}
bool BuildPanel::unit_matches() const
{
    if (!unit_mode_)
        return true;
    const auto key = current_unit_key();
    return unit_binding_ && key && *key == unit_binding_->input_key() && proposal_ &&
           proposal_->fingerprint() == unit_binding_->command_fingerprint() &&
           unit_binding_->paths().unit.id == unit_slot_;
}
bool BuildPanel::approval_epoch_matches(const QSettings& settings) const
{
    return settings.value(group() + "/approved_epoch").toByteArray() ==
           settings.value(root_group() + "/revocation_epoch").toByteArray();
}
std::string BuildPanel::approval_context() const
{
    return QCryptographicHash::hash(approval_key(), QCryptographicHash::Sha256).toHex().toStdString();
}
void BuildPanel::adopt_unit_binding(build::UnitCommandBinding binding)
{
    need(unit_mode_ && proposal_ && binding.paths().unit.id == unit_slot_ &&
             binding.command_fingerprint() == proposal_->fingerprint(),
         "Object binding does not match the selected command or object");
    unit_binding_ = binding;
    restore_local_approval();
    update_actions();
}
void BuildPanel::load_local()
{
    if (simple_mode_)
        return;
    if (unit_mode_ && unit_slot_.empty())
        return;
    try {
        QSettings settings;
        const auto raw = settings.value(group() + "/proposal").toByteArray();
        if (!raw.isEmpty()) {
            std::string scope, inputs, paths;
            bool program_override = false;
            auto proposal = decode(root_, raw, scope, inputs, paths, program_override);
            const auto fingerprint = settings.value(group() + "/fingerprint").toByteArray();
            if (unit_mode_ && !settings.value(group() + "/approved").toByteArray().isEmpty() &&
                !fingerprint.isEmpty() && fingerprint != QByteArray::fromStdString(proposal.fingerprint()))
                throw std::invalid_argument(
                    "The program changed since you approved it. Open Configure and approve it again.");
            std::optional<build::UnitCommandBinding> bound;
            if (unit_mode_) {
                need(scope.empty(), "This object command cannot use the role of a shared command.");
                const auto raw_binding = settings.value(group() + "/unit_binding").toByteArray();
                need(!raw_binding.isEmpty() && raw_binding.size() <= 1024 * 1024,
                     "Stored object command has no valid binding");
                bound = build::restore_unit_command_binding(
                    std::string_view(raw_binding.constData(), static_cast<std::size_t>(raw_binding.size())), proposal);
                need(bound->paths().unit.id == unit_slot_, "Stored object binding belongs to another object");
            }
            adopt_proposal(std::move(proposal), std::move(scope), std::move(inputs), std::move(paths),
                           program_override);
            if (bound)
                adopt_unit_binding(*bound);
        } else
            status_->setText(idle_hint());
    } catch (const std::exception& error) {
        status_->setText("The saved build command could not be read. Open Configure and enter it again.\nDetails: " + QString::fromUtf8(error.what()).left(4096));
    }
}
void BuildPanel::set_proposal(build::CommandProposal proposal)
{
    if (simple_mode_)
        command_scope_->setCurrentIndex(1);
    adopt_proposal(std::move(proposal), {}, {});
}
void BuildPanel::adopt_proposal(build::CommandProposal proposal, std::string scope, std::string inputs,
                                std::string paths, bool program_override)
{
    need(!active_ && !resolving_, "Cannot change a running build or command resolution");
    need(proposal.specification().project_root.native() == native_path(root_).native(),
         "This build command belongs to another project folder.");
    unit_binding_.reset();
    unit_launch_checked_ = false;
    shared_scope_ = std::move(scope);
    shared_inputs_ = std::move(inputs);
    shared_invalidated_ = false;
    shared_paths_ = std::move(paths);
    shared_program_override_ = program_override;
    launch_paths_checked_ = false;
    proposal_ = std::move(proposal);
    approval_.reset();
    restore_local_approval();
    update_actions();
}
QByteArray BuildPanel::approval_key() const
{
    need(proposal_.has_value(), "No build command");
    auto key = key_bytes(*proposal_);
    if (unit_mode_) {
        need(unit_binding_.has_value(), "Object command paths have not been validated");
        constexpr char role[] = "\0diffzilla-unit-command-approval-v1\0";
        key.append(role, static_cast<qsizetype>(sizeof(role) - 1));
        key.append(QByteArray::fromStdString(unit_binding_->fingerprint()));
    }
    return key;
}
void BuildPanel::restore_local_approval()
{
    approval_.reset();
    if (unit_mode_ && !unit_matches()) {
        status_->setText("Object command needs matching reviewed paths before approval.");
        return;
    }
    QSettings settings;
    const auto stored = settings.value(group() + "/approved").toByteArray();
    const auto fingerprint = settings.value(group() + "/fingerprint").toByteArray();
    const bool matches = (shared_scope_.empty() || !shared_paths_.empty()) && !blocked_local_restores().contains(root_) &&
        settings.status() == QSettings::NoError && stored.size() <= 8 * 1024 * 1024 && stored == approval_key() &&
        !settings.value(group() + "/revoked", true).toBool() &&
        settings.value(group() + "/authority").toByteArray() == approval_authority() &&
        approval_epoch_matches(settings);
    if (matches && fingerprint == QByteArray::fromStdString(proposal_->fingerprint()))
        approval_ = approvals_->approve(*proposal_, approval_context());
    status_->setText(approval_ ? "Build command approved on this machine."
                    : matches && fingerprint.isEmpty()
                        ? "The saved approval has no program check. Open Configure and approve it again."
                    : matches
                        ? "The program changed since you approved it. Open Configure and approve it again."
                        : "Command loaded. Review it before building.");
    update_actions();
}
void BuildPanel::save_local(bool approve)
{
    need(proposal_.has_value(), "No build command");
    need(!unit_mode_ || unit_matches(), "The object inputs changed. Validate and review the object command again.");
    QSettings settings;
    const auto previous_approved = settings.value(group() + "/approved").toByteArray();
    const auto previous_raw = settings.value(group() + "/proposal").toByteArray();
    std::optional<build::CommandProposal> previous;
    if (!previous_raw.isEmpty())
        try {
            std::string scope, inputs, paths;
            bool override_program = false;
            previous = decode(root_, previous_raw, scope, inputs, paths, override_program);
        } catch (const std::invalid_argument&) {
        }
    const auto encoded = encode(*proposal_, shared_scope_, shared_inputs_, shared_paths_, shared_program_override_);
    need(encoded.size() <= 16 * 1024 * 1024, "The stored build command is too large.");
    settings.setValue(group() + "/proposal", encoded);
    if (unit_mode_) {
        const auto& binding = unit_binding_->encoded();
        settings.setValue(group() + "/unit_binding",
                          QByteArray(binding.data(), static_cast<qsizetype>(binding.size())));
    }
    if (!shared_scope_.empty()) {
        const auto& definition = project_.configuration.build_commands().at(shared_scope_);
        if (!native_path(QString::fromUtf8(definition.program)).has_parent_path()) {
            const auto key = group() + "/resolvedPrograms/" + QString::fromStdString(shared_scope_) + "/" +
                             QString::fromLatin1(QCryptographicHash::hash(QByteArray::fromStdString(definition.program),
                                                                          QCryptographicHash::Sha256)
                                                     .toHex());
            settings.setValue(key, text(proposal_->specification().process.executable));
        }
    }
    const bool changed = settings.value(group() + "/approved").toByteArray() != approval_key() ||
                         settings.value(group() + "/fingerprint").toByteArray() !=
                             QByteArray::fromStdString(proposal_->fingerprint());
    if (approve) {
        settings.setValue(group() + "/approved", approval_key());
        settings.setValue(group() + "/fingerprint", QByteArray::fromStdString(proposal_->fingerprint()));
        settings.setValue(group() + "/authority", approval_authority());
        settings.setValue(group() + "/revoked", false);
        settings.setValue(group() + "/approved_epoch",
                          settings.value(root_group() + "/revocation_epoch").toByteArray());
    } else if (changed) {
        settings.remove(group() + "/approved");
        settings.remove(group() + "/fingerprint");
        settings.remove(group() + "/authority");
        settings.setValue(group() + "/revoked", true);
    }
    settings.sync();
    need(settings.status() == QSettings::NoError, "Cannot save local build settings");
    blocked_local_restores().erase(root_);
    local_problem_.clear();
    if (changed && previous && !previous_approved.isEmpty())
        approvals_->invalidate(
            *previous, QCryptographicHash::hash(previous_approved, QCryptographicHash::Sha256).toHex().toStdString());
    if (approve)
        approval_ = approvals_->approve(*proposal_, approval_context());
    update_actions();
}
void BuildPanel::configure()
{
    if (active_ || resolving_ || reviewing_ || root_.isEmpty())
        return;
    if (simple_mode_)
        command_scope_->setCurrentIndex(1);
    // A reviewed shared command stays shared. Saving its expanded arguments as a
    // local command would build that one object whatever is open.
    if (!unit_mode_ && !shared_scope_.empty() && project_ready_ &&
        project_.configuration.build_commands().contains(shared_scope_)) {
        if (current_project_key(shared_scope_))
            review_shared(shared_scope_);
        else
            status_->setText("No object is open. Open one, or use Choose object\u2026, to review the project's command for it.");
        return;
    }
    review(proposal_);
}
void BuildPanel::review(std::optional<build::CommandProposal> initial, std::string scope, std::string inputs)
{
    if (!blocked_network_paths(project_.configuration, root_).isEmpty()) {
        status_->setText("Network path from the settings file. Open settings and press Use it.");
        return;
    }
    QPointer<BuildPanel> self(this);
    const auto reviewed_slot = unit_slot_;
    const auto reviewed_key = current_unit_key();
    const bool reviewed_mode = unit_mode_;
    reviewing_ = true;
    const auto unit = project_ready_ && project_.stable && project_.unit
                          ? std::optional<CompilePickerUnit>{{project_.configuration, *project_.unit}}
                          : std::nullopt;
    QPointer<ReviewDialog> dialog =
        new ReviewDialog(root_, initial, this, unit, unit_mode_, unit_binding_);
    if (!scope.empty())
        dialog->setWindowTitle("Review project build " + QString::fromStdString(scope) + " locally");
    {
        QSettings settings;
        const auto stored = QJsonDocument::fromJson(settings.value(group() + "/setup_script").toByteArray()).object();
        if (!stored.isEmpty())
            dialog->offer_script(stored.value("script").toString(), stored.value("arguments").toString());
    }
    const auto outcome = dialog->exec();
    const auto selected = dialog ? dialog->proposal : std::optional<build::CommandProposal>{};
    const bool approved = dialog && dialog->approved_;
    const auto selected_binding = dialog ? dialog->unit_binding : std::optional<build::UnitCommandBinding>{};
    const auto script_capture = dialog ? dialog->script_capture() : std::optional<ScriptCaptureRecord>{};
    if (dialog)
        dialog->deleteLater();
    if (!self)
        return;
    reviewing_ = false;
    if (outcome != QDialog::Accepted || !selected) {
        sync_unit_slot();
        update_actions();
        return;
    }
    try {
        need(reviewed_mode == unit_mode_ && reviewed_slot == unit_slot_ &&
                 (!unit_mode_ || (reviewed_key && current_unit_key() == reviewed_key)),
             "Object selection or inputs changed during review; open it again");
        if (!scope.empty()) {
            const auto key = current_project_key(scope);
            need(key && *key == inputs, "Shared command or selected object changed during review; open it again");
        }
        std::string paths;
        bool program_override = false;
        if (!scope.empty()) {
            need(initial.has_value(), "Shared review is missing its resolved input");
            const auto& definition = project_.configuration.build_commands().at(scope);
            program_override = !native_path(QString::fromUtf8(definition.program)).has_parent_path() ||
                               initial->specification().process.executable.native() !=
                                   selected->specification().process.executable.native();
            paths = build::shared_command_path_key(*initial, !program_override);
        }
        adopt_proposal(*selected, std::move(scope), std::move(inputs), std::move(paths), program_override);
        if (unit_mode_) {
            need(selected_binding.has_value(), "Validate object paths before saving");
            adopt_unit_binding(*selected_binding);
        }
        save_local(approved);
        {
            QSettings settings;
            const auto key = group() + "/setup_script";
            const auto stored = QJsonDocument::fromJson(settings.value(key).toByteArray()).object();
            const auto fingerprint = QString::fromStdString(selected->fingerprint());
            if (script_capture)
                settings.setValue(key, QJsonDocument(QJsonObject{{"fingerprint", fingerprint},
                                                                 {"script", script_capture->script},
                                                                 {"arguments", script_capture->arguments},
                                                                 {"sha256", script_capture->sha256}})
                                           .toJson(QJsonDocument::Compact));
            else if (!stored.isEmpty() && stored.value("fingerprint").toString() != fingerprint)
                settings.remove(key);
            settings.sync();
            need(settings.status() == QSettings::NoError, "Cannot save local build settings");
        }
        status_->setText(approved ? "Command approved on this machine." : "Command saved. Review it before building.");
        if (approved)
            run();
    } catch (const std::exception& error) {
        approval_.reset();
        // A rejected or failed review must not stop another panel's running command.
        status_->setText(QString::fromUtf8(error.what()).left(4096));
        sync_unit_slot();
        update_actions();
    }
}
QString BuildPanel::status_text() const { return status_->text(); }
void BuildPanel::update_actions()
{
    const bool approved = locally_approved();
    configure_->setEnabled(!active_ && !resolving_ && !reviewing_ && !root_.isEmpty() &&
                           (!unit_mode_ || current_unit_key().has_value()));
    command_scope_->setEnabled(!active_ && !resolving_ && !reviewing_);
    const bool review_first = needs_shared_review();
    run_->setEnabled(!active_ && !resolving_ && !reviewing_ &&
                     (simple_mode_ ? !simple_command_->text().isEmpty()
                                   : (approved && shared_matches()) || review_first));
    run_->setToolTip(
        simple_mode_ ? simple_command_->text().isEmpty()
                           ? QString("Enter a command before building.")
                           : QString("Runs this command after checking its local approval. A command from a "
                                     "file asks once.")
        : review_first ? QString("Shows the project's command for the open object for review. Approving it runs it.")
        : run_->isEnabled()
            ? QString("Runs the approved command for this scope. Configure… reviews and approves a command.")
            : QString("Review and approve a build command with Configure before running it."));
    simple_command_->setReadOnly(active_ || reviewing_);
    simple_directory_->setReadOnly(active_ || reviewing_);
    command_receipt_->setVisible(!simple_mode_ && proposal_.has_value());
    const auto& shared_commands = project_.configuration.build_commands();
    if (!simple_mode_ && proposal_ && !shared_scope_.empty() && !shared_matches()) {
        // The reviewed arguments belong to an earlier object or definition; show the command as written.
        const auto shared = shared_commands.find(shared_scope_);
        command_receipt_->setText(
            shared == shared_commands.end()
                ? QString("The project no longer has this shared command.")
                : QString("Command: %1\n%2")
                      .arg(command_template(shared->second),
                           review_first     ? QString("Build replaces the placeholders for the open object and "
                                                      "shows the command for review first.")
                           : !project_.unit ? QString("No object is open. Open one to see its command.")
                                            : QString("Waiting for the mapping edit to finish.")));
    } else if (!simple_mode_ && proposal_) {
        const auto& process = proposal_->specification().process;
#ifdef _WIN32
        const auto command = QString::fromStdWString(detail::windows_process_command_line(process));
#else
        QStringList arguments{text(process.executable)};
        for (const auto& argument : process.arguments)
            arguments.push_back(text(argument));
        const auto command = QString::fromUtf8(QJsonDocument(QJsonArray::fromStringList(arguments)).toJson(QJsonDocument::Compact));
#endif
        command_receipt_->setText(QString("Command: %1\nRun in: %2")
            .arg(command, process.working_directory ? text(*process.working_directory) : root_));
    }
    ui::set_text_tone(*status_, state_ && state_->keep_failure_message && !active_
        ? ui::TextTone::Error : ui::TextTone::Default);
    cancel_->setEnabled(active_ || bool(resolving_));
    cancel_->setToolTip(cancel_->isEnabled() ? QString("Stops the command and the processes it started within the build. You do not need to approve it again.") : QString("No build command is running."));
    select_unit_->setEnabled(!active_ && !resolving_ && project_ready_ && project_.stable);
    const auto unit_name = !project_.unit ? QString{} : QString::fromStdString(project_.unit->name.empty() ? project_.unit->id : project_.unit->name).left(256);
    unit_label_->setText(
        !project_.unit_problem.isEmpty() ? project_.unit_problem.left(1024)
        : project_.unit                  ? QString("Build object: %1 (%2)")
                              .arg(unit_name, project_.unit_selector.empty() ? "from mapping selection" : "selected by you")
                        : unit_mode_ ? "Choose an object to run its command." : "No object selected for object commands.");
    unit_label_->setToolTip(project_.unit ? "Object ID: " + QString::fromStdString(project_.unit->id).left(256) : QString{});
    project_edit_->setEnabled(!active_ && !resolving_ && project_ready_ && project_.editable);
    project_all_->setEnabled(!unit_mode_ && !active_ && !resolving_ && current_project_key("all").has_value());
    project_all_->setToolTip(project_all_->isEnabled() ? QString("Expands the project's Build all command and shows it for local review.") : QString("Set a Build all command in the project before reviewing it."));
    project_unit_->setEnabled(!unit_mode_ && !active_ && !resolving_ && current_project_key("unit").has_value());
    project_unit_->setToolTip(project_unit_->isEnabled() ? QString("Expands the project's Build one object command for the selected object and shows it for local review.") : QString("Choose a project object with a Build one object command before reviewing it."));
    source_label_->setText(
        unit_mode_              ? QString("Local object command: %1").arg(QString::fromStdString(unit_slot_).left(256))
        : shared_scope_.empty() ? "Command to run"
                                : QString("Local review of project build %1%2")
                                      .arg(QString::fromStdString(shared_scope_))
                                      .arg(shared_matches() ? "" : " (waiting for current inputs or review)"));
    revoke_->setEnabled(approved || active_ || approvals_->has_active_runs() ||
                        (simple_mode_ && simple_approval_stored_));
    revoke_->setToolTip(revoke_->isEnabled() ? QString("Cancels this application's builds for the project and removes every remembered approval for it, including other objects' commands.") : QString("No build command has a remembered approval to revoke."));
    timeout_->setEnabled(!active_);
    if (on_change_->isChecked() && source_watch_settled() && source_watch_key() != std::optional(source_key_))
        stop_source_watch("Build on source change stopped: the command, its objects or its approval changed.");
    on_change_->setEnabled(!reviewing_ && (on_change_->isChecked() || source_watch_key().has_value()));
    on_change_->setToolTip(on_change_->isEnabled() ? QString("Runs the approved command when an object's source or a header it includes changes.") : QString("Approve a build command and choose its source files before building on source changes."));
    if (!active_ && proposal_)
        status_->setToolTip(text(proposal_->specification().process.executable));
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
bool BuildPanel::can_run() const { return run_->isEnabled(); }
void BuildPanel::run()
{
    if (active_ || resolving_ || reviewing_)
        return;
    if (simple_mode_ && !property("automaticSourceBuild").toBool() && !prepare_simple())
        return;
    if (needs_shared_review() && !property("automaticSourceBuild").toBool()) {
        review_shared(shared_scope_);
        return;
    }
    if (!shared_matches()) {
        status_->setText(!simple_mode_ && !shared_scope_.empty() && !project_.unit
                             ? "No object is open. Open one to build it with the project's command."
                             : "Shared command or object changed; review it again.");
        update_actions();
        return;
    }
    if (!simple_mode_ && shared_scope_.empty() && proposal_) {
        const auto& process = proposal_->specification().process;
        auto words = text(process.executable);
        for (const auto& argument : process.arguments)
            words += " " + text(argument);
        if (const auto token = build::placeholder_in(words.toUtf8().toStdString())) {
            status_->setText("This command would pass " + QString::fromStdString(*token) +
                             " to the program as text. Placeholders are replaced only in Command line mode and in "
                             "Shared commands. Open Configure\u2026 and change it.");
            update_actions();
            return;
        }
    }
    if (!locally_approved()) {
        approval_.reset();
        status_->setText("This command needs approval on this machine.");
        update_actions();
        return;
    }
    {
        QSettings settings;
        const auto stored = QJsonDocument::fromJson(settings.value(group() + "/setup_script").toByteArray()).object();
        if (!stored.isEmpty() && stored.value("fingerprint").toString() == QString::fromStdString(proposal_->fingerprint())) {
            const auto script = stored.value("script").toString();
            QString current;
            try {
                current = file_sha256(script);
            } catch (const std::exception&) {
            }
            if (current != stored.value("sha256").toString()) {
                status_->setText(QString("The setup script %1 changed after it was run. Open the review and run "
                                         "the script again.")
                                     .arg(script.left(512)));
                update_actions();
                return;
            }
        }
    }
    try {
        acquire_locks(*proposal_);
        state_ = std::make_shared<BuildRunState>();
        output_->clear();
        diagnostics_->reset(*proposal_->specification().process.working_directory);
        active_ = true;
        pending_ = true;
        launch_paths_checked_ = false;
        unit_launch_checked_ = false;
        if (unit_mode_)
            output_->appendPlainText("Object command: " + QString::fromStdString(unit_slot_).left(256));
        status_->setText("Preparing build: waiting for diff output readers\u2026");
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
        release_locks();
        status_->setText(QString::fromUtf8(error.what()).left(4096));
        update_actions();
        if (was_active)
            emit activeChanged(false);
    }
}
void BuildPanel::launch()
{
    if (simple_mode_)
    {
        if (simple_command_->text() != simple_captured_command_ ||
            simple_directory_->text() != simple_captured_directory_)
        {
            approval_.reset();
            stop_source_watch({});
            need(false, "Command or Run in changed before launch. Build again.");
        }
        const auto checked = propose_simple(simple_command_->text(), simple_directory_->text());
        if (!proposal_ || checked.configuration_key() != proposal_->configuration_key())
        {
            approval_.reset();
            stop_source_watch({});
            need(false, "Command or Run in changed before launch. Build again.");
        }
        if (checked.fingerprint() != proposal_->fingerprint())
        {
            approval_.reset();
            stop_source_watch({});
            need(false, "The program changed since you approved it. Build again to review the Command.");
        }
    }
    need(shared_matches(), "Shared command or selected object changed before launch; review it again");
    need(locally_approved(), "Build approval changed before launch");
    need(unit_matches(), "Selected object or object inputs changed before launch");
    if (unit_mode_ && !unit_launch_checked_) {
        validate_unit_launch();
        return;
    }
    if (!shared_scope_.empty() && !launch_paths_checked_) {
        validate_launch_paths();
        return;
    }
    const auto proposal = *proposal_;
    const auto approval = *approval_;
    const auto approvals = approvals_;
    const auto state = state_;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(timeout_->value());
    pending_ = false;
    status_->setText("Build running\u2026");
    worker_ = std::jthread([proposal, approval, approvals, state, deadline](std::stop_token stop) {
        try {
            const auto output = [state](const auto& chunk) { state->append(chunk); };
            auto result = approvals->run(proposal, &approval, stop, deadline, output);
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
    if (resolving_) {
        resolver_.request_stop();
        status_->setText("Cancelling command resolution\u2026");
        if (!active_)
            return;
    }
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
    status_->setText("Cancelling build\u2026");
}
std::optional<std::string> BuildPanel::source_watch_key() const
{
    if (!proposal_ || !shared_matches() || !locally_approved())
        return {};
    if (unit_mode_) {
        if (!unit_binding_ || !unit_binding_->paths().unit.source)
            return {};
        return "unit\n" + proposal_->fingerprint() + "\n" + unit_binding_->fingerprint();
    }
    // A project command builds every unit whose source the diff settings name.
    if (!project_ready_)
        return {};
    auto key = "project\n" + proposal_->fingerprint() + "\n" + project_.configuration.source_root();
    bool any = false;
    for (const auto& [id, settings] : (project_.object_settings?project_.object_settings->units:project_.configuration.units()))
        if (!settings.source_path.empty()) {
            key += "\n" + id + "=" + settings.source_path;
            any = true;
        }
    return any ? std::optional(key) : std::nullopt;
}
bool BuildPanel::source_watch_settled() const
{
    // Mapping edits make the context briefly unstable; that is not a change.
    return !project_ready_ || project_.stable;
}
void BuildPanel::set_source_watch(bool on)
{
    if (!on) {
        stop_source_watch("Build on source change is off.");
        update_actions();
        return;
    }
    if (!blocked_network_paths(project_.configuration, root_).isEmpty()) {
        stop_source_watch("Network path from the settings file. Open settings and press Use it.");
        update_actions();
        return;
    }
    const auto key = source_watch_key();
    if (!key) {
        stop_source_watch(unit_mode_ ? "Build on source change needs a locally approved object command with a known source."
                                     : "Build on source change needs a locally approved command and objects with a "
                                       "source_path in the diff settings.");
        update_actions();
        return;
    }
    source_key_ = *key;
    start_source_scan();
    update_actions();
}
void BuildPanel::stop_source_watch(const QString& why)
{
    ++source_generation_;
    if (source_worker_.joinable())
        source_worker_.request_stop();
    source_watcher_.reset();
    source_index_.reset();
    source_scan_.reset();
    source_key_.clear();
    source_changes_.clear();
    source_untrusted_ = false;
    source_rebuild_after_ = false;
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
        stop_source_watch("Network path from the settings file. Open settings and press Use it.");
        return;
    }
    need(proposal_ && (!unit_mode_ || (unit_binding_ && unit_binding_->paths().unit.source)), "No command to watch");
    const auto& process = proposal_->specification().process;
    // The compiler options: the command's own arguments.
    std::vector<std::string> arguments;
    const auto utf8 = [](const fs::path& path) {
        const auto text = path.u8string();
        return std::string(text.begin(), text.end());
    };
    bool unread = false;
    if (!unit_mode_) {
        // A project command's arguments are not one unit's compiler options.
    } else
        for (const auto& argument : process.arguments) {
            arguments.push_back(utf8(argument));
            unread = unread || arguments.back().starts_with('@');
        }
    // INCLUDE as the command sees it: the frozen or inherited base, then its variables.
    std::optional<std::string> include;
    const auto named = [&utf8](const detail::ProcessString& name) {
        return QString::fromStdString(utf8(fs::path(name))).compare("INCLUDE", Qt::CaseInsensitive) == 0;
    };
    if (process.environment.snapshot) {
        for (const auto& entry : process.environment.snapshot->entries()) {
            const auto at = entry.find('=', 1);
            if (at != detail::ProcessString::npos && named(entry.substr(0, at)))
                include = utf8(fs::path(entry.substr(at + 1)));
        }
    } else if (process.environment.inherit && qEnvironmentVariableIsSet("INCLUDE"))
        include = qEnvironmentVariable("INCLUDE").toStdString();
    for (const auto& variable : process.environment.variables)
        if (named(variable.name))
            include = variable.value ? std::optional(utf8(fs::path(*variable.value))) : std::nullopt;
    // The units, resolved on the worker: path resolution may touch the disk.
    std::function<std::vector<build::SourceWatchUnit>(std::stop_token)> units;
    if (unit_mode_)
        units = [unit = build::SourceWatchUnit{unit_slot_, *unit_binding_->paths().unit.source,
                                               detail::compile_search(arguments,
                                                                      unit_binding_->paths().working_directory, include)}](
                    std::stop_token) { return std::vector{unit}; };
    else
        units = [configuration = project_.configuration, resolved=project_.object_settings, root = native_path(root_), include](std::stop_token stop) {
            // No compiler options are known per unit: quoted names, INCLUDE and
            // then the source root, which also finds "dir/name.h" spelled from it.
            auto search = detail::compile_search({}, root, include);
            search.directories.push_back(resolve_settings_path(root, configuration.source_root()).lexically_normal());
            std::vector<build::SourceWatchUnit> out;
            for (const auto& [id, settings] : (resolved?resolved->units:configuration.units())) {
                if (settings.source_path.empty())
                    continue;
                build::SharedBuildUnit request{id,{},{}};
                if(resolved){request.settings=settings;request.settings_resolved=true;}
                if (const auto unit = build::resolve_build_unit(configuration, root, request, stop); unit.source)
                    out.push_back({id, *unit.source, search});
            }
            need(!out.empty(), "No object source could be resolved");
            return out;
        };
    if (source_worker_.joinable()) {
        source_worker_.request_stop();
        source_worker_.join();
    }
    const auto generation = ++source_generation_;
    auto state = std::make_shared<SourceScanState>();
    source_scan_ = state;
    if (!state_ || !state_->keep_failure_message)
        status_->setText(!unit_mode_ ? "Scanning the objects' includes\u2026"
                     : unread       ? "Scanning the object's includes. The command reads response files, so only the "
                                      "source directory and INCLUDE are searched\u2026"
                                    : "Scanning the object's includes\u2026");
    source_worker_ = std::jthread([this, state, generation, units = std::move(units)](std::stop_token stop) {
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
        stop_source_watch("Build on source change stopped: " + QString::fromUtf8(error).left(1024));
        update_actions();
        return;
    }
    auto watcher = std::make_unique<SourceChangeWatcher>(
        index->directories, [this](std::vector<fs::path> paths, bool rescan) { source_changed(std::move(paths), rescan); },
        nullptr, source_watch_rearm_);
    if (!watcher->problem().isEmpty()) {
        stop_source_watch("Build on source change stopped: " + watcher->problem());
        update_actions();
        return;
    }
    source_watcher_ = std::move(watcher);
    const QPointer<SourceChangeWatcher> current_watch(source_watcher_.get());
    connect(source_watcher_.get(), &SourceChangeWatcher::problemChanged, this, [this, current_watch](const QString& problem) {
        if (!current_watch || source_watcher_.get() != current_watch.data())
            return;
        stop_source_watch("Build on source change stopped: " + problem);
        update_actions();
    }, Qt::QueuedConnection);
    source_index_ = std::move(index);
    std::set<std::string> files;
    for (const auto& unit : source_index_->units)
        files.insert(unit.inputs.begin(), unit.inputs.end());
    if (!active_ && (!state_ || !state_->keep_failure_message))
        status_->setText(QString("Watching %1 files in %2 directories for %3%4.")
                             .arg(files.size())
                             .arg(source_index_->directories.size())
                             .arg(unit_mode_ ? "object " + QString::fromStdString(unit_slot_).left(256)
                                             : QString("%1 objects").arg(source_index_->units.size()))
                             .arg(std::ranges::all_of(source_index_->units, [](const auto& u) { return u.complete; })
                                      ? ""
                                      : "; a macro #include leaves some inputs unknown"));
}
void BuildPanel::source_changed(std::vector<fs::path> paths, bool untrusted)
{
    if (!source_index_)
        return;
    source_untrusted_ = source_untrusted_ || untrusted || source_changes_.size() + paths.size() > 4096;
    if (source_untrusted_)
        source_changes_.clear();
    else
        source_changes_.insert(source_changes_.end(), std::make_move_iterator(paths.begin()),
                               std::make_move_iterator(paths.end()));
    source_quiet_->start();
}
void BuildPanel::act_on_source_changes()
{
    if (!source_index_ || (source_changes_.empty() && !source_untrusted_))
        return;
    if (!source_watch_settled()) {
        source_quiet_->start();
        return;
    }
    if (source_watch_key() != std::optional(source_key_)) {
        stop_source_watch("Build on source change stopped: the command, its objects or its approval changed.");
        update_actions();
        return;
    }
    if (active_ || resolving_ || reviewing_) {
        // Keep the changes; the build that is running may not have seen them.
        source_rebuild_after_ = true;
        return;
    }
    QString reason;
    if (source_untrusted_)
        reason = "Started because a directory notification could not be read; any watched file may have changed.";
    else {
        const auto plan = build::plan_source_changes(*source_index_, source_changes_);
        // A unit command alone cannot rebuild a PCH; a project command builds
        // the creator and its users in its own order.
        if (unit_mode_ && !plan.pch_waiting.empty()) {
            source_changes_.clear();
            status_->setText("A precompiled-header input changed. The object that creates the PCH must build first; run "
                             "a full build.");
            return;
        }
        if (plan.units.empty() && plan.pch_waiting.empty()) {
            source_changes_.clear();
            return;
        }
        std::set<std::string> read;
        for (const auto& unit : source_index_->units)
            read.insert(unit.inputs.begin(), unit.inputs.end());
        QStringList names;
        for (const auto& path : source_changes_)
            if (read.contains(detail::include_scan_key(path)) && !names.contains(text(path.filename())))
                names.push_back(text(path.filename()));
        reason = names.isEmpty() ? QString("Started by a change on an include search path.")
                                 : QString("Started by a change to %1.").arg(names.mid(0, 4).join(", ").left(1024));
        if (!unit_mode_) {
            const auto count = plan.units.size() + plan.pch_waiting.size();
            reason += (count == 1 ? QString(" It affects one object.") : QString(" It affects %1 objects.").arg(count));
        }
        if (!plan.uncertain.empty())
            reason += " A macro #include leaves some inputs unknown, so the change may not affect the build.";
    }
    source_changes_.clear();
    source_untrusted_ = false;
    QPointer<BuildPanel> self(this);
    setProperty("automaticSourceBuild", true);
    run();
    if (!self)
        return;
    setProperty("automaticSourceBuild", false);
    if (active_)
        output_->appendPlainText(reason);
}
void BuildPanel::after_build()
{
    if (!source_index_ && !source_scan_)
        return;
    // A build may have changed which files the sources include.
    if (source_watch_key() == std::optional(source_key_))
        start_source_scan();
    if (source_rebuild_after_) {
        source_rebuild_after_ = false;
        source_quiet_->start();
    }
}
void BuildPanel::revoke()
{
    simple_approval_stored_ = false;
    QSettings settings;
    settings.setValue(root_group() + "/revocation_epoch", QUuid::createUuid().toRfc4122());
    const auto entry = unit_mode_ && unit_slot_.empty() ? root_group() : group();
    settings.setValue(entry + "/revoked", true);
    settings.remove(entry + "/approved");
    settings.remove(entry + "/authority");
    settings.remove(entry + "/approved_epoch");
    settings.sync();
    approvals_->revoke_all();
    approval_.reset();
    for (auto *widget : QApplication::allWidgets())
        if (auto *panel = qobject_cast<BuildPanel *>(widget); panel && panel != this && panel->root_ == root_)
        {
            panel->simple_approval_stored_ = false;
            panel->update_actions();
        }
    stop_source_watch({});
    cancel();
    if (settings.status() != QSettings::NoError) {
        blocked_local_restores().insert(root_);
        local_problem_ = "Approval revoked for this app session. Local settings could not be updated; approval may "
                         "return after restart.";
        status_->setText(local_problem_);
    } else {
        blocked_local_restores().erase(root_);
        local_problem_.clear();
        if (!active_)
            status_->setText("Approval revoked.");
    }
    update_actions();
}
void BuildPanel::poll()
{
    if (resolving_) {
        poll_resolution();
        return;
    }
    if (!active_ || !state_)
        return;
    const bool waiting_unit_view = unit_mode_ && project_ready_ && !project_.stable;
    if (pending_ && !waiting_unit_view && !locally_approved())
        cancel();
    if (pending_ && waiting_unit_view)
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
    pending_ = false;
    release_locks();
    const bool success = result && result->status == detail::ProcessStatus::Completed && result->exit_code == 0;
    state_->keep_failure_message = !success;
    const auto check = result ? result->program_check : detail::ProgramCheckFailure::None;
    if (check == detail::ProgramCheckFailure::Changed || check == detail::ProgramCheckFailure::Unavailable ||
        check == detail::ProgramCheckFailure::ImageMismatch) {
        // A failed launch check needs review before another automatic build.
        approval_.reset();
        stop_source_watch({});
    }
    if (error)
        status_->setText("Build failed: " + error_text(error));
    else if (success)
        status_->setText("Build succeeded.");
    else if (result && result->status == detail::ProcessStatus::Cancelled)
        status_->setText("Build cancelled.");
    else if (result && result->status == detail::ProcessStatus::TimedOut)
        status_->setText("Build timed out.");
    else if (check == detail::ProgramCheckFailure::Changed || check == detail::ProgramCheckFailure::ImageMismatch)
        status_->setText("The program changed since you approved it. Open Configure and approve it again.");
    else if (check == detail::ProgramCheckFailure::Unavailable)
        status_->setText("The program cannot be checked before building. Open Configure and choose an available program.");
    else if (result)
        status_->setText(
            result->exit_code
                ? QString("Build failed with exit code %1.").arg(*result->exit_code) +
                    (result->message.empty() || result->message == "process exited unsuccessfully"
                        ? QString{} : " " + QString::fromUtf8(result->message))
                : "Build failed: " + QString::fromUtf8(result->message));
    else
        status_->setText("Build failed.");
    if (state_->display_dropped || state_->display_trimmed)
        status_->setText(status_->text() + QString(" Output view omitted %1 bytes and trimmed %2 characters.")
                                               .arg(state_->display_dropped)
                                               .arg(state_->display_trimmed));
    if (!local_problem_.isEmpty())
        status_->setText(status_->text() + " " + local_problem_);
    if (!success)
        diagnostics_->add_build_failure(status_->text());
    sync_unit_slot();
    update_actions();
    QPointer<BuildPanel> self(this);
    emit activeChanged(false);
    if (self)
        emit finished(success);
}
std::optional<std::string> BuildPanel::current_project_key(std::string_view scope) const
{
    if (!project_ready_ || !project_.stable)
        return {};
    const auto found = project_.configuration.build_commands().find(std::string(scope));
    if (found == project_.configuration.build_commands().end())
        return {};
    if ((scope == "unit" || build::shared_command_requires_unit(found->second)) && !project_.unit)
        return {};
    return build::shared_command_input_key(project_.configuration, scope,
                                           project_.unit.value_or(build::SharedBuildUnit{}));
}
bool BuildPanel::shared_matches() const
{
    if (simple_mode_)
        return proposal_ && simple_captured_command_ == simple_command_->text() &&
               simple_captured_directory_ == simple_directory_->text();
    if (shared_scope_.empty())
        return true;
    const auto key = current_project_key(shared_scope_);
    return key && *key == shared_inputs_ && !shared_paths_.empty() && !shared_invalidated_;
}
bool BuildPanel::needs_shared_review() const
{
    if (simple_mode_ || unit_mode_ || shared_scope_.empty() || !project_ready_ || shared_matches())
        return false;
    try {
        return current_project_key(shared_scope_).has_value();
    } catch (const std::exception&) {
        return false;
    }
}
bool BuildPanel::locally_approved() const
{
    if (!unit_matches())
        return false;
    QSettings settings;
    return proposal_ && approval_ && !blocked_local_restores().contains(root_) &&
           approvals_->approved(*proposal_, &*approval_) && settings.status() == QSettings::NoError &&
           !settings.value(group() + "/revoked", true).toBool() &&
           settings.value(group() + "/approved").toByteArray() == approval_key() &&
           settings.value(group() + "/fingerprint").toByteArray() ==
               QByteArray::fromStdString(proposal_->fingerprint()) &&
           settings.value(group() + "/authority").toByteArray() == approval_authority() &&
           approval_epoch_matches(settings) && settings.status() == QSettings::NoError;
}
void BuildPanel::invalidate_unit_approval()
{
    if (!unit_mode_ || !unit_binding_ || !proposal_ || unit_slot_.empty())
        return;
    const auto context = approval_context();
    approval_.reset();
    approvals_->invalidate(*proposal_, context);
    QSettings settings;
    settings.setValue(group() + "/revoked", true);
    settings.remove(group() + "/approved");
    settings.remove(group() + "/authority");
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        blocked_local_restores().insert(root_);
        local_problem_ = "Object approval was cleared for this app session; local settings could not be updated.";
    }
}
void BuildPanel::validate_unit_launch()
{
    need(blocked_network_paths(project_.configuration, root_).isEmpty(),
         "Network path from the settings file. Open settings and press Use it.");
    need(unit_matches() && unit_binding_ && proposal_ && project_.unit && !resolving_,
         "Object command is not ready for launch validation");
    const auto captured = project_;
    const auto binding = *unit_binding_;
    const auto proposal = *proposal_;
    const auto root = native_path(root_);
    auto state = std::make_shared<BuildResolveState>();
    state->unit_validation = true;
    state->generation = captured.generation;
    state->for_launch = true;
    state->unit_slot = unit_slot_;
    state->input_key = binding.input_key();
    state->expected_paths = binding.fingerprint();
    resolver_ = std::jthread([state, captured, binding, proposal, root](std::stop_token stop) {
        try {
            NativeTaskControl control;
            control.stop_token = stop;
            build::validate_unit_command_binding(binding, captured.configuration, root, *captured.unit, proposal,
                                                 &control);
            std::lock_guard lock(state->mutex);
            state->done = true;
        } catch (...) {
            std::lock_guard lock(state->mutex);
            state->error = std::current_exception();
            state->done = true;
        }
    });
    resolving_ = state;
    status_->setText("Validating reviewed object paths before launch…");
    update_actions();
}
void BuildPanel::validate_launch_paths()
{
    need(blocked_network_paths(project_.configuration, root_).isEmpty(),
         "Network path from the settings file. Open settings and press Use it.");
    const auto key = current_project_key(shared_scope_);
    need(key && *key == shared_inputs_ && !resolving_, "Shared launch input changed before path validation");
    const auto captured = project_;
    const auto root = native_path(root_);
    const auto executable =
        shared_program_override_ ? std::optional{proposal_->specification().process.executable} : std::nullopt;
    auto state = std::make_shared<BuildResolveState>();
    state->scope = shared_scope_;
    state->input_key = *key;
    state->expected_paths = shared_paths_;
    state->for_launch = true;
    state->include_program = !shared_program_override_;
    resolver_ = std::jthread([state, captured, root, executable](std::stop_token stop) {
        try {
            auto result = build::shared_command_proposal(captured.configuration, state->scope, root,
                                                         captured.unit.value_or(build::SharedBuildUnit{}), {false, {}},
                                                         executable, stop);
            std::lock_guard lock(state->mutex);
            state->proposal = std::move(result);
            state->done = true;
        } catch (...) {
            std::lock_guard lock(state->mutex);
            state->error = std::current_exception();
            state->done = true;
        }
    });
    resolving_ = std::move(state);
    status_->setText("Validating reviewed paths before launch\u2026");
    update_actions();
}
void BuildPanel::invalidate_shared_approval()
{
    if (shared_invalidated_)
        return;
    shared_invalidated_ = true;
    approval_.reset();
    // Already running commands retain their immutable reviewed input. Invalidate
    // persistence and all future launches without killing a build on navigation.
    QSettings settings;
    settings.setValue(group() + "/revoked", true);
    settings.remove(group() + "/approved");
    settings.remove(group() + "/authority");
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        blocked_local_restores().insert(root_);
        local_problem_ = "Approval invalidated for this app session. Local settings could not be updated; approval may "
                         "return after restart.";
    }
    if (active_ && pending_)
        cancel();
    if (!active_ && !resolving_)
        status_->setText("Shared command or selected object changed; review it again. " + local_problem_);
}
void BuildPanel::select_project_unit()
{
    if (active_ || resolving_ || !project_ready_ || !project_.stable)
        return;
    const auto generation = project_.generation;
    QPointer<BuildPanel> self(this);
    QPointer<QInputDialog> dialog(new QInputDialog(this));
    dialog->setObjectName("selectProjectBuildUnitDialog");
    dialog->setWindowTitle("Choose object");
    dialog->setLabelText("Current project object ID or unique name. Empty follows the mapping selection.");
    dialog->setTextValue(QString::fromStdString(project_.unit_selector));
    const bool accepted = dialog->exec() == QDialog::Accepted && dialog;
    const auto selector = accepted ? dialog->textValue() : QString{};
    delete dialog.data();
    if (!self || !accepted)
        return;
    if (!project_.stable || project_.generation != generation) {
        status_->setText("Project changed while selecting a build object; select it again.");
        return;
    }
    if (selector.size() > 4096) {
        status_->setText("Build object selector exceeds 4096 characters.");
        return;
    }
    emit projectUnitRequested(selector);
}
QString BuildPanel::idle_hint() const
{
    return project_ready_ && !project_.configuration.build_commands().empty()
        ? QStringLiteral("The project shares a build command. Review it to use it here, or Configure\u2026 enters your own.")
        : QStringLiteral("No build command yet. Configure\u2026 enters one for this machine, or Project proposals\u2026 sets one the project shares.");
}
void BuildPanel::set_project_context(BuildProjectContext context)
{
    const bool simple_changed = !project_ready_ || context.project_epoch != project_.project_epoch ||
                                context.configuration.digest() != project_.configuration.digest();
    const bool own_simple_change =
        !simple_applied_settings_.empty() && context.configuration.digest() == simple_applied_settings_;
    const auto earlier_hint = idle_hint();
    project_ = std::move(context);
    project_ready_ = true;
    if (simple_changed)
        remember_file_values();
    if (simple_changed)
        sync_simple_fields();
    if (own_simple_change || simple_changed)
        simple_applied_settings_.clear();
    if (status_->text() == earlier_hint) status_->setText(idle_hint());
    update_simple_expansion();
    if (!shared_scope_.empty()) {
        const auto key = current_project_key(shared_scope_);
        if ((key && *key != shared_inputs_) || !project_.configuration.build_commands().contains(shared_scope_))
            invalidate_shared_approval();
    }
    if (unit_mode_) {
        const auto key = current_unit_key();
        if (key && unit_binding_ && *key != unit_binding_->input_key())
            invalidate_unit_approval();
        if (pending_ && project_.stable && !unit_matches())
            cancel();
        if (resolving_ && project_.stable && project_.unit && project_.unit->id != unit_slot_)
            resolver_.request_stop();
        sync_unit_slot();
    }
    update_actions();
}
void BuildPanel::edit_project()
{
    if (active_ || resolving_ || !project_ready_ || !project_.editable)
        return;
    const auto generation = project_.generation;
    QPointer<BuildPanel> self(this);
    QPointer<BuildProjectEditor> dialog = new BuildProjectEditor(project_.configuration, project_.unit, root_, this);
    const auto outcome = dialog->exec();
    const auto result = dialog ? dialog->result : std::optional<DiffConfiguration>{};
    if (dialog)
        dialog->deleteLater();
    if (!self || outcome != QDialog::Accepted || !result)
        return;
    if (!project_.editable || project_.generation != generation) {
        status_->setText("The project changed during editing; reopen project proposals.");
        return;
    }
    emit projectConfigurationChanged(*result, generation);
}
void BuildPanel::review_shared(std::string scope)
{
    if (simple_mode_)
        command_scope_->setCurrentIndex(1);
    if (unit_mode_) {
        status_->setText("Choose Project command to review a shared command.");
        return;
    }
    if (active_ || resolving_ || reviewing_ || root_.isEmpty())
        return;
    try {
        need(blocked_network_paths(project_.configuration, root_).isEmpty(),
             "Network path from the settings file. Open settings and press Use it.");
        const auto key = current_project_key(scope);
        need(key.has_value(), "Select an available project command and object first");
        const auto captured = project_;
        const auto& definition = captured.configuration.build_commands().at(scope);
        const auto local_key =
            group() + "/resolvedPrograms/" + QString::fromStdString(scope) + "/" +
            QString::fromLatin1(
                QCryptographicHash::hash(QByteArray::fromStdString(definition.program), QCryptographicHash::Sha256)
                    .toHex());
        std::optional<fs::path> executable;
        if (!native_path(QString::fromUtf8(definition.program)).has_parent_path()) {
            QSettings settings;
            auto program = settings.value(local_key).toString();
            if (program.isEmpty() || !native_path(program).is_absolute()) {
                QPointer<BuildPanel> self(this);
                program = QFileDialog::getOpenFileName(this, "Resolve shared build program on this machine", {});
                if (!self || program.isEmpty())
                    return;
                const auto now = current_project_key(scope);
                need(now && *now == *key, "Shared command changed while choosing a program; review it again");
                settings.setValue(local_key, program);
                settings.sync();
                need(settings.status() == QSettings::NoError, "Cannot remember local executable resolution");
            }
            executable = native_path(program);
        }
        // A shared proposal may reuse the chosen toolchain environment.
        const auto environment =
            proposal_ ? proposal_->specification().process.environment : detail::ProcessEnvironment{};
        auto state = std::make_shared<BuildResolveState>();
        state->scope = scope;
        state->input_key = *key;
        const auto root = native_path(root_);
        resolver_ = std::jthread([state, captured, environment, executable, root](std::stop_token stop) {
            try {
                auto proposal = build::shared_command_proposal(captured.configuration, state->scope, root,
                                                               captured.unit.value_or(build::SharedBuildUnit{}),
                                                               environment, executable, stop);
                std::lock_guard lock(state->mutex);
                state->proposal = std::move(proposal);
                state->done = true;
            } catch (...) {
                std::lock_guard lock(state->mutex);
                state->error = std::current_exception();
                state->done = true;
            }
        });
        resolving_ = std::move(state);
        status_->setText("Resolving shared command for local review\u2026");
        timer_->start();
        update_actions();
    } catch (const std::exception& error) {
        status_->setText(QString::fromUtf8(error.what()).left(4096));
        update_actions();
    }
}
void BuildPanel::poll_resolution()
{
    auto state = resolving_;
    if (unit_mode_ && project_ready_ && !project_.stable && !resolver_.get_stop_token().stop_requested() &&
        (!state->unit_slot.empty()))
        return;
    std::optional<build::CommandProposal> proposal;
    std::exception_ptr error;
    {
        std::lock_guard lock(state->mutex);
        if (!state->done)
            return;
        proposal = state->proposal;
        error = state->error;
    }
    const bool cancelled = resolver_.get_stop_token().stop_requested();
    if (resolver_.joinable())
        resolver_.join();
    resolving_.reset();
    timer_->stop();
    update_actions();
    if (state->unit_validation) {
        if (!active_)
            return;
        if (!pending_) {
            timer_->start();
            poll();
            return;
        }
        try {
            need(locally_approved() && unit_matches() && state->unit_slot == unit_slot_ && unit_binding_ &&
                     state->input_key == unit_binding_->input_key() &&
                     state->expected_paths == unit_binding_->fingerprint(),
                 "Object command changed during launch validation");
            if (state->generation != project_.generation) {
                validate_unit_launch();
                timer_->start();
                return;
            }
            if (error) {
                invalidate_unit_approval();
                std::rethrow_exception(error);
            }
            need(!cancelled, "Object path validation was cancelled");
            unit_launch_checked_ = true;
            launch();
        } catch (...) {
            std::lock_guard lock(state_->mutex);
            state_->error = std::current_exception();
            state_->done = true;
            pending_ = false;
        }
        timer_->start();
        poll();
        return;
    }
    if (state->for_launch) {
        if (!active_)
            return;
        if (!pending_) {
            timer_->start();
            poll();
            return;
        }
        try {
            if (!locally_approved()) {
                cancel();
                timer_->start();
                poll();
                return;
            }
            if (error)
                std::rethrow_exception(error);
            const auto key = current_project_key(state->scope);
            need(key && *key == state->input_key && shared_scope_ == state->scope && shared_matches(),
                 "Shared command changed during path validation; review it again");
            if (!proposal || state->expected_paths != shared_paths_ ||
                build::shared_command_path_key(*proposal, state->include_program) != state->expected_paths) {
                invalidate_shared_approval();
                throw std::invalid_argument("Resolved shared paths changed; review the project command again");
            }
            launch_paths_checked_ = true;
            launch();
        } catch (...) {
            std::lock_guard lock(state_->mutex);
            state_->error = std::current_exception();
            state_->done = true;
            pending_ = false;
        }
        timer_->start();
        poll();
        return;
    }
    if (error) {
        status_->setText("Command resolution stopped: " + error_text(error));
        return;
    }
    const auto key = current_project_key(state->scope);
    if (!key || *key != state->input_key) {
        status_->setText("Shared command changed during resolution; review it again.");
        return;
    }
    review(std::move(proposal), state->scope, state->input_key);
}
} // namespace diffzilla::gui
