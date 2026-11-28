#include "diffzilla/diff_object_settings.hpp"
#include "image_locations.hpp"
#include "build_project_editor.hpp"
#include "settings_path_choice.hpp"
#include <QSettings>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QTabWidget>
#include <QVBoxLayout>
#include <stdexcept>
#include <algorithm>
namespace diffzilla::gui
{
BuildProjectEditor::BuildProjectEditor(DiffConfiguration original, std::optional<build::SharedBuildUnit>,
                                       QString, QWidget* parent)
    : QDialog(parent), original_(std::move(original))
{
    setObjectName("buildProjectEditor");
    setWindowTitle("Shared commands");
    resize(780, 520);
    auto* layout = new QVBoxLayout(this);
    auto* tabs = new QTabWidget(this);
    layout->addWidget(tabs);
    for (std::size_t i = 0; i < forms_.size(); ++i) {
        const auto scope = i == 0 ? "all" : "unit";
        auto* tab = new QWidget(tabs);
        auto* box = new QVBoxLayout(tab);
        auto& form = forms_[i];
        form.enabled = new QCheckBox("Use a shared command", tab);
        form.enabled->setObjectName(QString("sharedBuildEnabled_%1").arg(scope));
        box->addWidget(form.enabled);
        auto* fields = new QWidget(tab);
        auto* form_layout = new QFormLayout(fields);
        form.program = new QLineEdit(fields);
        form.program->setMaxLength(4096);
        form.program->setObjectName(QString("sharedBuildProgram_%1").arg(scope));
        form.directory = new QLineEdit(".", fields);
        form.directory->setMaxLength(4096);
        form.directory->setObjectName(QString("sharedBuildDirectory_%1").arg(scope));
        form_layout->addRow("Program", form.program);
        form.program_problem = new QLabel(fields);
        form.program_problem->setTextFormat(Qt::PlainText);
        form.program_problem->setWordWrap(true);
        form_layout->addRow(form.program_problem);
        form_layout->addRow("Run in", form.directory);
        form.directory->setToolTip("A relative path starts at the source folder.");
        form.directory_problem = new QLabel(fields);
        form.directory_problem->setTextFormat(Qt::PlainText);
        form.directory_problem->setWordWrap(true);
        form_layout->addRow(form.directory_problem);
        box->addWidget(fields);
        form.arguments = new QPlainTextEdit("[]", tab);
        form.arguments->setObjectName(QString("sharedBuildArguments_%1").arg(scope));
        auto* arguments_label = new QLabel("Arguments (JSON array)", tab);
        arguments_label->setBuddy(form.arguments);
        box->addWidget(arguments_label);
        box->addWidget(form.arguments, 1);
        const auto found = original_.build_commands().find(scope);
        form.enabled->setChecked(found != original_.build_commands().end());
        if (found != original_.build_commands().end()) {
            form.program->setText(QString::fromUtf8(found->second.program));
            form.directory->setText(QString::fromUtf8(found->second.directory));
            QJsonArray args;
            for (const auto& arg : found->second.arguments)
                args.append(QString::fromUtf8(arg));
            form.arguments->setPlainText(QString::fromUtf8(QJsonDocument(args).toJson()));
        }
        fields->setEnabled(form.enabled->isChecked());
        form.arguments->setEnabled(form.enabled->isChecked());
        connect(form.enabled, &QCheckBox::toggled, fields, &QWidget::setEnabled);
        connect(form.enabled, &QCheckBox::toggled, form.arguments, &QWidget::setEnabled);
        tabs->addTab(tab, i == 0 ? "Build all" : "Build one object");
    }
    auto* hint = new QLabel(
        "Program and Run in accept full paths or paths from the source folder. Enter arguments as a JSON array. "
        "Use {object_id} for the object ID, {object_name} for its name, {object} for the object path and {source} for the source path. "
        "Double braces insert one brace. Apply changes the project, and File > Save saves it.",
        this);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    problem_ = new QLabel(this);
    problem_->setObjectName("sharedBuildProblem");
    problem_->setTextFormat(Qt::PlainText);
    problem_->setWordWrap(true);
    layout->addWidget(problem_);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    auto* apply = buttons->addButton("Apply", QDialogButtonBox::AcceptRole);
    apply->setObjectName("applySharedBuildSettings");
    apply->setDefault(true);
    const auto validate_paths = [this, apply] {
        bool valid = true;
        for (std::size_t i = 0; i < forms_.size(); ++i) {
            const auto& form = forms_[i];
            const auto file = original_.origin(i == 0 ? "build.all" : "build.unit");
            const auto program = !form.enabled->isChecked() ? QString{} : form.program->text().isEmpty()
                ? QString("Enter the path to the program.") : settings_path_problem(form.program->text(), file);
            const auto directory = !form.enabled->isChecked() ? QString{} : form.directory->text().isEmpty()
                ? QString("Enter the folder to run the command in.") : settings_path_problem(form.directory->text(), file);
            set_input_problem(*form.program, *form.program_problem, program);
            set_input_problem(*form.directory, *form.directory_problem, directory);
            form.program_problem->setVisible(!program.isEmpty());
            form.directory_problem->setVisible(!directory.isEmpty());
            valid = valid && program.isEmpty() && directory.isEmpty();
        }
        problem_->clear();
        apply->setEnabled(valid);
    };
    for (const auto& form : forms_) {
        connect(form.enabled, &QCheckBox::toggled, this, validate_paths);
        connect(form.program, &QLineEdit::textChanged, this, validate_paths);
        connect(form.directory, &QLineEdit::textChanged, this, validate_paths);
        connect(form.arguments, &QPlainTextEdit::textChanged, this, validate_paths);
    }
    connect(tabs, &QTabWidget::currentChanged, this, validate_paths);
    validate_paths();
    connect(apply, &QPushButton::clicked, this, &BuildProjectEditor::prepare);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
}
void BuildProjectEditor::prepare()
{
    result.reset();
    try {
        auto value = original_;
        for (std::size_t i = 0; i < forms_.size(); ++i) {
            const auto scope = i == 0 ? "all" : "unit";
            const auto& form = forms_[i];
            if (!form.enabled->isChecked()) {
                if (original_.build_commands().contains(scope))
                    value = without_diff_build_command(value, scope);
                continue;
            }
            const auto raw = form.arguments->toPlainText().toUtf8();
            if (raw.size() > 128 * 1024)
                throw std::invalid_argument("Argument text exceeds 128 KiB");
            QJsonParseError error;
            const auto doc = QJsonDocument::fromJson(raw, &error);
            if (error.error != QJsonParseError::NoError || !doc.isArray())
                throw std::invalid_argument("Arguments must be a JSON array of strings");
            DiffBuildCommand command;
            command.program = form.program->text().toUtf8().toStdString();
            command.directory = form.directory->text().toUtf8().toStdString();
            for (const auto& item : doc.array()) {
                if (!item.isString())
                    throw std::invalid_argument("Every argument must be a string");
                command.arguments.push_back(item.toString().toUtf8().toStdString());
            }
            value = with_diff_build_command(value, scope, command);
        }
        result = std::move(value);
        accept();
    } catch (const std::exception& error) {
        problem_->setText(QString::fromUtf8(error.what()).left(4096));
    }
}
} // namespace diffzilla::gui
