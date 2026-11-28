#include "type_build_dialog.hpp"
#include "theme.hpp"
#include "type_build_cli.hpp"
#include <QDialogButtonBox>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <map>
#include <sstream>

namespace diffzilla::gui
{
namespace
{
std::string utf8(const std::filesystem::path& path)
{
    const auto text = path.u8string();
    return {text.begin(), text.end()};
}
std::map<std::string, std::string> options(const TypeBuildRequest& request)
{
    std::map<std::string, std::string> out{{"--profile", request.profile.toStdString()},
                                           {"--out", utf8(request.out)},
                                           {"--record", std::to_string(request.record)},
                                           {"--coordination", utf8(request.coordination)}};
    if (request.compiler)
        out["--compiler"] = utf8(*request.compiler);
    return out;
}
} // namespace

TypeBuildDialog::TypeBuildDialog(TypeBuildRequest request, QWidget* parent) : QDialog(parent), request_(std::move(request))
{
    setObjectName("typeBuildDialog");
    setWindowTitle("Build types");
    resize(820, 420);
    auto* layout = new QVBoxLayout(this);
    auto* intro = new QLabel("Compile this record again with /Z7. All outputs go into a private folder. The "
                             "command does not write the original build's object, PDB or precompiled header. "
                             "Review the command before pressing Run type build, which approves it for one run.",
                             this);
    intro->setWordWrap(true);
    layout->addWidget(intro);
    review_ = new QPlainTextEdit(this);
    review_->setObjectName("typeBuildReview");
    review_->setReadOnly(true);
    review_->setFont(ui::code_font());
    layout->addWidget(review_, 1);
    status_ = new QLabel(this);
    status_->setObjectName("typeBuildStatus");
    status_->setWordWrap(true);
    layout->addWidget(status_);
    auto* buttons = new QDialogButtonBox(this);
    run_ = buttons->addButton("Run type build", QDialogButtonBox::AcceptRole);
    run_->setObjectName("typeBuildRun");
    close_ = buttons->addButton(QDialogButtonBox::Close);
    close_->setObjectName("typeBuildClose");
    layout->addWidget(buttons);
    connect(run_, &QPushButton::clicked, this, &TypeBuildDialog::run);
    connect(close_, &QPushButton::clicked, this, &TypeBuildDialog::reject);

    // Review only: plan the command, nothing runs.
    std::ostringstream out, err;
    detail::TypeBuildOutcome outcome;
    const auto code = detail::run_type_build_cli(utf8(request_.database), options(request_), out, err, &outcome);
    review_->setPlainText(QString::fromStdString(out.str() + err.str()));
    // Exit 4: planned and shown, nothing ran.
    fingerprint_ = code == 4 ? outcome.fingerprint : std::string{};
    run_->setEnabled(!fingerprint_.empty());
    status_->setText(fingerprint_.empty() ? QStringLiteral("The type build cannot be planned; nothing ran.")
                                          : QStringLiteral("Nothing ran yet."));
}

TypeBuildDialog::~TypeBuildDialog() = default; // Stops a running build, then joins it.

void TypeBuildDialog::reject()
{
    if (!running_) {
        QDialog::reject();
        return;
    }
    // The compile ends at the stop request; the dialog closes once it has.
    closing_ = true;
    close_->setEnabled(false);
    status_->setText("Stopping the type build…");
    worker_.request_stop();
}

void TypeBuildDialog::run()
{
    if (running_ || fingerprint_.empty())
        return;
    running_ = true;
    run_->setEnabled(false);
    status_->setText("Running the type build… Close stops it.");
    auto approved = options(request_);
    approved["--approve"] = fingerprint_;
    worker_ = std::jthread([this, database = utf8(request_.database), approved = std::move(approved)](std::stop_token stop) {
        std::ostringstream out, err;
        detail::TypeBuildOutcome outcome;
        const auto code = detail::run_type_build_cli(database, approved, out, err, &outcome, stop);
        const auto text = QString::fromStdString(out.str() + err.str());
        QMetaObject::invokeMethod(
            this, [this, code, text, object = outcome.type_object] { finished(code, text, object); },
            Qt::QueuedConnection);
    });
}

void TypeBuildDialog::finished(int code, QString text, std::filesystem::path object)
{
    running_ = false;
    close_->setEnabled(true);
    review_->appendPlainText("\n" + text);
    if (code == 0 && !object.empty()) {
        type_object_ = std::move(object);
        status_->setText("Published the type object. Its types label your object's side without changing sizes, "
                         "masks or scores.");
    } else {
        // A retry is checked against the reviewed fingerprint again; a changed
        // input changes it, and then only a new review can run.
        run_->setEnabled(true);
        status_->setText("The type build did not publish a type object.");
    }
    // A build that published before the stop took effect still hands over its object.
    if (closing_)
        QDialog::reject();
}

QString type_hint_text(const std::filesystem::path& type_object, const std::string& linkage_name)
{
    try {
        std::string annotation;
        detail::type_object_hint(type_object, linkage_name, annotation);
        return QString::fromStdString(annotation);
    } catch (const std::exception& error) {
        return QStringLiteral("The type object cannot be used: ") + QString::fromUtf8(error.what());
    }
}
} // namespace diffzilla::gui
