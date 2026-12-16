#include "gui/build_diagnostics.hpp"
#include "diff_chrome.hpp"
#include "gui/theme.hpp"
#include <QDialog>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QUrl>
#include <QLabel>
#include <QPlainTextEdit>
#include <QSignalBlocker>
#include <QStringConverter>
#include <QStringDecoder>
#include <QTableWidget>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextDocument>
#include <QTimer>
#include <QVBoxLayout>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
namespace diffzilla::gui
{
namespace
{
QString path_text(const std::filesystem::path& p)
{
#ifdef _WIN32
    return QString::fromStdWString(p.native());
#else
    return QString::fromUtf8(p.native());
#endif
}
class SourcePreview final : public QDialog
{
    struct Result {
        std::mutex mutex;
        std::string bytes, error;
        bool done = false;
    };
    std::shared_ptr<Result> result_ = std::make_shared<Result>();
    std::jthread worker_;

  public:
    SourcePreview(std::filesystem::path path, std::uint32_t line, QWidget* parent) : QDialog(parent)
    {
        setAttribute(Qt::WA_DeleteOnClose);
        setObjectName("buildDiagnosticSource");
        setWindowTitle("Current source - " + path_text(path.filename()));
        resize(850, 600);
        auto* layout = new QVBoxLayout(this);
        auto* location = new QLabel(path_text(path) + ":" + QString::number(line), this);
        location->setTextFormat(Qt::PlainText);
        location->setTextInteractionFlags(Qt::TextSelectableByMouse);
        layout->addWidget(location);
        auto* status = new QLabel("Loading current source; this is not the compiler's saved input.", this);
        status->setObjectName("diagnosticSourceStatus");
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        layout->addWidget(status);
        auto* text = new QPlainTextEdit(this);
        text->setObjectName("diagnosticSourceText");
        text->setReadOnly(true);
        text->setUndoRedoEnabled(false);
        text->setLineWrapMode(QPlainTextEdit::NoWrap);
        text->setFont(ui::code_font());
        layout->addWidget(text);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);
        layout->addWidget(buttons);
        auto* timer = new QTimer(this);
        timer->setInterval(40);
        const auto result = result_;
        worker_ = std::jthread([result, path = std::move(path)](std::stop_token stop) {
            std::string bytes, error;
            try {
                bytes = build::read_diagnostic_source(path, stop);
            } catch (const std::exception& e) {
                error = e.what();
            } catch (...) {
                error = "Cannot load current source";
            }
            std::lock_guard lock(result->mutex);
            result->bytes = std::move(bytes);
            result->error = std::move(error);
            result->done = true;
        });
        connect(timer, &QTimer::timeout, this, [this, result, timer, status, text, line] {
            std::string bytes, error;
            {
                std::lock_guard lock(result->mutex);
                if (!result->done)
                    return;
                bytes = std::move(result->bytes);
                error = std::move(result->error);
            }
            timer->stop();
            worker_.join();
            if (!error.empty()) {
                status->setText(QString::fromUtf8(error));
                return;
            }
            const QByteArrayView view(bytes.data(), static_cast<qsizetype>(bytes.size()));
            const auto encoding = QStringConverter::encodingForData(view);
            QStringDecoder decoder(encoding.value_or(QStringConverter::Utf8));
            QString decoded = decoder(view);
            bool system_encoding = false;
            if (!encoding && decoder.hasError()) {
                decoded = QString::fromLocal8Bit(view.data(), view.size());
                system_encoding = true;
            }
            text->setPlainText(decoded);
            const auto block = text->document()->findBlockByNumber(static_cast<int>(line - 1));
            if (block.isValid()) {
                QTextCursor cursor(block);
                cursor.select(QTextCursor::LineUnderCursor);
                text->setTextCursor(cursor);
                text->centerCursor();
                status->setText(system_encoding ? "Current source decoded with the system code page."
                                                : "Current source. The file may have changed since this diagnostic.");
            } else
                status->setText("Reported line is outside the current file.");
        });
        timer->start();
    }
    ~SourcePreview() override
    {
        worker_.request_stop();
        if (worker_.joinable())
            worker_.join();
    }
};
QString severity(build::DiagnosticSeverity value)
{
    switch (value) {
    case build::DiagnosticSeverity::Error:
        return "Error";
    case build::DiagnosticSeverity::Warning:
        return "Warning";
    case build::DiagnosticSeverity::Note:
        return "Note";
    }
    return {};
}
std::function<bool(const QUrl&)>& source_opener()
{
    static std::function<bool(const QUrl&)> opener = [](const QUrl& url) { return QDesktopServices::openUrl(url); };
    return opener;
}
} // namespace
std::function<bool(const QUrl&)> set_source_opener(std::function<bool(const QUrl&)> opener)
{
    return std::exchange(source_opener(), std::move(opener));
}
QString source_location(const std::filesystem::path& file, std::uint32_t line)
{
    const auto name = path_text(file.filename());
    return line ? name + ":" + QString::number(line) : name;
}
QString open_source_file(const std::filesystem::path& file)
{
    try {
        build::check_source_path(file);
    } catch (const std::exception& e) {
        return QString("Can't open %1: %2").arg(path_text(file), QString::fromUtf8(e.what()));
    }
    std::error_code error;
    if (!std::filesystem::is_regular_file(file, error))
        return QString("Can't open %1: the file is not there").arg(path_text(file));
    if (!source_opener()(QUrl::fromLocalFile(path_text(file))))
        return QString("Can't open %1: no program is set to open this file type").arg(path_text(file));
    return {};
}
BuildDiagnosticPane::BuildDiagnosticPane(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    summary_ = new QLabel(this);
    summary_->setObjectName("buildDiagnosticSummary");
    summary_->setTextFormat(Qt::PlainText);
    layout->addWidget(summary_);
    table_ = new QTableWidget(0, 4, this);
    table_->setObjectName("buildDiagnostics");
    table_->setHorizontalHeaderLabels({"Severity", "Code", "Location", "Message"});
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*table_);
    table_->verticalHeader()->setMinimumSectionSize(ui::result_row_height);
    table_->verticalHeader()->setDefaultSectionSize(ui::result_row_height);
    table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    table_->setColumnWidth(2, 250);
    layout->addWidget(table_);
    connect(table_, &QTableWidget::cellActivated, this, [this](int row, int) { open_source(row); });
    update_summary();
}
void BuildDiagnosticPane::reset(std::filesystem::path directory)
{
    directory_ = std::move(directory);
    rows_.clear();
    table_->setRowCount(0);
    for (auto& s : partial_)
        s.clear();
    discard_[0] = discard_[1] = false;
    omitted_ = characters_ = 0;
    dirty_ = false;
    first_error_.reset();
    first_error_text_.clear();
    first_error_like_.clear();
    update_summary();
}
std::optional<FirstBuildError> BuildDiagnosticPane::first_error() const
{
    if (!first_error_) {
        if (first_error_like_.isEmpty())
            return {};
        return FirstBuildError{first_error_like_, {}, {}, 0};
    }
    FirstBuildError error{first_error_text_, {}, {}, first_error_->line.value_or(0)};
    try {
        error.file = build::diagnostic_source_path(directory_, first_error_->origin);
        error.location = source_location(*error.file, error.line);
    } catch (const std::exception&) {
        // A linker or tool line has no source file.
    }
    return error;
}
void BuildDiagnosticPane::gap()
{
    for (auto& s : partial_)
        s.clear();
    discard_[0] = discard_[1] = true;
    ++omitted_;
    dirty_ = true;
}
void BuildDiagnosticPane::append(bool err, const QString& text)
{
    const int stream = err ? 1 : 0;
    for (const auto c : text) {
        if (c == '\n' || c == '\r') {
            if (!discard_[stream])
                line(partial_[stream]);
            else {
                partial_[stream].clear();
                discard_[stream] = false;
                ++omitted_;
                dirty_ = true;
            }
        } else if (!discard_[stream]) {
            if (partial_[stream].size() >= 16384) {
                partial_[stream].clear();
                discard_[stream] = true;
            } else
                partial_[stream] += c;
        }
    }
}
void BuildDiagnosticPane::finish()
{
    for (int i = 0; i < 2; ++i) {
        if (!discard_[i])
            line(partial_[i]);
        else {
            ++omitted_;
            partial_[i].clear();
            discard_[i] = false;
            dirty_ = true;
        }
    }
    flush();
}
void BuildDiagnosticPane::add_build_failure(const QString& message)
{
    if (!rows_.empty())
        return;
    rows_.push_back({build::DiagnosticSeverity::Error, {}, {}, message.left(4096).toUtf8().toStdString(), {}, {}});
    dirty_ = true;
    flush();
}
void BuildDiagnosticPane::line(QString& pending)
{
    const auto bytes = pending.toUtf8();
    pending.clear();
    const std::string_view view(bytes.constData(), static_cast<std::size_t>(bytes.size()));
    // As the banner shows it: without spaces at the ends or an MSBuild node number such as "1>".
    const auto plain = build::without_node_number(view);
    const auto shown = QString::fromUtf8(plain.data(), static_cast<qsizetype>(plain.size())).trimmed().left(1024);
    auto parsed = build::parse_msvc_diagnostic(view);
    if (!first_error_ && parsed && parsed->severity == build::DiagnosticSeverity::Error) {
        first_error_ = *parsed;
        first_error_text_ = shown;
    } else if (!parsed && first_error_like_.isEmpty() && build::looks_like_error_line(view))
        first_error_like_ = shown;
    if (!parsed)
        return;
    const auto size = parsed->origin.size() + parsed->code.size() + parsed->message.size();
    while (!rows_.empty() && (rows_.size() >= 256 || characters_ + size > 512 * 1024)) {
        const auto& first = rows_.front();
        characters_ -= first.origin.size() + first.code.size() + first.message.size();
        rows_.pop_front();
        ++omitted_;
    }
    characters_ += size;
    rows_.push_back(std::move(*parsed));
    dirty_ = true;
}
void BuildDiagnosticPane::flush()
{
    if (!dirty_)
        return;
    struct Updates {
        QTableWidget* table;
        bool enabled;
        ~Updates() { table->setUpdatesEnabled(enabled); }
    } updates{table_, table_->updatesEnabled()};
    table_->setUpdatesEnabled(false);
    const QSignalBlocker blocked_signals(table_);
    table_->setRowCount(static_cast<int>(rows_.size()));
    int index = 0;
    for (const auto& diagnostic : rows_) {
        auto location = QString::fromUtf8(diagnostic.origin);
        if (diagnostic.line) {
            location += ":" + QString::number(*diagnostic.line);
            if (diagnostic.column)
                location += ":" + QString::number(*diagnostic.column);
        }
        const QString values[]{severity(diagnostic.severity), QString::fromUtf8(diagnostic.code), location,
                               QString::fromUtf8(diagnostic.message)};
        for (int col = 0; col < 4; ++col) {
            auto* item = table_->item(index, col);
            if (!item) {
                item = new QTableWidgetItem;
                table_->setItem(index, col, item);
            }
            if (item->text() != values[col]) {
                item->setText(values[col]);
                item->setToolTip("<pre>" + values[col].toHtmlEscaped() + "</pre>");
            }
        }
        ++index;
    }
    dirty_ = false;
    update_summary();
}
void BuildDiagnosticPane::update_summary()
{
    summary_->setText(
        QString("%1 diagnostics. Open a source row to view its current text.%2")
            .arg(rows_.size())
            .arg(omitted_ ? QString(" %1 events were omitted. See Output.").arg(omitted_) : QString{}));
    emit countChanged(static_cast<int>(rows_.size()));
}
void BuildDiagnosticPane::open_source(int row)
{
    if (dirty_) {
        flush();
        summary_->setText("Diagnostics updated; activate the source row again.");
        return;
    }
    if (row < 0 || static_cast<std::size_t>(row) >= rows_.size())
        return;
    const auto diagnostic = rows_[static_cast<std::size_t>(row)];
    if (!diagnostic.line) {
        summary_->setText("This diagnostic has no source line.");
        return;
    }
    try {
        const auto path = build::diagnostic_source_path(directory_, diagnostic.origin);
        (new SourcePreview(path, *diagnostic.line, this))->show();
    } catch (const std::exception& e) {
        summary_->setText(QString::fromUtf8(e.what()));
    }
}
} // namespace diffzilla::gui
