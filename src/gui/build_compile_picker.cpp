#include "build_compile_picker.hpp"
#include "theme.hpp"
#include <QCheckBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPointer>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <exception>
#include <mutex>
#include <thread>
namespace diffzilla::gui
{
namespace
{
QString path_text(const std::filesystem::path& value)
{
#ifdef _WIN32
    return QString::fromStdWString(value.native());
#else
    return QString::fromUtf8(value.native());
#endif
}
const char* match_text(build::CompileMatchKind kind)
{
    switch (kind) {
    case build::CompileMatchKind::Exact:
        return "object paths match";
    case build::CompileMatchKind::SourceOnly:
        return "source only";
    case build::CompileMatchKind::Conflict:
        return "path conflict";
    case build::CompileMatchKind::Unavailable:
        return "paths unavailable";
    case build::CompileMatchKind::Unrelated:
        return "other object";
    }
    return "unknown";
}
struct Loaded {
    std::mutex mutex;
    std::optional<build::CompileDatabase> database;
    std::optional<build::CompileRecordMatches> matches;
    QString unit_problem;
    std::exception_ptr error;
    bool done = false;
};
// A command string's arguments, or empty when it does not decode or names
// a response file, which only argument arrays can capture.
std::vector<std::string> decoded(const build::CompileRecord& record)
{
    try {
        auto arguments = build::decode_command_line(*record.command);
        if (std::ranges::any_of(arguments.begin() + 1, arguments.end(), [](const std::string& value) { return value.starts_with('@'); }))
            return {};
        return arguments;
    } catch (const std::invalid_argument&) {
        return {};
    }
}
QString preview(const build::CompileRecord& record)
{
    QJsonArray arguments;
    for (const auto& value : record.command ? decoded(record) : record.arguments)
        arguments.append(QString::fromUtf8(value));
    QJsonObject object{{"directory", QString::fromUtf8(record.directory)},
                       {"source", QString::fromUtf8(record.source)}};
    if (record.output)
        object.insert("declared_output", QString::fromUtf8(*record.output));
    if (record.command) {
        object.insert("command", QString::fromUtf8(*record.command));
        object.insert(arguments.isEmpty() ? "decoded_arguments_refused" : "decoded_arguments",
                      arguments.isEmpty() ? QJsonValue(true) : QJsonValue(arguments));
    } else
        object.insert("arguments", arguments);
    auto result = QString::fromUtf8(QJsonDocument(object).toJson());
    if (result.size() > 65536)
        result = result.left(65536) + "\n[Preview cut short. The record is unchanged.]";
    return result;
}
} // namespace
std::optional<CompilePickerResult> choose_compile_record(std::filesystem::path path, std::filesystem::path root,
                                                         std::optional<CompilePickerUnit> unit, QWidget* parent)
{
    QPointer<QWidget> owner(parent);
    QPointer<QDialog> loading = new QDialog(parent);
    loading->setObjectName("buildCompileRecordLoading");
    loading->setWindowTitle("Import compilation records");
    auto* loading_layout = new QVBoxLayout(loading);
    loading_layout->addWidget(new QLabel("Reading the database and checking selected object paths\u2026", loading));
    auto* cancel = new QDialogButtonBox(QDialogButtonBox::Cancel, loading);
    loading_layout->addWidget(cancel);
    QObject::connect(cancel, &QDialogButtonBox::rejected, loading, &QDialog::reject);
    const auto state = std::make_shared<Loaded>();
    std::jthread worker([state, path, root, unit](std::stop_token stop) {
        try {
            NativeTaskControl control;
            control.stop_token = stop;
            detail::task_checkpoint(&control);
            if (!detail::ordinary_process_file(path))
                throw std::invalid_argument("Compilation database must be a regular file");
            QFile file(path_text(path));
            if (!file.open(QIODevice::ReadOnly))
                throw std::invalid_argument("Cannot open compilation database");
            QByteArray raw;
            for (;;) {
                detail::task_checkpoint(&control);
                const auto bytes = file.read(65536);
                if (file.error())
                    throw std::invalid_argument("Cannot read compilation database");
                if (bytes.isEmpty())
                    break;
                raw += bytes;
                if (raw.size() > 8 * 1024 * 1024)
                    throw std::invalid_argument("Compile database exceeds 8 MiB");
            }
            auto database = build::parse_compile_database(
                std::string_view(raw.constData(), static_cast<std::size_t>(raw.size())), &control);
            std::optional<build::CompileRecordMatches> matches;
            QString problem;
            if (unit) {
                try {
                    auto resolved = build::resolve_build_unit(unit->configuration, root, unit->unit, stop);
                    matches = build::match_compile_records(database, std::move(resolved), &control);
                } catch (const ValidationError& e) {
                    problem = QString::fromUtf8(e.what()).left(1024);
                } catch (const std::invalid_argument& e) {
                    problem = QString::fromUtf8(e.what()).left(1024);
                } catch (const std::length_error& e) {
                    problem = QString::fromUtf8(e.what()).left(1024);
                }
            }
            std::lock_guard lock(state->mutex);
            state->database = database;
            state->matches = std::move(matches);
            state->unit_problem = std::move(problem);
            state->done = true;
        } catch (...) {
            std::lock_guard lock(state->mutex);
            state->error = std::current_exception();
            state->done = true;
        }
    });
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, loading, [state, loading] {
        std::lock_guard lock(state->mutex);
        if (state->done && loading)
            loading->accept();
    });
    timer.start(20);
    const auto loaded = loading->exec();
    timer.stop();
    if (!loading || loaded != QDialog::Accepted)
        worker.request_stop();
    worker.join();
    delete loading.data();
    if (!owner || loaded != QDialog::Accepted)
        return {};
    if (state->error)
        std::rethrow_exception(state->error);
    if (!state->database)
        return {};
    const auto database = *state->database;
    QPointer<QDialog> picker = new QDialog(parent);
    picker->setObjectName("buildCompileRecordPicker");
    picker->setWindowTitle("Choose compilation record");
    picker->resize(860, 640);
    auto* layout = new QVBoxLayout(picker);
    auto* context = new QLabel(picker);
    context->setObjectName("buildCompileRecordUnit");
    context->setTextFormat(Qt::PlainText);
    context->setWordWrap(true);
    if (state->matches) {
        const auto& selected = state->matches->unit;
        context->setText(QString("Selected object: %1\nSource: %2\nObject: %3")
                             .arg(QString::fromStdString(selected.id).left(256),
                                  selected.source ? path_text(*selected.source).left(512) : "not configured",
                                  selected.object ? path_text(*selected.object).left(512) : "not configured"));
    } else
        context->setText(unit ? "Object matching unavailable: " + state->unit_problem
                              : "No object selected. Choose a record.");
    if (state->matches && !state->matches->complete)
        context->setText(context->text() +
                         "\nSome record paths are incomplete or unavailable. Check all configurations.");
    layout->addWidget(context);
    auto* filter = new QLineEdit(picker);
    filter->setObjectName("buildCompileRecordFilter");
    filter->setMaxLength(4096);
    filter->setPlaceholderText("Filter source, declared output or arguments");
    layout->addWidget(filter);
    auto* exact = new QCheckBox("Only matching object paths", picker);
    exact->setObjectName("buildCompileRecordExact");
    const auto exact_count =
        state->matches ? std::count_if(state->matches->records.begin(), state->matches->records.end(),
                                       [](const auto& row) { return row.kind == build::CompileMatchKind::Exact; })
                       : 0;
    exact->setEnabled(exact_count != 0);
    exact->setChecked(exact_count != 0 && state->matches->complete);
    layout->addWidget(exact);
    auto* list = new QListWidget(picker);
    list->setObjectName("buildCompileRecords");
    layout->addWidget(list, 1);
    auto* details = new QPlainTextEdit(picker);
    details->setObjectName("buildCompileRecordPreview");
    details->setReadOnly(true);
    details->setMaximumHeight(ui::tall_text_height);
    details->setFont(ui::code_font());
    layout->addWidget(details, 1);
    auto* info =
        new QLabel("First 512 matches. These paths may differ from the build that ran. Check the arguments for "
                   "each configuration. Import command strings and record response files before use.",
                   picker);
    info->setWordWrap(true);
    layout->addWidget(info);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, picker);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::accepted, picker, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, picker, &QDialog::reject);
    QObject::connect(list, &QListWidget::currentRowChanged, picker, [=](int row) {
        if (row < 0) {
            details->clear();
            return;
        }
        const auto index = list->item(row)->data(Qt::UserRole).toULongLong();
        details->setPlainText(preview(database.records()[static_cast<std::size_t>(index)]));
    });
    const auto fill = [&] {
        list->clear();
        for (const auto& record : database.records()) {
            const auto* match = state->matches ? &state->matches->records[record.index] : nullptr;
            if (exact->isChecked() && (!match || match->kind != build::CompileMatchKind::Exact))
                continue;
            const auto source = QString::fromUtf8(record.source);
            const auto output = record.output ? QString::fromUtf8(*record.output) : QString("output unknown");
            bool found = (source + " " + output).contains(filter->text(), Qt::CaseInsensitive);
            if (!found && record.command)
                found = QString::fromUtf8(*record.command).contains(filter->text(), Qt::CaseInsensitive);
            if (!found)
                for (const auto& arg : record.arguments)
                    if (QString::fromUtf8(arg).contains(filter->text(), Qt::CaseInsensitive)) {
                        found = true;
                        break;
                    }
            if (!found)
                continue;
            if (list->count() == 512)
                break;
            auto* item = new QListWidgetItem(QString("#%1 \u00b7 %2 \u00b7 %3%4%5")
                                                 .arg(record.index)
                                                 .arg(source.left(256), output.left(256),
                                                      match ? " [" + QString(match_text(match->kind)) + "]" : "",
                                                      record.command          ? " [command string]"
                                                      : record.response_files ? " [response files]"
                                                                              : ""),
                                             list);
            item->setData(Qt::UserRole, static_cast<qulonglong>(record.index));
            if (match)
                item->setToolTip(QString::fromStdString(match->problem));
            if (record.command && decoded(record).empty())
                item->setFlags(item->flags() & ~Qt::ItemIsEnabled);
        }
        if (list->count())
            list->setCurrentRow(0);
    };
    QObject::connect(filter, &QLineEdit::textChanged, picker, [&] { fill(); });
    QObject::connect(exact, &QCheckBox::toggled, picker, [&] { fill(); });
    fill();
    const auto outcome = picker->exec();
    std::optional<CompilePickerResult> result;
    if (picker && owner && outcome == QDialog::Accepted && list->currentItem() &&
        (list->currentItem()->flags() & Qt::ItemIsEnabled)) {
        const auto index = static_cast<std::size_t>(list->currentItem()->data(Qt::UserRole).toULongLong());
        result =
            CompilePickerResult{database.records()[index], database.sha256(), {}, build::CompileMatchKind::Unrelated};
        if (state->matches) {
            result->unit = state->matches->unit;
            result->match = state->matches->records[index].kind;
        }
    }
    delete picker.data();
    return result;
}
} // namespace diffzilla::gui
