#include "archive_member_dialog.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include <QAbstractTableModel>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
namespace diffzilla::gui
{
namespace
{
QString shown(std::string_view value, std::size_t limit = 512)
{
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(std::min(value.size(), limit)));
}
std::string raw(const QString& value)
{
    const auto bytes = value.toUtf8();
    return {bytes.constData(), static_cast<std::size_t>(bytes.size())};
}
QString kind(diff::ArchiveMemberKind value)
{
    switch (value) {
    case diff::ArchiveMemberKind::CoffObject:
        return "Object";
    case diff::ArchiveMemberKind::ShortImport:
        return "Import";
    case diff::ArchiveMemberKind::LinkerIndex:
        return "Linker index";
    case diff::ArchiveMemberKind::LongNames:
        return "Name table";
    case diff::ArchiveMemberKind::Unsupported:
        return "Unsupported";
    }
    return "Unsupported";
}
} // namespace
QString archive_member_label(std::string_view name)
{
    const auto input = shown(name);
    QString out;
    out.reserve(input.size() * 2);
    for (const auto c : input) {
        const auto code = c.unicode();
        if (code == 10)
            out += "\\n";
        else if (code == 13)
            out += "\\r";
        else if (code == 9)
            out += "\\t";
        else if (code < 32 || (code >= 127 && code <= 159))
            out += QString("\\u%1").arg(static_cast<unsigned>(code), 4, 16, QChar('0'));
        else
            out += c;
    }
    return out;
}
class ArchiveMemberModel final : public QAbstractTableModel
{
  public:
    ArchiveMemberModel(diff::Archive archive, QObject* parent)
        : QAbstractTableModel(parent), archive_(std::move(archive))
    {
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() ? 0 : static_cast<int>(rows_.size());
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 5; }
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (role != Qt::DisplayRole || orientation != Qt::Horizontal)
            return {};
        const QStringList names{"Object", "Kind", "Size (bytes)", "Header offset", "Payload SHA-256"};
        return section >= 0 && section < names.size() ? QVariant(names[section]) : QVariant{};
    }
    std::optional<std::size_t> member(const QModelIndex& index) const
    {
        if (!index.isValid() || index.row() < 0 || static_cast<std::size_t>(index.row()) >= rows_.size())
            return {};
        return rows_[static_cast<std::size_t>(index.row())];
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        const auto selected = member(index);
        if (!selected)
            return {};
        const auto& m = archive_.members()[*selected];
        if (role == Qt::UserRole)
            return QVariant::fromValue(static_cast<qulonglong>(*selected));
        if (role == Qt::ToolTipRole) {
            QString details;
            if (m.import) {
                const auto& imported = *m.import;
                details = "<br/>Public symbol: " + shown(imported.symbol).toHtmlEscaped() +
                          "<br/>DLL: " + shown(imported.dll).toHtmlEscaped() +
                          "<br/>Import name: " + shown(imported.import_name).toHtmlEscaped() +
                          (imported.by_ordinal() ? "<br/>Ordinal: " + QString::number(imported.ordinal_or_hint)
                           : imported.omf        ? QString()
                                                 : "<br/>Hint: " + QString::number(imported.ordinal_or_hint));
            }
            return "<qt>" + shown(m.name, 4096).toHtmlEscaped() + "<br/>" + kind(m.kind) +
                   "<br/>Identity: " + shown(m.identity).toHtmlEscaped() + "<br/>Payload SHA-256: " + shown(m.sha256) +
                   details +
                   (m.kind == diff::ArchiveMemberKind::CoffObject
                        ? "<br/>Object records are validated when opened."
                        : "<br/>This record cannot be opened as an object file.") +
                   "</qt>";
        }
        if (role == Qt::TextAlignmentRole && index.column() >= 2)
            return static_cast<int>(Qt::AlignRight | Qt::AlignVCenter);
        if (role != Qt::DisplayRole)
            return {};
        switch (index.column()) {
        case 0:
            return archive_member_label(m.name);
        case 1:
            return kind(m.kind);
        case 2:
            return QVariant::fromValue(static_cast<qulonglong>(m.size));
        case 3:
            return "0x" + QString::number(m.header_offset, 16);
        case 4:
            return shown(m.sha256, 16);
        default:
            return {};
        }
    }
    void clear()
    {
        beginResetModel();
        rows_.clear();
        endResetModel();
    }
    void page(diff::ArchivePage value)
    {
        if (value.archive_sha256 != archive_.sha256())
            throw ValidationError("Archive catalog source changed");
        beginResetModel();
        rows_ = std::move(value.members);
        endResetModel();
    }

  private:
    diff::Archive archive_;
    std::vector<std::size_t> rows_;
};
ArchiveMemberDialog::ArchiveMemberDialog(diff::Archive archive, QString initial, QWidget* parent, std::string symbol)
    : QDialog(parent), archive_(std::move(archive)), symbol_(std::move(symbol)),
      runner_(std::make_unique<LatestTaskRunner>("diff-library-catalog", QThread::LowPriority))
{
    setObjectName("archiveMemberDialog");
    setWindowTitle("Choose an object in a library");
    resize(980, 620);
    auto* layout = new QVBoxLayout(this);
    auto* search = new QHBoxLayout;
    filter_ = new QLineEdit(this);
    filter_->setObjectName("archiveMemberFilter");
    filter_->setMaxLength(1024);
    filter_->setPlaceholderText("Filter object names");
    search->addWidget(filter_, 1);
    others_ = new QCheckBox("Show imports and metadata", this);
    others_->setObjectName("archiveOtherMembers");
    search->addWidget(others_);
    layout->addLayout(search);
    auto* source = new QLabel("Library SHA-256: " + shown(archive_.sha256()), this);
    source->setTextFormat(Qt::PlainText);
    source->setObjectName("archiveLibraryHash");
    source->setTextInteractionFlags(Qt::TextSelectableByMouse);
    model_ = new ArchiveMemberModel(archive_, this);
    table_ = new QTableView(this);
    table_->setObjectName("archiveMembers");
    table_->setModel(model_);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*table_);
    table_->setColumnWidth(0, 390);
    table_->setColumnWidth(1, 145);
    table_->setColumnWidth(2, 100);
    table_->setColumnWidth(3, 110);
    table_->setColumnHidden(4, true);
    add_column_menu(*table_, 1, 4);
    layout->addWidget(table_, 1);
    auto* paging = new QHBoxLayout;
    summary_ = new QLabel(this);
    summary_->setObjectName("archiveMemberCount");
    summary_->setTextFormat(Qt::PlainText);
    paging->addWidget(summary_, 1);
    previous_ = new QPushButton("Previous", this);
    previous_->setObjectName("archivePrevious");
    next_ = new QPushButton("Next", this);
    next_->setObjectName("archiveNext");
    paging->addWidget(previous_);
    paging->addWidget(next_);
    layout->addLayout(paging);
    selector_ = new QLineEdit(this);
    selector_->setObjectName("archiveMemberSelector");
    selector_->setMaxLength(4096);
    selector_->setPlaceholderText("Full raw name, name:NAME, or id:IDENTITY");
    selector_->setText(initial);
    layout->addWidget(selector_);
    message_ = new QLabel(this);
    message_->setObjectName("archiveMemberMessage");
    message_->setTextFormat(Qt::PlainText);
    message_->setWordWrap(true);
    layout->addWidget(message_);
    layout->addWidget(make_disclosure("Technical details", "archiveTechnicalToggle", *source, this));
    layout->addWidget(source);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Open | QDialogButtonBox::Cancel, this);
    open_ = buttons->button(QDialogButtonBox::Open);
    open_->setObjectName("openArchiveMember");
    layout->addWidget(buttons);
    delay_ = new QTimer(this);
    delay_->setSingleShot(true);
    delay_->setInterval(120);
    connect(delay_, &QTimer::timeout, this, &ArchiveMemberDialog::read_page);
    connect(filter_, &QLineEdit::textChanged, this, [this] { schedule(); });
    connect(others_, &QCheckBox::toggled, this, [this] { schedule(); });
    connect(previous_, &QPushButton::clicked, this, [this] {
        offset_ = offset_ >= 256 ? offset_ - 256 : 0;
        schedule(false);
    });
    connect(next_, &QPushButton::clicked, this, [this] {
        if (offset_ < total_ && total_ - offset_ > 256) {
            offset_ += 256;
            schedule(false);
        }
    });
    connect(table_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this] { selection_changed(); });
    connect(table_, &QTableView::doubleClicked, this, [this] { choose(); });
    connect(buttons, &QDialogButtonBox::accepted, this, &ArchiveMemberDialog::choose);
    connect(buttons, &QDialogButtonBox::rejected, this, &ArchiveMemberDialog::reject);
    connect(selector_, &QLineEdit::returnPressed, this, &ArchiveMemberDialog::choose);
    connect(selector_, &QLineEdit::textChanged, this, [this] {
        if (!assigning_ && choosing_) {
            ++request_;
            runner_->cancel();
            choosing_ = false;
        }
        controls();
    });
    schedule();
    selector_->setText(initial);
}
ArchiveMemberDialog::~ArchiveMemberDialog()
{
    ++request_;
    runner_->cancel();
}
void ArchiveMemberDialog::reject()
{
    ++request_;
    delay_->stop();
    runner_->cancel();
    selected_.reset();
    QDialog::reject();
}
void ArchiveMemberDialog::schedule(bool reset)
{
    if (reset)
        offset_ = 0;
    ++request_;
    runner_->cancel();
    filtering_ = true;
    choosing_ = false;
    assigning_ = true;
    selector_->clear();
    assigning_ = false;
    message_->clear();
    summary_->setText("Searching the library…");
    controls();
    delay_->start();
}
void ArchiveMemberDialog::read_page()
{
    const auto serial = request_;
    const auto archive = archive_;
    const auto query = raw(filter_->text());
    const auto offset = offset_;
    const auto others = others_->isChecked();
    auto result = std::make_shared<std::optional<diff::ArchivePage>>();
    QPointer<ArchiveMemberDialog> self(this);
    runner_->submit(
        [archive, query, offset, others, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            result->emplace(archive.catalog(query, offset, 256, others, &control));
        },
        [self, serial, result](std::exception_ptr error, auto) {
            if (!self || serial != self->request_)
                return;
            self->filtering_ = false;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->message_->setText(QString::fromUtf8(e.what()));
                }
                self->model_->clear();
                self->total_ = 0;
                self->summary_->setText("Search unavailable");
                self->controls();
                return;
            }
            self->total_ = (**result).total;
            const auto count = (**result).members.size();
            self->model_->page(std::move(**result));
            self->summary_->setText(
                count
                    ? QString("%1–%2 of %3 objects").arg(self->offset_ + 1).arg(self->offset_ + count).arg(self->total_)
                    : QString("No objects of %1 match").arg(self->total_));
            if (count && self->selector_->text().isEmpty()) {
                self->table_->selectRow(0);
                self->table_->setCurrentIndex(self->model_->index(0, 0));
            }
            self->controls();
        });
}
void ArchiveMemberDialog::selection_changed()
{
    const auto index = model_->member(table_->currentIndex());
    if (!index) {
        controls();
        return;
    }
    const auto& member = archive_.members()[*index];
    assigning_ = true;
    selector_->setText("id:" + shown(member.identity));
    assigning_ = false;
    message_->setText(member.kind == diff::ArchiveMemberKind::CoffObject
                          ? QString{}
                          : "Imports and metadata cannot be opened as object files.");
    controls();
}
void ArchiveMemberDialog::controls()
{
    const bool busy = filtering_ || choosing_;
    table_->setEnabled(!busy);
    filter_->setEnabled(!choosing_);
    others_->setEnabled(!choosing_);
    selector_->setEnabled(!choosing_);
    previous_->setEnabled(!busy && offset_ > 0);
    next_->setEnabled(!busy && offset_ < total_ && total_ - offset_ > 256);
    const bool has_pages = offset_ > 0 || total_ > 256;
    previous_->setVisible(has_pages);
    next_->setVisible(has_pages);
    bool usable = !selector_->text().isEmpty();
    if (const auto row = model_->member(table_->currentIndex());
        row && selector_->text() == "id:" + shown(archive_.members()[*row].identity))
        // An import record can be chosen too, so the message says where its code is compared.
        usable = archive_.members()[*row].kind == diff::ArchiveMemberKind::CoffObject ||
                 archive_.members()[*row].kind == diff::ArchiveMemberKind::ShortImport;
    open_->setEnabled(!busy && usable);
}
void ArchiveMemberDialog::choose()
{
    if (filtering_ || choosing_ || !open_->isEnabled())
        return;
    const auto selector = raw(selector_->text());
    const auto archive = archive_;
    const auto symbol = symbol_;
    const auto serial = ++request_;
    choosing_ = true;
    delay_->stop();
    message_->setText("Checking selection…");
    controls();
    auto result = std::make_shared<std::optional<std::size_t>>();
    QPointer<ArchiveMemberDialog> self(this);
    runner_->submit(
        [archive, selector, symbol, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            const auto index = archive.select(selector, &control, symbol);
            const auto& member = archive.members()[index];
            if (member.import)
                throw ValidationError(diff::import_record_text(member) +
                                      " Compare the import on the Imports tab of a linked comparison.");
            if (member.kind != diff::ArchiveMemberKind::CoffObject)
                throw ValidationError("This entry is not an object.");
            *result = index;
        },
        [self, serial, result](std::exception_ptr error, auto) {
            if (!self || serial != self->request_)
                return;
            self->choosing_ = false;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->message_->setText(QString::fromUtf8(e.what()));
                }
                self->controls();
                return;
            }
            self->selected_ = **result;
            self->QDialog::accept();
        });
}
} // namespace diffzilla::gui
