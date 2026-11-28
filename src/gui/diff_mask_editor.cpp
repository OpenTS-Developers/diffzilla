#include "diff_mask_editor.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include "session.hpp"
#include <QAbstractTableModel>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QVBoxLayout>
#include <charconv>

namespace diffzilla::gui
{
namespace
{
constexpr auto mask_filter_role = Qt::UserRole + 1;

QString mask_object_name(const DiffConfiguration& settings, const ProjectReadView& revision, const StableId& id)
{
    if (id.empty()) return "Every object";
    if (const auto configured = settings.units().find(id); configured != settings.units().end() && !configured->second.object_path.empty())
        return QFileInfo(text(configured->second.object_path)).fileName();
    if (revision.valid()) {
        if (const auto* object = find_by_id(nullptr, revision.comparison_units(), id); object && !object->object_path.empty())
            return QFileInfo(text(object->object_path)).fileName();
        if (const auto* module = find_by_id(nullptr, revision.modules(), id); module && !module->object_path.empty())
            return QFileInfo(text(module->object_path)).fileName();
    }
    return "Object path unavailable";
}

std::uint64_t number(const QString& input)
{
    const auto value = utf8(input.trimmed());
    std::string_view digits = value;
    int radix = 10;
    if (digits.starts_with("0x") || digits.starts_with("0X")) {
        digits.remove_prefix(2);
        radix = 16;
    }
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), result, radix);
    if (digits.empty() || parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size())
        throw ValidationError("Offset and length must be unsigned decimal or 0x hexadecimal integers.");
    return result;
}
} // namespace
DiffMaskEditor::DiffMaskEditor(DiffConfiguration configuration, DiffMask initial, QWidget* parent, ProjectReadView revision)
    : QDialog(parent), original_(std::move(configuration)), initial_(std::move(initial))
{
    setObjectName("diffMaskEditor");
    setWindowTitle(initial_.id.empty() ? "Mask these bytes" : "Edit mask");
    resize(650, 0);
    auto* layout = new QVBoxLayout(this);
    auto* description = new QLabel("A mask leaves some bytes out of the score. It affects the comparison report only.",
                                   this);
    description->setWordWrap(true);
    layout->addWidget(description);
    form_ = new QFormLayout;
    layout->addLayout(form_);
    const auto edit = [&](const QString& title, const char* name, const std::string& value, int limit = 4096) {
        auto* field = new QLineEdit(text(value), this);
        field->setObjectName(name);
        field->setMaxLength(limit);
        form_->addRow(title, field);
        return field;
    };
    auto* object = new QLabel(this);
    object->setTextFormat(Qt::PlainText);
    form_->addRow("Object", object);
    location_ = new QComboBox(this);
    location_->setObjectName("diffMaskLocation");
    location_->addItem("Symbol-relative", static_cast<int>(DiffMaskLocation::Symbol));
    location_->addItem("Image RVA", static_cast<int>(DiffMaskLocation::Rva));
    location_->addItem("File offset", static_cast<int>(DiffMaskLocation::File));
    location_->setCurrentIndex(location_->findData(static_cast<int>(initial_.location)));
    form_->addRow("Location", location_);
    symbol_ = edit("Symbol", "diffMaskSymbol", initial_.symbol);
    offset_ = edit("Offset (decimal / 0x hex)", "diffMaskOffset", std::to_string(initial_.offset), 32);
    size_ = edit("Length in bytes", "diffMaskSize", std::to_string(initial_.size), 32);
    auto* size_problem = new QLabel(this);
    ui::set_text_tone(*size_problem, ui::TextTone::Error);
    form_->addRow(size_problem);
    side_ = new QComboBox(this);
    side_->setObjectName("diffMaskSide");
    side_->addItem("Original", static_cast<int>(DiffMaskSide::Target));
    side_->addItem("Your object", static_cast<int>(DiffMaskSide::Base));
    side_->addItem("Both", static_cast<int>(DiffMaskSide::Both));
    side_->setCurrentIndex(side_->findData(static_cast<int>(initial_.side)));
    form_->addRow("Side", side_);
    kind_ = new QComboBox(this);
    kind_->setObjectName("diffMaskKind");
    for (const auto value : {DiffMaskKind::Timestamp, DiffMaskKind::Debug, DiffMaskKind::HeaderSlack,
                             DiffMaskKind::CompilerJunk, DiffMaskKind::Unsolved, DiffMaskKind::PostLinkPatch})
        kind_->addItem(text(diff_mask_kind_name(value)), static_cast<int>(value));
    kind_->setCurrentIndex(kind_->findData(static_cast<int>(initial_.kind)));
    form_->addRow("Kind", kind_);
    note_ = edit("Reason (required)", "diffMaskNote", initial_.note);
    patch_ = edit("Post-link patch ID", "diffMaskPatch", initial_.patch);
    range_ = new QLabel(this);
    range_->setObjectName("diffMaskRange");
    range_->setTextFormat(Qt::PlainText);
    range_->setWordWrap(true);
    layout->addWidget(range_);
    confirmed_ = new QCheckBox("I confirm excluding this large range", this);
    confirmed_->setObjectName("diffMaskConfirmLarge");
    confirmed_->setChecked(initial_.confirmed_large);
    layout->addWidget(confirmed_);
    error_ = new QLabel(this);
    error_->setObjectName("diffMaskError");
    error_->setTextFormat(Qt::PlainText);
    error_->setWordWrap(true);
    layout->addWidget(error_);
    auto* technical_panel = new QWidget(this);
    auto* technical_form = new QFormLayout(technical_panel);
    technical_form->setContentsMargins(ui::flush_margins);
    unit_ = new QLineEdit(text(initial_.unit), technical_panel);
    unit_->setObjectName("diffMaskUnit");
    unit_->setMaxLength(4096);
    technical_form->addRow("Object ID (empty means every object)", unit_);
    const auto update_object = [this, object, revision = std::move(revision)] {
        const auto id = utf8(unit_->text());
        object->setText(mask_object_name(original_, revision, id));
        object->setToolTip(id.empty() ? QString{} : QString("Object ID: %1").arg(text(id)));
    };
    connect(unit_, &QLineEdit::textChanged, this, update_object);
    update_object();
    auto* technical = new QLabel(QString("Decision ID: %1\nOriginal image SHA-256: %2")
                                     .arg(initial_.id.empty() ? QString("assigned when added") : text(initial_.id),
                                          text(initial_.image_sha256)),
                                 technical_panel);
    technical->setObjectName("diffMaskTechnical");
    technical->setTextFormat(Qt::PlainText);
    technical->setTextInteractionFlags(Qt::TextSelectableByMouse);
    technical->setWordWrap(true);
    technical_form->addRow(technical);
    auto* disclosure = make_disclosure("Technical details", "diffMaskTechnicalToggle", *technical_panel, this);
    technical->hide();
    connect(disclosure, &QToolButton::toggled, technical, &QWidget::setVisible);
    layout->addWidget(disclosure);
    layout->addWidget(technical_panel);
    layout->addStretch(1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    buttons->button(QDialogButtonBox::Ok)->setText("Apply to draft");
    buttons->button(QDialogButtonBox::Ok)->setObjectName("diffMaskApply");
    const auto validate_size = [this, apply = buttons->button(QDialogButtonBox::Ok), size_problem] {
        QString problem;
        try {
            if (number(size_->text()) == 0)
                problem = "A mask needs at least 1 byte.";
        } catch (const std::exception&) {
            problem = "Enter the length in bytes.";
        }
        size_->setProperty("invalidInput", !problem.isEmpty());
        size_->update();
        size_problem->setText(problem);
        size_problem->setVisible(!problem.isEmpty());
        apply->setEnabled(problem.isEmpty());
    };
    connect(size_, &QLineEdit::textChanged, this, validate_size);
    validate_size();
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, [this] { accept(); });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    for (auto* field : {unit_, symbol_, offset_, size_, patch_})
        connect(field, &QLineEdit::textChanged, this, [this] { range_changed(); });
    for (auto* field : {location_, side_, kind_})
        connect(field, &QComboBox::currentIndexChanged, this, [this] { range_changed(); });
    connect(note_, &QLineEdit::textChanged, this, [this] { error_->clear(); });
    update_range();
}
void DiffMaskEditor::range_changed()
{
    confirmed_->setChecked(false);
    error_->clear();
    update_range();
}
void DiffMaskEditor::update_range()
{
    const bool symbol = location_->currentData().toInt() == static_cast<int>(DiffMaskLocation::Symbol);
    const bool post_link = kind_->currentData().toInt() == static_cast<int>(DiffMaskKind::PostLinkPatch);
    symbol_->setEnabled(symbol);
    patch_->setEnabled(post_link);
    form_->setRowVisible(symbol_, symbol);
    form_->setRowVisible(patch_, post_link);
    try {
        const auto bytes = number(size_->text());
        const auto offset = number(offset_->text());
        const bool large = bytes > original_.mask_policy().confirmation_bytes;
        auto summary = QString("Range starts at %1 and contains %2 %3.").arg(offset).arg(bytes).arg(bytes == 1 ? "byte" : "bytes");
        if (large)
            summary += QString(" Large-range confirmation is required above %1 bytes.")
                           .arg(original_.mask_policy().confirmation_bytes);
        if (post_link)
            summary += " Post-link masks do nothing until patch records are supported.";
        range_->setText(summary);
        range_->setVisible(bytes != 0);
        confirmed_->setEnabled(large);
        confirmed_->setVisible(large);
    } catch (const std::exception& error) {
        range_->hide();
        confirmed_->setEnabled(false);
        confirmed_->setVisible(false);
    }
}
void DiffMaskEditor::accept()
{
    try {
        auto mask = initial_;
        mask.unit = utf8(unit_->text());
        mask.location = static_cast<DiffMaskLocation>(location_->currentData().toInt());
        mask.symbol = mask.location == DiffMaskLocation::Symbol ? utf8(symbol_->text()) : std::string{};
        mask.offset = number(offset_->text());
        mask.size = number(size_->text());
        mask.side = static_cast<DiffMaskSide>(side_->currentData().toInt());
        mask.kind = static_cast<DiffMaskKind>(kind_->currentData().toInt());
        mask.note = utf8(note_->text());
        mask.patch = mask.kind == DiffMaskKind::PostLinkPatch ? utf8(patch_->text()) : std::string{};
        mask.confirmed_large = confirmed_->isChecked();
        result_ = with_diff_mask(original_, std::move(mask));
        QDialog::accept();
    } catch (const std::exception& error) {
        error_->setText(text(error.what()));
    }
}
namespace
{
class MasksModel final : public QAbstractTableModel
{
  public:
    MasksModel(DiffConfiguration configuration, const ProjectReadView& revision, QObject* parent)
        : QAbstractTableModel(parent), configuration_(std::move(configuration))
    {
        for (const auto& mask : configuration_.masks()) {
            if (!object_names_.contains(mask.unit))
                object_names_.emplace(mask.unit, mask_object_name(configuration_, revision, mask.unit));
        }
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() ? 0 : static_cast<int>(configuration_.masks().size());
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 8; }
    QVariant headerData(int section, Qt::Orientation direction, int role) const override
    {
        if (direction != Qt::Horizontal || role != Qt::DisplayRole)
            return {};
        const char* labels[] = {"ID", "Object", "Location", "Length", "Side", "Kind", "Reason", "Original SHA-256"};
        return section >= 0 && section < 8 ? QVariant(QString::fromLatin1(labels[section])) : QVariant{};
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || index.row() < 0 || index.row() >= rowCount() || index.column() < 0 ||
            index.column() >= 8)
            return {};
        const auto& mask = configuration_.masks()[static_cast<std::size_t>(index.row())];
        if (role == Qt::UserRole)
            return text(mask.id);
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole && role != mask_filter_role)
            return {};
        const auto display = [&]() -> QString {
            switch (index.column()) {
            case 0:
                return text(mask.id);
            case 1:
                return object_names_.at(mask.unit);
            case 2:
                return (mask.location == DiffMaskLocation::Symbol ? text(mask.symbol)
                                                                  : text(diff_mask_location_name(mask.location))) +
                       " + 0x" + QString::number(mask.offset, 16);
            case 3:
                return QString::number(mask.size);
            case 4:
                return mask.side == DiffMaskSide::Target ? QString("Original")
                    : mask.side == DiffMaskSide::Base ? QString("Your object") : QString("Both");
            case 5:
                return text(diff_mask_kind_name(mask.kind));
            case 6:
                return text(mask.note);
            case 7:
                return text(mask.image_sha256);
            }
            return {};
        }();
        if (role == mask_filter_role && index.column() == 1) return display + '\n' + text(mask.unit);
        if (role != Qt::ToolTipRole) return display;
        const auto id = index.column() == 1 && !mask.unit.empty() ? "<br>Object ID: " + text(mask.unit).toHtmlEscaped() : QString{};
        return QString("<qt>") + display.toHtmlEscaped() + id + "</qt>";
    }

  private:
    DiffConfiguration configuration_;
    std::map<StableId, QString> object_names_;
};
} // namespace
DiffMaskPicker::DiffMaskPicker(DiffConfiguration configuration, QWidget* parent, ProjectReadView revision) : QDialog(parent)
{
    setObjectName("diffMaskPicker");
    setWindowTitle("Masks");
    resize(1000, 450);
    auto* layout = new QVBoxLayout(this);
    auto* explanation = new QLabel("Masks leave these bytes out of the score. Save the mapping to store changes.", this);
    explanation->setTextFormat(Qt::PlainText);
    explanation->setWordWrap(true);
    layout->addWidget(explanation);
    auto* filter = new QLineEdit(this);
    filter->setObjectName("diffMaskFilter");
    filter->setPlaceholderText("Filter masks");
    layout->addWidget(filter);
    auto* proxy = new QSortFilterProxyModel(this);
    proxy->setSourceModel(new MasksModel(std::move(configuration), revision, proxy));
    proxy->setFilterRole(mask_filter_role);
    proxy->setFilterKeyColumn(-1);
    proxy->setFilterCaseSensitivity(Qt::CaseInsensitive);
    connect(filter, &QLineEdit::textChanged, proxy, &QSortFilterProxyModel::setFilterFixedString);
    table_ = new QTableView(this);
    table_->setObjectName("diffMaskList");
    table_->setModel(proxy);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*table_);
    table_->setColumnWidth(2, 200);
    table_->setColumnWidth(6, 280);
    table_->setColumnHidden(0, true);
    table_->setColumnHidden(5, true);
    table_->setColumnHidden(7, true);
    add_column_menu(*table_, 0, 7);
    layout->addWidget(table_);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    buttons->button(QDialogButtonBox::Cancel)->setText("Close");
    auto* edit = buttons->addButton("Edit selected…", QDialogButtonBox::ActionRole);
    edit->setObjectName("diffMaskEditSelected");
    auto* remove = buttons->addButton("Remove selected", QDialogButtonBox::ActionRole);
    remove->setObjectName("diffMaskRemoveSelected");
    connect(edit, &QPushButton::clicked, this, [this] { choose(false); });
    connect(remove, &QPushButton::clicked, this, [this] { choose(true); });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
    const auto update = [this, edit, remove] {
        const bool valid = table_->currentIndex().isValid();
        edit->setEnabled(valid);
        remove->setEnabled(valid);
    };
    connect(table_->selectionModel(), &QItemSelectionModel::currentChanged, this, [update] { update(); });
    connect(proxy, &QAbstractItemModel::modelReset, this, update);
    connect(proxy, &QAbstractItemModel::rowsRemoved, this, [update] { update(); });
    connect(table_, &QTableView::doubleClicked, this, [this] { choose(false); });
    if (proxy->rowCount())
        table_->setCurrentIndex(proxy->index(0, 1));
    update();
}
void DiffMaskPicker::choose(bool remove)
{
    const auto index = table_->currentIndex();
    if (!index.isValid())
        return;
    selected_ = utf8(index.data(Qt::UserRole).toString());
    if (selected_.empty())
        return;
    removal_ = remove;
    QDialog::accept();
}
} // namespace diffzilla::gui
