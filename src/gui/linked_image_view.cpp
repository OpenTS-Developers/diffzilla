#include "linked_image_view.hpp"
#include "diff_chrome.hpp"
#include "session.hpp"
#include "theme.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QHeaderView>
#include <QLabel>
#include <QPainter>
#include <QStackedWidget>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
namespace diffzilla::gui
{
namespace
{
constexpr std::uint32_t row_bytes = 16;
QString hex(std::uint64_t value) { return "0x" + QString::number(value, 16); }
QString signed_hex(std::int64_t value) { return (value < 0 ? "-0x" : "+0x") + QString::number(value < 0 ? -value : value, 16); }
bool accounted(diff::LinkedByteClass kind)
{
    using diff::LinkedByteClass;
    return kind == LinkedByteClass::Shifted || kind == LinkedByteClass::MovedAddress || kind == LinkedByteClass::Fill ||
           kind == LinkedByteClass::FollowsLayout || kind == LinkedByteClass::Masked;
}
bool fill_byte(std::byte value) { return value == std::byte{0} || value == std::byte{0xcc} || value == std::byte{0x90}; }
std::optional<std::uint64_t> file_at(const ImageSection* section, std::uint32_t rva)
{
    if (!section || rva < section->rva || rva - section->rva >= section->raw_size)
        return std::nullopt;
    return std::uint64_t{section->raw_offset} + (rva - section->rva);
}
const ImageSection* section_at(const PeImage& image, std::uint32_t rva)
{
    for (const auto& section : image.sections())
        if (rva >= section.rva && rva - section.rva < std::max(section.raw_size, section.virtual_size))
            return &section;
    return nullptr;
}
std::uint32_t file_backed(const ImageSection* section, std::uint32_t rva, std::uint32_t size, std::size_t file_size)
{
    const auto start = file_at(section, rva);
    if (!start || *start >= file_size)
        return 0;
    return static_cast<std::uint32_t>(std::min<std::uint64_t>({size, section->raw_size - (rva - section->rva), file_size - *start}));
}
struct Finish {
    LinkedImagePage page;
    void add(std::uint32_t piece, std::uint32_t offset, std::uint32_t size, diff::LinkedByteClass kind)
    {
        auto& list = page.differences;
        if (!list.empty() && list.back().piece == piece && list.back().kind == kind && list.back().offset + list.back().size == offset)
            list.back().size += size;
        else
            list.push_back({piece, offset, size, kind});
    }
    LinkedImagePage done()
    {
        std::ranges::sort(page.differences, {}, [](const auto& d) { return std::pair(d.piece, d.offset); });
        page.causes = std::ranges::count_if(page.differences, [](const auto& d) { return !accounted(d.kind); });
        return std::move(page);
    }
};
// A page that isn't realigned: both sides read from the same place, and each byte takes its class from the raw list.
LinkedImagePage positional(QString name, QString note, QString title, std::uint64_t start, std::uint64_t target_end, std::uint64_t base_start,
                           std::uint64_t base_end, std::span<const std::byte> target, std::span<const std::byte> base,
                           const std::vector<diff::LinkedTodoFileRange>& ranges)
{
    Finish finish;
    finish.page.name = std::move(name);
    finish.page.note = std::move(note);
    LinkedImagePiece piece;
    piece.title = std::move(title);
    piece.target_file = start;
    piece.base_file = base_start;
    piece.target_size = static_cast<std::uint32_t>(target_end - start);
    piece.base_size = static_cast<std::uint32_t>(base_end - base_start);
    piece.target_address = static_cast<std::uint32_t>(start);
    piece.base_address = static_cast<std::uint32_t>(base_start);
    const auto span = std::max(piece.target_size, piece.base_size);
    auto range = std::ranges::upper_bound(ranges, start, {}, &diff::LinkedTodoFileRange::offset);
    if (range != ranges.begin())
        --range;
    for (std::uint32_t n = 0; n != span; ++n) {
        const auto left = n < piece.target_size ? std::optional(target[start + n]) : std::nullopt;
        const auto right = n < piece.base_size ? std::optional(base[base_start + n]) : std::nullopt;
        if (left == right)
            continue;
        const auto offset = start + n;
        while (range != ranges.end() && range->offset + range->size <= offset)
            ++range;
        const auto kind = range != ranges.end() && offset >= range->offset ? range->kind : diff::LinkedByteClass::Cause;
        finish.add(0, n, 1, kind);
    }
    finish.page.pieces.push_back(std::move(piece));
    return finish.done();
}
} // namespace
std::shared_ptr<const LinkedImagePages> build_linked_image_pages(std::shared_ptr<const diff::LinkedTodoReport> report, const PeImage& target, const PeImage& base,
                                                                 std::shared_ptr<const void> owner, const NativeTaskControl* control)
{
    auto out = std::make_shared<LinkedImagePages>();
    out->report = report;
    out->owner = std::move(owner);
    out->target = &target;
    out->base = &base;
    const auto target_bytes = target.bytes(), base_bytes = base.bytes();
    const auto header_end = [](const PeImage& image) {
        std::uint64_t end = image.bytes().size();
        for (const auto& section : image.sections())
            if (section.raw_size)
                end = std::min<std::uint64_t>(end, section.raw_offset);
        return end;
    };
    out->pages.push_back(positional("Headers", "Compared by position.", "PE headers", 0, header_end(target), 0, header_end(base), target_bytes, base_bytes, report->file_ranges));
    Finish padding;
    padding.page.name = "Section padding";
    padding.page.note = "Raw bytes past each section's size. Compared by position.";
    for (const auto& plan : report->sections) {
        detail::task_checkpoint(control);
        Finish finish;
        finish.page.name = text(plan.name);
        if (plan.positional)
            finish.page.note = "Compared by position, since nothing realigns its parts.";
        else if (!plan.paired)
            finish.page.note = "This section is only in the linked exe.";
        const ImageSection* left = plan.target_size ? section_at(target, plan.target_rva) : nullptr;
        const ImageSection* right = plan.base_size ? section_at(base, plan.base_rva) : nullptr;
        if (!plan.paired) {
            LinkedImagePiece piece;
            piece.title = "Only in the linked exe";
            piece.base_address = plan.base_rva;
            piece.base_size = file_backed(right, plan.base_rva, plan.base_size, base_bytes.size());
            piece.base_file = file_at(right, plan.base_rva);
            if (piece.base_size)
                finish.add(0, 0, piece.base_size, diff::LinkedByteClass::Cause);
            finish.page.pieces.push_back(std::move(piece));
            out->pages.push_back(finish.done());
            continue;
        }
        const auto end_of_contents = left ? left->rva + left->virtual_size : 0;
        for (const auto& source : plan.pieces) {
            detail::task_checkpoint(control);
            LinkedImagePiece piece;
            piece.target_address = source.target_rva;
            piece.base_address = source.base_rva;
            piece.target_file = file_at(left, source.target_rva);
            piece.base_file = file_at(right, source.base_rva);
            piece.target_size = file_backed(left, source.target_rva, source.target_size, target_bytes.size());
            piece.base_size = file_backed(right, source.base_rva, source.base_size, base_bytes.size());
            piece.row = source.row;
            const auto delta = std::int64_t{source.base_rva} - source.target_rva;
            const auto size_delta = std::int64_t{source.base_size} - source.target_size;
            switch (source.kind) {
            case diff::LinkedTodoPieceKind::Symbol:
                piece.title = source.row ? text(report->rows[*source.row].name) : QStringLiteral("Symbol");
                break;
            case diff::LinkedTodoPieceKind::Gap:
                piece.title = "Between symbols";
                break;
            case diff::LinkedTodoPieceKind::Missing:
                piece.title = source.row ? text(report->rows[*source.row].name) + ": only in the original" : QStringLiteral("Only in the original");
                break;
            case diff::LinkedTodoPieceKind::Extra:
                piece.title = source.row ? text(report->rows[*source.row].name) + ": only in the linked exe" : QStringLiteral("Only in the linked exe");
                break;
            case diff::LinkedTodoPieceKind::Tail:
                piece.title = "End of the section";
                break;
            }
            piece.target_note = hex(target.image_base() + source.target_rva);
            if (source.target_size != piece.target_size)
                piece.target_note += QString(", %1 B reserved").arg(source.target_size - piece.target_size);
            QStringList words;
            if (source.base_size)
                words.push_back(hex(base.image_base() + source.base_rva));
            if (delta && source.target_size && source.base_size)
                words.push_back("moved " + signed_hex(delta));
            if (size_delta && source.target_size && source.base_size)
                words.push_back("size " + signed_hex(size_delta));
            piece.base_note = words.join(", ");
            const auto span = std::max(piece.target_size, piece.base_size);
            // Past a section's size is padding, with a page of its own.
            const auto contents = left && source.target_rva < end_of_contents ? std::min(span, end_of_contents - source.target_rva)
                                  : left                                       ? 0u
                                                                               : span;
            const auto in_padding = [&](std::uint32_t offset) { return left && source.target_rva + offset >= end_of_contents && offset < piece.target_size; };
            if (source.kind == diff::LinkedTodoPieceKind::Gap && !source.difference_count && piece.target_size == piece.base_size && piece.target_file) {
                piece.quiet = true;
                for (std::uint32_t n = 0; n != piece.target_size && piece.quiet; ++n)
                    piece.quiet = fill_byte(target_bytes[*piece.target_file + n]);
            }
            auto main_piece = piece;
            main_piece.target_size = std::min(piece.target_size, contents);
            main_piece.base_size = contents ? piece.base_size : 0;
            const auto index = static_cast<std::uint32_t>(finish.page.pieces.size());
            const auto padding_index = static_cast<std::uint32_t>(padding.page.pieces.size());
            const bool any_contents = contents != 0 || source.kind == diff::LinkedTodoPieceKind::Symbol || !main_piece.base_size;
            if (any_contents)
                finish.page.pieces.push_back(main_piece);
            bool has_padding = false;
            for (std::size_t n = 0; n != source.difference_count; ++n) {
                const auto& difference = report->differences[source.first_difference + n];
                const auto offset = difference.target_rva - source.target_rva;
                for (std::uint32_t k = 0; k != difference.size; ++k)
                    if (in_padding(offset + k)) {
                        has_padding = true;
                        padding.add(padding_index, offset + k - contents, 1, difference.kind);
                    } else if (any_contents)
                        finish.add(index, offset + k, 1, difference.kind);
            }
            // The walk reads the original; what only the rebuilt side has is read here.
            if (contents && main_piece.base_size > main_piece.target_size && piece.base_file) {
                for (std::uint32_t n = main_piece.target_size; n != main_piece.base_size; ++n)
                    finish.add(index, n, 1, fill_byte(base_bytes[*piece.base_file + n]) ? diff::LinkedByteClass::Fill : diff::LinkedByteClass::Cause);
            }
            if (has_padding || (!contents && piece.target_size)) {
                auto tail = piece;
                tail.title = QString("After %1").arg(text(plan.name));
                tail.target_file = piece.target_file ? std::optional(*piece.target_file + contents) : std::nullopt;
                tail.base_file = piece.base_file ? std::optional(*piece.base_file + contents) : std::nullopt;
                tail.target_size = piece.target_size > contents ? piece.target_size - contents : 0;
                tail.base_size = piece.base_size > contents ? piece.base_size - contents : 0;
                tail.target_address = source.target_rva + contents;
                tail.base_address = source.base_rva + contents;
                tail.row.reset();
                padding.page.pieces.push_back(std::move(tail));
            }
        }
        out->pages.push_back(finish.done());
    }
    if (!padding.page.pieces.empty())
        out->pages.push_back(padding.done());
    const auto overlay = [](const PeImage& image) {
        std::uint64_t end = image.header_size();
        for (const auto& section : image.sections())
            end = std::max<std::uint64_t>(end, std::uint64_t{section.raw_offset} + section.raw_size);
        return std::min<std::uint64_t>(end, image.bytes().size());
    };
    if (overlay(target) < target_bytes.size() || overlay(base) < base_bytes.size())
        out->pages.push_back(positional("Overlay", "File bytes past the mapped image. Compared from where each side's overlay starts.", "Overlay", overlay(target), target_bytes.size(), overlay(base),
                                        base_bytes.size(), target_bytes, base_bytes, report->file_ranges));
    return out;
}
class LinkedImageModel final : public QAbstractTableModel
{
  public:
    struct Line {
        std::uint32_t piece = 0, offset = 0;
        bool heading = true;
    };
    using QAbstractTableModel::QAbstractTableModel;
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(lines_.size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 2; }
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
            return {};
        return section ? QStringLiteral("Linked exe") : QStringLiteral("Original");
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || (role != Qt::DisplayRole && role != Qt::ToolTipRole) || !page_)
            return {};
        const auto& line = lines_[index.row()];
        const auto& piece = page_->pieces[line.piece];
        if (role == Qt::ToolTipRole) {
            if (!line.heading || index.column())
                return {};
            return piece.title;
        }
        if (line.heading)
            return index.column() ? piece.base_note : (piece.target_note.isEmpty() ? piece.title : piece.title + "  " + piece.target_note);
        return line_text(line, index.column() == 1);
    }
    void set_page(const LinkedImagePage* page, const LinkedImagePages* owner)
    {
        beginResetModel();
        page_ = page;
        owner_ = owner;
        lines_.clear();
        if (page)
            for (std::size_t n = 0; n != page->pieces.size(); ++n) {
                const auto& piece = page->pieces[n];
                if (!piece.quiet)
                    lines_.push_back({static_cast<std::uint32_t>(n), 0, true});
                const auto span = std::max(piece.target_size, piece.base_size);
                for (std::uint32_t offset = 0; offset < span; offset += row_bytes)
                    lines_.push_back({static_cast<std::uint32_t>(n), offset, false});
            }
        endResetModel();
    }
    const LinkedImagePage* page() const { return page_; }
    const Line& line(int row) const { return lines_[row]; }
    int row_of(std::size_t piece, std::uint32_t offset) const
    {
        const auto at = std::ranges::lower_bound(lines_, std::pair<std::uint32_t, std::uint64_t>(static_cast<std::uint32_t>(piece), offset / row_bytes * row_bytes + 1ull), {},
                                                 [](const Line& line) { return std::pair<std::uint32_t, std::uint64_t>(line.piece, line.heading ? 0ull : line.offset + 1ull); });
        if (at == lines_.end())
            return std::max(0, static_cast<int>(lines_.size()) - 1);
        return static_cast<int>(at - lines_.begin());
    }
    QString line_text(const Line& line, bool right) const
    {
        const auto& piece = page_->pieces[line.piece];
        const auto bytes = (right ? owner_->base : owner_->target)->bytes();
        const auto size = right ? piece.base_size : piece.target_size;
        const auto file = right ? piece.base_file : piece.target_file;
        if (!file || line.offset >= size)
            return {};
        QString out = address_text(piece, line, right) + "  ";
        const auto end = std::min(size, line.offset + row_bytes);
        for (auto n = line.offset; n != end; ++n)
            out += QString::number(static_cast<unsigned>(bytes[*file + n]), 16).rightJustified(2, u'0') + ' ';
        return out.trimmed();
    }
    QString address_text(const LinkedImagePiece& piece, const Line& line, bool right) const
    {
        const auto mapped = !page_->name.startsWith("Headers") && !page_->name.startsWith("Overlay");
        const auto start = std::uint64_t{right ? piece.base_address : piece.target_address} + line.offset;
        const auto base = mapped ? (right ? owner_->base : owner_->target)->image_base() : 0;
        return QString::number(start + base, 16).rightJustified(8, u'0');
    }
    // What each byte of a row is, for one side. Empty when the side has no such byte.
    struct Cells {
        std::array<std::optional<std::byte>, row_bytes> bytes{};
        std::array<std::optional<diff::LinkedByteClass>, row_bytes> kinds{};
    };
    Cells cells(const Line& line, bool right) const
    {
        Cells out;
        const auto& piece = page_->pieces[line.piece];
        const auto read = [&](bool other) {
            std::array<std::optional<std::byte>, row_bytes> values{};
            const auto bytes = (other ? owner_->base : owner_->target)->bytes();
            const auto size = other ? piece.base_size : piece.target_size;
            const auto file = other ? piece.base_file : piece.target_file;
            if (file)
                for (std::uint32_t n = 0; n != row_bytes && line.offset + n < size; ++n)
                    values[n] = bytes[*file + line.offset + n];
            return values;
        };
        out.bytes = read(right);
        const auto other = read(!right);
        auto at = std::ranges::upper_bound(page_->differences, std::pair(line.piece, line.offset), {}, [](const auto& d) { return std::pair(d.piece, d.offset); });
        if (at != page_->differences.begin())
            --at;
        for (; at != page_->differences.end() && at->piece == line.piece && at->offset < line.offset + row_bytes; ++at)
            for (std::uint32_t n = 0; n != at->size; ++n) {
                const auto position = at->offset + n;
                if (position >= line.offset && position < line.offset + row_bytes)
                    out.kinds[position - line.offset] = at->kind;
            }
        for (std::size_t n = 0; n != row_bytes; ++n)
            if (!out.kinds[n] && out.bytes[n] != other[n])
                out.kinds[n] = diff::LinkedByteClass::Cause;
        return out;
    }

  private:
    const LinkedImagePage* page_ = nullptr;
    const LinkedImagePages* owner_ = nullptr;
    std::vector<Line> lines_;
};
namespace
{
class LinkedImageDelegate final : public QStyledItemDelegate
{
  public:
    LinkedImageDelegate(LinkedImageModel& model, QObject* parent) : QStyledItemDelegate(parent), model_(model) {}
    bool show_accounted = false;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        painter->save();
        const auto& colors = ui::colors();
        const auto& line = model_.line(index.row());
        const bool right = index.column() == 1;
        const bool selected = option.state & QStyle::State_Selected;
        if (selected)
            painter->fillRect(option.rect, colors.selection.color());
        else if (line.heading)
            painter->fillRect(option.rect, colors.raised.color());
        const auto area = option.rect.adjusted(ui::cell_padding_left, 0, -ui::cell_padding_right, 0);
        if (line.heading) {
            auto font = option.font;
            font.setBold(!right);
            painter->setFont(font);
            painter->setPen(right ? colors.text_secondary.color() : colors.text.color());
            painter->drawText(area, Qt::AlignLeft | Qt::AlignVCenter, QFontMetrics(font).elidedText(index.data().toString(), Qt::ElideMiddle, area.width()));
            painter->restore();
            return;
        }
        const auto& piece = model_.page()->pieces[line.piece];
        const auto cells = model_.cells(line, right);
        painter->setFont(ui::code_font());
        const QFontMetrics metrics(painter->font());
        const auto advance = metrics.horizontalAdvance(u'0');
        if (cells.bytes[0]) {
            painter->setPen(colors.text_muted.color());
            painter->drawText(area, Qt::AlignLeft | Qt::AlignVCenter, model_.address_text(piece, line, right));
        }
        auto x = area.left() + advance * 10;
        for (std::size_t n = 0; n != row_bytes; ++n, x += advance * 3) {
            if (!cells.bytes[n])
                continue;
            const auto word = QString::number(static_cast<unsigned>(*cells.bytes[n]), 16).rightJustified(2, u'0');
            const QRect cell(x, option.rect.top(), advance * 2, option.rect.height());
            auto pen = colors.text.color();
            if (const auto kind = cells.kinds[n]) {
                using diff::LinkedByteClass;
                if (accounted(*kind)) {
                    pen = colors.text_muted.color();
                    if (show_accounted) {
                        painter->fillRect(cell, colors.mask_fill.color());
                        pen = colors.text_secondary.color();
                    }
                } else if (*kind == LinkedByteClass::NotProved || *kind == LinkedByteClass::Unexplained)
                    pen = colors.warning.color();
                else {
                    const auto size = right ? piece.target_size : piece.base_size;
                    pen = line.offset + n >= size ? (right ? colors.diff_insert : colors.diff_delete).color() : colors.diff_replace.color();
                }
            }
            painter->setPen(pen);
            painter->drawText(cell, Qt::AlignLeft | Qt::AlignVCenter, word);
        }
        painter->restore();
    }

  private:
    LinkedImageModel& model_;
};
} // namespace
LinkedImageView::LinkedImageView(QWidget* parent) : QWidget(parent)
{
    setObjectName("linkedImagePage");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    auto* bar = new QHBoxLayout;
    bar->setContentsMargins(ui::header_margins);
    bar->setSpacing(ui::spacing_row);
    layout->addLayout(bar);
    section_ = new QComboBox(this);
    section_->setObjectName("linkedImageSection");
    section_->setToolTip("Which part of the file to read.");
    section_->setMinimumContentsLength(14);
    bar->addWidget(section_);
    add_step_buttons(*bar, this, [this](bool forward) { step(forward); }, "linkedImagePrevious", "linkedImageNext");
    position_ = new QLabel(this);
    position_->setObjectName("linkedImagePosition");
    position_->setTextFormat(Qt::PlainText);
    bar->addWidget(position_);
    bar->addStretch();
    accounted_ = new QCheckBox("Show accounted-for differences", this);
    accounted_->setObjectName("linkedImageShowAccounted");
    accounted_->setToolTip("Moved addresses, fill and what follows from the layout read as equal until this is on. Next difference then stops at them too.");
    bar->addWidget(accounted_);
    unexplained_ = new QCheckBox("Unexplained only", this);
    unexplained_->setObjectName("linkedImageUnexplainedOnly");
    unexplained_->setToolTip("Next difference stops only at bytes no rule could classify.");
    bar->addWidget(unexplained_);
    status_ = new QLabel(this);
    status_->setObjectName("linkedImageStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    status_->setContentsMargins(ui::cell_margins);
    status_->hide();
    layout->addWidget(status_);
    stack_ = new QStackedWidget(this);
    layout->addWidget(stack_, 1);
    rows_ = new QTableView(this);
    rows_->setObjectName("linkedImageRows");
    model_ = new LinkedImageModel(rows_);
    rows_->setModel(model_);
    auto* delegate = new LinkedImageDelegate(*model_, rows_);
    rows_->setItemDelegate(delegate);
    configure_diff_rows(*rows_);
    rows_->horizontalHeader()->show();
    set_empty_text(*rows_, "Nothing compared yet. Choose the linked exe and its map with Inputs\u2026, then press Refresh.");
    stack_->addWidget(rows_);
    connect(section_, &QComboBox::currentIndexChanged, this, &LinkedImageView::choose);
    connect(accounted_, &QCheckBox::toggled, this, [this, delegate](bool on) {
        delegate->show_accounted = on;
        rows_->viewport()->update();
        position();
    });
    connect(unexplained_, &QCheckBox::toggled, this, &LinkedImageView::position);
    connect(rows_, &QTableView::activated, this, [this](const QModelIndex& index) {
        if (!index.isValid() || !model_->page() || !pages_ || !on_open_row)
            return;
        const auto& piece = model_->page()->pieces[model_->line(index.row()).piece];
        if (piece.row)
            on_open_row(pages_->report->rows[*piece.row].id);
    });
    rows_->setContextMenuPolicy(Qt::ActionsContextMenu);
    auto* show = new QAction("Show in mapper", rows_);
    show->setObjectName("linkedImageShowOriginal");
    show->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_M));
    show->setShortcutContext(Qt::WidgetShortcut);
    connect(show, &QAction::triggered, this, [this] {
        const auto index = rows_->currentIndex();
        if (!index.isValid() || !model_->page() || !on_navigate || !current_)
            return;
        const auto& line = model_->line(index.row());
        const auto& piece = model_->page()->pieces[line.piece];
        if (piece.target_size && model_->page()->name != "Headers" && model_->page()->name != "Overlay")
            on_navigate(piece.target_address + line.offset);
    });
    rows_->addAction(show);
    connect(rows_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] { position(); });
    position();
}
void LinkedImageView::add_raw_page(QWidget* page)
{
    raw_page_ = page;
    stack_->addWidget(page);
}
void LinkedImageView::install(std::shared_ptr<const LinkedImagePages> pages)
{
    if (pages_ == pages)
        return;
    // A first list has no choice to keep, only the raw page that was on its own.
    const auto chosen = pages_ ? section_->currentText() : QString{};
    pages_ = std::move(pages);
    {
        QSignalBlocker block(section_);
        section_->clear();
        if (pages_)
            for (const auto& page : pages_->pages)
                section_->addItem(page.name);
        if (raw_page_)
            section_->addItem("Raw ranges");
        auto at = section_->findText(chosen);
        // Opens on the first part that needs attention.
        if (at < 0 && pages_)
            for (std::size_t n = 0; n != pages_->pages.size() && at < 0; ++n)
                if (pages_->pages[n].causes)
                    at = static_cast<int>(n);
        section_->setCurrentIndex(std::max(at, 0));
    }
    shown_ = -1;
    choose(section_->currentIndex());
}
void LinkedImageView::set_current(bool current)
{
    current_ = current;
    status();position();
}
void LinkedImageView::status()
{
    QStringList words;
    if (!current_ && pages_)
        words.push_back("Scores out of date. The linked exe or the mapping changed.");
    if (model_->page() && !model_->page()->note.isEmpty())
        words.push_back(model_->page()->note);
    status_->setText(words.join(' '));
    status_->setVisible(!words.isEmpty());
}
void LinkedImageView::choose(int index)
{
    const bool raw = raw_page_ && index == section_->count() - 1;
    stack_->setCurrentWidget(raw ? raw_page_ : rows_);
    if (raw) {
        model_->set_page(nullptr, nullptr);
    } else if (pages_ && index >= 0 && index < static_cast<int>(pages_->pages.size())) {
        if (index != shown_) {
            model_->set_page(&pages_->pages[index], pages_.get());
            rows_->scrollToTop();
        }
    } else
        model_->set_page(nullptr, nullptr);
    shown_ = raw ? -1 : index;
    status();
    position();
}
bool LinkedImageView::wanted(diff::LinkedByteClass kind) const
{
    if (unexplained_->isChecked())
        return kind == diff::LinkedByteClass::Unexplained;
    return accounted_->isChecked() || !accounted(kind);
}
void LinkedImageView::select(int page, std::size_t piece, std::uint32_t offset)
{
    if (section_->currentIndex() != page)
        section_->setCurrentIndex(page);
    const auto row = model_->index(model_->row_of(piece, offset), 0);
    rows_->setCurrentIndex(row);
    rows_->scrollTo(row, QAbstractItemView::PositionAtCenter);
    position();
}
void LinkedImageView::step(bool forward)
{
    if (!pages_ || pages_->pages.empty())
        return;
    int page = std::clamp(section_->currentIndex(), 0, static_cast<int>(pages_->pages.size()) - 1);
    std::pair<std::uint32_t, std::uint32_t> from{0, 0};
    bool anywhere = true;
    if (shown_ >= 0 && rows_->currentIndex().isValid()) {
        const auto& line = model_->line(rows_->currentIndex().row());
        // The whole row counts as here, so the next stop is past it.
        from = {line.piece, line.heading ? 0 : line.offset + (forward ? row_bytes - 1 : 0)};
        anywhere = false;
    }
    const auto count = static_cast<int>(pages_->pages.size());
    for (int walked = 0; walked != count; ++walked) {
        const auto& list = pages_->pages[page].differences;
        const auto key = [](const LinkedImageDifference& d) { return std::pair(d.piece, d.offset); };
        const LinkedImageDifference* found = nullptr;
        if (forward) {
            for (auto at = anywhere ? list.begin() : std::ranges::upper_bound(list, from, {}, key); at != list.end(); ++at)
                if (wanted(at->kind)) {
                    found = &*at;
                    break;
                }
        } else {
            auto at = anywhere ? list.end() : std::ranges::lower_bound(list, from, {}, key);
            while (at != list.begin()) {
                --at;
                if (wanted(at->kind)) {
                    found = &*at;
                    break;
                }
            }
        }
        if (found) {
            select(page, found->piece, found->offset);
            return;
        }
        anywhere = true;
        page = (page + (forward ? 1 : count - 1)) % count;
    }
}
void LinkedImageView::position()
{
    if(auto* show=findChild<QAction*>("linkedImageShowOriginal")){
        const auto index=rows_->currentIndex();const auto* page=model_->page();
        const bool valid=current_&&index.isValid()&&page&&page->name!="Headers"&&page->name!="Overlay"&&page->pieces[model_->line(index.row()).piece].target_size&&bool(on_navigate);
        show->setEnabled(valid);show->setToolTip(valid?QString("Show this row in the mapper."):QString("Choose a current row with bytes at an address in the original. Headers and overlay have no original address."));
    }
    std::size_t total = 0, before = 0;
    bool have_place = false;
    if (pages_) {
        std::pair<std::uint32_t, std::uint32_t> here{0, 0};
        if (shown_ >= 0 && rows_->currentIndex().isValid()) {
            const auto& line = model_->line(rows_->currentIndex().row());
            here = {line.piece, line.offset + (line.heading ? 0 : row_bytes - 1)};
            have_place = true;
        }
        for (int page = 0; page != static_cast<int>(pages_->pages.size()); ++page)
            for (const auto& d : pages_->pages[page].differences) {
                if (!wanted(d.kind))
                    continue;
                ++total;
                if (have_place && (page < shown_ || (page == shown_ && std::pair(d.piece, d.offset) <= here)))
                    ++before;
            }
    }
    if (!pages_)
        position_->setText({});
    else if (!total)
        position_->setText("no differences");
    else if (before)
        position_->setText(QString("difference %1 of %2").arg(before).arg(total));
    else
        position_->setText(QString("%1 differences").arg(total));
}
bool LinkedImageView::show_place(std::optional<std::uint32_t> target, std::optional<std::uint32_t> base)
{
    if (!pages_)
        return false;
    for (int page = 0; page != static_cast<int>(pages_->pages.size()); ++page) {
        const auto& pieces = pages_->pages[page].pieces;
        if (pages_->pages[page].name == "Headers" || pages_->pages[page].name == "Overlay")
            continue;
        for (std::size_t n = 0; n != pieces.size(); ++n) {
            const auto& piece = pieces[n];
            if (target && *target >= piece.target_address && *target - piece.target_address < std::max(piece.target_size, 1u)) {
                select(page, n, *target - piece.target_address);
                return true;
            }
            if (!target && base && *base >= piece.base_address && *base - piece.base_address < std::max(piece.base_size, 1u)) {
                select(page, n, *base - piece.base_address);
                return true;
            }
        }
    }
    return false;
}
bool LinkedImageView::show_page(const QString& name)
{
    const auto at = section_->findText(name);
    if (at < 0)
        return false;
    section_->setCurrentIndex(at);
    return true;
}
bool LinkedImageView::show_file_offset(std::uint64_t offset)
{
    if (!pages_)
        return false;
    for (int page = 0; page != static_cast<int>(pages_->pages.size()); ++page) {
        const auto& pieces = pages_->pages[page].pieces;
        for (std::size_t n = 0; n != pieces.size(); ++n)
            if (pieces[n].target_file && offset >= *pieces[n].target_file && offset - *pieces[n].target_file < pieces[n].target_size) {
                select(page, n, static_cast<std::uint32_t>(offset - *pieces[n].target_file));
                return true;
            }
    }
    return false;
}
void LinkedImageView::show_unexplained()
{
    unexplained_->setChecked(true);
    if (!pages_)
        return;
    for (int page = 0; page != static_cast<int>(pages_->pages.size()); ++page)
        for (const auto& d : pages_->pages[page].differences)
            if (d.kind == diff::LinkedByteClass::Unexplained) {
                select(page, d.piece, d.offset);
                return;
            }
}
bool LinkedImageView::difference_if_focused(bool forward)
{
    if (!isVisible())
        return false;
    step(forward);
    return true;
}
bool LinkedImageView::copy_if_focused()
{
    if (!rows_->hasFocus() || !rows_->currentIndex().isValid())
        return false;
    const auto row = rows_->currentIndex().row();
    QApplication::clipboard()->setText(model_->index(row, 0).data().toString() + '\t' + model_->index(row, 1).data().toString());
    return true;
}
} // namespace diffzilla::gui
