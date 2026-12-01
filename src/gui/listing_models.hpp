#pragma once

#include "session.hpp"

#include <QAbstractTableModel>
#include <QHash>
#include <QStyledItemDelegate>

#include <map>
#include <span>

class QTableView;
class QFontMetrics;
class QPoint;
class QRect;

namespace diffzilla::gui {

inline constexpr int listing_field_role = Qt::UserRole + 1;
inline constexpr int listing_heading_role = Qt::UserRole + 2;
inline constexpr int listing_group_begin_role = Qt::UserRole + 3;
inline constexpr int listing_group_end_role = Qt::UserRole + 4;
inline constexpr int listing_group_continuation_role = Qt::UserRole + 5;
inline constexpr int listing_group_tail_role = Qt::UserRole + 6;
inline constexpr int listing_offset_role = Qt::UserRole + 7;
inline constexpr int listing_heading_name_role = Qt::UserRole + 8;
inline constexpr int listing_heading_context_role = Qt::UserRole + 9;
inline constexpr int listing_group_function_role = Qt::UserRole + 10;

// A symbol's worst score in the last native report, keyed by symbol ID.
struct MatchScore {
    std::optional<double> strict;
    QString state;
    // Why a scope marked exact failed the exact check and counts in `state`; empty otherwise.
    QString unproven;
};
using MatchScores = QHash<QString, MatchScore>;
// A symbol the mapping gives a unit that its rebuilt object does not define.
struct OriginalOnlySymbol {
    QString name, id;
};
// One unit's scores by rebuilt linkage name, which is what the diff sidebar lists.
// A rebuilt numbered definition no mapped row of its unit took: what refers to it says where it went.
struct LinkedElsewhere {
    std::uint32_t rva = 0;
    QString symbol;
};
// What a report row paired: the mapped symbol, the rule that paired it, and which symbol of your object it was.
struct ReportPair {
    QString symbol_id, rule;
    std::optional<std::size_t> symbol_index;
};
struct UnitSymbolScores {
    MatchScores by_name;
    QHash<QString, LinkedElsewhere> elsewhere;
    std::vector<OriginalOnlySymbol> original_only;
    // Compiler-numbered definitions that links paired: the rebuilt name and the mapped symbol it stands beside.
    QHash<QString, QString> linked;
    // Symbols of your object paired with a mapped symbol of another name, through an alias the mapping keeps for instance,
    // by the name in your object. That name alone finds no mapped symbol. A name the mapping has too is left out.
    QHash<QString, ReportPair> renamed;
    // Symbols of your object paired with the mapped symbol of the same name, other than by links.
    QHash<QString, ReportPair> named;
    // The mapped numbered names and how this object spells them, for reading the original's references.
    std::map<std::string, std::string, std::less<>> rebuilt_names;
};
// Where the mapping places a name, so another object's copy of a shared string can say so.
struct MappedOwner {
    QString unit_id, unit_name;
    MatchScore score;
};
// A report's scores unit by unit. The same name can have a row in every object that
// defines it, so a score only means something for the unit it was compared in.
struct ReportSymbolScores {
    QHash<QString, UnitSymbolScores> units;
    QHash<QString, MappedOwner> owners;
};
inline bool match_state_uncertain(const QString& state)
{
    return state.contains(QLatin1String("incomplete")) || state.contains(QLatin1String("unconfirmed"));
}
inline constexpr int catalog_match_column = 4;

class CatalogModel final : public QAbstractTableModel {
public:
    explicit CatalogModel(QObject* parent = nullptr) : QAbstractTableModel(parent) {}
    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
    void set_entries(std::vector<CatalogEntry> entries, std::uint32_t base);
    // The next page of the same list.
    void append_entries(std::vector<CatalogEntry> entries);
    void set_raw_names(bool enabled);
    // Stale scores were computed before the latest mapping change, or by another build of the tool.
    void set_scores(std::shared_ptr<const MatchScores> scores, bool stale, bool other_build = false);
    const CatalogEntry* entry(int row) const;
private:
    std::vector<CatalogEntry> entries_;
    std::uint32_t base_ = 0;
    bool raw_names_ = false, stale_ = false, other_build_ = false;
    std::shared_ptr<const MatchScores> scores_;
};

enum class ListingTrim { Front, Back };

struct ListingMergeResult {
    bool accepted = false;
    QString problem;
    int inserted = 0;
    int removed_front = 0;
    int removed_back = 0;
};

class ListingModel final : public QAbstractTableModel {
public:
    explicit ListingModel(QObject* parent = nullptr) : QAbstractTableModel(parent) {}
    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
    static constexpr int max_rows = 2048;
    static constexpr int max_chunk_rows = 256;
    void set_page(ViewPage page, std::uint32_t base, const QString& module_id);
    // Protected addresses retain their containing rows; a rejected merge leaves the model unchanged.
    ListingMergeResult append_page(ViewPage page, std::span<const Rva> preserve = {}, ListingTrim trim = ListingTrim::Front);
    ListingMergeResult prepend_page(ViewPage page, std::span<const Rva> preserve = {}, ListingTrim trim = ListingTrim::Back);
    int row_for_address(Rva address) const noexcept;
    std::optional<Rva> first_address() const noexcept;
    std::optional<std::uint64_t> end_address() const noexcept;
    std::optional<Rva> previous_address() const noexcept { return page_.previous; }
    std::optional<Rva> next_address() const noexcept { return page_.next; }
    void set_raw_names(bool enabled);
    const ViewRow* row(int index) const;
    Rva requested() const noexcept { return page_.requested; }
    std::uint32_t image_base() const noexcept { return base_; }
private:
    ListingMergeResult merge_page(ViewPage page, bool before, std::span<const Rva> preserve, ListingTrim trim);
    ViewPage page_;
    std::uint32_t base_ = 0;
    StableId module_id_;
    bool raw_names_ = false;
};

class ListingRowDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;
};

class BytesDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
    std::optional<unsigned> byte_offset_at(const QTableView* view, const QModelIndex& index, const QPoint& point) const;
};

// Ownership is independent of decode confidence; omitted owner records do not mean unassigned.
bool listing_row_is_unassigned(const ViewRow& row) noexcept;

int listing_heading_height(const QModelIndex& index, const QFontMetrics& metrics);
QRect listing_body_rect(const QModelIndex& index, const QRect& row_rect, const QFontMetrics& metrics);
int listing_row_height(const ListingModel& model, int row, const QFontMetrics& metrics);
void update_listing_row_geometry(QTableView* view);
std::optional<unsigned> listing_byte_offset_at(QTableView* view, const QModelIndex& index, const QPoint& viewport_point);
void configure_listing_view(QTableView* view);
QString listing_legend();

} // namespace diffzilla::gui
