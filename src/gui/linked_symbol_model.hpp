#pragma once
#include "diffzilla/task.hpp"
#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <QStringList>
#include <memory>
#include <iterator>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <utility>
class QJsonDocument;
namespace diffzilla
{
class ProjectReadView;
namespace diff
{
class LinkedWorkbenchSource;
struct ProjectReport;
}
} // namespace diffzilla
namespace diffzilla::gui
{
struct LinkedSymbolIdentity {
    std::string project, revision, original, linked;
    bool operator==(const LinkedSymbolIdentity&) const = default;
};
struct LinkedSymbolRow {
    QString id, unit, name, base_name, selector, input, state, kind, disposition, details;
    std::optional<double> strict, code, effective_strict, effective_code;
    std::optional<quint32> original_rva;
    std::optional<quint32> linked_rva;
    std::optional<qint64> rva_delta, declared_size_delta;
    QString start_order;
    bool layout_difference = false, order_difference = false;
    std::optional<quint64> original_bytes, linked_bytes;
    std::optional<quint64> mapping_causes;
    bool logical = false, comparable = false, paired_by_links = false;
    QString function_storage_owner, function_storage_owner_name;
    bool function_part() const noexcept { return !function_storage_owner.isEmpty(); }
    QString part_label() const;
};
struct LinkedInventoryLimits {
    // How many rows a project has is the project's business. Tests lower these to reach the refusals.
    std::size_t rows = std::numeric_limits<std::size_t>::max();
    std::size_t retained_bytes = std::numeric_limits<std::size_t>::max();
    std::size_t work = 32000000;
};
enum class LinkedSymbolProjection { Report, UnitProgress };
class LinkedSymbolSnapshot
{
  public:
    std::size_t row_count() const noexcept;
    const LinkedSymbolRow& row_at(std::size_t) const noexcept;
    class Rows
    {
      public:
        struct Iterator {
            using iterator_category = std::forward_iterator_tag;
            using value_type = LinkedSymbolRow;
            using difference_type = std::ptrdiff_t;
            const LinkedSymbolSnapshot* owner = nullptr;
            std::size_t index = 0;
            const LinkedSymbolRow& operator*() const noexcept { return owner->row_at(index); }
            const LinkedSymbolRow* operator->() const noexcept { return &**this; }
            Iterator& operator++() noexcept
            {
                ++index;
                return *this;
            }
            Iterator operator++(int) noexcept
            {
                const auto before = *this;
                ++*this;
                return before;
            }
            bool operator==(const Iterator&) const = default;
        };
        explicit Rows(const LinkedSymbolSnapshot* owner) : owner_(owner) {}
        std::size_t size() const noexcept { return owner_->row_count(); }
        bool empty() const noexcept { return !size(); }
        const LinkedSymbolRow& operator[](std::size_t index) const noexcept { return owner_->row_at(index); }
        Iterator begin() const noexcept { return {owner_, 0}; }
        Iterator end() const noexcept { return {owner_, size()}; }

      private:
        const LinkedSymbolSnapshot* owner_;
    };
    Rows rows() const noexcept { return Rows(this); }
    const QStringList& units() const noexcept { return units_; }
    std::size_t logical_count() const noexcept { return provisional_ ? 0 : logical_; }
    bool inventory() const noexcept { return inventory_; }
    bool provisional() const noexcept { return provisional_; }
    std::size_t updated_units() const noexcept { return updated_units_; }
    std::optional<std::size_t> find(const QString& unit, const QString& scope) const noexcept;
    std::size_t retained_bytes() const noexcept { return retained_; }

  private:
    LinkedSymbolSnapshot() = default;
    struct Group {
        QString unit;
        std::shared_ptr<const LinkedSymbolSnapshot> source;
        std::vector<std::size_t> indices;
    };
    friend class LinkedSymbolModel;
    std::weak_ptr<const LinkedSymbolSnapshot> predecessor_;
    std::optional<std::size_t> changed_group_;
    LinkedSymbolIdentity identity_;
    std::vector<std::shared_ptr<const Group>> groups_;
    std::vector<std::size_t> prefixes_;
    std::size_t updated_units_ = 0, progress_index_ = 0, progress_count_ = 0;
    bool provisional_ = false;
    void index_rows(const NativeTaskControl*);
    std::vector<LinkedSymbolRow> rows_;
    std::vector<std::size_t> order_;
    QStringList units_;
    std::size_t logical_ = 0, retained_ = 0;
    bool inventory_ = false;
    friend struct LinkedSymbolReport;
    friend std::shared_ptr<const LinkedSymbolSnapshot>
    replace_linked_unit_rows(const std::shared_ptr<const LinkedSymbolSnapshot>&,
                             const std::shared_ptr<const LinkedSymbolSnapshot>&, const NativeTaskControl*);
    friend std::shared_ptr<const LinkedSymbolSnapshot>
    capture_linked_symbol_inventory(const ProjectReadView&, const diff::LinkedWorkbenchSource&, LinkedInventoryLimits,
                                    const NativeTaskControl*);
};
// Worker-only, owned report projection. No output IO, pairing, edits or authority.
// Refuses a different captured project/image tuple and bounds retained display data.
std::shared_ptr<const LinkedSymbolSnapshot>
capture_linked_symbol_rows(std::string_view, const LinkedSymbolIdentity&, const NativeTaskControl* = nullptr,
                           LinkedSymbolProjection = LinkedSymbolProjection::Report);
// The same from a report the caller has already read: `bytes` is the size of its text and `document` what
// QJsonDocument::fromJson gave for it, so a caller that reads other parts of the report reads it once.
std::shared_ptr<const LinkedSymbolSnapshot>
capture_linked_symbol_rows(const QJsonDocument& document, std::size_t bytes, const LinkedSymbolIdentity&,
                           const NativeTaskControl* = nullptr, LinkedSymbolProjection = LinkedSymbolProjection::Report);
// The same from a whole report: from its tree when it has one (diff::ProjectReportOptions::keep_document), as from
// the text that tree writes.
std::shared_ptr<const LinkedSymbolSnapshot> capture_linked_symbol_rows(const diff::ProjectReport& report,
                                                                       const LinkedSymbolIdentity&,
                                                                       const NativeTaskControl* = nullptr);
// Worker-only immutable unit replacement. Leaves in other units stay shared.
// Only a current-run inventory/partial collection can accept provisional rows.
// Callers must also fence the request/generation; origin digests are not draft IDs.
std::shared_ptr<const LinkedSymbolSnapshot> replace_linked_unit_rows(const std::shared_ptr<const LinkedSymbolSnapshot>&,
                                                                     const std::shared_ptr<const LinkedSymbolSnapshot>&,
                                                                     const NativeTaskControl* = nullptr);
// Worker-only candidate inventory using native unit/definition selection rules.
// No rebuilt payload comparison, counterpart inference, scoring, output IO or edit authority.
std::shared_ptr<const LinkedSymbolSnapshot> capture_linked_symbol_inventory(const ProjectReadView&,
                                                                            const diff::LinkedWorkbenchSource&,
                                                                            LinkedInventoryLimits = {},
                                                                            const NativeTaskControl* = nullptr);
class LinkedSymbolModel final : public QAbstractTableModel
{
  public:
    enum Column {
        Name,
        Strict,
        Code,
        State,
        Kind,
        OriginalBytes,
        LinkedBytes,
        Causes,
        Unit,
        Input,
        Disposition,
        EffectiveStrict,
        EffectiveCode,
        OriginalRva,
        LinkedRva,
        RvaDelta,
        DeclaredSizeDelta,
        StartOrder,
        Columns
    };
    // Past the roles the symbol list delegate reads.
    enum Role { Sort = Qt::UserRole + 40, Copy };
    explicit LinkedSymbolModel(QObject* parent = nullptr);
    void install(std::shared_ptr<const LinkedSymbolSnapshot>);
    const std::shared_ptr<const LinkedSymbolSnapshot>& snapshot() const noexcept { return snapshot_; }
    const LinkedSymbolRow* row(int) const noexcept;
    int rowCount(const QModelIndex& = {}) const override;
    int columnCount(const QModelIndex& = {}) const override;
    QVariant headerData(int, Qt::Orientation, int) const override;
    QVariant data(const QModelIndex&, int = Qt::DisplayRole) const override;

  private:
    std::shared_ptr<const LinkedSymbolSnapshot> snapshot_;
    std::optional<std::pair<int, int>> removed_unit_;
};
class LinkedSymbolFilter final : public QSortFilterProxyModel
{
  public:
    explicit LinkedSymbolFilter(QObject* = nullptr);
    void set_filters(QString query, QString unit, QString state, QString kind, bool scopes);

  protected:
    bool filterAcceptsRow(int, const QModelIndex&) const override;

  private:
    QString query_, unit_, state_, kind_;
    bool scopes_ = false;
};
} // namespace diffzilla::gui
