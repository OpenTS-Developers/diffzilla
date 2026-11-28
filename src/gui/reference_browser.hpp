#pragma once

#include "session.hpp"

#include <QAbstractTableModel>
#include <QWidget>

#include <deque>
#include <map>
#include <set>

class QComboBox;
class QLabel;
class QLineEdit;
class QTableView;
class QTimer;
class QPushButton;

namespace diffzilla::gui {

class ReferenceTableModel final : public QAbstractTableModel {
    Q_OBJECT
public:
    explicit ReferenceTableModel(QObject* parent = nullptr) : QAbstractTableModel(parent) {}
    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
    Qt::ItemFlags flags(const QModelIndex& index) const override;
    void clear(std::uint64_t request, std::uint64_t generation, std::uint32_t base);
    bool install(const ReferenceQueryPage& page);
    void set_raw_names(bool raw);
    const ReferenceRow* entry(int row) const;
    std::size_t cached_rows() const noexcept;
    bool has_page(std::size_t offset) const;
private:
    std::uint64_t request_ = 0, generation_ = 0;
    std::uint32_t base_ = 0;
    int total_ = 0;
    bool raw_ = false;
    std::map<std::size_t, std::vector<ReferenceRow>> pages_;
    std::deque<std::size_t> order_;
};

class ReferenceBrowser final : public QWidget {
    Q_OBJECT
public:
    explicit ReferenceBrowser(Session& session, QWidget* parent = nullptr);
    void pin_query(ReferenceSubject subject, ReferenceMatch match = ReferenceMatch::Bound);
    void set_raw_names(bool raw);
    void clear_query();
    const std::optional<ReferenceQueryRequest>& query() const noexcept { return query_; }
    ReferenceTableModel* model() const noexcept { return model_; }
    QTableView* view() const noexcept { return view_; }
    const ReferenceRow* current_reference() const;
signals:
    void referenceActivated(const StableId& id, Rva source);
    void referenceSelected(const StableId& id);
    void addressActivated(Rva address);
    void subjectActivated(ReferenceSubject subject, Rva address);
private:
    void issue();
    void receive();
    void refresh_modes();
    void request_visible();
    void activate_current();
    void invalidate();
    Session& session_;
    ReferenceTableModel* model_ = nullptr;
    QTableView* view_ = nullptr;
    QLabel* summary_ = nullptr;
    QPushButton* return_ = nullptr;
    QComboBox *direction_ = nullptr, *relation_ = nullptr, *state_ = nullptr;
    QLineEdit* search_ = nullptr;
    QTimer* search_timer_ = nullptr;
    std::optional<ReferenceQueryRequest> query_;
    std::optional<Rva> subject_address_;
    StableId selected_;
    QString project_root_, subject_name_, raw_subject_name_;
    std::uint64_t generation_ = 0, request_ = 0;
    std::set<std::size_t> requested_, failed_;
    bool raw_ = false, installing_ = false, pending_issue_ = false, restore_selection_ = false, query_ready_ = false;
};

} // namespace diffzilla::gui
