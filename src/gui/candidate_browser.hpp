#pragma once

#include "reference_browser.hpp"

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;
class QTimer;

namespace diffzilla::gui {

/// <summary>
/// Possible pointers and struck-out relocations, narrowed by module and text.
/// The just-restored selection stays reachable for striking it out again.
/// </summary>
class CandidateBrowser final : public QWidget {
    Q_OBJECT
public:
    explicit CandidateBrowser(Session& session, QWidget* parent = nullptr);
    void set_raw_names(bool raw);
    // Narrows the list to one module and asks for it, after a scan of that module.
    void show_module(const StableId& module_id);
    ReferenceTableModel* model() const noexcept { return model_; }
    QTableView* view() const noexcept { return view_; }
signals:
    void referenceActivated(const StableId& id, Rva source);
    void referenceSelected(const StableId& id);
protected:
    void showEvent(QShowEvent* event) override;
private:
    void issue();
    void receive();
    void request_visible();
    void refresh_buttons();
    void decide(ReferenceState state, bool everything);
    CandidateQuery query() const;
    Session& session_;
    ReferenceTableModel* model_ = nullptr;
    QTableView* view_ = nullptr;
    QLabel* summary_ = nullptr;
    QComboBox* module_ = nullptr;
    QLineEdit* search_ = nullptr;
    QTimer* search_timer_ = nullptr;
    QPushButton *accept_ = nullptr, *reject_ = nullptr, *accept_all_ = nullptr;
    QString project_root_;
    StableId selected_;
    std::uint64_t generation_ = 0, request_ = 0;
    std::set<std::size_t> requested_, failed_;
    bool raw_ = false, installing_ = false, pending_issue_ = false;
};

} // namespace diffzilla::gui
