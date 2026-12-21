#pragma once

#include "listing_models.hpp"

#include <QWidget>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;
class QTextBrowser;
class QToolButton;
class QVBoxLayout;

namespace diffzilla::gui {

class ComboBox;

class ContributionInspector final : public QWidget {
    Q_OBJECT
public:
    explicit ContributionInspector(Session& session, QWidget* parent = nullptr);
    void set_cursor(Rva cursor, const StableId& selected = {});
    void set_raw_names(bool raw);
    void set_presentation_active(bool active);
    bool can_edit() const;
    bool can_merge() const;
    bool can_split() const;
    void split();
    void merge();
    void remove();
    void clear();
    const CatalogEntry* current_symbol() const;
    QTableView* symbol_view() const noexcept { return symbols_; }
    // Apply, Split, Merge and Delete, to pin below the scrolling panel.
    QWidget* actions() const noexcept { return actions_; }
    const StableId& selected_contribution() const noexcept { return selected_; }
    std::optional<ReferenceSubject> subject() const;
signals:
    void allocationChanged();
    void selectionChanged();
    void symbolActivated(const StableId& id, Rva address);
    void queryRequested(ReferenceSubject subject, ReferenceMatch match);
    void addressActivated(Rva address);
private:
    void request(std::size_t owner_offset = 0, std::size_t symbol_offset = 0);
    void receive();
    void render();
    void build_editor(QVBoxLayout* layout);
    void render_editor();
    void apply_edit();
    bool editable() const;
    Session& session_;
    QTextBrowser* summary_ = nullptr;
    QTextBrowser* technical_ = nullptr;
    QToolButton *technical_toggle_ = nullptr, *allocation_toggle_ = nullptr;
    QWidget *allocation_ = nullptr, *actions_ = nullptr;
    ComboBox* candidates_ = nullptr;
    QLabel *owner_page_ = nullptr, *symbol_page_ = nullptr;
    QPushButton *owner_previous_ = nullptr, *owner_next_ = nullptr, *symbol_previous_ = nullptr, *symbol_next_ = nullptr;
    QPushButton *incoming_ = nullptr, *outgoing_ = nullptr;
    QTableView* symbols_ = nullptr;
    QLabel* symbols_heading_ = nullptr;
    CatalogModel* model_ = nullptr;
    ComboBox *module_edit_ = nullptr, *section_edit_ = nullptr, *kind_edit_ = nullptr, *alignment_edit_ = nullptr;
    QCheckBox *comdat_edit_ = nullptr, *common_edit_ = nullptr, *deliberate_ = nullptr;
    QLineEdit *start_edit_ = nullptr, *end_edit_ = nullptr;
    QPushButton *apply_ = nullptr, *split_ = nullptr, *merge_ = nullptr, *remove_ = nullptr;
    QLabel* editor_status_ = nullptr;
    std::optional<Rva> cursor_;
    StableId selected_;
    std::optional<ContributionView> current_;
    std::uint64_t request_ = 0, rendered_request_ = 0;
    std::size_t deferred_owner_offset_ = 0, deferred_symbol_offset_ = 0;
    bool raw_ = false, pending_request_ = false;
    bool presentation_active_ = true, presentation_dirty_ = false;
};

} // namespace diffzilla::gui
