#pragma once

#include "listing_models.hpp"

#include <QWidget>
#include <unordered_map>

class QLabel;
class QLineEdit;
class QPushButton;
class QTextBrowser;
class QVBoxLayout;
class QFormLayout;

namespace diffzilla::gui {

class ComboBox;

class SymbolInspector final : public QWidget {
    Q_OBJECT
public:
    explicit SymbolInspector(Session& session, QWidget* parent = nullptr);
    void set_cursor(std::optional<Rva> cursor, const StableId& selected = {});
    void set_raw_names(bool raw);
    void set_presentation_active(bool active);
    bool can_edit() const;
    // True when the cursor address belongs to an allocation that could name it.
    bool can_create() const;
    void rename();
    void set_size();
    void create();
    void remove();
    void clear();
    std::optional<ReferenceSubject> subject() const;
signals:
    void symbolChanged();
    void addressActivated(Rva address);
private:
    void request();
    void receive();
    void render();
    void apply_edit();
    // The reason a typed size cannot fit, with a link to what is in the way, or empty.
    QString size_problem() const;
    // The claim the typed size ends inside, which stops growth; null when there is none.
    const SymbolView::SizeClaim* size_cuts_claim(std::optional<std::uint64_t> size) const;
    // The claims that growing to the typed size removes, in a sentence; empty when it removes none.
    QString size_claims_note(std::optional<std::uint64_t> size) const;
    bool editable() const;
    SymbolEdit edited() const;
    Session& session_;
    ComboBox* candidates_ = nullptr;
    QTextBrowser* summary_ = nullptr;
    QLineEdit* absolute_edit_ = nullptr;
    QLineEdit *name_edit_ = nullptr, *display_edit_ = nullptr, *size_edit_ = nullptr;
    ComboBox *binding_edit_ = nullptr, *kind_edit_ = nullptr, *owner_edit_ = nullptr, *type_edit_ = nullptr;
    QFormLayout* type_row_ = nullptr;
    QWidget* editor_ = nullptr;
    QLabel* editor_status_ = nullptr;
    QPushButton *apply_ = nullptr, *remove_ = nullptr;
    std::optional<Rva> cursor_;
    StableId selected_;
    std::optional<SymbolView> current_;
    QList<CatalogEntry> type_rows_;
    std::unordered_map<StableId, int> type_positions_;
    bool type_model_ready_ = false;
    std::uint64_t request_ = 0;
    bool raw_ = false, pending_request_ = false;
    bool presentation_active_ = true;
};

} // namespace diffzilla::gui
