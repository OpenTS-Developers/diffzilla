#pragma once
#include "session.hpp"
#include <QDialog>
class QComboBox;
class QLineEdit;
class QTableWidget;
class QPlainTextEdit;
class QLabel;
class QPushButton;
namespace diffzilla::gui {
std::vector<std::string> fold_cells(const FoldRecord&);
diffzilla::Operation fold_form_operation(std::string family, std::vector<std::string> cells, EditMode);
class FoldEditor final : public QDialog {
public:
    explicit FoldEditor(Session&, QWidget* parent = nullptr, const StableId& reference = {});
private:
    void query(std::size_t offset = 0);
    void refresh();
    void edit(bool add);
    void remove();
    void verify();
    Session& session_;
    QComboBox* family_;
    QLineEdit *search_, *group_, *unit_, *reference_;
    QTableWidget* table_;
    QPlainTextEdit* details_;
    QLabel* status_;
    QPushButton *previous_, *next_, *add_, *edit_, *remove_, *verify_, *adopt_;
    std::vector<FoldRecord> records_;
    std::optional<FoldVerification> review_;
};
}
