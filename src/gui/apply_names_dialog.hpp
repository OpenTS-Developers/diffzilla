#pragma once
#include "diff_name_proposals.hpp"
#include <QDialog>
class QTableWidget;
class QPushButton;
namespace diffzilla::gui {
class ApplyNamesDialog final : public QDialog {
public:
    ApplyNamesDialog(const diff::NameProposalPlan&, std::uint32_t image_base,
                     std::span<const std::size_t> rows, QWidget* parent = nullptr);
    std::vector<std::size_t> ticked() const;
private:
    void update_count();
    QTableWidget* rows_ = nullptr;
    QPushButton* apply_ = nullptr;
};
}
