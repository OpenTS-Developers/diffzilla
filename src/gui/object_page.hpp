#pragma once
#include "diff_chrome.hpp"
#include <QJsonObject>
class QTreeView;
class QStandardItemModel;
class QPushButton;
namespace diffzilla::gui
{
struct ImageDiffFrame;
class ObjectPage final : public QWidget
{
  public:
    ObjectPage(QMainWindow &);
    ~ObjectPage() override;
    void show_object(std::shared_ptr<const ImageDiffFrame>, QString path, QString member = {});
    // The library was rebuilt, and the member on the page has this identity now.
    void follow_member(QString member) { shown_member_ = std::move(member); }
    void clear();
    QJsonObject selected_facts() const;
    void update_actions()
    {
        if (update_actions_)
            update_actions_();
    }
    std::function<std::pair<bool, QString>(const QJsonObject &)> module_availability;
    CompareActionList &action_list()
    {
        return *chrome_;
    }
    std::function<void(QJsonObject)> open, apply_name;
    std::function<void(QString, QJsonObject)> review;
    // Opens the pair list for a row with no pair; false when it cannot, and the row opens as usual.
    std::function<bool(QJsonObject)> choose_pair;
    std::function<void()> refresh;
    std::function<void()> apply_names, create_module;
    void set_module_action(const QString&, bool, const QString&, bool show_reason = true);
    void set_score_problem(const QString&);
    void set_edit_problem(const QString&);
    void set_names_notice(const QString&);

  private:
    std::unique_ptr<CompareActionList> chrome_;
    QTreeView *rows_;
    QStandardItemModel *model_;
    QLabel *quiet_, *order_, *empty_, *notes_, *module_reason_;
    ScoreLabel *score_;
    QPushButton *apply_all_, *create_;
    StatusChip *caution_, *info_;
    ElidedLabel *status_;
    StatusLine *names_notice_;
    QString built_;
    QString shown_path_, shown_member_;
    QString score_text_, score_problem_, edit_problem_;
    std::optional<double> score_percent_;
    void update_score();
    void update_current_row();
    std::function<void()> update_actions_;
};
} // namespace diffzilla::gui
