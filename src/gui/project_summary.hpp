#pragma once
#include "latest_task_runner.hpp"
#include "object_tree_model.hpp"
#include <QScrollArea>
#include <QHash>
#include <array>
#include <functional>
#include <memory>
#include <optional>

class QLabel;
class QListWidget;
class QPushButton;
class QProgressBar;

namespace diffzilla::gui
{
class FunctionsBar;
class ObjectTreemap;
struct ImageDiffFrame;
struct ProjectScoreRow;
struct SessionInfo;
struct SummaryFigures;

class ProjectSummary final : public QScrollArea
{
  public:
    explicit ProjectSummary(QWidget *parent);
    void refresh(const ObjectTreeFilter &, std::shared_ptr<const ImageDiffFrame>, const SessionInfo &,
                 bool running, int completed, int total, const QString& folder_problem);
    std::function<void()> open_settings, import_names, compare_everything;
    std::function<void(const QJsonObject &)> open_symbol;
    std::function<void(QString, QString)> open_object;

  private:
    void present_figures(const SummaryFigures &, const ImageDiffFrame &, qsizetype object_count, const QString& score_problem,
                         qsizetype changed);
    void refresh_filter_count(const ObjectTreeFilter &);
    QLabel *empty_, *old_scores_, *other_groups_, *legend_, *filter_count_, *updating_;
    bool totals_out_of_date_ = false;
    // The last counted Not in any object figures (functions, data) and the project scope and mapping they count.
    struct MissingCount {
        QString key;
        qsizetype functions = 0, data = 0;
    };
    std::optional<MissingCount> last_missing_;
    QPushButton *settings_, *import_, *compare_;
    QProgressBar *progress_;
    QWidget *results_;
    std::array<QLabel *, 6> values_;
    std::array<QListWidget *, 2> lists_;
    FunctionsBar *bar_;
    ObjectTreemap *treemap_;
    std::weak_ptr<const ImageDiffFrame> figures_frame_;
    std::weak_ptr<const ImageDiffFrame> rendered_frame_;
    QHash<QString, QString> module_names_;
    std::uint64_t figures_revision_ = 0, figures_request_ = 0;
    std::uint64_t figures_displayed_ = 0;
    std::function<void()> next_figures_;
    std::unique_ptr<LatestTaskRunner> figures_runner_;
    std::weak_ptr<const std::vector<ObjectTreeModel::FilterEntry>> filter_entries_;
    QString filter_query_;
    bool filter_hide_exact_ = false;
    std::uint64_t filter_request_ = 0;
    std::unique_ptr<LatestTaskRunner> filter_runner_;
};
}
