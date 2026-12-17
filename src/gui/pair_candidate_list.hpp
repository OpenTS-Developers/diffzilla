#pragma once
#include <QElapsedTimer>
#include <QJsonObject>
#include <QWidget>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

class QCheckBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QListWidgetItem;
class QPushButton;
class QTimer;

namespace diffzilla::diff
{
class Object;
}
namespace diffzilla::gui
{
struct ImageDiffFrame;
class LatestTaskRunner;

// The symbols of one object that a symbol of the other side could pair with, scored in the background and listed
// best first. Nothing is paired until the user chooses a row: a click on it when the user opened the list (one_click),
// otherwise a second click or a double-click on it, or Enter or Pair. Pair and rename original renames the original
// symbol in the mapping to the chosen definition's linkage name instead of saving a pair.
//
// Until the user clicks a row, moves with the keys or types a filter, the selection follows the top row as the scores
// come in, so Enter and Pair take the row shown as the best. After that the selection stays on the user's row and
// the order no longer changes as scores come in, until the filter or Show paired symbols changes. While the mouse is
// over the list the order does not change either, so a row does not move under the pointer.
class PairCandidateList final : public QWidget
{
  public:
    enum class Side { Original, Rebuilt };
    struct Subject
    {
        std::shared_ptr<const ImageDiffFrame> frame;
        // A row of frame. Side says which side of it is to be paired: the original symbol or your definition.
        QJsonObject row;
        Side side = Side::Rebuilt;
        QString path, member;
        std::shared_ptr<const diff::Object> object;
        std::filesystem::path object_path;
    };
    struct Candidate
    {
        QJsonObject row;
        QString name, paired_with;
        std::optional<double> score;
        bool scored = false;
        qsizetype order = 0;
    };
    explicit PairCandidateList(QWidget *parent);
    ~PairCandidateList() override;
    // one_click: the user opened the list with a click of their own, so a click on a row is the second click and pairs.
    void show_subject(Subject, const QString &heading, bool one_click = false);
    // The user opened the list that shows already, as when Pair with… is chosen for a symbol that lost its pair.
    void set_one_click();
    bool shows(const ImageDiffFrame *, const QJsonObject &row, Side) const;
    const Subject &subject() const { return subject_; }
    void clear();
    void set_problem(const QString &);
    // The pair is recorded and its comparison is on the way: the list stays as it was, turned off.
    void set_waiting(const QString &message);
    // A mapping edit of the list's choice is on its way: the controls are off until it is in the mapping or refused.
    void set_busy(bool busy, const QString &message = {});
    bool scoring() const { return scoring_; }
    // The candidates in the order shown, filter and toggle applied.
    std::vector<Candidate> shown() const;
    // True once the user chose a row, moved with the keys or typed a filter.
    bool touched() const { return touched_; }
    // How often the rows were sorted and listed again, for tests.
    std::size_t sorts() const { return sorts_; }
    std::function<void(const QJsonObject &rebuilt, const QJsonObject &original)> pair;
    // Pair and rename original: the original symbol takes the linkage name of your definition in the mapping, so
    // the names match and no pair is saved.
    std::function<void(const QJsonObject &rebuilt, const QJsonObject &original)> pair_and_rename;
    std::function<void()> cancel;
    // The chosen row changed, or the list was filled again for another subject.
    std::function<void()> choice_changed;
    // The refusal or warning on screen, or nothing.
    const QString &problem() const { return problem_; }
    std::function<void(const QJsonObject &rebuilt)> search_original;

  protected:
    bool eventFilter(QObject *, QEvent *) override;

  private:
    void fill();
    void sort_displayed();
    void list_displayed(qsizetype current);
    void show_scores();
    void finish_scores();
    QString label(const Candidate &) const;
    qsizetype current_candidate() const;
    void choose();
    void choose(const QListWidgetItem *);
    void choose_rename();
    // Whether the row can rename the original symbol, and the tooltip: what the rename does, or why it cannot be made.
    std::pair<bool, QString> rename_state(const Candidate &) const;
    void start_scoring();
    void update_controls();
    Subject subject_;
    std::vector<Candidate> candidates_;
    std::vector<qsizetype> displayed_;
    QLabel *heading_, *status_;
    QLineEdit *filter_;
    QCheckBox *paired_;
    QListWidget *list_;
    QPushButton *pair_, *rename_, *cancel_, *search_;
    // The candidate whose rename was last checked, and the answer, so the mapping is searched once per row.
    qsizetype rename_checked_ = -1, shown_choice_ = -1;
    QString problem_;
    std::pair<bool, QString> rename_checked_state_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::uint64_t request_ = 0;
    std::size_t scored_count_ = 0, scoring_total_ = 0, sorts_ = 0;
    // The candidate a first click chose; a second click on it pairs.
    qsizetype armed_ = -1;
    bool scoring_ = false;
    bool one_click_ = false;
    bool touched_ = false;
    bool busy_ = false;
    bool hovered_ = false;
    // Scores came in while the order could not change; the rows are sorted when the pointer leaves.
    bool sort_pending_ = false;
    QElapsedTimer shown_at_;
    // Collects score results, so the rows are sorted and listed once per interval and not once per result.
    QTimer *batch_;
};
}
