#pragma once
#include <QJsonObject>
#include <QWidget>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

class QCheckBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;

namespace diffzilla::diff
{
class Object;
}
namespace diffzilla::gui
{
struct ImageDiffFrame;
class LatestTaskRunner;

// The symbols of one object that a symbol of the other side could pair with, scored in the background and listed
// best first. Nothing is paired until the user chooses a row: a second click on it, Enter or Pair.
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
    void show_subject(Subject, const QString &heading);
    bool shows(const ImageDiffFrame *, const QJsonObject &row, Side) const;
    const Subject &subject() const { return subject_; }
    void clear();
    void set_problem(const QString &);
    bool scoring() const { return scoring_; }
    // The candidates in the order shown, filter and toggle applied.
    std::vector<Candidate> shown() const;
    std::function<void(const QJsonObject &rebuilt, const QJsonObject &original)> pair;
    std::function<void()> cancel;
    std::function<void(const QJsonObject &rebuilt)> search_original;

  protected:
    bool eventFilter(QObject *, QEvent *) override;

  private:
    void fill();
    void choose();
    void start_scoring();
    void update_controls();
    Subject subject_;
    std::vector<Candidate> candidates_;
    std::vector<qsizetype> displayed_;
    QLabel *heading_, *status_;
    QLineEdit *filter_;
    QCheckBox *paired_;
    QListWidget *list_;
    QPushButton *pair_, *cancel_, *search_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::uint64_t request_ = 0;
    std::size_t scored_count_ = 0;
    // The candidate a first click chose; a second click on it pairs.
    qsizetype armed_ = -1;
    bool scoring_ = false;
};
}
