#pragma once
#include "diff_locate.hpp"
#include "session.hpp"
#include <QDialog>

class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QProgressBar;

namespace diffzilla::gui
{
class LatestTaskRunner;

class PairPickerDialog final : public QDialog
{
  public:
    enum Outcome { Pair, ApplyName, NameAddress, DefineHere };
    struct Candidate
    {
        StableId symbol;
        QString name, module;
        std::optional<Rva> address;
        std::optional<double> similarity;
    };
    struct Search
    {
        std::shared_ptr<const PeImage> image;
        ProjectReadView revision;
        std::shared_ptr<const diff::Object> object;
        std::size_t definition;
        std::function<bool()> focused;
    };

    PairPickerDialog(Session &, QString name, SymbolKind, std::optional<Search>, QWidget *,
                     bool can_define = false, std::function<void(Rva)> show = {});
    ~PairPickerDialog() override;
    void show_candidates(std::vector<Candidate>, std::optional<Candidate> selected = {});
    void update_search(std::optional<Search>);
    std::function<QString(Outcome, const Candidate &)> validate;
    using RenameReceipt = std::function<void(QString, bool unchecked)>;
    std::function<void(const Candidate &, RenameReceipt)> review_rename;
    bool unchecked_rename() const { return unchecked_rename_; }
    std::optional<Candidate> candidate() const;
    Outcome outcome() const { return outcome_; }

  protected:
    void changeEvent(QEvent *) override;

  private:
    void load_names(const QString &);
    void fill(std::optional<Candidate> selected = {});
    void update_controls();
    bool may_search() const;
    void begin_search(bool more = false);
    void choose(Outcome);
    void choose_address();
    Session &session_;
    QString rebuilt_name_;
    SymbolKind kind_;
    std::optional<Search> search_;
    std::vector<Candidate> similar_, named_, displayed_;
    std::vector<Candidate> direct_;
    qsizetype similar_shown_ = 16;
    QLineEdit *address_;
    QLabel *address_problem_;
    QListWidget *list_;
    QLabel *status_, *count_;
    QProgressBar *progress_;
    QPushButton *find_ = nullptr, *cancel_, *pair_, *apply_, *name_, *define_, *show_, *more_;
    std::unique_ptr<LatestTaskRunner> runner_;
    struct RankedSearch;
    std::shared_ptr<const RankedSearch> ranked_;
    std::size_t scored_ = 0;
    std::uint64_t query_ = 0, search_id_ = 0, search_mapping_ = 0;
    bool app_active_ = true, running_ = false, can_define_ = false;
    bool checking_rename_ = false, unchecked_rename_ = false;
    std::optional<Candidate> rename_confirmation_;
    Outcome outcome_ = Pair;
};
}
