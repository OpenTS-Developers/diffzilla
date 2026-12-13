#pragma once
class QCollator;
#include <QAbstractItemModel>
#include <QHash>
#include <QJsonObject>
#include <QPair>
#include <QSet>
#include <QSortFilterProxyModel>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>
namespace diffzilla::testing::compare
{
struct WorkerProbe;
}
namespace diffzilla::gui
{
const QCollator& object_name_order();
QString object_display_name(const QJsonObject &input);
struct ImageDiffFrame;
class ObjectTreeModel final : public QAbstractItemModel
{
  public:
    enum Role
    {
        PathRole = Qt::UserRole + 40,
        MemberRole,
        KindRole,
        ScoreRole,
        SearchRole,
        ExactRole,
        OriginalRole,
        DoneRole,
        ModuleRole,
        KeyRole,
        UnitRole,
        DisplayPathRole,
        IdRole,
        FactsRole,
        OutOfDateRole
    };
    explicit ObjectTreeModel(QObject *parent = nullptr);
    ~ObjectTreeModel() override;
    void set_frame(std::shared_ptr<const ImageDiffFrame>);
    void set_overlays(const std::vector<std::shared_ptr<const ImageDiffFrame>>&);
    QModelIndex index(int, int, const QModelIndex & = {}) const override;
    QModelIndex parent(const QModelIndex &) const override;
    int rowCount(const QModelIndex & = {}) const override;
    int columnCount(const QModelIndex & = {}) const override
    {
        return 2;
    }
    QVariant data(const QModelIndex &, int = Qt::DisplayRole) const override;
    QVariant headerData(int, Qt::Orientation, int) const override;
    QModelIndex find(const QString &path, const QString &member = {}) const;
    void acknowledge(const QModelIndex &);
    void set_linked(const QString &);
    void set_changed(const QStringList &);
    void set_score_problem(const QString &problem, bool project_only = false) { score_problem_ = problem; project_only_stale_ = project_only; }
    bool project_only_stale() const { return project_only_stale_; }
    const QString& score_problem() const { return score_problem_; }
    std::uint64_t score_revision() const { return score_revision_; }
    const QSet<QString> &changed_paths() const { return changed_paths_; }
    struct FilterEntry { QString search; bool exact; };
    auto filter_entries() const { return filter_entries_; }
    qsizetype object_count() const { return paths_.size(); }

  private:
    QString score_problem_;
    friend struct diffzilla::testing::compare::WorkerProbe;
    struct Node
    {
        Node *parent = nullptr;
        int row = 0, kind = 0;
        QString name, path, member, search;
        QString module, unit, display_path, id;
        qint64 may_change = 0;
        bool project_scope = false;
        int change = 0;
        bool done = false;
        bool exact = false, changed = false;
        std::optional<double> score;
        QString state;
        QJsonObject input, project_input;
        std::size_t filter_index = 0;
        bool details_ready = false, score_ready = false;
        QString change_key;
        qint64 original = std::numeric_limits<qint64>::max();
        std::vector<Node *> children;
    };
    std::unique_ptr<Node> root_;
    std::vector<std::shared_ptr<const ImageDiffFrame>> overlays_;
    std::vector<Node *> overlay_nodes_;
    bool project_only_stale_ = false;
    std::vector<std::unique_ptr<Node[]>> node_blocks_;
    std::size_t node_count_ = 0;
    std::uint64_t score_revision_ = 0;
    QHash<QPair<QString, QString>, Node *> paths_;
    QHash<QString, QVector<Node *>> file_nodes_;
    QSet<QString> acknowledged_;
    QSet<QString> changed_paths_;
    std::shared_ptr<const std::vector<FilterEntry>> filter_entries_;
    QString linked_ = "not compared";
    Node *append(Node &, QString, int, QString = {});
    static QString acknowledgement_key(const Node &);
    void read_details(Node &) const;
    void read_score(Node &) const;
    // One change signal per folder for these rows: the score column fits its contents, and each signal measures every row.
    void emit_rows_changed(const std::vector<Node *> &, const QList<int> &roles = {});
};
class ObjectTreeFilter : public QSortFilterProxyModel
{
  public:
    explicit ObjectTreeFilter(QObject *parent = nullptr);
    void set_query(QString);
    void hide_exact(bool);
    void set_order(int);
    bool restricted() const { return hide_ || !query_.isEmpty(); }
    QString query() const { return query_; }
    bool hiding_exact() const { return hide_; }

  protected:
    bool filterAcceptsRow(int, const QModelIndex &) const override;
    bool lessThan(const QModelIndex &, const QModelIndex &) const override;

  private:
    QString query_;
    bool hide_ = false;
    int order_ = 0;
};
} // namespace diffzilla::gui
