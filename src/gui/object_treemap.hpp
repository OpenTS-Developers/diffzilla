#pragma once
#include <limits>
#include <QRectF>
#include <QHash>
#include <QSet>
#include <QWidget>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace diffzilla::gui
{
struct TreemapTile
{
    std::size_t index;
    QRectF bounds;
};
std::vector<TreemapTile> squarify(std::span<const double> sizes, QRectF bounds);

struct TreemapObject
{
    QString path, member, label, module;
    qint64 bytes;
    std::optional<double> score;
    bool exact, out_of_date;
    QString module_id;
    bool defined_no_score = false, no_pair = false;
    std::optional<double> data_score{};
};

class ObjectTreemap final : public QWidget
{
  public:
    explicit ObjectTreemap(QWidget *parent);
    void set_objects(std::vector<TreemapObject>);
    void set_module_names(const QHash<QString, QString> &);
    void set_changed_paths(QSet<QString>);
    void set_scores_out_of_date(bool);
    const std::vector<TreemapObject> &objects() const { return objects_; }
    std::function<void(QString, QString)> open_object;
    std::function<void(const QString&)> selection_changed;

  protected:
    void paintEvent(QPaintEvent *) override;
    void resizeEvent(QResizeEvent *) override;
    void keyPressEvent(QKeyEvent *) override;
    void mouseReleaseEvent(QMouseEvent *) override;
    bool event(QEvent *) override;

  private:
    std::vector<TreemapObject> objects_;
    QSet<QString> changed_paths_;
    bool scores_out_of_date_ = false;
    std::vector<TreemapTile> tiles_;
    std::vector<QRectF> by_object_;
    std::size_t selected_ = std::numeric_limits<std::size_t>::max();
    void layout_tiles();
    void select(std::size_t);
    void move_selection(QPointF direction);
    void activate();
    QString description(std::size_t) const;
    std::optional<std::size_t> hit(QPointF) const;
};
}
