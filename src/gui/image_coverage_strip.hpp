#pragma once
#include <QJsonArray>
#include <QWidget>
#include <array>
#include <cstdint>
#include <functional>
#include <vector>
namespace diffzilla::gui
{
// A view of retained report ranges. It has no Session, input paths or read API.
class ImageCoverageStrip final : public QWidget
{
    Q_OBJECT
  public:
    explicit ImageCoverageStrip(QWidget* parent = nullptr);
    bool set_ranges(const QJsonArray&);
    void set_selected(int row);
    int selected() const noexcept { return selected_; }
    void set_navigation_enabled(bool enabled) noexcept { navigation_enabled_ = enabled; }
    // Totals shown first in the tooltip.
    void set_caption(const QString& caption) { caption_ = caption; }
    void set_image_base(std::uint32_t base) { image_base_ = base; }
    // Names what's at an address, for the tooltip. The strip reads nothing itself.
    void set_namer(std::function<QString(std::uint64_t)> namer) { namer_ = std::move(namer); }
    // Which of the seven states a report range's state is, or -1.
    static int state_index(const QString& state);
    std::uint64_t view_start() const noexcept { return view_start_; }
    std::uint64_t view_end() const noexcept { return view_end_; }
    // Bytes in each state, for the legend.
    const std::array<std::uint64_t, 7>& state_bytes() const noexcept { return state_bytes_; }
    QRect strip_rect() const;
    int range_at(QPoint) const;
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;
  public slots:
    void show_all();
    void zoom_to_selected();
  signals:
    void rangeSelected(int row);
    void rangeActivated(int row);
    void rangesChanged();

  protected:
    void paintEvent(QPaintEvent*) override;
    void resizeEvent(QResizeEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void keyPressEvent(QKeyEvent*) override;
    void wheelEvent(QWheelEvent*) override;
    bool event(QEvent*) override;

  private:
    struct Range {
        std::uint64_t start, end;
        unsigned state;
    };
    struct Column {
        int row = -1;
        unsigned priority = 0;
    };
    void rasterize();
    void select(int row);
    void activate(int row);
    void zoom(bool in, std::uint64_t anchor);
    void set_view(std::uint64_t start, std::uint64_t span);
    QString caption_;
    std::vector<Range> ranges_;
    std::vector<Column> columns_;
    QJsonArray source_;
    std::array<std::uint64_t, 7> state_bytes_{};
    std::uint64_t view_start_ = 0, view_end_ = 0;
    std::uint32_t image_base_ = 0;
    std::function<QString(std::uint64_t)> namer_;
    int selected_ = -1;
    bool navigation_enabled_ = false;
};
// What the strip's colours mean and how much of the image each covers, always in view.
class ImageCoverageLegend final : public QWidget
{
    Q_OBJECT
  public:
    explicit ImageCoverageLegend(const ImageCoverageStrip& strip, QWidget* parent = nullptr);
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;
    // How many definitions are in each state. A few huge arrays can dominate a share of bytes.
    void set_definitions(const std::array<qsizetype, 7>& definitions);
    qsizetype definition_count(std::size_t state) const { return definitions_.at(state); }
    void set_selected(int state);
    QRect entry_rect(int state) const;
  signals:
    void stateClicked(int state);

  protected:
    void paintEvent(QPaintEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void mouseMoveEvent(QMouseEvent*) override;

  private:
    struct Entry {
        unsigned state;
        QString label;
        QRect rect;
    };
    std::vector<Entry> entries() const;
    const ImageCoverageStrip& strip_;
    std::array<qsizetype, 7> definitions_{};
    int selected_ = -1;
};
} // namespace diffzilla::gui
