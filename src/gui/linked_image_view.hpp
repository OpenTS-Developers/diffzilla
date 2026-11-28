#pragma once
#include "diff_linked_todo.hpp"
#include <QAbstractTableModel>
#include <QWidget>
#include <functional>
#include <memory>
#include <optional>
#include <vector>
class QCheckBox;
class QComboBox;
class QLabel;
class QStackedWidget;
class QTableView;
namespace diffzilla::gui
{
// One stretch read side by side, starting level on both sides.
struct LinkedImagePiece {
    QString title, target_note, base_note;
    std::optional<std::uint64_t> target_file, base_file;
    std::uint32_t target_size = 0, base_size = 0;
    // Addresses, or file offsets on a page that isn't mapped.
    std::uint32_t target_address = 0, base_address = 0;
    std::optional<std::size_t> row;
    // Equal padding between symbols reads as part of what's before it, with no heading of its own.
    bool quiet = false;
};
struct LinkedImageDifference {
    std::uint32_t piece = 0, offset = 0, size = 0;
    diff::LinkedByteClass kind = diff::LinkedByteClass::Cause;
};
struct LinkedImagePage {
    QString name, note;
    std::vector<LinkedImagePiece> pieces;
    std::vector<LinkedImageDifference> differences;
    // How many of `differences` need attention.
    std::size_t causes = 0;
};
struct LinkedImagePages {
    std::vector<LinkedImagePage> pages;
    std::shared_ptr<const diff::LinkedTodoReport> report;
    // Keeps the bytes the pages read alive.
    std::shared_ptr<const void> owner;
    const PeImage* target = nullptr;
    const PeImage* base = nullptr;
};
// Sections with the file's headers, section padding and overlay as pages of their own.
std::shared_ptr<const LinkedImagePages> build_linked_image_pages(std::shared_ptr<const diff::LinkedTodoReport>, const PeImage& target, const PeImage& base,
                                                                 std::shared_ptr<const void> owner, const NativeTaskControl* = nullptr);
class LinkedImageModel;
// Both executables side by side, realigned at each symbol, so one size change doesn't shift what follows.
class LinkedImageView final : public QWidget
{
  public:
    explicit LinkedImageView(QWidget* parent = nullptr);
    void install(std::shared_ptr<const LinkedImagePages>);
    void set_current(bool);
    // The page holding the old list of raw difference ranges, last in the section chooser.
    void add_raw_page(QWidget*);
    bool show_place(std::optional<std::uint32_t> target, std::optional<std::uint32_t> base);
    bool show_page(const QString& name);
    bool show_file_offset(std::uint64_t);
    void show_unexplained();
    bool difference_if_focused(bool forward);
    bool copy_if_focused();
    std::function<void(const std::string&)> on_open_row;
    std::function<void(std::uint32_t)> on_navigate;

  private:
    void choose(int);
    void step(bool forward);
    void position();
    void status();
    void select(int page, std::size_t piece, std::uint32_t offset);
    bool wanted(diff::LinkedByteClass) const;
    std::shared_ptr<const LinkedImagePages> pages_;
    LinkedImageModel* model_;
    QComboBox* section_;
    QCheckBox *accounted_, *unexplained_;
    QLabel *status_, *position_;
    QStackedWidget* stack_;
    QTableView* rows_;
    QWidget* raw_page_ = nullptr;
    bool current_ = true;
    int shown_ = -1;
};
} // namespace diffzilla::gui
