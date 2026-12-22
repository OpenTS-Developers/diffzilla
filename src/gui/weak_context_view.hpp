#pragma once
#include "diff_weak_context.hpp"
#include <QWidget>
#include <map>
class QPlainTextEdit;
class QTableView;
namespace diffzilla::gui
{
class WeakContextModel;
struct WeakContextNames {
    std::uint32_t image_base = 0;
    std::map<StableId, std::string> symbols, members, emission_members, aliases;
};
std::shared_ptr<const WeakContextNames> weak_context_names(const ProjectReadView&,
                                                           std::span<const diff::WeakDecisionEffect>,
                                                           const NativeTaskControl* = nullptr);
// Aliasing ownership keeps a sealed review alive without copying its effect roster.
template <class Review>
std::shared_ptr<const std::vector<diff::WeakDecisionEffect>> weak_context_effects(const Review& review)
{
    auto owner = std::make_shared<const Review>(review);
    return {owner, &owner->summary().effects};
}
class WeakContextView final : public QWidget
{
  public:
    WeakContextView(const QString& object_prefix, QWidget* parent = nullptr);
    void install(std::shared_ptr<const std::vector<diff::WeakDecisionEffect>>,
                 std::shared_ptr<const WeakContextNames> = {});

  private:
    void details();
    WeakContextModel* model_ = nullptr;
    QTableView* table_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
};
} // namespace diffzilla::gui
