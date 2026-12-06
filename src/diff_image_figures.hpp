#pragma once
#include "diff_image_mode.hpp"
#include "json.hpp"
#include "named_index.hpp"
namespace diffzilla::diff
{
std::uint64_t image_missing_extent_work() noexcept;
std::uint64_t image_figures_work() noexcept;
std::optional<nlohmann::json> read_image_report_history(std::string_view, const NativeTaskControl* = nullptr);
void add_image_figures(const ProjectReadView &, const PeImage &,
                       const std::function<const detail::NamedSymbolIndex &()> &, nlohmann::json &rows,
                       nlohmann::json &inputs, nlohmann::json &summary,
                       const std::function<bool(const ProjectSymbol &)> &excluded, const nlohmann::json *previous,
                       const NativeTaskControl * = nullptr, bool project_wide = true, bool current_scores_only = false,
                       const std::function<const ProjectReplicaRoutes *()> &replicas = {});
inline void add_image_figures(const ProjectReadView &model, const PeImage &image, const detail::NamedSymbolIndex &names,
                              nlohmann::json &rows, nlohmann::json &inputs, nlohmann::json &summary,
                              const std::function<bool(const ProjectSymbol &)> &excluded, const nlohmann::json *previous,
                              const NativeTaskControl *control = nullptr)
{
    add_image_figures(model, image,
                      std::function<const detail::NamedSymbolIndex &()>([&]() -> const auto & { return names; }), rows,
                      inputs, summary, excluded, previous, control);
}
void add_workspace_lists(const ProjectReadView&,nlohmann::json&,const NativeTaskControl* = nullptr);
std::string image_figures_text(const nlohmann::json &summary);
} // namespace diffzilla::diff
