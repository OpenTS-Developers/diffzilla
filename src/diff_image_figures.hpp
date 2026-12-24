#pragma once
#include "diff_image_mode.hpp"
#include "json.hpp"
#include "named_index.hpp"
#include <span>
namespace diffzilla::diff
{
std::uint64_t image_missing_extent_work() noexcept;
// Steps of the last add_image_figures on this thread. The model counts only when add_image_figures builds it; a
// model the caller passes was built, or reused, before the call and is not counted.
std::uint64_t image_figures_work() noexcept;
// Reads a history written in either form below. Rows of the compact form get their object's path and member back;
// names left out stay out. Empty for a form it does not know.
std::optional<nlohmann::json> read_image_report_history(std::string_view, const NativeTaskControl* = nullptr);
// The form written to the history file ("history_format": 2): each symbol row gives its object by its place in
// "inputs" instead of repeating its path and member, and a row with a symbol_id and no Locate candidates leaves out
// its name and name digest, which only Locate reads (score changes find rows by symbol_id).
void compact_image_report_history(nlohmann::json& history, const NativeTaskControl* = nullptr);
// The projection read_image_report_history makes, built from the events of a parse another reader drives. Once the
// projection's written size is certain to exceed `limit` bytes it stops keeping values, and take() returns nothing.
class ImageReportHistoryProjection
{
  public:
    ImageReportHistoryProjection(std::size_t limit, const NativeTaskControl* = nullptr);
    ~ImageReportHistoryProjection();
    ImageReportHistoryProjection(const ImageReportHistoryProjection&) = delete;
    ImageReportHistoryProjection& operator=(const ImageReportHistoryProjection&) = delete;
    // Each event returns true, so it never ends the parse that feeds it.
    nlohmann::json_sax<nlohmann::json>& events() noexcept;
    bool over_limit() const noexcept;
    // A lower bound of the written size of the values collected so far.
    std::size_t kept_bytes() const noexcept;
    std::optional<nlohmann::json> take();

  private:
    struct State;
    std::unique_ptr<State> state_;
};
struct ImageFiguresModelData;
// model_data, when given, comes from image_figures_model with the same `excluded`, and with import slots when
// project_wide. Without it the call builds its own.
void add_image_figures(const ProjectReadView &, const PeImage &,
                       const std::function<const detail::NamedSymbolIndex &()> &, nlohmann::json &rows,
                       nlohmann::json &inputs, nlohmann::json &summary,
                       const std::function<bool(const ProjectSymbol &)> &excluded, const nlohmann::json *previous,
                       const NativeTaskControl * = nullptr, bool project_wide = true, bool current_scores_only = false,
                       const std::function<const ProjectReplicaRoutes *()> &replicas = {},
                       std::shared_ptr<const ImageFiguresModelData> model_data = {});
// The mapping's originals that figures count, which read only the mapping and the image. With import_slots, it
// also marks the image's import slots, which only figures for the whole project read.
std::shared_ptr<const ImageFiguresModelData> image_figures_model(
    const ProjectReadView &, const PeImage &, const std::function<bool(const ProjectSymbol &)> &excluded,
    bool import_slots, const NativeTaskControl * = nullptr);
std::size_t image_figures_model_bytes(const ImageFiguresModelData &) noexcept;
inline void add_image_figures(const ProjectReadView &model, const PeImage &image, const detail::NamedSymbolIndex &names,
                              nlohmann::json &rows, nlohmann::json &inputs, nlohmann::json &summary,
                              const std::function<bool(const ProjectSymbol &)> &excluded, const nlohmann::json *previous,
                              const NativeTaskControl *control = nullptr)
{
    add_image_figures(model, image,
                      std::function<const detail::NamedSymbolIndex &()>([&]() -> const auto & { return names; }), rows,
                      inputs, summary, excluded, previous, control);
}
// A row of an object this comparison could not read, from the last comparison that could.
struct RetainedRow {
    // How the comparison counted the symbol when no object it read defines it.
    struct Absent { ModuleOrigin origin = ModuleOrigin::Object; bool code = false; std::uint64_t bytes = 0; };
    nlohmann::json row;
    ModuleOrigin origin = ModuleOrigin::Object; // The origin of the row's object.
    bool counted = false;                       // False for a second copy of a symbol, which only adds to the state counts.
    std::optional<Absent> absent;
};
// Adds the rows to the project totals of `summary`, in place of what the comparison counted for their symbols.
void add_retained_rows(nlohmann::json& summary, std::span<const RetainedRow>);
void add_workspace_lists(const ProjectReadView&,nlohmann::json&,const NativeTaskControl* = nullptr);
std::string image_figures_text(const nlohmann::json &summary);
} // namespace diffzilla::diff
