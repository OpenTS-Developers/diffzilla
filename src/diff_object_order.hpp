#pragma once
#include "diff_image_mode.hpp"
#include "json.hpp"
#include "named_index.hpp"
#include <array>
#include <unordered_map>
namespace diffzilla::diff
{
class ImageOrderPositions
{
  public:
    explicit ImageOrderPositions(ProjectReadView, const NativeTaskControl * = nullptr);
    std::optional<std::size_t> section(Rva) const;
    std::optional<std::size_t> original_section(const StableId &) const;
    void add(nlohmann::json &, const Object &, std::size_t) const;

  private:
    static constexpr auto none = std::numeric_limits<std::size_t>::max();
    struct Node
    {
        std::array<std::size_t, 2> child{none, none};
        std::size_t best = none;
    };
    struct Position
    {
        std::uint32_t rva;
        std::size_t section;
    };
    ProjectReadView model_;
    std::vector<Node> nodes_;
    std::vector<std::uint64_t> widths_;
    std::unordered_map<StableId, Position> originals_;
    bool better(std::size_t, std::size_t) const;
    void insert(std::size_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::size_t);
};
std::uint64_t image_order_work() noexcept;
struct ImageOrderModelData;
// The mapping's side of object order: each original's section, the eligible names by address, and the ones that
// overlap. It reads only the mapping, the positions and `excluded`.
std::shared_ptr<const ImageOrderModelData> image_order_model(const ProjectReadView &, const ImageOrderPositions &,
                                                              const std::function<bool(const ProjectSymbol &)> &excluded,
                                                              const NativeTaskControl * = nullptr);
std::size_t image_order_model_bytes(const ImageOrderModelData &) noexcept;
// model_data, when given, comes from image_order_model with the same `excluded`. Without it the call builds its own.
void add_object_order(const ProjectReadView &, const std::function<const detail::NamedSymbolIndex &()> &,
                      std::span<const Object *const>, nlohmann::json &rows, nlohmann::json &inputs,
                      const std::function<bool(const ProjectSymbol &)> &excluded, const NativeTaskControl * = nullptr,
                      const ImageOrderPositions * = nullptr,
                      std::shared_ptr<const ImageOrderModelData> model_data = {});
std::string object_order_text(const nlohmann::json &inputs);
} // namespace diffzilla::diff
