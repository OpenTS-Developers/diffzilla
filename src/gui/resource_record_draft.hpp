#pragma once
#include "resource_export.hpp"
#include <deque>
#include <map>
namespace diffzilla::gui
{
// Metadata only: never retains PreparedResource bytes, PE images or source IO.
class ResourceRecordDraft
{
  public:
    ResourceRecordDraft(const PreparedResource&, DiffMaskSide, ResourceExtractionOrder);
    bool matches(DiffMaskSide, std::string_view sha256) const noexcept;
    bool has_decisions() const noexcept;
    bool can_undo() const noexcept { return !undo_.empty(); }
    bool can_redo() const noexcept { return !redo_.empty(); }
    bool explicit_selection() const noexcept;
    ResourceExtractionOrder basis() const noexcept;
    std::span<const ResourceRoute> routes() const noexcept;
    const ResourceExportRow* row(const ResourceRoute&) const noexcept;
    std::optional<ResourceHeaderDefaults> header(const ResourceRoute&) const;
    std::size_t override_count() const noexcept;
    std::size_t retained_bytes() const noexcept;
    const std::string& source_sha256() const noexcept { return hash_; }
    void observe(const PreparedResource&, DiffMaskSide);
    void apply(ResourceExportOptions&) const;
    bool set_header(const ResourceRoute&, std::optional<ResourceHeaderDefaults>);
    bool omit(const ResourceRoute&);
    bool move(const ResourceRoute&, int direction);
    bool set_basis(ResourceExtractionOrder);
    bool make_explicit();
    bool undo();
    bool redo();

  private:
    struct State {
        std::vector<ResourceRoute> routes;
        std::map<ResourceRoute, ResourceHeaderDefaults> headers;
        ResourceExtractionOrder basis = ResourceExtractionOrder::DeclaredRva;
        bool explicit_selection = false;
    };
    static std::size_t charge(const State&) noexcept;
    void commit(std::shared_ptr<State>);
    bool contains(const ResourceRoute&) const noexcept;
    std::string hash_;
    DiffMaskSide side_;
    std::vector<ResourceRoute> all_;
    std::vector<ResourceExportRow> catalog_;
    std::size_t catalog_bytes_ = 0;
    std::shared_ptr<const State> current_;
    std::deque<std::shared_ptr<const State>> undo_, redo_;
};
} // namespace diffzilla::gui
