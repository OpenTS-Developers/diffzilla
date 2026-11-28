#include "project_data_problem.hpp"
#include "resource_record_draft.hpp"
#include <algorithm>
namespace diffzilla::gui
{
namespace
{
constexpr std::size_t history_limit = 16 * 1024 * 1024, catalog_limit = 4 * 1024 * 1024, history_steps = 32;
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(internal_error(std::string("Resource record draft: ") + message));
}
} // namespace
ResourceRecordDraft::ResourceRecordDraft(const PreparedResource& prepared, DiffMaskSide side,
                                         ResourceExtractionOrder basis)
    : hash_(prepared.source_sha256()), side_(side)
{
    if (prepared.routes().size() > 65536 || prepared.rows().size() > 512)
        throw ExportLimitError("Too many resource records to open this draft.");
    need(basis == ResourceExtractionOrder::DeclaredRva || basis == ResourceExtractionOrder::LookupTree,
         "initial order must be an automatic proposal");
    need(side == DiffMaskSide::Target || side == DiffMaskSide::Base, "invalid source side");
    auto state = std::make_shared<State>();
    state->basis = basis;
    state->routes.assign(prepared.routes().begin(), prepared.routes().end());
    all_ = state->routes;
    current_ = std::move(state);
    observe(prepared, side);
}
bool ResourceRecordDraft::matches(DiffMaskSide side, std::string_view hash) const noexcept
{
    return side_ == side && hash_ == hash;
}
bool ResourceRecordDraft::has_decisions() const noexcept
{
    return current_->explicit_selection || !current_->headers.empty() || !undo_.empty() || !redo_.empty();
}
bool ResourceRecordDraft::explicit_selection() const noexcept { return current_->explicit_selection; }
ResourceExtractionOrder ResourceRecordDraft::basis() const noexcept { return current_->basis; }
std::span<const ResourceRoute> ResourceRecordDraft::routes() const noexcept { return current_->routes; }
const ResourceExportRow* ResourceRecordDraft::row(const ResourceRoute& route) const noexcept
{
    const auto found = std::ranges::find(catalog_, route, &ResourceExportRow::route);
    return found == catalog_.end() ? nullptr : &*found;
}
std::optional<ResourceHeaderDefaults> ResourceRecordDraft::header(const ResourceRoute& route) const
{
    const auto found = current_->headers.find(route);
    return found == current_->headers.end() ? std::optional<ResourceHeaderDefaults>{} : found->second;
}
std::size_t ResourceRecordDraft::override_count() const noexcept { return current_->headers.size(); }
std::size_t ResourceRecordDraft::charge(const State& state) noexcept
{
    return 512 + state.routes.capacity() * sizeof(ResourceRoute) +
           state.headers.size() * (sizeof(ResourceHeaderOverride) + 192);
}
std::size_t ResourceRecordDraft::retained_bytes() const noexcept
{
    auto bytes = 4096 + catalog_bytes_ + all_.capacity() * sizeof(ResourceRoute) + charge(*current_);
    for (const auto& state : undo_)
        bytes += charge(*state);
    for (const auto& state : redo_)
        bytes += charge(*state);
    return bytes;
}
void ResourceRecordDraft::observe(const PreparedResource& prepared, DiffMaskSide side)
{
    need(matches(side, prepared.source_sha256()), "the inputs read again do not match the draft source");
    if (prepared.routes().size() > 65536 || prepared.rows().size() > 512)
        throw ExportLimitError("Too many resource records to open this draft.");
    if (current_->explicit_selection)
        need(std::ranges::equal(current_->routes, prepared.routes()), "prepared selection disagrees with the draft");
    std::size_t bytes = prepared.rows().size() * (sizeof(ResourceExportRow) + 128);
    for (const auto& record : prepared.rows())
        for (const auto& column : record.columns) {
            if (static_cast<std::size_t>(column.size()) > (catalog_limit - std::min(bytes, catalog_limit)) / 2)
                throw ExportLimitError("Resource record details exceed the 4 MiB preview limit.");
            bytes += 2 * static_cast<std::size_t>(column.size());
        }
    std::vector<ResourceExportRow> catalog(prepared.rows().begin(), prepared.rows().end());
    auto next = std::make_shared<State>(*current_);
    if (!next->explicit_selection)
        next->routes.assign(prepared.routes().begin(), prepared.routes().end());
    catalog_.swap(catalog);
    catalog_bytes_ = bytes;
    current_ = std::move(next); // Derived metadata refresh does not create an undo step.
}
void ResourceRecordDraft::apply(ResourceExportOptions& options) const
{
    need(options.side == side_, "record decisions belong to the other source side");
    options.image_sha256 = hash_;
    options.order = current_->explicit_selection ? ResourceExtractionOrder::Explicit : current_->basis;
    options.paths = current_->explicit_selection ? current_->routes : std::vector<ResourceRoute>{};
    options.header_overrides.clear();
    options.header_overrides.reserve(current_->headers.size());
    for (const auto& [route, headers] : current_->headers)
        options.header_overrides.push_back({route, headers});
}
bool ResourceRecordDraft::contains(const ResourceRoute& route) const noexcept
{
    return std::ranges::find(current_->routes, route) != current_->routes.end();
}
void ResourceRecordDraft::commit(std::shared_ptr<State> next)
{
    if (charge(*next) > history_limit)
        throw ExportLimitError("This edit would exceed the 16 MiB resource draft limit.");
    auto undo = undo_;
    undo.push_back(current_);
    auto bytes = charge(*next);
    for (const auto& state : undo)
        bytes += charge(*state);
    while (!undo.empty() && (undo.size() > history_steps || bytes > history_limit)) {
        bytes -= charge(*undo.front());
        undo.pop_front();
    }
    current_ = std::move(next);
    undo_.swap(undo);
    redo_.clear();
}
bool ResourceRecordDraft::set_header(const ResourceRoute& route, std::optional<ResourceHeaderDefaults> headers)
{
    need(contains(route), "header route is not selected");
    if (header(route) == headers)
        return false;
    auto next = std::make_shared<State>(*current_);
    if (headers)
        next->headers[route] = *headers;
    else
        next->headers.erase(route);
    commit(std::move(next));
    return true;
}
bool ResourceRecordDraft::omit(const ResourceRoute& route)
{
    need(contains(route), "omitted route is not selected");
    auto next = std::make_shared<State>(*current_);
    next->routes.erase(std::ranges::find(next->routes, route));
    next->headers.erase(route);
    next->explicit_selection = true;
    commit(std::move(next));
    return true;
}
bool ResourceRecordDraft::move(const ResourceRoute& route, int direction)
{
    need(direction == -1 || direction == 1, "invalid movement direction");
    const auto found = std::ranges::find(current_->routes, route);
    need(found != current_->routes.end(), "moved route is not selected");
    const auto index = static_cast<std::size_t>(found - current_->routes.begin());
    if ((direction < 0 && !index) || (direction > 0 && index + 1 == current_->routes.size()))
        return false;
    auto next = std::make_shared<State>(*current_);
    std::swap(next->routes[index],
              next->routes[static_cast<std::size_t>(static_cast<std::ptrdiff_t>(index) + direction)]);
    next->explicit_selection = true;
    commit(std::move(next));
    return true;
}
bool ResourceRecordDraft::set_basis(ResourceExtractionOrder basis)
{
    need(basis == ResourceExtractionOrder::DeclaredRva || basis == ResourceExtractionOrder::LookupTree,
         "invalid automatic ordering basis");
    if (!current_->explicit_selection && current_->basis == basis)
        return false;
    auto next = std::make_shared<State>(*current_);
    next->basis = basis;
    next->explicit_selection = false;
    next->routes = all_; // Automatic proposals restore every source record.
    commit(std::move(next));
    return true;
}
bool ResourceRecordDraft::make_explicit()
{
    if (current_->explicit_selection)
        return false;
    auto next = std::make_shared<State>(*current_);
    next->explicit_selection = true;
    commit(std::move(next));
    return true;
}
bool ResourceRecordDraft::undo()
{
    if (undo_.empty())
        return false;
    redo_.push_back(current_);
    current_ = undo_.back();
    undo_.pop_back();
    return true;
}
bool ResourceRecordDraft::redo()
{
    if (redo_.empty())
        return false;
    undo_.push_back(current_);
    current_ = redo_.back();
    redo_.pop_back();
    return true;
}
} // namespace diffzilla::gui
