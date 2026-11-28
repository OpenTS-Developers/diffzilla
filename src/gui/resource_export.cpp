#include "project_data_problem.hpp"
#include "resource_export.hpp"
#include "diff_linked_workbench.hpp"
#include "diffzilla/resource_export.hpp"
#include <QFileInfo>
#include <QSaveFile>
#include <algorithm>
namespace diffzilla::gui
{
struct PreparedResourceData {
    diffzilla::PreparedResourceExport core;
    QString report;
    std::vector<ResourceExportRow> rows;
};
namespace
{
QString text(const std::string& s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
std::string utf8(const QString& s)
{
    const auto b = s.toUtf8();
    return {b.data(), static_cast<std::size_t>(b.size())};
}
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Resource export: ") + message);
}
} // namespace
PreparedResource prepare_resource_export(std::shared_ptr<const diff::LinkedWorkbenchSource> source,
                                         const ResourceExportOptions& options, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(source && (options.side == DiffMaskSide::Target || options.side == DiffMaskSide::Base), "invalid source side");
    const auto& image = options.side == DiffMaskSide::Target ? source->original() : source->image();
    const auto& capture = options.side == DiffMaskSide::Target ? source->resources().target : source->resources().base;
    need(capture.layout.has_value(), "The selected source has no resource graph. Refresh or check its diagnostic.");
    // The core export the CLI and MCP use; this adds only the window's text.
    auto prepared = diffzilla::prepare_resource_export(
        image, *capture.layout,
        {options.headers, options.order, options.image_sha256, options.paths, options.header_overrides,
         options.side == DiffMaskSide::Target ? "original" : "linked"},
        control);
    auto data = std::make_shared<PreparedResourceData>();
    data->report = text(prepared.report);
    data->rows.reserve(prepared.rows.size());
    for (const auto& row : prepared.rows)
        data->rows.push_back({{text(row.path), text(row.rva), text(row.size), text(row.language), text(row.codepage),
                               text(row.reserved), text(row.payload_sha256), text(row.route_text)},
                              row.route,
                              row.headers,
                              row.header_override});
    data->core = std::move(prepared);
    return PreparedResource(std::move(data));
}
std::span<const std::byte> PreparedResource::bytes() const noexcept { return data_->core.bytes; }
const std::string& PreparedResource::sha256() const noexcept { return data_->core.sha256; }
const std::string& PreparedResource::source_sha256() const noexcept { return data_->core.source_sha256; }
const QString& PreparedResource::report() const noexcept { return data_->report; }
std::span<const ResourceExportRow> PreparedResource::rows() const noexcept { return data_->rows; }
std::span<const ResourceRoute> PreparedResource::routes() const noexcept { return data_->core.routes; }
std::size_t PreparedResource::record_count() const noexcept { return data_->core.record_count; }
std::uint64_t PreparedResource::payload_bytes() const noexcept { return data_->core.payload_bytes; }
bool PreparedResource::rows_complete() const noexcept { return data_->core.rows_complete; }
bool ResourceSaveGate::cancel() noexcept
{
    auto expected = phase_.load(std::memory_order_acquire);
    while (expected == ResourceSavePhase::Active || expected == ResourceSavePhase::Writing)
        if (phase_.compare_exchange_weak(expected, ResourceSavePhase::Cancelled, std::memory_order_acq_rel))
            return true;
    return false;
}
void ResourceSaveGate::begin(std::stop_token stop)
{
    auto expected = ResourceSavePhase::Active;
    if (!phase_.compare_exchange_strong(expected, ResourceSavePhase::Writing, std::memory_order_acq_rel)) {
        if (expected == ResourceSavePhase::Cancelled)
            throw TaskCancelled{};
        throw ValidationError(internal_error("Resource save gate is already in use or finished"));
    }
    if (stop.stop_requested()) {
        cancel();
        throw TaskCancelled{};
    }
}
void ResourceSaveGate::enter(std::stop_token stop)
{
    if (stop.stop_requested()) {
        cancel();
        throw TaskCancelled{};
    }
    auto expected = ResourceSavePhase::Writing;
    if (!phase_.compare_exchange_strong(expected, ResourceSavePhase::Publishing, std::memory_order_acq_rel))
        throw TaskCancelled{};
}
void ResourceSaveGate::finish(bool saved) noexcept
{
    if (saved)
        phase_.store(ResourceSavePhase::Committed, std::memory_order_release);
    else {
        auto expected = phase_.load(std::memory_order_acquire);
        while ((expected == ResourceSavePhase::Writing || expected == ResourceSavePhase::Publishing) &&
               !phase_.compare_exchange_weak(expected, ResourceSavePhase::Failed, std::memory_order_acq_rel)) {
        }
    }
}
void save_prepared_resource(const PreparedResource& public_resource, QString path,
                            std::shared_ptr<ResourceSaveGate> gate, std::stop_token stop,
                            std::function<void(std::string_view)> observer)
{
    const auto resource = public_resource;
    need(gate && !path.isEmpty() && path.size() <= 65536 && !path.contains(QChar{}) && QFileInfo(path).isAbsolute(),
         "choose an absolute output file path");
    gate->begin(stop);
    const auto checkpoint = [&](std::string_view phase) {
        if (stop.stop_requested())
            gate->cancel();
        if (stop.stop_requested() || gate->phase() != ResourceSavePhase::Writing)
            throw TaskCancelled{};
        if (observer)
            observer(phase);
        if (stop.stop_requested())
            gate->cancel();
        if (stop.stop_requested() || gate->phase() != ResourceSavePhase::Writing)
            throw TaskCancelled{};
    };
    try {
        checkpoint("resource-save-before-open");
        QSaveFile file(path);
        file.setDirectWriteFallback(false);
        if (!file.open(QIODevice::WriteOnly))
            throw ValidationError(utf8(file.errorString()));
        for (std::size_t at = 0; at < resource.bytes().size();) {
            checkpoint("resource-save-writing");
            const auto count = std::min(std::size_t{65536}, resource.bytes().size() - at);
            if (file.write(reinterpret_cast<const char*>(resource.bytes().data() + at), static_cast<qint64>(count)) !=
                static_cast<qint64>(count))
                throw ValidationError(utf8(file.errorString()));
            at += count;
        }
        checkpoint("resource-save-before-publication");
        gate->enter(stop);
        if (!file.commit())
            throw ValidationError(utf8(file.errorString()));
        gate->finish(true);
    } catch (...) {
        gate->finish(false);
        throw;
    }
}
} // namespace diffzilla::gui
