#pragma once
#include "diffzilla/resource_extraction.hpp"
#include "diffzilla/diff_mask.hpp"
#include <QString>
#include <atomic>
#include <functional>
namespace diffzilla::diff
{
class LinkedWorkbenchSource;
}
namespace diffzilla::gui
{
struct ResourceExportOptions {
    DiffMaskSide side = DiffMaskSide::Target;
    ResourceHeaderDefaults headers{0, 0, 0, 0x30};
    ResourceExtractionOrder order = ResourceExtractionOrder::DeclaredRva;
    std::string image_sha256;
    std::vector<ResourceRoute> paths;
    std::vector<ResourceHeaderOverride> header_overrides;
};
struct ResourceExportRow {
    std::array<QString, 8> columns;
    ResourceRoute route{};
    ResourceHeaderDefaults headers;
    bool header_override = false;
};
struct PreparedResourceData;
class PreparedResource
{
  public:
    PreparedResource(const PreparedResource&) = default;
    PreparedResource& operator=(const PreparedResource&) = default;
    std::span<const std::byte> bytes() const noexcept;
    const std::string& sha256() const noexcept;
    const std::string& source_sha256() const noexcept;
    const QString& report() const noexcept;
    std::span<const ResourceExportRow> rows() const noexcept;
    std::span<const ResourceRoute> routes() const noexcept;
    std::size_t record_count() const noexcept;
    std::uint64_t payload_bytes() const noexcept;
    bool rows_complete() const noexcept;

  private:
    std::shared_ptr<const PreparedResourceData> data_;
    explicit PreparedResource(std::shared_ptr<const PreparedResourceData> data) : data_(std::move(data)) {}
    friend PreparedResource prepare_resource_export(std::shared_ptr<const diff::LinkedWorkbenchSource>,
                                                    const ResourceExportOptions&, const NativeTaskControl*);
};
// Memory-only preparation from immutable captured source owners. Combined
// extraction/emission admission is 256 MiB, including a 16 MiB report reserve.
PreparedResource prepare_resource_export(std::shared_ptr<const diff::LinkedWorkbenchSource>,
                                         const ResourceExportOptions&, const NativeTaskControl* = nullptr);
enum class ResourceSavePhase { Active, Writing, Cancelled, Publishing, Committed, Failed };
class ResourceSaveGate
{
  public:
    bool cancel() noexcept;
    ResourceSavePhase phase() const noexcept { return phase_.load(std::memory_order_acquire); }

  private:
    std::atomic<ResourceSavePhase> phase_{ResourceSavePhase::Active};
    void begin(std::stop_token);
    void enter(std::stop_token);
    void finish(bool) noexcept;
    friend void save_prepared_resource(const PreparedResource&, QString, std::shared_ptr<ResourceSaveGate>,
                                       std::stop_token, std::function<void(std::string_view)>);
};
// Explicit selected/confirmed output path. Replaces the complete file atomically
// with direct-write fallback disabled. No callbacks/cancellation after the gate
// enters Publishing. Pre-publication observer errors discard staged bytes.
void save_prepared_resource(const PreparedResource&, QString, std::shared_ptr<ResourceSaveGate>, std::stop_token = {},
                            std::function<void(std::string_view)> observer = {});
} // namespace diffzilla::gui
