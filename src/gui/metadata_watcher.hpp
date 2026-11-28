#pragma once
#include "directory_notifications.hpp"
#include "metadata_probe.hpp"
#include <QObject>
#include <span>

namespace diffzilla::gui {
class MetadataWatcher final : public QObject {
public:
    explicit MetadataWatcher(std::function<void()> changed, QObject* parent = nullptr);
    ~MetadataWatcher() override;
    void synchronize(const std::filesystem::path& root, const QStringList& paths,
        const NativeTaskControl* control = nullptr, MetadataWatchTiming* timing = nullptr,
        const std::function<void(std::uint64_t, std::uint64_t)>& progress = {}, bool recursive_safe = true);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace diffzilla::gui
