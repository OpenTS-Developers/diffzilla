#pragma once
#include <QObject>
#include <QString>
#include <filesystem>
#include <functional>
#include <memory>
#include <vector>

namespace diffzilla::gui {
// Watches a bounded set of directories, not their subtrees, for files being
// created, renamed, written or resized. It opens no watched file. changed
// receives the full paths a notification named; rescan is true when the
// notification could not be trusted, so any watched file may have changed.
// changed runs on this thread and must not destroy the watcher.
class SourceChangeWatcher final : public QObject {
    Q_OBJECT
public:
    static constexpr std::size_t directory_limit = 256;
    SourceChangeWatcher(const std::vector<std::filesystem::path>& directories,
        std::function<void(std::vector<std::filesystem::path> paths, bool rescan)> changed, QObject* parent = nullptr,
        std::function<bool()> allow_local_rearm = {});
    ~SourceChangeWatcher() override;
    // Directories that cannot be watched, or empty.
    const QString& problem() const noexcept { return problem_; }
    // True until opened(): folders on the network open on another thread, and a change before that is not reported.
    bool opening() const noexcept { return opening_; }
signals:
    void opened();
    void problemChanged(const QString& problem);
private:
    struct Impl;
    void watch_local(const std::filesystem::path &);
    std::unique_ptr<Impl> impl_;
    QString problem_;
    bool opening_ = false;
};
} // namespace diffzilla::gui
