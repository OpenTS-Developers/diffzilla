#include "metadata_watcher.hpp"
#include "directory_read.hpp"
#include <QMetaObject>
#include <QThread>
#include <algorithm>
#include <array>
#include <chrono>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <QWinEventNotifier>
#endif

namespace diffzilla::gui {
namespace {
#ifdef _WIN32
using Clock = std::chrono::steady_clock;
double elapsed(Clock::time_point start) { return std::chrono::duration<double, std::milli>(Clock::now() - start).count(); }
#endif
}
struct MetadataWatcher::Impl {
    MetadataWatcher& owner;
    std::function<void()> changed;
    bool queued = false;
    std::uint64_t epoch = 0, queued_epoch = 0;
    Impl(MetadataWatcher& object, std::function<void()> callback) : owner(object), changed(std::move(callback)) {}
    void notify()
    {
        const auto version = epoch;
        if (queued && queued_epoch == version) return;
        queued = true; queued_epoch = version;
        QMetaObject::invokeMethod(&owner, [this, version] {
            if (queued_epoch == version) queued = false;
            if (version == epoch) changed();
        }, Qt::QueuedConnection);
    }
#ifdef _WIN32
    std::filesystem::path root;
    std::unique_ptr<DirectoryRead> tree, parent;
    bool reconfigure = false;
    std::uint64_t active() const { return (tree && tree->active() ? 1u : 0u) + (parent && parent->active() ? 1u : 0u); }
    bool relevant(const QString& path, std::uint32_t action) const
    {
        const auto first = path.section('\\', 0, 0);
        if (first == ".local") return path == ".local" || path.compare(".local\\diff.toml", Qt::CaseInsensitive) == 0;
        if (first == ".git" || first == "out") return false;
        if (action != FILE_ACTION_MODIFIED || path.endsWith(".csv") || path.endsWith(".toml")) return true;
        const auto full = root / std::filesystem::path(path.toStdWString());
        const auto attributes = GetFileAttributesW(full.c_str());
        return attributes == INVALID_FILE_ATTRIBUTES || (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
    }
#else
    std::unique_ptr<QFileSystemWatcher> watcher;
#endif
};
MetadataWatcher::MetadataWatcher(std::function<void()> changed, QObject* parent)
    : QObject(parent), impl_(std::make_unique<Impl>(*this, std::move(changed))) {}
MetadataWatcher::~MetadataWatcher() = default;
void MetadataWatcher::synchronize(const std::filesystem::path& root, const QStringList& paths,
    const NativeTaskControl* control, MetadataWatchTiming* timing,
    const std::function<void(std::uint64_t, std::uint64_t)>& progress, bool recursive_safe)
{
    Q_ASSERT(thread() == QThread::currentThread());
    detail::task_checkpoint(control);
#ifdef _WIN32
    const auto start = timing ? Clock::now() : Clock::time_point{};
    if (timing) { *timing = {}; timing->backend = "windows-recursive"; timing->input_paths = paths.size(); }
    auto& state = *impl_;
    const std::uint64_t desired = paths.empty() || !recursive_safe ? 0u : (root.parent_path() != root && !root.parent_path().empty() ? 2u : 1u);
    const auto before = state.active();
    if (timing) { timing->current_paths = before; timing->target_paths = desired; }
    const bool replace = state.root != root || state.reconfigure || before != desired;
    if (replace) {
        ++state.epoch; state.reconfigure = false;
        const auto removing = timing ? Clock::now() : Clock::time_point{};
        state.parent.reset(); state.tree.reset(); state.root = root;
        if (timing) { timing->removed_paths = before; timing->completed_removes = before; timing->remove_ms = elapsed(removing); }
        const auto adding = timing ? Clock::now() : Clock::time_point{};
        if (desired) {
            state.tree = std::make_unique<DirectoryRead>(root, true,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_ATTRIBUTES
                    | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                [&state](const QString& path, std::uint32_t action) { return state.relevant(path, action); },
                [&state](bool failed, bool) { state.reconfigure = state.reconfigure || failed; state.notify(); });
            if (desired == 2) state.parent = std::make_unique<DirectoryRead>(root.parent_path(), false,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_ATTRIBUTES,
                [](const QString&, std::uint32_t) { return true; },
                [&state](bool, bool) { state.reconfigure = true; state.notify(); });
            if (state.active() != desired) {
                if (timing) timing->native_error = state.tree->error() ? state.tree->error() : state.parent ? state.parent->error() : ERROR_INVALID_FUNCTION;
                state.parent.reset(); state.tree.reset();
            }
        }
        if (timing) {
            timing->added_paths = desired; timing->completed_adds = desired; timing->add_ms = elapsed(adding);
            timing->groups = before + desired ? 1 : 0; timing->max_group_operations = before + desired;
            timing->max_group_ms = timing->add_ms + timing->remove_ms;
        }
        if (progress && before + desired) progress(before + desired, before + desired);
    }
    if (timing) {
        timing->active_roots = state.active();
        if (!recursive_safe || (desired && !timing->active_roots)) timing->backend = "polling";
        timing->span_ms = elapsed(start);
    }
    detail::task_checkpoint(control);
#else
    (void)root; (void)recursive_safe;
    if (!impl_->watcher) {
        impl_->watcher = std::make_unique<QFileSystemWatcher>();
        QObject::connect(impl_->watcher.get(), &QFileSystemWatcher::fileChanged, this, [this] { impl_->notify(); });
        QObject::connect(impl_->watcher.get(), &QFileSystemWatcher::directoryChanged, this, [this] { impl_->notify(); });
    }
    synchronize_metadata_watches(*impl_->watcher, paths, control, timing, progress);
#endif
}
} // namespace diffzilla::gui
