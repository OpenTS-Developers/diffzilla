#pragma once
#include "diffzilla/project.hpp"
#include <QStringList>
#include <QFileSystemWatcher>
#include <functional>
#include <memory>
#include <vector>

namespace diffzilla::gui {
struct MetadataHint {
    std::filesystem::path path;
    std::filesystem::file_time_type modified;
    std::uintmax_t size = 0;
    bool operator==(const MetadataHint&) const = default;
};
struct MetadataProbeState {
    std::shared_ptr<const std::vector<MetadataHint>> hints;
    QStringList watch_paths;
    QString digest, problem;
    bool stale = false;
    bool recursive_watch_safe = false;
    bool local_stale = false;
    std::optional<DiffConfiguration> local_configuration;
};
struct MetadataWatchTiming {
    QString backend;
    std::uint64_t input_paths = 0, active_roots = 0;
    std::uint32_t native_error = 0;
    std::uint64_t current_paths = 0, target_paths = 0, added_paths = 0, removed_paths = 0;
    std::uint64_t completed_adds = 0, completed_removes = 0, groups = 0, max_group_operations = 0;
    double plan_ms = 0, remove_ms = 0, add_ms = 0, max_group_ms = 0, span_ms = 0;
};
// Caller must own the watcher on the current worker thread. Partial watch-set
// changes after cancellation are reconciled from the actual set on the next call.
void synchronize_metadata_watches(QFileSystemWatcher& watcher, const QStringList& target,
                                  const NativeTaskControl* control = nullptr, MetadataWatchTiming* timing = nullptr,
                                  const std::function<void(std::uint64_t, std::uint64_t)>& progress = {});
void check_metadata_root(const std::filesystem::path& root);
// No editor/Listing/GUI references. Cancellation returns no adoptable state.
MetadataProbeState probe_metadata(const ProjectSnapshot& base, const MetadataProbeState& previous, bool force,
                                 const NativeTaskControl* control = nullptr, SnapshotRefreshStats* statistics = nullptr,
                                 std::uint64_t* hint_paths_visited = nullptr);
} // namespace diffzilla::gui
