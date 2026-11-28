#include "metadata_probe.hpp"
#include <algorithm>
#include <QSet>
#include <QThread>
#include <chrono>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "../path_inspection.hpp"
#include "../portable_path.hpp"

namespace diffzilla::gui {
namespace {
QString path_text(const std::filesystem::path& path)
{
#ifdef _WIN32
    return QString::fromStdWString(path.native());
#else
    return QString::fromStdString(path.native());
#endif
}
bool linked_metadata_path(const std::filesystem::path& path)
{
#ifdef _WIN32
    if (detail::has_non_reparse_attributes(path)) return false;
#endif
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return true;
#endif
    return std::filesystem::is_symlink(std::filesystem::symlink_status(path));
}
}
void synchronize_metadata_watches(QFileSystemWatcher& watcher, const QStringList& target,
                                  const NativeTaskControl* control, MetadataWatchTiming* timing,
                                  const std::function<void(std::uint64_t, std::uint64_t)>& progress)
{
    Q_ASSERT(watcher.thread() == QThread::currentThread());
    using Clock = std::chrono::steady_clock;
    const auto began = timing ? Clock::now() : Clock::time_point{};
    if (timing) { *timing = {}; timing->backend = "qt-paths"; timing->input_paths = target.size(); }
    detail::task_checkpoint(control);
    QStringList removed, added;
    {
        const auto current = watcher.files() + watcher.directories();
        const QSet<QString> current_set(current.begin(), current.end()), target_set(target.begin(), target.end());
        for (const auto& path : current) if (!target_set.contains(path)) removed.push_back(path);
        for (const auto& path : target) if (!current_set.contains(path)) added.push_back(path);
        if (timing) {
            timing->current_paths = current.size(); timing->target_paths = target.size();
            timing->added_paths = added.size(); timing->removed_paths = removed.size();
        }
    }
    if (timing) timing->plan_ms = std::chrono::duration<double, std::milli>(Clock::now() - began).count();
    std::uint64_t completed = 0;
    const auto total = static_cast<std::uint64_t>(removed.size() + added.size());
    const auto apply = [&](const QStringList& paths, bool removing) {
        for (qsizetype offset = 0; offset < paths.size();) {
            detail::task_checkpoint(control);
            const auto count = std::min(qsizetype{64}, paths.size() - offset);
            const auto started = timing ? Clock::now() : Clock::time_point{};
            if (removing) watcher.removePaths(paths.mid(offset, count));
            else watcher.addPaths(paths.mid(offset, count));
            offset += count; completed += static_cast<std::uint64_t>(count);
            if (timing) {
                const auto elapsed = std::chrono::duration<double, std::milli>(Clock::now() - started).count();
                if (removing) { timing->remove_ms += elapsed; timing->completed_removes += count; }
                else { timing->add_ms += elapsed; timing->completed_adds += count; }
                ++timing->groups; timing->max_group_operations = std::max(timing->max_group_operations, static_cast<std::uint64_t>(count));
                timing->max_group_ms = std::max(timing->max_group_ms, elapsed);
            }
            if (progress) progress(completed, total);
            detail::task_checkpoint(control);
        }
    };
    try { apply(removed, true); apply(added, false); }
    catch (...) {
        if (timing) timing->span_ms = std::chrono::duration<double, std::milli>(Clock::now() - began).count();
        throw;
    }
    if (timing) timing->span_ms = std::chrono::duration<double, std::milli>(Clock::now() - began).count();
}
void check_metadata_root(const std::filesystem::path& root)
{
    for (auto path = root; !path.empty(); path = path.parent_path()) {
        if (linked_metadata_path(path))
            throw ValidationError(("External metadata checks cannot traverse symlinks or reparse points: " + path_text(path)).toUtf8().toStdString());
        if (path == path.parent_path()) break;
    }
}
MetadataProbeState probe_metadata(const ProjectSnapshot& base, const MetadataProbeState& previous, bool force,
                                 const NativeTaskControl* control, SnapshotRefreshStats* statistics,
                                 std::uint64_t* hint_paths_visited)
{
    auto result = previous;
    result.recursive_watch_safe = false;
    if (statistics) *statistics = {};
    if (hint_paths_visited) *hint_paths_visited = 0;
    try {
        detail::task_checkpoint(control);
        const auto& root = base.project().root;
        check_metadata_root(root);
        auto hints = std::make_shared<std::vector<MetadataHint>>();
        QStringList paths{path_text(root)};
        std::size_t visited = 0;
        bool linked_entry = false, hints_unchanged = false;
        const auto observe = [&](const std::filesystem::directory_entry& entry, bool validated) {
            if (++visited > 32768) throw ValidationError("Too many paths to watch for external metadata changes");
            if (!validated && linked_metadata_path(entry.path())) {
                force = true; linked_entry = true; return false;
            }
            const auto logical = detail::logical_path(entry.path());
            if (entry.is_directory()) paths.push_back(path_text(logical));
            else if (entry.is_regular_file() && (entry.path().extension() == ".csv" || entry.path().extension() == ".toml")) {
                paths.push_back(path_text(logical));
                hints->push_back({logical, entry.last_write_time(), entry.file_size()});
            }
            return true;
        };
        const auto complete = [&] {
            // Local failures belong to the settings notice, never the Shared save gate.
            try {
                const auto local = detail::physical_path(root / ".local");
                if (std::filesystem::is_directory(local) && !linked_metadata_path(local)) {
                    paths.push_back(path_text(detail::logical_path(local)));
                    const auto file = local / "diff.toml";
                    if (std::filesystem::exists(file)) {
                        if (!std::filesystem::is_regular_file(file)) force = true;
                        observe(std::filesystem::directory_entry(file), false);
                    }
                }
            } catch (const std::filesystem::filesystem_error&) { force = true; }
            std::ranges::sort(*hints, {}, &MetadataHint::path);
            detail::task_checkpoint(control);
            result.watch_paths = std::move(paths);
            result.recursive_watch_safe = !linked_entry;
            result.hints = hints;
        };
        const auto current = [&]() -> ProjectSnapshot {
            if (force || !previous.hints || !previous.problem.isEmpty()) {
                // Refresh is mandatory for first polls and error retries too.
                // Observe the authoritative preflight rather than walking once
                // for GUI hints and again for native admission. The locked read
                // still enumerates independently after admission/recovery.
                SnapshotRefreshObserver observer{[&](const auto& entry) { observe(entry, true); }, complete};
                return refresh_project_snapshot(base, statistics, control, observer);
            }
            const auto io_root = detail::physical_path(root);
            for (std::filesystem::recursive_directory_iterator it(io_root), end; it != end; ++it) {
                detail::task_checkpoint(control);
                const auto relative = it->path().lexically_relative(io_root);
                const auto component = *relative.begin();
                if (component == ".git" || component == "out" || component == ".local") {
                    if (it->is_directory()) it.disable_recursion_pending();
                    continue;
                }
                if (hint_paths_visited) ++*hint_paths_visited;
                if (!observe(*it, false)) it.disable_recursion_pending();
            }
            complete();
            hints_unchanged = !force && previous.hints && *hints == *previous.hints && previous.problem.isEmpty();
            if (hints_unchanged) { result.hints = previous.hints; return base; }
            return refresh_project_snapshot(base, statistics, control);
        }();
        // An unchanged hint-only poll retains the prior stale digest/problem:
        // base represents the saved model, not the previous external read.
        if (hints_unchanged) return result;
        result.digest = QString::fromUtf8(current.project().digest.data(), static_cast<qsizetype>(current.project().digest.size()));
        result.stale = current.project().digest != base.project().digest;
        result.local_stale = current.project().diff_configuration.local_text() != base.project().diff_configuration.local_text();
        result.local_configuration = current.project().diff_configuration;
        result.local_stale = result.local_stale
            || current.project().diff_configuration.local_problem() != base.project().diff_configuration.local_problem();
        result.problem.clear();
    } catch (const TaskCancelled&) { throw; }
    catch (const std::exception& error) { result.problem = QString::fromUtf8(error.what()); }
    detail::task_checkpoint(control);
    return result;
}
} // namespace diffzilla::gui
