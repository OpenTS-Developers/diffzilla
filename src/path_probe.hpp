#pragma once
#include <atomic>
#include <filesystem>

namespace diffzilla::detail {
// Tests can observe and stop filesystem probes before any operating-system call.
// End an observation only after its workers have finished.
using PathProbeObserver = void (*)(const std::filesystem::path&);
inline std::atomic<PathProbeObserver> path_probe_observer{nullptr};
inline void note_path_probe(const std::filesystem::path& path)
{
    if (const auto observer = path_probe_observer.load(std::memory_order_acquire)) observer(path);
}
}
