#pragma once
// Tests count reads of compiler outputs (objects, libraries, PDB files) through
// this hook, to show that a step reads them no more often than it should.
// Nothing sets it in normal runs, so each read costs one atomic load.
//
// What it counts:
// - Capture attempts. The event comes just before the file is opened, so a
//   missing or refused file still counts once.
// - Reads made by this process only. Reads made inside an external process,
//   such as a compiler, are outside it.
// - Content reads only. Existence, size and timestamp checks are not counted.
//
// How to observe:
// - One observation scope at a time. Scopes must not overlap: they share this
//   one slot, so a second scope would replace or clear the first one's observer.
// - End a scope only after every worker it started has finished. Clearing the
//   observer does not wait for a call already in progress, so a late event could
//   land in the next scope.
#include <atomic>
#include <filesystem>

namespace diffzilla::detail
{
enum class OutputRead {
    Object,        // load_coff and other reads of a compiler object
    Library,       // load_archive
    Pdb,           // load_pdb_types
    CacheEvidence, // a report cache key hashing an object, library or PDB file
};
// Called on the reading thread, just before the file is opened or read. It must
// be safe to call from several threads at once.
using OutputReadObserver = void (*)(OutputRead kind, const std::filesystem::path& path);

inline std::atomic<OutputReadObserver> output_read_observer{nullptr};

// For tests only. Pass nullptr to stop counting.
inline void set_output_read_observer(OutputReadObserver observer) noexcept
{
    output_read_observer.store(observer, std::memory_order_release);
}

inline void note_output_read(OutputRead kind, const std::filesystem::path& path)
{
    if (const auto observer = output_read_observer.load(std::memory_order_acquire))
        observer(kind, path);
}
} // namespace diffzilla::detail
