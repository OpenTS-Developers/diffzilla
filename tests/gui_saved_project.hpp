#pragma once
// Reads the saved project while a window may still hold the project lock for a moment.
#include "diffzilla/project.hpp"
#include <chrono>
#include <filesystem>
#include <thread>

namespace diffzilla::testing {
// After an open, an edit or a save, the window checks the saved files on a thread of its own, and that check
// can hold the lock briefly; the window's own reads wait for it, so a test's read waits as well.
inline ProjectSnapshot read_saved_project(const std::filesystem::path& root)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        try { return load_project_snapshot(root); }
        catch (const ProjectBusyError&) {
            if (std::chrono::steady_clock::now() >= deadline) throw;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
}
}
