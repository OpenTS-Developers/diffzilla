#pragma once

#include <atomic>
#include <string_view>

namespace diffzilla::diff
{
// Test observer for comparison work as it starts, including work whose result is discarded.
// A test installs one observer at a time and waits for its workers before clearing it.
using ImageComparisonObserver = void (*)(std::string_view path, std::string_view member) noexcept;
inline std::atomic<ImageComparisonObserver> image_comparison_observer{nullptr};

inline void set_image_comparison_observer(ImageComparisonObserver observer) noexcept
{
    image_comparison_observer.store(observer, std::memory_order_release);
}

inline void note_image_comparison(std::string_view path, std::string_view member) noexcept
{
    if (const auto observer = image_comparison_observer.load(std::memory_order_acquire))
        observer(path, member);
}

inline void note_image_comparison_slot(std::string_view slot) noexcept
{
    if (const auto observer = image_comparison_observer.load(std::memory_order_acquire)) {
        // Image runs key each comparison by path, member identity and definition index.
        const auto path_end = slot.find('\0');
        if (path_end == std::string_view::npos)
            return;
        const auto member = slot.substr(path_end + 1);
        const auto member_end = member.find('\0');
        if (member_end != std::string_view::npos)
            observer(slot.substr(0, path_end), member.substr(0, member_end));
    }
}
}
