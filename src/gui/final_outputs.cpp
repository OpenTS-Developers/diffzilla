#include "final_outputs.hpp"
#include <chrono>
#include <cwctype>
#include <map>
#include <mutex>

namespace diffzilla::gui
{
namespace
{
using Clock = std::chrono::steady_clock;
using FileTime = std::filesystem::file_time_type;
constexpr std::chrono::minutes final_for{1};
struct FinalOutput
{
    FileTime written{};
    std::uintmax_t size = 0;
    Clock::time_point marked{};
};
std::mutex final_mutex;
std::map<std::filesystem::path::string_type, FinalOutput> final_outputs;

// The build command and the readers can spell the same file differently: separators, and on Windows the case.
std::filesystem::path::string_type key(const std::filesystem::path& path)
{
    auto text = path.lexically_normal().native();
#ifdef _WIN32
    for (auto& c : text)
        c = static_cast<wchar_t>(std::towlower(c));
#endif
    return text;
}
} // namespace

void mark_outputs_final(std::span<const std::filesystem::path> files)
{
    const auto now = Clock::now();
    std::lock_guard lock(final_mutex);
    std::erase_if(final_outputs, [&](const auto& entry) { return now - entry.second.marked > final_for; });
    for (const auto& path : files) {
        std::error_code error;
        const auto written = std::filesystem::last_write_time(path, error);
        const auto size = error ? 0 : std::filesystem::file_size(path, error);
        if (!error)
            final_outputs.insert_or_assign(key(path), FinalOutput{written, size, now});
    }
}
bool is_final_output(const std::filesystem::path& path, FileTime written, std::uintmax_t size)
{
    std::lock_guard lock(final_mutex);
    if (final_outputs.empty())
        return false;
    const auto at = final_outputs.find(key(path));
    return at != final_outputs.end() && at->second.written == written && at->second.size == size &&
           Clock::now() - at->second.marked <= final_for;
}
} // namespace diffzilla::gui
