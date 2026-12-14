#pragma once

#include "diffzilla/task.hpp"
#include "portable_path.hpp"
#include <map>

namespace diffzilla::detail
{
// While one is active on a thread, ordered_input_path resolves each absolute path once and gives the same answer for
// it again. Create one for the work of one comparison step: links or folders that change during it are read at the
// next step.
class InputPathMemo
{
  public:
    InputPathMemo() noexcept : previous_(active_) { active_ = this; }
    ~InputPathMemo() { active_ = previous_; }
    InputPathMemo(const InputPathMemo&) = delete;
    InputPathMemo& operator=(const InputPathMemo&) = delete;
    static InputPathMemo* active() noexcept { return active_; }
    std::map<std::filesystem::path::string_type, std::filesystem::path> paths;

  private:
    InputPathMemo* previous_;
    static inline thread_local InputPathMemo* active_ = nullptr;
};
// Input paths may follow links. Resolve each link before a following parent
// component; lexical normalization would choose a different file. Call only
// from an input/build worker, not from a GUI selection or metadata lookup.
// This does not pin filesystem objects or authorize execution.
inline std::filesystem::path resolve_ordered_input_path(const std::filesystem::path& input, std::stop_token stop = {})
{
    namespace fs = std::filesystem;
    const auto checkpoint = [&] {
        if (stop.stop_requested())
            throw TaskCancelled{};
    };
    checkpoint();
    if (input.empty() || input.native().size() > 65536 ||
        input.native().find(fs::path::value_type{}) != fs::path::string_type::npos)
        throw ValidationError("Input path is empty, oversized or contains NUL");
    auto path = logical_path(input);
    if (!path.is_absolute()) {
        if (path.has_root_name() || path.has_root_directory())
            throw ValidationError("Input path has an ambiguous relative root");
        path = fs::current_path() / path;
    }
    auto result = path.root_path();
    const auto relative = path.relative_path();
    std::size_t components = 0;
    for (auto item = relative.begin(); item != relative.end(); ++item) {
        checkpoint();
        if (++components > 4096)
            throw ValidationError("Input path component limit exceeded");
        if (*item == "." || item->empty())
            continue;
        if (*item == "..") {
            if (result != result.root_path())
                result = result.parent_path();
            continue;
        }
        std::error_code error;
        // Each candidate is already free of dot components, so physical_path's
        // extended-length conversion cannot erase a pending link traversal.
        result = logical_path(fs::weakly_canonical(physical_path(result / *item), error));
        if (error)
            throw ValidationError("Cannot resolve input path: " + error.message());
        auto next = item;
        ++next;
        if (next != relative.end()) {
            const auto status = fs::status(physical_path(result), error);
            if (error != std::errc::no_such_file_or_directory &&
                (error || (fs::exists(status) && !fs::is_directory(status))))
                throw ValidationError("Input path traverses a non-directory or unavailable component");
        }
    }
    checkpoint();
    return result;
}
inline std::filesystem::path ordered_input_path(const std::filesystem::path& input, std::stop_token stop = {})
{
    auto* const memo = InputPathMemo::active();
    if (!memo || !input.is_absolute()) return resolve_ordered_input_path(input, stop);
    if (stop.stop_requested()) throw TaskCancelled{};
    if (const auto found = memo->paths.find(input.native()); found != memo->paths.end()) return found->second;
    auto result = resolve_ordered_input_path(input, stop);
    if (memo->paths.size() < 65536) memo->paths.emplace(input.native(), result);
    return result;
}
} // namespace diffzilla::detail
