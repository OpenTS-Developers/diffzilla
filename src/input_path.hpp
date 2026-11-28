#pragma once

#include "diffzilla/task.hpp"
#include "portable_path.hpp"

namespace diffzilla::detail
{
// Input paths may follow links. Resolve each link before a following parent
// component; lexical normalization would choose a different file. Call only
// from an input/build worker, not from a GUI selection or metadata lookup.
// This does not pin filesystem objects or authorize execution.
inline std::filesystem::path ordered_input_path(const std::filesystem::path& input, std::stop_token stop = {})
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
} // namespace diffzilla::detail
