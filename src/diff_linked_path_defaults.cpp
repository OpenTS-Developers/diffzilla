#include "diff_linked_workbench.hpp"
#include "input_path.hpp"
#include "input_path_metadata.hpp"
#include <algorithm>
namespace diffzilla::diff
{
namespace
{
std::string encoded_path(const std::filesystem::path& path)
{
    const auto text = path.generic_u8string();
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}
std::optional<std::filesystem::path> suffix(const std::filesystem::path& path, const std::filesystem::path& root)
{
    auto p = path.begin();
    for (auto r = root.begin(); r != root.end(); ++r) {
        if (r->empty())
            continue;
        if (p == path.end() || *p != *r)
            return {};
        ++p;
    }
    std::filesystem::path relative;
    for (; p != path.end(); ++p)
        relative /= *p;
    return relative.empty() ? std::nullopt : std::optional(relative);
}
std::filesystem::path relative_path(std::filesystem::path path, const std::filesystem::path& root)
{
#ifdef _WIN32
    const auto a = path.root_name().native(), b = root.root_name().native();
    if (CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) ==
        CSTR_EQUAL) {
        auto adjusted = root.root_name() / path.root_directory();
        adjusted /= path.relative_path();
        path = std::move(adjusted);
    }
#endif
    return path.lexically_relative(root);
}
} // namespace
DiffLinkedSettings linked_path_defaults(const ProjectReadView& public_model, const LinkedWorkbenchPaths& public_paths,
                                        const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    for (const auto* p : {&public_paths.image, &public_paths.map, &public_paths.inputs, &public_paths.resource_inputs})
        if (p->native().size() > 65536 || p->native().find(std::filesystem::path::value_type{}) != p->native().npos)
            throw ValidationError("Linked default path is oversized or contains NUL");
    const auto model = public_model;
    const auto paths = public_paths;
    if (!model.root().is_absolute())
        throw ValidationError("Linked defaults require an absolute project root");
    detail::task_progress(control, "linked-default-paths-sealed", 0, 4);
    const auto root = resolve_settings_path(model.root(), model.diff_configuration().rebuilt_root());
    const auto physical_root = detail::ordered_input_path(root, control ? control->stop_token : std::stop_token{});
    const auto normalized = root.lexically_normal();
    bool normalized_safe = false;
    try {
        normalized_safe =
            detail::ordered_input_path(normalized, control ? control->stop_token : std::stop_token{}) == physical_root;
    } catch (const ValidationError&) { /* A lexical shortcut may traverse a different non-directory. */
    }
    const auto convert = [&](const std::filesystem::path& selected) {
        if (selected.empty())
            return std::string{};
        detail::task_checkpoint(control);
        const auto absolute = detail::absolute_input_selection(selected);
        const auto physical = detail::ordered_input_path(absolute, control ? control->stop_token : std::stop_token{});
        const auto inside = relative_path(physical, physical_root);
        if (inside.empty() || inside.is_absolute() || inside.has_root_name() || *inside.begin() == "..")
            return settings_path(encoded_path(absolute), DiffSettingsFile::ThisMachine);
        auto relative = suffix(absolute, root);
        if (!relative && normalized_safe)
            relative = suffix(absolute, normalized);
        if (!relative)
            relative = relative_path(absolute, physical_root);
        if (relative->empty() || relative->is_absolute() || relative->has_root_name())
            throw ValidationError("Selected output cannot be stored relative to the rebuilt root");
        const auto roundtrip =
            detail::ordered_input_path(resolve_settings_path(root, encoded_path(*relative)), control ? control->stop_token : std::stop_token{});
        if (roundtrip != physical) {
            std::error_code error;
            if (!std::filesystem::equivalent(detail::physical_path(roundtrip), detail::physical_path(physical),
                                             error) ||
                error)
                throw ValidationError("Relative linked defaults would select another output");
        }
        return encoded_path(*relative);
    };
    DiffLinkedSettings result{convert(paths.image), convert(paths.map), convert(paths.inputs),
                              convert(paths.resource_inputs)};
    for (const auto* value : {&result.image_path, &result.map_path, &result.inputs_path, &result.resource_inputs_path})
        if (!value->empty()) (void)settings_path(*value, DiffSettingsFile::ThisMachine);
    detail::task_checkpoint(control);
    return result;
}
} // namespace diffzilla::diff
