#include "session.hpp"
#include "background_check.hpp"
#include <unordered_map>

namespace diffzilla::gui {
std::vector<DiagnosticEntry> present_check_diagnostics(const Project& project, std::vector<Diagnostic> diagnostics,
                                                      const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (diagnostics.empty()) return {};
    struct Hash {
        using is_transparent = void;
        std::size_t operator()(std::string_view value) const noexcept { return std::hash<std::string_view>{}(value); }
    };
    struct Address { bool found = false; std::optional<Rva> value; };
    std::unordered_map<StableId, Address, Hash, std::equal_to<>> addresses;
    for (const auto& diagnostic : diagnostics) {
        detail::task_checkpoint(control);
        auto id = std::string_view(diagnostic.entity_id);
        for (;;) {
            addresses.try_emplace(std::string(id));
            if (!id.starts_with("anchor:")) break;
            id.remove_prefix(7);
        }
    }
    const auto collect = [&](const auto& records, const auto& address) {
        std::size_t visited = 0;
        for (const auto& record : records) {
            if ((visited++ & 255) == 0) detail::task_checkpoint(control);
            const auto found = addresses.find(record.id);
            if (found != addresses.end() && !found->second.found) found->second = {true, address(record)};
        }
    };
    // Preserve Worker::entity_rva precedence, including known identities with
    // unknown RVAs, before attempting recursive anchor-prefix fallback.
    collect(project.symbols, [](const auto& value) { return value.rva; });
    collect(project.contributions, [](const auto& value) { return std::optional{value.rva}; });
    collect(project.references, [](const auto& value) { return std::optional{value.source}; });
    std::vector<DiagnosticEntry> result; result.reserve(diagnostics.size());
    for (auto& diagnostic : diagnostics) {
        detail::task_checkpoint(control);
        auto id = std::string_view(diagnostic.entity_id);
        std::optional<Rva> address;
        for (;;) {
            const auto found = addresses.find(id);
            if (found != addresses.end() && found->second.found) { address = found->second.value; break; }
            if (!id.starts_with("anchor:")) break;
            id.remove_prefix(7);
        }
        result.push_back({std::move(diagnostic), address});
    }
    detail::task_checkpoint(control);
    return result;
}
std::vector<DiagnosticEntry> run_project_check(const Project& project, const PeImage* image,
                                            std::string_view module, const NativeTaskControl* control)
{
    return present_check_diagnostics(project, check_project(project, module, image, control), control);
}
} // namespace diffzilla::gui
