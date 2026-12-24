#include "source_change_plan.hpp"
#include <algorithm>
#include <map>
#include <stdexcept>
namespace diffzilla::build
{
using detail::include_scan_key;
namespace
{
// A file an unknown #include might name.
bool c_family(const std::filesystem::path& path)
{
    static const std::set<std::string> extensions{".c",   ".cc",  ".cpp", ".cxx", ".h",   ".hh",
                                                  ".hpp", ".hxx", ".inl", ".ipp", ".tlh", ".tli"};
    return extensions.contains(include_scan_key(path.extension()));
}
} // namespace
SourceWatchIndex index_source_watch(const std::vector<SourceWatchUnit>& units, std::stop_token stop)
{
    SourceWatchIndex out;
    std::set<std::string> directories;
    detail::IncludeScanCache cache;
    const auto watch = [&](const std::filesystem::path& path) {
        const auto parent = path.parent_path();
        std::error_code error;
        if (std::filesystem::is_directory(parent, error) && directories.insert(include_scan_key(parent)).second)
            out.directories.push_back(parent);
    };
    for (const auto& unit : units) {
        if (stop.stop_requested()) throw std::runtime_error("The source scan was cancelled");
        if (!unit.source.is_absolute()) throw std::runtime_error("Unit " + unit.id + " has no absolute source path");
        SourceWatchIndex::Unit row{unit.id, unit.source.lexically_normal(), unit.search.pch};
        const auto closure =
            detail::include_closure(row.source, unit.search.forced_includes, unit.search.directories, out.scanned_files, {},
                                    &cache);
        row.inputs.insert(include_scan_key(row.source));
        watch(row.source);
        for (const auto& file : closure.files) {
            row.inputs.insert(include_scan_key(file));
            watch(file);
        }
        for (const auto& path : closure.shadows) {
            row.shadows.insert(include_scan_key(path));
            watch(path);
        }
        row.complete = !closure.macro_include;
        if (row.pch != detail::CompileSearch::Pch::None) {
            if (unit.search.pch_header.empty()) {
                // Through #pragma hdrstop: any input may come before it.
                row.pch_inputs = row.inputs;
                row.pch_key = "hdrstop:" + include_scan_key(row.source);
            } else {
                // The header as a quoted include of the source, then what it includes.
                std::vector<std::filesystem::path> tried;
                const std::filesystem::path name(std::u8string(unit.search.pch_header.begin(), unit.search.pch_header.end()));
                const auto header =
                    detail::find_include(name, row.source, row.source, unit.search.directories, true, tried, &cache);
                for (const auto& path : tried) row.pch_inputs.insert(include_scan_key(path));
                if (header) {
                    row.pch_key = include_scan_key(*header);
                    row.pch_inputs.insert(row.pch_key);
                    const auto pch =
                        detail::include_closure(*header, {}, unit.search.directories, out.scanned_files, row.source, &cache);
                    for (const auto& file : pch.files) row.pch_inputs.insert(include_scan_key(file));
                    for (const auto& path : pch.shadows) row.pch_inputs.insert(include_scan_key(path));
                } else row.pch_key = "missing:" + include_scan_key(row.source);
            }
        }
        out.units.push_back(std::move(row));
    }
    out.contents = cache.contents();
    return out;
}
std::vector<std::filesystem::path> changed_since_scan(const SourceWatchIndex& index, std::stop_token stop)
{
    std::vector<std::filesystem::path> out;
    for (const auto& [key, file] : index.contents) {
        if (stop.stop_requested()) break;
        std::error_code time_error, size_error;
        const auto written = std::filesystem::last_write_time(file.path, time_error);
        const auto size = std::filesystem::file_size(file.path, size_error);
        if (time_error || size_error || written != file.written || size != file.content.size) out.push_back(file.path);
    }
    return out;
}
SourceChangePlan plan_source_changes(const SourceWatchIndex& index, const std::vector<std::filesystem::path>& changed)
{
    SourceChangePlan out;
    std::set<std::string> keys;
    for (const auto& path : changed) keys.insert(include_scan_key(path));
    const auto touches = [&](const std::set<std::string>& files) {
        return std::ranges::any_of(keys, [&](const std::string& key) { return files.contains(key); });
    };
    std::set<std::string> matched;
    for (const auto& unit : index.units)
        for (const auto* files : {&unit.inputs, &unit.shadows})
            for (const auto& key : keys)
                if (files->contains(key)) matched.insert(key);
    for (const auto& path : changed)
        if (!matched.contains(include_scan_key(path))) out.unmatched.push_back(path);
    // PCHs whose inputs changed, and whether a unit creates each.
    std::map<std::string, bool> changed_pch;
    for (const auto& unit : index.units)
        if (unit.pch != detail::CompileSearch::Pch::None && touches(unit.pch_inputs)) {
            auto& created = changed_pch[unit.pch_key];
            created = created || unit.pch == detail::CompileSearch::Pch::Creates;
        }
    std::set<std::string> chosen;
    const auto choose = [&](const SourceWatchIndex::Unit& unit) {
        if (chosen.insert(unit.id).second) out.units.push_back(unit.id);
    };
    for (const auto& unit : index.units)
        if (unit.pch == detail::CompileSearch::Pch::Creates && changed_pch.contains(unit.pch_key)) choose(unit);
    for (const auto& unit : index.units) {
        const auto pch = changed_pch.find(unit.pch_key);
        if (unit.pch == detail::CompileSearch::Pch::Uses && pch != changed_pch.end()) {
            if (pch->second) choose(unit);
            else out.pch_waiting.push_back(unit.id);
        } else if (touches(unit.inputs) || touches(unit.shadows)) choose(unit);
    }
    if (std::ranges::any_of(out.unmatched, c_family))
        for (const auto& unit : index.units)
            if (!unit.complete && !chosen.contains(unit.id) &&
                std::ranges::find(out.pch_waiting, unit.id) == out.pch_waiting.end()) {
                choose(unit);
                out.uncertain.push_back(unit.id);
            }
    return out;
}
} // namespace diffzilla::build
