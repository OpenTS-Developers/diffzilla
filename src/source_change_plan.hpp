#pragma once
#include "include_scan.hpp"
#include <set>
#include <stop_token>
namespace diffzilla::build
{
// One unit as the build compiles it: its source and what its cl command line
// says about the search (detail::compile_search).
struct SourceWatchUnit {
    std::string id;
    std::filesystem::path source;
    detail::CompileSearch search;
};
// The files each unit may read, from the conservative include scan. It is an
// observation of the sources when it was made, not a build model: a build of
// the unit is still the user's own approved command.
struct SourceWatchIndex {
    struct Unit {
        std::string id;
        std::filesystem::path source;
        detail::CompileSearch::Pch pch = detail::CompileSearch::Pch::None;
        // The resolved PCH header; units with the same one share a PCH.
        std::string pch_key;
        // Keys (detail::include_scan_key) of the source and the files it may
        // read, of the files before the PCH ends, and of paths whose creation
        // could change either.
        std::set<std::string> inputs, pch_inputs, shadows;
        // False after a macro #include: some inputs are unknown.
        bool complete = true;
    };
    std::vector<Unit> units;
    // Existing directories holding an input or a shadow, for a watcher.
    std::vector<std::filesystem::path> directories;
    // What each file contained when it was scanned, by include_scan_key.
    std::map<std::string, detail::IncludeScanCache::ReadFile> contents;
    // Distinct files read; a header shared by many units is read once.
    std::size_t scanned_files = 0;
};
// Scans every unit. Refusals and a stop request throw std::runtime_error;
// nothing partial is returned.
SourceWatchIndex index_source_watch(const std::vector<SourceWatchUnit>&, std::stop_token = {});
// The files of the index that were written or deleted after the scan read them, by their time and size.
std::vector<std::filesystem::path> changed_since_scan(const SourceWatchIndex&, std::stop_token = {});
struct SourceChangePlan {
    // Units to rebuild in order: those creating a changed PCH come first, then
    // the units using it and the other affected units in index order.
    std::vector<std::string> units;
    // Units using a PCH whose inputs changed, with no unit known to create it.
    // Rebuilding them alone would fail; they need a full build.
    std::vector<std::string> pch_waiting;
    // Incomplete units rebuilt only because a C or C++ source or header
    // matched no unit. Other unmatched files, such as build outputs, do not
    // select them.
    std::vector<std::string> uncertain;
    // Changed paths no unit reads.
    std::vector<std::filesystem::path> unmatched;
};
SourceChangePlan plan_source_changes(const SourceWatchIndex&, const std::vector<std::filesystem::path>& changed);
} // namespace diffzilla::build
