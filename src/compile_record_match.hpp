#pragma once
#include "build_settings.hpp"
#include "compile_records.hpp"
namespace diffzilla::build
{
enum class CompileMatchKind { Exact, SourceOnly, Conflict, Unrelated, Unavailable };
struct CompileRecordMatch {
    std::size_t index = 0;
    CompileMatchKind kind = CompileMatchKind::Unrelated;
    std::string problem;
};
struct CompileRecordMatches {
    ResolvedBuildUnit unit;
    std::vector<CompileRecordMatch> records;
    bool complete = true;
    // Missing output evidence or unavailable paths can conceal another configuration.
    std::optional<std::size_t> unique_exact;
};
struct CompileMatchLimits {
    std::size_t retained_bytes = 64 * 1024 * 1024;
    std::size_t resolved_paths = 32768;
};
// Explicit worker-side path comparison. Records/configurations are never
// deduplicated, options are not parsed, and no files are read as source/object
// contents. A unique match is navigation evidence, never execution approval.
CompileRecordMatches match_compile_records(const CompileDatabase&, ResolvedBuildUnit,
                                           const NativeTaskControl* = nullptr, CompileMatchLimits = {});
} // namespace diffzilla::build
