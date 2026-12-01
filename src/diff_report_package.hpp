#pragma once
#include "diff_report_project.hpp"
#include "diffzilla/diff_package.hpp"

namespace diffzilla::diff
{
// No project is loaded. The optional image verifies captured original backing;
// absent image geometry/file offsets remain unknown, not inferred from COFF.
// Explicit configuration supplies listed masks/policy and "not in the original"
// marks only; paths, pairs, ignores and comparison preferences are never inherited. Only selected captured IDs
// anchor symbol masks; unknown/secondary IDs remain unavailable in that scope.
ProjectReport package_report(const Package&, ProjectReportOptions = {}, const PeImage* = nullptr,
                             const NativeTaskControl* = nullptr, const DiffConfiguration* mask_configuration = nullptr);
} // namespace diffzilla::diff
