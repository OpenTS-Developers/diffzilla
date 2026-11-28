#pragma once
#include "diffzilla/diff_report.hpp"
namespace diffzilla::diff::report_detail
{
// Called with transformed geometry only after the original samples and every
// exclusion were validated. Public raw aggregation keeps its admission rules.
ReportTotals aggregate_geometry(std::span<const ReportSample>, ReportLimits, const NativeTaskControl*,
                                bool allow_empty_target);
} // namespace diffzilla::diff::report_detail
