#pragma once
#include "diffzilla/project_read.hpp"
#include <map>
#include <string>
#include <string_view>

namespace diffzilla
{
// Package manifest marker for COFF sections named by reviewed grouped names.
inline constexpr unsigned grouped_section_version = 1;

// Reserved evidence kinds grouped-section-v*; only v1 is supported, under
// schema 3 and required feature grouped-section-names = 1.
bool is_grouped_section_evidence_kind(std::string_view) noexcept;

struct GroupedSectionName {
    StableId evidence_id, contribution_id;
    std::string name; // For example .CRT$XCU; its base before '$' is the logical section's base.
};
struct GroupedSectionNames {
    // Keyed by contribution ID; at most one name per contribution.
    std::map<StableId, GroupedSectionName, std::less<>> names;
    std::size_t visited_records = 0;
};
struct GroupedSectionLimits {
    std::size_t names = 1000000, visited_records = 64000000;
};
// Validates and indexes every grouped-section record. A contribution without a
// record keeps its logical section name. Names are mapping knowledge: the suffix
// orders contributions inside the linked base section, as MSVC does for
// .CRT$XC* initializers, so it is never inferred from addresses.
GroupedSectionNames grouped_section_names(const Project&, GroupedSectionLimits = {},
                                          const NativeTaskControl* = nullptr);
GroupedSectionNames grouped_section_names(const ProjectReadView&, GroupedSectionLimits = {},
                                          const NativeTaskControl* = nullptr);
// The text before the first '$', or the whole name.
std::string_view grouped_section_base(std::string_view) noexcept;
} // namespace diffzilla
