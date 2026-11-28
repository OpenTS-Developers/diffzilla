#pragma once

#include "diffzilla/project.hpp"

#include <optional>
#include <set>

namespace diffzilla {

struct SplitRequest {
    StableId contribution_id;
    Rva at;
    StableId tail_id;
    StableId section_id;
};

struct SectionSplitRequest {
    StableId section_id;
    Rva at;
    StableId tail_id;
    std::string name;
};

struct AllocationConflicts {
    std::set<std::pair<StableId, StableId>> overlaps;
    std::set<StableId> crossings;
};

struct AllocationGap {
    StableId section_id;
    Rva start;
    std::uint64_t end = 0;
    bool conflict = false;
    StableId first_id;
    StableId second_id;
};

// An identity derived from the image digest, suffixed until it is unused.
StableId fresh_id(const Project& project, std::string_view kind, std::string_view key);

/// <summary>
/// Adds an allocation and returns its identity, deriving one when the record
/// carries none. Refuses an unknown module or section and an empty extent;
/// overlaps and section crossings are a whole-group decision.
/// </summary>
StableId create_contribution(Project& project, Contribution record);

/// <summary>
/// Replaces an allocation's editable fields, keeping its identity. Refuses an
/// extent that no longer holds an owned symbol or reference field.
/// </summary>
void update_contribution(Project& project, const Contribution& replacement);

/// <summary>
/// Splits an allocation at an address and returns the tail's identity. The head
/// keeps the identity and everything before the address; symbols and reference
/// fields at or after it move to the tail. A reference field straddling the
/// address is refused, as is a tail no single logical section contains unless
/// the request names one.
/// </summary>
StableId split_contribution(Project& project, const SplitRequest& request);

/// <summary>
/// Folds an immediately following allocation into the first one, preserving its
/// symbols, its owned reference fields and the destination of bindings to its
/// anchor. Refuses allocations that are not adjacent or differ in module,
/// logical section or storage kind.
/// </summary>
void merge_contributions(Project& project, std::string_view id, std::string_view next_id);

/// <summary>
/// Adds a symbol and returns its identity, deriving one from its name and
/// address when the record carries none. Refuses an unnamed symbol, an unknown
/// allocation or type, and an address outside the allocation it declares.
/// </summary>
StableId create_symbol(Project& project, ProjectSymbol record);

/// <summary>
/// Replaces a symbol's editable fields, keeping its identity. It refuses what
/// creation refuses, and a local binding that would leave an accepted reference
/// in another module pointing at it.
/// </summary>
void update_symbol(Project& project, const ProjectSymbol& replacement);

/// <summary>
/// Removes the stored diagnostics naming a record and empties the evidence and
/// alias cells pointing at it, so the record can be removed without leaving a
/// dangling pointer behind. The evidence and alias rows themselves are kept.
/// </summary>
void release_record(Project& project, std::string_view id);

// Each removal releases the record first and refuses while anything still owns it.
void remove_contribution(Project& project, std::string_view id);
void remove_symbol(Project& project, std::string_view id);
void remove_module(Project& project, std::string_view id);

/// <summary>
/// Splits a logical section at an address and returns the tail's identity.
/// Allocations starting at or after it move to the tail; one straddling the
/// address stays in the head and then crosses its boundary.
/// </summary>
StableId split_section(Project& project, const SectionSplitRequest& request);

// Every overlapping pair and every allocation outside its logical section.
AllocationConflicts allocation_conflicts(const Project& project);

/// <summary>
/// Refuses the first overlap or section crossing an edited project has and its
/// original did not. A conflict is allowed when one of the allocations involved
/// is listed as deliberate. Run this once for a complete edit group, so an
/// intermediate state inside the group is never judged.
/// </summary>
void check_allocation_conflicts(const AllocationConflicts& before, const Project& after,
                                const std::vector<StableId>& deliberate = {});

/// <summary>
/// check_allocation_conflicts(allocation_conflicts(before), after, deliberate)
/// without enumerating conflicts the group cannot have changed: with unchanged
/// logical sections, only added or moved/resized/reassigned allocations can
/// newly cross a section or overlap. Changed sections use the complete check.
/// </summary>
void check_allocation_changes(const Project& before, const Project& after,
                              const std::vector<StableId>& deliberate = {});

// Unowned spans per logical section, followed by one entry per overlapping pair.
std::vector<AllocationGap> allocation_gaps(const Project& project);

struct AllocationGapFilter {
    StableId section_id;          // empty: every section
    std::optional<bool> conflict; // unowned spans only, conflicts only, or both
};
struct AllocationGapPage {
    std::uint64_t total = 0;
    std::vector<AllocationGap> entries;
};
// One page of allocation_gaps' filtered order with its exact total. Overlapping
// pairs are counted without enumeration; only the page is materialized.
AllocationGapPage allocation_gap_page(const Project& project, const AllocationGapFilter& filter,
                                      std::uint64_t offset, std::size_t limit);

} // namespace diffzilla
