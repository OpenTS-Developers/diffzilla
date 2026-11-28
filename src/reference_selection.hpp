#pragma once

#include "diffzilla/project_read.hpp"
#include "diffzilla/reference.hpp"

namespace diffzilla::detail {

// Internal selection receipt. Pointers borrow the project until its reference
// vector changes. Missing IDs remain null so callers validate in input order.
struct ExplicitReferenceSelection {
    std::vector<ProjectReference*> records;
    std::size_t reference_records_examined = 0;
    std::size_t requested_ids_examined = 0;
};

ExplicitReferenceSelection select_explicit_references(Project& project, const std::vector<StableId>& ids);
// decide_references for explicit IDs over a retained read view: the same
// refusals, returning one replacement per reference whose state changes.
std::vector<ProjectReference> decided_references(const ProjectReadView& model, const std::vector<StableId>& ids,
                                                 ReferenceState state);

// How many steps binders in this process have taken while looking for a sized
// ownerless symbol that holds an address, for tests.
std::uint64_t sized_symbol_steps() noexcept;

} // namespace diffzilla::detail
