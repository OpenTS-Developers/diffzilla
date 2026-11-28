#pragma once

#include "diffzilla/project.hpp"

namespace diffzilla::detail {

// Shared local binding checks. Callers validate project structure and resolve
// stable identities first; this operation retains the bounded ExportPlan
// protocol's state, source-span, intended-address and signed-addend checks.
void require_rebindable_reference(const ProjectReference& reference);
ProjectReference rebind_reference_record(const ProjectReference& reference, std::string_view selected,
                                         std::optional<TargetValue> previous, std::optional<TargetValue> next);

} // namespace diffzilla::detail
