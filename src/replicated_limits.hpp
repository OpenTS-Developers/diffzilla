#pragma once
#include "diffzilla/project_read.hpp"
#include <cstddef>
#include <optional>

namespace diffzilla::detail
{
// The bytes a read of the mapping's replicated records may keep under the default limits, as replicated_definitions
// works it out for this mapping.
std::size_t replicated_byte_limit(const ProjectReadView&);
// Tests set a lower default byte limit for every replicated read; nullopt brings back the usual one.
void set_replicated_byte_limit_for_testing(std::optional<std::size_t>) noexcept;
} // namespace diffzilla::detail
