#pragma once
#include "diffzilla/image.hpp"

#include <cstdint>
#include <vector>

namespace diffzilla::detail
{
// A relocation-stripped image (IMAGE_FILE_RELOCS_STRIPPED or no directory) records no HIGHLOW fields to require.
bool has_base_relocations(const PeImage&);
// The RVA of each HIGHLOW field, ascending.
std::vector<std::uint32_t> highlow_fields(const PeImage&);
} // namespace diffzilla::detail
