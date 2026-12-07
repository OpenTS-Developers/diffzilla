#pragma once

#include "diffzilla/project.hpp"

namespace diffzilla::detail {

void validate_symbol_lead_image(const ProjectSymbol&, const PeImage&);
void validate_symbol_leads(const Project&, const NativeTaskControl*);

} // namespace diffzilla::detail
