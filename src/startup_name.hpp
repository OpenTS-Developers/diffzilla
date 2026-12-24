#pragma once
#include <string_view>

namespace diffzilla::detail {
// Watcom gives the function that sets up an object's own variables this name in every object, always as a static. An
// object has at most one, so it is the only name that several symbols of the mapping can have from a names list.
inline bool static_initializer_name(std::string_view name) { return name == "W?.fn_init$n()v"; }
} // namespace diffzilla::detail
