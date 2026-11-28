#pragma once
#include "diffzilla/diff_settings.hpp"
namespace diffzilla::detail
{
// An explicit empty list has a saved origin; the default empty list does not.
bool diff_library_paths_are_set(const DiffConfiguration &);
}
