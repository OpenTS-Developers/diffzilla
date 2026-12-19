#include "build_version.hpp"
#include "build_info.hpp"

namespace diffzilla {
const char* build_version() { return version_text; }
const char* build_commit() { return full_commit; }
const char* build_date() { return build_day; }
}
