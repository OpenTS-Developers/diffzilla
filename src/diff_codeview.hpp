#pragma once
#include "diffzilla/diff.hpp"

namespace diffzilla::diff
{
// Private immutable overlay; Object copies share this state and raw backing.
struct ObjectDebugEvidence {
    DebugTypes types;
    std::string identity;
    std::size_t retained = 0;
};
// Reads the object's CodeView 5 debug records: type sizes from a signature-2
// .debug$T, and each S_LDATA32_ST/S_GDATA32_ST record joined to its COFF
// definition through its SECREL relocation. Never throws ValidationError: an
// unsupported or malformed stream yields DebugTypeSource::Unsupported.
DebugTypes read_object_debug_types(const Object&, const NativeTaskControl* = nullptr,
    std::size_t retained_limit = 64 * 1024 * 1024);
// How many times with_type_server read the types rather than reuse them for the same object, PDB and allowance.
std::uint64_t type_server_read_passes() noexcept;
} // namespace diffzilla::diff
