#pragma once
#include "diffzilla/operations.hpp"
#include "diffzilla/project_read.hpp"
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla
{
// Reserved evidence kinds library-module-v*; only v1 is supported, under
// schema 3 and required feature library-modules = 1.
bool is_library_module_evidence_kind(std::string_view) noexcept;

// A module that came from a static library (plan 6.5), such as the CRT, a
// sound library or a DirectX helper, instead of a project translation unit.
struct LibraryModule {
    StableId evidence_id, module_id;
    std::string archive; // Library file name, for example LIBCMT.LIB.
    std::string member;  // Archive member name; empty selects the module's object file name.
};
struct LibraryModules {
    std::map<StableId, LibraryModule, std::less<>> modules; // By module ID.
    std::size_t visited_records = 0;
};
struct LibraryModuleLimits {
    std::size_t modules = 100000, visited_records = 64000000;
};
// Validates and indexes every library-module record: an existing module, at
// most one record per module, a plain .lib file name and a printable member.
LibraryModules library_modules(const Project&, LibraryModuleLimits = {}, const NativeTaskControl* = nullptr);
LibraryModules library_modules(const ProjectReadView&, LibraryModuleLimits = {}, const NativeTaskControl* = nullptr);
// The archive member selector for a library module: its recorded member, or
// the file name of the module's object path.
std::string library_member_selector(const LibraryModule&, std::string_view object_path);
// A member chosen from a captured archive: the archive's file name and digest,
// its member count, the chosen index and the selector that names it (the
// member name, or id:IDENTITY when the name repeats).
struct LibraryMemberChoice {
    std::string archive, archive_sha256, selector;
    std::size_t members = 0, member = 0;
};
// The reviewed edit that records a module's library: a source row for the
// captured archive (one with the same label, digest and member count is reused)
// and one library-module-v1 record whose provenance is the chosen member. A
// module's existing record is replaced.
std::vector<Operation> library_module_operations(const Project&, const StableId& module, const LibraryMemberChoice&);
// Removes the module's library record; empty when it has none.
std::vector<Operation> remove_library_module_operations(const Project&, const StableId& module);
} // namespace diffzilla
