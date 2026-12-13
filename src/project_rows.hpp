#pragma once
#include "diffzilla/project.hpp"
#include "diffzilla/project_origin.hpp"
#include "diffzilla/task.hpp"

#include <string>
#include <vector>

namespace diffzilla::detail {
// The saved CSV columns of one record, exactly as the project files store them.
std::vector<std::string> saved_row(const Contribution&);
std::vector<std::string> saved_row(const ProjectSymbol&);
std::vector<std::string> saved_row(const ProjectReference&);
// A manifest gate only: it does not change the schema of the records.
bool needs_relocation_targets_version(const Project&, const NativeTaskControl* = nullptr,
                                      const ProjectReference* replacement = nullptr);
// Whether a comparison storage detail lists more indirect call sites than builds before
// comparison-storage-calls allowed. A malformed detail answers false; the proof check refuses it.
bool comparison_storage_needs_calls_feature(std::string_view detail);
// Contributions, symbols and references are saved in these folders and nowhere
// else; every other file holds what is global to the mapping.
bool layout_file(std::string_view path);
// The digest of a project's files without those three families.
std::string layout_free_digest(const ProjectOriginFiles::Map& files, const NativeTaskControl* = nullptr);
}
