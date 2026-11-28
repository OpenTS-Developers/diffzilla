#pragma once

#include "diffzilla/project.hpp"

namespace diffzilla {

struct SeedSummary {
    std::size_t symbols = 0;
    std::size_t sections_added = 0;
    std::size_t sections_changed = 0;
};

// Identities are a function of the image digest, so repeating a seed reproduces them.
StableId derived_id(std::string_view image_sha256, std::string_view kind, std::string_view key);

/// <summary>
/// Builds an unsaved project holding the image identity and one logical section
/// per placed PE section. It owns no module, allocation, or symbol.
/// </summary>
Project create_project(const PeImage& image, std::string_view name, std::string_view image_name);

/// <summary>
/// Adds the import address table as a logical section and one external symbol
/// per distinct known import slot, with a source and evidence row for each.
/// Exact agreeing aliases share that symbol. Unavailable or conflicting names
/// and overlapping/out-of-table slots are refused before edits. Intended for
/// one `ProjectEditor::apply` group. Refuses an image that does not match the
/// project, an image without imports, and a table any existing record claims.
/// </summary>
SeedSummary seed_imports(Project& project, const PeImage& image);

} // namespace diffzilla
