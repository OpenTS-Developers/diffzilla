#pragma once

#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"

#include <algorithm>

// An edit in a section with a claim needs the original image. These add a claim that the edit has nothing to do with.
namespace diffzilla::testing {
inline Operation unrelated_claim(const PeImage& image, StableId section, Rva start, std::uint32_t size = 4)
{
    ClaimPatch patch;
    patch.section = std::move(section); patch.start = start; patch.end = std::uint64_t{start.value} + size;
    patch.reason = "Unknown bytes";
    patch.content = std::ranges::any_of(image.read(start, size), [](auto byte) { return byte != std::byte{}; })
        ? ClaimContent::NonzeroInitialized : ClaimContent::ZeroBss;
    return ClaimOperation{"claim-" + std::to_string(start.value), EditMode::Add, std::move(patch)};
}
inline void save_claims(const std::filesystem::path& project, const PeImage& image, const std::vector<Operation>& claims)
{
    const auto snapshot = load_project_snapshot(project);
    ProjectEditor editor(snapshot);
    (void)apply_operations(editor, claims, "Add claims", std::nullopt, &image);
    (void)commit_project_changes(snapshot, editor.prepare_save("Add claims"));
}
} // namespace diffzilla::testing
