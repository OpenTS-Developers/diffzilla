#pragma once

#include "diffzilla/project.hpp"
#include "diffzilla/project_read.hpp"

#include <memory>

namespace diffzilla {

struct ReferenceBinding {
    StableId target_id;
    std::int64_t addend = 0;
};

/// <summary>
/// Chooses the anchor a discovered reference binds to. It indexes a project
/// once and must not outlive it. Built from a read view, it keeps that view.
/// </summary>
class ReferenceBinder {
public:
    explicit ReferenceBinder(const Project& project);
    explicit ReferenceBinder(ProjectReadView model);
    ~ReferenceBinder();
    ReferenceBinder(const ReferenceBinder&) = delete;
    ReferenceBinder& operator=(const ReferenceBinder&) = delete;

    // The nearest preceding symbol inside the allocation owning the address,
    // its anchor when no symbol precedes it, an unowned symbol at exactly that
    // address, an unowned sized symbol whose bytes hold it plus the offset, or
    // a one-past binding to an allocation ending there.
    std::optional<ReferenceBinding> bind(Rva target) const;
    // The sized allocation that owns an address, preferring the narrowest claim.
    std::optional<StableId> owner(Rva address) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Listed relocations, or the narrow filter for relocations without a target.
struct ReferenceFilter {
    std::vector<StableId> ids;
    StableId module_id;
    StableId contribution_id;
    StableId target_id;
    std::optional<RelocationKind> kind;
    std::optional<Rva> begin;
    std::uint64_t end = 0;
    bool unbound_only = false;
};

/// <summary>
/// Moves references to a decided state and returns how many changed. It refuses
/// an unknown identity, a broad filter without listed IDs, an undecided destination
/// state, or restoring a relocation that has no owner.
/// </summary>
std::size_t decide_references(Project& project, const ReferenceFilter& filter, ReferenceState state);

} // namespace diffzilla
