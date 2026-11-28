#pragma once
#include "diffzilla/project.hpp"
#include <memory>
#include <utility>

namespace diffzilla {
namespace detail { struct ProjectReadAccess; }
class ProjectEditor;
// An owned, structurally validated immutable saved/editor revision. Unlike an
// arbitrary const Project, this capability cannot be made from mutable input.
class ProjectRevision {
public:
    explicit ProjectRevision(const ProjectSnapshot& snapshot) noexcept : project_(snapshot.project_) {}
    ProjectRevision(const ProjectRevision&) noexcept = default;
    ProjectRevision(ProjectRevision&&) noexcept = default;
    ProjectRevision& operator=(const ProjectRevision&) noexcept = default;
    ProjectRevision& operator=(ProjectRevision&&) noexcept = default;
    const Project& project() const {
        if (!project_) throw ValidationError("project revision was moved from");
        return *project_;
    }
private:
    friend class ProjectEditor;
    friend struct detail::ProjectReadAccess;
    explicit ProjectRevision(std::shared_ptr<const Project> project) noexcept : project_(std::move(project)) {}
    std::shared_ptr<const Project> project_;
};
} // namespace diffzilla
