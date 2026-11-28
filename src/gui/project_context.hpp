#pragma once

#include "session.hpp"

namespace diffzilla::gui {

// GUI-thread project lifetime, independent of a particular widget. Auxiliary
// windows retain the same context, but use their own read-request channels.
// Closing/switching the primary window must close its auxiliary windows first.
class ProjectScores;
class ProjectContext final {
public:
    std::shared_ptr<ProjectScores> project_scores();
    Session& session() noexcept { return session_; }
    const Session& session() const noexcept { return session_; }

private:
    Session session_;
    std::shared_ptr<ProjectScores> scores_;
};

} // namespace diffzilla::gui
