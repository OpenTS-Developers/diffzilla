#pragma once

#include "diffzilla/project.hpp"

#include <memory>
#include <utility>

namespace diffzilla {

struct ProjectFileChange {
    std::string path;
    std::optional<std::string> before;
    std::optional<std::string> after;
};

class ProjectChanges;
class ProjectReadView;
namespace detail {
// prepare_project_changes; an editor whose every edit validated its draft may
// skip validating the draft again. The after model is validated either way.
ProjectChanges prepare_project_changes(const ProjectSnapshot& base, const Project& draft, std::string description,
                                       bool draft_validated);
// Whether saving changes only the derived relocation version key (or no mapping bytes).
bool same_scan_mapping(const ProjectChanges& changes);
// The digest that saving a validated editor draft of base would give the project.
// A draft keeps its base's digest(); this one changes with its content. Only
// partitions with changed rows are written, in memory, and nothing is saved.
std::string draft_content_digest(const ProjectSnapshot& base, const ProjectReadView& draft,
                                 const NativeTaskControl* control = nullptr);
// The same digest without the contribution, symbol and reference files: what
// every comparison unit of the draft reads in common (diff::ProjectReportOptions).
std::string draft_layout_free_digest(const ProjectSnapshot& base, const ProjectReadView& draft,
                                     const NativeTaskControl* control = nullptr);
}

class ProjectChanges {
public:
    ProjectChanges(const ProjectChanges&) = default;
    ProjectChanges(ProjectChanges&&) noexcept = default;
    ProjectChanges& operator=(ProjectChanges other) noexcept
    {
        local_before_.swap(other.local_before_);
        local_after_.swap(other.local_after_);
        before_digest_.swap(other.before_digest_);
        after_digest_.swap(other.after_digest_);
        description_.swap(other.description_);
        files_.swap(other.files_);
        entities_.swap(other.entities_);
        planned_.swap(other.planned_);
        return *this;
    }
    const std::string& before_digest() const noexcept { return before_digest_; }
    const std::string& after_digest() const noexcept { return after_digest_; }
    const std::string& description() const noexcept { return description_; }
    std::span<const ProjectFileChange> files() const noexcept { return files_; }
    std::span<const StableId> entities() const noexcept { return entities_; }
    const std::string& local_before() const noexcept { return local_before_; }
    const std::string& local_after() const noexcept { return local_after_; }
    // The mapping as it will be after the change. Null for a change that was read from the history or reversed.
    const std::shared_ptr<const Project>& planned() const noexcept { return planned_; }
    bool empty() const noexcept { return files_.empty() && local_before_ == local_after_; }

private:
    ProjectChanges() = default;
    std::string before_digest_, after_digest_, description_;
    std::string local_before_, local_after_;
    std::vector<ProjectFileChange> files_;
    std::vector<StableId> entities_;
    // The validated after model, as loading the after files yields it, when
    // prepare_project_changes built it. Commit reuses it instead of loading again.
    std::shared_ptr<const Project> planned_;
    friend ProjectChanges detail::prepare_project_changes(const ProjectSnapshot&, const Project&, std::string, bool);
    friend ProjectCommit commit_project_changes(const ProjectSnapshot&, const ProjectChanges&);
    friend ProjectChanges reverse_project_changes(const ProjectChanges&);
    friend ProjectChanges read_project_changes(const ProjectSnapshot&, std::string_view);
};

struct ProjectCommit {
    ProjectSnapshot snapshot;
    std::string change_id;
};

ProjectChanges prepare_project_changes(const ProjectSnapshot& base, const Project& draft,
                                       std::string description);
ProjectChanges reverse_project_changes(const ProjectChanges& changes);
ProjectChanges read_project_changes(const ProjectSnapshot& snapshot, std::string_view change_id);
// The digests before and after a saved change, as its receipt's manifest records them.
struct SavedChangeFence {
    std::string before_digest, after_digest;
};
// Reads saved-change manifests under one project lock, taken on construction and released on destruction.
// Only each manifest is read: the file bytes it lists are checked when the change is read in full
// (read_project_changes), as undo does.
class SavedChangeFences {
public:
    explicit SavedChangeFences(const std::filesystem::path& root);
    ~SavedChangeFences();
    SavedChangeFences(const SavedChangeFences&) = delete;
    SavedChangeFences& operator=(const SavedChangeFences&) = delete;
    // nullopt when the project's history has no change with this ID.
    std::optional<SavedChangeFence> read(std::string_view change_id);
private:
    struct State;
    std::unique_ptr<State> state_;
};
// Decode exact after files into an editable draft with the current origin bookkeeping.
// Retain the changeset for exact-byte publication; preparing this draft may normalize text.
Project materialize_project_changes(const ProjectSnapshot& current, const ProjectChanges& changes);
ProjectCommit commit_project_changes(const ProjectSnapshot& base, const ProjectChanges& changes);
// Reconcile under the project lock; nullopt means the exact before snapshot is current.
std::optional<ProjectCommit> recover_project_commit(const ProjectSnapshot& base, const ProjectChanges& changes);
std::string recover_project(const std::filesystem::path& directory);
// When an interrupted save is pending, the time it was started (UTC). Reading a project leaves it pending and reads
// the project as it will be finished; the next save finishes it.
std::optional<std::string> interrupted_save_time(const std::filesystem::path& directory);
// When a save stopped before it changed any project file, the time it was started (UTC). The next save discards it.
std::optional<std::string> unfinished_save_time(const std::filesystem::path& directory);

} // namespace diffzilla
