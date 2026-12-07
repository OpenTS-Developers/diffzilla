#pragma once

#include "diffzilla/changes.hpp"
#include "diffzilla/project_revision.hpp"

#include <functional>
#include <memory>

namespace diffzilla {
struct NativeTaskControl;
namespace detail { struct EditorOperationAccess; struct EditorChangeScope; struct EditorSessionAccess; }

class ProjectEditor {
public:
    // History-free editors are for disposable private previews, never service drafts.
    explicit ProjectEditor(ProjectSnapshot base, bool retain_history = true);
    ~ProjectEditor();
    ProjectEditor(const ProjectEditor&) = delete;
    ProjectEditor& operator=(const ProjectEditor&) = delete;

    const Project& draft() const noexcept;
    // Later edits copy before mutation; retained drafts stay immutable.
    std::shared_ptr<const Project> retain_draft() const noexcept;
    ProjectRevision retain_revision() const noexcept;
    const ProjectSnapshot& base() const noexcept;
    // Owned undo/redo allocations only; excludes shared base and current model.
    std::uint64_t history_bytes(const NativeTaskControl* control = nullptr) const;
    // Callback references and pointers are borrowed only for the duration of the callback.
    bool apply(std::string description, const std::function<void(Project&)>& edit, const NativeTaskControl* control = nullptr,
               const PeImage* image = nullptr);
    bool undo();
    bool redo();
    bool can_undo() const noexcept;
    bool can_redo() const noexcept;
    bool is_dirty() const noexcept;
    // Undo labels run oldest to newest; redo labels run next to last.
    std::vector<std::string> undo_labels() const;
    std::vector<std::string> redo_labels() const;
    ProjectChanges prepare_save(std::string description);
    // Adopt only the prepared result; a failure preserves the fence for retry.
    void mark_saved(ProjectSnapshot snapshot);
    void reset(ProjectSnapshot base);

private:
    friend struct detail::EditorOperationAccess;
    friend struct detail::EditorSessionAccess;
    bool apply_scoped(std::string description, const std::function<void(Project&)>& edit,
                      const NativeTaskControl* control, const detail::EditorChangeScope* scope);
    struct State;
    std::unique_ptr<State> state_;
};

std::string apply_edit_request(ProjectEditor& editor, const std::filesystem::path& path,
                                const PeImage* image = nullptr, const NativeTaskControl* control = nullptr);

} // namespace diffzilla
