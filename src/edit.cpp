#include "diffzilla/edit.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/task.hpp"
#include "editor_execution.hpp"
#include "editor_history.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <optional>
#include <tuple>
#include <type_traits>
#include <utility>

namespace diffzilla {
namespace {
using namespace detail::editor_history;
} // namespace

struct ProjectEditor::State {
    explicit State(ProjectSnapshot snapshot, bool history = true)
        : base(std::move(snapshot)), draft(retain_snapshot(base)), retain_history(history) {}
    ProjectSnapshot base;
    std::shared_ptr<const Project> draft;
    std::vector<ChangeGroup> undo;
    std::vector<ChangeGroup> redo;
    std::uint64_t position = 0;
    std::uint64_t next_position = 1;
    std::uint64_t clean_position = 0;
    std::unique_ptr<SaveFence> prepared;
    bool active = false;
    bool retain_history = true;
};

ProjectEditor::ProjectEditor(ProjectSnapshot base, bool retain_history)
    : state_(std::make_unique<State>(std::move(base), retain_history)) {}
ProjectEditor::~ProjectEditor() = default;
const Project& ProjectEditor::draft() const noexcept { return *state_->draft; }
std::shared_ptr<const Project> ProjectEditor::retain_draft() const noexcept { return state_->draft; }
ProjectRevision ProjectEditor::retain_revision() const noexcept { return ProjectRevision(state_->draft); }
const ProjectSnapshot& ProjectEditor::base() const noexcept { return state_->base; }
std::uint64_t ProjectEditor::history_bytes(const NativeTaskControl* control) const
{
    HistoryBytes charge; charge.control = control; charge.groups(state_->undo); charge.groups(state_->redo); return charge.bytes;
}
bool ProjectEditor::can_undo() const noexcept { return !state_->undo.empty(); }
bool ProjectEditor::can_redo() const noexcept { return !state_->redo.empty(); }
bool ProjectEditor::is_dirty() const noexcept { return state_->position != state_->clean_position; }

bool ProjectEditor::apply(std::string description, const std::function<void(Project&)>& edit, const NativeTaskControl* control,
                          const PeImage* image)
{
    if (!edit) throw ValidationError("editor change callback is empty");
    return apply_scoped(std::move(description), [&](Project& candidate) {
        edit(candidate);
        detail::validate_claim_edit(draft(), candidate, image, control);
    }, control, nullptr);
}

bool ProjectEditor::apply_scoped(std::string description, const std::function<void(Project&)>& edit,
                               const NativeTaskControl* control, const detail::EditorChangeScope* scope)
{
    ActiveEdit active(state_->active);
    if (description.empty() || description.find('\0') != description.npos)
        throw ValidationError("editor change description must be nonempty and contain no NUL bytes");
    if (!edit) throw ValidationError("editor change callback is empty");
    detail::task_progress(control, "editor-copy", 0, 1);
    auto candidate = std::make_shared<Project>(*state_->draft);
    detail::task_progress(control, "editor-copy", 1, 1);
    detail::task_progress(control, "editor-callback", 0, 1);
    edit(*candidate);
    detail::remove_deleted_subject_annotations(*state_->draft, *candidate);
    derive_format_state(*candidate);
    detail::task_progress(control, "editor-callback", 1, 1);
    detail::task_progress(control, "editor-validation", 0, 1);
    validate_edit(*state_->draft, *candidate, control, scope);
    detail::task_progress(control, "editor-validation", 1, 1);
    std::optional<ChangeGroup> settings_only;
    if (!(state_->draft->diff_configuration == candidate->diff_configuration)) {
        auto proposed = difference(description, *state_->draft, *candidate, scope);
        if (only_diff_configuration(proposed)) settings_only = std::move(proposed);
    }
    detail::task_progress(control, "editor-proof-invalidation", 0, 1);
    if (!settings_only) invalidate_fold_verification(*candidate);
    detail::task_progress(control, "editor-proof-invalidation", 1, 1);
    detail::task_progress(control, "editor-difference", 0, 1);
    // Preserve copy elision on the common path (Debug vector moves allocate proxies).
    auto group = [&]() -> ChangeGroup {
        if (settings_only) return std::move(*settings_only);
        return difference(std::move(description), *state_->draft, *candidate, scope);
    }();
    detail::task_progress(control, "editor-difference", 1, 1);
    if (group.empty()) return false;
    if (state_->next_position == std::numeric_limits<std::uint64_t>::max())
        throw ValidationError("editor history position limit reached");
    group.before_position = state_->position;
    group.after_position = state_->next_position;
    if (state_->retain_history) state_->undo.reserve(state_->undo.size() + 1);
    // All allocations and diff work precede this last cooperative adoption check.
    detail::task_progress(control, "draft-adopting", 0, 1);
    if (state_->retain_history) state_->undo.push_back(std::move(group));
    std::shared_ptr<const Project> published(std::move(candidate));
    state_->draft.swap(published);
    state_->position = state_->next_position++;
    state_->redo.clear();
    state_->prepared.reset();
    return true;
}

bool ProjectEditor::undo()
{
    ActiveEdit active(state_->active);
    if (state_->undo.empty()) return false;
    auto candidate = std::make_shared<Project>(*state_->draft);
    restore(*candidate, state_->undo.back(), false);
    const auto scope = replay_scope(state_->undo.back());
    validate_edit(*state_->draft, *candidate, nullptr, scope ? &*scope : nullptr);
    state_->redo.reserve(state_->redo.size() + 1);
    const auto position = state_->undo.back().before_position;
    state_->redo.push_back(std::move(state_->undo.back()));
    state_->undo.pop_back();
    std::shared_ptr<const Project> published(std::move(candidate));
    state_->draft.swap(published);
    state_->position = position;
    state_->prepared.reset();
    return true;
}

bool ProjectEditor::redo()
{
    ActiveEdit active(state_->active);
    if (state_->redo.empty()) return false;
    auto candidate = std::make_shared<Project>(*state_->draft);
    restore(*candidate, state_->redo.back(), true);
    const auto scope = replay_scope(state_->redo.back());
    validate_edit(*state_->draft, *candidate, nullptr, scope ? &*scope : nullptr);
    state_->undo.reserve(state_->undo.size() + 1);
    const auto position = state_->redo.back().after_position;
    state_->undo.push_back(std::move(state_->redo.back()));
    state_->redo.pop_back();
    std::shared_ptr<const Project> published(std::move(candidate));
    state_->draft.swap(published);
    state_->position = position;
    state_->prepared.reset();
    return true;
}

std::vector<std::string> ProjectEditor::undo_labels() const
{
    std::vector<std::string> labels;
    labels.reserve(state_->undo.size());
    for (const auto& group : state_->undo) labels.push_back(group.description);
    return labels;
}

std::vector<std::string> ProjectEditor::redo_labels() const
{
    std::vector<std::string> labels;
    labels.reserve(state_->redo.size());
    for (auto it = state_->redo.rbegin(); it != state_->redo.rend(); ++it) labels.push_back(it->description);
    return labels;
}

ProjectChanges ProjectEditor::prepare_save(std::string description)
{
    ActiveEdit active(state_->active);
    auto changes = detail::prepare_project_changes(state_->base, *state_->draft, std::move(description), true);
    auto fence = std::make_unique<SaveFence>(SaveFence{
        state_->position, changes.before_digest(), changes.after_digest()});
    state_->prepared.swap(fence);
    return changes;
}

void ProjectEditor::mark_saved(ProjectSnapshot snapshot)
{
    ActiveEdit active(state_->active);
    const auto& saved = snapshot.project();
    const auto& origin = state_->base.project();
    const auto* fence = state_->prepared.get();
    if (!fence || fence->position != state_->position || fence->before_digest != origin.digest
        || fence->after_digest != saved.digest || origin.root != saved.root
        || origin.id != saved.id || !same(origin.image, saved.image))
        throw ValidationError("saved snapshot does not match the editor's prepared save");

    auto candidate = std::make_shared<Project>(*state_->draft);
    candidate->root = saved.root;
    candidate->files = saved.files;
    candidate->digest = saved.digest;
    candidate->mapping_digest = saved.mapping_digest;
    const ReferenceLocations locations(saved.references);
    for (auto& reference : candidate->references) refresh_location(reference, locations);
    auto undo = state_->undo;
    auto redo = state_->redo;
    refresh_locations(undo, locations);
    refresh_locations(redo, locations);

    state_->base = std::move(snapshot);
    std::shared_ptr<const Project> published(std::move(candidate));
    state_->draft.swap(published);
    state_->undo.swap(undo);
    state_->redo.swap(redo);
    state_->clean_position = state_->position;
    state_->prepared.reset();
}

std::unique_ptr<ProjectEditor> detail::EditorSessionAccess::open(ProjectSnapshot base, std::shared_ptr<const Project> draft)
{
    auto editor = std::make_unique<ProjectEditor>(std::move(base));
    editor->state_->draft = std::move(draft);
    return editor;
}

detail::EditorSession detail::EditorSessionAccess::close(ProjectEditor& editor) noexcept
{
    return {std::move(editor.state_->draft), std::move(editor.state_->undo)};
}

void ProjectEditor::reset(ProjectSnapshot base)
{
    if (state_->active) throw ValidationError("editor operation is already in progress");
    auto replacement = std::make_unique<State>(std::move(base), state_->retain_history);
    state_.swap(replacement);
}

} // namespace diffzilla
