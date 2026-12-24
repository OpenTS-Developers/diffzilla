#pragma once
#include "diffzilla/allocation.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/project_read.hpp"

#include <functional>
#include <memory>

namespace diffzilla::detail {

// Explicit work receipts: compatibility work must not disappear from measurements.
struct RevisionEditorWork {
    std::uint64_t native_applies = 0, native_replays = 0;
    std::uint64_t fallback_applies = 0, fallback_replays = 0;
    std::uint64_t materializations = 0;
};

// A table-backed counterpart of ProjectEditor with the same history engine.
// Drafts are retained immutable ProjectReadViews: each family is a shared span
// of the base snapshot, a span owned by a private adopted candidate, or a
// native indexed table. Unchanged families keep their exact owners.
//
// Proof-free typed module/symbol updates and their replays change native
// tables directly. Weak-enabled name/display-name-only symbol updates retain
// every other family and validate the complete weak contract without flattening.
// Every other edit materializes the draft once, runs the
// unchanged legacy algorithm, and adopts only the families it changed.
class RevisionEditor {
public:
    explicit RevisionEditor(ProjectSnapshot base);
    ~RevisionEditor();
    RevisionEditor(const RevisionEditor&) = delete;
    RevisionEditor& operator=(const RevisionEditor&) = delete;

    const ProjectReadView& draft() const noexcept;
    const ProjectSnapshot& base() const noexcept;
    OperationResult apply(std::span<const Operation> operations, std::string description,
                          std::optional<std::string_view> base_digest = std::nullopt,
                          const PeImage* image = nullptr, const NativeTaskControl* control = nullptr);
    bool update_diff_configuration(std::string description, DiffConfiguration configuration,
                                   const NativeTaskControl* control = nullptr);
    // Callback references are borrowed only for the duration of the callback.
    bool apply(std::string description, const std::function<void(Project&)>& edit,
               const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
    // Runs editor-based legacy APIs unchanged against a private ProjectEditor
    // over the current draft and adopts the groups it records. Groups recorded
    // before a failure stay adopted, as with ProjectEditor. Returns whether any
    // group was adopted. The callback must not retain the session editor.
    bool legacy(const std::function<void(ProjectEditor&)>& work);
    // Replaces existing reference records by ID as one atomic history group
    // (rebinds, decisions). IDs, owners, kinds, sources and locations should be
    // unchanged; other changes validate globally.
    bool replace_references(std::string description, std::vector<ProjectReference> replacements,
                            const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
    // diffzilla::create_symbol as one history group: the same refusals, derived
    // identity and group as the callback edit, appended to the native table.
    StableId create_symbol(std::string description, ProjectSymbol record, const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
    // diffzilla::remove_symbol likewise; releasing an identity that diagnostics or
    // auxiliary rows name uses the legacy algorithm.
    bool remove_symbol(std::string description, const StableId& id, const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
    // diffzilla::split_contribution plus the GUI's allocation gate for the group
    // (check_allocation_changes, nothing deliberate), returning the tail's ID.
    StableId split_contribution(std::string description, const SplitRequest& request,
                                const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
    // diffzilla::create_contribution / update_contribution plus the GUI's
    // allocation gate (the edited allocation may be deliberate).
    StableId create_contribution(std::string description, Contribution record, bool deliberate,
                                 const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
    bool update_contribution(std::string description, Contribution replacement, bool deliberate,
                             const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
    // diffzilla::merge_contributions; releasing an identity that diagnostics or
    // auxiliary rows name uses the legacy algorithm.
    bool merge_contributions(std::string description, const StableId& id, const StableId& next_id,
                             const NativeTaskControl* control = nullptr, const PeImage* image = nullptr);
    bool undo();
    bool redo();
    bool can_undo() const noexcept;
    bool can_redo() const noexcept;
    bool is_dirty() const noexcept;
    std::vector<std::string> undo_labels() const;
    std::vector<std::string> redo_labels() const;
    std::uint64_t history_bytes(const NativeTaskControl* control = nullptr) const;
    // Seals the base snapshot's contribution, symbol and reference tables on a
    // background thread, so the first native edit of each family reuses them
    // instead of sealing on the edit path. An edit waits for a running
    // preparation; tables for a replaced base are dropped.
    void prepare_base_tables();
    ProjectChanges prepare_save(std::string description);
    void mark_saved(ProjectSnapshot snapshot);
    void reset(ProjectSnapshot base);
    RevisionEditorWork work() const noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace diffzilla::detail
