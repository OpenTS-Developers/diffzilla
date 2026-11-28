# Transactions, Save and recovery

Native persistence writes mapping metadata. It publishes new directories complete and updates existing projects under a cooperative OS lock and journal. See [edit requests](../reference/edit-requests.md) for TOML operations and the [CLI reference](../reference/cli.md) for command syntax.

## Durable undo

A successful edit prints `Saved change ID`. `undo --change ID` commits the inverse and prints its own receipt ID. Reversing that undo receipt redoes the original change; identical changes reuse their content-derived receipt. Durable undo requires the current snapshot to match the saved change's after-digest, so it cannot silently undo through unrelated later edits. Undo recent changes in reverse order, or prepare a new explicit edit against the current snapshot.

`rebind` updates a saved reference and prints a receipt ID if the binding changes. A no-op edit or rebind changes no canonical bytes and creates no receipt.

`seed` is one group the application builds rather than one a request file describes. It adds logical sections, symbols, a source row and evidence rows in a single change, so it previews, commits and undoes exactly like an edit request. Auxiliary tables belong to the group, which is why reversing a seed removes its evidence and restores the earlier `sources.csv` bytes.

## C++ editing and changesets

`ProjectEditor` owns a base `ProjectSnapshot`, a draft, and sparse undo/redo groups. `apply(description, callback)` edits a temporary candidate and validates the complete result before publication. Failure leaves both draft and history unchanged. A no-op preserves redo history. A new change after undo clears redo. Use references to the candidate only inside the callback.

History stores before/after values only for changed records, changed auxiliary tables/diagnostic lists, and ordering lists when membership or order changes. Transient candidate copies still provide exception safety. `undo_labels` runs oldest to newest; `redo_labels` runs next to last. `reset` opens or explicitly reloads a snapshot and clears session history.

Save an editor session with:

```cpp
auto changes = editor.prepare_save("Save reviewed bindings");
auto result = commit_project_changes(editor.base(), changes);
editor.mark_saved(result.snapshot);
```

`prepare_save` returns an immutable `ProjectChanges` with sparse file before/after bytes, affected entity IDs, and both snapshot digests. It records the current history position and expected result digest. `mark_saved` accepts only that prepared result from the same project directory. A successful edit, undo, redo, or reset invalidates the preparation, even when later operations restore the same values. Failed operations and no-ops preserve it. Do not mutate the editor between preparation, commit, and adoption.

`mark_saved` updates the saved base, draft origin files and digest. Undo and redo remain available. `is_dirty()` compares the current history position with the saved position. Undo after Save becomes dirty. Redo to the saved position becomes clean. Saving an undo persists the reversal and still allows redo. A new history branch has its own positions even at the same undo depth. An empty save can mark the current position clean without a receipt.

Reference CSV file/line hints are refreshed in the draft and both history stacks after Save. Undo/redo therefore refers to current saved rows even when serialization reordered or split a shard. A restored reference absent from the current saved snapshot has no saved location. These hints are storage bookkeeping; module file placement and type bundle choices remain explicit record values.

Adoption allocates its replacement draft and refreshed history before publishing them. If adoption fails after commit, use the same `result.snapshot` to retry `mark_saved` before allowing further edits. The save on disk is already complete. `mark_saved` checks the supplied snapshot against the preparation without reading or writing disk.

If a commit throws before its outcome is known, call `recover_project_commit(editor.base(), changes)`. It acquires the project lock, runs journal recovery and compares the exact file bytes. For a change to canonical metadata, the before-state returns `nullopt`. The after-state returns a saved snapshot and verified receipt ID. Recovery of a local-settings-only change can return a snapshot without a receipt. Divergent files or a missing required receipt raise an error. Pass a recovered snapshot to `mark_saved` before editing the draft again.

`prepare_project_changes` remains available for changes outside an editor session. `read_project_changes` and `reverse_project_changes` provide durable reversal across sessions; receipt loading labels the result with its saved change ID. Durable receipts are separate from the editor's in-memory undo/redo history.

## Lock and journal protocol

Readers acquire the same exclusive OS lock as writers, capture file bytes and decode them after releasing the lock. Lock acquisition is nonblocking. A competing process can retry after a busy error. The lock file lives in `.local/diffzilla/lock`. The OS releases the lock when the process exits. Local state must be writable.

Before changing metadata, the writer checks the entire expected snapshot and stages exact before/after blobs plus a checksummed manifest. It flushes them and atomically publishes a prepared journal at `.local/diffzilla/pending`. A normal read uses a pending journal to reconstruct the expected completed snapshot in memory. The next save or an explicit `recover` finishes the pending work on disk.

A caught application failure attempts a journaled rollback. If rollback is interrupted, the rollback marker makes recovery continue restoring the before-state. Completed journals are atomically retired before recursive cleanup, so interruption during deletion cannot leave a half-deleted active journal. Committed receipts remain under `.local/diffzilla/history/ID` for later undo.

Recovery verifies both reconstructed snapshots and the exact changed-file bytes. Divergent external edits or damaged backups raise a conflict and leave the pending journal intact. Resolve the reported conflict before retrying recovery. Leave the journal and backups in place. Committed receipts are local history outside the mapping and its export packages.

`recover` runs journal recovery and validates the resulting project.

The journal supplies crash consistency for cooperating processes. CSV/TOML files are replaced individually; arbitrary external readers can see intermediate files, and an external editor that ignores the lock can still race a final comparison/replacement. Receipt IDs provide completion evidence if a commit is interrupted around acknowledgement. The tests terminate processes and inject file failures; they do not simulate storage-device power loss.

## Exact diffs and materialization

[`changes.hpp`](../../include/diffzilla/changes.hpp) exposes an owned immutable `ProjectChanges`: description, before/after whole-snapshot digests, affected entity IDs and only changed `ProjectFileChange` entries. Each entry owns a relative `path` and optional exact `before`/`after` bytes. Absent before means create; absent after means delete; two values mean replace. Unchanged files are not rewritten. Preview is a file plan, not an automatic commit or a semantic-only hash.

`prepare_project_changes(base,draft,description)` requires the draft's project ID, root and loaded-origin digest to match the base. Editing fields leaves the origin alone. The effective result digest comes from serialization of the full current draft, including prior edits.

`materialize_project_changes(current,changes)` decodes the exact after-files into an editable value with the current origin. Use the original changeset to publish the exact bytes. Preparing a new changeset from the editable value can normalize edited text. `read_project_changes` and `reverse_project_changes` use exact receipt bytes for durable reversal.

One editor action or typed/request batch is atomic with respect to draft/history publication: all operations run on a candidate, final structure/conflicts are validated, and failure adopts none. This does not mean multiple filesystem files change in one OS replacement; the lock/journal protocol supplies the cooperating-reader boundary. An empty save still checks its expected base and can adopt a clean session position without canonical rewrite or a receipt.

[Documentation index](../index.md) · [README](../../README.md)
