# Transactions, Save and recovery

Native persistence writes mapping metadata. It publishes new directories complete, and updates existing projects under a cooperative OS lock and a journal. See [edit requests](../reference/edit-requests.md) for TOML operations and the [CLI reference](../reference/cli.md) for command syntax.

## Durable undo

A successful edit prints `Saved change ID`. `undo --change ID` commits the inverse and prints its own receipt ID. Reversing that undo receipt redoes the original change, and identical changes reuse their content-derived receipt. Durable undo requires the current snapshot to match the saved change's after-digest, so it cannot silently undo through unrelated later edits. Undo recent changes in reverse order, or prepare a new edit against the current snapshot.

`rebind` updates a saved reference, and prints a receipt ID if the binding changes. An edit or rebind that changes nothing changes no canonical bytes and creates no receipt.

`seed` is one group that the application builds, instead of one that a request file describes. It adds logical sections, symbols, a source row and evidence rows in a single change, so it previews, commits and undoes in the same way as an edit request. Auxiliary tables belong to the group, which is why reversing a seed removes its evidence and restores the earlier `sources.csv` bytes.

## C++ editing and changesets

`ProjectEditor` owns a base `ProjectSnapshot`, a draft, and sparse undo/redo groups. `apply(description, callback)` edits a temporary candidate and validates the complete result before publication. A failure leaves both the draft and the history unchanged. A change that does nothing preserves redo history. A new change after undo clears redo. Use references to the candidate only inside the callback.

History stores before and after values only for changed records, changed auxiliary tables and diagnostic lists, and ordering lists whose membership or order changes. Temporary copies of the candidate still provide exception safety. `undo_labels` runs from oldest to newest; `redo_labels` runs from next to last. `reset` opens a snapshot, or reloads one when asked, and clears the session history.

Save an editor session with:

```cpp
auto changes = editor.prepare_save("Save reviewed bindings");
auto result = commit_project_changes(editor.base(), changes);
editor.mark_saved(result.snapshot);
```

`prepare_save` returns an immutable `ProjectChanges` with sparse before and after file bytes, the affected entity IDs, and both snapshot digests. It records the current history position and the expected result digest. `mark_saved` accepts only that prepared result from the same project directory. A successful edit, undo, redo or reset invalidates the preparation, even when later operations restore the same values. Failed operations and changes that do nothing preserve it. Do not change the editor between preparation, commit and adoption.

`mark_saved` updates the saved base and the draft's origin files and digest. Undo and redo are still available. `is_dirty()` compares the current history position with the saved position. Undo after Save makes the session dirty. Redo to the saved position makes it clean. Saving an undo saves the reversal and still allows redo. A new history branch has its own positions, even at the same undo depth. An empty save can mark the current position clean without a receipt.

After Save, the file and line hints of reference CSV rows are refreshed in the draft and in both history stacks. Undo and redo therefore refer to the current saved rows, even when serialization reordered or split a shard. A restored reference that is not in the current saved snapshot has no saved location. These hints are storage bookkeeping. Module file placement and type bundle choices are saved record values, not hints.

Adoption allocates its replacement draft and refreshed history before it publishes them. If adoption fails after the commit, retry `mark_saved` with the same `result.snapshot` before allowing further edits. The save on disk is already complete. `mark_saved` checks the supplied snapshot against the preparation without reading or writing the disk.

If a commit throws before its outcome is known, call `recover_project_commit(editor.base(), changes)`. It acquires the project lock, runs journal recovery and compares the file bytes. For a change to canonical metadata, the before-state returns `nullopt`, and the after-state returns a saved snapshot and a verified receipt ID. Recovery of a change to local settings only can return a snapshot without a receipt. Divergent files or a missing required receipt raise an error. Pass a recovered snapshot to `mark_saved` before you edit the draft again.

`prepare_project_changes` is also available for changes outside an editor session. `read_project_changes` and `reverse_project_changes` provide durable reversal across sessions, and loading a receipt labels the result with its saved change ID. Durable receipts are separate from the editor's undo/redo history in memory.

## Lock and journal protocol

Readers acquire the same exclusive OS lock as writers, read the file bytes, and decode them after releasing the lock. Lock acquisition does not block. A competing process can retry after a busy error. The lock file is `.local/diffzilla/lock`. The OS releases the lock when the process exits. Local state must be writable.

Before it changes metadata, the writer checks the entire expected snapshot, and stages the before and after blobs plus a manifest with a checksum. It flushes them and atomically publishes a prepared journal at `.local/diffzilla/pending`. A normal read uses a pending journal to rebuild the expected completed snapshot in memory. The next save, or a `recover` that you run, finishes the pending work on disk.

A caught application failure attempts a journaled rollback. If the rollback is interrupted, the rollback marker makes recovery continue restoring the before-state. A completed journal is moved out of `pending` in one atomic rename before the recursive cleanup, so an interruption during deletion cannot leave a half-deleted active journal. Committed receipts are saved under `.local/diffzilla/history/ID` for later undo.

Recovery verifies both rebuilt snapshots and the bytes of every changed file. Divergent external edits or damaged backups raise a conflict, and leave the pending journal as it is. Resolve the reported conflict before you retry recovery. Leave the journal and backups in place. Committed receipts are local history, outside the mapping and its export packages.

`recover` runs journal recovery and validates the resulting project.

The journal provides crash consistency for cooperating processes. CSV and TOML files are replaced one at a time. Other readers can see intermediate files, and an external editor that ignores the lock can still race a final comparison and replacement. Receipt IDs show that a commit completed if it is interrupted around the acknowledgement. The tests terminate processes and inject file failures. They do not simulate power loss on the storage device.

## Byte-level diffs and materialization

[`changes.hpp`](../../include/diffzilla/changes.hpp) exposes an owned immutable `ProjectChanges`: a description, before and after digests of the whole snapshot, the affected entity IDs, and `ProjectFileChange` entries for changed files only. Each entry owns a relative `path` and optional `before` and `after` bytes. No before means create, no after means delete, and both mean replace. Unchanged files are not rewritten. A preview is a file plan. It does not commit on its own, and it is not a hash of the meaning only.

`prepare_project_changes(base,draft,description)` requires the draft's project ID, root and loaded-origin digest to match the base. Editing fields does not change the origin. The effective result digest comes from serializing the full current draft, including earlier edits.

`materialize_project_changes(current,changes)` decodes the after-files into an editable value with the current origin. Use the original changeset to publish the same bytes. Preparing a new changeset from the editable value can normalize edited text. `read_project_changes` and `reverse_project_changes` use the receipt bytes for durable reversal.

One editor action, or one typed or request batch, is atomic with respect to publishing the draft and history. All operations run on a candidate, the final structure and conflicts are validated, and on failure none of them is adopted. Several files on disk do not change in one OS replacement: the lock and journal protocol provides the boundary that cooperating readers see. An empty save still checks its expected base, and can adopt a clean session position without a canonical rewrite or a receipt.

[Documentation index](../index.md) · [README](../../README.md)
