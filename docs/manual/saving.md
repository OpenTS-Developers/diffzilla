# Checking, saving and undoing

**Check mapping** reports problems in the applied draft. **Save** writes the draft's metadata. Review ownership and accept or reject references before you export. The editor opens the original executable read-only.

## Check the work you intend to export

Choose a module, then **Check mapping** in the toolbar. Diagnostics includes that module and the allocations needed by its reference targets, even when they belong to another module. Choose **All modules** for all project diagnostics. Errors in unrelated modules do not prevent an otherwise valid selected-module export.

With a verified image attached, checks include image identity and initialized file backing. Without it, metadata checks remain available and explicitly leave backing unchecked. Inspect errors such as overlaps, out-of-section storage, invalid ownership and relocations without a target before [exporting](exporting.md). Unknown recovered alignment remains a warning rather than guessed knowledge.

Checking does not save. A project may contain ownerless symbols, rejected references and unresolved evidence for later investigation; those saved records still affect the applicable module gate. The [project-format reference](../reference/project-format.md) describes the distinction between loadable structure and semantic diagnostics.

## Save an edit group

Press **Ctrl+S** or **File > Save**. The writer compares the saved base with current disk metadata before publishing changes. A successful changed save reports **Saved change ID** in Operations. That receipt identifies the durable before/after change; a no-op creates no new receipt. A failure leaves your draft rather than marking it saved.

Creation, boundary edits, a names list import, Create module, Settings changes and relocation decisions are groups. A failed group leaves the draft and undo history unchanged. Values entered into a form are not part of the draft until you apply them. Save does not apply a half-filled inspector or review dialog.

The project name and saved/dirty state appear in the bottom status bar. Closing or opening another project while dirty offers Save, Discard or Cancel. Export offers **Save and export** or Cancel because it reads a saved snapshot.

## Undo in this session

**Ctrl+Z/Ctrl+Y**, **Edit > Undo/Redo**, and the icon-only toolbar buttons act on complete edit groups. Their tooltips name the next group. Save preserves this session history:

- Undo after Save makes the draft dirty again.
- Save that reversal to persist it.
- Redo to the saved position makes the draft clean.
- A new change after Undo replaces the redo branch.

Session history is memory owned by the open editor. It is not restored by reopening a project. Durable receipts are separate and can reverse a saved change in a later process.

Use the receipt printed by a changed CLI operation or GUI Save:

```bash
diffzilla undo "PROJECT" --change "CHANGE_ID"
```

`PROJECT` is your native directory; `CHANGE_ID` is the exact reported receipt, not a guessed sequence number. The current snapshot must match that receipt's after-state. Undo does not selectively reverse through unrelated later edits: reverse recent receipts in order, or prepare a new explicit edit against current metadata. Undo commits an inverse and returns its own receipt; reversing that receipt redoes the original change.

Receipts live under `.local/diffzilla/history/` and are local state, not tracked mapping data or export contents. Preserve them if you need later reversal. Deleting local history removes that capability without changing already saved metadata. A receipt written by another version of the program is refused with its path: undo that change with the version that wrote it, or remove that receipt's folder to give up undoing it.

## Handle another writer's changes

CLI, GUI and native service writers can cooperate on the same project. The editor watches for external metadata changes and compares the canonical digest against its base. Notifications and file size/time checks are hints; a lost notification for unchanged size/time can escape them, but Save always checks the digest.

An external-change notice does not replace your draft, clear history, mark edits saved or discard unapplied form values. Local editing and Undo remain available, but stale Save refuses rather than overwriting another writer: "The project changed on disk. Your local edits are still available. Reload before saving."

Choose **Reload…** in the notice or **File > Reload saved project…** when you want to adopt disk metadata. Confirmation offers Discard or Cancel and includes local draft changes, unapplied values and undo/redo history. Successful Reload clears them and refreshes views while retaining the verified executable. If loading or image verification fails, the current session remains intact. Reload is deliberate replacement, not a merge.

## Recover an interrupted save

Normal loading automatically recovers a pending native transaction before returning a snapshot. To request recovery explicitly:

```bash
diffzilla recover "PROJECT"
```

Cooperating readers and writers use an exclusive OS-owned lock. Contention reports busy; retry after the other operation finishes. The lock file's presence does not mean a writer is active, and the OS releases lock ownership when its process exits. Local state must be writable.

The writer stages exact before/after bytes in `.local/diffzilla/pending` before canonical replacement. Interrupted publication is recovered to its recorded outcome; interrupted rollback continues restoring its before-state. Divergent external edits or damaged backups report a conflict and leave the journal intact. Keep the pending journal and backups while investigating; deleting them is not a recovery procedure.

Recovery reports the path when it encounters an unsupported journal version. Finish or roll back that save with a version that can read the journal. Removing the `pending` folder abandons the save instead: files it had already replaced stay as they are, so check the project before you continue.

A GUI Save can report that disk publication succeeded but session adoption failed. Retry Save to finish adoption as instructed; the editor uses the already published result rather than blindly committing it again. When an outcome is unknown, reconciliation compares the exact prepared before/after snapshots and verifies the receipt. It does not silently retry publication or declare success from similar contents.

This supplies crash consistency for cooperating processes. Individual TOML/CSV replacement is not a filesystem-wide atomic view for external readers, and editors that ignore the lock can race publication. Tests cover process termination and injected file failures, not storage-device power loss. The developer [transaction guide](../development/transactions.md) owns the protocol and uncertain-outcome details.

The shell commands here assume `diffzilla` is on PATH; each is a single command usable in Git Bash or PowerShell. See [Command line](command-line.md) for request-file previews and exit statuses, or return to the [documentation index](../index.md).
