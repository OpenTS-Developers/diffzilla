# Checking, saving and undoing

**Check mapping** reports problems in the applied draft, and **Save** writes the draft to the project files. Check before you export, after you've reviewed ownership and accepted or struck out references. The original executable is only read; none of this changes it.

![Form values become part of the draft when you apply them; Save writes the draft to the project files and records a saved change ID; Check mapping reads the draft.](../images/project-saving-draft.svg)

## How your changes reach the files

Values you type into a form or review dialog aren't part of the project until you apply them. Each applied change is an **[edit group](../reference/glossary.md#edit-group)** in the **[draft](../reference/glossary.md#draft)**: creating storage, boundary edits, a names list import, **Create module…**, Settings changes and relocation decisions are all groups. A group that fails leaves the draft and the undo history unchanged.

Save writes the draft only. It doesn't apply a half-filled Inspector form or review dialog.

The project name, and whether it has unsaved changes, appear in the status bar at the bottom. If you close the project, or open another one, with unsaved changes, diffzilla offers **Save**, **Discard** or **Cancel**. Export offers **Save and export** or **Cancel**, because it reads the saved project.

## Check the work you plan to export

1. Choose a module, then **Check mapping** in the toolbar.
2. Read the results in **Diagnostics**. They cover that module and the allocations its references need, even when another module owns them. Errors in unrelated modules don't stop the selected module from exporting.
3. Choose **All modules** to check the whole project.

With a verified executable attached, the check also covers the image's identity and the file bytes behind initialized storage. Without it, the mapping checks still run, and the results say the file bytes weren't checked.

Look at errors such as overlaps, storage outside a section, invalid ownership and relocations with no target before you [export](project-exporting.md). Unknown alignment is a warning; diffzilla doesn't guess it.

Checking doesn't save. A project may contain symbols with no owner, struck out references and records you haven't resolved yet, for later work. Those saved records still count when a module is checked for export. The [project format reference](../reference/project-format.md) explains the difference between a project that loads and one that passes the checks.

## Save

Press **Ctrl+S** or choose **File > Save**. Before it writes, diffzilla compares the saved project it started from with what is on disk now.

- **A save that changed something** reports **Saved change ID** in **Operations**. That ID is a receipt for the before and after of the change.
- **A save with nothing to write** creates no receipt.
- **A save that fails** leaves your draft as it was and doesn't mark it saved.

## Undo and redo in this session

**Ctrl+Z** and **Ctrl+Y**, **Edit > Undo** and **Edit > Redo**, and the icon-only toolbar buttons act on whole edit groups. Their tooltips give the name of the next group. Saving doesn't clear this history:

- Undo after Save makes the draft unsaved again.
- Save that undo to write it to the files.
- Redo back to the saved position makes the draft saved again.
- A new change after Undo replaces the redo steps.

This history lives in the open window. Reopening the project doesn't bring it back.

## Undo a saved change later

The saved change ID from a save, or from a command-line operation that changed the project, can reverse that change in a later session.

- The project as it is now must match the receipt's after-state.
- Undo doesn't reach back past unrelated later edits: reverse recent receipts in order, or make a new edit against the current project.
- Undoing a receipt saves the reversal and returns a receipt of its own. Reversing that receipt redoes the original change.
- Use the ID that was reported, not a guessed sequence number.

Receipts are saved under `.local/diffzilla/history/`. They are local to your machine, not part of the tracked mapping or of any export. Don't delete them if you may want to reverse a change later. Deleting the history removes that option and doesn't change anything already saved. A receipt written by another version of diffzilla is refused, with its path: undo that change with the version that wrote it, or remove that receipt's folder to give up undoing it.

## Handle changes from another program

The command line, the desktop app and the native service (MCP and RPC clients) can all write the same project. The mapper watches for changes to the project files on disk and compares their digest with the version it started from. File notifications and size and time checks are only hints, and a lost notification for a file whose size and time didn't change can slip past them, but Save always compares the digest.

A notice about an outside change doesn't replace your draft, clear your history, mark your edits saved or discard values you haven't applied. You can go on editing and using Undo. Save refuses instead of overwriting the other program's changes: "The project changed on disk. Your local edits are still available. Reload before saving."

To take the version on disk:

1. Choose **Reload…** in the notice, or **File > Reload saved project…**.
2. The confirmation lists what you'll lose: unsaved changes, values you haven't applied, and the undo and redo history. Choose **Reload** to go ahead, or **Cancel**.

Reloading clears those, refreshes the views and leaves the verified executable attached. If loading the project or checking the image fails, your current session is left as it was. Reload replaces your draft; it doesn't merge the two versions.

## Recover an interrupted save

Opening a project finishes any save that was interrupted before it shows the project. You can also ask for recovery from the command line.

Programs that read and write a project take an exclusive lock that the operating system owns. If another operation has it, you're told the project is busy; try again when that operation has finished. A lock file on disk doesn't mean a writer is active, because the operating system releases the lock when its process exits. The project's local folder must be writable.

A save first writes the before and after bytes of each file to `.local/diffzilla/pending`, then replaces the project files.

- **An interrupted save** is finished to the outcome it recorded.
- **An interrupted rollback** goes on restoring the before-state.
- **Edits on disk that disagree, or damaged backups,** are reported as a conflict, and the pending journal is left in place.

Leave the pending journal and backups alone while you investigate; deleting them isn't a way to recover. When recovery finds a journal from an unsupported version, it reports the path. Finish or roll back that save with a version that can read the journal. Removing the `pending` folder abandons the save instead: files it had already replaced are left as they are, so check the project before you go on.

A save in the desktop app can report that the files were written but the window couldn't take up the result. Save again, as the message says: the mapper uses the result already written instead of writing it a second time. When an outcome is unknown, diffzilla compares the prepared before and after snapshots and checks the receipt. It never retries the write on its own or reports success because the contents look alike.

This protects programs that use the lock from crashes. Each TOML and CSV file is replaced on its own, so a program that reads the files without the lock can see a mix of old and new, and an editor that ignores the lock can race a save. The details, and what the tests cover, are in the developer [transactions guide](../development/transactions.md).

## From the command line

[`diffzilla undo PROJECT --change CHANGE_ID`](../reference/cli-project.md#undo) reverses a saved change by its receipt, and [`diffzilla recover PROJECT`](../reference/cli-project.md#recover) asks for recovery of an interrupted save. Both are single commands that work in Git Bash or PowerShell with `diffzilla` on `PATH`. Request-file previews and exit statuses are in [Working from the command line](script-command-line.md) and the [CLI reference](../reference/cli.md).

[Mapping code and data](map-code-and-data.md) · [Exporting objects](project-exporting.md) · [Documentation index](../index.md)
