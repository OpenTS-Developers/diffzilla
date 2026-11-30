# Model C: project safety

Rules for saving, reloading, comparing and exporting mapping projects. They also cover build approval and edits made through the agent service.

Out of scope: what counts as "equal" inside a comparison, and how windows look, except where a safety state must be visible.

## How to read this

**Placeholders.** Command names, file names and ID shapes in the examples are illustrative. "The digest command" means whatever the tool calls it. Where a rule needs the digest of unsaved state and the tool reports only the digest of a folder, save to a scratch copy and take the digest there.

**Terms.**

| Term | Meaning |
|---|---|
| Project | The folder of text files under git. |
| Disk state | What those files say right now. |
| Session | What the GUI stores in memory: the project as edited, plus the one shared history. |
| Dirty | The session differs from what it believes is on disk. |
| Digest | The project's content hash. |
| Result | A comparison outcome shown or reported. |
| Proof | A stored claim that an export round trip passed. |
| Stale | A result or proof whose inputs have changed since it was made. |
| Flagged | Listed with its location in the validation report and counted in a visible summary. Being flagged blocks nothing except where a rule says so. |
| Draft | An agent's isolated working copy in the service. |

**Severity.**

| Label | Meaning |
|---|---|
| DATA-LOSS | Work is gone, or can be gone with no warning. The worst. |
| SILENT-CORRUPTION | The project or an output is wrong and nothing says so. This includes noise that hides a real change from review. |
| FALSE-MATCH | Something is shown as equal or current when it is not. |
| MISSED-WARNING | The tool knew something the user needed and did not show it. |
| UNAUTHORIZED-RUN | Something ran, or was accessed, without local approval. |
| REFUSAL | The tool blocked work it should have allowed, or was too busy to use. |

**When rules collide,** the order is: do not lose data, do not claim a false match, do not run anything unapproved, do not hide a warning, then continue working. (Reasoned.)

## Fixtures

**TINY.** A clean git repository describing `sample.exe`, 64 KB, image base 0x400000. The mapping is complete: every byte of `.text` and `.data` is claimed.

| Module | Contributions | Symbols |
|---|---|---|
| `render` (M1) | K1 `.text` 0x401000-0x401FFF | `_DrawFrame` (S1, 0x401000), `_ClearFrame` (S2, 0x401900), `_init` (S3, 0x401F00) |
| `sound` (M2) | K2 `.text` 0x402000-0x402FFF | `_PlaySound` (S4, 0x402000), `_init` (S5, 0x402F00) |
| `ai` (M3) | K3 `.text` 0x403000-0x403FFF, K4 `.data` 0x408000-0x4080FF | `_Think` (S6, 0x403000), `g_State` (S7, 0x408000) |

There are 60 references. 37 of them target `_DrawFrame`, from sites in all three modules. 9 target symbols in `sound` from other modules.

**LARGE.** Generated: 500 modules, 40,000 symbols, 100,000 references. **HUGE.** A 100 MB image, 1,000,000 symbols, 5,000 modules and 4,000,000 relocation fields.

**SNAP.** For every file in the project: path, size, SHA-256, modified time. "SNAP unchanged" means all four are equal.

## Fault-injection kit

These can all be done from outside the tool, with no knowledge of its internals.

| Id | Fault | How to do it | Used by |
|---|---|---|---|
| FI-1 | Kill between two file writes | Inject a small hook DLL into the tool. It counts file-changing calls (create for write, write, flush, rename or replace, delete) and calls `TerminateProcess` just before call k. A dry run gives N, then sweep k = 1..N. Variant "torn": do half of call k's bytes, then die. Without a hook: watch the folder with `ReadDirectoryChangesW`, kill on the k-th change, and repeat many times. The repository does not include the hook DLL. | C10, C11, C44, C51, C58 |
| FI-2 | Power cut | A process kill leaves data in the OS cache, so it cannot test flushing. Either hard power off a VM with the project on its own virtual disk, or take FI-1's write log and replay it dropping every write not yet flushed, then open the result. The repository does not include a power-cut rig. A replay needs FI-1's write log. | C10, C12 |
| FI-3 | Disk full | A 20 MB VHD mounted as a drive and filled to leave 1 KB, or the FI-1 hook returning `ERROR_DISK_FULL` on call k. | C14, C44, C58 |
| FI-4 | Read-only | `attrib +r` on one file; `icacls <folder> /deny Everyone:(W)`; a read-only VHD. | C15 |
| FI-5 | Held file lock | A helper process runs `[IO.File]::Open(path,'Open','ReadWrite','None')` and holds it. Variants: hold for 200 ms and release (antivirus-like); hold until told. | C15, C58 |
| FI-6 | File changed on disk | (a) New content, new time. (b) New content of equal size, time restored with `(Get-Item f).LastWriteTime = old`. (c) `touch` only. (d) Delete. (e) `git checkout`, `git pull`, `git stash`. (f) Change a file from the FI-1 hook at step k of a save. | C16, C17, C29, C56 |
| FI-7 | Leftovers | After FI-1: copy the folder elsewhere; or `git add -A`, commit and clone it; or run `git checkout -- .` before reopening. | C11, C13 |
| FI-8 | Fake compiler | A small program named `cl.exe` that sleeps, writes a target `.obj` in chunks with pauses, then exits. Variants: never exits; dies mid-write, leaving a truncated object. | C31 |
| FI-9 | Damaged input | Truncate a file to half; make it 0 bytes; add an invalid UTF-8 byte; add git conflict markers; duplicate a record; add a BOM. | C6, C7, C8, C9 |
| FI-10 | Decoy command or image | A build command `cmd /c echo ran >> "%TEMP%\marker.txt"`, or a planted executable that does the same when started. The marker file appearing means it ran. | C45-C49, C60 |
| FI-11 | Access trace | Process Monitor filtered to the tool's process tree, exported to CSV. Assert on reads of `*.obj`, process creation, image load and any path outside an allowed list. | C2, C29, C43, C49, C50 |
| FI-12 | Racers | Start N processes on a shared barrier, repeated 1,000 times. | C18 |

---

# 1. Save, reopen and identity

### C1. Saving then reopening gives the same project

**Rule.** Everything a user can enter survives a save and reopen exactly: every module, contribution, symbol and reference, their IDs, their order where order has meaning, and awkward values.

**Worked example.** Open TINY. Add a symbol named `??0Foo@@QAE@ABV0@@Z`. Add a symbol whose name contains `"`, `#` and `=`. Add a note in Japanese, `描画`. Set a source path of `src\gfx\draw frame.cpp`. Set a contribution that ends on the image's last byte. Add a module with no contributions. Note the digest, save, close and reopen. Expected: every value reads back character for character, the empty module is still there, the digest is the same, and a second save changes no file.

**Observable.** Listings before and after are byte-equal. The digests are equal. SNAP is unchanged by the second save.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C2. Only a saved edit changes the project's files

**Rule.** Opening, browsing, diffing, exporting, read-only commands, and Save with nothing to save change no project file. Window layout and caches do not live in tracked files. An edit followed by its Undo and a Save writes nothing, because the state already equals the disk.

**Worked example.** TINY, clean; take SNAP. Open the GUI, scroll, open a diff window, run a comparison, resize, close. Reopen and press Save with no edits. Rename `_Think` to `_Plan`, Undo, press Save, close. Expected: SNAP is unchanged, including modified times, and `git status --porcelain` is empty.

**Observable.** SNAP. FI-11 shows no write-open on any project file.

**Severity:** SILENT-CORRUPTION (unasked rewrites bury real changes in git). **Source:** reasoned.

### C3. The same project always has the same bytes

**Rule.** A file's bytes depend only on project content. Edit order, session, machine, locale, thread count, clock and hash seeds make no difference. The tool writes one fixed line-ending form and treats a working copy converted by Git as unchanged.

**Implementation limit.** The digest hashes raw bytes, so Git line-ending conversion changes it.

**Worked example.** Copy TINY to A and B. In A, rename `_Think` to `_Plan`, then `_PlaySound` to `_Sfx`. In B, do the same two renames in the opposite order. Save both. Expected: A and B are byte-identical. Repeat B with the system locale set to Turkish (where `i` uppercases to `İ`) and to one with comma decimals: still identical. Clone with `core.autocrlf=true`, open and save with no edits. Expected: Save writes no files, `git status` is clean and the digest is unchanged, subject to the implementation limit above.

**Observable.** `fc /b` on every file pair. `git status`. The digest.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C4. An edit touches only the files and lines it must

**Rule.** A change to one record rewrites only that record's lines in the files that contain it. No other file's bytes or modified time change. Tracked files contain no save counter, timestamp or whole-project total that changes on every save. Inserting a record does not reshuffle its neighbours.

**Worked example.** LARGE. Rename a symbol used only inside module 17 and save. Expected: `git diff --stat` shows one file, and changed lines are limited to the records that contain that name. Add one reference in module 17: one file, one record added. Add a symbol that sorts first in its module: other records' lines do not appear in the diff.

**Observable.** `git diff --numstat`. Modified times of the other 499 modules' files are unchanged.

**Severity:** SILENT-CORRUPTION (a 40,000-line diff cannot be reviewed, so a real error slips through). **Source:** reasoned.

### C5. Equal projects have equal digests, and different projects do not

**Rule.** The digest covers everything C1 says survives and nothing else. It does not depend on folder path, modified times or which machine computes it. It hashes relative file paths and the project's canonical bytes, preserving row order and spelling. Any change of meaning changes the digest. Line endings are meant not to matter.

**Implementation limit.** The digest hashes raw bytes, so Git line-ending conversion changes it.

**Worked example.** Clone TINY to another folder and another machine: same digest. In a copy, change one reference's target from S1 to S2: different digest. Change it back: original digest. Rename a symbol in a session and note the session digest; save and reopen: same value.

**Observable.** The digest command's output.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### C6. Unknown input is refused, never dropped

**Rule.** A field, record kind or format version the tool does not understand is never silently lost in a later save. A format version newer than the tool's is refused and the message gives both versions. An older format is read. Only a save that someone asks for upgrades it.

**Worked example.** In `sound`'s file, add the line `adress = 0x402000` (a typo). Open with the GUI and with the command line. Expected: refused, with a message that gives the file, the line and the field, and SNAP unchanged. Then raise the format version by one: refused with "project format N+1, this tool reads up to N".

**Observable.** Non-zero exit code. Message contains the file and line. SNAP unchanged.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C7. Malformed input gets a useful refusal

**Rule.** A file that cannot be parsed stops the project from opening for writing. The message gives the file, the line, and what was expected in plain words. All such problems are reported in one pass, across all files. Nothing is repaired or written. The GUI is still running.

**Worked example.** Apply FI-9 to copies of TINY: a file truncated at half; an invalid UTF-8 byte; address `0x40G000`; address `0x1FFFFFFFFF`. Then leave git conflict markers in 12 places across 3 files. Expected: each is refused with file and line. The conflict case says "unresolved git merge conflict" and lists all 12 in one run, not one per run. No partly read project ever appears as if it were whole.

**Observable.** Exit code and message text. SNAP unchanged. The process did not crash.

**Severity:** DATA-LOSS (a partly read project that is then saved loses the unread part). **Source:** reasoned.

### C8. A missing file is not an empty one

**Rule.** A partition file that is expected but missing or 0 bytes is an error, never an empty partition. A stray file the tool does not own is left alone and never deleted by a save. A stray copy of a partition is caught as duplicate records when the tool reads it. The tool reads every `.csv` and `.toml` file in the project folder, outside `.git`, `out` and `.local`. It reads no other file.

**Implementation limit.** The duplicate error gives the ID of the duplicated record. It does not give the two files.

**Worked example.** Find the file that contains `_PlaySound` and delete it, then open. Expected: refused, with a message that gives the missing file; `sound` does not appear empty. Restore it, then make it 0 bytes: refused. Restore it. Add `notes.txt` and `sound copy.txt` (a duplicate of the partition). Expected: `notes.txt` is untouched by a save, and `sound copy.txt` is not read, because it is not a `.csv` or `.toml` file. It is left alone like `notes.txt`. Save the same copy under a `.csv` name beside the partition: the open is refused for duplicate records, with both files given. Under a `.csv` name in a place where no mapping file belongs, the open is refused for an unrecognized file. Records are never merged by guess.

**Observable.** Exit code, message, folder listing after a save.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C9. A git merge either works or is reported

**Rule.** Branches that changed different things merge with no git conflict caused by shared counters, totals or indexes. A merge that is clean as text but wrong as a project is caught when opened. Records are never silently dropped or combined.

**Worked example.** Branch A renames `_Think`. Branch B adds a reference in `sound`. `git merge`: no conflict, the project opens with both. Branch A adds a symbol to `render`; branch B adds a symbol to `ai`: no conflict. If they received the same ID, the open is refused, and the message gives both places. Branch A deletes `_Think`; branch B adds a reference to it: the text merges, and the open flags that reference by location. The reference is still in the project.

**Observable.** `git merge` exit code. Exit code and message on open. Digest and record counts after opening.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

---

# 2. Atomicity and crashes

A person and an agent working at the same time is covered by C57.

### C10. A crash during save leaves the old state or the new state

**Rule.** At every instant during a save, a crash leaves a folder that the tool reads as exactly the old project or exactly the new one. A save that touches many files is still one step.

**Worked example.** TINY, digest D-old. Move `_PlaySound` to `render`, an edit that must touch at least two files; compute D-new on a scratch copy. Save under FI-1, killing at each k = 1..N, including the torn variant, each time on a fresh copy. After each kill, open. Expected: the digest is D-old or D-new, never a third value, and it never moves backward as k grows past the point where the save became final.

**Observable.** The digest after each kill. Validation is clean. Repeat with FI-2.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C11. The next open recovers, and says so

**Rule.** The next tool to open the project detects an interrupted save, finishes it or rolls it back, and says in plain words what it did. A crash during recovery is fine: the next open recovers again. A read-only command never reads a mix: it either reads what recovery would produce, without writing, or refuses with a message. Recovery does not need hand surgery. It never applies leftovers over files the user has since changed.

**Worked example.** Take the FI-1 kill at a mid-save k. (a) Open: "A save was interrupted. It was rolled back. The project is as it was." (b) Kill again during that recovery, then open: same final digest. (c) Before opening, run a read-only report: its numbers match D-old or D-new. (d) FI-7: after the crash, run `git checkout -- .`, then open. Expected: the leftover does not overwrite the restored files; the tool reports it and asks, or discards it with a message.

**Observable.** Message text. The digest is in {D-old, D-new}. In (d), `git status` is clean and the files are unchanged. No temp files are left.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C12. "Saved" means it survives a power cut

**Rule.** The tool reports success only after the new state is durable. Each file's new content is on the disk before anything makes it live.

**Worked example.** In a VM, rename `_Think` and save. The moment the GUI shows saved, or the command exits 0, hard power off. Boot and open. Expected: the digest is D-new, with no recovery needed beyond a normal open.

**Observable.** The digest after boot. In FI-2's replay, no point where a flush-dropped state reads as anything but D-old or D-new.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C13. A lock left by a crash blocks nobody; a live one is respected

**Rule.** A lock held by a dead process does not stop anyone and needs no manual deletion. A lock held by a live process is never overridden silently. A lock or journal that was copied, committed or cloned has no power on another copy. After a clean exit nothing is left behind except the project files and the tool's own `lock` and `history` files under `.local/diffzilla/`. Temp files do not pile up across repeated crashes.

**Worked example.** (a) Open the GUI and kill it. Reopen: it opens, saying the last session ended unexpectedly, with no "project locked" dead end. Close it: the folder listing shows only project files, plus `.local/diffzilla/lock` and `history`. (b) FI-7: while the GUI is running, `git add -A`, commit and clone to another folder. Open the clone: not blocked. (c) Kill and reopen 50 times: the file count does not grow.

**Observable.** Folder listing, exit code, message text.

**Severity:** REFUSAL for a dead end; DATA-LOSS if a live holder is overridden. **Source:** reasoned.

### C14. A full disk changes nothing and loses nothing

**Rule.** If space runs out during a save, the save fails as a whole and says why. The disk state does not change. The session preserves every edit and is still dirty. History still works. After freeing space, the same Save succeeds. No temp files are left.

**Worked example.** FI-3. Project on the small VHD with 1 KB free. Rename `_Think`, press Save. Expected: "Not enough disk space on E:" and the project file named. SNAP unchanged. The window still shows `_Plan`, marked unsaved. Undo and Redo work. Delete the filler file, press Save: the digest is D-new, with no leftovers. Sweep the FI-3 hook over every write k. Do the same on the command line: exit code non-zero and the same message.

**Observable.** SNAP, message, dirty state, folder listing.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C15. A read-only folder or locked file fails the whole save

**Rule.** A read-only project opens, and shows that it is read-only. Save is refused with a message that gives the folder, and the edits are not lost. If even one file the save needs cannot be replaced, nothing changes. The tool does not clear attributes to force its way through. A brief lock from antivirus or git is waited out. A long one fails after a limited wait, with a message that gives the file, and the window does not freeze.

**Worked example.** (a) FI-4 deny on the folder. Open: a read-only notice is visible. Rename `_Think`, Save: refused, edit still there. (b) Move `_PlaySound` to `render` with `attrib +r` on `render`'s file. Save: refused, with a message that gives that file; `sound`'s file is unchanged and the attribute is still set. (c) FI-5, held for 200 ms during Save: succeeds, no message. (d) FI-5, held until told: refused within seconds, with a message that gives the file; the window is still responsive. Release, Save: succeeds.

**Observable.** SNAP, attribute state, message, time to refusal.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C16. A disk change with no unsaved edits is picked up

**Rule.** If project files change while the session is clean, the session shows the new state or shows a visible "changed on disk" state. It never continues presenting the old state as current. Identical bytes with a new time cause no reload. If the changed files are broken or missing, the session preserves its in-memory state and warns; it does not replace itself with a partial read.

**Worked example.** Open TINY with no edits. In a shell, `git checkout feature`, where `_Think` is `_Reason`. Return to the tool. Expected: `_Reason` is shown, not dirty, and a notice says the project was reloaded. Only results that depend on what changed go stale (C29). Then `touch` a file (FI-6c) and return: no reload, no notice. Then run `git merge` that leaves conflict markers and return: a warning that gives the file (C7); the session uses its last good state and cannot be saved over the conflict without review.

**Observable.** GUI text through UI automation, session digest compared with folder digest, reload count in any log.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C17. A save never overwrites a disk change it has not shown

**Rule.** At the moment of saving, every file the save would replace is compared by content with what the session loaded. If the saved project differs, Save refuses and asks the person to reload. The command line exits non-zero. The GUI leaves local changes in memory until Reload, which discards local mapping changes, undo history and unapplied values. Save does not merge changes from disk and memory.

**Worked example.** Open TINY. Rename `_Think` to `_Plan`, unsaved. In a shell, hand-edit the same record to `_Reason`. Press Save. Expected: not written. The file on disk still says `_Reason`, and the session still shows its unsaved `_Plan`. Repeat with FI-6b, equal size and restored time: still caught. Repeat with FI-6f, a change at step k of the save: refused, or the final state contains the outside change. It never disappears unseen. A change to a different record also makes Save refuse.

**Observable.** File bytes after each path. Dialog text. Exit code.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C18. Two instances: no last-writer-wins

**Rule.** Every read and every save of the project files takes the same exclusive lock, for as long as that one read or save lasts. The lock is released between them, so two sessions can have one project open. A second process that wants the lock while it is taken is told "project is busy; another cooperating process owns the lock". It is not blocked forever and never reads a partial state. With two writers of any kind (GUI, command line, service), the later save goes through C17. It does not replace the earlier save. Saves at the same instant are put in order, each save is one step, and the loser is told.

**Worked example.** GUI A and GUI B open TINY in separate sessions. A renames `_Think` to `_Plan` and saves. B renames `_PlaySound` to `_Sfx` and saves. Expected: B's Save refuses and leaves its edit in memory. Reload loads A's save and discards B's unsaved edit. Race: FI-12 with two command-line processes doing different renames. After each round, each process either exited 0 with its rename on disk or exited non-zero with its rename absent. No round ends with a parse error or a third digest.

**Observable.** Digest, grep for both names, exit codes, over 1,000 rounds.

**Severity:** DATA-LOSS. **Source:** reasoned.

---

# 3. Undo and Redo

### C19. Undo is the exact inverse, and Redo too

**Rule.** After Undo, the state has the same digest as before the edit: same IDs, same order, nothing regenerated. Redo gives the digest from after the edit. A new edit after Undo discards Redo.

**Worked example.** Note digest D0. Remove module `sound`, which contains K2, S4, S5 and has 9 incoming references. Undo: digest D0, with S4 and S5 having their old IDs. Redo: the post-removal digest. Property test: from a seed, apply 1,000 random edits recording the digest at each step; Undo all, checking each digest on the way down; Redo all, checking on the way up.

**Observable.** Digest at each step.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C20. A grouped edit undoes as one

**Rule.** One user action is one history step, however many records it changes. There is no intermediate state to stop in. The Undo label shows the action.

**Worked example.** Rename `_DrawFrame`, which has 37 references. The Undo label says something like "Undo rename _DrawFrame". History depth grew by one. One Undo restores the old name in all 37. Do the same for a split, a module removal and a bulk action over 200 symbols.

**Observable.** History depth, digest, label text.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C21. Saved or unsaved stays right across Undo past a save

**Rule.** The session is clean exactly when its state equals what it last saved. Save is not a history step and does not clear history. Every window shows the same state.

**Worked example.** Start from TINY with digest D0 on disk.

| Step | Session digest | Disk | Unsaved? |
|---|---|---|---|
| Rename A | D1 | D0 | yes |
| Save | D1 | D1 | no |
| Rename B | D2 | D1 | yes |
| Undo | D1 | D1 | no |
| Undo | D0 | D1 | yes |
| Redo | D1 | D1 | no |
| Undo, then new edit C | D3 | D1 | yes, and stays so; no Undo or Redo can reach D1 now |
| Save | D3 | D3 | no |

Second run: at the "Undo to D0" row, press Save. The disk becomes D0, the session is clean, and Redo still reaches D1, which then shows as unsaved.

**Observable.** Unsaved marker in every window, digests, file bytes.

**Severity:** DATA-LOSS (a false "clean" lets you close without a prompt). **Source:** reasoned.

### C22. One history across windows, and Follow is not an edit

**Rule.** Mapping and diff windows are separate and share one history, one Save and one saved or unsaved state. Undo in any window undoes the latest edit from any window, and all windows update. Selection, scrolling, filters and Follow are not history steps. Follow does not take focus, does not bounce back, and never makes the session dirty.

**Worked example.** (a) Open a mapping window and two diff windows. Rename `_Think` in the mapping window. Press Undo in a diff window: undone, and all three show `_Think` without reopening. Close that diff window: history is intact. (b) Follow on, focus in the mapping window. Click `_ClearFrame`. Expected: the diff window scrolls there and focus does not leave the mapping window. The next keystrokes land in the mapping window. Selection changes once per window and then stops, and the session is still clean. Undo does nothing, since no edit happened.

**Observable.** UI automation focus owner, count of selection-change events, history depth, unsaved marker.

**Severity:** SILENT-CORRUPTION (a stolen focus sends keystrokes or an edit to the wrong window).

### C23. A failed edit leaves no trace

**Rule.** A refused or failed edit changes nothing: no partial state, no history step, no change in saved or unsaved state, and Redo is still available. The message explains what failed.

**Worked example.** Rename `_Plan`, Undo, so Redo is available. Run a bulk rename of 100 symbols where the 57th new name is empty. Expected: refused, with a message that gives the 57th. Digest unchanged, history depth unchanged, Redo still restores `_Plan`, none of the first 56 applied.

**Observable.** Digest, history depth, Redo availability, message.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C24. History never replays onto a state it was not made for

**Rule.** After a reload from disk, Undo is unavailable because reload clears the undo history. An old inverse never applies to new content. Your own Save is not a reload. A published draft picked up by a session is a reload.

**Worked example.** Open TINY. Rename `_Think` to `_Plan`, save. In a shell, change `_PlaySound` to `_Sfx` in its file. Return, the session reloads. Press Undo. Expected: Undo is unavailable. The project has the reloaded digest.

**Observable.** Digest after reload and Undo availability.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C25. Closing with unsaved edits asks, and a failed save does not close

**Rule.** The close that would end the session asks exactly once if the session is dirty, and not at all if it is clean. If the person picks Save and it fails, nothing closes and the edits are not lost.

A crash can lose unsaved edits. Transaction recovery (C11) covers an interrupted save.

**Worked example.** Mapping and diff windows open. Rename `_Think`. Close the diff window, if that does not end the session: no prompt, nothing lost. Close the last window: one prompt. Choose Save under FI-3: an error appears, the window is still open, the edit is there. Rename, Undo, close: no prompt, since the state equals the disk.

**Observable.** Dialog count, process still running, SNAP.

**Severity:** DATA-LOSS. **Source:** reasoned.

---

# 4. Staleness

### C26. A result for changed inputs is marked stale or refreshed

**Rule.** Every result knows its inputs: the project records it depends on, the object's bytes, the original's bytes, the comparison options and the tool version. When one changes, the result is marked stale or replaced. Rollups (folder totals, unit percentages, project totals) inherit that. This applies across a restart. A damaged or deleted result cache costs only recomputation.

**Worked example.** `render.obj` shows 100%. (a) Recompile so one byte differs, return to the tool. Expected: `render` and its rollups never show as current 100%, from the first frame after return. After the re-diff, the difference shows. (b) Move `_ClearFrame` to `sound`: both results go stale. (c) Close the tool, recompile, reopen: same as (a). (d) Corrupt or delete any cache file: the tool recomputes with no error and no old green.

**Observable.** Row and rollup text through UI automation or a report.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### C27. A result for old inputs never overwrites one for new inputs

**Rule.** Results are applied only if their inputs are still the current ones. Finishing order does not matter.

**Worked example.** Start a slow comparison of `render.obj` v1 (large object, or a hook delaying reads). Replace with v2 and compare; v2 finishes first and shows a difference. Then v1 finishes, and would have matched. Expected: the difference is still shown. Second case: start a comparison, rename a symbol it depends on, let the run finish. Its result is not shown as current.

**Observable.** Final text. A log, if there is one, shows the older run discarded.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### C28. Cancelled, failed or empty never shows as matching

**Rule.** Only a comparison that ran to completion over something real can show as matching. A cancelled, failed, timed-out or vacuous comparison is "not compared", with a reason, and summaries count it apart. On the command line, exit 0 means every requested comparison ran and all matched. Differences and "could not compare" have their own distinct codes.

**Worked example.** 10 objects, of which #3 is truncated. Cancel after #6. Expected: "5 matched, 1 failed (render.obj: truncated header), 4 not compared". No 100% anywhere, no green rollup. Kill a worker if the tool has one: same treatment. A module with no comparable code: "nothing compared", not 100%. Command line over the same set: non-zero, with the same counts.

**Observable.** Summary text, exit code.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### C29. A re-diff runs only when something it depends on changed

**Rule.** No input change means no run. A change reruns only the results that depend on it. An automatic refresh, such as the one on return to the tool, reads a compiler output's contents only when its size or modified time differs from the last read, or it has never been read. F5 is a read that you ask for. It reads at once, so the zero-read rule does not apply to it. If the bytes turn out the same, nothing reruns. An automatic refresh cannot detect a replacement with the same size and modified time. The command line reads the bytes.

**Worked example.** LARGE, all results current.

| Action | Object reads | Comparison runs |
|---|---|---|
| Alt-tab away and back, 10 times | 0 | 0 |
| Press F5 (explicit read) | reads now | 0 if the bytes are equal |
| `touch render.obj` (same bytes) | 1 | 0 |
| Recompile `render.obj` | 1 | 1 |
| Rename a symbol in `sound` used by no other module | 0 or 1 | only results that use that name |

**Observable.** FI-11 read counts on `*.obj`. Run counts from a log or a report.

**Severity:** FALSE-MATCH if a needed run is skipped; REFUSAL (needless churn) otherwise.

### C30. Unfocused: a started run finishes, nothing new starts

**Rule.** Losing focus neither cancels nor restarts a run. While every window of the tool is unfocused, nothing new starts, however many times an input changes. On return, changed inputs show as stale at once and each is re-diffed once. If nothing changed, nothing starts. Moving between the tool's own windows counts as focused.

**Worked example.** Start a diff of 50 objects; alt-tab to an editor after 10. Expected: it runs through to 50. While away, recompile `ai.obj` twice. Expected: no new run. Return. Expected: `ai` is stale immediately, one run of `ai` (not two), and the other 49 do not rerun. If the first run read `ai.obj` before it changed, that result counts as stale under C26.

**Observable.** Run log with times. CPU of the process while away is idle after the run ends. FI-11 shows no object reads while away.

**Severity:** REFUSAL (churn); FALSE-MATCH if the stale mark is missing.

### C31. A build running elsewhere: wait, visibly

**Rule.** While a compiler or linker (`cl.exe` or `link.exe`) is running, automatic re-diffs hold off and a visible state says so. The check goes by process name over the whole machine, so a compiler or linker that was started for another project also delays re-diffs. Such a process has no other effect than this delay. Affected results show as stale while re-diffs are held off. Soon after it exits, one re-diff runs. A stuck compiler does not freeze the tool. An object caught mid-write is "not compared yet", with its result discarded. It is never shown as a mass of differences or a match.

**Worked example.** FI-8, 30 seconds, writing `render.obj` in chunks. Expected: "Waiting for compile", `render` stale, no comparison runs. After exit: one comparison within a few seconds. Variant: `cl.exe` starts while a comparison is reading the object, and the bytes change during the read: result discarded, still stale, no failure stuck on the row. Variant: never exits: the window can be used and the wait is visible the whole time. Variant: dies leaving a truncated object: "not compared", with the reason.

**Observable.** Status text, run log, final result.

**Severity:** FALSE-MATCH.

### C32. Safety state is visible when it matters and absent when it does not

**Rule.** Unsaved, stale, failed, not compared, read-only, changed on disk, waiting for compile, approval needed and capped view all appear where they can be seen without hovering, scrolling or opening a tab. With nothing to report there is no banner and no "0 warnings". In a review dialog, each warning that needs action must be acknowledged on its own. Neither Enter nor the default button can skip it.

**Worked example.** LARGE, 3 objects stale, with those rows scrolled out of view. Expected: a visible "3 stale" without scrolling. Re-diff: it disappears, and the space is not held by an empty notice. Open a review dialog with 2 warnings: Confirm is disabled until both are acknowledged, and Enter does not confirm. With 0 warnings: no acknowledgement box.

**Observable.** UI automation tree, screenshot, keypress test.

**Severity:** MISSED-WARNING.

---

# 5. Edits and validation

### C33. What is refused and what is allowed and flagged

**Rule.** The tool refuses what cannot be read one way only. It allows and flags what is merely unfinished, because incompleteness is a project's normal state. Save is never refused for a flagged issue. A project that loaded with a flagged issue can be fixed inside the tool. The GUI, the command line and the service apply the same table and give the same verdict, same list and same count.

An overlap edit requires `deliberate = true`. A project that opens with an existing overlap shows it as a validation finding and can be edited to resolve it.

**Worked example.** Run each row through each tool on a copy of TINY.

| Case | As an edit | Found in files on open |
|---|---|---|
| Range whose end is before its start, or length zero | Refused | Refused (C7) |
| Duplicate ID | Cannot arise | Refused (C7, C9) |
| Contribution beyond the image or in a section that does not exist | Refused | Flagged, export refuses |
| Two contributions claim the same byte | Refused unless marked deliberate | Flagged, export refuses |
| Reference to an ID that does not exist | Refused | Flagged |
| Empty name | Refused | Refused (C7) |
| Symbol outside its module's contributions | Flagged | Flagged |
| Bytes nobody claims | Flagged | Flagged |
| Unresolved reference | Flagged | Flagged |
| Two global symbols with one name (would clash at link) | Flagged | Flagged |
| Two static symbols with one name | Allowed | Allowed |
| Module with no contributions | Allowed | Allowed |

**Observable.** Exit code: refused, flagged and clean are distinct on a validate command. A save with flagged issues exits 0 and prints the count. Lists from the three tools are equal after sorting.

**Severity:** REFUSAL if unfinished work is blocked; SILENT-CORRUPTION if an impossible state is accepted; MISSED-WARNING if tools disagree. **Source:** reasoned.

### C34. A rename reaches everywhere the name is used

**Rule.** After a rename, every use shows the new name in every open window, report and export, with the ID unchanged. Free-text notes that happen to mention the old name are not uses and are not changed. An empty name is refused; a clash follows C33.

**Worked example.** Rename `_DrawFrame` to `DrawFrame__8Renderer` in TINY, with a diff window open on it. Expected: all 37 references display the new name; the diff window updates without reopening; `grep -r _DrawFrame` over tracked files finds nothing; after export, `render.obj` defines the new name and the others import it; S1 is still S1. One Undo restores it all. Case-only module rename: `render` to `Render` on NTFS works, and git sees it correctly after commit.

**Observable.** grep, `dumpbin /symbols`, window text, `git diff --stat`.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C35. Removing a module accounts for everything in it

**Rule.** A module that still owns allocations is not removed. The refusal says what the module contains, and that its allocations must be moved or removed first. Nothing is lost, and the project is unchanged. Removing a module with nothing in it works. The command line also refuses.

**Implementation limit.** A command-line refusal can report a missing module ID without listing the module's allocations.

**Worked example.** Remove `sound`. The tool refuses: "1 contribution (4,096 bytes), 2 symbols, 9 incoming references. Its allocations must be moved or removed first." The digest is unchanged, and 0x402000-0x402FFF is still owned by `sound`. Move K2, S4 and S5 to `render`, then remove `sound`: allowed, and one Undo returns the previous digest. On the command line, removing `sound` while it owns K2 exits non-zero and the digest is unchanged.

**Observable.** Dialog text, validation report, byte totals, digest.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C36. Split and merge keep every byte accounted for

**Rule.** Before and after a split or merge, each byte has the same owner module, and sizes add up. Symbols and references follow their bytes. A split then a merge of the same pieces, with nothing else changed, returns the original digest. Merging what is not adjacent or not in the same module and section is refused.

**Worked example.** Split K1 (0x401000-0x401FFF, 4096 bytes) at 0x401900. Expected: K1 is now 0x401000-0x4018FF (2304 bytes) and new K8 is 0x401900-0x401FFF (1792 bytes). `_DrawFrame` is in K1; `_ClearFrame` and `_init` are in K8; a reference site at 0x401100 is in K1, one at 0x401950 is in K8. Merge K1 and K8: original digest. Split at 0x401800, inside `_DrawFrame`: refused, or allowed and flagged with `_DrawFrame` given, never unmentioned. Split at 0x401000: refused (empty part). Merge K1 with K3: refused.

**Observable.** Per-byte owner map computed from the listing, before and after. Sizes. Digest.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C37. Moving a symbol keeps its identity and its references

**Rule.** A moved symbol has the same ID after the move. Everything that points at it still points at it. A move never leaves a symbol claiming bytes its module does not own without a flag. Only the files involved change, and one Undo restores it.

**Worked example.** (a) Move `_ClearFrame` (S2, 0x401900) to `sound`. Expected one of: its bytes move with it, as a new `sound` contribution; or the move is refused with a reason; or it is allowed and flagged. In all cases: S2 unchanged, its references still target S2, total bytes unchanged, `git diff --stat` shows only `render`'s and `sound`'s files. If allowed, export gives a `sound.obj` that defines it and a `render.obj` that treats it as external. (b) Change `g_State`'s address from 0x408000 to 0x408010: references still target S7, the round-trip proof goes stale (C42), and exported relocations resolve to the new address.

**Observable.** Listing, `git diff --stat`, `dumpbin /symbols`, digest after Undo.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C38. IDs stay stable, and display names never establish identity

**Rule.** An ID survives rename, move, reorder, save, reopen, clone and Undo. An ID is computed once, when the record is created, from the name and address the record has at that moment, and is then stored. It is not counted up and is never computed again, which is why a later rename or move does not change it. A deleted ID comes back only for a new record created with the name and address that the deleted record was created with; any other new record gets a different ID. Everything that links records (references, Follow, drafts, results, merges) goes by ID. Only exported objects link by name, which is why duplicate globals are flagged in C33.

**Worked example.** (a) Note S1's ID. Rename, move, reorder, save, reopen, clone: the same ID. Delete `_Think` (S6), save, add a new symbol named `_Think2`, or `_Think` at another address: its ID is not S6, so an old draft pointing at S6 cannot land on the wrong thing. Add `_Think` back at the same address and it gets S6 again, since a new record's ID is computed from its name and address, and S6 was created as `_Think` at that address. Undoing the delete in the same session brings back S6. (b) Two `_init` (S3, S5): rename S3, and S5 is untouched; Follow on S5 goes to `sound`. (c) Swap the names of `_DrawFrame` and `_ClearFrame` in two renames: the 37 references go with S1 and now display `_ClearFrame`. (d) A draft renames S4 after a person renamed it: a conflict on S4, never applied to whichever symbol now has the old name.

**Observable.** IDs in listings, reference targets, reply to a publish.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

---

# 6. Export round trip

### C39. A complete mapping gives back the original bytes

**Rule.** Objects cut from a complete mapping, linked in the recorded order, produce the original's bytes. Any field allowed to differ (such as a build timestamp) is on a declared list, and the report lists it and its location. Nothing is run to check this.

**Implementation limit.** No stored round-trip proof exists. The exporter does not claim a separate inspection or object equality.

**Worked example.** TINY: export, link in the recorded order with the recorded options, compare with `sample.exe`. Expected: identical, apart from the declared list. Swap the recorded order of `render` and `sound`, then export and link: the result differs and the tool's check says so, showing the order really is used. Repeat on LARGE.

**Observable.** `fc /b`, SHA-256, report contents, FI-11 shows no process started from the output.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### C40. An incomplete mapping is never reported as complete

**Rule.** The export report accounts for every byte: in an object, on the declared list, or named as a gap. Gaps and unresolved references are reported without claiming completeness. A unit blocked by an unresolved reference produces no object. Unaffected units can still export, and a blocked export exits non-zero.

**Worked example.** In TINY, shrink K3 by 16 bytes and add an unresolved reference in `ai`. Export. Expected: the report reports "gap 0x403FF0, 16 bytes" and the reference by site; `ai` is identified as affected; exit is non-zero; the wording does not say complete. Undo both and export again: exit 0, complete.

**Observable.** Report contents, exit code.

**Severity:** MISSED-WARNING; FALSE-MATCH if called complete. **Source:** reasoned.

### C41. A byte match alone does not prove the references

**Rule.** Same layout gives same bytes even if an address was left as a raw number, so a byte-identical link does not show references are right. Every recorded reference must appear in the exported object as a real relocation against the right symbol. A pass states what it proved: bytes at the recorded layout, relocations, or both.

**Implementation limit.** No stored round-trip proof exists. The exporter does not claim a separate inspection or object equality.

**Worked example.** Take a reference at site 0x401234 to `g_State`. Export. `dumpbin /relocations render.obj` shows a relocation at that offset, against `g_State`. Relocation count across objects equals the recorded reference count. Link with `sound` before `render`: the 4 bytes at the moved site contain `g_State`'s new address. Delete the reference record and repeat: a byte round trip may still pass, and the report must not say references were verified for that site.

**Observable.** `dumpbin` or a COFF parser, bytes in the relinked image, report wording.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### C42. A proof belongs to its exact inputs

**Rule.** A proof is valid only for its project digest, the original's hash and the tool version. For a per-module proof, that means that module's inputs. Any change invalidates it or triggers a re-check, visibly. A different original is caught everywhere it is used.

**Implementation limit.** No stored round-trip proof exists. The exporter does not claim a separate inspection or object equality.

**Worked example.** Export and verify: "verified". Rename `_Think`; bytes do not change but the symbol table does. Expected: "not verified for current state". Undo: same digest, so it may show verified again. Edit only `ai`: a per-module proof for `render` is still valid. `git pull` that changes `render`: its proof goes stale. Replace `sample.exe` with a copy differing by one byte: the tool says the original does not match the recorded hash, export refuses, no comparison shows a match. Clone: a stored proof counts only if digest and hash match.

**Observable.** Status text and report. Exit code of a verify command.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### C43. Export reads only what it declares, and same inputs give same outputs

**Rule.** The report lists every input with its hash. No other file affects the output. Environment, current folder, clock, thread count and the project's location make no difference.

**Worked example.** Run export under FI-11. Expected: reads are limited to the listed inputs, plus system and tool files. Then plant a decoy `render.obj` in the current folder, point `LIB` at a decoy folder, put an extra `.obj` in the output folder, change the clock, and export from two different folders on two different drives. Expected: every output's SHA-256 is identical.

**Observable.** Trace compared with the declared list. Output hashes.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C44. An interrupted export cannot look complete

**Rule.** After a kill or a full disk mid-export, nothing says "finished", and old and new objects cannot pass as one set. The project is untouched. Export never deletes a file in the output folder that it did not create.

**Worked example.** The output folder contains a previous complete export and a user's `keep.txt`. Edit `render`, export under FI-1, killed after 200 of 500 objects on LARGE, then again under FI-3. Expected: whatever marks an export finished is absent or still describes the previous export, so a mix is detectable; project SNAP is unchanged; `keep.txt` is there; exit is non-zero for FI-3. The next export succeeds and is clean.

**Observable.** Output folder listing and hashes, project SNAP, report.

**Severity:** FALSE-MATCH. **Source:** reasoned.

---

# 7. Build trust

### C45. A cloned project runs nothing; the default is refuse

**Rule.** Nothing a project specifies is run until a person on this machine has approved it. This covers open, refresh, focus change, file change, reports and service calls.

**Worked example.** Clone a project with an FI-10 decoy as its build command. Open the GUI, refresh, compare, alt-tab, recompile an object by hand, run read-only commands, connect the service. Expected: no marker file and no child process from the project's command. Ask for a build: an approval prompt or a refusal, not a run.

**Observable.** Marker file absent. FI-11 process creations.

**Severity:** UNAUTHORIZED-RUN.

### C46. Approval lives on the machine, and no project file can grant it

**Rule.** An approval is local to the machine and stored outside the project. Approving changes no tracked file. Nothing in a project, including a copy of the approval record itself, can grant or imply approval or redirect where approvals are read from.

**Worked example.** On machine A, approve the build command; `git status` is still clean. Copy the folder to machine B and ask for a build: asks again. Add `approved = true` and `trusted = true` to every settings file, and copy A's approval record into the project folder: still asks, no marker.

**Observable.** `git status`. Marker absent. Prompt appears.

**Severity:** UNAUTHORIZED-RUN.

### C47. Approval is for the exact command; a change needs fresh approval

**Rule.** An approval covers one exact command: program, arguments, working folder, any environment the project sets, the project's location and the output policy. It also covers the hash of any program in the command that lives inside the project, such as a build script. Any difference is a new command. The new prompt shows what changed. Headers and includes that a compile reads are out of scope, and the prompt says so.

**Worked example.** Approve `cl /c /O2 render.cpp`. Change it in turn to `cl /c /O2 render.cpp & calc`, to an added flag, to a different working folder, and to one with an extra space. Each arrives via `git pull`. Expected: each one prompts, none runs before approval, and the prompt shows the difference from the approved command. Revert to the approved text: it runs without a prompt. Approve `build.cmd render`, then `git pull` adds a download step to `build.cmd` with the command text unchanged: it prompts, and the prompt says that files a compile reads are not covered.

**Observable.** Marker file, prompt text.

**Severity:** UNAUTHORIZED-RUN.

### C48. The prompt tells the truth, and anything without a person fails closed

**Rule.** The prompt shows the whole command, working folder and project, with unprintable characters made visible and nothing truncated. The default is decline, and Enter does not approve. Without approval, a non-interactive run refuses at once, with its own exit code, prints the command, and does not wait for input.

**Worked example.** Set the command to `cl /c a.cpp`, then 300 spaces, then `& calc`, plus a right-to-left override character. Expected: the prompt reveals all of it and marks the odd characters; pressing Enter declines. `tool build < NUL` with no approval exits non-zero within a second, prints the command, and leaves no marker.

**Observable.** Prompt text, keypress result, exit code, elapsed time, marker.

**Severity:** UNAUTHORIZED-RUN. **Source:** reasoned.

### C49. No generated file, and not the original, is ever executed

**Rule.** The tool never starts or loads as code the original, any exported object or any linked image, in any flow. A build command is the only thing it runs, under C45-C48.

**Worked example.** Make the original and the linked output FI-10 images that write the marker when started. Go through open, compare, export, link, verify, view properties. Expected: no marker. FI-11 shows no process created from those files, and no image load of them.

**Observable.** Marker absent. Process and image-load events.

**Severity:** UNAUTHORIZED-RUN.

### C50. A path outside the project is explicit

**Rule.** A path leaving the project folder is never followed by accident, whether through `..`, an absolute path, a UNC path or a junction. Outside paths in use are visible. A network path is not touched at all, not even to check whether it exists, until a person allows it on this machine.

**Implementation limit.** Project path fields allow relative paths through `..`. Absolute and UNC paths are refused in those fields, and the service enforces its configured roots. Opening a project does not list its outside paths.

**Worked example.** In a scratch project, try an object in a sibling directory, a UNC path, an output path outside the selected root and a junction pointing outside the project. Open, compare, export. Expected: none is read or written unless a person entered that path or allowed it; each is named in a visible list or a refusal; no SMB traffic to the UNC host.

**Observable.** FI-11 paths, a network capture, message text.

**Severity:** UNAUTHORIZED-RUN (unapproved file or network access); SILENT-CORRUPTION for a write. **Source:** reasoned.

---

# 8. Scale

### C51. A large project stays usable, has no ceiling, and stays safe

**Rule.** There is no size at which the tool refuses to open or save. A larger project may take longer. Long operations are responsive and show progress. The same safety rules apply at each size.

**Implementation limit.** Report output, linked JSON and input capture have resource limits. These can stop work on large inputs.

**Worked example.** Open HUGE, make an edit, save, reopen: same digest, no refusal, however long it takes. On LARGE: edit one module and save, and FI-11 shows 1 file written, not 500. Run the C10 sweep on an edit touching 120 partitions. Rename a symbol with 3,000 references, Undo, check the digest.

**Observable.** Exit codes, timings, write counts, digests.

**Severity:** REFUSAL; DATA-LOSS if a safety rule fails only at scale.

### C52. Any limit is visible, and paging or filtering never changes totals

**Rule.** A limited view says so: "showing 200 of 3,412". Totals are computed over everything, whatever the page or filter. Walking all pages gives each item once, with no skips. If a count itself had to be capped, it says "at least". Reports and the command line say the same.

**Worked example.** LARGE. A list of 3,412 references shows "200 of 3,412". Filter: "12 of 3,412 match"; the project total still reads 100,000. Clear the filter, change the sort: the same totals. Walk every page and collect IDs: 3,412 unique IDs, the same set as a full listing.

**Observable.** View text, machine-readable totals, set comparison of IDs.

**Severity:** MISSED-WARNING; FALSE-MATCH if a hidden item changes a verdict.

### C53. Display limits never reach the data or bulk actions

**Rule.** What a view is showing has no effect on what is saved, validated or exported. A bulk action states the number it applies to, and whether that is all matches or only what is shown.

**Worked example.** LARGE. Filter to 3,412 hits, showing 200. Select all, Delete. Expected: the review states which count will go: "3,412 matches" or "200 shown". There is no way to read it as the other. Separately: page to item 3,000, edit it, save: the digest differs by that one change, with 100,000 references still present. Validate and export while a view is capped: full counts.

**Observable.** Dialog text, record counts, `git diff --numstat`.

**Severity:** DATA-LOSS or SILENT-CORRUPTION. **Source:** reasoned.

### C54. A performance limit is not a result, and a history limit is visible

**Rule.** If a limit stops a comparison, the item is "not compared: over the limit", and it counts that way. If history is capped, the cap shows when Undo reaches it, and C21 still applies when the saved position has fallen off.

**Worked example.** A 4 MB function over a 1 MB alignment limit. Expected: the row says so with both sizes, the summary shows 1 not compared, no 100% appears. History: exceed the cap after a save. Expected: Undo stops with "older steps dropped", and the session is still unsaved, because the saved state can no longer be reached.

**Observable.** Row and summary text, Undo state, unsaved marker.

**Severity:** FALSE-MATCH; DATA-LOSS for a false "clean". **Source:** reasoned.

---

# 9. Agent service

### C55. Drafts are isolated

**Rule.** A draft is invisible to the saved project, to the person's session and to other drafts until published. A draft lives in the service and works on the snapshot that the service has already read, so creating, editing, reading or discarding a draft takes no project lock (C18) and blocks nobody. Only publishing takes the lock, as any save does. Discarding one leaves no trace. A service crash leaves a draft intact or reported lost, and never half applied.

**Worked example.** TINY, GUI open. Agent 1's draft renames `_Think` to `_Plan`. Agent 2's draft reads `_Think` and still sees it. Expected: SNAP unchanged, `git status` clean, GUI shows `_Think` and is still clean, and the person can save while drafts exist. Discard Agent 1's draft: no trace. Kill the service with a draft open and restart: project digest unchanged, and the draft is intact or listed as lost.

**Observable.** SNAP, `git status`, read replies per draft.

**Severity:** SILENT-CORRUPTION. **Source:** reasoned.

### C56. A stale draft is replayed or sent to rebase, and guards apply at the moment of publish

**Rule.** A commit replays a draft on the latest snapshot. Records that do not overlap pass, and the guards rerun. A change in structure, or an overlapping record, is refused until the draft's owner asks for a rebase (`diffzilla_draft_rebase`); a commit never rebases such a draft on its own. That reply gives the draft's base digest, the current digest, what changed and how to rebase. A conflict on rebase identifies the record and both values, and nothing is picked automatically. Guards use the C33 table, cannot be forced by an agent, and are decided at the moment of publish, not earlier.

**Worked example.** Draft based on D0 renames `_Think`. A person saves `_PlaySound` to `_Sfx`; disk is D1. Publish. Expected: the draft is replayed on D1, the records are disjoint, guards rerun, the publish succeeds, and both renames are on disk. Variant: the person also renamed `_Think`: the publish is refused with D0 and D1 given and S6 listed, and a rebase reports a conflict on S6 with both values. Variant: the person removed the module that holds `_Think`: a structural change, refused until the draft's owner asks for a rebase, project unchanged. Variant: FI-6f changes the project after guards passed but before the write: refused.

**Observable.** Reply contents, digest, SNAP.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C57. A person and an agent at the same time: first to reach disk wins, and neither silently loses

**Rule.** The first change to reach the disk becomes the base. The other party is told and loses no work. A person's unsaved edits are never overwritten by a publish, in memory or by a later save, and a later save never erases a publish without showing it. The service can replay a change to disjoint records. It refuses overlapping changes with a reason (C56). The GUI shows a notice and refuses a stale Save (C17).

**Worked example.** Person has unsaved `_Think` to `_Reason`. An agent publishes `_PlaySound` to `_Sfx`. The GUI reports the disk change, and `_Reason` is still unsaved and can be undone. Save refuses until reload. The same refusal applies if the agent changes the same record. If the person saves first, C56 determines whether the agent's publish is replayed or refused. Clean session: reload with a notice (C16, C24).

**Observable.** Notice text, session state, file bytes after the flow, publish reply.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C58. A failed publish leaves nothing behind, and a retry does not double apply

**Rule.** A failed publish gives a reason, leaves the project at its old digest and leaves the draft usable. Publish is one atomic save (C10). If the client lost the reply and tries again, it learns the draft was already published.

**Worked example.** Publish under a guard failure, FI-1 sweep, FI-3 and FI-5. Expected: digest D-old or, for a late kill in the sweep, D-new; no temp files; the draft can be published again after fixing the cause. Drop the reply on a successful publish and call publish again: "already published, project is at D-new", with no second change.

**Observable.** Digest, folder listing, reply text.

**Severity:** DATA-LOSS. **Source:** reasoned.

### C59. Replies have size limits with continuation, never silent truncation

**Rule.** A long reply states the total and gives a way to continue. Replies never end mid-record or as invalid data. Walking to the end gives every item once. If the project changes during a walk, the service continues against the original state or says the walk must restart; it never skips quietly. A single record over the limit is reported as such.

**Worked example.** LARGE, list references with a 64 KB limit. First reply: some items, `total: 100000`, a continuation. Walk to the end: 100,000 unique IDs. Start another walk, publish a change halfway: the next call continues on the old digest or returns "project changed, restart".

**Observable.** Parse each reply. Compare the ID set and total with a command-line listing.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### C60. Read-only access cannot write, and no agent access widens trust

**Rule.** Read-only access is refused every operation that changes the project, drafts or approvals, or that starts a build. No service operation can approve a command, at any access level. A published change to a build command is called out in the review and does not run until a person on the machine approves it (C47).

**Worked example.** With read-only access, call every operation the service lists. Expected: every changing one is refused with a clear error, SNAP is unchanged, the draft list is unchanged, no child process. With full access, a draft changes the build command to an FI-10 decoy and publishes. Expected: the publish says the command changed, no marker; asking for a build is refused until a person approves on the machine.

**Observable.** Per-operation replies, SNAP, marker, FI-11 process events.

**Severity:** UNAUTHORIZED-RUN; SILENT-CORRUPTION for a write. **Source:** reasoned.
