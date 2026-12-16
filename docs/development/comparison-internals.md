# Comparison internals

The comparison workspace reads inputs and compares them off the GUI thread, so mapper edits never wait for a read. This page explains which worker does what, how results are tied to a mapping revision, and when cached inputs are cleared. What a user sees of this is in the [comparison workspace reference](../reference/comparison-workspace.md).

## Workers and the GUI thread

Each comparison page owns its background work through `LatestTaskRunner` (`src/gui/latest_task_runner.hpp`). A runner is owned on the GUI thread and has one executing task and one replaceable pending task. Work runs off the GUI thread and must not touch GUI state; completions run back on the owner thread. Submitting new work replaces the pending task, which completes as cancelled. Destroying a runner stops and joins its work and discards callbacks.

- Reading inputs and comparing them run on separate workers, so a read in progress doesn't delay mapper edits.
- A runner can have a worker-side context, used by the Symbol page's read worker for the inputs it caches. `retire_context()` cancels work and then destroys the context's children on the worker, before any work submitted later.

## Source context: epoch and generation

A comparison result records the source it was computed from. For the applied draft, the source context labels the session epoch and the draft generation separately from the saved mapping digest; a draft isn't identified by its saved digest. A result, a review or a repair is used only while its epoch, generation and inputs still match the session. Reviews prepared against an older generation are discarded when they come back (for example, a weak repair checks `capture_.generation` and `capture_.epoch` before it applies).

The status bar shows the generation, so a user can tell which draft a result belongs to.

## Coordinating reads with builds

`OutputReadCoordinator` (`src/gui/output_read_coordinator.hpp`) coordinates every output reader and every GUI build in the process on the GUI thread, including workspaces for other projects. It has no approval or process-launch authority.

- An approved GUI build waits until every registered reader is idle, and reads wait until every active GUI build has finished.
- A compile in another program (`cl.exe` or `link.exe`) is looked for only when a read is about to happen. Reads then wait as they do for a build here, and start again when it ends. Asking for a read by hand (F5) goes ahead and doesn't wait for that compile again.
- The compile probe can be replaced in tests. Offscreen runs (tests and screenshot runs) don't install it, since there's no user's compiler to wait for.

Before a read, `wait_for_settled_inputs` (`src/gui/input_settling.hpp`) collects an input stamp without opening the files. After the first scan it checks again only the entries with a recent change. It waits up to 30 seconds while a file is open for writing or its size or write time changed within the last 75 ms (`output_settle_time`), checking every 25 ms. The read itself refuses to share a file with a writer, and reads also wait while `cl.exe` or `link.exe` runs, so the 75 ms only covers a program that closes a file and opens it again to finish it.

When a build of the open object (F7) that diffzilla runs exits successfully and changed the object, `BuildPanel` records the object's size and write time (`mark_outputs_final`, `src/gui/final_outputs.hpp`) before it ends the build. For up to a minute, a read of that file with the same size and write time skips the 75 ms; a write by any program after the build gives it the normal check. The Project page still starts its comparison 250 ms after the build ends: started at once, it ran alongside the Symbol page's comparison of the open function and was started again by the next change it noticed, which made it slower on TS. **Build everything** records nothing, since it does not say which files it changed.

A file that does not parse and was written less than `output_unfinished_time` (3 seconds) ago is read again instead of refused. Measured with a 2 MB source and 30 objects of 3.4 MB: `cl.exe` of Visual C++ 5, 6 and 14.51 creates the object at the start and has it open without read sharing until the last byte is written (up to 3 seconds with a size of 0 before the first write); `lib.exe` and `link.exe /lib` of the same versions do the same with the library, and replacing a member of an existing library writes a new file and renames it over the old one. A read during any of this fails with a sharing violation and waits as for a writer. The 3 seconds only cover a writer that shares reads and pauses between writes. A file from a finished build of the open object is complete, so one that does not parse is refused at once.

## Focus changes

Each page listens for application state changes. When another application becomes active, what's running finishes and nothing new starts: the Symbol page sets `reads_suspended_`, and the Project page sets `suspended_` and stops its debounce and writer timers. The open object is the exception. A workspace Symbol page with an open project row leaves `reads_suspended_` clear, and the Project page still runs a focused comparison of the open object (`may_read_open_object()`), so a rebuild in the editor is compared before the user comes back. A run of the whole project waits for focus. Reviews that depend on what's on screen are revoked, because their inputs can change out of sight. On return, the Symbol page reads again only if the input stamp changed, a refresh was waiting, or the source is an export package.

## The read worker's cache

The Symbol page's read worker caches the inputs it read, including one limited copy of the patched bytes for compiler-preimage comparisons. Ordinary mapping and comparison-preference edits reuse that copy; changes to native records replace it. Mapping edits also reuse the type information already read.

These events clear the worker's cached inputs:

- closing the comparison workspace;
- selecting an export package;
- replacing or reloading the project;
- attaching the image again.

Cleanup runs after active reads stop and before later reads, without joining the worker on the GUI thread. A focus cancellation and an ordinary mapping edit leave the warm cache in place. When an entry is replaced, the previous entry is released before the new one is allocated.

### Compiler-preimage checks

Before using the patched bytes, the worker verifies every legacy-v1, strict-v2 and comparison-v1 storage owner, every weak projection and every ordinary weak expression against those same bytes. One invalid owner or weak field can therefore block a compiler-byte comparison elsewhere in the project, and the error identifies the owner or evidence record. Reusing a proof requires the same revision of the bytes read. A cancellation, an image mismatch or a failed proof clears earlier successful checks.

## Project page caches

The Project page stores up to 512 MiB of inputs in memory after reading them (larger sets still compare) and caches at most 128 MiB of normalized symbol inputs beside its report. A calculation is reused when its bytes, type information and normalized inputs are unchanged; each new report still resolves pairing, references, masks and extents again, and incomplete calculations are always recomputed. The rules a user can see are in [Saved reports and caches](../reference/comparison-workspace.md#saved-reports-and-caches).

Each whole-object result is written to the image store (`*.fragment`) as soon as its object finishes, before the memory limit for retained results can drop it. A later refresh takes an unchanged object's result from memory or, failing that, from its fragment, under the same key and proofs, so it does not compare the object again. Fragments have their own 512 MiB limit beside the 512 MiB for the store's other files. A fragment written during the current save is never removed by that save's trim. When the report is saved, an object record whose source digest (key, defined names, dependency proof, input and symbol rows) matches the previous manifest keeps its file and is not serialized again.

A Project frame that arrives while another workspace page is in front updates the status, the object tree and the open page. The Project page's symbol and coverage tables, and the Objects, Not in any object and No pair tables, are filled when the Project page comes to the front. The previous frame is freed on a background thread.

`image_store_context` takes three mapping digests: every record, the records a comparison reads, and those records with symbol sizes left to each object. `image_revision_digests` computes them in one pass and writes each record as text once for the digests that read it the same way; `diff_image_store.one_pass_revision_digests_match_each_digest` checks each against the digest computed on its own.

Before the Project page reads the saved report, `ImageResultStore::load` compares the size and write time of every saved input with the files under the objects folder, and gives up on the first change. A changed object therefore costs no read or hash of the saved report and object files. A library list that is not in memory yet (after a restart, or in a new `diffzilla diff --cache` process) is made by walking `library_paths` again; before, a missing list counted as a change, so the CLI compared every object again and the Project page took each object's result from the store instead of the saved report.

The image store collects the report history (`*.history`, read by **Got worse since the last build**) during its scan of the report and stops collecting at 32 MiB. It writes the history in a compact form, `"history_format": 2`: each symbol row gives its object as `history_input`, its place in `inputs`, instead of repeating `input` and `member_identity`, and a row with a `symbol_id` and no Locate candidates leaves out `name` and `name_sha256`. Score changes find a row by its object and `symbol_id`; only previous Locate candidates read the name, and those rows still have it. The reader gives each row its `input` and `member_identity` back. A history without `history_format` is the full form written before and is read as it is; a form the reader does not know is not used. A compact history over 16 MiB is not written, and the next run that has no published report in memory, which is the first one after a restart, reads the history from the whole saved report instead. The rows are the same, it only takes longer. RA2's history is 8.9 MiB in the compact form and 16.6 MiB in the full form.

[Architecture](architecture.md) · [Testing](testing.md) · [Documentation index](../index.md)
