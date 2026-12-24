# Comparison workspace reference

This page lists the rules behind the comparison workspace: sources, pairing, masks, reading and refreshing, caches, limits and coverage. For how to use the workspace, start with [Comparing objects and symbols](../manual/compare-objects.md). Scores, criteria, padding, chips and progress figures are in the [comparison scores reference](comparison-scores.md). Special inputs such as compiler preimages, packages and weak references are in the [comparison evidence reference](comparison-evidence.md).

## Comparison sources

The source selector in the header chooses where the original side comes from. It applies to every page of the workspace.

| Source | Reads | Mapping actions |
|---|---|---|
| **Applied mapping** | The draft as last applied. Inspector text that is not applied is **not** included. The status bar shows the draft's generation and whether it is saved. | Available. |
| **Saved mapping (read-only)** | The loaded saved revision and its settings, separate from draft edits. It changes only after you save or reload; diffzilla does not read the metadata again on its own. | Off: rename, reference repair, default replacement and changes to saved pairs. |
| **Export package (read-only)** | A revision 2 export package. See [Export packages](comparison-evidence.md#export-packages). | Off. |

- **Switching windows.** **View > Mapper** brings the mapper forward without changing its address or selection. **View > Comparison** in the mapper returns to the current workspace page and selection, or opens **Project** the first time.
- **Mapper** in the workspace header (Ctrl+M) goes to the selected row's original address when available. Otherwise it brings the mapper forward at its current address.
- **Opening from the mapper.** **View > Compare this symbol** (Ctrl+1) opens the **Symbol** page on the selected mapped symbol. With a project open and no symbol selected, it opens the **Object** page. With no project open, it opens the **Symbol** page with an empty symbol list ("Choose your object to list its symbols") and the status "Choose the object built from this code. Its symbols then fill the list, and choosing one compares it." Only **Export package (read-only)** needs no open project or executable.
- **Undo, Redo and Save.** The shared **Undo**, **Redo** and **File > Save** always act on the current draft, whichever source is selected.
- **Rejected fields.** A field that is unresolved in a saved revision may already be rejected in the draft. Selecting the old source does not reopen it.
- **Results being replaced.** While a replacement result is computed, the old rows are still shown and are marked stale. Their edit and navigation actions are off.
- **Cleared target.** Clearing the target symbol leaves the old rows stale, with repair and navigation off.

## Pairing rules

A mapped symbol is paired with a rebuilt definition in this order:

1. A pair saved for this object.
2. The same raw linkage name.
3. A single MSVC anonymous-namespace counterpart.
4. A recorded alias in that object.

With **View > Follow mapper** on, the Symbol page selects the mapper's symbol by stable ID and applies these steps.

- **Demangled names** are never used for pairing.
- **Aliases.** Recorded aliases are observations, not a reason to merge identities. Collisions and several matching definitions need a pair that you save.
- **No alias fallback.** Compiler literals and deleting-destructor spellings get no automatic alias fallback. Weak destructor equivalence needs proof from the compiler or the link.
- **Anonymous namespaces.** Pairing ignores only the eight hexadecimal digits in a raw `?A0x########@@` component. The function name, scope, calling convention and type spelling must still match. Both sides show their raw names. Several candidates in either unit need a saved pair. A saved pair reserves its rebuilt definition ahead of this fallback.
- **Criteria after pairing.** Relocation-name criteria still apply after pairing.
- **Not supported.** Automatic pairing by import decoration or by generated symbol role is not supported. Saved-project JSON rows have a `generated_role` field for reviewed roles.
- **Which rule paired a symbol.** **View > Details**, the score tooltip and the JSON `pairing_rule` give the rule. Folded occurrences use `fold-emission`; numbered names paired by references use `link`.
- **Symbol field.** The **Symbol** field of **Options…** accepts a mapped symbol ID or raw linkage name. Use an ID when names are ambiguous. Entering an original symbol's ID while a rebuilt symbol is selected pairs the two for this comparison.
- **Saved pairs.** **Pair these two symbols** (in the **Compare** and **Mapping** menus) and **Pair with this one** save an object-scoped pair of the original symbol's ID and the rebuilt linkage name. Pairs are draft edits covered by Undo and Redo and written by Save. They are stored in `diff/pairs.csv`. The steps are in [Pair symbols whose names differ](../manual/compare-symbols.md#pair-symbols-whose-names-differ).

In image mode and on the Project page:

- **Priority.** A saved pair takes priority over the same raw name when the input has a known comparison unit. An ambiguous or unbound input cannot use the pair of another unit.
- **Deleted targets.** A deleted target leaves a stale decision to review; it never selects a replacement with the same name.
- **Local owners.** Automatic local-owner preferences are separate from a reviewed pair and its ownership findings.
- **Build hashes.** Names that differ only by a build's anonymous-namespace hash still pair. Locate and not-built counts use distinct stable IDs even when raw names repeat, so a same-named static in another module cannot hide a missing local definition.
- **Pair with this one** and **Pair** in the pair list record the pair in the input's known object. Conflicting one-to-one pairs are refused, and an unknown or ambiguous input object cannot borrow another object.
- **Pair list.** It lists the other side's symbols of the same object and kind: for your definition, the original symbols of the object's module; for an original symbol, the definitions of your object. Symbols with no pair are listed by default; **Show paired symbols** adds the rest. Each candidate is compared with the symbol on a low-priority thread, with the same options as Pair with…'s similar-code ranking, and the list is sorted by that match, highest first. Nothing is paired automatically. Pairing is one Undo step and does not remove the old pair before the new one is saved. The function is then compared with its new pair at once; the object's comparison replaces that result when it arrives.
- **A pair that breaks.** When the open function's definition is no longer in its object, for example after a rename in your source, the Symbol page shows the pair list for the original symbol in place of the diff.

## Comparison unit

For applied and saved sources, the **Object** field beside **Symbol** in **Options…** accepts a stable object ID or a unique name. Press Enter to apply it; clear it for automatic selection.

- **Several units in a module.** A physical symbol in a module with several translation units needs a unit that you choose, and that unit must own the physical layout.
- **Definitions in another unit.** To compare a definition in another unit, select its reviewed emitted occurrence instead. If a unit is also given for an emission, the two must agree.
- **A unit you choose** appears by resolved ID in **View > Details**. Automatic refresh is pinned to that ID; deleting the unit cannot select another unit with the same name. Press Enter for a new name lookup.
- **View only.** Unit selection changes only the view, and is not reset when you switch between applied and saved sources. Package mode has its own unit selector.
- **Settings key.** The unit key in `diff.toml` is the stable comparison-unit ID. In the older layout with one unit per module, it is the module ID.

## Masks

Applied-draft and saved-snapshot comparisons use the masks saved with that source, in `diff/masks.csv`. The steps are in [Mask bytes that can't match](../manual/compare-fixing.md#mask-bytes-that-cant-match).

### What a mask changes

- **Scores.** The status shows raw scores, and adds effective scores and the count of bytes each side leaves out. Counts by kind are listed too; they can overlap.
- **Rows.** Masked tokens are dimmed, rows have a mask marker, and tooltips show raw and effective row findings.
- **Details.** Selecting a row shows the mask IDs, kinds and notes that apply in **View > Details**. Mask details on the page are limited; CLI JSON includes every finding.
- **Data views.** Data statistics are raw. Hex, Words and Strings show the same mask decisions.
- **Fully masked.** A comparison that is masked completely has no effective percentage.
- **Limits.** Masks never confirm a size, repair a missing input or excuse a placement difference.

### Adding and editing masks

- **Suggested range.** **Mapping > Mask these bytes…** on a row or cell with bytes suggests the span from the first through the last differing raw byte in that row. With no usable byte counterpart, it suggests the range of the selected row.
- **Review.** Review the range, side, kind and the required reason before applying. The default location is relative to the selected stable symbol or emission. File offsets and RVAs can also be entered as decimal or `0x` hexadecimal values.
- **Relocation fields.** A symbolic reference difference can require a whole relocation field. A raw-byte suggestion does not prove that field's extent.
- **Large ranges.** Ranges above the configured confirmation threshold show a checkbox you must tick. Changing the range, side, anchor, unit or kind clears it.
- **Fixed values.** The original image hash and an existing decision's ID do not change. **Technical details** in the dialog shows them.
- **Masks dialog.** **Compare > Masks…** opens the **Masks** dialog with every saved decision, including other objects, stale image bindings and missing symbols. Filter the table, then edit or remove one decision.
- **Undo and Save.** Each accepted action is one Undo/Redo group in the applied draft. Nothing is written until you save. These controls are off for saved snapshots and packages.
- **Cancelling.** Closing the editor or cancelling changes nothing. If the comparison changes while a dialog is open, the edit is discarded and you review it again against the new input.
- **Post-link masks.** Post-link mask records can be stored, but they leave no bytes out until mask binding can verify their patch records against the source image.

### Usefulness findings

| Finding | Meaning |
|---|---|
| **no longer needed in this comparison** | Every requested side of the whole decision range was checked and has no strict difference. |
| **Matches here** | Only the part that was read matches. |
| **usefulness unknown** | Proof is missing or the analysis did not finish. |

Findings follow the active criteria and symbolic field decisions. Different stored relocation words can already compare equal, while identical words can still refer to different symbols or storage. Findings describe this comparison, not raw file identity or a newly proved size. They never remove a saved decision.

### Turning masks off

**Ignore masks** in **Options…** compares without saved masks until you clear it. It is temporary: it does not change the project, its history or the saved policy, and **Set as project default** leaves it out. Clearing it, or **Use project defaults**, restores the source's policy. Package comparisons do not use project masks, and the control is off there.

The project's mask policy is the **Ignore masks** checkbox under **Comparison defaults** in the Settings window, saved as `masks.enabled`. See [Project settings](../manual/project-settings.md#settings-window).

### Masks on the Project page

Scores and states:

- **Effective columns.** The table adds effective strict and code-only scores and an effective state when decisions exist.
- **Unmasked figures.** Existing scores, row tints, exact-match counts and original coverage are not masked, under the chosen padding policy.
- **matches with masks** does not add exact-match credit. **all-masked** has no effective percentage.
- **Saved-project aggregate reports** apply masks too.

Counting the bytes masks leave out:

- **Summary.** The summary counts the object's own excluded bytes, including full allocation context. Details list decision IDs, notes and coordinate findings.
- **Overlap.** Overlapping kinds can count the same byte.
- **Other copies.** Listed-range counts and effective physical exclusions can differ when another copy still requires the same byte. Unclassified original allocation tails are still shown.

Coordinates and scope:

- **Units.** Unit-bound masks need a known input unit, even when the target's ownership is wrong.
- **Coordinate spaces.** Original RVAs and rebuilt file or container offsets are different coordinate spaces.
- **Outside the scan.** Headers, overlays and rule masks are outside the symbol scan. Masking never changes Locate ranking or supplies a missing size.

## When objects are read

Objects, libraries and PDBs are not watched in the background.

- **Change chips.** When an input changes on disk, the Symbol page shows **object changed**, the Project page **objects changed** and the Linked exe page **inputs changed**. Nothing is read until you press F5 or switch back to diffzilla, except the object open on the **Symbol** page (see [Switching to another application](#switching-to-another-application)).
- **Compiles.** Before a read, the pages wait while another program runs `cl.exe` or `link.exe`, showing **Waiting for the compile to finish**. F5 during that wait reads anyway.
- **Files being written.** The pages also wait, for up to 30 seconds, while something has an input open for writing or wrote it within the last 75 ms. This only delays a read, so a compile in another project costs a wait and nothing more. An object that **Build** (F7) wrote is read as soon as the build ends, without this wait.
- **Unfinished files.** An object or library written in the last 3 seconds that cannot be read whole counts as still being written, as when a program that lets others read its output pauses before it finishes. The pages wait for the rest instead of showing an error. After 3 seconds, the file is refused as unreadable; an older file that cannot be read is refused at once. Visual C++ `cl.exe`, `lib.exe` and `link.exe` lock the file until it is complete, so their output always waits as **Files being written**.
- **Mapping edits.** Applying a mapping edit while diffzilla is active compares again using the object already read, without reading it again.
- **Edits during reads.** Reading and comparing run in the background, so reading does not delay mapper edits.
- **Missing objects.** An object that was compared before and is no longer on disk shows its last comparison, marked out of date. The project totals are computed from the current scores of the other objects and the last scores of this one. A symbol that another object defines now, or that is no longer in the mapping, is left out of the last scores; undoing the mapping edit brings its score back. **Closest to done** includes the last scores of a missing object and marks them **out of date**. An unused **Not in the original** mark is not reported while its object is missing or cannot be read. **F5** on the Project page removes missing objects, except the one whose diff is open and those that the last failed build deleted.
- **Failed reads.** A locked, partial or unsupported object leaves the previous comparison stale, with the error shown. A failed reload never makes an older copy of the inputs available for edits or navigation.

### Switching to another application

On every page, a read or comparison that is already running finishes, and nothing new starts until you come back. The one exception is the object open on the workspace's **Symbol** page: when you rebuild it from your editor, diffzilla compares it while the editor is in front, so the new diff is ready when you come back. The rest of the project waits.

| Page | While another application is active | When you come back |
|---|---|---|
| **Symbol**, a function opened from the workspace | The open object is compared again when it changes on disk, after a build or after a mapping change, as if diffzilla were active. Weak-reference reviews are discarded, and a waiting module review can no longer be opened. | diffzilla updates the scores from the inputs already read, or reads them again if they changed since. |
| **Symbol**, other sources | A refresh you ask for waits. If the result shown is out of date, the status reads **This refreshes when you come back to diffzilla.** Mapping changes made in the meantime do not start a read. Weak-reference reviews are discarded, and a waiting module review can no longer be opened. | diffzilla reads the inputs again if they changed or a refresh is waiting; otherwise it updates the scores from the inputs already read. |
| **Symbol**, export package source | As for **Symbol**: a refresh you ask for waits with the same status. The focus change alone cancels nothing and does not mark the rows out of date. | diffzilla always reads the package and the object again, and a comparison that is still running starts again from the new read. |
| **Project** | A comparison of the open object alone still runs: the first step of a refresh (**Open object compared. The project is compared when you return to diffzilla.**), or every refresh with **View > Automatically refresh only the open object**. A comparison of the whole project does not start; the status reads **The comparison will start when you return to diffzilla.** or **Scores out of date. They refresh when you return to diffzilla.** An open review closes. | diffzilla checks the names, sizes and times of the inputs, and reads again only if something changed. The whole project is compared then. |

### While the Linked exe page is in front

The **Project** comparison does not start while the **Linked exe** page is in front, or while that page is still reading or comparing. A change it notices meanwhile (a rebuilt object, a mapping edit) marks its scores out of date, with **Scores out of date. They refresh when you leave the Linked exe page.** or **Scores out of date. They refresh when the Linked exe comparison finishes.** The comparison starts when you open the **Project**, **Object** or **Symbol** page, or when the Linked exe comparison finishes while one of them is in front. A Project comparison already running goes on. The comparison of the object open on the **Symbol** page alone (after it is rebuilt, or with **View > Automatically refresh only the open object**) does not wait.

### Builds

- **Waiting for reads.** An approved GUI build first waits for output reads in every comparison workspace to finish, including workspaces for other projects.
- **Reads during a build.** Reads are suspended until every active approved GUI build has finished. Refresh and focus events wait for that.
- **Mapping edits during a build** can still compare against the previous rebuilt input.
- **After a build,** diffzilla reads the outputs while it is active, or when you switch back. The object open on the **Symbol** page is read and compared at once, even while another application is active.
- **Project page.** Approved builds cancel pending Project page work and turn off stale navigation.

## When results refresh

| Option | Window | Default | Saved |
|---|---|---|---|
| **View > Automatically refresh only the open object** | Comparison workspace | Off | User settings, for every project. |
| **Refresh after mapping edits** (in **Options…** and the **View** menu) | Project page | On | User settings, for every project. |
| **View > Refresh match scores after edits** | Mapper | On | User settings, for every project. |

- **Default.** When the open object is rebuilt, diffzilla compares that object first and shows its results on the Object and Symbol pages. It then compares the project in the background, and the Project page and object tree show those results when they are ready. Opening a COMDAT function compares that function alone.
- **Open object only.** diffzilla compares only the open object when it is affected. Other objects are read again only when they changed or the cache dropped their names. Other affected objects show their last results, marked out of date, until you open them or run **Compare everything**. An object you open is still up to date when you open another, until it is rebuilt or the mapping changes; opening it again does not compare it again. While this option is on, the mapper pauses its automatic match-score refreshes; **View > Refresh match scores** still compares every object.
- **Refresh after mapping edits** updates the Project page after each mapping edit. When it is off, F5 refreshes after edits. A changed object is still read when you come back to diffzilla.
- **Edits from old results.** After a mapping edit, the comparison shown is older than the mapping until the refresh arrives. Until then **Pair with…** and **Mark not in the original** on the **No pair** tab are off, and their tooltip says why. With **Refresh after mapping edits** off, press F5 to turn them on again. The refresh keeps the selected row.
- **Refresh match scores after edits** applies while match scores are shown in the mapper. A newer edit cancels a running refresh, and the objects it already finished are still available.

### What a Project page refresh reuses

- **Inputs reused.** Mapping edits, comparison-policy changes and switching between applied and saved sources can reuse the inputs already read, when their context still agrees. The status says **inputs reused** or **inputs read**.
- **Saved scores.** Reopening or refreshing can show a saved comparison when the mapping, settings, object inventory, and type PDB checks still agree. After a new comparison, the Project page shows its scores before saving the report in the background.
- **New comparisons.** When the saved scores are out of date, the Project page resolves pairing, references, masks and extents for the selected mapping revision. A new read checks changed outputs and can reuse inputs whose file stamps and type PDB checks still agree.
- **Reused calculations.** A new read can reuse a calculation when the bytes, type information and normalized inputs are unchanged. The status counts comparisons reused and computed. Cache limits affect reuse, never coverage.
- **Outside changes.** Changes made outside diffzilla while it is active need F5, unless an approved build signals them.

### What stops a running Project page comparison

- **Mapping edits.** A mapping edit can reuse a compatible comparison that is still running. Replacing the inputs of one definition stops only that calculation.
- **Other events.** **Cancel**, F5, input changes and builds stop old jobs. Compatible work can survive the cancellation of an obsolete report.
- **Failed refresh.** A failed refresh that you asked for leaves the old view stale; another mapping edit cannot make those old inputs current.

### Order and selection

- **Selected definition first.** The selected mapped definition goes first in the next report when pairing still identifies it uniquely, and the rest of its object follows before other objects. The final report order does not change.
- **Reselection.** Refresh reselects a definition within the same input scope by the hash of its raw name and its physical input identity. An ambiguous replacement needs a new selection.
- **Complete report.** Opening a row, navigating to the original, coverage, similar code, mapping repairs and saving defaults all use the complete current report, so they become available when it finishes.

### Project page reviews and mapping actions

- **Off.** Saved sources, stale revisions, focus loss and builds turn off Project page mapping actions.
- **Cancelled reviews.** A context change during a review cancels it. Discovery reviews are cancelled when their source context changes, even after choosing a manual definition. Preparation can finish while the mapping is busy without cancelling its own review.
- **Edit names.** A linkage name that cannot be shown in full, or is too long, cannot become an edit name.

## Saved reports and caches

| What | Where | Notes |
|---|---|---|
| Last match report | `.local/diffzilla/diff/match-report.json` | Written by each mapper match-score refresh. Restores the **Match** and **Exact** columns when the project opens, greyed if the saved mapping changed since. |
| Unit cache | `.local/diffzilla/diff/cache/units` | Shared with `diffzilla diff --cache`. Delete the folder to drop old entries. |
| Project page results | `.local/diffzilla/diff/cache/image` | Object results and the last Project report. Each object's result is saved when that object is compared. After an edit, objects whose inputs did not change are taken from here. At most 512 MiB of object results and 512 MiB of other files; the oldest are removed first. Delete the folder to compare every object again. |
| Replica routes | `.local/diffzilla/diff/cache/image/replica-groups` | One file for each prepared replicated group. A group is prepared again when its copies, its roles, the functions that refer into it or the diffzilla build change. At most 32 MiB; the files used least recently are removed first. |
| Type objects | `.local/diffzilla/types` | Written by **Build types…**. |

`.local` files are never committed.

### Mapper refreshes

A mapper refresh compares again only the units whose object, archive or PDB changed, or whose part of the mapping changed, and takes the rest from the unit cache. The status line says how many.

- **Mapping edits.** A mapping edit compares again the units that read the edited contributions, symbols or references. Renaming a function compares its own unit and the units that refer to it, not the whole project.
- **Everything again.** Every unit is compared again after other mapping changes, any option change, a different original image or a new diffzilla build. The same happens for every mapping edit in a project that uses folded contributions, or proof features ([mapping records](mapping-records.md), [storage proofs](storage-proofs.md)) other than absolute references, generated roles and library modules.
- **Cancellation.** Completed units are still in the cache after cancellation, and later refreshes reuse them to update totals.
- **Unsaved drafts.** Unsaved mapping edits are keyed by content, so undoing back to an earlier draft, or saving it, reuses that draft's units.
- **Same scores.** Scores are the same as those of a full comparison.

### Symbol page and Project page

- **Object score.** The Symbol page also scores the symbol's whole object in the background, by the header's criteria, once per object and mapping revision, so a score appears even without a saved objects folder. Until that finishes, it shows the last report's row for the object.
- **Compiler preimages.** For compiler-preimage comparisons the Symbol page reuses the patched bytes it read across ordinary mapping and comparison-preference edits, and reads them again when native records change. See [Compiler preimages](comparison-evidence.md#compiler-preimages).
- **Type information.** Mapping edits reuse the type information already read.
- **Project page inputs.** The Project page saves up to 512 MiB of inputs in memory. Larger sets still compare, and a later refresh reads again what could not be saved.
- **Symbol inputs.** The Project page also caches at most 128 MiB of normalized symbol inputs beside its report. Leaving something out of that cache affects only whether details are available, never scores or coverage. A row that is not paired, refused or left out never opens a different symbol instead. Narrow the input scope if the cache leaves out a detail you need.

How these caches are managed is in [Comparison internals](../development/comparison-internals.md).

## Limits

| Limit | Value |
|---|---|
| Rows shown on the Symbol page | 8192. Rows not shown still count in scores, causes and data statistics, and this limit does not make the analysis incomplete. A branch destination beyond the shown rows is labelled but cannot be followed. |
| Original data read for a preview in the GUI, per symbol | 1 MiB of initialized original data and 65,536 reference fields. The CLI allows 64 MiB and 100,000. |
| Export package symbol list | 256 symbols, with a case-sensitive filter. |
| Library member list | 256 matching rows per page. |
| **Find similar code** candidates | Three per row. |
| Typed view array elements | 256. |
| Project page inputs in memory | 512 MiB. |
| Project page results on disk | 512 MiB of object results and 512 MiB of other files. |
| Project page symbol input cache | 128 MiB. |

Large detail records in **View > Details** show the first part only; the CLI JSON report includes the full record. Data views render from the inputs read, up to a limited number of rows, and the view notice reports displayed rows separately from comparison completeness.

## Coverage

The **Coverage** tab of the Project page shows the original image as ranges. The guide is [Coverage tab](../manual/compare-project.md#coverage-tab).

| Legend label | Meaning |
|---|---|
| **exact** | The range matches. |
| **size unconfirmed** | The bytes match, but nothing confirms where the symbol ends. |
| **masked** | Masks leave the range out. Shown with **With masks** only. |
| **not compared** | Mapped, but not compared. |
| **not in any module** | Not mapped. |
| **comparison unfinished** | Differing, and covered only by comparisons that may change. |
| **differs** | The range differs. |

- **Extent.** Coverage ranges are image-section extents; PE headers and file overlays are not in the table.
- **Masks.** **Ignoring masks** shows matching, differing, mapped but not compared, and unmapped ranges. **With masks** adds excluded ranges. A byte is excluded only when every comparison that covers it excludes it; an unmasked differing copy leaves it required.
- **Criteria.** Matching uses the selected criteria and padding policy and does not create new exact-match credit.
- **Switching views** uses data already read, and the selection follows the original address. The strip does not change its zoom when switching between raw and effective coverage.
- **Pixels.** At image scale a pixel can contain several ranges. **differs** wins, then **comparison unfinished**, **not in any module**, **not compared**, **masked**, **size unconfirmed** and **exact**. The tooltip identifies the range that pixel selects. Colour widths at this scale are not progress percentages.
- **Screen and JSON.** The **comparison unfinished** and **size unconfirmed** labels on differing ranges come from the report's differing ranges. On screen these ranges are not shown as differing, and **below 100%** counts a **comparison unfinished** row without counting it as differing. The JSON report counts those ranges as differing.
- **Stale data** is still available for inspection, with mapper navigation off.

## Partial allocation moves

**Review partial allocation…** moves an original VA range that you enter to another module. The steps are in [Move part of an allocation](../manual/compare-placing-code.md#move-part-of-an-allocation).

- **Boundaries.** The start defaults to the selected symbol. A size declared in the original can supply the end; otherwise you enter it. Rebuilt and PDB sizes never set these boundaries.
- **Refused cuts.** **Review range** checks the proposed splits and lists every affected symbol and source field. It refuses a cut through a known symbol extent or a saved four-byte field, or one that leaves a COMMON part without a symbol.
- **New parts** use the original logical section. Split tails have no recorded alignment.
- **Rebases.** Splitting can separate a reference's symbolic target from the bytes its addend addresses. The target/addend table shows **Rebase to symbol** for a new symbol target and **Rebase to allocation anchor** for a new anchor. Each row shows the intended original destination and decision state.
- **One-past targets.** A saved named expression at a known object's one-past end points to its original target; the table marks it **Use the saved one-past target**. Sharing a boundary address does not show that the next object is the intended target. These are reviewed mapping choices, not compiler-expression or link proofs.
- **Rejected and unresolved bindings** do not change.
- **Confirmations.** Review the validation findings after the edit, confirm the range, and separately confirm all listed rebases before **Apply**.
- **Apply** splits and moves the range as one Undo group. Symbol names, IDs and sizes, original bytes and reference observations do not change. Nothing is written until you save.
- **Invalidation.** Editing either boundary invalidates the prepared review, and context changes cancel it. Ordinary proof and ownership validators still apply; a range owned by a proof may need its own mapper review first.

**Review allocation ownership…** moves the whole allocation and asks you to confirm that scope. Names, IDs, reference decisions and addends do not change. COMDAT "defined elsewhere" rows do not propose a move.

**Define function…** opens the native discovery review of the mapper. Discovery reads the original executable; the compared size of the candidate does not set the function boundary. Review the extent and uncertainty before **Apply**, including when choosing a manual definition.

## Incremental-link tables

On the **Symbol** page and **Linked exe > Code / data**, an original `call` into a candidate incremental-link table can show a second line: `call target VA → jump destination VA`. The call operand is on the first line. The destination gets a name only if one mapped function, and no other, starts there. **Inspect original call target…** opens either address in the mapper. The tooltip gives the candidate range and slot count.

Detection is limited to PE32 x86. It looks for consecutive five-byte jumps at the start of executable `.text`, between short runs of `INT3` padding, with several distinct destinations in later file-backed `.text`. It does not use the entry point to find the table. The jumps are checked against the original bytes, but the pattern does not prove that the linker made the table or that the rebuilt call reaches the same destination. It changes no score, byte match, pairing or mapping.

## Project settings files

`diff.toml` stores relative source and rebuilt roots, per-unit paths and comparison defaults. The **This machine** copy is `.local/diff.toml`. These files never run commands. The **Settings** window edits them; see [Project settings](../manual/project-settings.md#settings-window).

```toml
schema_version = 1
rebuilt_root = "../build"

[units.unit]
object_path = "unit.obj"
source_path = "unit.cpp"
complete = false

[criteria]
name = true
mapped_address = false
data_value = false
addend = true
storage = true
type = true
relax_externals = true
```

- **Relative paths.** Paths are relative to the project root plus the configured rebuilt root (the **Objects folder** in Settings), and may point outside the metadata folder.
- **Directory links.** Rebuilt object and library paths resolve directory links before following `..`, using the same rules as shared build commands. Resolution happens when inputs are read; choosing a configured path does not touch the filesystem. Project and package reports use the same rules.
- **Type PDB.** A unit's `type_pdb_path` sets its default type PDB, relative to the rebuilt root.
- **Object choice.** With no object chosen on the Symbol page, following a mapped symbol opens its configured path. A file you choose on the Symbol page takes precedence.
- **Other files.** Manual pairs are in `diff/pairs.csv`, masks in `diff/masks.csv`, and ignored decisions in `diff/ignored.csv` for later report support.
- **Provenance.** Settings are project data and take part in Save and the stale-writer checks, but they are not part of export mapping provenance. Toolchain knowledge belongs in `project.toml` and does affect mapping provenance.

The full format is in the [native project format](project-format.md).

[Comparing objects and symbols](../manual/compare-objects.md) · [Comparison scores reference](comparison-scores.md) · [Comparison evidence reference](comparison-evidence.md) · [Documentation index](../index.md)
