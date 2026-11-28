# Comparing a live mapping

The comparison workspace uses the applied mapping draft to compare the original with your i386 COFF or [flat 32-bit OMF objects](../development/omf-objects.md). The header switches between **Project** for the full set of objects, **Object** for one object’s symbols, **Symbol** for a row-by-row comparison, and **Linked exe** for the linked build.

For original-versus-relinked executable checks, use the [Linked exe page](linked-diff.md) or [linked CLI](comparing-linked-executables.md). They keep raw file, same-RVA, masked-file and mapped-symbol results separate.

## Open a comparison

1. Open a mapping and attach its matching original image.
2. Set the objects folder, where your compiler writes objects, in **File > Settings…** (see [Settings](#settings)).
3. Select a symbol in the mapper and choose **View > Compare this symbol** (Ctrl+1). The workspace opens on **Symbol** and shares the mapper’s session, Undo, Redo and Save. **Build** in the header runs a locally approved build command. See [Build from the comparison workspace](building-from-diff.md).
4. Double-click a mapped symbol in the mapper's Symbols list. With **View > Follow mapper** on, the Symbol page selects it by stable ID. A remembered pair takes precedence; otherwise it looks for the same raw linkage name, an unambiguous MSVC anonymous-namespace counterpart, then a recorded alias in that object.
5. Alternatively, choose an object in the tree on the left of the workspace. The **Object** page lists its symbols in groups (**Code**, **Data**, **No pair**, **Not in the original**), with the match of each. Double-click a symbol to open it on the **Symbol** page. To compare a file outside the objects folder, choose **File > Your object…** or **File > Library…**. The **Symbol** field in **Options…** accepts a mapped symbol ID or raw linkage name. Use an ID when names are ambiguous.

The Symbol page shows the two-column table with one header above it. Everything else opens on request:

- **Options…** (Ctrl+,) has your object, the paired symbol and object, comparison criteria, padding policy and project defaults.
- **View > Details** opens a pane with the full status, data statistics and an explanation of the selected row.
- **Edit > Copy ID** copies the stable IDs of the comparison. IDs and hashes otherwise stay in Details and tooltips.
- **View > Show raw symbol names** switches the header and lists between readable and raw names. It changes only the display, and table rows always show raw names.

A problem that needs action does not wait for these. A banner above the table says when an input is missing or needs a choice, and a chip in the header qualifies the result:

- A filled amber chip, **may change: comparison unfinished**, means the score cannot be relied on yet.
- An amber outline, such as **may change: size unconfirmed**, means the score stands with a qualification. The chip's tooltip lists every reason.
- The status bar describes this page's state, not the result, with notes such as **Mapping has unsaved changes** or **masks ignored**.

The score's own colour says only what the score is: green at 100%, blue when partial and red when low. A 100% score beside an amber chip therefore means every compared byte matches and the comparison has an open question. In lists the same question appears as an amber dot beside the percentage, and its tooltip explains it.

Each row also has a mark in the left gutter, so differences do not depend on colour: `≠` different arguments, `~` a replaced instruction or opcode, `−` only in the original, `+` only in your object and `M` a difference caused by the mapping.

**View > Theme** chooses the look of every window: Dark grey, White, Coffee or Claude Code. The choice is saved in your user settings, never in a project file, and takes effect at once.

To compare different names intentionally, select your object's symbol first, then enter the original symbol's stable ID in the **Symbol** field of **Options…** and press Enter. Demangled names are never used for pairing. Recorded aliases are observations, not a reason to merge identities: collisions and several matching definitions require an explicit pair. Compiler literals and deleting-destructor spellings do not receive automatic alias fallback; weak destructor equivalence needs compiler/link-context evidence.

Anonymous-namespace pairing ignores only the eight hexadecimal digits in a raw `?A0x########@@` component. It preserves the function name, scope and calling-convention/type spelling. Both sides show their raw names. Several candidates in either unit require an explicit pair; a saved pair reserves its rebuilt definition ahead of this automatic fallback. **View > Details**, the score tooltip and JSON `pairing_rule` identify the selected rule. Relocation-name criteria still apply. Automatic pairing by import decoration or generated symbol role is unsupported. Saved-project JSON rows include a `generated_role` field for reviewed roles.

The source selector in the header identifies the selected source. For **Applied mapping**, the status bar shows its generation and whether it is saved; unapplied inspector text is **not** included. **Saved mapping (read-only)** uses the loaded saved revision and its settings, independently of current draft edits. It advances after explicit Save or reload, rather than rereading metadata continuously. Old rows remain visible while replacement work runs, clearly marked stale; their edit and navigation actions are disabled.

Saved targets permit comparison and navigation but disable rename, reference repair, default replacement and remembered-pair mutation. A saved unresolved field may already be rejected in the draft; selecting an old source must not reopen it. Shared Undo/Redo and **File > Save** still operate on the current draft. Switch back to **Applied mapping** to review a mapping edit.

For a new mapping, follow [Getting started](getting-started.md#map-the-original).

## Create a module from your object

Create module writes one object's module into the mapping and makes it own the object's paired symbols. COMDATs and names that are not unique are left out. Add to module does the same for an object that already has a module: it adds the symbols the module does not own yet, and the relocations your object proves in data the module owns.

1. Compare your objects (**Compare everything** on the Project page), then open the object at the Object size. A page for an object with no module says so, for example "This object has no module yet. Its 12 paired symbols are paired by name."
2. Press **Create module…** on the Object page. The same command is on the object's right-click menu in the tree, and in the Symbol page's **Mapping** menu when the symbol's object has no module. For an object with a module, the button reads **Add 3 symbols to module util…** or similar, and the row menus have **Add to module…**.
3. The **Create module** (or **Add to module**) review lists each symbol under the module name: **Name in the mapping**, **Name in your object**, the match **Before** and **After**, and a **Reason**. The module is named after the object's path without its extension, such as `util` for `util.obj`; if a module with that name exists, the note above the table gives the new name. Tick the rows to add. A greyed row cannot be added, and its reason says why, for example a symbol you marked **Not in the original**. A row whose match would drop starts unticked. Rows under a data symbol are relocations your object proves; tick them to store them.
4. Read the line under the table. It counts the ticked rows, the pointers that stay numbers and the relocations already in the mapping. A pointer left as a number is exported with the original's bytes.
5. Press **Create module with N symbols** (or **Add … to module …**). The change is one undoable mapping edit. **Save** writes it.

If another dialog blocks the workspace or the comparison window is not active, the review waits. When you return, click **Open module review…** in the status bar. If the mapping, comparison or object has changed, compare again if needed and start a new review.

If the mapping changes while the review is open, the review closes and the workspace says so, with **Review again…**. If the object's comparison is out of date, the workspace asks you to compare the object again first (**Compare this object again** on its right-click menu in the tree). The command line has the same steps as `create-module`; see [Working from the command line](command-line.md).

## Settings

Settings has the paths and defaults the comparisons use: **Original**, **Objects folder**, **Linked exe** paths, **Library paths**, **Source folder**, the **Build** command and **Run in** folder, **Objects read from elsewhere** and **Comparison defaults**. Open it with **File > Settings…** in the mapper or the workspace, or **Settings…** in the workspace header. Every route opens the same window.

1. Type or choose a value. Beside it, choose where it goes: **This machine (.local/diff.toml)** or **Shared (diff.toml)**. The line under each value says where the value in use is set, for example "Set in Shared (diff.toml)".
2. Press **Apply** beside a value to apply that one, or **OK** to apply every change on the page and close Settings. **Cancel** closes Settings and discards every change that was not applied. Closing the window or pressing Escape with changes not applied asks first: **Discard** or **Keep editing**.
3. Applied changes are part of the project draft, like a mapping edit. **Undo** reverses them. **Save**, in Settings or **File > Save**, writes them to the files.

**Check paths again** checks whether each path on the page exists. When This machine's file changed on disk, you cannot set a value for this machine until you reload, and the button beside the problem reads **Reload them**. It reloads the saved project and that file; changes not saved are lost.

## Compiler-preimage targets

Applied and saved module comparisons use recorded compiler preimages when the
mapping contains `post-link-patches = 1` evidence. The target column shows the
restored bytes; the original PE and its SHA-256 remain unchanged. The status
labels this basis as **compiler preimages**, and **View > Details** identifies both the raw
image and captured patch set. Single-symbol CLI JSON records `byte_basis`,
`post_link_patch_version` and `post_link_patch_set_sha256`; aggregate reports
record the basis in `settings` and the patch identity in `project`.

Known preimages replace only their recorded intersections. Unknown selected
bytes make the capture unavailable; they never fall back to raw bytes or zeros.
Accepted reference intent is checked against compiler bytes, while saved
observations are checked separately against the original field. Rejected
numeric fields stay numeric. Reserved floating-literal values also use the
selected byte basis. BSS requires known zero compiler bytes wherever initialized
backing exists; it still compares reserved geometry.

Fold, ordinary data-view and source-classification proofs replay against compiler bytes and need their
compiler-basis dependency seals, including when the recorded bytes match the
original. Data-owner geometry can remain valid with an unknown non-reference
payload; reading or copying those payload bytes still refuses.
Source classification preserves the rejected historical tuple and raw observations;
its consumer grammar and string bytes use the chosen compiler view. Its whole-file
absence scan refuses unknown bytes even in headers or overlays. A source-role
claim does not establish object capacity, runtime bounds or immutability.

Strict-v2 and comparison-v1 previews and existing-proof refresh now also replay
compiler code, table fields, selectors, padding and incoming references. They need
fresh compiler-basis seals even for equal bytes, and preserve raw observations.
Their existing instruction and padding rules remain unchanged. Accepted ABS fields,
such as an __except_list reference in fs:[0], keep fixed-value arithmetic and raw
absolute observations separate from image addresses. Signed addends are preserved;
wrong, duplicate or crossing fields cannot establish a proof. Comparison-only
absolute indirect calls still carry an explicit unproved call-site declaration.

Legacy-v1, strict-v2 and comparison-v1 storage publication and live comparisons
can use changed compiler bytes after their full native predicates replay that view.
Unknown bytes needed by code, tables, selectors, padding or relevant incoming fields
refuse.
An unknown header outside those reads can remain unknown. Rebuilt COFF still needs
its own storage-range evidence; ambiguous selector extents or unowned zero tails
remain incomplete and fail a strict 100% threshold. A legacy table edit that leaves
an unused case body can also leave rebuilt storage analysis incomplete.

Supported weak declarations and scoped decisions can use compiler preimages after
image-backed field and dependency checks. Replica proof records and unsupported
storage/weak versions use their changed/unknown-byte gates. Image and linked
comparisons use their raw byte basis. A recorded patch does not enable a
reporting mask or prove a relink.

With post-link knowledge, weak records can be saved as pending metadata while
original observations and current intent differ. Byte-backed use requires a
separate audit of both. Pending records do not carry byte-proof identities and
cannot authorize weak decisions. Live, saved and export consumers support the
exact records weak-external-v1, weak-reference-v1 and weak-reference-v2 with known
required compiler bytes. Wrong words, stale observations and unknown bytes used
by a field or fallback refuse. An unrelated unknown header can stay unknown.
This does not resolve a weak primary's eventual link destination. If a field in the original points to a weak reference's default, it compares as the same reference because it contains the value from the original link. For example, an original vtable slot can point to `??_G...` while the rebuilt slot refers to a weak `??_E...` that defaults to it. A reviewed ordinary reference decision leaves the difference visible. Whether the rebuilt link would define the primary instead isn't checked.

The live read worker stores one bounded patch capture. Ordinary mapping and
comparison-preference edits reuse it; changes to native evidence replace it.
Before exposing that capture, it verifies every legacy-v1, strict-v2 and
comparison-v1 storage owner, plus every weak projection and explicit ordinary
weak expression, against the same captured bytes. An invalid owner or weak field
can therefore prevent a compiler-byte comparison elsewhere in the project. The error identifies the
offending owner or evidence record. Proof reuse requires the exact captured
revision; cancellation, an image mismatch or a failed proof clears prior successful
checks.
Replacement releases the cache's previous entry before allocating the new one.
Closing the comparison workspace, selecting a package, replacing/reloading a project or
reattaching an image retires the read worker's cached inputs. Cleanup runs after
active reads stop and before later reads, without joining the worker on the GUI
thread. Focus cancellation and ordinary mapping edits keep the warm cache.

## Compare an export package

1. In the mapper, choose **View > Compare this symbol**. With no project open, this opens the **Symbol** page directly. If a project is open, select a mapped symbol first.
2. Choose **File > Open export package…** and select the package directory. The comparison source changes to **Export package (read-only)**.
3. Choose the unit and symbol from the package. Use **File > Your object…** to choose the rebuilt object.

You can compare a package with no mapping or original executable open. Under **Advanced** in **Options…**, the package list shows up to 256 symbols and has a case-sensitive filter. You can also enter a unit ID or symbol ID directly. Selecting a rebuilt symbol changes the right-hand side of the comparison.

Revision 2 packages are supported; an older package is refused and has to be exported again. The Symbol page captures the package and its joins as immutable input. Its header identifies the export and object; the path tooltip and **View > Details** provide the full export ID. Package mode starts with default criteria and uses no current-project criteria, aliases, object paths or remembered pairs. Temporary checkbox changes affect only this page.

Package targets disable repair, project-default replacement and remembered-pair mutation. Unsaved mapping edits do not change their captured bytes or decisions. Shared Save/Undo/Redo still affect the current project draft. Switching back to a mapping source restores its selector and configuration. **Show in mapper** requires an attached image with the package's image hash and base; matching that identity does not independently verify reconstructed package bytes. For raw-byte packages, the CLI's optional image check verifies selected initialized bytes. Compiler-preimage packages require the independent export verifier with their saved mapping and original PE.

F5 or returning to the application reloads both files. Losing application focus cancels pending reads and marks the rows stale. A failed reload cannot leave an older capture eligible for edits or navigation. Package storage ranges show pointer words, selector bytes and padding as data rather than instructions. Their comparison footprint is separate from the executable byte count. Informational evidence labels appear in **View > Details**; comparison-only index domains and indirect call sites are still unproved.

Package data owners and views use their declared logical extents. **View > Details** identifies the shared allocation and view offset. Unknown view extents remain unconfirmed and are provisionally bounded by the owner. A view that includes only part of a relocated word shows the original bytes but stays incomplete for symbolic comparison. BSS views compare geometry without synthesizing bytes.

Successful independent COFF analysis also records the offsets and lengths of bounded, unreferenced filler gaps. CLI JSON exposes these as `target_unreachable_filler` and `base_unreachable_filler`. Select a row in the GUI to see whether it falls in one of these ranges. The rows remain visible and byte-exact; a changed byte still lowers the strict score. These facts do not set a new function boundary or establish an alignment. Padding after the last instruction of a function with no stated size follows the [padding rule](#padding-after-a-symbol).

For a code-only scope with an explicit COFF function size, that boundary is used even when its allocation contains more filler. Control flow across the declared boundary makes the comparison incomplete and requires review.

The exact captured object can use the package's checked declarations. A different rebuilt object can establish its own pointer-table layout from COFF code, relocations and bounded section/function geometry. The analysis follows reachable instructions and pointer-table destinations, rejects overlapping or unexplained bytes and code references into data, and labels bounded unreferenced filler gaps. It does not copy target ranges or certify runtime index domains. Unsupported selectors, ambiguous ownership and other layouts remain incomplete; a changed timestamp alone does not defeat independent evidence.

Switch table entries and references to addresses inside the same function compare by the row they reach, like branches. A shifted instruction can still match when it reaches the same paired row.

A unique function in its own COMDAT can establish a code extent even when the compiler supplied no size auxiliary. Every byte must be explained by control flow, by code between two instructions that nothing jumps to, or by bounded filler. Filler inside the function stays visible and contributes its exact bytes. Ordinary data without a logical extent remains unconfirmed.

For supported pointer-table layouts, COFF section anchors and local label records within the rebuilt function use function-relative expressions. The comparison uses the existing linkage names for named static data, external symbols and value-named literals. A `$L` prefix alone has no effect. **View > Details** labels the normalization, and the captured object still contains its raw records.

Applied and saved function selections with legacy-v1, strict-v2 or comparison-v1 storage rerun their native checks, then show the complete reviewed envelope with typed data and padding. Strict-v2 and comparison-v1 also verify dependency framing. **View > Details** identifies the legacy contract and preserves comparison-only unproved index domains and indirect calls. Select an internal table, selector or alias by its own mapping ID to compare only its declared data. The parent receives the same native proof checks first; references use the exported function-relative expressions. Same-address aliases keep separate IDs and extents. Positive-size data explicitly mapped in executable storage is shown as data, with a mapping-declaration label when no function-owned relation exists. A code section remains code storage for relocation criteria even when the selected bytes are data.

## Data presentation

For an initialized-data selection, choose **Hex**, **Words**, **Strings** or **Typed**. Data with relocated fields opens as **Words** and other data as **Hex**, until you choose a view. The choice changes only presentation; scores, extents, criteria, project state and repair targets stay the same. Applied, saved and package sources use the same views. Changing views preserves the selected byte offset without navigating in the mapper again.

- **Hex** shows 16 bytes per row and an ASCII column. Symbolic fields show `??` and a target chip; crossing fields have continuation labels. `!!` means missing initialized backing.
- **Words** gives each relocated field its own row: `??` for its four bytes, then the name it points at. Plain bytes between fields group as little-endian `dd`, `dw` or `db` values with their text beside them. Fields stay whole, including unaligned ones. Partial words and missing backing stay explicit. Fields that overlap, on one side or across the sides, count as differing fields and make one row.
- **Strings** uses the selected ASCII, Windows-1252, Shift JIS or UTF-16LE encoding. NULs and controls are escaped; invalid sequences show their bytes as escapes. A NUL never ends the selected extent. Multibyte characters can continue across row boundaries. Symbolic fields are chips outside quoted text, rather than decoded characters.

Hover over a row to read every relocated field in it, the one under the pointer first: its offset from the start of the data, its relocation type, whether the sides agree, and what each side points at with its addend and raw name. The original's target address appears when known, and the rebuilt's only when the mapping can resolve the name, because an object has no addresses of its own. The field's section and size are not part of the captured input, so it shows only the kind of storage.

Click a field to select it. **View > Details** then lists it first, and **View > Follow rows** goes to that field's own address rather than the row's start. Clicking elsewhere in the row goes back to the row's address. In code rows, clicking a relocated operand's name does the same. Details is a dock: drag it out, or use its float button, to keep it open beside the window. **Edit > Copy field's target name** and **Copy field's target address**, also on the row's right-click menu, take the selected field, or the row's only one.

**Line up equal bytes**, on by default, lines up data that was inserted or removed in Hex and Words when that pairs more bytes than position does, so one added vtable slot marks one row rather than every row after it. Each side shows its own offsets. This is display only: data scores still compare by position, and the summary line says so when rows are realigned. Rows stay positional when masks apply, or when the sides differ by more than the alignment can follow.

BSS shows reserved geometry. A function containing declared data still shows instruction rows; select its data member separately for these views. Rendering runs from the captured inputs with a bounded row prefix. The view notice reports displayed rows independently of comparison completeness. Encoding and word-size choices are local to the Symbol page.

Rebuilt value-named scalars can establish their own checked extent, and a unique data COMDAT can establish its allocation bounds. Extra inferred tails stay visible. A `__real@` name whose bytes disagree is an input problem even when relocation names match. The comparison uses the names assigned to floats and doubles by the user. Partial raw-byte packages may lack original constant values; the CLI can supply them with `--image`. An original PE alone cannot supply restored compiler values for a compiler-preimage package. Known symbolic-field conflicts remain errors.

## Choose a comparison unit

For applied or saved targets, the **Object** field beside **Symbol** in **Options…** accepts a stable object ID or unique name. Press Enter to apply it; clear it for automatic selection. A physical symbol in a module with several TUs requires an explicit unit. That unit must own the physical layout. To compare a definition in another TU, select its reviewed emitted occurrence instead. If a unit is also specified for an emission, the two must agree.

An explicit unit appears by resolved ID in **View > Details**. Automatic refresh stays pinned to that ID; deleting it cannot select a different unit with the same name. Press Enter for a fresh name lookup. Unit selection changes only the view, and it is preserved when switching between applied and saved sources. Package mode has its own unit selector. Clearing the target symbol leaves the old rows stale and disables their repair and navigation actions.

## Verified folded occurrences

The Project and Object pages score these too: an object's definition of a folded declaration compares with the group's body, and its row's `pairing_rule` says `fold-emission`.

The target selector also accepts a stable fold-emission ID. The workbench resolves its logical declaration and comparison unit separately from the physical source symbol. A remembered pair is scoped by logical member and unit, so copies of one declaration in different units do not become different declarations.

The supported subset requires an enabled emission, a verified declaration and a current valid source proof. Accepted references follow reviewed member choices, with emission-specific choices overriding member defaults. Recursive calls use their logical target; internal non-call branches follow the copied section. Ordinary dependencies use the selected unit's owned layout, so a dependency can be defined in one unit and external in another. References from ordinary physical callers and data slots use reviewed canonical choices in that unit. Missing choices, stale target proofs and unavailable local definitions make the comparison unfinished (**may change: comparison unfinished**). Missing, disabled or stale source proofs refuse the selection.

Physical-symbol rename, restore and change-target actions are disabled for logical occurrences; use the existing fold editor for declaration and role changes. Applied-source comparison defaults and remembered pairs remain available. **View > Details** shows emission and unit IDs, and automatic refresh stays pinned to the occurrence rather than reverting to its physical body.

## Read and navigate

- The two columns share row alignment and scrolling. Rows pair through the same steps objdiff uses. When a row added or removed could sit in several places at the same cost, it goes where the most rows pair with an identical one, as long as that scores better. A difference in score between the two tools can come from this too. Blank cells represent target-only or base-only instructions.
- Differing arguments are colored individually. Click a token to highlight its occurrences on that side, click again to extend the highlight to both sides, and again to clear it. Escape clears highlights.
- A `→` marks both ends of a branch: at the end of the row that branches, and before the instruction it lands on. Click the first to go to the destination, or press **Ctrl+J** (**View > Follow branch**); click the second to go back to the source, or press **Ctrl+Shift+J**. A branch that lands outside the displayed rows says so in its tooltip.
- **View > Show bytes** (**Ctrl+B**) adds each code row's raw bytes beside its offset, for rows that read the same but encode differently. On a row that differs, marked bytes differ between the sides. A row's tooltip always lists its bytes.
- A row too long for its column ends in `…`, amber when the hidden part differs. Its tooltip has the whole row.
- On **Symbol** and **Linked exe > Code / data**, an original `call` into a candidate incremental-link table can show a second line: `call target VA → jump destination VA`. The call operand stays on the first line. The destination gets a name only if exactly one mapped function starts there. **Inspect original call target…** can open either address in the mapper.
  The tooltip gives the candidate range and slot count. Detection is limited to PE32 x86: it looks for consecutive five-byte jumps at the start of executable `.text`, between short runs of `INT3` padding, with several distinct destinations in later file-backed `.text`. It does not use the executable entry point to find the table. The jumps are checked against original bytes, but the pattern does not prove that the linker made the table or that the rebuilt call reaches the same destination. It changes no score, byte match, pairing or mapping.
- When the rebuilt object has COFF line records, a dim column before the offset shows the source line of each rebuilt row. VC5 and VC6 write these records under `/Zd`, `/Z7` and `/Zi`. Without line records the column is not there. Line numbers are for orientation only; they never change a score. The sidebar lists definitions only, so the line-record symbols `.bf`, `.lf` and `.ef` stay out of it.
- A **may change** chip qualifies a score and shows its first reason; its tooltip lists them all. **size unconfirmed** means one side doesn't state where the symbol ends (`extent-unconfirmed` in reports). **trailing padding** means every difference is `nop` rows past the end of the rebuilt function, inside a size recorded for this symbol. A recorded size is used as it stands, so they count against the score. **only numbered names differ** means every difference is between compiler-numbered names such as `$T43391` whose data differs or could not be read.
- The tree on the left of the workspace lists every object in its folder with its score from the last comparison. **Sort: as in the original**, the default, orders objects by their first code address, so the list shows link order. The box above it also sorts by match or by name. **Compare everything** on the Project page runs the comparison, and the tree shows its progress. A marker beside the score means some of an object's functions may change, or the score is out of date; its tooltip says which. Choosing an object opens it at the Object size. The tree itself reads no object files.
- A symbol on only one side still opens. A function only in your object shows its rows on the right with no score, and the Object page lists it under **No pair**. A numbered definition whose references lead to an address where another symbol already stands reads **elsewhere**, and its tooltip gives the address. Anything the mapping gives this object that the object doesn't define is marked **Not in this object**. Selecting one shows its rows on the left. A shared string kept in another object shows that object's score and name.
- The arrow buttons in the header, **View > Previous difference / Next difference**, or **Ctrl+Up / Ctrl+Down**, skip equal rows. The status bar shows your place, such as `difference 1 of 112 · row 3 of 302`.
- **View > Previous symbol / Next symbol**, or **Alt+Up / Alt+Down**, moves through the object's symbols. **View > Previous below 100% / Next below 100%**, **Ctrl+Shift+Up / Ctrl+Shift+Down** or the two buttons beside the symbol's name do the same but skip symbols at 100% in the match scores. **View > Sort symbols by match** puts the lowest scores first. **F6** (**View > Move focus between tree and rows**) moves focus between the tree and the rows.
- The status bar shows when the compared object was written, read along with the object. After a rebuild it also shows what that did to this symbol's score, such as `77.43% → 81.20%` or `score unchanged`. A **build failed** chip means the comparison still uses the object from before the build; **object unchanged** means the build finished without changing this object, so nothing needed compiling or the build wrote somewhere else.
- **Ctrl+M** or **Show instruction in mapper** brings the mapper forward at the start of the selected original instruction. On a data row the action is called **Show original bytes in mapper**. **Show target in mapper** goes to the referenced address instead, when the original establishes one. If the row has several possible targets, right-click the original operand you want. **View > Follow rows** updates the mapper selection without showing or raising its window.
- **View > Details** (**Ctrl+D**) shows incomplete-input diagnostics as soon as a comparison arrives. Selecting a row also shows its operands and mapping causes there.
- Ctrl+C copies the selected row's two sides.
- **Copy as unified diff**, or **Ctrl+Shift+C**, copies the displayed rows as a unified diff for an issue or a chat message. Differing rows become `-` and `+` lines with three rows of context; equal rows are context even when their offsets moved. Each hunk header ends with the target offset of its first row.

Rows line up by opcode, with the fewest inserted and removed instructions, as in objdiff. Only two large functions with little in common can run out of work, which pairs their rows by position and marks them incomplete. Code comparison uses structured x86 operands, not formatted text equality. Its scoring is inspired by objdiff; it is not an exact reproduction of objdiff's percentages. Display formatting never rounds an imperfect result up to 100%; JSON and threshold gates use the unrounded values. Data compares positionally, and relocated words compare as symbolic fields rather than raw addend bytes.

For reviewed data views in an applied or saved mapping, **View > Details** shows the owner and byte offset. Declared sizes stay known. An unknown view extends provisionally to its owner's end and remains unconfirmed; same-address aliases have their separate IDs. Comparison defaults and Undo/Redo do not change that size knowledge. A partial relocated field stays incomplete, including a rebuilt field that starts before the selected symbol. A candidate deliberately rejected as a relocation stays numeric, including when a view selects part of it. These labels describe the stored mapping relation and do not establish another image proof.

The Symbol page displays at most 8192 rows and shows the displayed and total counts when more were analyzed. Omitted rows still contribute to scores, causes and data statistics. This display limit does not mean the analysis is incomplete: a difference outside the shown prefix still lowers the score. Branch destinations outside that prefix remain labelled but cannot jump to an undisplayed row.

### Progress and certainty

Reports and windows answer two separate questions about functions.

**How far along?** These are objdiff's three figures, from every score that was measured:

```text
Code fuzzy 92.40% · Code exact 61.75% · Functions exact 310 of 420
```

**Code fuzzy** is how much of the code matches, weighted by function size. **Code exact** is how much of it is in functions at 100%. **Functions exact** counts those functions. Compiler-numbered cleanups count toward the code, and not as functions.

**How sure?** These never lower the figures above:

```text
250 exact · 60 may change
```

**Exact** means at 100% with nothing left to check. **May change** means the score can still change, because a size is unconfirmed or the comparison stopped short. An object nothing could score is listed apart, not counted as zero.

You'll find them in the Project page's headline and **Objects** tab, the mapper's **Objects** panel and each of its rows, and the Linked exe page's summary. Reports add the same figures as `measured`, beside the strict numbers. `--fail-under` still uses strict, which counts an incomplete comparison as zero.

### Padding after a symbol

A function whose size nothing states has an inferred end: the next symbol in a mapping, or the last byte its section explains in an object. Compilers pad between functions, so that end can include bytes that aren't the function. Every size of the comparison workspace, the project report and `--all` treat them the same way: trailing `CC`, `90` and `00` bytes are left out, down to whichever side's code ends later. So a 0x20-byte function followed by 12 `CC` bytes compares as 0x20 bytes against a rebuilt body of 0x20, and as 0x24 against a rebuilt body of 0x24.

Rebuilt data works the same way, but nothing in its bytes says where it ends, so it goes by the size the mapping states. A symbol mapped at 9 bytes that runs on to the next symbol 16 bytes later compares as 9 bytes, when the other 7 are zero, hold no relocation, and only fill up to the section's alignment. Data with no mapped size, or a size from a debug type, stays as it is. Reports add `padding_left_out` and the score with the padding counted, `strict_percent_with_padding` and `code_only_percent_with_padding`. Those bytes still take up room, so when they move what follows, the linked To do lists the symbol as **padding or size differs**.

Bytes a reference points into are kept, and a recorded size is used as it stands. These rows still say **size unconfirmed**: leaving padding out doesn't prove where the symbol ends. In BSS every byte is zero, so a rebuilt array one element too long can read as a match with that chip beside it. A compiler-numbered symbol that links paired is the exception, because the links prove which one it is, so once the sizes agree it's settled.

### Numbered names

Compilers number the names of literals, temporaries and exception cleanups, such as `$T43391`, `$SG77` or `$L51`, and every build renumbers them, so the number doesn't say which definition this is. The Symbol page and the object and linked reports pair these by what refers to them, the way the [Project and Object pages](#numbered-data) do: a function that pushes `$T21147` in the original and `$T21056` in the object pairs those two, and they show as one row. The row opens both sides, and its tooltip shows the rebuilt number.

A relocation to a static can match when the two names share a stem and differ only in the final `$S` number. For a function-local static, the mangled stem carries its scope. For a file-scope static, the mapping and the rebuilt COFF must establish ownership in the same module. The selected storage, relocation type and addend criteria still apply.

A number that nothing leads to stays unpaired, and shows on the side that has it, even when the other side happens to use the same number for something else. When a link lands the rebuilt definition somewhere else, its row says where. You can still pair one by hand, with a saved pair.

On the command line, `diff --unit` and `diff --all` pair numbers this way. `diff --symbol` compares one symbol and doesn't run links, so it pairs a number by the number and says so in its annotations. Take `base_name` from a unit report's row and pass it with `--base-symbol`.

In a report, a row these links paired has the pairing rule `link`. The unit's `numbered_links` lists how the original's numbers read in this object. A row with `numbered_unpaired` has no partner, and a rebuilt-only row with `linked` says where its link landed.

A reference to a numbered name matches a reference to another numbered name, a pooled string (`??_C@...`) or an exported anchor when the data they point at matches, over the width the instruction reads. If the data differs, the row differs. If either side's data can't be read, the row stays a difference and says so.

A function can read 100% while the rest of that data differs, because the instruction reads only part of it. The Project and Object pages compare all of it: see [Numbered data](#numbered-data).

### Data views

A reviewed data view is part of its owner, so a reference to the view matches a reference to the owner at the same place. A view at offset 0x3c of `gNames` and `gNames+0x3c` are the same bytes, whichever one each side spells.

## Numbered data

Each build renumbers `$T43`, `$SG12` and the like, so the number doesn't say which data this is, even when the mapping has the same number. What's already paired says where it is. The Project and Object pages follow those references, and compare the whole definition there rather than the few bytes an instruction reads. Unit and linked reports pair numbered names from the same links.

A rebuilt function has `push offset $SG812` where the original has `push 0x4042a0`, so `$SG812` belongs at `0x4042a0`.

- **Where a link comes from.** A relocation in a paired function or data symbol. A row gives no link unless it's the same instruction apart from the relocated field. `A1` and `8B 05` are the same load, with the address at different offsets, so the operand is read through the instruction. In data, fields must be at the same offset, and the first other difference ends the links from that symbol. The address has to be in the image, in storage of the matching kind, so `push 0x10` gives nothing.
- **Links chain.** A linked definition's relocations link what they name, in rounds, until nothing new turns up. That reaches exception tables: `_find_path` to its `.text$x` stub, then `$T901`, `$T902` and `$L903`. Labels such as `$L903` have no row of their own, so a difference in one shows in the tooltip of the function that refers to it, with a chip.
- **Static initializers** start from `.CRT$XCU`. When the mapping has that contribution, or lists its slots, each slot is a source by position. Otherwise an initializer stays not checked, unless the mapping lists it.
- **Numbered code pairs by its full name.** `_$E12` that the mapping records in the object's own module pairs by name, as function scores count it. A link that disagrees only shows in its tooltip. An `_$E` the mapping doesn't name can be linked, and then stays out of the function count.
- **Data with a descriptive name** still pairs by name: `_gTable$S40816` identifies `gTable`. A bare number never does, unless you saved that pair. If a link lands somewhere else, the row lists both places.

How far it compares: a PDB type's size if there is one, then a `??_C@` string's length from its name, including wide strings. Otherwise it runs to the next symbol, and a `$SG` stops at its terminator.

| Row | Meaning |
| --- | --- |
| matched via 2 references | Two fields lead here, and every byte and relocation is equal. |
| differs at +0x14, via 2 references | Linked, and the first difference is at that offset. Open it to compare. |
| consistent, via 1 reference | The bytes it has match, but a pointer in it has only its own link to go on, so it isn't checked. |
| conflict: 2 addresses | References disagree. The tooltip lists each address and who gave it, nothing is compared, and nothing goes on from it. |
| address only | Linked, with no bytes to compare, such as BSS or an empty string. |
| not checked: nothing refers to it | No link reached it. It counts as neither a match nor a difference. |

Two definitions can share an address, as merged strings and folded data do. Both rows compare, and both say so. It isn't a finding.

None of this feeds a function's score, and the Project page's **All symbols** and **Coverage** tabs are what change. A function can read 100% beside a row that says it differs, and that row's tooltip says why. The report has these under each row's `linked`, labels under `numbered_labels`, and totals under `summary.numbered_links`.

## Sizes settled by layout

A size can be a guess: the object doesn't say where a symbol ends, or the mapping's end was inferred. Such a row reads **size unconfirmed**, even at 100%, because the score covers only the bytes inside the guess. The Project and Object pages check each one against what comes next in the original. It needs nothing but the mapping, the original and the objects it already read.

A symbol fits when the next mapped thing starts where the layout says and the bytes between are fill: zeros for data, and `CC`, `90` or `00` for code. Between two symbols of one rebuilt section, the layout is the gap the compiler left between those same two. Elsewhere it is the next symbol's section alignment, and nothing but fill up to the end of an image section also fits. Labels and jump tables inside a function, and symbols at the same address, don't count as coming next.

Fitting alone gives a range, so it settles a size only with more evidence:

- Code also needs a last byte that isn't fill, and the same size on both sides.
- Data also needs a size stated by the compiler, such as a PDB type. A mapped size doesn't count.
- BSS has no bytes, so it needs a stated size and the position.

Settling a size changes no score. It only lets a row that already matches read as matched. The row's tooltip says so, with the fill it found. Fill after data, or after code whose size wasn't recorded, isn't a difference. For code with a recorded size, fill inside that size still counts against the score, and the row suggests the shorter size.

What doesn't fit becomes a **layout finding**, and nothing is changed for it: a symbol that overlaps the next one, or a gap too big for the alignment. These are mapping work. On the Project page's **All symbols** tab, choose **Gaps and overlaps in the mapping (N)** in the state box to list them, and each row's tooltip gives the amount and the neighbour. The report has them under `layout_findings`, and rows under `layout_finding`, `fill_bytes` and `extent_settled_by_layout`.

## Data statistics

Data allocations and BSS show a one-line summary beside the data-view controls. Hover over it, or open **View > Details**, for the full statistics: the captured size on each side, equal/compared value bytes, equal/total relocation fields and unequal tails. Relocated words count once as symbolic bytes. The field counts distinguish established mapping causes, missing target/rebuilt fields and other differences. A missing-field count is a finding to inspect, not permission to add a relocation.

BSS shows reserved geometry instead of initialized value bytes. The state is `exact` only when the comparison is complete, both extents are established, and size, content and storage agree. Inferred ends stay `extent-unconfirmed` even at 100%. The [statistics contract](../reference/cli.md#report-output) defines the counters and state priority. A standalone data selection in executable storage uses these counters when both captured inputs independently declare its complete data ranges. Mixed function/data envelopes use function metrics; a target declaration alone does not establish rebuilt layout. Use [padding controls](#padding-after-a-symbol) to choose how to score and show captured padding. Data views include [Hex, Words, Strings and Typed](#data-presentation).

The **Typed** data view interprets raw bytes using the rebuilt object's CodeView type. Members show their name, type, offset and bitfield position where available.
Nested structs and unions also show paths such as `inner.count`, with offsets
relative to the selected object. Union alternatives can label the same bytes.
Pointers are not followed. The same labels on the target are hypotheses about its layout. Gaps in a complete non-union layout are labelled probable padding and do not create scoring exclusions. A partial or unavailable type is explained; raw bytes remain available. This view does not edit mapping sizes or change scores, masks or padding policy. Matching VC5/VC6 PDB 2.00 type servers can be selected explicitly as described below. Expansion limits or unsupported nested records are explained without discarding
valid top-level evidence. Scalar labels show integers, underlying enum numbers,
bitfield values, booleans, escaped characters, unrelocated pointer words and
float, double and `long double` values (a `long double` that is not exactly a double
prints as an exact hexadecimal float). NaNs include their raw bits, and signed zero is preserved.
A symbolic reference stays symbolic; its unlinked addend is not shown as a
linked numeric value. Incomplete or unsupported values show raw bytes.
An enum value is followed by its enumerator name, such as `= 2 (Green)`; a value with no enumerator stays a number. A by-value array lists its elements as `name[0]`, `name[1]` and so on, up to 256 elements; character arrays stay one field, and a global array lists `[0]`, `[1]`.

A rebuilt COMDAT can have a logical object extent from CodeView that is smaller
than its allocation. For mapping and single-symbol package comparisons,
**Use record bounds** uses that declared extent on the rebuilt side while keeping
the original extent independent. **Full allocation** restores the captured
allocation comparison. The scope notice reports unclassified tails separately;
those bytes are included and are not assumed to be padding. A matching object
score cannot establish an uncertain original extent.

## Select rebuilt PDB types

For mapping targets, the Symbol page uses `type_pdb_path` from the selected
object in the selected mapping source (the **Type PDB** row under **Objects read from elsewhere** in Settings). Applied drafts and saved snapshots each
use their own settings. The path is relative to the configured objects folder.
The row labels this selection **the object's default**. Export-package targets do not
inherit project defaults.

Choose **Type PDB…**, under **Your object** in **Options…** or in the **Build** menu, to override that default with a matching VC5/VC6
PDB 2.00 file. The row identifies the selected file; its tooltip contains the
full path, captured PDB hash and comparison identity. The selection belongs to
the Symbol page and applies to your object or selected object in a library,
including comparisons against saved mappings and export packages. It does not
edit mapping metadata or build options.

**Clear PDB** restores object-local evidence from the cached object when that
capture is available. It also suppresses the object's default on this page,
including after F5. **Use the object's PDB setting** removes the override and reads
the selected mapping source's setting again. These controls do not edit saved
settings. Inferred extents and the Typed view are refreshed. A
mismatched or unavailable selection leaves the previous rows stale and disables
repair actions. Clear the selection, choose another file, or refresh after
fixing that file. **Type PDB…** never opens the embedded PDB path. **Find PDB** beside it does, and so does **Find type PDBs from objects** under **Inputs…** on the Project page, which is on by default; see [Sizes settled by layout](#sizes-settled-by-layout).

F5 and activation refresh both your object and the selected PDB, whether it comes from the object's default or an override.
Reads stop while the app is inactive or an approved build is active. Mapping
edits reuse captured type evidence. A PDB layout remains an interpretation of
the rebuilt declaration; labels applied to original bytes are hypotheses.

## Supply a PDB type server in the CLI

For a single-symbol comparison whose rebuilt object was compiled with VC5/VC6
`/Zi`, pass the matching PDB explicitly:

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --rebuilt-object "UNIT.obj" --symbol SYMBOL_ID --type-pdb "SELECTED.pdb" --format json
```

This also works for a selected archive member and a single-symbol package target.
Neither this flag nor **Type PDB…** opens the embedded build-machine PDB path. You can select a renamed
or moved PDB: its signature must match the object reference, and its age must be
at least the requested age. An older or mismatched file is refused. A `/Z7`
object already carries its types and does not accept an unrelated PDB override.
Other PDB formats, aggregate/image comparisons with this flag, and automatic
per-unit PDB discovery are not supported yet.

Type evidence can refine an inferred rebuilt data extent and supply member
labels. It does not establish original ownership or mark original bytes as
padding. The JSON `base_sha256` remains the raw COFF hash;
`comparison_input_identity` also covers selected PDB bytes and the effective
type-decoding budget. `base_type_evidence` records the source, requested
signature/age and selected PDB hash. Text output identifies the selected PDB
hash. Selection does not edit mapping metadata or build options.

The file must be available for reading. On Windows, capture maintains a read
handle that denies write/delete sharing. A compiler holding conflicting access
can make the read fail; retry after that build finishes.

## Build types beside the real build

When the real build uses `/Zi` and its PDB is not at hand, or you want full
CodeView types without changing the real build, compile the unit once more in
isolation with `/Z7`:

```bash
diffzilla type-build compile_commands.json --profile msvc6 --out .local/diffzilla/types --file src/UNIT.cpp
```

This only prints the type command for review: the compiler, its working
directory, its arguments with `/Z7` and every output redirected to a private
directory under `--out`, and the command's fingerprint. Nothing runs. To run
it, repeat the command with `--approve FINGERPRINT`. A changed record,
compiler, option or environment changes the fingerprint, and a stale one is
refused.

The approved run takes the same machine-local build reservation as GUI builds,
so it refuses to start while a build is running and blocks GUI builds until it
finishes. `CL` and `_CL_` are cleared after their options are merged into the
command, and `TEMP`/`TMP` point at the private directory. The real build's
object, PDB and precompiled header are never written. When the compiler
succeeds, diffzilla publishes `UNIT-HASH.obj` and `UNIT-HASH.types.json` in
`--out` and removes the private directory. The receipt records the compile
record, the command fingerprint, the hashes of the compiler, source and any
headers listed with `--headers LIST` (one path per line), and the object hash.

Pass `--compiler EXE` when the record specifies a bare `cl`. Use `--record INDEX`
when several records compile the same source. Incremental builds are refused.

A record that uses a precompiled header (`/Yu`) is compiled with `/Yc` and the
same header instead. The header is precompiled again from this unit, with this
record's options, into the private directory; the real build's PCH is never
read or written. Unlike `/Yu`, this also compiles any code before the header's
`#include` line, which a `/Yu` build skips. `/YX` is dropped.

Before the compile, the approved run preprocesses the same record once with
`/E`, under the same reservation, to find every file the compiler opens. Nothing
is written. Those files join the hashed inputs, and the receipt also records
where the include search could have found a different file, and the
compiler's own files. If anything changes while the type build runs, or the
`/E` pass fails, the receipt falls back to `"dependency_coverage":
"listed-only"`.

A type object is **current** while all of its recorded dependencies are
unchanged: the same bytes in every opened file and compiler file, and no new
file where the include search would have found it first. Each use checks this
again, so a later header edit, or a new header earlier in the search path, makes
it stale; the annotation then identifies the first change. Current or not, a type
object stays a hint (`"use": "hint"`). Pass one to a one-symbol comparison:

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --symbol SYMBOL_ID --type-object .local/diffzilla/types/UNIT-HASH.obj --format json
```

The rebuilt side gains an annotation with the declared type and size, and JSON
gains `base_type_hint` with the type, its members and the receipt's
fingerprint. The type object is checked against its receipt first. A hint
never changes an extent, the data scope, masks or scores, and the type object
itself is never compared or linked.

On the Symbol page, **Build > Build types…** does the same from the GUI. Pick a
`compile_commands.json`, the record that compiles the object and the compiler
profile. The dialog then shows the planned command and its fingerprint, and
nothing runs until you click **Run type build**, which approves exactly that
command for one run. A running GUI build refuses the type build, and the type
build blocks GUI builds until it finishes. Type objects go to
`.local/diffzilla/types` in the project. After a type object is published, the
line under the PDB controls shows the type it declares for the displayed
rebuilt symbol, marked as a hint.

## PDBs in image comparisons

`--mode image --rebuilt-root DIR --type-pdb-map FILE` uses the same `unit,pdb`
CSV as unit reports. Without the map, it uses saved unit PDB defaults relative
to `DIR`. A header-only map disables those defaults.

Root scans associate standalone objects through unique configured object paths
and archive members through unique library/member records. Duplicate member
names and duplicate library filenames stay ambiguous. Equal symbol names do
not select a PDB. Unknown inputs use object-local evidence, and selected
units without a context are listed in `unapplied_type_units`.

For one object with an arbitrary filename, declare its input unit explicitly:

```bash
diffzilla diff PROJECT --image ORIGINAL_EXE --mode image --rebuilt-object UNIT.obj --input-unit UNIT_ID --type-pdb-map types.csv
```

For a library, add `--archive-member name:UNIT.obj` or the exact `id:IDENTITY`
from a captured archive. An explicit unit applies to one selected member; it
cannot be assigned to a whole library. An ambiguous member name refuses and
requires an identity. Without `--input-unit`, a selected single member compares
with object-local evidence and inherits no project PDB default. With an explicit
unit, omitted `--type-pdb-map` uses that unit's saved PDB path under the saved
rebuilt root.

Input context does not change mapping ownership. The report records the unit's
source, raw archive/member coordinates and PDB evidence separately. If a selected PDB is missing or mismatched, the report gives the raw geometry
and marks the result incomplete.
If only some TUs in a module were supplied, `partial_unit_modules` explains why
that whole module was not checked for unbuilt definitions.

## Comparison criteria

The checkboxes in **Options…** control target name, mapped address, addend, storage kind, relocation type and extern relaxation separately. **Relax externals** skips storage comparison when one side has only an undefined reference and the other defines the target.

- **Strict** uses the enabled criteria.
- **Code-only** additionally excuses arithmetic-compatible mapping-reference differences. Such a cause is still a suggestion to review, not proof that the mapping or source is correct.
- **may change: size unconfirmed** means at least one symbol's end was inferred, often from the next symbol or section end. A high score does not establish that its size is right.
- **may change: comparison unfinished** means unsupported input, backing, decode or work limits prevented a complete comparison.

Mapped address uses original-image coordinates resolved from the mapping. A native contribution anchor's exact generated name, `__diffzilla_anchor_ID`, identifies `anchor:ID`; a competing mapped symbol or observed alias makes that address ambiguous. Real COFF absolute values stay fixed. An explicit rebind can preserve a destination while changing its anchor/addend expression: Strict reports those expression differences, and Code-only can show the arithmetic-compatible mapping cause for review.

Direct MOV accesses to `fs:[0]` can now explain a missing `__except_list` absolute reference. Strict still flags the field; Code-only can recognize the tested VC5/VC6 form using the project's declared profile or an actual COFF ABS-zero record. Packages do not inherit the open project's compiler. Other FS/GS accesses, zero-valued data, and rejected fields do not qualify.

**Create module** can add a fixed-value symbol and a reference to it for a supported DIR32 relocation. See [absolute references](../reference/project-format.md#absolute-reference-feature).

The Data value checkbox is currently unavailable for new selections until captured target-value evidence is available. If enabled in saved configuration, it stays effective: missing evidence makes the comparison incomplete rather than silently disabling the criterion. Checkbox changes are temporary until **Compare > Set as project default** applies them to shared history. **Pair these two symbols**, in the **Compare** and **Mapping** menus, stores an explicit object-scoped pair of the original symbol's ID and your object's linkage name. Both remain unsaved until ordinary Save, and Undo/Redo covers them.

To pair two symbols whose names differ, choose **Mapping > Pair with…** on the Symbol page, or **Pair with…** on the symbol's row on the Object page or the Project page's **No pair** tab. The **Pair with** dialog lists original symbols; filter by name, or type an address in the original. **Find similar code** searches the original using the code in your object and sorts the choices by similarity. **Pair with this one** compares the two and remembers the pair in this object. To find likely matches for many functions at once, turn on **Find similar code for functions with no pair** in the Project page's **Options…**; see [Find where rebuilt code belongs](#find-where-rebuilt-code-belongs-image-mode).

## Review a mapping change

The **Mapping** menu and the row's context menu offer these mapping actions. Rename is in the **Mapping** menu only, because it acts on the whole symbol, not on a row:

- **Rename NAME in the mapping…** changes the raw linkage name of the compared original symbol using the normal Symbol operation. NAME is the symbol's name, shortened in the middle when it is long.
- **Restore relocation** restores a relocation on this row that was struck out. When the row has several, choose the one to restore.
- **Change relocation target…** selects an accepted field and asks for a new exact symbol ID or `anchor:CONTRIBUTION_ID`. The addend changes so the destination address stays the same.
- **Mark relocation as weak…** appears for an accepted mapped field opposite a captured COFF weak field. Select exact fields and a mapped fallback symbol/member ID. Review the unit, source scope, raw weak/fallback names, search mode, signed addend, object hash and any shared-declaration or proof effects, then Apply. For copied functions, choose this emitted occurrence or a member default in this unit. This action preserves the canonical reference and adds or updates its scoped weak expression. It does not resolve the eventual link destination.
- **Mark relocation as not weak…** appears for an accepted field and records in the mapping that the relocation is not weak, so no weak decision applies to it. Choose the mapping field, the default for a copy, or one copy. The relocation's target and addend are unchanged.

Each action is one undoable mapping edit. If the inputs a review depends on change, the action is discarded and needs fresh review. Ctrl+Z/Ctrl+Y and Ctrl+S operate on the shared draft; Save stays explicit. No action edits the executable or rebuilt object.

Weak repair prepares a background review against the applied draft. It uses the captured class-105 primary, its auxiliary fallback and search fields, and the relocated word. Source evidence records the object hash and byte positions of the weak primary and relocation field. Apply uses one undo group and can replace an exact ordinary decision in that scope. A change to a shared declaration must also satisfy the existing projected addends. Saved snapshots and packages are read-only. See [weak record scopes](../reference/project-format.md#weak-external-storage-feature).

## Remove a stored weak decision

With **Applied mapping** selected, open **Stored weak decisions…** (in the **Mapping** menu on either the Symbol or Object page) for the object
shown in **Options…**. No function selection or rebuilt object is required. The
table includes declarations, scoped weak projections and explicit ordinary
overrides. Filter by
case-sensitive raw name, record ID, reference, source or unit. You can browse
without an image; attach the verified original image before preparing a removal.

Select one exact record and choose **Prepare removal review**. Inspect the
**Effective decisions**, **Removed records**, **Verification changes** and **Review
summary** tabs. Removing a declaration with dependent projections requires
**Also remove dependent stored projections**. Removing a projection leaves its
declaration, including an unused declaration.

Removing an emission override can reveal a member default. Removing a member
default affects future occurrences and can leave existing emission overrides
unchanged. The review lists these effects, including disabled occurrences.
An explicit ordinary override preserves canonical/folded intent and stops weak
inheritance. Removing it can reveal a weak default; removing a weak occurrence
can reveal an ordinary default. The review identifies the exact inherited
record and distinguishes it from absence. Declaration cascades preserve independent
ordinary overrides. **Mark relocation as not weak…** opens an original-image review for
the selected projection or ordinary record, without requiring an object or
function selection. Choose canonical, member-default or occurrence scope,
including disabled occurrences, then **Prepare review**. Inspect the
summary, contextual effects and verification changes before **Apply to mapping**.
Changing scope or the case-sensitive filter discards a prepared review. An
already stored exact ordinary decision is a no-op with Apply disabled.

**Apply removal to mapping** creates one shared Undo/Redo group. Canonical
reference targets, addends, observations and folded choices are preserved.
Source provenance and the feature gate remain stored. Save stays explicit.
Mapping edits, project/source/object changes, focus loss and build-state changes
invalidate the review. Saved snapshots and packages have no removal controls.
This action does not resolve a final link.

## View listed masks

Applied-draft and saved-snapshot comparisons use the masks saved with that source. The status shows raw scores and adds effective scores and each side's excluded-byte count. Masked tokens are dimmed, rows have a mask marker, and tooltips show raw/effective row findings. Selecting a row shows the applicable mask IDs, kinds and notes in **View > Details**. Data statistics stay explicitly raw; hex, word and string views preserve the same mask decisions. A fully excluded comparison has no effective percentage.

**Ignore masks** in **Options…** temporarily compares without the saved exclusions. It does not change the project, its history or the saved mask policy. Unchecking it restores that source's saved policy. Package comparisons do not inherit project masks, and the control is disabled there. Mask details are bounded on the page; CLI JSON includes all findings.

To add a mask, select a backed row/cell and choose **Mapping > Mask these bytes…**. The dialog suggests the span from the first through the last differing raw byte in that row; if there is no usable byte counterpart, it suggests the selected row's range. Review the range, side, kind and required reason before applying. The default location is relative to the selected stable symbol or emission. File offsets and RVAs can also be entered as decimal or `0x` hexadecimal values. Symbolic reference differences can require a complete relocation field; a raw-byte suggestion is not a proof of that field's extent.

**Compare > Masks…** opens the **Masks** dialog with all saved decisions, including other objects, stale image bindings and missing symbols. Filter the table, then edit or remove one decision. Each accepted action creates one shared Undo/Redo group in the applied draft. Save remains explicit. These controls are disabled for saved snapshots and packages. Closing the editor or cancelling changes nothing; if the comparison changes during a dialog, the edit is discarded for review against fresh input.

Ranges above the configured confirmation threshold show a checkbox that you must acknowledge. Changing the range, side, anchor, unit or kind resets that acknowledgement. The original image hash and existing decision ID remain fixed; **Technical details** in the dialog shows them. Post-link mask records can be stored, but exclude no bytes until mask binding can verify their referenced patch records against the source image. Saved-project aggregate reports also apply these decisions. A mask is reported **no longer needed in this comparison** only when every requested side of its entire decision range is assessed and has no strict difference. **Matches here** means only the captured part matches; **usefulness unknown** preserves missing evidence or unfinished analysis. Findings never remove a saved decision automatically. The status also lists own excluded-byte counts by kind; those counts can overlap.

Usefulness follows the active comparison criteria and symbolic field decisions. Different stored relocation words can already compare equal, while identical words can still refer to different symbols or storage. The findings describe this comparison, not raw file identity or a newly proved extent.

## Refresh after building

Right-click an object in the workspace tree and choose **Mark object done** to record that nothing is left to do in it. The object shows a check mark, reports carry the flag, and it goes through Save and Undo like any other project edit. Scores don't change.

Objects are not read continuously in the background. Your object changing on disk shows an **object changed** chip on the Symbol page, and nothing is read until you press F5 or come back to the application; the Project page says **objects changed** and the Linked exe page **inputs changed**. Before a read, the pages wait while another program runs `cl.exe` or `link.exe`, saying **Waiting for the compile to finish**, and read when it ends. F5 during that wait reads regardless. They also wait, for up to 30 seconds, while something still has an input open for writing or wrote it within the last half second. This only delays a read, so a compile from another project costs a wait and nothing else. Losing application focus suspends reads and marks the comparison stale. Mapping changes while inactive do not restart those reads. Returning to diffzilla resolves the current configuration and refreshes the file; F5 also refreshes while active. Applying a mapping edit while active recomputes from the cached object without rereading it. Capture and comparison use separate workers, so capture does not hold up mapper edits. A locked, partial or unsupported object leaves the previous comparison stale with the error visible.

The **Build** button in the workspace header, **Build > Build now** or **F7** runs the approved command without opening the panel; **Build > Build panel…** shows the panel itself. Each opens the panel when no command is approved yet. A failed build opens the panel by itself. Output readers in all comparison workspaces drain before launch, including workspaces for other projects. Reads stay suspended until every active approved GUI build has finished. Refresh/focus events wait for that barrier. Mapping edits can compare with the previous rebuilt input. After a build, diffzilla refreshes outputs while active or when you return to it.

Turn on **Build when a source file changes** in the [build panel](building-from-diff.md#build-on-source-change) to rerun an approved command automatically. You can import a compilation database record as a command proposal. Expand response files first with [record-build and record-log](building-from-diff.md#response-files). Typed views use supported [CodeView evidence](#select-rebuilt-pdb-types). The [Linked exe page](linked-diff.md) compares actual executable outputs and can score mapped units when you supply a MAP and object inputs.

Saved listed masks are supported by single-symbol window/CLI comparisons and saved-project aggregate reports. Live checked function-owned storage uses recorded native layout evidence; comparison-only index domains and indirect-call targets remain unproved. Live physical previews intersecting folds remain incomplete; select a verified emitted occurrence for unfolded routing. Package envelopes are available under the artifact and evidence limits described above. Do not treat this workbench as an export or full progress-certification gate.

### Refresh only the open object

Enable **View > Automatically refresh only the open object** in the comparison workspace. The setting is off by default and saved per user. When automatic refresh applies, diffzilla compares the open object if it is affected. Other affected objects keep their last results marked out of date until you open them or run **Compare everything** on the Project page.

Use **Compare everything** to update project totals and coverage. On the Project page, **View > Refresh after mapping edits** controls whether mapping edits start an automatic refresh. It is on by default, and your choice applies to every project and is remembered between sessions. The mapper pauses its own automatic **Match** updates while the open-object option is enabled. **View > Refresh match scores** in the mapper still compares all objects on request.

## Match scores in Symbols

In the mapper, **View > Refresh match scores** compares every object in the saved objects folder, the same comparison as `diffzilla diff PROJECT --image EXE --all --rebuilt-root ROOT`, in the background. The **Symbols** list then gains a **Match** column with each symbol's strict score, truncated to two decimals. A symbol with several report entries (aliases, folded copies or several objects) shows its worst one, and the tooltip shows its state. A dash means the symbol was compared but has no score, for example because its object is missing. The **Modules** list gains an **Exact** column: exact symbols out of all compared symbols of the module's objects, with exact objects in the tooltip. A symbol with a recorded [generated role](mapping.md), such as a function's static local or EH data, counts with its owner: the owner counts as matched only when its generated symbols match too. Scores computed before a later mapping edit are greyed out until the next refresh. While scores are shown, **View > Refresh match scores after edits** starts a refresh after mapping edits when [open-object refresh](#refresh-only-the-open-object) is off. This mapper setting is on by default. A newer edit cancels the running refresh, and completed object results remain available. The refresh uses the objects already on disk.

The comparison workspace shows the same kind of score. Comparing a symbol on the Symbol page also scores its whole object in the background, by the criteria in the header, so the object's list and the header agree. This reads the object once per object and mapping revision, so a score appears even without a saved objects folder. Until that finishes, it shows the last report's row for this object.

**View > Panels > Objects** opens the objects overview of the same report. Each row is one object: its module, state (**exact**, **differs**, **comparison unfinished**, **not-built** when no object was found, or **library**), then [its progress and certainty](#progress-and-certainty) as **Code fuzzy**, **Code exact**, **Functions exact** and **May change**, then its **Data** score and byte count. A row's strict score and exact symbols are on its **Code fuzzy** tooltip. The line above the table totals these, and its tooltip has the project's strict score. Data scores are weighted by the object's data bytes plus data found only in your object. Click a column header to sort, and double-click an object to go to its module's first allocation. **Refresh** reruns the comparison, and **Export match report…** saves the report as JSON, the same file `diffzilla diff ... --format json --report` writes.

Each refresh saves its report as local state in `.local/diffzilla/diff/match-report.json`, beside the project's other local files that are never committed. When the project is opened again, the Match and Exact columns come back from that report, greyed out if the saved mapping has changed since. The objects may have been rebuilt since then, so refresh before relying on them.

Refreshes also keep each unit's comparison in `.local/diffzilla/diff/cache/units`, the unit cache that `diffzilla diff --cache` uses (see the [CLI reference](../reference/cli.md)). A later refresh compares again only the units whose object, archive or PDB changed, or whose part of the mapping changed, and takes the rest from the cache; the status line says how many. A mapping edit compares again the units that read the edited contributions, symbols or references: renaming a function compares its own unit and the units that refer to it, not the whole project. Other mapping changes, any option change, a different original image or a new diffzilla build compare every unit again, as does every mapping edit in a project that uses folded contributions or [proof features](../reference/project-format.md) beyond absolute references, generated roles and library modules. Completed units stay in the cache after cancellation. Later refreshes reuse them to update the totals. Unsaved mapping edits are keyed by their content, so undoing back to an earlier draft, or saving it, reuses that draft's units. The scores are the same as those of a full comparison. Delete the folder to drop old entries.

Each refresh also says what changed since the previous one, including one from an earlier session: how many symbols became or stopped being exact matches, improved, regressed, appeared or disappeared. Refresh once before a build and once after to see what the build changed. To compare builds in scripts, keep JSON reports and use `diffzilla diff-deltas`.

## Project defaults

`diff.toml` stores relative source/rebuilt roots, per-unit paths and comparison defaults. Paths are relative to the project root plus the configured rebuilt root; they may refer outside the metadata directory. These files never execute commands. For example:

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

Rebuilt object and library paths resolve directory links before following `..`, using the same rules as shared build commands. Resolution happens during input capture; selecting a configured path does not read the filesystem. Project and package reports use these rules too.

The unit key is its stable comparison-unit ID. In the legacy layout with one unit per module, use the module ID. With no explicit object selection, following a mapped symbol opens its configured path. An explicit file choice takes precedence on the Symbol page. Manual pairs live in `diff/pairs.csv`; ignored decisions are stored in `diff/ignored.csv` for later report support. Settings are canonical project data, but excluded from export mapping provenance; they still participate in Save and stale-writer guards. Toolchain knowledge belongs separately in `project.toml` and does affect mapping provenance.

## Library code

Code linked from a static library, such as the C runtime, is part of the executable but not of the decompilation. Record such a module with a [`library-module`](../reference/edit-requests.md#library-modules) edit naming the archive and member, then pass the folder containing the libraries. In the mapper, select the module in the **Modules** panel and click **Set library…**: choose the `.lib` file, then the member in the member list, and confirm the review. Only the archive's file name is recorded, with the member's name (or its identity when several members share that name). The module then shows the archive after its name. Click **Set library…** again to choose another member or to remove the record. Then compare:

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --all --rebuilt-root "OBJECT_DIRECTORY" --library-root "LIBRARY_DIRECTORY"
```

The library unit is compared with its archive member instead of a rebuilt object. That checks the mapping of library code, and many differing functions suggest a different library version. Its scores appear under `library` in the report and are left out of the `decompilation` totals, so progress counts only your own code.

## Find where rebuilt code belongs (image mode)

In the mapper, choose **View > Compare objects** (Ctrl+2). The comparison workspace opens on the **Project** page. **Summary** shows the project scores and a treemap. Use the tree or click a box in the treemap to open an object.

![The Project page shows code and data scores, the object tree, and a treemap.](../images/comparison-project.png)

On the **All symbols** or **Coverage** tab, open **Inputs…** and choose **Object tree** to scan an objects folder, or **Single object / library** for
one input. A single input can specify an exact object ID and an archive
member selector. Leave the path field empty to use the selected mapping's
configured objects folder. Per-object PDB defaults come from that mapping source.

Mapping edits, comparison-policy changes and applied/saved source switches can
reuse the last captured object/archive/PDB inputs when their input context still
agrees. The status says **inputs reused** or **inputs read**. Pairing,
relocation resolution, masks, extents and scores are recomputed against the
selected mapping revision; these are not reused percentages.

**F5**, re-enabling automatic refresh and completion of an approved build capture
outputs again. Coming back to the app first checks the inputs' names, sizes and
times without reading them, and reads them again only if something changed.
A failed explicit refresh leaves the old view stale; another mapping edit cannot
make those old inputs current. Changing the root, member, unit association or
PDB selection requires a new capture. The Project page has a 512 MiB budget for retaining captured inputs. Larger sets still compare. A later refresh can read the inputs again if they could not be retained. External output
changes while the app stays active require F5 unless an approved build signals
the change. No background file polling is added.

The status also counts completed comparisons reused and computed. Compatible
work can survive cancellation of an obsolete report. Each new report still
resolves current pairing, references, masks and extents. Fresh output reads can
reuse a calculation when the captured bytes/type evidence and normalized inputs
are unchanged. Incomplete calculations are recomputed; cache limits affect reuse
rather than silently reducing comparison coverage.

A mapping edit can also reuse a compatible comparison that is still running.
Replacing one definition's inputs stops that obsolete calculation while other
units continue. The selected row's object runs first on the next report. **Cancel**, F5, input changes and
builds stop old jobs.

While a comparison runs, a line above the table says how many of the captured
objects and archive members are done, with a progress bar. Rows, totals, coverage
and similar-code findings appear together when the report is complete. Until then the
table shows the last comparison, with an **updating** chip, or stays empty
on the first run. A comparison that has started carries on when you switch to
another application. **Cancel** stops it.

The **All symbols** tab shows addresses, raw names, states, match scores and input ownership, in the order of the image; click a column title to sort by something else. A row with no address goes last and says why. Right-click its header to show the score excusing mapping and the module column. Filter by raw name, address, state, module or input, or pick one state from the list beside the filter, which also says how many symbols are in each. **Open** on a row's menu, or a double-click, opens that symbol at the Symbol size.

Rows with no score say what they are:

- **no object defines it**: the mapping gives this definition to a module these inputs supply, and no object defines it. A reviewed data view isn't listed, because it is part of its owner.
- **no pair**: your object defines this symbol and nothing in the original is paired with it.
- **no pair, COMDAT**: a COMDAT with no pair. Its state explains either "Your objects refer to it." or "Nothing in your objects refers to it." This does not establish whether the original contained it.
- **not checked: nothing refers to it**: a compiler-numbered name such as `$T12` that nothing paired leads to (`numbered` in reports). Choose **Without unchecked numbered names** to hide these rows.

**Match** is the report's `strict_percent`. For code it scores instructions like
objdiff's fuzzy match; for data it is the share of equal bytes. **Match, excusing
mapping** is `code_only_percent`: it also forgives differences a mapping reference
could explain, so review such a cause rather than take it as proof. The headline
gives Match weighted by size over paired functions, how many functions are at 100%
(objdiff's matched functions), how many of those **may change** because their
comparison is unfinished or their size is unconfirmed, and Match over paired data. Unpaired,
unreadable and unbuilt definitions are not counted in it. Hovering a row's state
says why it can still change.

**Original coverage** lists address ranges, with the symbol, module and first bytes
of each. **Show small gaps** adds the short unmapped ranges between them. Section padding and alignment fill are the file's own, so they don't count as unmapped. When the
project lists masks, a selector switches between **Ignoring masks**: matching,
differing, mapped but not compared, or unmapped, and **With masks**, which adds
excluded ranges. A byte is excluded only when
every captured comparison covering it excludes it; an unmasked differing copy
leaves it required. Matching here uses the selected criteria/padding policy and
does not create new exact-match credit. Switching this view uses captured data
and preserves selection by original address. The legend under the strip shows
each state's share of the image and how many definitions are in it, since one large array can outweigh thousands of functions. Click a state to list what's in it, and again to list everything; mapped, unmapped and excluded bytes have no definition rows, so those show in the coverage list. Hovering the strip shows the symbol under the cursor. The summary line's **below 100%** counts every
definition under a full strict score, whatever its state: a **comparison unfinished** row
counts there but not as differing.

A differing range covered only by comparisons that may change reads
**comparison unfinished** or, when the bytes match but nothing confirms where the symbol
ends, **size unconfirmed**: the bytes may still match. The page draws this
distinction from the report's differing ranges, so the JSON report continues counting
them as differing.

The graphical strip uses that same selected coverage view. Click a coloured
range to select it in the table and show its start in the mapper. Arrow keys
select ranges without navigation; Enter shows the selection in the mapper.
Use **S** or the context menu to zoom to the selected range, **+ / -** to zoom,
and **0** to show all ranges. **Ctrl+wheel** zooms around the pointer. Hatched
gaps between sections have no coverage state and do not navigate.

At image scale a pixel can contain several ranges. Differing takes priority,
then unresolved, unmapped, mapped, excluded and matching. The tooltip identifies the actual
range selected by that pixel. Use zoom or the table for exact boundaries;
colour widths at this scale are not progress percentages. The strip shows
its zoom when switching raw/effective coverage. Stale captures remain available
for inspection, with mapper navigation disabled.

These are image-section extents; PE headers and file overlays are outside this
table.
**Mapping > Show in mapper** navigates to the selected symbol or coverage range.
The other actions below are also in the **Mapping** menu, and in the table's context menu.
**View > Details** shows input hashes, object/member/PDB context, effective settings
and diagnostics. Large detail records show a bounded prefix; the CLI JSON report
includes the full record.

Enable **View > Find similar code for functions with no pair** to list up to three places with similar code for a row.
Select one and choose **Show similar code in mapper** to inspect it. Shape
similarity and strict comparison scores have separate columns. Ties remain
explicit; selecting a row never accepts a pair or changes ownership.

In an applied-source comparison, choose **Pair with…** on the row. In the **Pair with** dialog,
**Find similar code** sorts the original's functions by similarity. Select one, then:

- **Apply name** changes the selected original symbol's raw name in the mapping
  to your object's name. It changes only that symbol's name.
- **Pair with this one** records the pair in the input's known object.
  It preserves the original name and ownership. Conflicting one-to-one pairs are
  refused; an unknown or ambiguous input object cannot borrow another object.

For an ownership disagreement, **Review allocation ownership…** previews the
selected symbol's entire allocation, its current/proposed modules and affected
symbol/reference counts. Confirm the whole-allocation scope before applying.
Names, IDs, reference decisions and addends remain intact. COMDAT "defined
elsewhere" rows do not propose a move.

Use **Review partial allocation…** to move an explicit original VA range instead.
The start defaults to the selected symbol. An original declared size can supply
the end; otherwise enter it explicitly. Rebuilt and PDB sizes do not set these
boundaries. **Review range** checks the proposed splits and shows every affected
symbol and source field in the review tables. A cut through a known symbol
extent or saved four-byte field is refused. New parts use the original logical
section; split tails have no recorded alignment.

Splitting can separate a reference's symbolic target from the bytes its addend
addresses. The target/addend table lists every proposed allocation-anchor rebase,
including named expressions. Each preserves the intended original destination and
decision state. A saved named expression at a known object's one-past end preserves
its original target; the table marks it **Use the saved one-past target**. Sharing a boundary
address does not establish that the next object is the intended target. These are reviewed mapping choices, not compiler-expression or
link proofs. Rejected and unresolved bindings remain unchanged. Review the
post-edit validation findings, acknowledge the range, and separately acknowledge
all listed rebases before Apply. Copy a full table row with Ctrl+C or its context
menu; the address button navigates to the original.

Apply splits and moves the range as one shared history group. It preserves
symbol names, IDs and sizes, original bytes and reference observations. Save
stays explicit. Edit either boundary to invalidate the prepared review. Context
changes cancel it. Ordinary proof and ownership validators still apply; a
proof-owned range may require its specialized mapper review first.

In the **Pair with** dialog, select similar code at an address no symbol covers and choose **Define function…** to
open the mapper's native discovery review. The rebuilt raw name, binding and
known module are editable defaults. Discovery reads the original executable;
the candidate's compared size does not set the function boundary. Review the
native extent and uncertainty before Apply, including when choosing a manual
definition.

For a paired symbol that no module owns, **Add to module…** opens the review that
gives it to the module of the row's object, or **Create module** when that object
has no module yet; see [Create a module from your object](#create-a-module-from-your-object).

Each Apply is one undoable draft edit. Save stays explicit. Saved sources, stale
revisions, focus loss and builds disable these actions; a context change during
review cancels it. Lossy or overlong linkage-name presentation cannot become an
edit name. Refresh reselects a definition within the same input scope by its raw
name hash and physical input identity; ambiguous replacements require a new
selection.

**Applied mapping** uses the draft; **Saved mapping** uses the last saved snapshot.
The independent criteria checkboxes and padding selector in **Options…** are local overrides.
**Use project defaults** returns to the selected mapping source's settings.
**Set as project default** applies one undoable settings edit from a current
applied-source result; saving the project remains explicit. Ctrl+S, Undo and Redo
use the shared project history.

F5 refreshes the inputs. Mapping edits refresh the overview when
**View > Refresh after mapping edits** is on. The selected mapped definition gets first priority on
the next report when pairing still identifies it uniquely. The rest of its object
follows before other objects. Final report order stays unchanged. Approved GUI builds suspend reads, cancel
pending work and disable stale navigation. A run that has started finishes while another application has focus, and
nothing new starts until you come back; reads resume after activation and after
all approved builds finish. Compatible mapping edits reuse captured rebuilt
inputs and unchanged definition comparisons. F5, changed inputs and builds
retire those input captures.

Opening a row, navigation to the original address, coverage, similar code, mapping
repairs and saving defaults all use the complete current report, so they become
available when it finishes.

Discovery reviews are cancelled when their source context changes,
even after selecting a manual definition. Preparation can finish while the
mapping is busy without cancelling its own review.

Listed masks use the selected mapping source. When decisions exist, the table
adds effective strict/code-only scores and an effective state. The existing
scores, row tints, exact-match counts and original coverage remain unmasked under
the chosen padding policy. **matches with masks** does not add exact progress credit;
**all-masked** has no effective percentage. The summary counts own excluded bytes,
including full allocation context, while details list decision IDs, notes and
coordinate findings. Overlapping kinds can count the same byte.

**Ignore masks** is temporary and changes no project data. **Use project
defaults** restores that source's mask policy. Saving defaults writes criteria
and padding, not the temporary Ignore choice. CLI image mode accepts
`--masks on|off` and records the override in its JSON settings. Unit-bound masks
need a known input unit, even when the target's ownership is wrong. Original
RVAs and rebuilt file/container offsets remain different coordinate spaces.
Headers, overlays and rule masks are outside this symbol scan; masking never
changes Locate ranking or supplies a missing extent. Listed-range counts and
effective physical exclusions can differ when another copy still requires the
same byte. Unclassified original allocation tails remain visible.

Select a paired row and choose **Open**, or double-click it, to open that pair at
the Symbol size. The Symbol page is the live comparison described above, with its
own mapping actions, masks and data views; there is no separate frozen copy of the
row.

The overview caches at most 128 MiB of normalized symbol inputs in addition to
its report. A budget omission affects only detail availability, never scores or
coverage. An unpaired, refused or omitted row cannot open a different symbol by
fallback. Narrow the input scope if the cache budget leaves out a detail you need.
The source context labels the session epoch/generation separately from the
loaded-origin mapping digest; a draft is not identified by its saved digest.

Unit comparisons ask whether one module matches its object. Image mode asks the reverse question for a whole build: where does each compiled symbol live in the original, does it match there, and does the mapping put it in the right module? Use it after building many objects, or when you have written a function before mapping it.

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --mode image --rebuilt-root "OBJECT_DIRECTORY"
```

```text
Image mode: 1 inputs (0 unreadable), 1 rebuilt definitions
1 paired (0 matched, 0 differing, 0 incomplete, 1 extent-unconfirmed, 0 placement-only), 0 unpaired, 0 ambiguous, 0 numbered compiler names
0 ownership disagreements, 0 defined elsewhere, 0 mapped symbols no object defines
```

Every `.obj` and `.lib` below the root is read. An object whose path below the root matches a module's object path speaks for that module. Each rebuilt definition is paired with a mapped symbol in the project, then compared with the mapped extent. Exact raw linkage names, saved pairs and supported compiler-name normalization participate in pairing.

- **Ownership disagreement:** a module's object defines a non-COMDAT external that the mapping places in another module. The report identifies the module to move it to. COMDAT copies (inline functions, pooled strings) are compiled into many objects, so they are only "defined elsewhere".
- **Not built:** a module's mapped function or data symbol that no input defines.
- **Unpaired:** a rebuilt definition with no mapped symbol of that name. Numbered compiler names are counted separately, because each build renumbers them.

Add `--locate` to search for unpaired rebuilt functions. Locate compares each one with mapped functions that nothing paired and with code that no module owns, and lists up to three candidates:

```text
locate _demo_helper: _old_helper at rva 0x1040, 100.0% similar
locate _demo_switch: unmapped code at rva 0x1100, 100.0% similar
```

The percentage compares instruction shapes and ignores addresses, so it ranks candidates rather than scoring a match. A mapped candidate under another name usually needs a rename; unmapped code needs [function discovery](editor.md) and a module. Candidates marked "tied" have identical code (for example generated duplicates); decide between them yourself.

A mapped function with only a name and an address has its [trailing padding](#padding-after-a-symbol) left out; such rows say `provisional`. This does not establish a function boundary. Rebuilt data's padding past a mapped size is left out too. When a definition matches except for references you have not reviewed yet, the row lists them under `observed`, with the mapped symbol each one points at, so you can scan and accept them.

Data rows can select a logical object from an independently captured rebuilt CodeView declaration or an original fixed-record profile. JSON keeps the complete allocation and unclassified-tail measurements beside that score. Original data extents stay independent; extra original bytes remain in the overview, and extra rebuilt bytes remain in allocation measures. No trailing bytes become padding merely because a type is smaller.

Image JSON schema 2 records effective criteria and padding settings. `strict_percent` and `code_only_percent` use the padding policy; `raw_strict_percent` and `raw_code_only_percent` provide byte-inclusive scores. `extent-unconfirmed` means a 100% score still has uncertain bounds. `placement-only` means equal content has a storage/placement difference. Neither state receives fully matched overview coverage. Diagnostics and annotations explain missing evidence and padding observations. The overview's differing class also includes compared content that is not proven matched. Per-unit PDB defaults also apply to configured roots and explicitly bound single inputs or objects in libraries.

A saved manual pair has priority over an exact raw name when the input has a
known comparison unit. An ambiguous or unbound input cannot use a different
unit's pair. A deleted target leaves a stale decision to review; it cannot
silently select a same-named replacement. Automatic local-owner preferences
remain separate from an explicitly reviewed pair and its ownership findings.

Names that differ only by a build's anonymous-namespace hash still pair. Locate
and not-built accounting use distinct stable IDs even when raw names repeat;
a same-named static in another module cannot hide a missing local definition.

The report ends with an overview of the whole image: how many bytes matched, differ, are mapped but were not compared, and are not mapped at all. The JSON `overview` lists those states as address ranges, ready to draw as a strip.

`--format json` writes every row with its pairing, score and findings. Nothing is changed: review a suggested move and make it with an [edit request](../reference/edit-requests.md).

## Command line

The saved-project command uses the same adapter and comparison engine:

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --rebuilt-object "REBUILT_OBJ" --symbol "SYMBOL_ID" --format json
```

An optional `--base-symbol LINKAGE` overrides a saved pair or selects a differently named rebuilt definition. `--rebuilt-object` overrides the configured unit path and can be omitted when that path is available. `--module NAME_OR_ID` narrows a name lookup. `--unit NAME_OR_ID` selects the saved-project comparison unit under the same physical-layout and emission rules as the Symbol page. `--format text` prints aligned rows, with `; line N` after a side whose object has COFF line records; JSON rows carry the same number as `target_source_line` and `base_source_line` (null without line records). `--format unified` prints the same rows as a unified diff after one score line, ready to paste into an issue; it is available only with `--symbol`. Saved criteria apply to both GUI and CLI.

`--fail-under 0..100` and `--score strict|code-only` return exit code 3 if the threshold is missed, or if the result is incomplete, has unconfirmed extents, or differs in placement. Read-only comparison without a threshold returns 0 even when bytes differ; malformed input or arguments fail separately. JSON includes the captured object/image hashes, full saved-project and mapping digests, native symbol ID and all effective criteria. `data_statistics` contains the data counters/state, or null for code.

`--row-limit 0..100000` includes a prefix of display rows (default 8192). Use zero for measures without a row payload. JSON includes `row_count`, `rows_complete` and the effective `row_limit`; `complete` independently describes the analysis. A row limit alone does not fail a threshold, and it does not excuse missing input, unconfirmed extents or placement differences. If instruction work stops early, the row count covers the analyzed portion only.

### Compare two original definitions

To check whether two functions of the original executable are the same code,
such as repeated inline code or two instantiations of one template, compare
them with each other instead of with a rebuilt object:

```
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --symbol FIRST_ID --against-symbol SECOND_ID --format unified
```

Both sides are read from the original image through the saved mapping, so
their references compare by the names the mapping gives them. The JSON source
is `original-pair` and records both addresses. Saved criteria and padding
apply; masks, pairs, rebuilt objects and units do not. `--fail-under 100`
returns 0 only when the two definitions match.

Either side can also be an address range without a symbol, such as code the
mapping has not named yet. Give `--range RVA+SIZE` in place of `--symbol`, or
`--against-range RVA+SIZE` in place of `--against-symbol`, both in hexadecimal:

```
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --range 0x1000+0x40 --against-symbol SECOND_ID
```

A range compares exactly the bytes it covers. It must lie inside one
contribution, whose recorded references then apply, or wholly outside every
contribution, where the bytes are compared without references; a range that
crosses a contribution boundary is refused. The range is named
`range_VA_SIZE` in the output, such as `range_401000_40`.

In the mapper, right-click a listing row that starts a symbol and choose
**Compare with another original symbol…**, then type the other symbol's
name or stable ID, or an address range as `RVA+SIZE`. To compare bytes
without a symbol, select listing rows and choose **Compare selected bytes
with…**; the selection's first and last rows bound the range. The comparison opens in its own window on the current
applied mapping, with the two definitions side by side, both scores, and
**Previous/Next difference** (Ctrl+Up/Down). **Show first in mapper** and **Show second in mapper**
move the listing to the selected row's address on either side, and **Copy as
unified diff** (Ctrl+Shift+C) copies the rows. After a mapping edit the window
still shows its rows but stops navigating; open it again to compare the new
mapping.

### Listed masks for one saved symbol

A single-symbol saved-project comparison applies enabled masks from `diff/masks.csv`. Use `--masks off` for an unmasked comparison or `--masks on` to override a disabled saved policy for that invocation. Neither option changes the project. Every mask binds to the original image hash and optionally a comparison unit. Target file offsets and RVAs use the supplied original image; rebuilt file offsets use the actual COFF section. COFF section offsets are never treated as RVAs. Symbol-relative rebuilt anchors use the selected definition, a saved pair or an unambiguous exact raw name.

JSON reports the raw `strict_percent`, `code_only_percent` and row changes. `effective_strict_percent`, `effective_code_only_percent` and `masked_measures` describe the masked result; `score_basis` identifies the score used by the threshold. If every comparison byte is excluded, effective percentages are null and a threshold fails. Masks cannot establish an extent, repair missing input or excuse placement differences.

`mask_binding` records the captured settings digest, definitions, notes, each side's applied spans and resolution findings. Its digest covers the sorted raw diff-setting paths and contents, each framed with an eight-byte little-endian length. It is separate from the full project and mapping digests. Each side counts overlapping bytes once; per-kind counts can overlap. Rows include numeric offsets/lengths, effective changes and each side's own excluded-byte count. Text output shows raw scores, effective scores, applied notes and row markers. These measures do not depend on the display row limit.

Wrong-image, missing/ambiguous-anchor, out-of-bounds and unavailable-coordinate decisions remain visible and exclude no bytes. Post-link masks exclude no bytes until mask binding can verify their referenced patch records against the source image. The `mask_binding.usefulness` array lists each stable decision ID, its state and side evidence. `masked_measures.target_assessments` / `base_assessments` list every supplied span before overlap normalization, with analyzed, strict-different and unknown byte counts. These counts cover full analysis even with `--row-limit 0`. Explicit `--masks on|off` overrides also apply to saved-project unit/all-unit reports. Package comparisons accept no implicit project settings. Aggregate package reports can take an explicit mask file as described below.

### Compare all saved units

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --all --rebuilt-root "OBJECT_DIRECTORY" --format json
```

Omit `--symbol` for an aggregate report. `--unit UNIT_ID` selects one unit instead of `--all`; a single selected unit also accepts `--rebuilt-object`. Configured unit paths are used; `--rebuilt-root` replaces only the root they sit under. Text gives the project summary; native JSON includes unit and symbol IDs, input hashes, effective settings, findings and physical byte coverage. Folded copies and overlapping views do not increase matched byte totals. Missing objects and definitions remain visible.

Reports include no rows by default; `--row-limit` adds a prefix if needed. Saved-project batch and single-symbol CLI capture support up to 64 MiB of initialized original data and 100,000 reference fields per symbol; the GUI preview remains capped at 1 MiB and 65,536 fields. Refusal leaves known original bytes in incomplete report coverage and does not turn a known counterpart into an unrelated extra symbol. Thresholds use the selected score and require valid input, extent, placement and pairing coverage. Explicit ignored and optional/view-only scopes are reported separately. See [report output](../reference/cli.md#report-output) for current capabilities and denominator rules. `--report NEW_FILE` atomically publishes the same text or JSON output to a new file; the parent directory must exist. Existing files are refused. A failed score gate still writes its report.

To see what a build changed, keep the JSON report from before it and compare it with the report from after:

```
diffzilla diff PROJECT --image ORIGINAL.exe --all --rebuilt-root build --format json --report before.json
(rebuild)
diffzilla diff PROJECT --image ORIGINAL.exe --all --rebuilt-root build --format json --report after.json
diffzilla diff-deltas before.json after.json
```

`diff-deltas` lists symbols that became or stopped being exact matches, improved, regressed, appeared or disappeared, and counts the unchanged ones. Add `--fail-on-regression` in scripts to fail when a build makes any symbol worse. Long-term per-symbol history belongs in Progress-Report. See the [CLI reference](../reference/cli.md#native-commands).

### Select PDB evidence for several units

A saved unit can set `type_pdb_path = "program.pdb"` in its `diff.toml` unit table. Saved single-symbol CLI comparisons and aggregate reports read that default beneath the rebuilt root. An explicit aggregate `--rebuilt-root` also supplies the root for these paths. The setting changes comparison evidence only; it does not change the project's compiler or flags.

For a run-specific override, add `--type-pdb-map "UNIT_TYPES.csv"` to a saved-project or package aggregate command. The CSV header is `unit,pdb`, followed by exact unit IDs and paths. Relative PDB paths use the CSV directory. A header-only file selects no PDBs and suppresses saved defaults. Package reports inherit no source-project settings.

The report records the raw object hash, accepted comparison identity and PDB evidence separately. After a failed PDB choice, the report still gives known raw byte coverage. The unit is incomplete and receives no match credit. Thresholds fail for required incomplete content. A PDB shared by several selected units is captured once for that report.

To skip the map for `/Zi` builds, add `--discover-type-pdb` to a saved-project aggregate or image-mode command. On the Project page, **Find type PDBs from objects** under **Inputs…** does this and starts on; uncheck it to use only the PDBs you chose. A missing PDB changes nothing, and the header says how many were read this way. On the Symbol page, **Find PDB** selects the PDB the loaded object specifies, as if you had chosen it with **Type PDB…**. Each unit without a chosen PDB then uses the PDB its object specifies: the recorded path, or the same file name next to the rebuilt object. A PDB is used only when its signature and age match. The unit row lists it in `discovered_pdb`; when nothing matches, the unit is compared with its object-local evidence and the row says why. Image mode also accepts an [explicit per-unit PDB map](#pdbs-in-image-comparisons). The workbench uses configured unit PDB paths and provides an explicit PDB chooser.

### Report a saved package

```bash
diffzilla diff - --target "package:EXPORT_DIRECTORY" --all --rebuilt-root "REBUILT_ROOT" --format json --report "NEW_REPORT.json"
```

A package report needs no project. The rebuilt root contains the paths recorded by the package, including their `objects/` prefix. For one unit, use `--unit UNIT_ID --rebuilt-object UNIT_OBJ`. Defaults apply because project settings are unavailable. Declared views and optional copies remain separate from required progress; folded copies share physical coverage. Missing required inputs and blocked units stay visible.

`--image ORIGINAL_EXE` additionally checks image identity, initialized bytes and BSS geometry. Without it, file offsets and independent image verification are unavailable. Package reports include the mapping digest and set `project_digest` to null. Put `--report` output outside the input package so the package remains valid. See [native reports](../reference/cli.md#report-output) for the contract.

For an aggregate package report, add `--mask-file "MASKS.csv"` to use an explicitly reviewed native masks CSV. The file is read-only and accepts LF or CRLF, up to 512 KiB and 4096 decisions. `--masks off` disables it for that run. No project settings are inherited. Target file ranges require `--image`; rebuilt file ranges refer to the actual COFF file. Symbol-relative masks use the selected mapping symbol/member/emission ID. Raw names and unrelated IDs do not establish anchors. JSON records the separate canonical mask-configuration digest, raw/effective summaries, exclusions and decision usefulness. Fully excluded content has no percentage; masks do not repair missing pairs, extents or placement. This option currently applies to aggregate package reports only.

### Compare a saved package

```bash
diffzilla diff - --target "package:EXPORT_DIRECTORY" --unit "UNIT_ID" --symbol "SYMBOL_OR_EMISSION_ID" --rebuilt-object "REBUILT_OBJ" --format json
```

Use `-` in the project position. Package mode reads no project, so it works without an attached image and does not inherit project criteria or manual pairs. It uses default criteria and an explicit rebuilt object. `--base-symbol` can select a differently named definition. Use an [export package with revision 2](../reference/export-package.md). Re-export older packages with the current version. Storage-envelope and data-view declarations can be reused for the exact captured object; other rebuilt objects need their own extent and range evidence.

An optional `--image ORIGINAL_EXE` checks the package image identity. For raw-byte packages it also checks selected initialized bytes against that image. A compiler-preimage package reports `target_bytes_verified = false`: the raw PE alone does not independently verify restored bytes. Use the independent export verifier with its saved mapping and original PE for that check. Without it, original reference words are reconstructed from checked package metadata. JSON identifies the export, unit, package symbol/object, base object, digest contract, effective criteria and threshold policy. Package reports set `project_digest` to null. Matching bytes with inferred extents still fail `--fail-under`.




### Listed masks in saved-project aggregate reports

Unit and all-unit reports preserve the raw `summary` and add `effective_summary`, `mask_coverage` and `score_basis`. Thresholds use effective scores when included masks resolve. Raw analysis, extent, placement and pairing requirements still apply. A fully excluded denominator has no percentage and fails a threshold, even at zero. Logical states and fully matched symbol counts remain raw; a masked 100% is not a new exact-match claim.

`masks.definitions` lists each saved decision once, with its note, observed coordinate findings and whole-report usefulness. Each scope carries compact applied bindings, settings provenance, effective measures and optional effective row findings. Own excluded-byte counts are unioned by physical input and kind; per-kind counts can overlap. Coverage counters separately report unique and scoped exclusions. Masking one folded occurrence leaves other required copies active.

Missing objects and missing definitions include known target coverage and explicit unavailable-side findings. Extra rebuilt definitions can resolve their actual file coordinates, but masks never establish a missing pair. BSS has no invented initialized bytes to exclude. Function-owned data/padding uses each side's independent child offset. Display row limits do not affect measurements or usefulness. `--report NEW_FILE` publishes the same complete output printed to stdout.

### Compare a captured archive member

Saved-project and package single-symbol modes accept a library in `--rebuilt-object` with `--archive-member name:MEMBER`. Use an exact case-sensitive member name, or `id:ARCHIVE_SHA256:HEADER_OFFSET` to distinguish duplicate names. Ambiguous names fail with candidate identities. Member paths are inert; nothing is extracted or executed. JSON records the archive/member identities and offsets. Saved comparisons can also use the unit's configured library path with an explicit member selector. Rebuilt file masks address the actual container file, including the member payload offset; symbol-relative masks use their symbol offsets. `mask_binding` records the rebuilt input/member identity and selected file offset. COFF section offsets are never RVAs, and BSS gains no invented backing. This command compares a single member. To search definitions across a library, use [image mode](#find-where-rebuilt-code-belongs-image-mode).

On the Symbol page, choose **File > Library…**, filter members by raw name and open one row. The picker shows 256 matching rows per page. **Show imports and metadata** reveals other records and their details, but they cannot be opened as ordinary objects. Use the exact-name/identity field to resolve duplicate names or select an off-page member. **File > Object in a library…** revisits the captured inventory.

Mapping edits reuse the selected capture. **Refresh** (F5) and focus refresh reload the library: unique names follow rebuilds, while a changed duplicate identity requires a new choice. Refresh waits until an open picker closes. The member label/tooltip identifies the capture and offsets; file-mask explanations identify the library-container coordinate space. Choosing or cancelling a member changes no mapping data. Use the CLI's image mode to compare definitions across library members.

## Compiler-generated name hints

**View > Details** identifies supported raw MSVC-style spellings for literals, helpers, statics, EH records, RTTI and vtables. The saved project's compiler profile supplies the legacy numeric conventions. Package mode shows generic spelling hints and leaves ambiguous profile-dependent helpers unclassified.

Hints show the captured names, owners, extents and comparison criteria. Numbered helpers can have an unresolved role; named float/double constants use their source names. RTTI record-size hints remain informational, and vtable names provide no slot count. JSON exposes `generated_name_hints` separately on each side with its name-pattern basis and limits.

## Padding and physical rows

Choose **Ignore** (the default) or **Report layout findings** to score content separately from independently declared padding. The latter reports padding differences as layout findings. A fully backed zero tail after an independently established smaller rebuilt extent can also be omitted from the content percentage, but its extent stays unconfirmed. Crossing or deliberately rejected numeric fields prevent this guess. Embedded NULs do not end an object, and no-effect instructions remain code unless a reviewed storage declaration identifies padding.

**Include padding** scores all bytes in the current captures. This is the CLI policy `--padding objdiff`; wider objdiff-inferred extents are still unavailable. The Symbol page shows both the selected content score and physical score when they differ in scope. **Show padding** reveals physical rows without changing scores or mapping data; padding tokens are dimmed in Hex, Words and Strings views. Temporary policy changes stay on the page. **Set as project default** writes one undoable configuration edit; Save remains explicit.

The CLI accepts `--padding ignore|report|objdiff` and `--show-padding` in single-symbol and aggregate modes. Saved-project comparisons otherwise use the saved policy; package comparisons start from explicit/default settings. JSON records the selected policy, physical comparison and `padding_analysis`. Report denominators follow the selected content policy. `probable_padding_bytes` is separate evidence and cannot create an ownership conflict or conceal a mask exclusion. Masks compose with that policy without subtracting omitted padding twice. Raw physical data statistics remain available, and unconfirmed extents still fail threshold gates even at 100% content match.

### RTTI record and allocation scopes

For supported VC5/VC6 RTTI names, single-symbol comparisons can select `--data-scope auto|record|allocation`. Automatic scope compares the confirmed original record against independently captured rebuilt bounds. The original compiler profile never supplies a rebuilt layout. JSON and text list the complete allocation measures and unclassified trailing byte counts. Allocation scope includes every captured data byte, even zero tails; listed masks remain effective. A threshold gates the selected scope.

The Symbol page offers **Use record bounds** and **Full allocation** beside the data-view controls. **Use record bounds** uses a supported record boundary when available. The scope line in **View > Details** shows compared sizes, complete captured allocations and unclassified trailing byte counts in original/your-object order. Full allocation includes every captured data byte without inferring data padding. Scope selection is local to the page and is not saved as a project default. Packages do not inherit compiler-profile evidence.

Saved-project aggregate reports measure the record/object and its unclassified allocation context separately. The context contributes physical data bytes but is not another logical symbol or padding. Thus a 16-byte exact record inside a 32-byte capture can count as one matched logical symbol while total coverage remains 50 percent and extent-unconfirmed. Masks never resolve that uncertainty. Rebuilt-only ranges use actual COFF coordinates, and the original profile never trims rebuilt bounds. Package reports can also split independently declared rebuilt CodeView objects from their allocations; they never inherit the original compiler profile. Image mode also reports logical/allocation measurements and original-tail overview coverage.

## Grouped sections

A rebuilt object can place a definition in a grouped section such as `.CRT$XCU` while the original image shows only the merged `.CRT`. When either side of a comparison gives a `$` group and the names differ, the comparison says so: `Grouped section differs: mapping emits .CRT, rebuilt uses .CRT$XCU`. If the mapping has no grouped names yet, this is an annotation suggesting the fix, and scores are unchanged. Add the name with a [`grouped-section`](../reference/edit-requests.md#grouped-section-names) edit. Export then emits it, and the difference disappears. Once a mapping declares grouped names, a differing group is a placement difference, which fails thresholds like other placement differences.

## Possible replicated constants

**View > Details** can identify same-named local data copies in different modules with
equal initial bytes and established sizes. If the rebuilt object references
one external definition, it highlights that mismatch. Select the referencing
row to see the relevant suggestion and member IDs, modules and RVAs. A missing rebuilt data definition remains
missing and still affects coverage.

These are review suggestions. Names, bytes, references, scores and exports
stay unchanged. Initializers, destructors, CRT slots, interior references and
the home module must be reviewed before adopting a shared definition.
Compiler-numbered names do not establish cross-module identity; value-named
constants must match their encoded bits. Saved-project JSON exposes
`replica_discovery` with members, triggers, limits and completeness.
Packages do not inherit discovery suggestions. Separately stored, current native
policy reviews can now export supported data-only Single groups or Per-unit
policies in the [replica package profile](../reference/export-package.md#replicated-definitions).
The Symbol page's export-package source can read those outputs and **View > Details** shows original/projected
routing.

Saved-project diffs and reports apply an adopted Single policy the way export
does. The home copy is compared under the group's linkage name, and references
to any copy or placed alias are compared as references to that home output,
keeping their addends. So a rebuilt `fld [?ONE_RAD@@3MB]` matches the original
read of a unit's own private copy. Omitted copies are not definitions of their
units: reports leave them out, and selecting one shows its home definition
instead. A Per-unit policy compares each copy in its own unit. Unreviewed or
stale policies still refuse with `replicated-diff-unavailable`. In the Symbol page, choose **Mapping > Review replicated group…** to review a group and adopt or withdraw its policy. See [replicated-definition records](../reference/project-format.md#replicated-definition-storage-feature).

[Editor](editor.md) · [Mapping](mapping.md) · [Documentation index](../index.md)


Weak external operands include their fallback name and search mode in the
assembly display. Changing that contract remains a strict and code-only
difference even if the primary name matches. Storage and optional extern
relaxation also apply to fallback storage. Same relocation type checks the
relocation record only; fallback symbol types remain inspection metadata.
The tool does not resolve a
weak primary by finding a same-named mapped symbol. Unsupported fallback chains
remain incomplete; unit object equality does not prove a whole-program link.


A profile-9 package preserves reviewed weak declarations, fallback/search
contracts and per-source projected references. The Symbol page shows those contracts
and compares them with the rebuilt object. It does not infer a link result or
assign the weak primary its fallback's address. Live and saved-snapshot sources
also apply stored reviewed projections for the exact unit and source occurrence;
**Change relocation target…** is disabled for those projected fields. Reviewed single-field weak repair and stored-decision removal support versions 1 and 2 of applied drafts. The weak repair dialog changes one field per repair. Package mode disables mapping repairs. Use the independent export verifier with the saved mapping and original
image when checking that package claims reproduce that mapping.

## Unit weak declarations

Choose an object ID or name in **Options…** and open **Weak declarations in this object…** (in the **Mapping** menu on either the Symbol or Object page). The **Object weak declarations** dialog lists every captured weak declaration, including unused records. Function selection is optional. A module with no explicit comparison units can use its automatic module context. Select an object explicitly when the project declares comparison units. Applied mapping, Saved mapping and export-package targets use their respective source identities.

The table pairs exact raw primary names and shows both fallback/search contracts. **Show equal** includes matching rows; the filter searches raw primary and fallback names case-sensitively. The detail pane lists declaration IDs, raw COFF slots, binding/domain facts, exact name bytes and diagnostics. Duplicate names stay ambiguous. Storage and Relax externals are independent policy controls. Their changes reuse the captured facts.

Counts describe resolver declarations, separately from byte scores. Unsupported fallback proofs and missing input captures remain incomplete or unavailable. An original image is needed to validate recorded native fallbacks; package mode inspects captured object metadata. Link resolution still requires additional link inputs.

Native export also checks unused `__real@` fallbacks. Their bits must match the
name and fit initialized data; BSS and overlapping accepted symbolic fields do
not establish a literal value. User-named floats and doubles keep ordinary symbol
behavior. A value-named weak primary still needs link-context evidence. Use
**Weak declarations in this object…** to inspect unused records. Literal-value checks follow
the selected unit and its dependencies.

Saved and package sources keep mapping edits disabled. Applied mapping can open a captured declaration review from this inventory. Mapping edits, source or unit changes, input reloads and builds invalidate the captured view. **Refresh inputs** reads the current captured mapping and cached object. Use F5 on the Symbol page to capture a changed object, then refresh the dialog. Output capture remains gated by application focus and the build barrier. Existing mapping and reviewed weak-reference actions remain available in their respective editors.

Packages with weak metadata version 2 also preserve explicit ordinary decisions.
The instruction/data view shows the effective ordinary target, while unused weak
declarations remain in the separate unit inventory. Package views disable all mapping repairs. Applied-draft removal supports version-2 weak and
ordinary decisions. Reviewed weak repair can replace an exact ordinary decision
with the captured weak expression in the same Undo/Redo group. Inspect the
Contextual effects tab for inherited, future, disabled and unchanged contexts.
An inherited ordinary member default remains stored when repairing only its
emission. **Mark relocation as not weak…** is also available for an accepted field
in the applied diff row, including copied functions. Saved and package sources
keep the action disabled. Filtering the scope picker preserves exact IDs.

The ordinary review checks the original field's bytes and target arithmetic.
It records mapping intent, not proof of the original compiler's expression.
Replacing a weak projection leaves its declaration and Source records stored;
an unused weak declaration still contributes its COFF primary. Removing that
declaration requires a separate review. Shared Undo/Redo applies the ordinary
edit as one group, and Save remains explicit. An ordinary decision does not
establish a final linked target.


Use **Mapping > Review weak declaration…** (beside **Weak declarations in this object…**) to create an unused declaration or update an
existing one without selecting a function. The applied draft needs its verified
original image and a captured object. In the **Object weak declarations** dialog,
**Review declaration…** uses the selected exact declaration ID
and raw primary slot when each side is unambiguous.

Choose **Create a new declaration** or an explicit **Update … [ID]** action,
then select or enter the mapped fallback ID. Suggestions use exact raw fallback
names. They do not resolve duplicate identities or establish a link result.
Prepare checks the captured record, all dependent original fields, folded
choices and proof dependencies. Inspect Summary, Contextual effects, Original
fields and Verification changes before applying. An unused declaration still emits a
weak primary. No-op reviews disable Apply. Input changes retire the review;
shared Undo/Redo applies the edit as one group, and Save remains explicit.
