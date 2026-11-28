# Compare the actual linked executable

Open a mapping, attach its verified original executable, and choose
**View > Compare linked exe** (Ctrl+3) in the mapper. The comparison workspace
opens at its **Linked exe** page. Choose **Inputs…** and select the executable
produced by the real project build. The paths in **Inputs…** change only this
comparison; **Settings…**, under **Linked exe**, sets them for the whole project.
The page reads existing outputs; it does not change compiler
or linker flags or require a makefile, NMAKE or a particular compiler.

Select **Refresh** (F5) to capture a newer build. An optional linker MAP
adds placement evidence. An [explicit input manifest](comparing-linked-executables.md#check-the-objects-used-for-the-link)
adds object evidence; its `unit` fields bind inputs to mapped comparison units.
An input ID and an object filename do not establish ownership on their own.
Without that evidence, the page can still compare executable bytes and headers.

In **Inputs…**, **What was read** shows whether each input was read, refused,
blocked or not selected, together with its path and diagnostic. Right-click its
header to show the known SHA-256.
An invalid MAP blocks the manifest. A bad manifest, object or unit binding leaves
raw executable/header results available but disables the affected symbolic
results. A displayed manifest hash alone does not mean its objects validated.
Repair the output and use F5 to capture it again. Mapping edits reuse the current
capture, including its refusal diagnostics. The actual executable must still
be a valid admitted PE image.

## Use the To do list

Start with **To do** to see differences grouped by cause. Size and layout changes appear in address order because an early change can move code or data later in the file. The list also separates same-size code changes, data changes and findings the comparison could not confirm. Choose **Open in Whole image** to inspect unexplained bytes.

![The Linked exe page lists size changes, same-size code differences, and unexplained bytes on the To do tab.](../images/comparison-linked.png)

## Read the four results

The header gives one verdict line, and chips mark anything incomplete or
unavailable. **View > Details** lists all four results:

- **Raw file** compares all file bytes, including headers, debug information
  and overlays.
- **Raw same-RVA image** compares the PE reader's file-backed RVA projection
  and reserved geometry. It is not a claim of runtime loader equivalence.
- **Masked file** excludes only enabled, valid reporting masks. Bytes are
  compared by file offset, so a mask that covers an offset on either side
  excludes that offset from both files.
- **Symbolic mapped definitions** uses actual linked bytes through the mapped
  unit report. Its score covers the mapped definitions that can be examined;
  unmapped and unresolved original bytes do not become exact symbol credit.

These results are independent. A symbol score does not establish an identical
file. The **Objects** tab shows coverage and incomplete-analysis reasons.
The **Headers** tab lists the differing header fields, then the differing
decoded records: Rich header entries, DOS stub chunks, debug and CodeView
fields, base relocation blocks by page, and the overlay offset and size. A
field one image lacks shows `absent`. Fields that only follow from the layout
sit in a collapsed group under the ones that need fixing. Header fields remain
visible even when their bytes are excluded from the masked-file result. Range
rows are capped for display; totals cover the full admitted inputs.

## Follow progress by object

After the inputs are read, **Objects** lists each object in the
order the executable has them, with folders from the slashes in their names.
Click a folder to fold it; it shows what its
compared objects match, weighted by what each one scores. An object's **State**
moves through **Pending**, **Comparing** and **May change** while aggregation
runs. An object with no input reads **not bound** in the **Input** column. The
table shows each object's state, match and symbols exact, with its notes.
Right-click the header for the input, the match excusing mapping, the match with
masks, scored bytes and whether every size is confirmed. Each row covers one
object. One complete object does not make the project report complete.

Compared objects replace their candidate rows in the **Code / data** list as they
arrive. Other objects and the selected symbol comparison remain available. Double-click
a current object to open the **Code / data** tab filtered to that object.

The four-result summary shows the mapped result as **pending** until final aggregation.
When the final report arrives, the object states change to **Matched** or **Differs**,
with **size unconfirmed** added when a size isn't confirmed. If analysis
stops, earlier object results read **May change: comparison stopped** and the
reason stays visible.
If a progress display exceeds its size limit, the unit's totals still arrive and
analysis continues. Its browser candidates remain until a later accepted
projection replaces them; a final display refusal leaves the native summary and
manual symbol selection available.

## Inspect symbol layout

**Code / data** lists symbols in the order the executable has them, drawn as the
Symbol page draws its lists: a score, then the name, and a word where a score
can't say. When there's no input list, a banner says so once, with the way to
draft one, rather than every row saying so.

The browser can also show **Original RVA**, **Linked RVA**, **Address change (bytes)**,
**Declared size change (bytes)** and **Paired-start order**. Right-click its header to
show them. Address and change columns sort numerically, including negative
changes. Changes are linked minus original: original RVA `0x1180` and linked RVA
`0x1100` give `-128` bytes. A function can have a 100% code score while moving.

Layout sizes come from the captured allocation scope before typed-record and
padding score slicing. They can differ from the scored-byte columns. Details
list both declared sizes and state whether size equality is confirmed. Inferred
bounds and common declarations cannot establish equal extents. Missing or
conflicting pair evidence leaves deltas unavailable; object section offsets never
stand in for linked RVAs.

**Layout differences** filters known movement, declared-size changes and relative
start-order changes. **Paired-start order changes** narrows that to strict
inversions and changed ties. An inversion means another known pair has strictly
reversed relative starts. Equal starts are grouped, with split/merged groups
reported separately. Logical aliases remain separate rows. These findings do not
change raw states, code/data scores or threshold gates.

Ordering covers only known pairs in the selected report inventory. Unit results
are provisional and compare that unit's starts; final aggregation can add
relationships from other units. Missing definitions do not acquire guessed
positions. No known inversion is not a claim of full-program order, and RVA order
does not establish linker input order. The page does not infer per-symbol alignment.

## Inspect section layout

The **Sections** tab has one row per section, paired by name. Where the two
files differ a cell shows both values, original first: `0x1800 → 0x1a00`. **Shift**
shows how far a section moved, with a bar against the largest move. A section one
file lacks says so in **Note**. Right-click the header for reserved bytes, file
bytes past the memory size, and equal bytes.

**Same address** and **First difference** describe initialized bytes and geometry
at each section's own address, one value per file when they disagree. A changed
file offset can have matching bytes at the same address. A moved section is
compared at its actual new address, even if its name is unchanged. A shorter
section's geometry can agree within its span while a longer section shows an
additional tail, and **Note** then says **geometry differs**. The two sides'
scopes overlap; do not add their totals.

Reserved-only sections show an unavailable byte percentage and a separate
geometry result. **File bytes past memory size** is a size difference, not padding proof.
Masks do not change these raw measures. Non-ASCII name bytes and backslashes
are escaped, so undecodable names stay inspectable.

The table shows up to 128 sections per side and says when any are left out. Native row limits can also leave a scope's measures unretained. Other
rows and whole-image totals keep their own stated coverage. Resize or move
columns as needed; **Ctrl+C** copies the selected row in displayed column order.
Mapping edits reuse captured bytes and preserve the selected section when the
image hashes agree. Later unit results do not reset this inspection. Stale
captures are marked explicitly.

## Select masks and comparison criteria

In **Options…**, under **PE rule masks**, each PE rule has its own checkbox. The rule table on the **Headers** tab shows original and linked
findings separately, including detected/applied sizes and malformed, conflicting
or unavailable ranges. Listed masks also show their per-side resolution state;
a linked-symbol mask stays unresolved when its placement evidence is unavailable.
Only applied ranges affect masked-file scoring. The table shows at most 256
listed findings per side; native totals still cover all admitted findings.
Large proposals require confirmation of the displayed
sizes before they apply. **Ignore masks** in **Options…** temporarily disables exclusions. The mask choices stay in place. PE rules affect file reporting, not mapping proofs or
symbol comparison scores.

In **Options…**, name, mapped address, data value, addend, storage, relocation type
and external relaxation are independent comparison choices. Unsupported evidence stays
incomplete. The address criterion uses mapped original addresses, not arbitrary
COFF offsets. Raw linkage names determine pairing; display strings do not.

**Compare > Set as project default** applies the current criteria and PE rules
to Shared and the relative output paths to This machine. Use the normal **Save** command to
write the project. Undo and Redo share history with the mapper. Defaults cannot
be applied while **Compare against** reads **Saved mapping**. Ignore masks remains a local override.
Stored paths resolve against the project directory and the objects folder.
Directory links resolve before a following parent component; saving defaults
preserves that selection. Paths on another drive may need a local override
when they cannot be expressed relative to the objects folder.
They do not grant build approval.

## Compare code or data while mapping

The code/data tab has a symbol browser beside the diff. As soon as inputs are
captured, it lists definition candidates marked **Defined, no score** (not compared yet) before whole-project comparison
finishes. Pending rows have unavailable scores, byte counts and mapping-cause
counts; they do not count as matches or completed progress. Objects without a bound
input show input-unavailable. Select a candidate with a bound input to compare it
immediately through the normal saved pairing rules. Its name is not a pairing
override. A compiler-numbered name is the exception: its number says nothing, so
the report [pairs it by what refers to it](diffing.md#numbered-names) and the
comparison opens that pair. A number nothing leads to has no comparison. Completed results replace the inventory while retaining selection by
exact unit and definition identity.

Choose **View > Find in linked symbols** to focus the filter above the **Code / data** list.
**Ctrl+F** (or **View > Find symbol**) focuses the workspace object tree's filter instead.
The linked filter searches raw names, stable IDs, objects and input IDs case-sensitively.
Choose an exact object, kind or raw state to narrow the list. Select a definition
to preview it, or use **Compare selection**. Enter applies a pending filter
before opening its unique result. Pending filters cannot activate the old row.

The browser starts with the name, state and strict score. Right-click its header
to show raw and effective scores, scored bytes, mapping causes, unit, input and
disposition. Sort by a header to compare scores numerically, and drag headers to
reorder them. **Ctrl+C**
from the list copies the complete row in its displayed column order. With **View > Details** open, the selected
record's details show identities, extent flags and bounded diagnostics. A 100%
score with an unconfirmed extent is still shown as unconfirmed.

**Include related output files** in **Options…** adds owned ranges and padding findings. They do not
become separate logical definitions. Scored-byte columns follow the native
padding policy; symbol extents remain separate in the details. BSS represents
reserved geometry. Effective scores apply reporting masks; they do not turn the
raw logical state into an exact match. Linked-only rows remain inspectable but
cannot select a guessed original symbol. **Show in mapper** in the row's menu uses an available
original RVA from the current capture.

Browser selection uses the exact unit's captured input and native saved pairing.
It clears a local manual counterpart override; it does not save a new pair or
alter mapping metadata. The browser uses the captured inputs without reopening build files. A newer mapper navigation takes precedence over a queued preview.

**View > Manual symbol selection** opens controls for an original stable symbol ID
or raw linkage name, an optional object ID, and one captured input. An optional raw
name in your object selects a counterpart without saving a pair. **View > Follow mapper** follows
explicit symbol navigation without bringing the comparison workspace to the front. Choose the
corresponding captured input when changing objects.

**Compare symbol** shows the original on the left and actual linked bytes on
the right, with operand highlighting, branch navigation, previous/next
difference controls, and an explanation in **View > Details**. Data can be viewed as hex, words,
strings or available typed fields. **View > Show padding** changes the display; the
padding policy controls scoring. Unconfirmed extents, unavailable payloads and
storage differences remain visible. BSS uses reserved geometry rather than
invented zero bytes. **View > Show bytes** (**Ctrl+B**) adds each code row's raw
bytes, and the status bar counts differences as you move. **Show in mapper**
(**Ctrl+M**) navigates a current original row. Mapping repair remains in the
mapper and the Object and Symbol pages.

Applied/saved source changes, mapper edits and view choices reuse captured
executable/MAP/object bytes. F5 and an approved GUI build finishing require a fresh
output capture. Coming back to the app checks the inputs first and reads them again
only if they changed. A comparison that has started carries on while another
application has focus, and nothing new starts until you return. Background output
reads and comparisons stop when an approved GUI build starts. Stale displays cannot
navigate or save defaults. Closing the comparison workspace cancels and joins the page's workers.

## Inspect imports and IAT order

Open **Imports** to read both files side by side, one row per DLL with the
original on the left. Delay imports are marked. DLLs and entries pair by name or
ordinal. An entry the other file lacks, one out of order, one in a different slot
of its table or with a different hint is coloured and says so in **Note**, and a
DLL with such an entry opens by itself. Every slot's address moves when the table
does, so that alone only colours the addresses.

**All records** shows each file's records as read instead: lookup and IAT RVAs,
hints, raw DWORD values, raw IAT words and bound imports, and every check below.
Select a record to see all captured fields and names in both hex and escaped form.
Non-ASCII name bytes use ASCII escapes; names are not demangled or decoded
through the system code page. Ordinal imports and unavailable identities have
distinct labels.

One line says whether the checks agree, and only those that don't are listed
until you ask for all of them. They keep DLL grouping/order, lookup import order, hints,
physical IAT order, slot RVAs, raw IAT values and descriptor fields separate.
**Unknown** means the available bytes do not establish that comparison.
A known difference can still be reported when other identities are unknown.
Declared IAT geometry/words and combined normal/delay physical order have
their own results. These findings do not change raw identity or symbol scores.

Filter exact escaped names, ordinals, addresses or values with the search box.
The entries of a matching DLL or table stay visible. **Ctrl+C** copies the
selected row in displayed column order. **Show original IAT slot** navigates
a current original-side DWORD. Linked addresses and bound values remain
observations.

The tab uses captured executable bytes after mapping edits. It displays at
most 256 descriptor/entry/IAT-word records per side, with a separate memory
bound; the status states when rows are omitted. Full captured counts and
order comparisons remain visible. Component refusals have their own
diagnostics, and a failed side does not erase the other. Bound DLL groups
include their forwarder DLL rows, a timestamp column and name offsets in
details. An overlap flag records explicit DLL-name/record aliases.
DLL grouping/order, forwarder order, timestamp sequence and raw record fields
have separate comparisons. Bound metadata does not navigate an IAT slot.
Reserved IAT storage records its known lookup names and
slot locations; unbacked or partly backed DWORDs show **unavailable**. Raw-value
comparisons remain **unknown**, even when comparing the same reserved slots.
The observed IAT terminator value and value-completeness flags are available
in the record details. Addresses in unallocated image gaps remain refused.

## Inspect resources

Open **Resources** to compare exact resource keys. Numeric IDs and names are
separate; named paths include every UTF-16 code unit, including NULs and unpaired
surrogates, through ASCII escapes. **By key** shows original/linked RVAs and
sizes, with separate content, placement, codepage and reserved-field findings.
Duplicates and ambiguous ancestors do not acquire guessed pairings.

**Findings** separates raw metadata records, lookup-tree order, resource keys,
directory fields, timestamps, payload bytes, placement, payload start order,
codepages and reserved words. **Unknown** means the evidence is insufficient.
Equal payloads can have different placement or tree order. These observations
are independent of masks and do not change raw or symbol scores.

**Structure** shows each unique directory/data node once, with ordered edges
pointing to node indexes. Shared subdirectories stay graph references. Metadata
offsets are relative to the resource DataDirectory; payload locations are RVAs.
**Statistics** distinguishes the sum of unique data-description sizes from the
union of valid payload RVA ranges and initialized/reserved/unmapped backing.
Graph node counts and matched logical occurrences measure different things.

Select a keyed row for a two-column hex preview. Each side shows at most 4096
bytes, its full declared size and initialized count. **??** means unavailable
backing; reserved bytes are not invented as zeros. The preview labels truncation
and has no full-payload score. Full content findings use the captured native
evidence above. Invalid extents and ambiguous keys have explicit diagnostics.

Filter exact escaped paths, addresses or states case-sensitively. **Ctrl+C**
copies the selected row. Previous/next difference buttons, or **Ctrl+Up/Down**
while the resource view has focus, visit changed or unknown keyed rows.
**Show original payload** navigates a current original-side payload only.
Mapping changes reuse captured bytes and preserve selection. Build/focus/input
changes make the display stale and disable navigation until capture is current.

The GUI admits 512 records per side/comparison and a separate 4 MiB presentation
budget for each. Omitted rows are labelled; full native statistics and comparison
counts remain visible. CLI JSON/text uses its --row-limit with the same byte
bound. Component refusals leave other metadata and whole-file results available.

## Inspect supplied RES inputs

Supply the actual resource build outputs in a separate manifest. A MAP is
optional for these observations:

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe build/game.exe --resource-inputs build/resources.json --format json
```

For build/resources.json:

```json
{
  "schema": "diffzilla.resource-inputs",
  "schema_version": 1,
  "inputs": [{"id": "main-resources", "path": "game.res"}]
}
```

Paths resolve from the manifest directory. Optional root image_sha256 and per-file
sha256 pins detect mismatched outputs. IDs are unique; array order and physical
RES record order are recorded. Duplicate records or repeated files stay ambiguous.

The resource_inputs report records exact keys, source flags, hashes and sizes.
Key/value equality and compatibility with linked payload start order are separate.
Flags discarded by the linker have no guessed PE equivalents. Unknown content,
ambiguous ancestors and component limits remain explicit. Row limits can shorten
displayed source/match rows while full counts remain visible.

These supplied-input observations do not change raw/masked/symbol scores or
--require gates, and do not certify final linker selection. Read the same facts
with --format text.

In **Inputs…**, choose the **Resources list (JSON, optional)**, then open
Resources > RES inputs. Matches shows exact keyed comparisons; Source records
lists file order, raw header fields and file offsets. Findings shows the
independent verdicts and counts. Filtering uses case-sensitive IDs, paths and
metadata. Previous/next input difference visits changed, ambiguous or unknown
match rows.

Selecting a match previews up to 4096 payload bytes per side, with changed bytes
highlighted and unavailable backing shown as ??. Selecting a physical record
can inspect a duplicate without choosing a linker winner. Prefix previews have
no full-payload score. Show original resource key navigates only when that key
has a unique, valid original payload; stale results disable navigation.

**Compare > Set as project default** stores the manifest in [linked].resource_inputs_path through
the shared project history. Undo/Redo includes this setting; Save writes it to
disk. Saving defaults preserves the mapping digest and export identity.
Captured resource inputs survive mapping-only refreshes without reopening build
outputs. Focus refresh and the shared build barrier apply to the manifest and
RES files as they do to other linked inputs.

## Save a resource input proposal

In **Resources**, open a PE resource tab and select **Export PE resources…**.
Choose the captured original or linked image, then enter the authored RES header
defaults. Fields accept unsigned decimal or `0x` hexadecimal values. Memory flags
are 16 bits; data version, resource version and characteristics are 32 bits.
The initial values are zero except for memory flags `0x30`. These are editable
defaults, not recovered RC settings. Language comes from each resource key.

Choose declared-RVA or lookup-tree order and select **Prepare RES**. Both are
ordering proposals; neither establishes original RC order or final link selection.
The review shows the source image and output SHA-256, resource keys, payload
locations, sizes, languages, PE codepages and reserved words. PE-only metadata
stays separate from the authored RES headers. **Copy review report** copies the
proposal's JSON provenance and a bounded record list.

**Save RES…** writes the prepared bytes to the selected file. An existing file
is replaced only by the complete staged result. Cancellation or a failure before
publication leaves the previous file intact. Once atomic publication begins,
the save finishes and reports its outcome. Changing defaults, source, capture or
order requires preparing again. Mapping changes, loss of application focus and
approved builds make prepared output stale. After the Linked exe page has refreshed,
prepare from its current capture again; the dialog remembers your field choices.

Preparation uses captured bytes and does not reopen build outputs. Missing payload
backing, unsupported names or ambiguous automatic paths refuse export rather than
guessing. Record rows are capped at 512 with a separate presentation byte bound;
counts and emitted bytes cover the complete admitted proposal. Stale review text
remains marked for inspection, with saving disabled. This action does not edit
the mapping, change diff scores or run a build. The editor can override RES header fields, omit records and change their order. It cannot edit resource keys, languages or payloads, or generate RC source.

### Edit resource records

After preparing an automatic proposal, select a record and choose **Edit headers…**.
All four fields form an override for that exact source route. **Use global headers**
removes the override; later global field changes affect inherited records.
Resource keys, languages, payloads and PE-only metadata remain observations.

**Omit** removes the selected record from the proposal. **Move up/down** changes
its explicit emission order. These actions select **Edited record order**.
Choosing an automatic ordering proposal restores all source records and resolves
that order on the next preparation. Local **Undo/Redo record edit** restores
record decisions, including an omitted record's header override. It does not undo
mapper changes. History is bounded to the last 32 decisions and may expire older
steps sooner for large drafts.

Make several edits, then select **Prepare RES** to update the frozen output,
hashes and JSON report. Pending choices appear in the record table; the previous
report stays visibly stale and cannot be saved as the changed draft. Authored
header summaries are beside the key/language columns; move or scroll columns to
inspect all source fields.

The draft stores every route even when only a bounded prefix is displayed.
Unreviewed placeholders need preparation before editing. Hidden records are not
silently omitted or reordered. A changed source leaves dirty decisions pinned to
their old image. Return to that source or use **Reset record draft**, which clears
record choices and history. Global fields stay as they are. A fresh capture of the same bytes can reuse those decisions.

## Current limits

The initial candidate inventory and manual symbol selection are available once
inputs are captured. File results, provisional unit results and final mapped
aggregation arrive in separate stages. Later results preserve the selected diff
rows.

The page can show observed placement, order and byte differences. It cannot reconstruct complete linker layout or resolve final weak and archive selection. To validate a MAP from a separate link, use the [variant-link CLI workflow](comparing-linked-executables.md#use-a-map-from-a-variant-link).

The browser admits at most 32 MiB of native report text and 100000 records.
A display-limit refusal leaves the native summary and manual symbol selection
available. Optional input refusals are shown separately from the raw results.

[Documentation index](../index.md) | [Comparing a live mapping](diffing.md)
