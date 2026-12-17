# Linked comparison reference

This page lists what the **Linked exe** page and `diffzilla diff --mode linked` read, compare and report, and their limits. For how to use them, see [Comparing linked executables](../manual/linked-compare.md). The map, the objects list and the scores that depend on them are in the [linked inputs reference](linked-inputs.md). The **Objects** and **Code / data** tabs are in the [linked objects and symbols reference](linked-objects-symbols.md). Imports, resources and RES export are in the [linked imports and resources reference](linked-imports-resources.md).

Both the page and the command read PE32/i386 files as data and run neither file. Neither changes compiler or linker flags, and neither needs a makefile, NMAKE or a particular compiler.

## Inputs

| **Label in Linked inputs** | `[linked]` key in `diff.toml` | Command-line option | Required |
|---|---|---|---|
| **Linked exe** | `image_path` (or `exe`) | `--rebuilt-exe` | Yes |
| **Linker map (optional)** | `map_path` (or `map`) | `--map` | For object and symbol results |
| **Objects list (JSON)** | `inputs_path` | `--link-inputs` | For object and symbol results |
| **Resources list (JSON, optional)** | `resource_inputs_path` | `--resource-inputs` | No. Works without a map. |

- **Paths in the window** change only the current comparison. **Settings…** sets them for the whole project, each path on **This machine** or **Shared** as you choose there. See [linked outputs](diff-settings.md#linked-outputs) for the stored format.
- **Saved paths** are relative and resolve against the project directory and the objects folder (`rebuilt_root`). A directory link resolves before a parent component that follows it. Saving defaults preserves that choice.
- **The command line** does not read the saved paths. It needs the executable, map and objects list as options.
- **Ownership.** A `unit` field in the objects list binds an input to a comparison object. An input ID or an object file name does not decide ownership on its own.

### What was read

**What was read** in the **Linked inputs** window has one row for each of **Linked exe**, **Linker map**, **Objects list (JSON)** and **Resources list (JSON)** after a refresh. The columns are **File**, **State**, **Path** and, from the header menu, **SHA-256 when known**. Before the first refresh the list is empty.

| State | Shown for | Meaning |
|---|---|---|
| **read** | Every row | The file was read and accepted. The **Linked exe** row always shows this state, because nothing is listed until the linked exe is read. |
| **refused** | Linker map, objects list, resources list | A path was given and the file could not be read or failed a check. **Path** gives the reason on a second line. |
| **refused (limit)** | Linker map, objects list | The file was refused because reading it would pass a size or memory limit. For the objects list, **Path** gives the memory the read needs and the limit, such as "Linked objects: the exe, the MAP, the objects, their index and the results need 447 MiB; the limit is 384 MiB". On the Linked exe page the read of the exe, map and objects list may use up to 1 GiB, and a comparison on the page may use up to 2 GiB. |
| **blocked** | Objects list | An objects list was given, and it was not read because the map is missing or was refused. |
| **not selected** | Linker map, objects list, resources list | No path was given. |

| Problem | Effect |
|---|---|
| The linked exe is not a valid PE image | Nothing is compared. |
| The map is invalid | The objects list is blocked. |
| The objects list, an object or a unit binding is bad | The file and header results are still available. The object and symbol results that depend on it are turned off. |
| An optional input is refused | Shown apart from the raw results. |

A hash shown for the objects list does not mean its objects passed their checks.

## When the page reads its inputs

| Event | What happens |
|---|---|
| **Refresh** (F5) | Reads the build outputs again and compares every mapped symbol. What an earlier run read from the original for each symbol is used again while the mapping is the same revision. When nothing read differs from the last comparison, it shows that comparison again; see [Nothing changed](#nothing-changed). |
| **Full comparison** (Shift+F5) | Reads the build outputs again, compares every mapped symbol and reads the original again for each one. |
| A build approved in diffzilla starts | Background reads and comparisons stop. |
| A build approved in diffzilla finishes | The outputs must be read again. The status reads "Build finished; refresh pending." |
| diffzilla regains focus | Checks the inputs and reads them again only if they changed. |
| Another application has focus | A comparison that has started finishes. Nothing new starts until you return. |
| Mapping edits, applied or saved source changes, view choices | Reuse the executable, map and object bytes already read, including any refusal. |
| **Compare against** changes | Reuses the bytes already read. |
| Closing the comparison workspace | Cancels the page's work and waits for it to end. |

Out-of-date results are marked. They cannot navigate or save defaults. Results arrive in stages: the file results first, then a provisional result for each object, then the final mapped result. Later results do not change the selected rows. The symbol list and **Manual symbol selection** are available as soon as the inputs are read.

### What a refresh reads again

For each mapped symbol, the comparison reads the original side (its bytes, fields, extent, and any function storage or data view that owns it) and the linked side, then compares them. The original side depends only on the mapping and the original executable, so the page stores it for the next run:

| Changed since the last run | Original side | Linked side and scores |
|---|---|---|
| Nothing, or only build outputs | Used again | Read and compared again |
| The mapping (any edit, a different revision under **Compare against**, an applied or saved source change) | Read again | Read and compared again |
| **Full comparison** | Read again | Read and compared again |

A symbol whose original side could not be read is read again on every run. The scores after a refresh equal those of a full comparison; the tests check every reused symbol against a new read. The status line gives the count of symbols whose original side was used again, and the time of the last full comparison. `diffzilla diff --mode linked` stores nothing between runs and always reads both sides.

### Nothing changed

A refresh reads the build outputs, then compares nothing when all of these are the same as for the results on screen:

- the paths of the exe, MAP, objects list and resources list, and their size and write time;
- the SHA-256 of the original, the linked exe, the MAP, the objects list and each resource file, and how each read ended;
- for each object in the list: its ID, MAP origin and lines, unit, path, archive member, SHA-256, and the size and write time of its file;
- each unit's type PDB and its SHA-256, or why it was not read;
- the mapping revision (the same one, not only equal text), the settings, **Compare against**, the criteria, the mask rules and **Ignore masks**.

The results on screen must also be complete and have no problem. The page then shows them again, and the status line ends "Nothing changed since the last comparison at 14:32." with the time they were computed. They are the results a comparison would give; the tests check them against a full comparison. A new write time with the same bytes still compares again. **Full comparison** always compares.

## Results

The page header gives one verdict line with the to-do count and headline scores, and chips for anything unfinished or unavailable. **Raw ranges** on the **Whole image** tab, and **View > Details**, list all four results.

| **Result** | `--require` value | Compares | Does not claim |
|---|---|---|---|
| **Raw file** | `raw-file` | All file bytes by file offset, including headers, debug information and overlays. | Only this result says whether the file is byte-identical (`byte-identical`). Masks do not change it. |
| **Raw same-RVA image** | `raw-image` | The PE reader's file-backed RVA view, and reserved geometry. On the To do tab it is **Same-address**. | Equivalence of the loaded image at run time. A size change moves the bytes after it, which lowers the percentage until the sizes match. |
| **Masked file** | `masked-file` | The raw file, leaving out the enabled, valid masks and PE rules. A mask that covers an offset on either side leaves that offset out of both files. | That the files are identical. Excluding every byte gives no result and cannot pass a gate. |
| **Symbolic mapped definitions** | none | The mapped definitions that can be examined, against their bytes in the linked exe, through the mapped object report. | Unmapped and unresolved original bytes earn no exact credit. A 100% score says nothing about the file. |

The four results are separate. The **Objects** tab shows coverage and why an analysis is incomplete. Range lists are cut for display; their totals cover all the inputs.

### Capability

| `capability` | When |
|---|---|
| **raw-only** | No map was given. |
| **incomplete** | A map was given, with or without an objects list or a selected symbol score. |

Whole-image symbolic matching is not available. The comparison does not resolve every linker selection or thunk in the image.

## To do report

The **To do** tab and `--format todo` list what to fix and account for every other differing byte. Each differing byte of the raw file falls in one class, and the report prints how many it classified out of the raw difference.

| Byte class | Meaning |
|---|---|
| **shifted** | Equal once realigned. An earlier cause moved it. |
| **moved address** | A relocated field that points to the paired symbol. |
| **fill** | Padding between pieces. |
| **follows layout** | Header, directory or table contents that follow from the layout. |
| **masked** | A rule or mask you turned on hides it. |
| **cause** | A listed item accounts for it. |
| **not proved** | Nothing here can say whether the address is right. |
| **unexplained** | No rule claimed it. These bytes are listed by address. |

| Group | Contains |
|---|---|
| **Moves things, in address order** | A size change, extra or unmapped code, code out of order, a changed gap, something missing, and section layout changes. Fix the first ones first: they move what is after them. |
| **Code differs, same size** | Functions that differ at the same size. |
| **Data differs** | Data that differs, data in the wrong section, resources, the relocation table and the overlay. |
| **Imports** | Import table differences, including bound imports. |
| **Link settings** | Header fields that follow from link options, resource settings, and the entry point. |
| **Unconfirmed** | Fields that are not proved. Counted in fields. They are not things to fix. |

- **Size changes.** A size change is one item. What it pushes along is not listed again.
- **Runtime and library.** Inside each group, a row is listed under **Runtime and library** when its symbol does not come from one of your own objects: its object has no input in the objects list, the input is a library member, or the object is a library module. Without an objects list, every symbol row is listed there.
- **Without a map or objects list,** the report classifies what it can and leaves the rest unexplained.
- **Pairing.** A symbol pairs by name, except numbered names such as `$T1`, whose numbers mean nothing across builds.
- **Import thunks.** A code row whose code starts with `FF 25` on both sides is an import thunk, `jmp` through an IAT slot, normal or delay. Its slot address is a moved address when both slots import the same DLL and name or ordinal, wherever each IAT put them, also when a function is imported through two slots. A slot of another import is a cause, and the detail gives both, such as "original jumps through KERNEL32.dll!GetStdHandle, rebuilt through KERNEL32.dll!ExitProcess". A delay import is marked "(delay-loaded)". This rule comes before relocation tables and content, and needs no relocation table, so it also works for relocation-stripped files. An object relocation that expects another target than the linked exe uses stays a cause. A slot whose import can't be identified, such as a bound IAT with no lookup table, is read as any other address. Outside thunks, a delay slot's address is read as any other address.
- **Imports.** **missing imports** lists the imports only the original has, and **extra imports** the ones only the rebuilt file has, as `DLL!name` or `DLL!#ordinal`, with the first eight given and a count of the rest. DLL names compare without case. Delay imports are listed as **missing delay imports** and **extra delay imports**. When the sets differ, the order items, **descriptor order**, **import order**, **hints** and **IAT order**, compare only the imports both files have, and their detail ends with "among the imports both files have".
- **Realignment.** Between symbols, code with no mapping realigns by content: matching stretches of at least 16 bytes place it. A moved address counts as right if both ends have the same or mostly the same content. These two rules read the bytes themselves, so they are not proof.
- **Row columns.** **Cause**, **Where** (the object, or the section), **Change**, **Detail**, and **Address** from the header menu.
- **Footer.** **Accounted for** sums the classes (the tooltip gives each class and the classified count), **Unexplained bytes** with **Open in Whole image**, and **Final check** with **Raw file**, **Same-address** and **Masked** percentages.
- **Empty list.** "Byte-identical: nothing left to do" when the raw file matches, otherwise "Nothing listed".

## Whole image tab

- **Parts.** The list chooses the PE headers, each section, **Section padding** (raw bytes past each section's size), the overlay, or **Raw ranges**. The tab opens on the first part that has a cause.
- **Comparison.** Headers and section padding are compared by position. A section whose parts nothing realigns is compared by position. The overlay is compared from where each side's overlay starts.
- **Show accounted-for differences.** Off: moved addresses, fill and what follows from the layout read as equal. On: they read as differences, and next difference stops at them.
- **Unexplained only.** Next difference stops only at bytes no rule could classify.
- **Show in mapper** needs a current row with an address in the original. Headers and the overlay have none.
- **Raw ranges** lists the four results (**Result**, **Verdict**, **Equal / total bytes**, **Percent / scope**), then the differing ranges (**Domain**, **Offset**, **Size**, **Difference**). Activating a file range opens it in the part that contains it.

## Headers tab

- **Fields.** **Header or record field**, **Original**, **Linked exe** and **Original / linked file offset**. Header fields such as the timestamp and the stack reserve have names.
- **Records.** Rich header entries, DOS stub chunks, debug directory and CodeView fields (including the PDB identity), base relocation blocks by page, and the overlay offset and size. A relink that differs only in its PDB age reads `Debug[0].CodeView.Age: 0x00000001 vs 0x00000002`. Other content is covered by raw byte ranges.
- **absent** marks a field that one file lacks.
- **Follows layout.** Fields that only follow from the layout are in a collapsed group under the ones that need fixing.
- **Masks.** A header field is still listed when its bytes are excluded from the masked result.
- **Rule findings.** **Rule / mask**, **Side**, **State**, **Detected / applied bytes** and **Details**. See [PE rule masks](#pe-rule-masks).

## Sections tab

| **Column** | Meaning |
|---|---|
| **Section** | Sections pair by name, in file order. A non-ASCII name byte or a backslash is escaped, so names that cannot be decoded can still be inspected. |
| **Shift** | How far the section starts from where it starts in the original, with a bar against the largest move. |
| **Same address** | Equal initialized bytes and geometry at the same address over this section's span. Two figures when each side's own span gives a different one. |
| **First difference** | The first difference at the same address. |
| **Note** | A section one file lacks, or **geometry differs**. |
| **Reserved bytes**, **File bytes past memory size**, **Equal / total bytes** | Hidden until chosen from the header menu. |

- **Values.** A cell where the files differ shows both values, original first: `0x1800 → 0x1a00`.
- **Moved sections** are compared at their new address, even when the name is unchanged. A changed file offset can still have matching bytes at the same address.
- **Spans.** A shorter section's geometry can agree within its span while the longer one shows an extra tail. **Note** then reads **geometry differs**. The two sides' spans overlap, so do not add their totals.
- **Reserved-only sections** show an unavailable byte percentage and a separate geometry result.
- **File bytes past memory size** is a size difference, not proof of padding.
- **Masks** do not change these raw figures.
- **Limits.** Up to 128 sections per side; the tab says when any are left out. Row limits can also leave a span's figures out. Other rows and the whole-image totals give their own coverage.
- **Refresh.** Mapping edits reuse the bytes read, and the selected section is still selected when the image hashes agree. Later object results do not reset it. Out-of-date reads are marked.
- **Ctrl+C** copies the selected row in the column order shown. Columns can be resized and moved.

## Comparison options

The **Linked exe options** window (**Options…**, Ctrl+,) has the criteria, padding, PE rule masks, **Ignore masks** and **Include related output files**.

| **Label** | Saved key | Rule |
|---|---|---|
| **Relocation target name** | `name` | Two relocations match when both use the same raw linkage name. |
| **Mapped address** | `mapped_address` | Two relocations match when both resolve to the same mapped original address or absolute value. COFF offsets are not image addresses. |
| **Data value** | `data_value` | Two relocations match when both targets have the same value. A missing value leaves the comparison unfinished. |
| **Addend** | `addend` | Both relocations must use the same addend, and the same value when both are absolute. |
| **Section** | `storage` | Both targets must have the same kind of storage, such as data or BSS. |
| **Relocation type** | `type` | Both relocations must use the same COFF relocation type. |
| **Relax externals** | `relax_externals` | Skips the storage check when one side has only an undefined reference and the other defines the target. |

Each criterion is a separate choice; [criteria](comparison-scores.md) gives the full rules. Input that a criterion cannot use leaves the comparison incomplete. **Padding** offers **Ignore**, **Report layout findings** and **Include padding**; see [padding](comparison-scores.md).

## PE rule masks

Each PE rule leaves out one kind of metadata from the **Masked file** result. All rules are off by default.

| **Label** | Rule name | Leaves out |
|---|---|---|
| **COFF timestamp** | `coff_timestamp` | The build time in the COFF header. |
| **Checksum** | `checksum` | The checksum in the optional header. |
| **Resource timestamps** | `resource_timestamps` | The time stamps in the resource directories. |
| **Debug timestamps** | `debug_timestamps` | The time stamps in the debug directory. |
| **Debug data** | `debug_data` | The data the debug directory points to. Does not select `debug_timestamps`. |
| **COFF symbols** | `coff_symbols` | The COFF symbol and string tables. |
| **Rich header** | `rich_header` | The linker's Rich header. |
| **Header slack** | `header_slack` | The bytes between the headers and the first section's raw data. |
| **Section padding** | `section_padding` | Raw section bytes past each section's virtual size. |
| **Overlay** | `overlay` | File bytes past the mapped end of the image. |
| **Certificates** | `certificates` | The certificate table. |

- **Own locations.** Each file uses its own metadata locations. They are not offsets copied from the other image.
- **Scope.** Rules change the whole-file masked result only: not symbol scores, source boundaries, mapping records, mapping proofs or exported objects. Raw results and header differences are still shown.
- **Findings.** The report and the **Headers** tab list each rule's state, detected and applied byte counts, and ranges for each side, including malformed, conflicting or unavailable ranges. Invalid or conflicting metadata leaves that rule unapplied on that side. Another valid rule or listed mask can still cover overlapping bytes. Check these findings before you read a masked match.
- **Counts.** Category counts can overlap. The physical union is counted once.
- **Large rules.** A rule that leaves out more than `masks.confirmation_bytes` is reported as `confirmation-required` with its proposed spans, and applies only after confirmation. On the page, **Confirm displayed large-rule proposals…** on the **Headers** tab confirms; changing a rule clears its confirmation. On the command line, `--confirm-large-rules NAME,...` confirms named enabled rules for that run. Saved confirmations are `confirmed_large` in `[masks.rules]`.
- **No proof.** Broad overlay and section-tail exclusions are reporting choices. They do not prove that the bytes are unused. Reproducible-build stamps can be hashes instead of times. No rule is turned on automatically.
- **Display limit.** The **Headers** table lists at most 256 findings per side. The totals cover all findings.

The saved format is [`[masks.rules]`](diff-settings.md#pe-rules) in `diff.toml`.

## Listed masks

- **Source.** The saved project masks, or a CSV file in the native mask columns given with `--mask-file`. The file replaces the project masks for that run and is not imported or saved. See [masks](comparison-workspace.md#masks) for the columns.
- **Binding.** A mask must give the original image hash, its coordinate and its side.
- **Coordinates.** File masks use executable offsets. RVA masks translate through each side's file backing.
- **Unresolved masks.** Object masks for one comparison object, symbol anchors and post-link patch masks apply only when the inputs show where they are. Their status is still listed. On the **Headers** tab, each listed mask shows how it resolved on each side; a mask on a linked symbol is unresolved while its placement is unavailable.
- **Symbol masks.** With a project and objects that were read, a symbol mask can refer to neighbouring symbols, data views, folded members or emitted occurrences. Each side resolves its own address. Use a member, unit or emission ID when a folded body has several linked placements. A saved project resolves original locations without a map. Linked locations need inputs bound to objects. The whole-file result needs one unambiguous location on each side. It uses the current row's base choice and reports missing or ambiguous anchors.
- **What a mask cannot do.** Confirm an ambiguous pairing, a missing placement or unavailable backing. Unsized anchors do not confirm object extents. BSS masks cannot exclude invented byte contents. Masks never hide failed object checks.
- **Applied only.** Only applied ranges change the masked result.

**Ignore masks** on the page, and `--masks off` on the command line, turn off both listed masks and PE rules for one comparison without changing the saved choices.

## Project defaults

**Compare > Set as project default** saves:

| Setting | Saved to |
|---|---|
| Comparison criteria and PE rules | Shared project settings |
| The four input paths (linked exe, map, objects list and resources list), made relative | This machine's settings: the `[linked]` table of `.local/diff.toml` |

- **History.** The change goes through the shared project history. **Undo** and **Redo** include it. **File > Save** writes it to disk.
- **Source.** Defaults cannot be saved while **Compare against** reads **Saved mapping**.
- **Not saved.** **Ignore masks** is a local override.
- **Identity.** Saving defaults does not change the mapping digest or the export identity.
- **Paths** on another drive may need a setting on this machine when they cannot be written relative to the objects folder. Saved paths do not approve a build.

## Gates and exit status

| Situation | Exit status |
|---|---|
| A finished comparison, without `--require`, even when the files differ | 0 |
| An input or output failure | 1 |
| A scope of a mapped object collection marked exact failed the exact check; the report is still written ([scopes that fail the exact check](diff-reports.md#scopes-that-fail-the-exact-check)) | 1 |
| An argument error | 2 |
| The `--require` result failed or is unavailable | 3 |
| A missed `--fail-under` threshold, or an incomplete or unconfirmed symbol result | 3 |

- **Combined gates.** A threshold together with `--require` needs both to pass.
- **Thresholds** and symbol score options need a selected mapped symbol or a mapped object collection.
- **Missing facts** in the map or objects list do not change the three raw results or the `--require` gates.

## Command-line options

The synopsis is in the [CLI reference](cli.md). Linked mode is `diffzilla diff PROJECT|- --mode linked`. This table is the home of every linked-mode option; the [diff command reference](diff-command.md) has the options of the other modes and the shared [exit codes](diff-command.md#thresholds-and-exit-codes).

| Option | Meaning |
|---|---|
| `-` | Compare without a project. No mapping is needed. |
| `PROJECT` | Check that the original matches the project's image, and use its saved masks. Mapping edits that are not saved are not included. |
| `--image ORIGINAL` | The original executable. |
| `--rebuilt-exe EXE` | The linked executable. |
| `--map MAP` | The linker map. See [linker map](linked-inputs.md#linker-map). |
| `--variant-exe EXE` | The executable of a variant link whose map is given. See [variant links](linked-inputs.md#variant-links). |
| `--link-inputs JSON` | The objects list. See [objects list](linked-inputs.md#objects-list). |
| `--resource-inputs JSON` | The resources list. See [resources list](linked-imports-resources.md#resources-list). |
| `--mask-file CSV` | Listed masks for this run, in place of the project's. |
| `--masks on\|off` | `off` turns off listed masks and PE rules without changing saved choices. |
| `--mask-rules NAME,...\|none` | The PE rules for this run. Replaces the saved selection and clears saved confirmations. `none` clears the list. |
| `--confirm-large-rules NAME,...\|none` | Confirms the named enabled large rules for this run. `none` clears the list. |
| `--require raw-file\|raw-image\|masked-file` | Fail with exit status 3 unless that result matches. |
| `--format text\|json\|todo` | The report format. `todo` prints the [To do report](#to-do-report) for the whole image, so omit `--symbol`. |
| `--row-limit 0..8192` | Limits the listed differences and each side's import and resource records. The report still counts every difference. |
| `--report NEW_FILE` | Also writes the output to a new file. Refuses an existing file. |
| `--all`, `--unit OBJECT_ID` | Compare every mapped object, or one. See [mapped objects](linked-inputs.md#mapped-objects). |
| `--symbol SYMBOL --link-input ID` | Compare one mapped symbol. See [one mapped symbol](linked-inputs.md#one-mapped-symbol). |
| `--base-symbol LINKAGE` | The rebuilt linkage name for `--symbol`. |
| `--score strict\|code-only` | The score `--fail-under` uses. |
| `--fail-under 0..100` | The score threshold. |
| `--padding ignore\|report\|objdiff`, `--show-padding` | Padding policy and display for the selected comparison. |
| `--type-pdb-map CSV` | Type PDBs per object for collections. |

No option changes mapping, executable or mask files.

## Limits

| Limit | Value |
|---|---|
| Native report text in the symbol list | 32 MiB |
| Records in the symbol list | 100,000 |
| Sections per side on the **Sections** tab | 128 |
| Rule and mask findings listed per side on the **Headers** tab | 256 |
| Command-line `--row-limit` | 0 to 8,192 |

- **Display refusals.** A display-limit refusal leaves the summary and **Manual symbol selection** available.
- **What the page does not do.** It shows observed placement, order and byte differences. It cannot rebuild the complete linker layout or resolve the final weak and archive selection. To check a map from a separate link, use a [variant link](linked-inputs.md#variant-links) on the command line.

[Comparing linked executables](../manual/linked-compare.md) · [Linked inputs reference](linked-inputs.md) · [Documentation index](../index.md)
