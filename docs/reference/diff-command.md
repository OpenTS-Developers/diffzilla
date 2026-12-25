# Diff command reference

This page lists the modes and options of `diffzilla diff`, and the `diff-deltas` command. Linked mode is the exception: its options, gates and limits are in the [linked comparison reference](linked-comparison.md#command-line-options), and this page gives only the [entry](#linked-mode). Type PDBs, type objects and `type-build` are in the [diff type inputs reference](diff-types.md). `diff` runs the same comparison engine as the comparison workspace; for the desktop app, see [Comparing objects and symbols](../manual/compare-objects.md). Report fields are in the [diff report reference](diff-reports.md), and the comparison rules (pairing, criteria, padding, masks) in the [comparison workspace reference](comparison-workspace.md).

Comparisons change no mapping data, and `diff` never builds. Review a suggested change and make it with an [edit request](edit-requests.md).

## Modes

| Mode | Form | Compares |
|---|---|---|
| [One symbol](#compare-one-symbol) | `diff PROJECT --image EXE --symbol ID` | One mapped symbol with its rebuilt COFF definition. |
| [Two original definitions](#compare-two-original-definitions) | `diff PROJECT --image EXE --symbol ID --against-symbol ID` | Two parts of the original with each other. |
| [Saved units](#compare-all-saved-units) | `diff PROJECT --image EXE --all` or `--unit ID` | Every unit, or one, with its rebuilt object: an aggregate report. |
| [Image mode](#image-mode) | `diff PROJECT --image EXE --mode image` | Every rebuilt definition in a folder, or one object or library, with the whole mapping. |
| [Package symbol](#compare-one-package-symbol) | `diff - --target package:DIR --unit ID --symbol ID` | One symbol of an export package with a rebuilt object. |
| [Package report](#report-a-saved-package) | `diff - --target package:DIR --all` or `--unit ID` | An export package's units with rebuilt objects. |
| [Linked mode](#linked-mode) | `diff PROJECT\|- --mode linked` | The original with a linked executable. |

`--target saved` selects the saved-project modes, which are the default.

## Options

The modes column uses: **S** one symbol, **O** two original definitions, **A** saved units, **I** image mode, **PS** package symbol, **PA** package report, **L** linked mode. An option given in a mode not listed is an argument error (status 2).

| Option | Modes | Meaning | Default |
|---|---|---|---|
| `PROJECT` or `-` | All | The saved project, or `-` for a package or a linked comparison without a project. | |
| `--image EXE` | All; optional for PS and PA | The original executable. For packages it verifies the original image identity and the initialized bytes used. In a package of a Watcom project, constants without a name match by their contents only with it; without it they differ, and a note says so. A package has only the mapping's relocations, so a constant that has none differs too. | |
| `--target saved\|package:DIR` | S, A, PS, PA | `package:DIR` reads an export package instead of a project. | `saved` |
| `--symbol ID_OR_LINKAGE` | S, O, PS, L | A stable symbol ID or a raw linkage name that only one symbol has. In packages, a package symbol or emission ID. | |
| `--module NAME_OR_ID` | S, O | Narrows a linkage-name lookup. Without it, `--rebuilt-object` decides between modules that have a symbol of the same name, by the module's object path. With a folder for the objects (`rebuilt_root`) or a path for the object in `diff.toml`, that has to be the same file. Otherwise the end of the path is enough, and the result says which module was chosen. Packages refuse it. | |
| `--unit NAME_OR_ID` | S, A, PS, PA, L | The comparison unit, by ID or unique name. In A, PA and L, compares one unit instead of `--all`. | |
| `--all` | A, PA, L | Every unit. | |
| `--rebuilt-object OBJ_OR_LIB` | S, A with `--unit`, I, PS, PA with `--unit` | One rebuilt object or library. Overrides the unit's configured object path. | The configured path |
| `--rebuilt-root DIR` | A, I, PA | The root under which unit object paths are resolved. In I, the folder whose objects are read. Not with `--rebuilt-object`. | The configured root |
| `--library-root DIR` | A | Where library module archives are found. Can repeat: the first root is searched first, and each further root for an archive the earlier ones lack. | |
| `--base-symbol LINKAGE` | S, PS, L | The rebuilt definition to compare with. Overrides a saved manual pair or selects a differently named definition. | |
| `--archive-member NAME\|name:NAME\|id:IDENTITY` | S, PS, I with `--rebuilt-object` | One member of a library given in `--rebuilt-object` ([archive members](#archive-members)). Without it, a single-symbol comparison chooses the member that defines the symbol. | |
| `--against-symbol ID_OR_LINKAGE`, `--against-range RVA+SIZE` | O | The second original definition. | |
| `--range RVA+SIZE` | O | An address range in place of `--symbol`. | |
| `--mode image\|linked` | I, L | Selects image or linked mode. | |
| `--format text\|json` | All | The output format. | `text` |
| `--format unified` | S, O | The rows as a unified diff after one score line and any notes about rows, ready to paste into an issue. | |
| `--format todo` | L | The [To do report](linked-comparison.md#to-do-report). | |
| `--row-limit N` | S, O, A, PA: 0 to 100,000; L: 0 to 8,192 | How many display rows to include. Zero omits rows without omitting analysis. | S, O: 8,192. A, PA: no rows |
| `--report NEW_FILE` | A, I, PA, L | Also writes the complete output to a new file ([report files](#report-files)). | |
| `--fail-under 0..100` | S, O, A, PS, PA, L | Returns 3 when the score is below the threshold or the result cannot pass ([thresholds](#thresholds-and-exit-codes)). | No threshold |
| `--score strict\|code-only` | S, O, A, PS, PA, L | The score that `--fail-under` uses. | `strict` |
| `--cache DIR` | A, I | Reuses earlier results ([report cache](#report-cache)). | No cache |
| `--masks on\|off` | S, A, I, PA with `--mask-file`, L | Overrides the saved mask policy for this run without saving. | The saved policy |
| `--mask-file MASKS_CSV` | PA, L | Listed masks from a file ([package reports](#mask-files)). | |
| `--own-file OWN_CSV` | PA | Rows marked not in the original, in the [diff/own.csv columns](diff-settings.md#not-in-the-original), for this run ([mask files](#mask-files)). | |
| `--padding ignore\|report\|objdiff` | S, O, A, I, PS, PA, L | The padding policy ([padding and data scope](#padding-and-data-scope)). | The saved policy, or the default for packages |
| `--show-padding` | S, O, A, I, PS, PA, L | Shows padding rows. Changes the output rows only. | |
| `--data-scope auto\|record\|allocation` | S, PS | Which data bytes are scored ([padding and data scope](#padding-and-data-scope)). | `auto` |
| `--type-pdb PDB` | S, PS | The type-server PDB for the rebuilt object ([PDBs and types](diff-types.md#pdbs-and-types)). | The unit's configured PDB |
| `--type-pdb-map CSV` | A, PA, I with `--rebuilt-root` or `--input-unit`, L with `--all` or `--unit` | PDBs per unit. | Saved unit PDBs |
| `--discover-type-pdb` | A, I | Finds each object's PDB from its `/Zi` record. | |
| `--type-object OBJ` | S | A type object from [`type-build`](diff-types.md#type-builds), used as a type hint. | |
| `--input-unit ID` | I with `--rebuilt-object` | The unit that one rebuilt input belongs to ([PDBs in image mode](diff-types.md#pdbs-in-image-mode)). | |
| `--locate` | I | Searches for unpaired rebuilt functions ([Locate](#locate)). | |
| `--name-proposals NEW_FILE` | I | Writes the names, data sizes and second names that your objects confirm as a names list with a `ticked` column, for [`names-list`](cli-mapping.md#names-list) ([Names from your objects](#names-from-your-objects)). With `--locate`, also the functions found by their code. Names left alone are listed on stderr with the reason. | |
| `--rebuilt-exe`, `--map`, `--variant-exe`, `--link-inputs`, `--link-input`, `--resource-inputs`, `--require`, `--mask-rules`, `--confirm-large-rules` | L | See [linked mode](#linked-mode). | |

## Thresholds and exit codes

| Status | When |
|---|---|
| `0` | The comparison finished, with no threshold or the threshold met. Differences alone return 0. |
| `1` | Malformed input, an image that does not match, a refused range, a report file that already exists, or reports that `diff-deltas` refuses. In image mode, an input that cannot be read. In a unit, package or linked report, an object that cannot be read or a scope marked exact that failed the exact check. The report is still written ([scopes that fail the exact check](diff-reports.md#scopes-that-fail-the-exact-check)). |
| `2` | An argument error, including an option in a mode that does not take it. |
| `3` | `--fail-under` missed the score, or the result is incomplete, has an unconfirmed extent, differs in placement, or has missing definitions or pairing coverage. A selected library member that is an import record, which is not compared. In image mode, any finding. A failed linked `--require` gate. A regression with `--fail-on-regression`. |

- **Scores.** `--fail-under` uses the strict-family score that `--score` selects: `strict` or `code-only`. With masks, the threshold uses the effective score when the masks resolve ([masks](#masks)).
- **Row limits** do not fail a threshold, and they do not excuse missing input, unconfirmed extents or placement differences.
- **A fully excluded denominator** has no percentage and fails a threshold, even at zero.

## Compare one symbol

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --rebuilt-object "REBUILT_OBJ" --symbol "SYMBOL_ID" --format json
```

Compares one saved mapped symbol with a rebuilt ordinary i386 COFF definition. It never builds or changes either input.

- **Pairing.** A saved manual pair applies; `--base-symbol` overrides it.
- **Criteria.** The saved criteria apply, the same as in the desktop app.
- **Unit.** `--unit` is required for a physical symbol when its module has several translation units. The selected unit must own the physical layout. A unit that does not own it needs an emitted occurrence instead, and an emission must agree with the selected unit. The rules are in [comparison unit](comparison-workspace.md#comparison-unit).
- **Line numbers.** Text adds `; line N` after a side whose object has COFF line records.
- **Rows.** The text and JSON contain both scores and the incomplete, extent and placement state. The report fields are in [single-symbol reports](diff-reports.md#single-symbol-reports).

## Compare two original definitions

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --symbol FIRST_ID --against-symbol SECOND_ID --format unified
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --range 0x1000+0x40 --against-symbol SECOND_ID
```

Compares two parts of the original image with each other, through the saved mapping, for example to check whether two functions are the same code.

- **Sides.** Give `--symbol` or `--range`, and `--against-symbol` or `--against-range`. Both sides are read from the original, so their references compare by the names the mapping gives them.
- **Not used:** rebuilt objects, units, masks, pairs, modes, caches, report files and library roots.
- **Used:** the saved criteria and padding.
- **Range.** `RVA+SIZE` in hexadecimal, with a size that is not zero. A range must lie inside one contribution, whose recorded references then apply, or wholly outside every contribution, where its bytes are compared without references. A malformed range, or one across a contribution boundary, returns 1. A range compares the bytes it covers, and is called `range_VA_SIZE` in the output, such as `range_401000_40`.
- **Threshold.** `--fail-under 100` returns 0 only when the two definitions match.
- **JSON.** The source is `original-pair`, with both addresses.
- The desktop equivalent is in [Compare two original definitions](../manual/compare-other-inputs.md#compare-two-original-definitions).

## Compare all saved units

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --all --rebuilt-root "OBJECT_DIRECTORY" --format json
```

Without `--symbol`, `--all` or `--unit ID` writes an aggregate report for the saved project.

- **Objects.** Configured unit paths are used; `--rebuilt-root` replaces the root they are under. One selected unit can use `--rebuilt-object` instead.
- **Output.** Text gives the project summary. JSON (schema `diffzilla.diff-report`) gives unit and symbol IDs, input and build hashes, effective criteria and settings, findings and physical byte coverage ([aggregate reports](diff-reports.md#aggregate-reports)).
- **Coverage.** Folded copies and overlapping views do not increase matched byte totals. Missing objects and definitions are still listed.
- **Rows.** None by default; `--row-limit` adds a prefix.
- **Limits.** Batch and single-symbol reads support up to 64 MiB of initialized original data and 100,000 reference fields per symbol. A refusal leaves the known original bytes in incomplete coverage, and does not turn a known counterpart into an unrelated extra symbol.
- **Thresholds** use the selected score, and need valid input, extent, placement and pairing coverage. Ignored, optional and view-only scopes are counted separately.

### Library modules

A unit whose module has a [library record](mapping-records.md#library-modules) compares with that archive member.

- **Archive.** Read from `--library-root`, then the unit's configured path, then the rebuilt root.
- **Member.** The recorded one, or the module's object file name.
- **Totals.** Rows include `library`. The report adds `decompilation` totals (project units only) and `library` totals beside the overall summary; library scores are left out of `decompilation`.
- The desktop equivalent is in [Check runtime-library code in the original](../manual/compare-other-inputs.md#check-runtime-library-code-in-the-original).

### Library aliases

A [library alias](mapping-records.md#library-aliases), such as `_open -> __open` from VC6 `OLDNAMES.LIB`, is resolved the way the link resolves it. A rebuilt reference to the plain undefined external `_open` compares as a reference to `__open` when all of these are true:

- the mapping records `_open` as a library alias;
- no mapping symbol named `_open` has an address or a fixed value (observed aliases in `aliases/` do not count);
- no verified fold member is named `_open`;
- in image mode, no rebuilt object defines `_open` as an external, unless it has the default at the same place.

The reference then gets the alias's default as its target, so name and mapped-address criteria both match. The row's operand reads `_open {alias of __open}`, and the result has an informational note on the rebuilt side: "_open is a weak alias of __open in this project (oldnames/open); the link resolves it there". Name proposals never propose renaming `__open` to `_open` through an alias, and `__open` counts as a protected name.

When a relocation [records its alias](mapping-records.md#library-aliases), the original side reads `_open {alias of __open}` too. This is for display: pairing, names and scores use the relocation's target, so a recorded alias never changes a score, also when your object uses the target's own name.

A project without library aliases compares as before. Reports give `link_alias_rules` with `version = 1`. Package comparisons (`--target package:DIR`) do not apply this rule yet: an exported package has no alias records.

### Report files

`--report NEW_FILE` writes the same complete text or JSON output that is printed.

- The file is published atomically. Its parent folder must exist, and an existing file is refused.
- A failed score gate still writes its report.
- Single-symbol comparisons do not take `--report`.
- For packages, the report file must be outside the input package. A destination inside it is refused with status 1.

### Report cache

`--cache DIR` saves results between runs and reuses them when nothing they depend on changed. The directory is created when needed and never cleaned; delete it to drop old entries. `PROJECT/.local/diffzilla/diff/cache` is a good choice, because the desktop app uses the same unit folder ([saved reports and caches](comparison-workspace.md#saved-reports-and-caches)).

| What | Where | Reused when |
|---|---|---|
| Whole aggregate report | `DIR/KEY.json`, one file per input set | Unchanged: the project files, the original image, every report option, the bytes of each unit's resolved object, archive and PDB (including which are missing), and the `diffzilla` executable. |
| One unit's comparison | `DIR/units` | Unchanged: the same image, options and executable, the unit's own object, archive and PDB bytes, and the project rows that the unit reads (below). |
| Image mode results | `.local/diffzilla/diff/cache/image`, found from `DIR` (below) | Unchanged: the mapping, the image, the criteria and mask settings, the executable, the input set, and each input's size and write time. |

- **Whole report hit.** The output is byte for byte what a new comparison prints, and stderr says `Native report reused from the cache.` Output format, `--fail-under`, `--score` and `--report` apply after the cache and are not part of its key.
- **Unit key.** Instead of the whole project, a unit's key includes the project files other than contributions, symbols and references, and the saved rows of those that the unit reads: its module's contributions and any contribution overlapping them, their symbols, the references that touch them, and the targets of those references. The names that the unit's objects use are looked up again on replay, so a unit also misses when one of its names now resolves to a different mapped symbol.
- **Whole-project unit keys.** A project that uses folded contributions, or a project feature other than absolute references, generated-symbol roles, library modules and toolchains, keys every unit by the whole project.
- **Partial reuse.** When the whole report misses, a run compares again only the units whose inputs or rows changed, and stderr says `Unchanged units taken from the unit cache: N`. The result is the same report that a full comparison prints.
- **Limits.** A unit that reaches a report-wide limit (aggregate counts, retained memory or a capture budget) is never saved. If a replayed report reaches one, the report is computed again without the unit cache.
- **Not cached:** reports with `--type-pdb-map` or `--discover-type-pdb`. Inputs that cannot be keyed are compared without the cache, with a note on stderr.
- **Damaged entries** count as a miss and are replaced.
- **Image mode folder.** When `DIR` is `.../.local/diffzilla/diff/cache/image` it is used as it is; when `DIR` is a `.local` folder, the cache is `DIR/diffzilla/diff/cache/image`; otherwise it is `DIR/.local/diffzilla/diff/cache/image`. `--cache PROJECT` therefore uses the project's folder.
- **Image mode hit.** stderr says `Image results reused from the cache.` A miss says `Image results cache missed; comparing objects.` The cache checks file sizes and write times, including the libraries found in `library_paths`. With `--discover-type-pdb`, a new PDB at a candidate path or a change to a discovered PDB also causes a miss. A candidate PDB that the object refused for its signature or age is checked the same way: a changed or removed one causes a miss, an unchanged one does not. Delete the cache to force a new comparison of the bytes. `--name-proposals` bypasses the image results cache.

## Numbered names in reports

`diff --unit` and `diff --all` pair compiler-numbered names by what refers to them ([numbered names](comparison-scores.md#numbered-names)). `diff --symbol` compares one symbol and does not follow references, so it pairs a number by the number and says so in its annotations. To compare a numbered symbol on its own, take `base_name` from a unit report's row and pass it with `--base-symbol`. The report fields are in [numbered names fields](diff-reports.md#numbered-names-fields).

## Image mode

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --mode image --rebuilt-root "OBJECT_DIRECTORY"
```

Unit comparisons ask whether one module matches its object. Image mode asks the reverse for a whole build: where each compiled symbol is in the original, whether it matches there, and whether the mapping puts it in the right module.

```text
Image mode: 1 inputs (0 unreadable), 1 rebuilt definitions
1 paired (0 matched, 0 differing, 0 incomplete, 1 extent-unconfirmed, 0 placement-only), 0 unpaired, 0 ambiguous, 0 numbered compiler names
0 ownership disagreements, 0 defined elsewhere, 0 mapped symbols no object defines
```

- **Inputs.** Every `*.obj` and `*.lib` below `--rebuilt-root`, or one object or archive given with `--rebuilt-object`. Give one of the two. Inputs that cannot be read are listed, never treated as empty.
- **Library folders.** The libraries in the folders of `library_paths` are read too. A file found in such a folder that cannot be read, such as a damaged library, is skipped: the text report says `Skipped library file`, the JSON lists it in `skipped_library_files`, and it does not count as unreadable. If only some modules of an OMF library in such a folder cannot be read, the others are compared, and one line, `Partly read library file`, gives their number and the first reason. A module that a library record selects is still an unreadable input. A library listed by its own path in `library_paths` that cannot be read is an unreadable input and a settings problem.
- **Not taken:** `--symbol`, `--all`, `--unit`, `--module`, `--base-symbol`, `--mask-file`, `--data-scope`, `--fail-under` and package targets.
- **Pairing.** Each rebuilt definition pairs with a mapped symbol anywhere in the project: by a reviewed unit-scoped manual pair (`diff/pairs.csv`) first, then by the linkage name, then by the anonymous-namespace key (`?A0x########` hashes differ per build). The rules are in [pairing rules](comparison-workspace.md#pairing-rules).
- **Module inputs.** An object whose path below the root matches a module's configured object path is compared as that module, and so is an archive member that a library module record gives. Statics pair only inside that module. A single `--rebuilt-object` without a known input unit has no module ownership.
- **Scores.** Each paired definition is scored against its mapped extent.
- **Exit status.** 1 when an input cannot be read, 3 when there are findings, otherwise 0. A skipped library file does not change it. Each member of a library below `--rebuilt-root` is an input, so one that cannot be read gives 1, although the others are compared. For a library that isn't yours, such as the compiler's, use `library_paths`.
- The command never builds, and it changes nothing.

### Findings

| Finding | Meaning |
|---|---|
| **Ownership disagreement** | A module's object defines a non-COMDAT external that the mapping places in another module. The report gives the module to move it to. |
| **Defined elsewhere** | A COMDAT copy (an inline function, a pooled string) compiled into several objects. Never counted as a disagreement. |
| **Not built** | A mapped function or data symbol of a supplied module that no input defines. Labels and tables inside code, and numbered compiler names (`$T12`, `$L34`, `_$E1`, `$S<n>` static locals), are not counted, because every build renumbers them. |
| **Unpaired** | A rebuilt definition with no mapped symbol of that name. Numbered compiler names are counted separately. |
| **Incomplete** | A definition whose function-storage proof reached its proof limit, with that diagnostic. The image report's own input, row and mask limits still end the report. |

### Image mode results

- **Inferred extents.** A mapped function with only a name and an address has an extent inferred to the next symbol, and its [trailing padding](comparison-scores.md#padding-after-a-symbol) is left out; such rows say `provisional`. This does not prove a function boundary. Zero selectors at the end of a switch's byte table are not padding when the original's bounds check proves the table's length; the row notes the proved end. Rebuilt data's padding past a mapped size is left out too.
- **Observed references.** When the original and rebuilt bytes have the same size and agree outside every relocated field, each rebuilt DIR32 or REL32 field that the mapping has no reference for is decoded from the original. A branch that lands on a mapped symbol start, or an absolute operand inside a mapped symbol of known size, becomes an observed provisional reference. Observed references never compare equal. The row counts them in `observed_references` and lists the first 32 under `observed`, with the mapped symbol each one points at. Text output marks such a target with ` (from bytes)`, and the Symbol page draws it in amber with a dotted underline. To add the ones whose bytes point exactly where your relocation points, use **Mapping > Add the missing references…** on the Symbol page, or [`diffzilla missing-references`](cli-mapping.md#missing-references).
- **Data.** Paired data uses separate logical and allocation scopes where supported. A row can select a logical object from a rebuilt CodeView declaration read on its own, or from an original fixed-record profile. Data never takes an original extent from the rebuilt size, and no trailing bytes become padding because a type is smaller. The overview still includes extra original bytes, and the allocation measures still include extra rebuilt bytes.
- **States.** A 100% score with uncertain bounds is `extent-unconfirmed`. Equal confirmed content with a different storage or placement is `placement-only`. The summary counts these separately from `matched`, and neither gets fully matched overview coverage.
- **Overview.** The report ends with an overview of the whole image: how many bytes matched, differ, are mapped but not compared, and are not mapped. The text prints those totals; the JSON `overview` lists them as address ranges, ready to draw as a strip.
- **JSON.** Every row with its pairing, score and findings; the fields are in [image reports](diff-reports.md#image-reports).

### Locate

`--locate` adds up to three candidates to each unpaired rebuilt function.

```text
locate _demo_helper: _old_helper at rva 0x1040, 100.0% similar
locate _demo_switch: unmapped code at rva 0x1100, 100.0% similar
```

- **Candidates:** mapped functions that no input paired, compared over their mapped extents, and code in executable storage that no contribution owns (each gap start, and each address after a return and fill). Locate searches functions only.
- **Ranking.** By instruction-shape similarity: mnemonics, operand kinds and registers. Immediates, displacements and relocated values are ignored. Near-equal shapes are ordered by the strict score, which also compares reference targets by name.
- **Cut-off.** Candidates below 50% similarity are dropped.
- **Meaning.** The percentage ranks candidates; it is not a match score. A mapped candidate under another name usually needs a rename. Unmapped code needs [function discovery](../manual/map-editor.md) and a module. An unmapped candidate's size covers the instructions compared, not a discovered extent.
- **Ties.** Identical candidates (for example generated duplicates) are marked `tied`. Locate never chooses between them.

### Names from your objects

`--name-proposals NEW_FILE` writes a row for each name that the objects show for an address in the original. `ticked` is 1 for a proven row. Every other row has its reason in `reason`, and `selectable` is 0 when it cannot be accepted at all. Edit `ticked` to accept a row or leave one out.

| Row | Where it comes from | Ticked when |
|---|---|---|
| Name of a destination | A relocated field in a paired function or variable | The instruction around the field is the same, and all fields that use the name agree. The name of a string or a numeric constant also needs the same contents. A variable needs a field that leads to its start, a symbol of the mapping there, or the same contents: at least 16 bytes, 4 of them not zero. In a project with a Watcom compiler, a stored relocation to a symbol and a distance that leads to the end of that symbol or further counts as an address without a name, unless your object uses the same symbol and distance. |
| Name of a function, with `--locate` | The code of a function with no pair | See below. |
| Size of a variable | The definition in the object | The mapping has the variable without a size, the object states where it ends, and the contents agree. |
| Second name | Another external name at the same place in the object | At least 4 equal bytes that no relocation covers, not all zero. |

A function found by its code is ticked when all of these are true:

- All its bytes are the same as in the original, apart from relocated fields, and no other place in the original has them. With base relocations in the original, they are at the same fields.
- At least 16 bytes have no relocation. The usual entry and exit of a function take up to 12, so fewer could belong to any small function.
- Nothing speaks against what its fields refer to. The mapping has no other name there and does not have the name at another address, calls lead to code, and strings, constants and tables such as vtables have the same contents.
- Something confirms the place, as in the next table.
- No other function of your objects with the same code fits there, and all functions found agree about every address. If two of them do not, neither is ticked.
- A function starts there: something calls the address or points to it, or it follows a return or fill and nothing jumps to it.
- No other name was found for the place, no symbol of the mapping covers it, and the name is not used elsewhere.

| What confirms it | Condition |
|---|---|
| A neighbour | The function next to it in the object has a name in the mapping, and is next to it in the original too. |
| Everything it refers to | Each destination has the same name in the mapping, the same contents, or the same code, or was found in this run. The function and the found functions next to it have at least 64 equal bytes that no relocation covers. |
| The amount of code | The function and the found functions next to it have at least 128 such bytes. |
| The order in the object | The nearest functions of the mapping before and after the place are both in the object, with this function between them, and the function has at least one relocated field. |

A field that leads to different code than in your objects confirms nothing. Only the order in the object can then confirm the function, until the mapping has that name. An instance of a template, or a destructor that also deletes, needs a neighbour or the order too, because such functions often have the same code for other types. The helpers that the compiler adds to every object, such as `??_G` or the array helpers of Microsoft's compiler, do not count as neighbours or as code.

`reason` says what is missing, and which functions of the same object are nearest to the place. Of a ticked row it says what confirmed it. A later round can tick more rows, when the mapping has more names.

For a function that is not found this way, up to three places with the same code are listed, or the most similar place from [Locate](#locate). None of them is ticked. `address` is where the function starts, after a jump table in front of it.

- **Static names.** `binding` is `local` for a static. A static that several objects define, or a name that is static in one object and external in another, is not ticked. Nor is a static that relocations of two modules lead to, or of a module that is not its object's, because `names-list` skips it.
- **One name at two addresses** is not ticked. If several objects have a function with the same name and code, they share one row.
- **Mapped symbols.** A row that would rename a symbol is not ticked, because `names-list` skips it. To apply it, set `ticked` to 1 and use `names-list` with `--rename-ticked`. The binding of a mapped symbol is not proposed.
- **Changed inputs.** `names-list` refuses rows whose object or mapping changed after the file was written.
- **Objects of another version.** The code of a function that has not changed is the same, so the names of a related program can be used. A function that has another name or other parameters in that version is proposed with the name of your object.
- **Older builds** refuse a file that has rows with `proposal_record` `name-2`, which are the statics and second names.

### Masks in image mode

`--masks on|off` applies or ignores the saved project's listed masks for this run, and is recorded in the JSON settings. Without it, the project's mask policy applies. `--padding` also overrides the saved image comparison policy. Neither option changes project files.

- **Units.** Unit-bound decisions need the actual supplied input unit. An unknown or ambiguous input cannot borrow the target owner's unit.
- **Anchors.** Rebuilt symbol anchors use the same accepted pairings as the rows.
- **File masks** use object or archive-container offsets. COFF offsets never become RVAs.
- **Not supported:** PE headers, overlays and rule masks. `--mask-file` is refused.
- The fields are in [image report masks](diff-reports.md#image-report-masks).

## Packages

### Report a saved package

```bash
diffzilla diff - --target "package:EXPORT_DIRECTORY" --all --rebuilt-root "REBUILT_ROOT" --format json --report "NEW_REPORT.json"
```

- **No project.** The rebuilt root contains the paths that the package records, with their `objects/` prefix. For one unit, use `--unit UNIT_ID --rebuilt-object UNIT_OBJ`.
- **Settings.** Default criteria and padding apply, because a package has no project settings and inherits none from its source project.
- **Coverage.** Declared views and optional copies are counted apart from required progress. Folded copies share physical coverage. Missing required inputs and blocked units are still listed.
- **Image.** `--image ORIGINAL_EXE` also checks image identity, initialized bytes and BSS geometry. Without it, file offsets and image verification are unavailable.
- **Digests.** Reports give the mapping digest and set `project_digest` to null.
- **Masks** come only from `--mask-file` ([mask files](#mask-files)).

### Compare one package symbol

```bash
diffzilla diff - --target "package:EXPORT_DIRECTORY" --unit "UNIT_ID" --symbol "SYMBOL_OR_EMISSION_ID" --rebuilt-object "REBUILT_OBJ" --format json
```

- **No project.** Give `-` in the project position. The command opens no project, so it works without an attached image, and uses default criteria, no manual pairs and the rebuilt object you give. `--base-symbol` can select a differently named definition.
- **Package revision.** The package must be an [export package with revision 2](export-package.md). Export older packages again with the current version. Revision 2 reports use the package's mapping identity.
- **Declarations.** Storage-envelope and data-view declarations are reused only for the object whose hash the package recorded. Another rebuilt object needs its own extent and range records. Unknown view extents are still unconfirmed. A view that contains only part of a relocation word includes the original bytes but is incomplete for symbolic comparison.
- **Image check.** An optional `--image ORIGINAL_EXE` checks the package's image identity. For raw-byte packages it also checks the initialized bytes used against that image. A compiler-preimage package reports `target_bytes_verified = false`, because the raw PE alone does not verify restored bytes; use the export verifier with the saved mapping and the original PE. Without `--image`, original reference words are rebuilt from checked package metadata.
- **Thresholds.** Matching bytes with inferred extents still fail `--fail-under`.
- **Desktop.** The Symbol page opens a package read-only with **Open export package…**.
- The JSON fields are in [package reports](diff-reports.md#package-reports).

## Archive members

Single-symbol comparisons, saved or from a package, accept a library in `--rebuilt-object`, with or without `--archive-member`. Image mode accepts it with one rebuilt input and `--archive-member` ([PDBs in image mode](diff-types.md#pdbs-in-image-mode)).

- **No selector.** A single-symbol comparison given a library and no `--archive-member` chooses the member by the symbol to compare: `--base-symbol` if given, otherwise the original symbol's linkage name, also when `--symbol` is a stable ID. The input is a library when its file starts with `!<arch>` or is an [OMF library](#omf-libraries), whatever its extension. The archive's first linker member (`/` or `/SYM64/`) must list the symbol for exactly one member:
  - one object: it is compared, and `base_archive` in the JSON output gives the member, as with `--archive-member`;
  - one import record: the symbol is not compared (see **Import records** below), for example `binkw32.lib` with `--symbol _BinkClose@4`, or `KERNEL32.LIB` with `--symbol __imp__GetTickCount@0`;
  - no member, or several: the command fails. The error gives the library and tells you to pass `--archive-member`; for several members it lists up to 10 with their stored names and `id:` selectors, and how many more there are.

  These also fail with the same advice: a library with no linker member; a linker member that is malformed or has an entry for the symbol that starts no member; and an entry that gives an import record that does not import the symbol. The file is read once, and its bytes decide whether it is a library or an object. An object file is compared as before.

- **Selector.** `id:ARCHIVE_SHA256:HEADER_OFFSET` is exact and tells duplicate names apart. `NAME` or `name:NAME` uses the first of these rules that matches any member:
  1. the name exactly as the archive stores it, such as `objects\vqalib\config.obj`;
  2. the same name with `/` and `\` alike and ASCII case ignored, such as `objects/VQALib/config.obj`;
  3. only for a name without a directory: the file name alone, compared the same way, such as `config.obj`.

  A name with a directory that matches no member fails, also when a member has the same file name in another directory: `audio\config.obj` does not find `video\config.obj`. The error lists the members with that file name and their `id:` selectors. A [library record's](mapping-records.md#library-modules) member and an objects list member use the same rules, in every comparison and in image mode.
- **Several matches.** When several members match, the symbol to compare chooses between them: `--base-symbol` if given, otherwise the original symbol's linkage name, also when `--symbol` is a stable ID. An import record matches its own symbol, the same symbol with `__imp_` before it, or the name it imports by. An object matches when the archive's first linker member (`/` or `/SYM64/`) lists the symbol for it. If an entry for the symbol points to no member, the linker member is not used for that symbol. If no single member is left, the name fails as ambiguous and the error lists up to 10 candidates with their stored names and `id:` selectors, and how many more there are.
- **Import records.** A member of an import library, such as `binkw32.dll` in `binkw32.lib`, is a short import record. LINK makes the thunk and IAT slot from it, so there is no object to compare. The comparison reports the symbol as `not compared`, reason `supplied by the linker`, and exits 3 ([import records](diff-reports.md#import-records)). Compare the import with `--mode linked`, under **Imports**. Image mode refuses an import record with the same explanation.
- **Saved comparisons** can also use the unit's configured library path with a member selector.
- **Safety.** Member paths are not used as paths; nothing is extracted or run.
- **Masks.** Rebuilt file masks address the container file, including the member payload offset. Symbol-relative masks use their symbol offsets. COFF section offsets are never RVAs, and BSS gets no made-up file bytes.
- **Scope.** This compares one member. To search definitions across a library, use [image mode](#image-mode).

### OMF libraries

Libraries in the OMF format, such as Watcom's `clib3r.lib`, are accepted wherever a `.lib` file is: here, in objects lists, library records, `library_paths`, `import-names` and `link-aliases`. They differ in these ways:

- **Member names.** An OMF library stores no file names. A member has the name in its module header, which is often a bare name such as `sprintf`, or the source file that was compiled, such as `C:\SRC\SOSTMR.C`. A module path such as `clib3r/sprintf.obj` doesn't find it, so a library record needs the member's name. The mapper and `link-aliases` record only the file name, `SOSTMR.C`, when no other member has it.
- **Choosing by symbol.** diffzilla looks for the symbol in the modules themselves: public names, COMDATs, communal data and aliases. The library's dictionary isn't used, because it leaves out names that several modules define. If no readable module defines the symbol, the error also lists the modules that could not be read.
- **Members that can't be compared.** One library can have 16-bit or other [unsupported modules](../development/omf-objects.md#not-supported-yet). Only a comparison of such a member fails, and the error starts with `module NAME:`.
- **Import definitions** are import records. They have no hint and no type, so `hint` and `type` are null in the [JSON output](diff-reports.md#import-records).

## Masks

### One saved symbol

A single-symbol saved-project comparison applies the enabled masks from `diff/masks.csv` ([listed masks](diff-settings.md#listed-masks)). `--masks off` compares without them; `--masks on` applies them although the saved policy disables them. Neither changes the project.

- **Binding.** Every mask binds to the original image hash, and optionally to a comparison unit.
- **Coordinates.** Target file offsets and RVAs use the supplied original image. Rebuilt file offsets use the actual COFF section. COFF section offsets are never treated as RVAs.
- **Anchors.** Symbol-relative rebuilt anchors use the selected definition, a saved pair, or a raw name that only one definition has.
- **Unusable decisions.** Wrong-image, missing or ambiguous-anchor, out-of-bounds and unavailable-coordinate decisions are still listed and exclude no bytes. Post-link masks exclude no bytes until mask binding can verify their patch records against the source image.
- **Limits.** Masks cannot confirm an extent, repair missing input or excuse placement differences. If every compared byte is excluded, the effective percentages are null and a threshold fails.
- **Output.** Text shows raw scores, effective scores, applied notes and row markers. The JSON fields are in [mask fields](diff-reports.md#mask-fields).

### Saved-project aggregate reports

`--masks on|off` also applies to unit and all-unit reports.

- **Thresholds** use effective scores when the included masks resolve. Raw analysis, extent, placement and pairing requirements still apply.
- **States.** Logical states and fully matched symbol counts are raw; a masked 100% is not a new exact match.
- **Folded copies.** Masking one folded occurrence leaves other required copies active.
- **Missing sides.** Missing objects and definitions include the known target coverage and findings for the side that is missing. Extra rebuilt definitions can resolve their file coordinates, but masks never create a missing pair. BSS has no initialized bytes to exclude. Function-owned data and padding use each side's own child offset.
- **Rows.** Display row limits do not affect measurements or usefulness.

### Mask files

Package reports take no project settings. For a package report, `--mask-file MASKS.csv` supplies a reviewed native masks CSV for this run, and `--masks on|off` is then available. Linked mode also takes `--mask-file`; there it uses executable file and RVA coordinates, and its raw identity results are separate ([listed masks](linked-comparison.md#listed-masks)). Single-symbol, saved-project and image-mode comparisons refuse it. In the same way, `--own-file OWN.csv` supplies diff/own.csv marks for a package report, keyed by the object path that the package gives each unit; a project report reads its own diff/own.csv and refuses the option.

- **File.** Read-only, native mask columns, LF or CRLF, up to 512 KiB and 4,096 decisions.
- **Digest.** The canonical mask digest covers the contents with LF line ends, separately from the project settings, which a package does not have.
- **Coordinates.** Target file ranges need `--image`. Rebuilt file ranges use COFF file coordinates.
- **Anchors.** Symbol-relative masks use the selected mapping symbol, member or emission ID read from the package. Raw names and unrelated IDs are not anchors.
- **Results.** Raw coverage and exact-match counters are raw. Effective summaries can decide the threshold, while the original completeness, extent, placement and pairing gates still apply. Masks do not repair missing pairs, extents or placement.

## Padding and data scope

`--padding ignore|report|objdiff` and `--show-padding` work in single-symbol, aggregate, image and linked comparisons. The policies are described in [padding policy](comparison-scores.md#padding-policy).

- **Defaults.** Saved-project comparisons use the saved policy from `diff.toml`. Package comparisons use the option or the default.
- **Separate measures.** Probable padding is a separate observation. It cannot create an ownership conflict or hide a mask exclusion. Masks combine with the policy without subtracting omitted padding twice. Aggregate coverage leaves out omitted content once.
- **Gates.** Unconfirmed extents still fail threshold gates even at a 100% content match. The original extent, placement, completeness and pairing gates still apply.
- The fields are in [padding fields](diff-reports.md#padding-fields).

`--data-scope auto|record|allocation` chooses which data bytes a single-symbol comparison scores. Aggregate reports choose scopes per definition and refuse it.

| Scope | Scores |
|---|---|
| `auto` | The logical record when both sides have confirmed record bounds; otherwise the full allocation. For supported VC5/VC6 RTTI names, the confirmed original record against rebuilt bounds read on their own. |
| `record` | The logical record view. Required. |
| `allocation` | Every data byte read, including zero tails. Masks still apply. |

The threshold applies to the selected scope. JSON and text also list the complete allocation measures and the unclassified trailing byte counts. See [RTTI record and allocation scopes](comparison-evidence.md#rtti-record-and-allocation-scopes).

## Linked mode

`diff PROJECT|- --mode linked --image ORIGINAL --rebuilt-exe EXE` compares the original with a linked executable. Its options, gates and limits are in the [linked comparison reference](linked-comparison.md#command-line-options): `--rebuilt-exe`, `--map`, `--variant-exe`, `--link-inputs`, `--link-input`, `--resource-inputs`, `--require`, `--mask-rules`, `--confirm-large-rules`, the `todo` format and the 8,192-row limit.

- **Without `--map`,** the comparison reports file results only.
- **`--format todo`** prints a text report that groups likely causes and accounts for differing file bytes. It reports raw byte identity and uses MAP and object records when supplied. It covers the whole image, so omit `--symbol`. `--report NEW_FILE` also saves it.
- **Collections and one symbol.** `--all`, `--unit` and `--symbol --link-input` are described in [mapped objects](linked-inputs.md#mapped-objects) and [one mapped symbol](linked-inputs.md#one-mapped-symbol).
- **Imports.** Linked reports include the import records ([supported PE imports](supported-formats.md#pe-imports)).

## diff-deltas

```text
diffzilla diff-deltas PREVIOUS_REPORT CURRENT_REPORT [--format text|json] [--row-limit 0..100000] [--fail-on-regression]
```

Compares two saved-project JSON reports (`diff PROJECT ... --format json --report NEW_FILE`) of the same project, mode and original image, usually written before and after a build.

```bash
diffzilla diff PROJECT --image ORIGINAL.exe --all --rebuilt-root build --format json --report before.json
# rebuild
diffzilla diff PROJECT --image ORIGINAL.exe --all --rebuilt-root build --format json --report after.json
diffzilla diff-deltas before.json after.json
```

- **Pairing.** Symbols pair by unit and report entry ID. Entries for rebuilt definitions with no mapped counterpart pair by rebuilt name instead, because their entry IDs are rebuilt symbol indexes that move whenever the object changes.
- **Changes.** Each changed symbol is `newly-exact`, `lost-exact`, `improved`, `regressed`, `added` or `removed`; unchanged symbols are counted. Strict scores decide improved or regressed, with the code-only score breaking a tie. A symbol that gains a score counts as improved.
- **Rows.** Ordered by change, then entry ID. `--row-limit` (default 8,192) limits them without changing the counts.
- **Context changes.** Changed mapping, criteria, scope or toolchain between the reports is listed under `context_changes`, because the deltas then reflect more than the build.
- **Text** shows scores truncated to two decimals, never rounded up. **JSON** uses schema `diffzilla.diff-score-deltas` version 1.
- **`--fail-on-regression`** returns 3 when any symbol regressed or lost its exact match.
- **Refused** with status 1: reports of other projects, modes or images. Nothing is written.
- **History.** `diff-deltas` compares two reports only. For long-term per-symbol history, use Progress-Report.

[Comparing objects and symbols](../manual/compare-objects.md) · [Diff report reference](diff-reports.md) · [CLI reference](cli.md) · [Documentation index](../index.md)
