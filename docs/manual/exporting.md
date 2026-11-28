# Exporting objects

Export turns saved contribution ownership and accepted reference bindings into i386 COFF objects, with records linking each object back to the mapping. These `.obj` files are comparison inputs, not runnable programs or recovered source code. Export never runs the original executable.

## Export one module

Select the module in the editor and attach its verified original PE32/x86 image. Choose **File > Export module**.

Supply a **new output directory**, including its final name. An existing directory, even an empty one, is refused. Optionally choose a rebuilt `.obj` if you want the package to include a comparison counterpart. That path is a local input, not a saved project setting.

If the draft is dirty, the editor offers **Save and export** or Cancel. Export uses the saved snapshot and records its mapping digest. Unapplied inspector values are not included. Use [Check and Save](saving.md) first when you want to inspect diagnostics separately.

A selected-module export checks its dependency closure, including allocations owning referenced anchors in other modules. An unrelated module's errors do not block it. Missing backing, invalid bindings, overlap and unresolved candidates within its gate can prevent output. Rejected references remain metadata but are not emitted. Inspect the reported error, repair the mapping, save and export to another new directory.

Command-line equivalent, with paths and module name or stable ID supplied by you:

```bash
diffzilla export "PROJECT" --module "MODULE" --image "ORIGINAL_EXE" --out "NEW_OUTPUT"
```

The examples assume `diffzilla` is on PATH and use one command per block; the same syntax works in Git Bash or PowerShell. See [CLI reference](../reference/cli.md) for optional arguments and exit statuses.

## Export every module

Choose **File > Export project**. No selected module is required. The optional rebuilt input is a directory of objects rather than one file: modules are matched using their own relative `object_path` values.

The package records each module separately:

| Result | What it means |
|---|---|
| Exported | The module passed its gate and has an object |
| Blocked | Its gate failed; diagnostics are present, but no object is emitted for it |
| Empty | It owns no allocation and has no object to emit |

One blocked module does not end the whole-project run. A completed package may contain blocked and empty units alongside exported units. Inspect the **Export** dock for results, object paths, error counts and first errors. Double-click a row to select that module for repair. Operations reports the export ID, directory and per-module counts. Do not treat package publication as proof that every module exported.

```bash
diffzilla export "PROJECT" --all --image "ORIGINAL_EXE" --out "NEW_OUTPUT"
```

This command returns 3 if any module is blocked, while still publishing the result package; otherwise it returns 0. A named-module gate failure refuses that module export. I/O or publication failure is different from a recorded blocked unit.

## Understand the object and package

Each contribution becomes one COFF section. Code and initialized data copy their original source spans and emit accepted relocations under the saved binding rules. BSS preserves the allocation size with no raw-data payload, even if its original PE range has physical bytes. External references stay external; a known original RVA does not invent an object definition. Unknown alignment remains recorded as unknown, with alignment 1 used by the comparison export profile.

The package contains:

- `export.toml`, identifying the saved mapping, image, writer and export scope.
- `objects/`, holding generated objects at their module paths.
- Bounded CSV tables for units, contributions, symbols, exact object-symbol joins and validation diagnostics.
- Optional copied rebuilt objects under `rebuilt/`.

Tables name their unit so you can join module outcomes without reopening the project. Exact symbol joins use the object's SHA-256 and raw COFF symbol-table index, including auxiliary slots; that index is not an objdiff symbol-array index.

The export ID covers all package files, including diagnostics and joins. The mapping digest identifies the saved input mapping; neither is a comparison score. The manifest records the checks the exporter actually performed and does not claim independent inspection or object equality. See [Export-package reference](../reference/export-package.md) for field definitions and identity calculation.

Generation stages a private sibling directory and publishes a complete package without replacing existing output. A failed publication does not publish a completed destination. Repeated exports with the same mapping snapshot, image, writer version and optional rebuilt input have identical package bytes. Changing any of those inputs can change artifact identity.

## Relink with rebuilt objects

A common matching workflow links exported objects for the modules you have not
rebuilt yet with real compiler objects for the ones you have. Some definitions
can then appear twice. Out-of-line inline functions and pooled string literals
(`??_C@...`) are emitted by the compiler into every object that uses them, as
COMDAT copies the linker may merge. The original executable kept one copy, so the
mapping places it in one module, but a rebuilt module still brings its own copy.

```text
exported a.obj   ?helper@@YAHH@Z   plain section    \
rebuilt  b.obj   ?helper@@YAHH@Z   COMDAT (ANY)     /  LINK: error LNK2005, already defined
```

VC5 and VC6 `LINK` refuse an ordinary definition next to any COMDAT copy, in
either order. To let the copies merge, mark the shared contribution **COMDAT** on
the Allocation tab (or set `comdat = true` with an [edit request](../reference/edit-requests.md)),
save and export again. The exported section is then a COMDAT with selection ANY:

```text
exported a.obj   ?helper@@YAHH@Z   COMDAT (ANY)     \
rebuilt  b.obj   ?helper@@YAHH@Z   COMDAT (ANY)     /  LINK keeps the first copy in link order
```

LINK selects whichever copy comes first on its command line and discards the
other, whatever their sizes. List the object whose copy you want to keep first.

A COMDAT contribution must hold exactly one external symbol, at its start, which
is the name the copies are merged by. Any other symbol in it must be local and
referenced only from inside it, because the whole section is dropped when the
other copy wins. **Check** reports a contribution that breaks these rules, and
export refuses it. COMDAT BSS is not supported.

Mark only definitions the compiler really emits as mergeable copies. An
ordinary `/Gy` function is a `NODUPLICATES` COMDAT: a second definition of it is
a real conflict, and marking the exported copy COMDAT does not change that.

For string literals and other compiler-generated symbols with a recorded
[generated role](../reference/project-format.md#generated-symbol-roles),
`diffzilla generated-roles PROJECT --export-naming --preview` proposes these
changes for you. Copies only merge under one name, so a literal mapped as
`data_4000` but paired with the rebuilt `??_C@_03ABC@x?$AA@` is renamed to the
compiler's spelling, and its allocation is marked COMDAT when the literal starts
it and is its only external symbol. Otherwise the preview says to split the
allocation first. Numbered names such as `$SG77` are local to each object, so
the preview makes them local too, unless another module references one. Apply
the proposals you reviewed with `--symbol ID[,ID...]`:

```text
proposed text data_4000 string-literal rename ??_C@_03ABC@x?$AA@ comdat c
proposed sg $SG77 string-literal binding local
refused sg2 $SG78 string-literal: a local $SG78 cannot be referenced from module m2
```

## Include rebuilt objects

Add an explicit rebuilt object to a selected-module export:

```bash
diffzilla export "PROJECT" --module "MODULE" --image "ORIGINAL_EXE" --out "NEW_OUTPUT" --rebuilt-object "REBUILT_OBJ"
```

Or supply the rebuilt object root for a whole-project export:

```bash
diffzilla export "PROJECT" --all --image "ORIGINAL_EXE" --out "NEW_OUTPUT" --rebuilt-root "REBUILT_DIRECTORY"
```

Export copies supplied objects into the package under `rebuilt/`, at the same relative path as the generated object. Missing objects in a rebuilt root leave those units without a counterpart.

Package generation does not run a builder, establish a score threshold or prove behavioral equivalence.

Put generated packages in ignored output directories. They are portable artifacts of a saved mapping, not canonical knowledge to edit. Continue with [Automation](automation.md) for saved-snapshot export jobs, or return to [Mapping code and data](mapping.md) and the [documentation index](../index.md).


## Reviewed folds and comparison units

Choose **Edit > Reviewed folded functions…** to inspect physical groups, logical
declarations, comparison units/TUs, emissions and contextual reference choices.
Search and the group, unit and reference filters narrow the catalog. Each page
contains at most 128 rows. Selecting a record exposes its linkage, declaration
certainty, spelling evidence and dependencies. Add, Edit and Remove use the
native atomic editor; dependent records must be repaired or removed before
their parent. Undo/Redo applies to the entire edit.

A logical declaration requires its own reviewed correspondence evidence and
positive extent. Documented or inferred spelling does not establish a
declaration. **Preview…** checks original image bytes, control flow,
reference arithmetic and dependency coverage without editing. **Save review**
adopts the displayed digest only if those dependencies still match.
Changing a relevant record clears its proof. Save remains separate.

The export dialogs default to the **Compare before folding** mode. Enabled emissions are
generated in their configured comparison objects, including foreign-module
copies and repeated TU instances. Physical ownership is recorded once. The
**Physical allocation** mode exports the original layout. Optional comma-separated
object IDs (**Objects**) and emission IDs (**Compiler copies**) narrow selection; each list is bounded at 256.

Contextual choices distinguish the canonical source field, a logical caller
member, and one emitted caller instance. An emission choice overrides a
member-wide choice. A canonical choice never routes copied callers implicitly.
The reference inspector exposes these choices through the same fold dialog.
Unsupported bodies, missing choices, provisional declarations and stale proofs
block affected unfolded units with diagnostics. Physical export remains available.
