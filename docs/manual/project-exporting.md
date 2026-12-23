# Exporting objects

Export turns the saved allocations and accepted reference bindings into i386 COFF objects, with records that link each object back to the mapping. The `.obj` files are inputs for comparing and relinking, not runnable programs or recovered source code. Export never runs the original executable.

![Export reads the saved mapping, the verified original executable and, optionally, your rebuilt objects, and writes a new package folder with export.toml, generated objects, CSV tables and copies of your objects.](../images/project-exporting-package.svg)

## Export one module

1. In the mapper, select the module and make sure its verified original PE32/x86 executable is attached.
2. Choose **File > Export module…**.
3. In **Output folder**, enter a new folder, including its final name. A folder that already exists is refused, even an empty one. **Choose…** picks a parent folder and fills in `<module>-export` inside it.
4. Optionally, in **Your object**, choose a rebuilt `.obj` to include in the package as the object to compare with. This path is used for this export only and isn't saved in the project.
5. Leave **Mode** at **Compare before folding** unless you need the original layout; see [Choose how folded functions are exported](#choose-how-folded-functions-are-exported).
6. Press **Export**.

If the project has unsaved changes, diffzilla offers **Save and export** or **Cancel**. Export reads the saved project and records its mapping digest, so values you haven't applied in the Inspector aren't included. To look at the diagnostics first, [check and save](project-saving.md) before you export.

A module export checks the module and everything its references need, including the allocations that own referenced anchors in other modules. Errors in an unrelated module don't block it. Missing file bytes, invalid bindings, overlaps, relocations without a target and undecided relocations from an older project within that scope can stop the export. Struck out references are still saved in the mapping but aren't emitted. If the export fails, read the error, repair the mapping, save, and export to another new folder.

## Export every module

1. Choose **File > Export project…**. No module needs to be selected.
2. Enter a new **Output folder**.
3. Optionally, set **Objects folder** to a folder of rebuilt objects. Each module is matched with the object at its own relative object path. A module with no object there gets no counterpart in the package. COFF objects are accepted, and OMF objects such as those of Watcom and Turbo Assembler.
4. Press **Export**.

The package records each module separately:

| Result | Meaning |
|---|---|
| **exported** | The module passed its checks and has an object. |
| **blocked** | Its checks failed. The diagnostics are in the package, but it has no object. |
| **empty** | It owns no allocation, so there is no object to write. |

One blocked module doesn't stop the run, so a finished package can contain blocked and empty modules next to exported ones. The **Export** panel lists each module's result, object path, error count and first error. Double-click a row to select that module for repair. **Operations** reports the export ID, the folder, and how many modules had each result. A published package doesn't mean every module exported: check the results.

## Read what the package contains

Each allocation becomes one COFF section:

- **Code and initialized data** copy their bytes from the original and emit the accepted relocations, following the saved bindings.
- **BSS** has the allocation's size with no raw bytes, even if its range in the original has bytes in the file.
- **External references** are still external. A known address in the original doesn't create a definition in the object.
- **Unknown alignment** is recorded as unknown, and the comparison export uses an alignment of 1.

The package contains:

- `export.toml`, which identifies the saved mapping, the image, the writer and what was exported.
- `objects/`, with the generated objects at their module paths.
- CSV tables, up to a size limit, for units, allocations, symbols, object-symbol joins and validation diagnostics.
- `rebuilt/`, with copies of the rebuilt objects you supplied, at the same relative path as each generated object.

Every table row gives its unit, so you can match module results without opening the project. A symbol join uses the object's SHA-256 and its raw COFF symbol-table index, counting auxiliary slots. That index isn't objdiff's symbol-array index.

The export ID covers every package file, diagnostics and joins included. The mapping digest identifies the saved mapping that was read. Neither is a comparison score. The manifest records the checks the exporter ran, and doesn't claim that anyone else inspected the objects or that they equal anything. The fields and how the identity is calculated are in the [export package reference](../reference/export-package.md).

Export writes the package in a private folder beside the destination and publishes it complete, without replacing existing output. If publishing fails, no finished destination appears. Exporting the same saved mapping, image, writer version and rebuilt input again gives identical package bytes; changing any of them can change the package's identity.

Creating a package doesn't run a build or a comparison, set a score threshold, or prove the program behaves the same. Put packages in output folders that version control ignores: they are copies made from a saved mapping, not project data to edit.

## Relink with rebuilt objects

A common way to match a program is to link exported objects for the modules you haven't rebuilt yet with real compiler objects for the ones you have. Some definitions can then appear twice. The compiler emits out-of-line inline functions and pooled string literals (`??_C@...`) into every object that uses them, as COMDAT copies the linker may merge. The original executable has one copy, so the mapping puts it in one module, but a rebuilt module still brings its own copy.

```text
exported a.obj   ?helper@@YAHH@Z   plain section    \
rebuilt  b.obj   ?helper@@YAHH@Z   COMDAT (ANY)     /  LINK: error LNK2005, already defined
```

VC5 and VC6 `LINK` refuse an ordinary definition next to any COMDAT copy, in either order. To let the copies merge:

1. Select the shared allocation and open **Edit allocation** on the **Allocation** tab.
2. Turn on **COMDAT** and apply.
3. Save and export again.

An [edit request](../reference/edit-requests.md) can set `comdat = true` instead.

The exported section is then a COMDAT with selection ANY:

```text
exported a.obj   ?helper@@YAHH@Z   COMDAT (ANY)     \
rebuilt  b.obj   ?helper@@YAHH@Z   COMDAT (ANY)     /  LINK keeps the first copy in link order
```

LINK uses whichever copy comes first on its command line and discards the other, whatever their sizes. List the object whose copy you want first.

A COMDAT allocation must contain one external symbol, at its start: the name the copies are merged by. Any other symbol in it must be local and referenced only from inside it, because the whole section is dropped when the other copy wins. **Check mapping** reports an allocation that breaks these rules, and export refuses it. COMDAT BSS isn't supported. Uninitialized C globals can be [COMMON](#export-common-symbols) instead.

Mark only definitions the compiler really emits as mergeable copies. An ordinary `/Gy` function is a `NODUPLICATES` COMDAT: a second definition of it is a real conflict, and marking the exported copy COMDAT doesn't change that.

Copies merge only under one name. For string literals and other compiler-generated symbols with a recorded [generated role](../reference/mapping-records.md#generated-symbol-roles), the command line can propose these changes for you:

- **A rename to the compiler's spelling:** a literal mapped as `data_4000` but paired with the rebuilt `??_C@_03ABC@x?$AA@` gets the rebuilt name.
- **COMDAT:** the literal's allocation is marked COMDAT when the literal starts it and is its only external symbol. Otherwise the proposal says to split the allocation first.
- **Local binding:** numbered names such as `$SG77` are local to each object, so they're made local too, unless another module references one, which refuses.

You review the proposals and apply the ones you choose.

For Watcom's linker, see [Link exported objects with WLINK](build-watcom.md#link-exported-objects-with-wlink).

## Export COMMON symbols

A C compiler writes an uninitialized global, such as `int counter;`, as a COMMON symbol: a name and a size, with no section. LINK allocates these symbols itself, after the `.bss` data of all objects. If the mapping exports them as ordinary BSS, the relinked program has them at other addresses.

Mark such a range as COMMON:

1. Give every symbol in the allocation its size. The exported object has no other record of it.
2. Open **Edit allocation** on the **Allocation** tab, turn on **COMMON** and apply.
3. Run **Check mapping**, then save and export again.

An [edit request](../reference/edit-requests.md) can set `common = true` instead.

The exported object then has no section for the allocation. It lists the symbols by descending address, because LINK allocates the COMMON symbols of one object from the last to the first. Comparisons don't change: they still use the mapped BSS range.

LINK aligns each COMMON symbol by its size, to at most 32 bytes, so there can be filler between two symbols. A mapping sometimes has that filler as an allocation without a symbol. **Check mapping** then gives the warning `common-filler`, because the export would write the filler as a BSS section of its own. If the warning lists struck-out relocations, review them first. When the warning gives a size, remove the filler allocation and in the same [edit request](../reference/edit-requests.md#common-allocations) make the COMMON allocation before it longer. The warning gives no size if 32 bytes or more would have no symbol, the range would cross its logical section, or the symbols do not show where the allocation's storage ends. Review the boundaries in those cases.

Two things are up to your link command:

- **Order of the objects.** LINK also goes through the objects from the last to the first, and it takes libraries after all objects. A member of `LIBC.LIB` therefore has to come from a library in your link too, or its COMMON symbols move in front of the program's own.
- **Unused symbols.** Without `/OPT:NOREF` or `/DEBUG`, LINK leaves out a COMMON symbol that nothing refers to.

The rules for a COMMON allocation are in the [mapping records reference](../reference/mapping-records.md#common-allocations).

## Choose how folded functions are exported

The **Mode** in both export dialogs decides how [reviewed folded functions](map-code-and-data.md#review-folded-functions) are written:

- **Compare before folding** (the default) generates each enabled compiler copy in the comparison object it's configured for, including copies in other modules and repeated instances in one translation unit. The physical ownership is still recorded once.
- **Physical allocation** exports the original layout.

**Objects** and **Compiler copies** take comma-separated IDs to narrow what is exported; leave them empty for all. Each list takes up to 256 IDs.

A body diffzilla can't handle, a missing reference choice, a provisional declaration or an out-of-date proof blocks the affected units in **Compare before folding**, with diagnostics. **Physical allocation** is still available.

## From the command line

`diffzilla export` writes the same package for one module (`--module`) or for every module (`--all`), with `--rebuilt-object` or `--rebuilt-root` for your objects; a whole-project export with blocked modules still publishes the package and returns 3. `diffzilla generated-roles --export-naming` proposes the relink renames and COMDAT marks above ([export naming](../reference/cli-mapping.md#export-naming)). The options and [exit statuses](../reference/cli.md#exit-status) are in the [CLI reference](../reference/cli.md), and saved-snapshot export jobs are in [Automating with MCP](script-mcp.md).

[Checking, saving and undoing](project-saving.md) · [Project settings](project-settings.md) · [Documentation index](../index.md)
