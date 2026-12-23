# Mapping code and data

A mapping records which bytes of the original belong to each output module, what those bytes are, and how references connect them. You group code and data into modules so you can export and compare the parts you want as separate objects. As you learn more, you can regroup storage without replacing symbol identities or losing reference targets. The original executable is only read: every edit changes the mapping, never the executable.

The window and its panels are described in [Using the mapper window](map-editor.md). The screenshots use made-up sample data.

## How a mapping fits together

Three records do different jobs:

- A **[module](../reference/glossary.md#module)** groups owned storage into one output object.
- A **[logical section](../reference/glossary.md#logical-section)** is an address range in the image. It contains allocations but doesn't assign them to a module.
- An **[allocation](../reference/glossary.md#allocation)** claims a range of bytes for one module and records its storage kind. Project files call it a contribution. Each allocation becomes one COFF section when you export.

![Diagram relating output modules, allocation storage and symbol metadata](../images/ownership-model.svg)

*Ownership comes from allocation ranges. Symbol names, sizes and types describe what you know about addresses inside or outside those ranges.*

References work the same way. The operand or stored value in the original is the **[observation](../reference/glossary.md#observation)**. The saved symbol or allocation anchor plus a signed addend is the **[binding](../reference/glossary.md#binding)**. The listing shows the two separately, and shows where they disagree. Changing a binding never changes the original bytes.

A module also has an origin: `object`, `library`, `import-library`, `resources` or `linker`. Only an `object` module waits to be built. You set the origin with `op = "module"` in an [edit request](../reference/edit-requests.md). **Set library…** in the Modules panel records the library, and the object in it, that a module was linked from. In the comparison workspace's tree of objects, modules with the other origins are listed under their own folders, **Libraries** and **Made by the linker**.

## Open the original and find your place

1. Open your project with **File > Open project…**, or start one with **File > New project…** as in [Getting started](getting-started.md#map-the-original).
2. If the original isn't attached, choose **File > Choose executable…**. diffzilla checks its hash, image base and size against the project before it shows any bytes. Without it, you can browse the mapping but can't see the original's instructions or scan for references.
3. Press **Ctrl+G** to go to a known address, or find a symbol in **Symbols** and double-click it.
4. Read the bytes, labels and ownership together. The cursor line at the bottom gives the selected byte's file position and its module, logical section and allocation.

With **All modules** chosen in the module list, every address is available. Choosing a module highlights its ownership without hiding the rest of the image.

Addresses come in three forms:

- A **[VA](../reference/glossary.md#va)** includes the image base recorded in the project.
- An **[RVA](../reference/glossary.md#rva)** is an offset from that base. Saved mapping files use RVAs.
- A **file offset** locates bytes in the executable file and can differ from the RVA.

The **Start VA** and **End VA** boxes in the definition dialogs take hexadecimal VAs. **End VA is exclusive**: the byte at that address is outside the range.

What each kind of row means, including bytes the file explains on its own and rows that aren't mapped yet, is in [Read the listing](map-editor.md#read-the-listing).

If unassigned bytes look like instructions, press **C** for **Decode as code**. The rows show as **Code preview**. This changes only the view: nothing is created or saved. Use it to look before you decide what to define.

## Create modules and allocations

1. Open **View > Panels > Modules** and choose **New…**. Give the module a name and check its **Object** path. This is the relative path of the output object, not the path of the original executable.
2. Select the module you're working on. New allocations go to it by default, and **Check mapping** and **Export module…** use it as their scope.
3. Select the listing rows of storage you understand and choose **Edit > Create allocation…**.
4. Check the proposed module, logical section, storage kind, **Start VA** and the exclusive **End VA**. Your selection only proposes a range; it doesn't prove where the boundary is.
5. Leave overlaps and section crossings off unless you want to record a conflict. Turning them on records the conflict on purpose and doesn't clear the diagnostics.

![Modules panel and Allocation inspector beside the address listing](../images/mapping-ownership.png)

*The Modules panel groups output ownership. The **Allocation** tab of the Inspector shows the selected range, with its storage form under **Edit allocation**.*

### Change an allocation

- **Edit allocation** on the **Allocation** tab changes the owner, the boundaries, the alignment, **COMDAT**, **COMMON** and the storage kind, and applies the fields together.
- **Split at cursor** cuts an allocation at the selected byte. Symbols and reference fields at or after that byte move into the second part.
- **Merge next** joins two compatible allocations that touch.
- **Delete** (**Edit > Delete allocation**) refuses while symbols or references depend on it.

These operations move symbols and reference fields along with the storage and don't change where bindings point. If an edit would strand a symbol, split a four-byte reference field, or merge incompatible storage, diffzilla refuses the whole group instead of guessing. When allocations overlap, choose which owner you mean before you inspect their claims.

**View > Panels > Gaps** helps you find unassigned spans and competing owners. The boundary rules are in [Edit requests](../reference/edit-requests.md).

## Define a function

1. At a likely function entry, press **P** for **Define function…**. diffzilla follows branches and supported absolute DWORD switch tables from that address, then opens a review.
2. Read the proposed storage range, inline tables, shared targets, exits it couldn't resolve, and the limits it reached.
3. Check the **Name**, **Module**, **Section**, **Binding** and the exclusive end. The range must include the entry and any inline code or table bytes.
4. If ownership is uncertain, tick the review acknowledgment only after you've looked into what the review reports. Detached candidates start unticked: include one only when you mean to claim it and its layout is valid. The acknowledgment never lets an unsafe layout or overlap through.
5. Accept. diffzilla checks the current input again and creates the Code allocation, a Function symbol and the relocations it found as one group you can undo. The function's optional size is left unknown. Review the new relocations, because some may have no target yet.

![Define function review showing discovered storage and inline table information](../images/mapping-function-review.png)

*Review the proposal, including inline tables and uncertainty, before you create owned code.*

The proposal comes from reading the original bytes up to a limit. It isn't what the compiler did. A call doesn't make the callee part of the same function. Storage that another allocation already owns is left with that owner, and a dispatch diffzilla can't follow, or a gap it can't explain, needs your review.

**Cancel** leaves the mapping unchanged. If the mapping changes while the review is open, the proposal is out of date and you must review it again. **Use manual contiguous definition** lets you type a range instead of accepting the proposal. Use it on purpose: it doesn't turn an uncertain boundary into a confirmed one.

> **Starting from a names list**
>
> **File > Import names list…** adds names for addresses from a CSV file; see [Importing a names list](map-importing.md). The import adds names, not ownership, so the new symbols have no module. In **Symbols**, turn on **Not owned by a module** and **Functions only** to list them. To give one a module, define its storage here with **Define function…**, or compare your objects with the original and use **Create module…** in the comparison workspace (see [Fixing differences](compare-fixing.md)).

## Define data

1. Select the data rows and press **D** for **Define data…**. This creates an allocation and a Data symbol together.
2. Check the proposed range, including its exclusive end.
3. Choose the storage the output object should contain:

| Storage | Use when | Exported as |
|---|---|---|
| Code | The range contains instructions and the storage inline with them | Initialized executable section |
| Read-only data | Initialized data that shouldn't be writable | Initialized read-only section |
| Data | Initialized data that should be writable | Initialized writable section |
| BSS | The object should reserve uninitialized storage | A reserved size, with no raw bytes |

![Diagram comparing initialized code and data, which copy bytes, with BSS, which reserves storage](../images/storage-kinds.svg)

*The storage kind decides what is emitted. Code, Read-only data and Data copy the original bytes. BSS reserves space and copies no bytes into the object.*

BSS is often virtual-only space, but its range in the original can still have bytes in the file. The listing tells the file bytes it read apart from virtual zero-fill, and a BSS range with file bytes still shows its file offset. Choosing BSS doesn't claim those bytes are zero. A relocation's source field can't be in BSS, though a relocation can point to BSS.

The section header settles one case. MSVC puts `.bss` at the end of `.data`, past the section's stored bytes (`SizeOfRawData`), and loading fills that part with zeros. A range wholly past the stored bytes has no initializer in the original, so it is BSS:

- **Define data…** and **Create allocation…** propose BSS for rows that are all virtual zero-fill.
- **Create module…** makes such an allocation BSS, even when your object puts the variable in `.data`.
- **Check mapping** reports a Data or Read-only data allocation there as `unbacked-initialized-data`, with the advice to set its kind to BSS. The allocation inspector says the same, with a **Set its kind to BSS** link that changes only the kind.
- A comparison treats the original side as BSS there, whatever the allocation's kind, and says so on the original side.

Stored bytes are not proof of initialized data. `SizeOfRawData` is rounded up to the file alignment, so the first BSS variables can sit in stored zeros. You still decide the kind there. A range that starts in the stored bytes and ends past them is compared as its allocation's kind, with a note saying the header can't tell.

## Name symbols and record what you know

1. Press **N** to rename the symbol at the cursor, or to create one at an owned address that has no symbol.
2. On the **Symbol** tab, check the **Linkage name**, **Display name**, **Binding** (Local or External), **Kind**, **Size**, **Allocation** and **Type**. The tab also shows the address, the owner and how many references come in.
3. When several symbols share an address, choose the one you mean.

- **Binding:** use External when accepted references from other modules point to the symbol. Switching such a symbol to Local is refused.
- **Size** is optional knowledge. A size that runs past the allocation's end grows the allocation in the same undo step, but only over free bytes: the rest of an allocation of the same module, section and kind that owns no symbol, or a gap in the same section that no module owns. It never crosses the section's end, takes another module's bytes, or takes bytes that a symbol or a reference field covers. The status bar says how much the allocation grew. The Size tooltip gives the largest size that fits. A larger value shows the reason below the form, with a link to what is in the way, and Apply does nothing. Clearing the size never shrinks the allocation.
- **Type** assigns an existing opaque type, and **No type** clears it. The Type row appears only when the project has types. Opaque types record a name, size and alignment. The mapper doesn't create types or show typed data; types are created with [edit requests](../reference/edit-requests.md).

### Give an address a second linkage name

Rebuilt code can use two linkage names for one original address, for example a variable that one object declares under another name. Every relocation binds one symbol, so the second name needs its own symbol at the same address. Several symbols at one address are separate rows with their own IDs.

1. Find the allocation that owns the address and the relocations whose rebuilt code uses the second name.
2. Write an [edit request](../reference/edit-requests.md) that adds the symbol with its name, binding, kind, allocation, address and size, then points each of those relocations at it with `rebind`.
3. Preview the request, then apply it. The request is one group: if diffzilla refuses one operation, nothing changes.

```toml
schema_version = 1
description = "Add the second name for the counter"
base_digest = "COPY_THE_MAPPING_DIGEST_FROM_INSPECT"

[[edit]]
op = "symbol"
id = "counter-alias"
add = true
name = "_g_counter_alias"
binding = "external"
kind = "data"
contribution = "ALLOCATION_ID"
rva = 0x4040
size = 4

[[edit]]
op = "rebind"
id = "REFERENCE_ID"
to = "counter-alias"
```

The new symbol gets the `id` you give, so the `rebind` can refer to it in the same request. Two things limit this:

- **COMDAT allocations** have one external symbol, at their start, and no other. **Check mapping** reports a second external symbol there as a `comdat` error. Give the second name Local binding, or turn off **COMDAT** on the allocation.
- **COMMON allocations** are BSS that the linker allocated from COMMON symbols, such as uninitialized C globals. Every symbol in one needs a size. See [Export COMMON symbols](project-exporting.md#export-common-symbols).
- **Data totals** count each symbol row. When your objects define both names, the Project page counts both rows, so the bytes at that address count twice. A name that no object defines adds nothing when an object defines the other name at that address.

**Import names list…** adds a second name only when the row has the first one in its `second_name_of` column. Otherwise it skips a row whose address already has another name. See the [names list columns](../reference/cli-mapping.md#names-list).

### Record a library's old names

Some names reach their code only through the link. VC6 `OLDNAMES.LIB` maps old C names to the runtime's real ones: your code calls `open`, which is `_open` in the object, and the link sends it to `__open`. The original image has only `__open`. Don't add a second symbol for `_open`. Record the library's alias instead, and comparison then resolves `_open` to `__open` the way the link does.

```
your object           OLDNAMES.LIB open.obj         mapping
call _open  ------->  weak _open -> __open  ------>  __open at 0x4C3A10
```

1. Build your objects, and find the library your link uses.
2. Preview what the library declares for the names your objects use:

   ```bash
   diffzilla link-aliases PROJECT --image ORIGINAL_EXE --library OLDNAMES.LIB --rebuilt-root OBJECT_DIRECTORY --preview
   ```

3. Read the list. `add` rows are recorded. `unresolved` rows need the default mapped first, as an external symbol with an address. `alias-spelling` rows mean the mapping gives the runtime's function its old name: rename that symbol to the library's name, such as `__wcsicmp` for `_wcsicmp`, and run the command again.
4. Run it without `--preview` to record the aliases in one change. Each library member becomes a library module with no allocations. `export --all` leaves such a module out, because the link takes it from the library.

5. Record which calls used the old names, so that exported objects refer to `_open` where the original did:

   ```bash
   diffzilla reference-aliases PROJECT --image ORIGINAL_EXE --rebuilt-root OBJECT_DIRECTORY --preview
   ```

   `set` rows are recorded when you run it without `--preview`. A `suggested` row is a call at another offset in your function: compare the two sides before you set its alias by hand. Run the command again after you rebuild ([reference](../reference/cli-mapping.md#reference-aliases)).

After this, a rebuilt call to `_open` matches, the row shows `_open {alias of __open}`, and the Names list no longer proposes renaming `__open` to `_open`. If a symbol in the mapping or in your objects defines `_open`, the alias has no effect, as in the link; **Check mapping** warns about such a symbol. The rules are in [library aliases](../reference/diff-command.md#library-aliases), and an edit request that does the same by hand is in [library alias](../reference/edit-requests.md#library-alias).

### Name a string literal

When a data symbol's bytes are printable text with one terminator at the end, the **Symbol** tab shows its string literal name, the VC5/VC6 `??_C@_0…` name, with the link **Name as string literal**. Wide text shows **Name as wide string literal**. The link renames the symbol from the original bytes and records a `literal-name` evidence row. A symbol without a size gets one: the text runs through the first terminator, and the allocation grows over free bytes to fit it, as for **Size** above. The status bar says what changed, and **Edit > Undo** reverts all of it.

The tab shows the reason instead of the link when the name can't be applied: the project's compiler profile is not msvc5 or msvc6, a reference field lies inside the text, another symbol has the name, or the bytes after the allocation are not free. Binding and the other fields stay as they are. The command-line form is [`literal-names --symbol`](../reference/cli-mapping.md#literal-names).

When a symbol has a recorded [generated role](../reference/mapping-records.md#generated-symbol-roles), the **Symbol** tab says so, for example `Generated: static-local of` with a link to the owning function. The owner's tab lists its generated symbols under **Generated symbols**, each with its role and a link, so a function's static locals, EH data and funclets appear with it. Roles are recorded from the command line, which proposes them from compiler spellings in mapped names, from the initializer table, and from the rebuilt names that saved manual pairs give unnamed symbols.

## Find and decide references

1. Choose **Edit > Scan module for relocations** to read the selected module's decoded operands and stored data words. **Scan selection for relocations** reads only the selected rows.
2. Read the result in **Operations**. The scan stores each relocation it finds and reports how many are new, how many have no target yet, and how many were unchanged, updated, withdrawn or differ.
3. Double-click a relocation to inspect its source field on the **Relocation** tab. Check the target and addend against what you know.
4. Decide each one:
   - **Strike out relocation** marks it as not an address. The record is still saved, but it isn't exported as a relocation. **Restore relocation** undoes a strike out.
   - **Delete relocation**, on the **Relocation** tab, removes it.
   - **Change relocation target…** moves it to another symbol or allocation anchor (below).

A relocation whose destination has no symbol has no target. Define a symbol there, or give a symbol before it a size that reaches it, and scan again: the scan gives it one. This works for the relocations that a scan or **Create module** stored. Relocations that already have a target, and the ones you struck out, stay as they are.

Four bytes in data that only look like an address are listed in **View > Panels > Possible pointers** and aren't stored until you choose **Make relocation**. The panel also lists the selected module's stored relocations. Filter it by module and by name. On a possible pointer the first button reads **Make relocation**; on a struck out relocation it reads **Restore relocation**. **Make or restore shown relocations** does this for every row shown.

### Change a relocation's target

**Change relocation target…** moves a relocation onto another symbol or allocation while the destination address is the same. It needs a relocation whose anchor address is known, and doesn't work on a struck out relocation.

1. Choose **Change relocation target…** on the **Relocation** tab.
2. Search across modules, or turn on **Pick from listing** and click the new anchor. Pick mode remembers the relocation you started from while you move around; **Back to source** returns to it.
3. Check the preview, including the adjusted addend. Negative addends and one-past-the-end addends are allowed.
4. Press **Change relocation target**.

This changes the binding only. The original bytes, the observation and every ID are unchanged.

To see what points at a symbol or address, press **X**; see [Follow references without losing your place](map-editor.md#follow-references-without-losing-your-place).

## Review folded functions

Some original functions share one physical body that several declarations, or several objects, use. **Edit > Reviewed folded functions…** lists these physical groups with their logical declarations, comparison units, compiler copies and the reference choices made for each caller.

1. Narrow the list with the search box and the group, unit and reference filters. Each page shows up to 128 rows.
2. Select a record to see its linkage, how certain the declaration is, the spelling it was found from, and what depends on it.
3. **Add**, **Edit** and **Remove** change the records as one edit; **Undo** and **Redo** cover the whole edit. Repair or remove dependent records before their parent.
4. **Preview…** checks the original bytes, control flow, reference arithmetic and dependency coverage without editing anything.
5. **Save review** accepts the shown digest only if those dependencies still match. Saving the project is a separate step.

A logical declaration needs its own reviewed correspondence and a positive size; a documented or inferred spelling alone isn't enough. Changing a record the proof depends on clears the proof.

A reference choice can apply to the source field itself, to one logical caller, or to one emitted copy of a caller. A choice for one copy wins over a choice for the caller. A choice on the source field never applies to copied callers by itself. The relocation inspector opens the same dialog for these choices. How folds affect export is in [Exporting objects](project-exporting.md#choose-how-folded-functions-are-exported).

## Check, save and export

1. Choose **Check mapping** after you've reviewed ownership and references. With a module selected, it checks that module and what its references need. With **All modules**, it checks the whole project. Look at errors before you export, especially overlaps, ranges outside a section, missing ownership and relocations with no target. Warnings such as unknown alignment are still listed. The same message in many places is one row with a count; double-click it to list each place.
2. Press **Ctrl+S** to save. Check doesn't save, and saving doesn't prove the mapping is right. **Ctrl+Z** and **Ctrl+Y** undo and redo whole edit groups.
3. Select the module and choose **File > Export module…**, or **Export project…** for every module.

Saving, undo after saving and another program's changes are covered in [Checking, saving and undoing](project-saving.md). Export dialogs and packages are covered in [Exporting objects](project-exporting.md).

## From the command line

Every edit here can also be made with an [edit request](../reference/edit-requests.md); the [command-line guide](script-command-line.md) shows how. Run the request for a second linkage name with `diffzilla edit PROJECT --changes REQUEST.toml --preview`, then again without `--preview`. Through the service, `draft.apply` takes the same operations as JSON, with `address` instead of `rva`. Generated roles are recorded with `diffzilla generated-roles`; see the [CLI reference](../reference/cli-mapping.md#generated-roles). How a mapping is stored is in the [project format reference](../reference/project-format.md) and the [core model](../development/core.md).

[Getting started](getting-started.md) · [Using the mapper window](map-editor.md) · [Documentation index](../index.md)
