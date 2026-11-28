# Mapping code and data

Mapping records which bytes belong to each output module, what those bytes represent, and how references connect them. Organizing code and data into modules lets you export the parts you want to compare as separate objects. You can regroup storage as your understanding improves without replacing symbol identities or losing reference targets. The original executable remains a read-only source of bytes; edits change the mapping, not the executable.

The [CLI guide](command-line.md) covers command-line equivalents; the [GUI reference](editor.md) details the controls. Screenshots use synthetic input.

## 1. Inspect the original bytes

Open your project with **File > Open project…**, or start one with **File > New project…**; [Getting started](getting-started.md#map-the-original) lists the first steps. Attach the original executable through **File > Choose executable** if it is not already available. The application verifies its hash, image base and size against the project before displaying bytes. Without it, you can browse metadata, but cannot inspect the original instructions or scan for references.

Use **Ctrl+G** to go to a known address, or find a symbol in **Symbols** and double-click it. Read the bytes, labels and ownership together. The cursor line identifies the selected byte's file position and its module, logical section and contribution. With **All modules** selected, all addresses are available. Selecting a module highlights its ownership rather than hiding the rest of the image.

A **VA** is an address including the recorded image base; an **RVA** is an offset from that base. A **file offset** locates bytes in the executable file and need not equal the RVA. GUI definition boundaries use hexadecimal VAs, while saved metadata uses RVAs. **End VA is exclusive**: the byte at that address is outside the defined extent.

Some bytes are explained by the file itself, so they aren't holes in your mapping and don't count as unmapped:

- **PE headers**: the DOS stub, PE header and section table, one field or record per row.
- **Section padding**: file bytes past a section's virtual size, which pad it to the file alignment. Loading doesn't map them.
- **Alignment fill**: fewer than 16 fill or reserved bytes up to an owned, 16-aligned start. The **Gaps** list hides it, and **Next gap** skips it, until you turn on **Show alignment fill**. The list says how many spans it's hiding.
- **Outside any section**: addresses the loader leaves empty up to the next section's alignment. The file has no bytes for them.

The same goes for what a table in the file says about its own bytes. Import descriptors, IAT and lookup slots, hint and name entries, resource directories and base relocation blocks read as what they are, such as `KERNEL32.dll!GetStdHandle`, and data rows that hold only text show it in quotes. Slots in the CRT's C and C++ initializer tables name the function they call, such as `C++ initializer · .CRT$XCU · _$E12`. Linking merges those tables into another section, so they're only found when the mapping has the `.CRT$XI` and `.CRT$XC` section names. A number in those tables that a scan took for an address and rejected stays in the mapping, but isn't shown on the row.

A module has an origin: `object`, `library`, `import-library`, `resources` or `linker`. Only an object waits to be built. Set it with `op = "module"` in an [edit request](../reference/edit-requests.md). In the comparison workspace's tree of objects, the others sit under their own folders, **Libraries** and **Made by the linker**.

If unassigned, file-backed bytes look like instructions, press **C** for **Decode as code**. Instruction rows appear as **Code preview**, visually distinct from an undecoded gap. The Kind column's header tooltip explains **Code preview (unassigned)**: this is view state only, creating no contribution, symbol or saved ownership. Use it to inspect before deciding what to define. Raw/invalid fallback bytes do not receive a code label.

**Not reached** means something else: the bytes already belong to a Code contribution, but no analysed path leads to these instructions. Their owner remains visible, and nothing needs doing. **Not analysed** is rarer: the analysis ran out of its budget before it got here, so it says nothing about whether the code is used. A run of `nop` among them folds into one **Padding** row. A tentative decode is not a function-boundary or ownership guarantee.

## 2. Organize modules and storage

Open **View > Panels > Modules**, then choose **New**. Give the module a name and check its **Object** path. This is a relative output path, not a path to the original executable. Select the module you intend to work on; it becomes the preference for new contributions and the scope for module checks and export.

Three records serve different purposes:

- A **module** groups owned storage into one output object.
- A **logical section** defines an address range in the image. It contains contributions and does not itself assign them to a module.
- An **allocation (contribution)** claims an exact extent for a module and records its storage kind. Each contribution becomes a COFF section during export.

![Diagram relating output modules, contribution storage and symbol metadata](../images/ownership-model.svg)

*Ownership comes from contribution extents. Symbol names, sizes and types describe knowledge about addresses within or outside those extents.*

For storage you already understand, select its listing rows and use **Edit > Create allocation…**. Check the proposed module, containing logical section, storage kind, Start VA and exclusive End VA. Selection supplies a proposed extent, not proof of its boundary. Leave overlap and section-crossing permission off unless you intend to record a conflict; enabling it does not remove the resulting diagnostics.

![Modules dock and Contribution inspector beside the address listing](../images/mapping-ownership.png)

*The Modules panel groups output ownership; the **Allocation** tab of the Inspector shows the selected extent, with its storage form under **Edit allocation**.*

The **Allocation** tab is headed by the module and section, because one contribution can hold a whole module's functions. Under the heading it shows the symbol under the cursor: its own range, and links to its incoming and outgoing references. A function runs up to the next function or its stated size, so a jump table stays inside it. Below that come the whole contribution's range and counts, and **All incoming** and **All outgoing** cover the whole contribution too. **Owned symbols** selects the symbol under the cursor and, in code, says which entries are functions, jump tables or other data. A contribution with no symbol at its start is listed as **Unnamed code**, **Unnamed data** or **Unnamed BSS**: a symbol further in doesn't name the bytes before it.

Use **Edit allocation** on the **Allocation** tab to revise ownership, boundaries, alignment or storage kind. **Split at cursor** separates an extent at the selected byte; **Merge next** joins compatible adjacent contributions. These operations carry symbols and reference fields with the storage and preserve binding destinations. If an edit would strand a symbol or split a reference field, it refuses rather than guessing. **View > Panels > Gaps** helps locate unassigned spans and competing owners. See [Grouped editing](../reference/edit-requests.md) for boundary rules.

## 3. Review and define a function

At a suspected function entry, press **P** for **Define function**. Native discovery follows branches and supported absolute DWORD switch tables, then opens a review dialog. Read its primary storage interval, inline tables, shared targets, unresolved exits and limits before accepting.

Discovery is bounded evidence from the original bytes, not compiler truth. A call does not make its callee part of the same function. Shared storage stays with its existing owner, and an unsupported dispatch or unexplained gap needs your review.

![Define function review showing discovered storage and inline table information](../images/mapping-function-review.png)

*Review the native proposal, including inline tables and uncertainty, before creating owned code.*

Check the name, module, logical section, binding and exclusive End VA. The reviewed interval must include the discovered entry and inline code/table bytes. If ownership is uncertain, select the review acknowledgment only after investigating the reported uncertainty. Detached candidates start unchecked; include one only when you intend to claim it and its layout validates. The acknowledgment does not bypass layout or overlap checks.

Accepting the reviewed definition creates the Code contribution, a Function symbol and unresolved reference candidates as one undoable group. The function's optional symbol size remains unknown. References still need separate decisions. Cancel leaves the draft unchanged, and a stale proposal must be reviewed again.

**Use manual contiguous definition** is available when you want to enter an explicit interval instead of accepting the discovery layout. Choose it deliberately; it is not a way to turn uncertain bounds into verified discovery.

> **Starting from a names list**
>
> Use **File > Import names list…** to name addresses from a CSV file; follow [Importing a names list](importing.md) for the steps. The import adds names, not ownership, so the new symbols have no module. In **Symbols**, turn on **Not owned by a module** and **Functions only** to list them. To give one a module, define its storage here with **Define function**, or compare your objects with the original and use **Create module…** in the comparison workspace (see [Create a module from your object](diffing.md#create-a-module-from-your-object)).

## 4. Define data and record symbol knowledge

Select the data rows and press **D** for **Define data**. This creates a contribution and a Data symbol together. Review the proposed extent, including its exclusive end, and choose the storage that the output should contain:

| Storage | Use when | Export representation |
|---|---|---|
| Code | The owned extent contains instructions and associated inline storage | Initialized executable section |
| Read-only data | Initialized data should not be writable | Initialized read-only section |
| Data | Initialized data should be writable | Initialized writable section |
| BSS | The object should reserve uninitialized storage | Reserved size, with no raw payload |

![Diagram distinguishing initialized code and data from BSS reserved storage](../images/storage-kinds.svg)

*Storage kind controls emitted storage. BSS reserves space; it does not copy a byte payload into the object.*

BSS often occupies virtual-only space, but its original PE range may have physical backing. The listing distinguishes observed file bytes from virtual zero-fill. Choosing BSS does not claim those observations are zero. Relocation source fields cannot live in BSS, though references may target it.

Press **N** to rename the symbol at the cursor, or create one at an owned address that has no symbol. In the **Symbol** tab, review its linkage name, display name, Local/External binding and **Allocation** (contribution). Choose the exact symbol when several share an address. Use External when accepted references from other modules need to target it; switching such a symbol to Local is refused.

**Size** is optional knowledge, not storage ownership. Recording or clearing it does not resize the contribution. **Type** assigns an existing opaque type; **No type** clears the assignment. Opaque types can record a name, size and alignment, but the GUI neither creates types nor presents structured typed data. Type creation uses the separate [editing workflow](../reference/edit-requests.md).

When a symbol has a recorded [generated role](../reference/project-format.md#generated-symbol-roles), the **Symbol** tab says so, for example `Generated: static-local of` and a link to the owning function. The owner's tab lists the generated symbols it owns under **Generated symbols**, each with its role and a link, so a function's static locals, EH data and funclets appear with it. Record roles with `diffzilla generated-roles`. It proposes roles from compiler spellings in mapped names, from the initializer table, and from the rebuilt names that saved manual pairs give unnamed symbols.

## 5. Review references and bindings

Choose **Edit > Scan module for relocations** to read the selected module's decoded operands and stored data words. **Scan selection for relocations** narrows the scan to selected rows. The scan stores each relocation it finds in the mapping; Operations says how many are new, how many have no target yet, and how many were updated or withdrawn. A relocation whose destination has no symbol has no target. Define a symbol there and scan again, and the scan gives it one. Four bytes in data that only look like an address are listed under **Possible pointers** and are not stored until you mark them.

Double-click a row to inspect its exact source field in the **Relocation** tab. Check the target and addend against your understanding. **Strike out relocation** marks it as not an address: the record stays in the mapping but is not exported as a relocation. **Restore relocation** undoes a strike out. In **Possible pointers**, **Make relocation** stores a possible pointer as a relocation.

The original operand or stored value is an **observation**. The saved symbol or allocation anchor plus signed addend is the **binding**. The listing shows them separately, including disagreements. For a relocation with a known anchor address, **Change relocation target…** lets you preview another anchor and adjusted addend while the destination address stays the same. Applying changes the binding, not the original bytes.

Press **X** on a symbol or listing position to inspect incoming references. Bound queries follow saved identities; resolved queries follow saved destinations. Neither treats an observed operand as an accepted binding.

## 6. Check and save the draft

Choose **Check mapping** after reviewing ownership and references. It checks the current draft. With a module selected, diagnostics include that module's dependency closure; choose **All modules** for project-wide diagnostics. Investigate errors before export, especially overlaps, out-of-section extents, missing ownership and relocations without a target. Warnings such as unknown alignment remain visible. The same message in many places is one row saying how many; double-click it to list each place.

Then press **Ctrl+S** to save. Check does not save, and Save does not establish that the mapping is correct. **Ctrl+Z/Ctrl+Y** undo and redo edit groups; undo after Save makes the draft dirty again. Save the reversal if you want it persisted.

If Save reports an external change, resolve it rather than overwriting another writer. Reloading the saved project requires a deliberate discard of local draft changes and history. [Grouped editing](../reference/edit-requests.md) explains save conflicts and recovery.

## 7. Export the saved module

Select the module, keep its verified executable attached, and choose **File > Export module**. Supply a new output directory. If the draft is dirty, the GUI offers **Save and export** or Cancel: export reads the saved snapshot, not unapplied editor values.

Export checks the module's dependencies and produces its object plus mapping and validation records. An optional rebuilt object is copied into the package; creating that package does not run a comparison or prove behavioral equivalence. Use **Export project** when you want per-module results for the whole project. Inspect the Export and Operations panes for blocked modules and output locations.

For command syntax and package details, see [CLI](../reference/cli.md); for persisted records and COFF behavior, see [Project format](../reference/project-format.md) and [Core model](../development/core.md). Return to the [documentation index](../index.md) for other guides.
