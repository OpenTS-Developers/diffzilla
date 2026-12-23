# Using the mapper window

The mapper is the main diffzilla window: one project per window, on Windows x64. It reads PE32/x86 images and exports i386 COFF objects without running or patching the executable. This page describes the window, its panels and how to move around. The mapping tasks themselves are in [Mapping code and data](map-code-and-data.md), and what diffzilla can read is in [Supported formats](../reference/supported-formats.md).

![The mapper window: the address listing in the middle, the Modules panel and the Inspector's Allocation tab beside it](../images/mapping-ownership.png)

## Open a project and attach its executable

- **File > Open project…** opens the folder that contains `project.toml`.
  If the project has an **Objects folder**, it opens in the comparison workspace with the mapper hidden. Choose **View > Mapper** to see the mapper at its current address. Choose **View > Comparison** in the mapper to return to the same page and selection.
- **File > New project…** asks for the **Original** executable, a **Name** and a new **Project folder**, and shows facts about the image before it writes anything.
- **Add names for functions the original imports from DLLs**, ticked by default, adds the imports as a saved group that you can undo. **Edit > Seed imports** adds the same names to an open project, and refuses a table that something already claims.

The image summary counts import entries even when their names can't be read. Adding import names needs ASCII names or ordinals. Declarations of one import slot that agree share one symbol. Opaque or conflicting names, and slots that overlap or lie outside the table, need your review. If diffzilla refuses the import names, the current project is still open and no project folder is created. To map that image by hand, try again with **Add names for functions the original imports from DLLs** unticked.

When it opens a project, the mapper looks for the original in this order: the executable you used last, the file name in the manifest beside the project, then the `DIFFZILLA_IMAGE` environment variable. An image given on the command line comes first. **File > Choose executable…** checks the SHA-256, image base and size before it attaches a file. The image path and the window layout are saved in your local settings.

Without the executable you can still browse the mapping, but bytes, function discovery, scans and export aren't available until you attach the matching original. A banner above the listing says so, and each row is then one allocation, with no bytes or instructions.

## Find your way around the window

The toolbar has **Back**, **Forward**, **Go to address…**, **Save**, **Undo**, **Redo** and **Check mapping**. **Undo** and **Redo** are icon-only buttons: hover over one to see the action and the name of the group it undoes, or use **Edit > Undo** and **Edit > Redo**. The **File** menu has **New project…**, **Open project…**, **Export module…** and **Export project…**.

**View** turns the RVA, bytes and raw-name columns on and off, and **View > Panels** opens the other panels. A new layout starts with the listing, **Symbols** and the Inspector. **Diagnostics** and **Operations** open when they have something to show. A window layout saved by an earlier version is replaced by this default once. **View > Theme** changes the look of every window; see [Project settings](project-settings.md#theme).

| Keys | Use |
|---|---|
| G or Ctrl+G | Go to a hexadecimal address, as a VA or an RVA |
| Ctrl+1, Ctrl+2, Ctrl+3 | Open the comparison workspace with **View > Compare this symbol**, **Compare objects** or **Compare linked exe** |
| Alt+Left, Alt+Right | Go back and forward through the addresses you visited |
| Wheel, scrollbar, arrow and Page keys | Scroll to nearby addresses |
| Enter, or double-click in the listing | Follow a saved reference or a decoded operand address |
| Shift selection, Ctrl+C | Select rows and copy them |
| X in the listing, a symbol or an allocation view | Pin the incoming references |
| C, P, D, N | **Decode as code**, **Define function…**, **Define data…**, **Rename or create symbol…** |

## Move through addresses

A VA includes the project's image base, and an RVA is relative to that base. A file offset points at bytes in the PE file and can differ from the RVA. The **Start VA** and **End VA (exclusive)** boxes take hexadecimal VAs even without an attached image. Sizes, alignment, file offsets and addends are quantities or offsets, not addresses. Saved mapping files use RVAs.

- **Click a byte** to select that byte, including a second reference field inside one instruction.
- **Click a row**, or move with the keyboard, to select the row's first byte.
- **Go to address…** with an address inside a row goes to that byte.

The cursor line at the right of the status bar shows **File**, **VA**, and **module / section / contribution + offset**. A gap shows as unassigned, and an overlap lists the competing owners. Scrolling doesn't move this cursor, change the reference you're inspecting, or add visits to the address history.

## Symbols panel

**Symbols** searches readable names, raw linkage names, full signatures and stable IDs. The list loads more matches as you scroll, and the line under it counts them. Symbols that share an address or a name are listed separately. Double-click one to visit it.

- **Display names** win over the readable form that diffzilla makes from a Microsoft or Watcom C++ name. **View > Show raw symbol names** changes only what is shown, never linkage or object output.
- **The module list** at the top highlights a module's ownership and sets the scope of **Check mapping** and **Export module…**. The listing still covers the whole image, including addresses other modules own. **All modules** asks for checks across the whole project.
- **Not owned by a module** and **Functions only** narrow the list, for example to the names a names list added.
- **View > Refresh match scores** adds a **Match** column with each symbol's comparison score; see [Tracking progress](compare-progress.md).

## Modules panel

**View > Panels > Modules** lists each module's byte count and match progress, with its relative object path on hover. Right-click the header to show allocation counts. A click selects a module; a double-click also visits its first allocation.

- **New…** and **Rename…** edit a module.
- **Delete** needs the module's allocations, and range references made in the past, to be dealt with first.
- **Set library…** records the library, and the object in it, that this module was linked from.

## Read the listing

Each allocation starts with a heading that gives its owner, section and range. A symbol label inside an allocation doesn't start a new one. A **Function** band marks the start of each function inside it. The **Kind** column tells code, data, BSS, gaps and conflicts apart with text as well as colour. Hover over the **Kind** or **Bytes** header to see what each kind and underline means, or turn on **View > Show legend** to show that key above the listing.

### Bytes the file explains

Some bytes are explained by the file itself. They aren't holes in your mapping and don't count as unmapped:

- **PE headers:** the DOS stub, PE header and section table, one field or record per row.
- **Section padding:** file bytes past a section's virtual size, which pad it to the file alignment. Loading doesn't map them.
- **Alignment fill:** fewer than 16 fill or reserved bytes up to an owned start that is 16-aligned. The **Gaps** list hides it, and **Next gap** skips it, until you turn on **Show alignment fill**. The list says how many spans it's hiding.
- **Outside any section:** addresses the loader leaves empty up to the next section's alignment. The file has no bytes for them.

Tables in the file are read the same way. Import descriptors, IAT and lookup slots, hint and name entries, resource directories and base relocation blocks show as what they are, such as `KERNEL32.dll!GetStdHandle`. Data rows that contain only text show it in quotes. Slots in the CRT's C and C++ initializer tables give the function they call, such as `C++ initializer · .CRT$XCU · _$E12`. Linking merges those tables into another section, so diffzilla finds them only when the mapping has the `.CRT$XI` and `.CRT$XC` section names. A number in those tables that a scan took for an address and rejected is still in the mapping, but isn't shown on the row.

### Code that isn't mapped or reached

- **Code preview (unassigned):** press **C** for **Decode as code** on unassigned bytes that have file data. The rows show as instructions, clearly different from an undecoded gap. It creates no ownership and no undo step; press **C** again to go back to raw rows. Creating an allocation there ends the preview. The **Kind** header's tooltip explains this label. Invalid bytes, and bytes decoding falls back on, still show as data rows and get no code label.
- **Not reached:** the bytes already belong to a Code allocation, but no analysed path leads to these instructions. Their owner is still shown, and nothing needs doing.
- **Not analysed:** rarer. The analysis ran out of its budget before it got here, so it says nothing about whether the code is used.
- **Padding:** a run of `nop` among unreached instructions folds into one **Padding** row.

None of these labels sets a function boundary or ownership. Overlaps are still shown as conflicts and never get a code label.

### Instructions, fields and references

Instructions show the original operands, coloured by kind, with the referenced operand marked the same way as its bytes. The **Reference** column shows the saved binding separately, and the Inspector shows where an observed address and the saved binding disagree.

A four-byte field in initialized data that can be read as one value gets a `dd` row with its original DWORD. A malformed or overlapping field is shown raw, with a reason. This display doesn't guess types or accept references. BSS rows tell file bytes apart from virtual zero-fill, and this doesn't change how BSS is exported.

Reference fields are underlined:

- **Solid:** a relocation.
- **Struck through:** a struck out relocation.
- **Dashed:** an undecided record from an older project.

Fields next to each other are coloured separately.

## Inspector

The Inspector has an **Allocation**, a **Symbol** and a **Relocation** tab. **Technical details** on a tab shows linkage, IDs, field encoding, state and where the record came from. The forms put labels above fields in a narrow panel and scroll vertically, and long names don't make the window wider. The listing has a minimum width; resize or hide columns you don't need. The cursor tooltip shortens the ownership text. Scrolling over a closed dropdown scrolls the panel without changing the choice.

### Allocation tab

The tab is headed by the module and section, because one allocation can contain a whole module's functions. Under the heading it shows the symbol under the cursor: its own range, and links to its incoming and outgoing references. A function runs up to the next function or its stated size, so a jump table is counted inside it.

Below that come the whole allocation's range and counts. **All incoming** and **All outgoing** cover the whole allocation. **Owned symbols** selects the symbol under the cursor and, in code, says which entries are functions, jump tables or other data. An allocation with no symbol at its start is listed as **Unnamed code**, **Unnamed data** or **Unnamed BSS**: a symbol further in doesn't name the bytes before it.

**Edit allocation** opens the storage form, and **Technical details** shows alignment and file facts. Both start closed. How to change an allocation is in [Change an allocation](map-code-and-data.md#change-an-allocation).

### Symbol and Relocation tabs

The **Symbol** tab is described in [Name symbols and record what you know](map-code-and-data.md#name-symbols-and-record-what-you-know). The **Relocation** tab shows one reference field; see [Find and decide references](map-code-and-data.md#find-and-decide-references).

## Follow references without losing your place

Press **X** to pin a query to a symbol or to a listing address. The results show in the **Relocations** panel. The allocation controls offer **All incoming** and **All outgoing**. The query is still pinned while you browse, covers the whole project and starts with every saved state included. In search boxes, X types an X as usual.

| Query | Lists the references whose |
|---|---|
| Incoming, bound, symbol | Saved target uses that symbol's ID |
| Incoming, bound, allocation | Saved target uses the allocation's anchor or a symbol it owns |
| Incoming, resolved, address or symbol | Saved anchor plus addend reaches that address |
| Incoming, resolved, allocation | Saved destination lies inside the allocation's range (end not included) |
| Outgoing, owned | Saved source is owned by that allocation |
| Outgoing, touching | Four-byte source field overlaps the allocation's range |

Resolved means the saved destination, not an observed operand. Bound counts symbols at the same address as separate. Double-click a result to select its source field; the context menu can visit a valid saved destination. An indirect operand links to its pointer slot, not to a call target it might reach at run time. Results show the full count, in pages of up to 256. Edits refresh the list, and the list explains when the selected reference no longer matches.

## Other panels

- **Relocations** shows the query you pinned with **X** (above).
- **Objects** lists each object's match score; see [Tracking progress](compare-progress.md).
- **Gaps** (**View > Panels > Gaps**) lists unassigned spans and overlaps and goes to them.
- **Diagnostics** shows the results of **Check mapping**; see [Checking, saving and undoing](project-saving.md).
- **Operations** reports scans, saves and exports.
- **Possible pointers** lists data values that look like addresses; see [Find and decide references](map-code-and-data.md#find-and-decide-references).
- **Export** shows each module's export result; see [Exporting objects](project-exporting.md).

[Mapping code and data](map-code-and-data.md) · [Importing a names list](map-importing.md) · [Documentation index](../index.md)
