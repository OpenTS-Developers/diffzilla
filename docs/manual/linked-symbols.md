# Comparing objects and symbols in the linked exe

The **Objects** and **Code / data** tabs score each object and symbol by its bytes in the linked exe, so you can follow progress and fix code while you map. A function can score 100% even when the link moved it.

Before you start: choose the linker map and an objects list in **Inputs…**, then press F5. See [Adding a MAP and an objects list](linked-map-and-objects.md).

## Objects tab

**Objects** lists each object in the order the executable has them, with folders from the slashes in their names.

1. Open the **Objects** tab after the inputs are read.
2. Watch the **State** column. Each object moves through **Pending**, **Comparing** and **May change** while the objects are compared one by one. When every object is done, each one reads **Matched** or **Differs**, with **size unconfirmed** added when a size isn't confirmed.
3. Click a folder to fold it. A folder shows what its compared objects match, weighted by each one's score.
4. Double-click an object to open the **Code / data** tab filtered to that object.

The table shows each object's **State**, **Match, code and data**, **Symbols exact** and **Notes**. Right-click the header to show **Input**, **Match, excusing mapping**, **Match with masks**, **Scored bytes** and **Size confirmed**. An object with no input in the objects list reads **not bound** in the **Input** column.

One finished object doesn't make the whole comparison finished. The **Symbolic mapped definitions** result reads **pending** until every object is done. If the comparison stops, the objects already compared read **May change: comparison stopped** and the reason is shown.

## Code / data tab

**Code / data** lists the symbols in the order the executable has them, beside the comparison of the selected one. Each row shows a score, then the name, and a word where a score can't say. When there's no objects list, a banner says so once and tells you how to draft one.

As soon as the inputs are read, the list shows each definition as **Defined, no score** until its object is compared. Compared objects replace their rows as they arrive, and your selection doesn't change.

1. Choose **View > Find in linked symbols** to go to the filter above the list. It searches raw names, stable IDs, objects and input IDs, and is case-sensitive.
2. Optionally, narrow the list to one object, kind or state with the lists beside the filter.
3. Select a symbol to preview it, or choose **Compare selection**. Pressing Enter in the filter opens its only result.

**Ctrl+F** (**View > Find symbol**) goes to the workspace's object tree filter instead.

The list starts with the name, state and score. Right-click the header to show the other scores (**Excusing mapping**, **Match with masks**), the scored bytes on each side, **Mapping causes**, **Object**, **Linked input** and **Disposition**. Click a header to sort, and drag headers to reorder them. **Ctrl+C** copies the whole row in the order the columns are shown. With **View > Details** open, the details show the selected symbol's identities and size flags.

A score of 100% with an unconfirmed size still reads as unconfirmed. Symbols only in the linked exe can be inspected, but they can't be compared with a guessed original symbol.

## Compare a symbol

The comparison shows the original on the left and the linked bytes on the right, with operand highlighting and branch navigation.

1. Select a symbol whose object is in the objects list. The comparison opens using your saved pairs.
2. Use the previous and next difference buttons (Ctrl+Up and Ctrl+Down) to move between differences. **View > Details** explains the current row.
3. For data, choose **Hex**, **Words**, **Strings** or **Typed** fields where they're available.
4. Choose **View > Show bytes** (Ctrl+B) to add each code row's raw bytes. The status bar counts differences as you move.
5. Choose **Mapper** in the header or press **Ctrl+M** to fix the mapping at the original address.

A symbol's name doesn't override its pair. Compiler-numbered names are the exception: their numbers mean nothing, so the report [pairs them by what refers to them](compare-scores.md) and the comparison opens that pair. A numbered name that nothing leads to has no comparison.

**View > Show padding** changes only the display. The **Padding** choice in **Options…** controls the score. Selecting a symbol in the list clears a counterpart you picked by hand. It doesn't save a pair or change the mapping. Fix the mapping in the mapper and on the Object and Symbol pages.

## Choose a symbol by hand

Use **View > Manual symbol selection** when the list can't find the pair you want.

1. Enter the original symbol's stable ID or raw linkage name.
2. Optionally, enter the **Object ID**.
3. Choose the object's input from the objects list. When you change objects, choose the matching input too.
4. Optionally, enter the **Raw name in your object** to pick its counterpart. This doesn't save a pair.

**View > Follow mapper** compares the symbol you select in the mapper, without bringing the comparison workspace to the front.

## Check symbol layout

The list can show where each symbol landed. Right-click the header to show **Original RVA**, **Linked RVA**, **Address change (bytes)**, **Declared size change (bytes)** and **Paired-start order**.

Changes are linked minus original. A symbol at `0x1180` in the original and `0x1100` in the linked exe has an address change of `-128` bytes. The columns sort by number, including negative changes.

To see only symbols that moved, changed size or changed order, choose **Layout differences**. **Paired-start order changes** narrows that to symbols whose start order changed against another pair. Layout findings don't change any score.

The [reference](../reference/linked-objects-symbols.md#symbol-layout) says where the sizes come from and what the order check covers.

## From the command line

`diffzilla diff --mode linked` compares one mapped symbol with `--symbol` and `--link-input`, or every mapped object with `--all`. See [Compare a mapped symbol](linked-command-line.md#compare-a-mapped-symbol) and [Compare mapped objects](linked-command-line.md#compare-mapped-objects).

[Comparing linked executables](linked-compare.md) · [Checking imports and resources](linked-imports-resources.md) · [Documentation index](../index.md)
