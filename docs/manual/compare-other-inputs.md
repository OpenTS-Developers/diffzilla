# Comparing packages, libraries and original code

Most comparisons put a mapped symbol beside your object. You can also compare an export package instead of a mapping, a member of a static library instead of an object, and two parts of the original with each other.

![The Symbol page compares the original function on the left with the rebuilt object on the right.](../images/comparison-symbol.png)

## Compare an export package

You can compare an [export package](project-exporting.md) with a rebuilt object without opening a mapping or the original executable.

1. In the mapper, choose **View > Compare this symbol**. With no project open, the workspace opens on the **Symbol** page. The symbol list is empty and reads "Choose your object to list its symbols", and the status line starts with "Choose the object built from this code." You don't need an object to open a package. If a project is open, select a mapped symbol first: without one, the workspace opens on the **Object** page.
2. Choose **File > Open export package…** and select the package folder. The source in the header changes to **Export package (read-only)**.
3. Choose the unit and symbol from the package. Use **File > Your object…** to choose the rebuilt object.

Under **Advanced** in **Options…**, the package list shows up to 256 symbols and has a case-sensitive filter. You can also enter a unit ID or symbol ID directly. Selecting a rebuilt symbol changes the right-hand side of the comparison.

Things to know about package comparisons:

- Only revision 2 packages open. Export an older package again.
- The package is read once and doesn't change while you compare. Your unsaved mapping edits don't affect it. F5, or switching back to diffzilla, reads the package and the object again.
- The comparison starts from default criteria. It uses none of the open project's criteria, aliases, object paths, pairs or masks. Checkbox changes apply to this page only.
- Mapping actions are off. **Save**, **Undo** and **Redo** still act on the open project.
- **Show in mapper** needs an attached image with the package's image hash and base.
- Switching back to a mapping source restores its selector and configuration.

The header identifies the export and the object; the path tooltip and **View > Details** give the full export ID. What a package comparison can and can't verify is in [Export packages](../reference/comparison-evidence.md#export-packages).

## Compare a member of a library you built

To compare a member of a static library (`.lib`, COFF or [OMF](../reference/diff-command.md#omf-libraries)), choose **File > Library…** on the Symbol page.

1. Filter members by raw name and open one. The list shows 256 matching rows per page.
2. If several members share a name, or the one you want is on another page, type its full name or identity in the field below the list.

**Show imports and metadata** shows the library's other records and their details, but they can't be opened as objects. **File > Object in a library…** goes back to the member list of the library already read. Choosing or cancelling a member changes no mapping data.

Mapping edits reuse the member already read. **Refresh** (F5) and switching back to diffzilla read the library again: a member with a unique name follows rebuilds, while a changed duplicate needs a new choice. A refresh waits until an open member list closes. The member label and its tooltip identify the library read and the member's offsets. Explanations of file masks use offsets in the library file.

## Check runtime-library code in the original

Code linked from a static library, such as the C runtime, is part of the executable but not of your decompilation. Comparing it with the library member checks the mapping of that code, and many differing functions suggest a different library version.

1. In the mapper, select the module in the **Modules** panel and click **Set library…**.
2. Choose the `.lib` file, then the member, and confirm the review. Only the library's file name is recorded, with the member's name (or its identity when several members share that name). The module shows the library after its name.
3. Click **Set library…** again to choose another member or to remove the record.

The same record can be written with a [`library-module`](../reference/edit-requests.md#library-modules) edit. Then compare with the folder that contains the libraries, from the command line as shown below.

Library modules are scored apart from your own code and left out of the decompilation totals, so progress counts only your own code.

## Compare two original definitions

To check whether two parts of the original executable are the same code, such as repeated inline code or two instantiations of one template, compare them with each other instead of with a rebuilt object.

1. In the mapper, right-click a listing row that starts a symbol and choose **Compare with another original symbol…**.
2. Type the other symbol's name or stable ID, or an address range as `RVA+SIZE`.

To compare bytes that have no symbol, select listing rows and choose **Compare selected bytes with…**. The first and last selected rows mark the ends of the range.

The comparison opens in its own window, using the current applied mapping, with the two definitions side by side and both scores.

- **Previous/Next difference** (Ctrl+Up/Down) moves between differences.
- **Show first in mapper** and **Show second in mapper** move the listing to the selected row on either side.
- **Copy as unified diff** (Ctrl+Shift+C) copies the rows.
- **Copy bytes** and **Copy address**, on a row's right-click menu, copy the instruction's bytes as hex and its address in the original, from the side you clicked.

After a mapping edit the window still shows its rows but stops navigating; open it again to compare the new mapping. Both sides are read through the mapping, so references compare by the names the mapping gives them.

## From the command line

To compare runtime-library modules, give the library folder:

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --all --rebuilt-root "OBJECT_DIRECTORY" --library-root "LIBRARY_DIRECTORY"
```

The report scores library modules under `library` and leaves them out of the `decompilation` totals. To search every member of a library for a definition, use [image mode](../reference/diff-command.md#image-mode). For packages, see [Packages](../reference/diff-command.md#packages); for two original definitions, see [Compare two original definitions](../reference/diff-command.md#compare-two-original-definitions).

[Comparing objects and symbols](compare-objects.md) · [Documentation index](../index.md)
