# Comparing objects and symbols

The comparison workspace shows how your rebuilt objects differ from the original executable. It reads the original through the mapping you're editing, reads your i386 COFF or flat 32-bit OMF objects ([supported formats](../reference/supported-formats.md)), and compares them symbol by symbol. You fix a difference in the mapping or in your source, then compare again.

Before you start: open a mapping with its original executable attached. For a new mapping, see [Getting started](getting-started.md).

![The Symbol page compares the original function on the left with the rebuilt object on the right.](../images/comparison-symbol.png)

The workspace is for review while you work. It isn't an export check, and its scores don't certify the progress of the whole project.

To compare a whole linked executable with the original instead, see [Comparing linked executables](linked-compare.md). It reports raw file, same-RVA, masked-file and mapped-symbol results separately.

## Open a comparison

If the project already has an **Objects folder**, it opens in the comparison workspace. Choose **View > Mapper** to switch windows without moving the cursor. To go to the selected row's address instead, choose **Mapper** in the header or press **Ctrl+M**. With no selection, the button opens the mapper at its current address.

1. Set the **Objects folder**, where your compiler writes objects, in **File > Settings…**. See [Settings window](project-settings.md#settings-window).
2. Select a symbol in the mapper and choose **View > Compare this symbol** (Ctrl+1). The workspace opens on the **Symbol** page.

   To start from the whole project instead, choose **View > Compare objects** (Ctrl+2). The workspace opens on the **Project** page.
3. To compare another symbol, choose an object in the tree on the left of the workspace, then double-click a symbol on its **Object** page. With **View > Follow mapper** on, double-clicking a mapped symbol in the mapper's **Symbols** list also selects it on the Symbol page.
4. To compare an object outside the objects folder, choose **File > Your object…** or **File > Library…**.

The workspace and the mapper share one session: **Undo**, **Redo** and **Save** work the same in both. diffzilla finds your object's symbol by name. If the names differ, you can [pair them yourself](compare-symbols.md#pair-symbols-whose-names-differ).

## Use the four pages

The header of the workspace switches between four pages:

| Page | Shows | Guide |
|---|---|---|
| **Project** | Every object with its score, every symbol, and how much of the original is covered. | [Comparing the whole project](compare-project.md) |
| **Object** | One object's symbols, grouped as **Code**, **Data**, **No pair** and **Not in the original**, with the match of each. | [Reading a symbol comparison](compare-symbols.md) |
| **Symbol** | One symbol, original on the left and your object on the right, row by row. | [Reading a symbol comparison](compare-symbols.md) |
| **Linked exe** | The linked build against the original. | [Comparing linked executables](linked-compare.md) |

## Work through the everyday loop

Most work repeats the same four steps.

1. **Compare.** Choose **Compare everything** on the Project page, or open one symbol.
2. **Read the result.** Find the rows that differ and what caused them. See [Reading a symbol comparison](compare-symbols.md) and [How scores work](compare-scores.md).
3. **Fix the difference.** A wrong mapping is fixed in the mapping, often straight from the row. A source difference is fixed in your source. See [Fixing differences](compare-fixing.md).
4. **Rebuild and compare again.** Press **F7** to run your approved build, or build outside diffzilla, then press **F5** or come back to the window. See [Rebuild and refresh](compare-fixing.md#rebuild-and-refresh).

To see how far along the whole project is, see [Tracking progress](compare-progress.md).

## Choose what you compare against

The source selector in the header chooses which mapping the original side comes from. It applies to every page of the workspace.

- **Applied mapping** is the draft you're editing, as last applied. Text you've typed in an inspector but not applied isn't included. The status bar shows the draft's generation and whether it's saved.
- **Saved mapping (read-only)** is the last saved revision and its settings. It changes only when you save or reload. Use it to compare without your unsaved edits. You can compare and navigate, but mapping actions are off. Switch back to **Applied mapping** to fix something.
- **Export package (read-only)** compares an export package instead. See [Compare an export package](compare-other-inputs.md#compare-an-export-package).

While a new result is being prepared, the old rows are still visible and are marked stale. Their edit and navigation actions are off until the new result arrives.

When a module has several comparison units, you may need to choose one with the **Object** field in **Options…**. See [Comparison unit](../reference/comparison-workspace.md#comparison-unit).

## Change paths and defaults

The **Objects folder**, library paths, the build command and the comparison defaults are in **File > Settings…** in the mapper or the workspace, or **Settings…** in the workspace header. Every route opens the same window. See [Project settings](project-settings.md#settings-window).

## From the command line

`diffzilla diff` compares one symbol, every saved unit, or a whole build, and writes the same reports. See [The diff command](../reference/diff-command.md).

[Getting started](getting-started.md) · [Reading a symbol comparison](compare-symbols.md) · [Documentation index](../index.md)
