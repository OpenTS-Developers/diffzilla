# Placing rebuilt code

When you write a function before mapping it, or your object defines symbols the mapping doesn't know, the Project page can find where they are in the original. When the mapping puts a symbol in the wrong module, it can move the code to the right one.

Before you start: run **Compare everything** on the [Project page](compare-project.md). These actions are available only when the comparison uses **Applied mapping** and its report is complete and current.

![The Project page shows code and data scores, the object tree, and a treemap.](../images/comparison-project.png)

## Find where rebuilt code belongs

1. In the Project page's **Options…**, turn on **Find similar code for functions with no pair**. Each unpaired row on the **All symbols** tab gets up to three places in the original with similar code. Similarity and the strict score have separate columns. Ties are shown as ties; choosing a row never pairs anything.
2. Select a candidate and choose **Show similar code in mapper** to look at it.
3. Choose **Pair with…** on the row. In the **Pair with** dialog, **Find similar code** sorts the original's functions by similarity. Select one, then:
   - **Apply name** renames the original symbol in the mapping to your object's name. Only the name changes.
   - **Pair with this one** saves the pair for this object. The original name and ownership don't change. A pair that conflicts with another one-to-one pair is refused.
   - **Define function…**, for similar code at an address no symbol covers, opens the mapper's function discovery review. Your object's name, binding and module are filled in, and you can change them. The function's extent comes from the original, not from the compared size; review it before you apply.
4. For a paired symbol that no module owns, **Add to module…** gives it to the module of the row's object, or offers **Create module** when that object has no module yet. See [Create a module from your object](compare-fixing.md#create-a-module-from-your-object).

## Move a whole allocation to another module

When your object defines a symbol that the mapping puts in another module, the row reports an ownership disagreement.

1. Select the row and choose **Review allocation ownership…**.
2. The review shows the symbol's whole allocation, its current and proposed modules, and how many symbols and references move. Names, IDs, reference decisions and addends don't change.
3. Confirm the whole-allocation scope, then press **Apply**.

COMDAT rows reported as "defined elsewhere" don't offer a move.

## Move part of an allocation

Use **Review partial allocation…** to move a range of the original instead of the whole allocation.

1. Select the row and choose **Review partial allocation…**. The start of the range is the selected symbol.
2. Enter the end of the range. When the original states a size, the end is filled in for you.
3. Press **Review range**. The review lists every symbol and field the move affects. A cut through a known symbol or a saved four-byte field is refused.
4. Splitting can change how references are written, and the review lists each reference that changes. Read the validation findings, confirm the range, then confirm the listed references separately. Ctrl+C copies a table row, and the address button goes to the original.
5. Press **Apply**.

The rules the review checks are in [Partial allocation moves](../reference/comparison-workspace.md#partial-allocation-moves).

Each **Apply** is one mapping edit. Save writes it.

## From the command line

`diffzilla diff --mode image` answers the same question as **Find where rebuilt code belongs** for a whole build. See [Image mode](../reference/diff-command.md#image-mode).

[Comparing the whole project](compare-project.md) · [Fixing differences](compare-fixing.md) · [Documentation index](../index.md)
