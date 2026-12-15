# Comparing the whole project

The **Project** page compares every object at once. Use it to see which objects and symbols still differ, and how much of the original your mapping and objects cover.

In the mapper, choose **View > Compare objects** (Ctrl+2). The workspace opens on the **Project** page. **Summary** shows the project scores and a treemap. Click a box in the treemap, or an object in the tree, to open that object.

![The Project page shows code and data scores, the object tree, and a treemap.](../images/comparison-project.png)

## Compare everything

Press **Compare everything**. While it runs, a line above the table says how many of the objects and archive members are done, with a progress bar. Rows, totals, coverage and similar-code findings appear together when the report is complete. Until then the table shows the last comparison with an **updating** chip, or is empty on the first run. **Cancel** stops it.

If you switch to another application, a comparison that's running finishes, and nothing new starts until you come back. The one exception is the object open on the **Symbol** page: when you rebuild it from your editor, it is compared at once, and the rest of the project waits until you come back. An open review closes.

The headline gives the project's progress, for example `Code fuzzy 92.40% · Code exact 61.75% · Functions exact 310 of 420 · Data 88.10% · 900 of 1200 exact`. The line under it says how sure those figures are: how many functions are **exact** and how many **may change**, and how many symbols differ or have no pair. The headline's tooltip says what each figure counts, and [Tracking progress](compare-progress.md#read-the-progress-figures) explains them. The **Objects** tab lists the same figures for each object.

By default the page compares again after each mapping edit. To refresh only with F5, turn off **Refresh after mapping edits** in **Options…** or the **View** menu. See [When results refresh](../reference/comparison-workspace.md#when-results-refresh).

### Use the object tree

The tree on the left lists every object in the objects folder with its score from the last comparison.

- **Sort: as in the original**, the default, orders objects by their first code address, so the list shows link order. The box above the tree also sorts by match or by name.
- A marker beside a score means some of the object's functions may change, or the score is out of date. Its tooltip says which.
- While **Compare everything** runs, the tree shows its progress.
- Choosing an object opens it on the **Object** page.
- The tree itself reads no object files; only a comparison does.

### Choose the inputs

On the **All symbols** or **Coverage** tab, open **Inputs…**:

- **Object tree** compares every `.obj` and `.lib` in a folder. Leave the path empty to use the objects folder from Settings.
- **Single object / library** compares one input. You can give an object ID and an archive member.

Each object's default type PDB comes from the selected mapping source. **Find type PDBs from objects**, under **Inputs…**, is on by default. It lets each object use the PDB it was compiled with, when one is found and matches. See [Read types from a PDB](compare-data.md#read-types-from-a-pdb).

## All symbols tab

The **All symbols** tab lists every symbol with its address, raw name, state, match score and the input it came from, in the order of the image. Click a column title to sort by something else. A row with no address goes last and says why. Right-click the header to show the **Match, excusing mapping** score and the module column.

Filter by raw name, address, state, module or input, or pick one state from the list beside the filter, which also counts the symbols in each state. Double-click a row, or choose **Open** on its menu, to open the symbol on the **Symbol** page. That's the live comparison, with its own mapping actions, masks and data views, and not a frozen copy of the row.

- **Match** is the strict score. For code it scores instructions like [objdiff](../reference/glossary.md#objdiff)'s fuzzy match; for data it's the share of equal bytes.
- **Match, excusing mapping** also forgives differences that a mapping reference could explain. Review such a cause instead of taking it as proof. See [Strict and code-only scores](compare-scores.md#strict-and-code-only-scores).

Hover a row's state to see why it can still change. Rows with no score say what they are:

| Row | Meaning |
|---|---|
| **no object defines it** | The mapping gives this definition to a module these inputs supply, and no object defines it. A reviewed data view isn't listed, because it's part of its owner. |
| **no pair** | Your object defines this symbol and nothing in the original is paired with it. |
| **no pair, COMDAT** | A COMDAT with no pair. Its state says either "Your objects refer to it." or "Nothing in your objects refers to it." This doesn't show whether the original contained it. |
| **not checked: nothing refers to it** | A compiler-numbered name such as `$T12` that no paired symbol leads to. Choose **Without unchecked numbered names** to hide these rows. See [Numbered names](compare-scores.md#numbered-names). |

To list mapping problems found from the layout, choose **Gaps and overlaps in the mapping (N)** in the state box. See [Sizes settled by layout](compare-scores.md#sizes-settled-by-layout).

**Mapping > Show in mapper** goes to the selected symbol or range. The actions in [Placing rebuilt code](compare-placing-code.md) are also in the **Mapping** menu and on the table's right-click menu. **View > Details** shows the input hashes, object, member and PDB, the settings used, and any problems found.

## Coverage tab

The **Coverage** tab shows the original image as address ranges, each with its symbol, module and first bytes. The strip above the table draws the same ranges in colour.

- **Show small gaps** adds the short unmapped ranges between symbols. Section padding and alignment fill belong to the file, so they don't count as unmapped.
- The legend under the strip gives each state's share of the image and how many definitions are in it, since one large array can outweigh thousands of functions. Click a state to list what's in it, and click again to list everything.
- **below 100%** in the summary line counts every definition under a full strict score, whatever its state. A **comparison unfinished** row counts there, but not as differing.
- A differing range covered only by comparisons that may change reads **comparison unfinished**, or **size unconfirmed** when the bytes match but nothing confirms where the symbol ends. Reports count these ranges as differing; see [Coverage](../reference/comparison-workspace.md#coverage).
- When the project has masks, a selector switches between **Ignoring masks** and **With masks**, which adds the ranges masks leave out.

To move in the strip:

| To | Use |
|---|---|
| Select a range and show its start in the mapper | Click a coloured range. |
| Select ranges without moving the mapper | Arrow keys. Enter shows the selection in the mapper. |
| Zoom to the selected range | **S** or the right-click menu. |
| Zoom in or out | **+** and **-**, or **Ctrl+wheel** around the pointer. |
| Show all ranges | **0** |

Hover the strip to see the symbol under the pointer. Hatched gaps between sections have no state and don't navigate. At full-image scale one pixel can contain several ranges, so use zoom or the table to read where a range starts and ends. More detail is in [Coverage](../reference/comparison-workspace.md#coverage).

## From the command line

`diffzilla diff --all` compares every unit, like **Compare everything**. `diffzilla diff-deltas` compares two saved reports. See [The diff command](../reference/diff-command.md).

[Comparing objects and symbols](compare-objects.md) · [Placing rebuilt code](compare-placing-code.md) · [Documentation index](../index.md)
