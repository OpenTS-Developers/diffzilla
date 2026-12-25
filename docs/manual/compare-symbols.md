# Reading a symbol comparison

The **Symbol** page compares one symbol of the original with the same symbol in your object. The original is on the left and your object on the right, one instruction or data row per line. The **Object** page lists one object's symbols with the match of each; double-click one to open it here.

To open the page, see [Open a comparison](compare-objects.md#open-a-comparison). For data symbols, see [Comparing data](compare-data.md).

![The Symbol page compares the original function on the left with the rebuilt object on the right. Changed instructions are marked in the rows.](../images/comparison-symbol.png)

## Check whether the result is final

A problem that needs action is shown at once:

- A **banner** above the table says when an input is missing or needs a choice.
- A **chip** in the header qualifies the result. A filled amber chip, **may change: comparison unfinished**, means you can't rely on the score yet. An amber outline, such as **may change: size unconfirmed**, means you can use the score, with a qualification. The chip shows its first reason and its tooltip lists every reason. See [What a may change chip means](compare-scores.md#what-a-may-change-chip-means).
- The **status bar** describes this page's state without judging the result, with notes such as **Mapping has unsaved changes** or **masks ignored**. It also shows your place in the rows and, after a rebuild, how the score changed.

The colour of the score shows only what the score is: green at 100%, blue when partial and red when low. A 100% score beside an amber chip means every compared byte matches and the comparison still has an open question. In lists the same question appears as an amber dot beside the percentage, and its tooltip explains it.

## Read the rows

Each row has a mark in the left gutter, so you can see differences without relying on colour:

| Mark | Meaning |
|---|---|
| `≠` | The arguments differ. |
| `~` | An instruction or opcode was replaced. |
| `−` | Only in the original. |
| `+` | Only in your object. |
| `M` | The difference is caused by the mapping. See [Is it the mapping or the source?](compare-fixing.md#is-it-the-mapping-or-the-source) |
| `F` | Only a flag differs that VC6 sets or leaves out regardless of the class, so it doesn't count. The mark appears only when the rest of the row is equal. See [The repeated-base flag](../reference/comparison-evidence.md#the-repeated-base-flag-in-rtti-records). |

- The two columns share row alignment and scrolling. A blank cell means the instruction exists only on the other side. See [How rows line up](compare-scores.md#how-rows-line-up).
- Differing arguments are coloured one by one. Click a token to highlight its occurrences on that side, click again to extend the highlight to both sides, and again to clear it. Escape clears highlights.
- A target name in amber with a dotted underline was read from the original's bytes: the mapping has no reference there. The field never matches, even with the same name on both sides, and its row has `M`. The header counts these, for example **66 references read from the bytes are not in the mapping**. To add them, see [Add the missing references](compare-fixing.md#add-the-missing-references).
- A `→` marks both ends of a branch: at the end of the row that branches, and before the instruction it lands on. Click the first to go to the destination, or press **Ctrl+J** (**View > Follow branch**). Click the second to go back to the source, or press **Ctrl+Shift+J**. If a branch lands outside the displayed rows, its tooltip says so.
- **View > Show bytes** (**Ctrl+B**) adds each code row's raw bytes beside its offset. Use it for rows that read the same but encode differently. On a row that differs, the bytes that differ are marked.
- A row's tooltip gives each number in decimal, such as `0x18 = 24`. A negative immediate also shows its bits at the operation's width, such as `-0x10 = -16 (0xfffffff0 unsigned)` for `and eax, -0x10`. The tooltip also says where the instruction is: **Original address 0x45a1b0** and **Your object section offset .text+0x1a0**.
- A row too long for its column ends in `…`, amber when the hidden part differs. Its tooltip has the whole row.
- When your object has COFF line records, a dim column before the offset shows the source line of each rebuilt row. VC5 and VC6 write these records under `/Zd`, `/Z7` and `/Zi`. Without line records the column isn't shown. Line numbers are for orientation and never change a score. The sidebar lists definitions only, so the line-record symbols `.bf`, `.lf` and `.ef` aren't in it.
- An original `call` into what looks like an incremental-link jump table can show a second line: `call target VA → jump destination VA`. **Inspect original call target…** opens either address in the mapper. This is a hint; see [Incremental-link tables](../reference/comparison-workspace.md#incremental-link-tables).

The page shows at most 8192 rows. When a symbol has more, the page shows the displayed and total counts. Rows not shown still count in the score; see [Limits](../reference/comparison-workspace.md#limits).

## Open symbols that are on one side only

A symbol on one side only still opens:

- A function only in your object shows its rows on the right with no score. The Object page lists it under **No pair**.
- Anything the mapping gives this object that the object doesn't define is marked **Not in this object**. Selecting it shows its rows on the left.
- A numbered definition only in your object reads **elsewhere** when the references to it lead to an address in the original that it can't pair with, usually because another symbol is already there. Its tooltip gives the address and the symbol at it. See [Numbered names](compare-scores.md#numbered-names).
- A shared string stored in another object shows that object's score and name.

## Move around

| To | Use |
|---|---|
| Skip to the previous or next difference | The arrow buttons in the header, **View > Previous difference / Next difference**, or **Ctrl+Up / Ctrl+Down**. The status bar shows your place, such as `difference 1 of 112 · row 3 of 302`. |
| Go to the previous or next symbol of the object | **View > Previous symbol / Next symbol**, or **Alt+Up / Alt+Down**. Until the new symbol's diff is ready, the last one stays on the page and the header says so, for example `Comparing Next… Showing Previous until it is ready.` |
| Go to the previous or next symbol below 100% | **View > Previous below 100% / Next below 100%**, **Ctrl+Shift+Up / Ctrl+Shift+Down**, or the two buttons beside the symbol's name. |
| List the lowest scores first | **View > Sort symbols by match**. |
| Move focus between the tree and the rows | **F6** (**View > Move focus between tree and rows**). |
| Show the original instruction in the mapper | **Ctrl+M** or **Show instruction in mapper**. See [Look at the original in the mapper](compare-fixing.md#look-at-the-original-in-the-mapper). |

## Pair symbols whose names differ

diffzilla pairs a mapped symbol with your object's symbol in this order: a pair you saved, the same raw linkage name, a single MSVC anonymous-namespace counterpart, then a recorded alias in that object. Demangled names are never used. The full rules are in [Pairing rules](../reference/comparison-workspace.md#pairing-rules).

When the names differ on purpose:

1. On the Symbol page, choose **Mapping > Pair with…**. On the Object page, click **Pair with…** in the row of a symbol with no pair, or open the row (double-click or Enter).
2. The pair list takes the place of the diff. It lists the symbols of the other side in the same object, of the same kind, that have no pair. Each row shows its match with your symbol, compared in the background; the best match moves to the top as the scores arrive, and stays selected, so Enter or **Pair** takes the best match. Type to filter by name. **Show paired symbols** adds the symbols that have a pair now; pairing with one of them replaces its pair.
3. Click a row. Because you opened the list yourself, that click pairs: from the Object page a pair takes two clicks, **Pair with…** and the row. You can also press Enter or choose **Pair**. diffzilla saves the pair for this object as one step that Undo reverses. The list stays on the page, turned off, until the pair's diff is ready, then the diff replaces it.
4. **Cancel** or Esc goes back without changing the mapping. A pair the symbol had stays until you choose another one.

When your name is the right one, choose **Pair and rename original** (Alt+R) instead of **Pair**. It renames the original symbol of the two in the mapping to the raw linkage name of your object's symbol, so the names match and no pair is saved. The button is in the list for either side, also when it opens from the Object page. It is the same mapping edit as **Rename original symbol…**, with the checks of **Apply name** in the **Pair with** dialog. A pair saved for the original symbol in this object goes in the same step, because the names now match; Undo brings back both the old name and the pair. The tooltip shows the new name, readable and raw. The button is off when the original symbol has that name already, another symbol in the mapping uses it, or your symbol is numbered data such as `$SG123`, which diffzilla never pairs by name alone; the tooltip says why, and **Pair** is the choice then. When some objects that use the old name were not compared, the list says so, and choosing **Pair and rename original** again renames the symbol anyway. After the rename the diff of the two symbols replaces the list, as after **Pair**, and the status bar says what was renamed.

Once you click a row, use an arrow key or type in the filter, the selection stays on your row and the order no longer changes as scores arrive; change the filter to sort by score again. While the pointer is over the list, the order does not change either, so a row does not move as you click it.

**Search the whole original…** in the list opens the **Pair with** dialog, which searches every symbol of the mapping by name, takes an address in the original, and finds similar code anywhere in the original. The Project page's **No pair** tab opens this dialog directly, because its rows come from every object.

When a function loses its pair, for example after you rename it in your source and build, the Symbol page shows the pair list for the original function at once, with your object's new names at the top. Nothing is paired until you choose: here the list opened by itself, so the first click on a row selects it and a second click, or a double-click, pairs. To give the original function your new name instead, select the row and choose **Pair and rename original**.

A mapping edit can break a pair too: when you rename the original symbol and nothing in the mapping pairs your object's function with the new name, the page shows the same list once the object is compared again. Until then the last diff stays on the page under its banner. **Undo** of the rename brings the diff back.

You can also select your object's symbol, enter the original symbol's stable ID in the **Symbol** field of **Options…** and press Enter. **Pair these two symbols**, in the **Compare** and **Mapping** menus, saves the current two as a pair. A pair is a project edit: Undo and Redo cover it, and Save writes it.

To find likely partners for many functions at once, see [Placing rebuilt code](compare-placing-code.md).

## Copy rows

- **Ctrl+C** copies both sides of the selected row.
- **Edit > Copy bytes**, also on the row's right-click menu, copies the instruction's bytes as hex, such as `83 EC 18`, from the side you clicked.
- **Edit > Copy address** copies the instruction's address in the original, such as `0x45a1b0`. On your object's side it copies the offset in the object's section, because the object is not linked yet.
- **Copy as unified diff** (**Ctrl+Shift+C**) copies the displayed rows as a unified diff, for an issue or a chat message. Differing rows become `-` and `+` lines with three rows of context. Equal rows are context even when their offsets moved. Each hunk header ends with the target offset of its first row.

## Use the other controls

The two-column table has one header above it. Everything else opens when you ask for it:

- **Options…** (Ctrl+,) sets your object, the paired symbol and object, the comparison criteria, the padding policy and the project defaults. See [Criteria](compare-scores.md#choose-the-criteria) and [Padding policy](compare-scores.md#choose-a-padding-policy).
- **View > Details** (Ctrl+D) opens a pane with the full status, data statistics and an explanation of the selected row. It also lists problems with the inputs as soon as a comparison arrives. Details is a dock: drag it out, or use its float button, to have it open beside the window.
- **Edit > Copy ID** copies the stable IDs of the comparison. Otherwise IDs and hashes appear only in Details and tooltips.
- **View > Show raw symbol names** switches the header and lists between readable and raw names. It changes only the display. Table rows always show raw names.

To change the colours of every window, see [Theme](project-settings.md#theme).

[Comparing objects and symbols](compare-objects.md) · [Fixing differences](compare-fixing.md) · [Documentation index](../index.md)
