# Fixing differences

A difference has one of two causes: the mapping describes the original wrongly, or your source compiles to something else. You fix the first kind in diffzilla, from the row that shows it. For the second kind you change your source, rebuild, and compare again.

![The Symbol page compares the original function on the left with the rebuilt object on the right. Differing rows are marked in the gutter.](../images/comparison-symbol.png)

Every fix described here is one mapping edit. **Undo** (Ctrl+Z) and **Redo** (Ctrl+Y) reverse it, and nothing is written until you **Save** (Ctrl+S). No action changes the executable or your object. Mapping actions are off while the workspace compares a saved mapping or an export package; switch the source to **Applied mapping** first.

## Is it the mapping or the source?

- A row with `M` in the gutter differs because of the mapping. Fix it from the row, as described below.
- On the Project page's **All symbols** tab, right-click the header to show **Match, excusing mapping**. When it's higher than **Match**, a mapping reference could explain some of the differences. Review each such cause: it's a suggestion, and doesn't prove that the mapping or the source is right. See [Strict and code-only scores](compare-scores.md#strict-and-code-only-scores).
- A row that reads the same on both sides and still differs is encoded differently. Turn on **View > Show bytes** (Ctrl+B) to see which bytes differ.
- Other differences come from what your source compiles to. Change the source, then [rebuild and refresh](#rebuild-and-refresh).

## Look at the original in the mapper

- **Ctrl+M** or **Show instruction in mapper** brings the mapper forward at the start of the selected original instruction. On a data row the action is called **Show original bytes in mapper**.
- **Show target in mapper** goes to the address the row refers to, when the original gives one. If the row has several possible targets, right-click the original operand you want.
- **View > Follow rows** updates the mapper's selection as you move through rows, without raising its window.

## Fix the mapping from a row

The **Mapping** menu offers these actions. The relocation actions are also on the row's right-click menu. **Rename** and **Add the missing references…** are in the **Mapping** menu only, because they act on the whole symbol, not on a row.

| Action | What it does |
|---|---|
| **Rename NAME in the mapping…** | Changes the raw linkage name of the original symbol. NAME is the symbol's name, shortened in the middle when it's long. |
| **Restore relocation** | Restores a relocation on this row that was struck out. When the row has several, choose the one to restore. |
| **Change relocation target…** | Points an accepted field at another symbol ID or `anchor:CONTRIBUTION_ID`. The addend changes so the destination address doesn't change. |
| **Add the missing references…** | Adds the references the mapping lacks, where the original's bytes point where your relocation points. See [Add the missing references](#add-the-missing-references). |
| **Mark relocation as weak…** | Appears when your object has a COFF weak field opposite a mapped field. Records the weak reference and its fallback. See [Record weak references](#record-weak-references). |
| **Mark relocation as not weak…** | Records that the relocation isn't weak, so no weak decision applies to it. The target and addend don't change. See [Mark a relocation as not weak](#mark-a-relocation-as-not-weak). |
| **Pair with…** | Pairs the symbol with a differently named one. See [Pair symbols whose names differ](compare-symbols.md#pair-symbols-whose-names-differ). |
| **Mask these bytes…** | Leaves out bytes that can't match. See [Mask bytes that can't match](#mask-bytes-that-cant-match). |

### Add the missing references

In image mode, a field your object relocates and the mapping has no reference for is read from the original's bytes. Its target is drawn in amber with a dotted underline, and its tooltip says **Read from the original's bytes. The mapping has no reference here.** Such a field never matches, so a table of pointers can score 50% with the same name on every row.

1. Choose **Mapping > Add the missing references…**. It's available when the open symbol has such fields.
2. Review the list. It gives each reference to add as `+OFFSET → TARGET`, and each one left out with the reason. A reference is added only when the original's bytes point exactly at the symbol your relocation points at, with the same addend.
3. Choose **Add N references**. They're added as one change, which **Undo** removes, and the page compares again.

[`diffzilla missing-references`](../reference/cli-mapping.md#missing-references) does the same from the command line.

If a row reports **Grouped section differs**, the mapping is missing a grouped section name such as `.CRT$XCU`. Add it with a [`grouped-section`](../reference/edit-requests.md#grouped-section-names) edit; see [Grouped sections](../reference/comparison-evidence.md#grouped-sections).

## Create a module from your object

When the mapping has no module for one of your objects, **Create module** writes one and gives it the object's paired symbols. COMDATs and names that aren't unique are left out. For an object that already has a module, **Add to module** adds the symbols the module doesn't own yet, and the relocations your object proves in data the module owns.

1. Compare your objects (**Compare everything** on the Project page), then open the object on the **Object** page. A page for an object with no module says so, for example "This object has no module yet. Its 12 paired symbols are paired by name."
2. Press **Create module…** on the Object page. The same command is on the object's right-click menu in the tree, and in the Symbol page's **Mapping** menu when the symbol's object has no module. For an object with a module, the button reads **Add 3 symbols to module util…** or similar, and the row menus have **Add to module…**.
3. The review lists each symbol under the module name: **Name in the mapping**, **Name in your object**, the match **Before** and **After**, and a **Reason**. The module is named after the object's path without its extension, such as `util` for `util.obj`. If a module with that name exists, the note above the table gives the new name.

   Tick the rows to add. A greyed row can't be added, and its reason says why, for example a symbol you marked **Not in the original**. A row whose match would drop starts unticked. While another object is missing, still being written or unreadable, variables, statics and constants start unticked too, because that object can own them; build it and compare again. Rows under a data symbol are relocations your object proves; tick them to store them.
4. Read the line under the table. It counts the ticked rows, the pointers that are left as numbers and the relocations already in the mapping. A pointer left as a number is exported with the original's bytes.
5. Press **Create module with N symbols** (or **Add … to module …**). **Save** writes it.

If another dialog blocks the workspace, or the comparison window isn't active, the review waits. When you return, click **Open module review…** in the status bar.

**Create module** can also add a fixed-value symbol and a reference to it for a supported DIR32 relocation; see [absolute references](../reference/mapping-records.md#absolute-reference-feature).

## Mask bytes that can't match

A mask leaves bytes you've decided not to match out of the effective score, and records your reason. The raw score is still shown beside it.

1. Select a row or cell with bytes and choose **Mapping > Mask these bytes…**.
2. The dialog suggests the span from the first through the last differing byte in that row. Check the range, the side and the kind, and enter the required reason.
3. Apply. Large ranges ask you to confirm with a checkbox.

Masked tokens are dimmed and masked rows have a marker. The status shows the raw score, the effective score with masks, and how many bytes each side leaves out. **Compare > Masks…** lists every saved mask so you can edit or remove one. **Ignore masks** in **Options…** compares without them until you clear it, without changing the project; **Set as project default** leaves it out. To change the project's mask policy, use **Ignore masks** under **Comparison defaults** in [Settings](project-settings.md#settings-window).

A mask reported **no longer needed in this comparison** can be removed; diffzilla never removes one by itself. All mask rules are in [Masks](../reference/comparison-workspace.md#masks).

## Record weak references

A weak reference in your object has a fallback that the linker uses when nothing else defines the symbol. The mapping can record that a relocation in the original is weak, or that it isn't. None of these actions decides where the final link points. The rules behind them are in [Weak references](../reference/comparison-evidence.md#weak-references).

### Mark a relocation as weak

1. On the Symbol page, select the row and choose **Mapping > Mark relocation as weak…**. The action appears when your object has a COFF weak field opposite an accepted mapped field.
2. Check **Mapped field** and **Weak field in your object**, and enter the **Mapped fallback ID**. Leave it blank to use the current weak fallback. For a copied function, choose under **Scope** whether the decision applies to this copy or is the default for the copy in the object.
3. Read **Review summary** and **Contextual effects**. The dialog prepares a review when it opens; press **Prepare review** after you change a field.
4. Press **Apply to mapping**.

### Mark a relocation as not weak

1. Select the row and choose **Mapping > Mark relocation as not weak…**. You can also select a record in **Mapping > Stored weak decisions…** and press **Mark relocation as not weak…** there.
2. Choose what the decision applies to: the mapping field, the default for a copy, or one copy.
3. Press **Prepare review**, then read the **Review summary**, **Contextual effects** and **Verification changes** tabs.
4. Press **Apply to mapping**.

### Remove a stored weak decision

1. Make sure the source is **Applied mapping** and the original image is attached.
2. Choose **Mapping > Stored weak decisions…** on the Symbol or Object page. The dialog lists the decisions of the object shown in **Options…**.
3. Filter the table if you need to, and select one record.
4. Press **Prepare removal review**, then read the **Effective decisions**, **Removed records**, **Verification changes** and **Review summary** tabs. To remove a declaration that other records depend on, tick **Also remove dependent stored projections** first.
5. Press **Apply removal to mapping**.

### Create or update a weak declaration

1. Choose **Mapping > Review weak declaration…**. To start from a declaration in your object, choose **Mapping > Weak declarations in this object…**, select it and press **Review declaration…**.
2. Under **Mapping action**, choose **Create a new declaration** or one of the **Update** entries.
3. Select or enter the **Mapped fallback ID**.
4. Press **Prepare review**, then read **Summary**, **Contextual effects**, **Original fields** and **Verification changes**.
5. Press **Apply mapping edit**.

## If something changes during a review

A review shows the mapping, the comparison and the object as they were when it opened. If any of them changes while it's open, diffzilla discards the review and you start again. This is true of module, mask, weak-reference and allocation reviews. A module review closes, the workspace says so, and **Review again…** starts a new one. If the object's comparison is out of date, compare the object again first with **Compare this object again** on its right-click menu in the tree.

## Rebuild and refresh

After a source change, rebuild the object and compare again.

- **Build** in the workspace header, **Build > Build the open object** or **F7** builds the open object; **Ctrl+F7** runs **Build everything**. **Build > Build panel…** shows the panel. The panel opens by itself when no command is set yet, or when a build fails, unless the **Symbol** page is in front and shows the build's error line. See [Building from the comparison workspace](build-from-workspace.md).
- **Build > Open source file** (**Ctrl+E**) opens your object's source file in the program Windows uses for its type. The status bar gives the selected row's source line, when your object has line records. Line records have no file name, so for code from a header the line is in that header. A row only in the original has no line. The file comes from the object's **Source file** and the source folder in Settings.
- If you build outside diffzilla, press **F5** or switch back to the diffzilla window.

diffzilla doesn't read objects all the time. When your object changes on disk, the Symbol page shows an **object changed** chip, the Project page says **objects changed** and the Linked exe page **inputs changed**. Nothing is read until you press F5 or come back to the window. If another program is running `cl.exe` or `link.exe`, the pages say **Waiting for the compile to finish** and read when it ends; F5 reads at once. The full rules are in [When objects are read](../reference/comparison-workspace.md#when-objects-are-read).

The status bar always shows when the compared object was written, read along with the object. After a rebuild it also shows what the build did to this symbol's score, such as `77.43% → 81.20%` or `score unchanged`. Two chips report a build that changed nothing:

- **stale**: the comparison is out of date, and the tooltip says why. After a failed build, the banner above the rows shows the build's first error. **Open** *file:line* opens that file, **Show build output** opens the build panel and **Copy log** copies the output.
- **object unchanged**: the build finished without changing this object. Either nothing needed compiling or the build wrote somewhere else.

When the open object is the one that changed, diffzilla compares it first and shows its new scores, then compares the rest of the project in the background. The Project page totals update when that finishes. A Linked exe comparison does not delay the open object; only the rest of the project waits for it.

While a comparison runs, the Symbol page still shows the last one and says when it was made, for example **Shown: the comparison from 14:32:05.** The open function is also compared on its own at once. Until its object's comparison replaces that result, the banner reads **Provisional: this function compared alone at 14:32:06. Comparing the whole object…**. When the two agree, only the banner changes. **Rename original symbol…**, **Pair these two symbols** and **Apply names in the mapping…** stay available while the object's comparison runs.

A refresh leaves the symbol list and the instructions where you were: the row at the top stays at the top, and the selected instruction stays selected. Only a function you open starts at its first difference. The rows of the Object page stay in place the same way.

A rebuild can move a function within its object. The Symbol page then finds it again by name, so it stays open. If your object no longer has the function, the page lists the symbols it can pair with instead.

A failed build often deletes the object. The Symbol page then goes on showing the last diff, at the same row, and the banner says that the diff is from before the build. The same happens when the build is cancelled, or when the object is deleted, still being written or unreadable. Until the object can be read again, you cannot change the mapping from the old diff. The next good build updates the diff in place.

The tree, the Object page and the Project page also show the last scores of a missing object, marked out of date. The project totals follow the other objects and include these last scores; the Project page says how many objects are missing. Click the open function on the Object page to go back to its diff. The other functions of a missing object cannot be opened until you build it again.

When you delete an object on purpose, press **F5** on the Project page to remove it from the scores. Two kinds of missing object are not removed: the one whose diff is open, and those that the last failed build deleted. Open another function, or build without errors, and press **F5** again.

When a good build moves the open function to another object and deletes the old one, the banner says which object has the function now. **Open in** *object* opens it there.

A locked, partial or unsupported object leaves the previous comparison in place, marked stale, with the error shown.

To rebuild whenever a source file changes, turn on **Build when a source file changes** in the build panel; see [Rebuilding when a source file changes](build-on-source-change.md).

### Refresh only the open object

When you work on one object at a time, turn on **View > Automatically refresh only the open object** in the comparison workspace. diffzilla then compares only the open object when it's affected. Other affected objects show their last results, marked out of date, until you open them or run **Compare everything** on the Project page. An object you open is still up to date when you open another, until it is rebuilt or the mapping changes; opening it again does not compare it again.

While this option is on, the mapper pauses its own automatic **Match** updates. **View > Refresh match scores** in the mapper still compares every object when you ask. The defaults of this and the other refresh options are in [When results refresh](../reference/comparison-workspace.md#when-results-refresh).

## From the command line

The `create-module` command has the same steps as **Create module**. See [Working from the command line](script-command-line.md).

[Comparing objects and symbols](compare-objects.md) · [Reading a symbol comparison](compare-symbols.md) · [Documentation index](../index.md)
