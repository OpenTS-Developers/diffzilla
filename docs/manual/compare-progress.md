# Tracking progress

diffzilla reports how far along your decompilation is with the same figures [objdiff](../reference/glossary.md#objdiff) uses, and says separately how sure each figure is. You'll find them on the Project page, in the mapper's lists and **Objects** panel, and on the Linked exe page.

![The Project page shows code and data scores, the object tree, and a treemap.](../images/comparison-project.png)

## Read the progress figures

Reports and windows answer two separate questions about functions.

**How far along?** These follow objdiff's three figures, from every score that was measured:

```text
Code fuzzy 92.40% · Code exact 61.75% · Functions exact 250 of 420
```

- **Code fuzzy** is how much of the code matches, weighted by function size.
- **Code exact** is how much of the code is in exact functions: functions at 100% with nothing left to check.
- **Functions exact** counts the exact functions.

A function at 100% counts as exact only when nothing is left to check. Compiler-numbered cleanups count toward the code, and not as functions. On the Project page, the headline adds **Data**: the equal bytes in all named program data, including data that isn't in any object, and how many data symbols are exact. Its tooltip says what each figure counts: the code figures cover all named program code, **Functions exact** includes functions that aren't in any object, and libraries and code made by the linker have separate figures.

**How sure?** The line under the figures says how sure they are. It never lowers them:

```text
250 exact · 60 may change
```

- **exact** counts the functions at 100% with nothing left to check, the same number as **Functions exact**.
- **may change** counts the functions whose score can still change, because a size is unconfirmed or the comparison stopped short. See [What a may change chip means](compare-scores.md#what-a-may-change-chip-means).

An object that nothing could score is listed apart, not counted as zero.

You'll find these figures in the Project page's headline and **Objects** tab, the mapper's **Objects** panel and each of its rows, and the Linked exe page's summary.

## Show match scores in the mapper

The mapper can show the same scores beside its own lists. Choose **View > Refresh match scores**. It compares every object already on disk in the saved objects folder, in the background.

- The **Symbols** list gains a **Match** column with each symbol's strict score, cut to two decimals. A symbol with several results (aliases, folded copies or several objects) shows its worst one, and the tooltip gives its state. A dash means the symbol was compared but has no score, for example because its object is missing.
- The **Modules** list gains an **Exact** column: exact symbols out of all compared symbols of the module's objects, with exact objects in the tooltip.
- A symbol with a recorded generated role, such as a function's static local or exception data, counts with its owner. The owner counts as matched only when its generated symbols match too. See [Mapping code and data](map-code-and-data.md).
- Scores from before a later mapping edit are greyed out until the next refresh.
- While scores are shown, **View > Refresh match scores after edits** starts a refresh after mapping edits, unless [open-object refresh](compare-fixing.md#refresh-only-the-open-object) is on. It's on by default. A newer edit cancels a running refresh, and the objects it already finished are still available.

The comparison workspace shows the same kind of score: comparing a symbol on the Symbol page also scores its whole object in the background, so the object's list and the header agree.

The last report is saved on this machine and comes back when you open the project again, greyed if the mapping changed. Refresh before relying on it. Where it's saved and what is reused is in [Saved reports and caches](../reference/comparison-workspace.md#saved-reports-and-caches).

## See what a build changed

Each refresh also says what changed since the previous one, including one from an earlier session: how many symbols became or stopped being exact matches, improved, regressed, appeared or disappeared. Refresh once before a build and once after to see what the build changed.

## Objects panel

**View > Panels > Objects** in the mapper shows one row per object. The Project page's **Objects** tab has the same columns.

| Column | Shows |
|---|---|
| **Object**, **Module** | The object and its module. |
| **State** | **exact**, **differs**, **comparison unfinished**, **not-built** when no object was found, or **library**. |
| **Code fuzzy**, **Code exact**, **Functions exact**, **May change** | The [progress figures](#read-the-progress-figures) for this object. |
| **Data**, **Bytes** | The data score and the byte count. |

- A row's strict score and exact symbols are on its **Code fuzzy** tooltip. The line above the table gives totals, and its tooltip has the project's strict score. Data scores are weighted by the object's data bytes plus data found only in your object.
- Click a column header to sort. Double-click an object to go to its module's first allocation.
- **Refresh** compares again. **Export match report…** saves the report as JSON.

## Mark an object done

Right-click an object in the workspace tree and choose **Mark object done** when nothing is left to do in it. The object shows a check mark and reports include the flag. It's a project edit, so Save and Undo apply. Scores don't change.

## From the command line

**View > Refresh match scores** is the same comparison as `diffzilla diff PROJECT --image EXE --all --rebuilt-root ROOT`, and **Export match report…** writes the same file as `diffzilla diff ... --format json --report`. A threshold set with `--fail-under` checks the strict or code-only score, not the figures on this page. See [Report values](../reference/comparison-scores.md#progress-figures) and [The diff command](../reference/diff-command.md).

[Comparing the whole project](compare-project.md) · [How scores work](compare-scores.md) · [Documentation index](../index.md)
