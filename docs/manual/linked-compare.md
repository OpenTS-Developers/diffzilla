# Comparing linked executables

Compare the executable your real build links with the original, to see every byte that still stands between you and an identical file. The **Linked exe** page reads your existing build outputs. It doesn't change compiler or linker flags, and it doesn't need a makefile, NMAKE or a particular compiler.

Before you start: open a mapping and attach its verified original executable. See [Getting started](getting-started.md).

![The Linked exe page lists size changes, same-size code differences, and unexplained bytes on the To do tab.](../images/comparison-linked.png)

## Open the Linked exe page

1. In the mapper, choose **View > Compare linked exe** (Ctrl+3). The comparison workspace opens at its **Linked exe** page.
2. Choose **Inputs…**. The **Linked inputs** window opens.
3. Next to **Linked exe**, choose **Choose…** and select the executable your project's build wrote.
4. Optionally, choose the **Linker map (optional)**, the **Objects list (JSON)** and the **Resources list (JSON, optional)**. You need the map and the objects list for object and symbol scores. See [Adding a MAP and an objects list](linked-map-and-objects.md).
5. Select **Refresh** (F5).

The page reads the files and starts with the [To do](linked-todo.md) tab. Without a map or objects list, it still compares the bytes and headers of the two files.

While the comparison runs, a line with a bar takes the status line's place at the bottom of the window, on every tab. It says what is being read or compared, such as "Reading objects: 12 of 68" or "Comparing object 3 of 68: connect". While objects are compared, the **Objects** and **Code / data** tabs show new results up to ten times a second, not after each object. When the run ends, the status line returns.

The paths in **Inputs…** change only this comparison. To set them for the whole project, choose **Settings…** in the same window. The paths are under **Linked exe** in the Settings window.

## Linked inputs window

**Build outputs** has one path for each input. **What was read** lists the linked exe, its map and the lists after each refresh, with the state of each file (**read**, **refused**, **blocked** or **not selected**), its path and any problem found. An objects list is **blocked** when the map is missing or refused, and **(limit)** after a state means the file passed a size or memory limit. Right-click the header to show the known SHA-256.

When an input is wrong, fix the file and press F5 to read it again. What a bad input still leaves available:

- A linker map that doesn't match the linked exe blocks the objects list.
- A bad objects list, object or object binding turns off the object and symbol results that depend on it. The file and header results are still there.
- A hash shown for the objects list doesn't mean its objects passed their checks.

The linked exe itself must always be a valid PE image. The [linked comparison reference](../reference/linked-comparison.md#inputs) lists every state and what it blocks.

## Read the result

The line beside **Compare against** gives one verdict, such as "differs from the original", the number of things to do and the headline scores. Chips mark anything unfinished or unavailable, such as **may change**. **View > Details** opens a pane with the input hashes, the mapped report, and the explanation of the current symbol and row.

The page shows four results separately, and none of them stands in for another. A symbol score of 100% doesn't make the file identical.

| Result | What it compares |
|---|---|
| **Raw file** | Every byte of the two files, including headers, debug information and overlays. Only this result says whether the file is byte-identical. |
| **Raw same-RVA image** | The bytes at each loaded address. |
| **Masked file** | The raw file again, leaving out what your masks and PE rules exclude. See [Excluding reviewed differences](linked-masks.md). |
| **Symbolic mapped definitions** | Each mapped symbol against its bytes in the linked exe. Needs the map and objects list. |

The [linked comparison reference](../reference/linked-comparison.md#results) says what each result covers and what it doesn't claim.

## Use the tabs

| Tab | Use it to | Guide |
|---|---|---|
| **To do** | See the differences grouped by cause, in the order to fix them. | [Finding what stops a byte-identical file](linked-todo.md) |
| **Objects** | Follow progress object by object. | [Comparing objects and symbols in the linked exe](linked-symbols.md) |
| **Code / data** | Find a symbol and compare its original bytes with its linked bytes. | [Comparing objects and symbols in the linked exe](linked-symbols.md) |
| **Whole image** | Read the two files part by part, with what each byte difference is. | [Finding what stops a byte-identical file](linked-todo.md#whole-image-tab) |
| **Imports** | Compare the import tables. | [Checking imports and resources](linked-imports-resources.md) |
| **Resources** | Compare the resources, and trace them back to RES files. | [Checking imports and resources](linked-imports-resources.md#resources-tab) |
| **Headers** | See the header and record fields that differ, and what each PE rule found. | [Finding what stops a byte-identical file](linked-todo.md#headers-tab) |
| **Sections** | Compare the section table. | [Finding what stops a byte-identical file](linked-todo.md#sections-tab) |

## Choose what you compare against

**Compare against** chooses which mapping the symbol results use:

- **Applied mapping** uses your mapping as last applied, including edits you haven't saved.
- **Saved mapping** uses the mapping as last saved.

The file results are the same either way. You can save project defaults only while **Applied mapping** is chosen.

## Linked exe options window

Choose **Options…** (Ctrl+,) to set:

- the **PE rule masks** and **Ignore masks**, described in [Excluding reviewed differences](linked-masks.md),
- the relocation criteria and **Padding**, which work as on the other comparison pages (see the [comparison scores reference](../reference/comparison-scores.md)),
- **Include related output files**, which adds owned ranges and padding findings to the symbol list.

**Compare > Set as project default** saves the current choices for the whole project. See [Save the settings as project defaults](linked-masks.md#save-the-settings-as-project-defaults).

## When the page reads the files again

Press F5 after each build to read the new outputs. Mapping edits, source changes and view choices reuse the files already read, including any refusal they had. When you come back to diffzilla, the page checks the inputs and reads them again only if they changed. A comparison that has started goes on while another application has focus, and nothing new starts until you return. When a build you approved in diffzilla starts, the page stops its reads and comparisons. After the build, the page has to read the outputs again.

Each refresh compares every mapped symbol again. The original doesn't change between builds, so what the page read from it for each symbol (its bytes, fields and extent) is used again on the next refresh, as long as the mapping is the same revision. The linked side of every symbol is always read and compared again. The first comparison after you open the page, and the first one after any mapping edit, reads the original again for every symbol.

**Full comparison** (Shift+F5), beside **Refresh**, reads the outputs again and also reads the original again for every symbol, as the command line does. The scores are the same either way; use it when you want a run that reuses nothing from before.

The status line at the bottom says which kind of run you are looking at: "Full comparison: the original was read again for every symbol", or "Every symbol compared now; for 6035 of 6035 the original was read by an earlier run with this mapping". It ends with the time of the last full comparison.

When F5 finds the exe, MAP, lists, objects, type PDBs, mapping and options all the same as for the results on screen, it doesn't compare again: it shows those results, and the status line says "Nothing changed since the last comparison at 14:32." This takes a few seconds instead of a whole comparison. The [reference](../reference/linked-comparison.md#nothing-changed) lists what is checked.

While this page is in front, or still comparing, the **Project** page starts no comparison of its own. A change it notices in the meantime marks its scores out of date, and its comparison starts when you leave this page or when this page's comparison finishes.

Out-of-date results are marked as such. They can't navigate or save defaults. The [reference](../reference/linked-comparison.md#when-the-page-reads-its-inputs) lists every trigger.

The page compares files you choose and never runs them. It changes no mapping data.

## From the command line

`diffzilla diff --mode linked` makes the same comparison and writes a text, JSON or To do report. See [Comparing linked executables from the command line](linked-command-line.md) and the [CLI reference](../reference/cli.md).

[Comparing objects and symbols](compare-objects.md) · [Finding what stops a byte-identical file](linked-todo.md) · [Documentation index](../index.md)
