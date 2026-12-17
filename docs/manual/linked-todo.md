# Finding what stops a byte-identical file

The **To do** tab lists what you still have to fix before the linked exe matches the original byte for byte, and accounts for every other differing byte. The **Whole image**, **Headers** and **Sections** tabs show the details behind each item.

Before you start: compare a linked exe as described in [Comparing linked executables](linked-compare.md). A [linker map and objects list](linked-map-and-objects.md) let the list name symbols and objects instead of bare addresses.

![The To do tab groups eight size changes, eight same-size code differences, three data differences and six unconfirmed fields, with 209 unexplained bytes below.](../images/comparison-linked.png)

## To do tab

1. Open the **To do** tab.
2. Work down **Moves things, in address order** first. A size change early in the file moves the code and data after it, so fix the first ones first.
3. Then work through **Code differs, same size** and **Data differs**, then **Imports** and **Link settings**.
4. Double-click a row to open it. A symbol opens on the **Code / data** tab, an import on **Imports**, a resource on **Resources**, a link setting or the entry point on **Headers**, a section layout change on **Sections**, and the relocation table or overlay on **Whole image**.

Each row gives the cause, the object or section it is in (**Where**), the size change and a detail such as "size differs, 78.26% match". Right-click the header to show the **Address** column.

Under **Imports**, **missing imports** and **extra imports** list the DLL functions only one file imports. When they don't import the same functions, the order items compare only the functions both files import. An import thunk whose IAT slot moved counts as a moved address when both slots import the same function, even when the original has no relocation table.

A size change is one item. Everything it pushes along is counted as shifted, not listed again. Runtime and library code is grouped under **Runtime and library**, apart from your own objects. **Unconfirmed** lists fields that can't be called right or wrong until they're placed. They don't count as things to fix.

Below the list:

- **Accounted for** sums up the differing bytes that a rule explains, such as moved addresses and shifted functions. Hover over it for every class and how many differing bytes were classified.
- **Unexplained bytes** counts the bytes no rule claimed. Choose **Open in Whole image** to go through them.
- **Final check** gives the **Raw file**, **Same-address** and **Masked** percentages. Only the raw file result says whether the file is byte-identical. Masks don't change that verdict.

When nothing is left, the list reads "Byte-identical: nothing left to do". The [reference](../reference/linked-comparison.md#to-do-report) lists every group and byte class.

## Whole image tab

The **Whole image** tab shows the original and the linked exe side by side, one part of the file at a time.

1. Choose a part of the file in the list at the top: the PE headers, a section, **Section padding**, the overlay, or **Raw ranges**. The tab opens on the first part that needs attention.
2. Use the previous and next difference buttons to move between differences. The tab shows where you are, such as "difference 3 of 12".
3. To see only bytes no rule could classify, turn on **Unexplained only**.
4. To see moved addresses, fill and bytes that follow from the layout as differences, turn on **Show accounted-for differences**. Until then they read as equal.

**Show in mapper** opens the original address of the current row. Headers and the overlay have no original address. **Raw ranges** lists the four results with their equal and total bytes, then each differing range of the files.

## Headers tab

The **Headers** tab lists the header fields that differ, then the decoded records that differ: Rich header entries, DOS stub chunks, debug directory and CodeView fields, base relocation blocks by page, and the overlay offset and size. A field that one file lacks shows `absent`. Fields that only follow from the layout sit in a collapsed group under the ones you need to fix. Double-click the group to open it.

The headers still show a field when a mask excludes its bytes from the masked result.

Below the fields, a second table lists what each PE rule and listed mask found on each side. See [Excluding reviewed differences](linked-masks.md).

## Sections tab

The **Sections** tab has one row per section, paired by name.

- Where the files differ, a cell shows both values, original first: `0x1800 → 0x1a00`.
- **Shift** shows how far the section starts from where it starts in the original, with a bar against the largest move.
- **Same address** and **First difference** compare initialized bytes and geometry at the section's own address in each file. They show one value per file when the two disagree.
- **Note** says when one file lacks the section, or when the geometry differs.
- Right-click the header for **Reserved bytes**, **File bytes past memory size** and **Equal / total bytes**.

A section that moved is compared at its new address. A changed file offset can still have matching bytes at the same address. **File bytes past memory size** is a size difference. It doesn't prove the bytes are padding.

**Ctrl+C** copies the selected row in the order the columns are shown. The [reference](../reference/linked-comparison.md#sections-tab) has the rules for overlapping spans, reserved-only sections and escaped names.

## From the command line

`--format todo` prints the same list as text. See [List what to fix](linked-command-line.md#list-what-to-fix).

[Comparing linked executables](linked-compare.md) · [Comparing objects and symbols in the linked exe](linked-symbols.md) · [Documentation index](../index.md)
