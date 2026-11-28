# Importing a names list

Import a names list when you know the names of many addresses in the original, for example from a disassembler or from notes. You can add new names and choose individual existing names to replace. The import does not assign modules or change the bytes of the original.

## Write the names list

A names list is a CSV text file in UTF-8. Each row is `address,name[,size][,kind]`:

- **address** is a virtual address in hex, with or without `0x`. It is not an RVA: add the image base to an RVA first.
- **name** is the linkage name, copied as written. Put a name that has commas in double quotes.
- **size** is optional, in decimal or with `0x` in hex. It is stored for data only; a size on a function row is ignored.
- **kind** is optional: `function` or `data`. Without it, a row in an executable section is a function and any other row is data.

An optional header row gives the columns in any order. The review lists any unrecognized columns and ignores them. Blank lines and lines that start with `#` are skipped in a plain list. A names list exported from a comparison can also include checks for the mapping and the objects; leave those fields in the file.

```text
address,name,size,kind
0x401000,_main,,function
0x401080,_util_init,,function
0x40a000,_g_count,4,data
```

## Import it in the mapper

1. Open the project and make sure its original executable is attached (**File > Choose executable…**). The import is not available without it.
2. Choose **File > Import names list…**. A project with no modules also shows an **Import names list…** button at the top of the mapper, and the Summary of the comparison workspace shows one when the objects folder is set and the mapping has no names yet.
3. Choose the CSV file. The **Import names list** window reads it and shows what would change. Nothing is written yet.
4. Read the summary and the table. Existing names stay as they are by default. To replace one, check the **Address**, **Current name** and **CSV name** against the original, then tick **Replace** on that row. A plain CSV suggests names at addresses; it does not prove what those addresses contain. A tick in the file does not select a replacement in this window.
5. Choose **Apply to mapping** to add new names and make the selected replacements, or **Cancel** to leave the mapping as it was.
6. Save the project (**File > Save**) to write the change to disk.

The import is one change in the mapping, so **Edit > Undo** reverses both additions and replacements before you save. If the mapping changes while the window is open, **Apply to mapping** is disabled. If the CSV changes or any applicable comparison checks fail after review, the import refuses the old review. Open the names list again before applying.

## What the review shows

The summary counts additions, names already in the mapping, sizes to add, skipped rows and, when replacements are available, the number selected.

The table puts available replacements and skipped rows first. It shows every replacement you can make, but only the first 20 new names. **Result** reads:

- **Leave existing name unchanged** or **Replace existing name**: the address has one existing name and can take the CSV name. The **Replace** box starts unchecked.
- **Add to the mapping**: a new name at that address.
- **Add size: N bytes**: the mapping already has this data name at this address, without a size.
- **Already in the mapping**: nothing changes for this row.
- **Skipped:** followed by the reason. Skipped rows are left out of the import.

The review refuses a replacement if, for example, several symbols share the address, the proposed name is already used or appears at another address in the CSV, or the CSV explicitly gives a different kind. An observed alias of another mapped symbol can also block a replacement, as can a reviewed pairing, replicated group or verification record. Review changes that require an updated proof outside the names list. An address inside a symbol is not the same as its start.

**Technical details** shows the counts, warnings and notes, every skipped row with its reason, selected replacements, sizes to add and the first 20 names to add.

Relocations that point at an address getting a new symbol can be redirected to that symbol. A replacement changes only the existing symbol's linkage name; it ignores the CSV size and does not move the symbol or change its size, kind, type, aliases or relocations.

## A list for another executable

When the list has at least 20 function rows, the import checks how many of those addresses are called, stored or exported anywhere in the original. If fewer than one in five are, the window shows a warning that starts "The names list may be for another executable" and gives the line numbers it did not find. If fewer than half are, **Technical details** has a note that starts "Check that the names list is for this executable".

Read that warning before you choose **Apply to mapping**: applying counts as your confirmation that the list is for this executable. On the command line, `names-list --apply` writes nothing in this case unless you add `--confirm-uncalled-functions`.

If the whole file cannot be read, for example because it is UTF-16 text or has no readable row, the window says that the file could not be imported and gives the details. Fix the file and import it again.

## After the import

The new names have no module. To give them one, compare your objects with the original and use Create module (see [the comparison workspace](diffing.md)), or assign the bytes by hand in the [editor](editor.md). Run **Check mapping**, then [Save](saving.md).

For the same import from a script, see `names-list` in [Command line](command-line.md#import-a-names-list). For service clients, see [Automation](automation.md). Return to the [documentation index](../index.md).
