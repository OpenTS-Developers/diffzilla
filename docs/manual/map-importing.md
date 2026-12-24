# Importing a names list

Import a names list when you know the names of many addresses in the original, for example from a disassembler or from your notes. If you have no names, [your objects can give them](map-without-names.md). You can add new names and pick existing names to replace. The import doesn't assign modules or change the bytes of the original.

## Write the names list

A names list is a CSV text file in UTF-8. Each row is `address,name[,size][,kind]`, and a header row can add two more columns:

- **address** is a virtual address in hex, with or without `0x`. It isn't an RVA: add the image base to an RVA first.
- **name** is the linkage name, copied as written. Put a name that contains commas in double quotes.
- **size** is optional, in decimal or in hex with `0x`. It is stored for data only; a size on a function row is ignored.
- **kind** is optional: `function` or `data`. Without it, a row in an executable section is a function and any other row is data.
- **binding** is optional: `external`, or `local` for a static. Without it, a new name is external.
- **second_name_of** is optional: the name that the address already has, when this row gives it another one.

An optional header row gives the columns in any order. The review lists any columns it doesn't recognize and ignores them. In a plain list, blank lines and lines that start with `#` are skipped. A names list exported from a comparison can also contain checks for the mapping and the objects; leave those fields in the file.

```text
address,name,size,kind
0x401000,_main,,function
0x401080,_util_init,,function
0x40a000,_g_count,4,data
```

## Use the names in a Watcom executable

Some programs were released with the linker's debug information still in the file. When the original was linked with Watcom's WLINK, it can have the name and address of thousands of functions and variables. Choose the original itself in the steps below in place of a CSV file. The review and the rules are the same. **Line** is then the number of the symbol in the debug information.

Check two things after the import. When several names share an address, all of them are skipped: they are aliases, and you can add them with the **second_name_of** column. A table inside the code segment has the linker's mark for code, so it is added as a function.

Statics are added as statics, because the linker marks them. If the mapping already has one of them as an external name, for example from a list without **binding**, the import corrects its binding when no module owns it. For a symbol in a module, change **Binding** in the mapper.

If the executable has no such information, the window says so.

## Import it in the mapper

1. Open the project and attach its original executable (**File > Choose executable…**). The import isn't available without it.
2. Choose **File > Import names list…**. A project with no modules also shows an **Import names list…** button at the top of the mapper. The comparison workspace's **Summary** shows one when the objects folder is set and the mapping has no names yet.
3. Choose the CSV file, or the original executable if it has [Watcom debug information](#use-the-names-in-a-watcom-executable). The **Import names list** window reads it and shows what would change. Nothing is written yet.
4. Read the summary and the table. Existing names are left as they are by default. To replace one, check the **Address**, **Current name** and **CSV name** against the original, then tick **Replace** on that row. A plain CSV suggests names for addresses; it doesn't prove what those addresses contain. A tick in the file doesn't select a replacement in this window.
5. Choose **Apply to mapping** to add the new names and make the replacements you ticked, or **Cancel** to leave the mapping as it was.
6. Save the project (**File > Save**) to write the change to disk.

The import is one change in the mapping, so **Edit > Undo** reverses both the additions and the replacements, before or after you save.

If something changes while the window is open:

- **The mapping changes:** **Apply to mapping** is turned off.
- **The CSV file changes, or a comparison check in the file fails after the review:** the import refuses the old review.

In either case, open the names list again before you apply it.

## Read the review

The summary counts the names to add, the names already in the mapping, the sizes to add, the skipped rows and, when replacements are possible, how many you've selected.

The table lists the possible replacements and the skipped rows first. It shows every replacement you can make, but only the first 20 new names. The **Result** column reads:

- **Leave existing name unchanged** or **Replace existing name:** the address has one existing name and can take the CSV name. The **Replace** box starts unticked.
- **Add to the mapping:** a new name at that address.
- **Add size: N bytes:** the mapping already has this data name at this address, without a size.
- **Change to static** or **Change to external:** the mapping has the name with the other binding, and no module owns it.
- **Add as a second name of X:** the address gets this name as well.
- **Already in the mapping:** nothing changes for this row.
- **Skipped:** followed by the reason. Skipped rows are left out of the import.

The review refuses a replacement when, for example:

- several symbols share the address;
- the proposed name is already used, or appears at another address in the CSV;
- the CSV gives a different kind in its kind column;
- an observed alias of another mapped symbol, a reviewed pairing, a replicated group or a verification record depends on the name. Those changes need an updated proof outside the names list.

An address inside a symbol isn't the same as its start.

**Technical details** shows the counts, warnings and notes, every skipped row with its reason, the replacements you selected, the sizes to add and the first 20 names to add.

Relocations that point at an address that gets a new symbol can be moved onto that symbol. A replacement changes only the existing symbol's linkage name. It ignores the CSV size and doesn't move the symbol or change its size, kind, type, aliases or relocations.

## Check that the list is for this executable

When the list has at least 20 function rows, the import checks how many of those addresses are called, stored or exported anywhere in the original.

- **Fewer than one in five:** the window shows a warning that starts "The names list may be for another executable" and gives the line numbers it didn't find.
- **Fewer than half:** **Technical details** has a note starting "Check that the names list is for this executable".

Read the warning before you choose **Apply to mapping**: applying counts as your confirmation that the list is for this executable.

If the file can't be read at all, for example because it is UTF-16 text or has no readable row, the window says the file couldn't be imported and gives the details. Choose another file, or correct this one and import it again. DOS and 16-bit executables aren't supported.

## After the import

The new names have no module. To give them one, compare your objects with the original and use **Create module…** (see [Fixing differences](compare-fixing.md)), or assign the bytes yourself as in [Mapping code and data](map-code-and-data.md). Then choose **Check mapping** and save; see [Checking, saving and undoing](project-saving.md).

## From the command line

The same import is the `names-list` command; see [Working from the command line](script-command-line.md) and the [CLI reference](../reference/cli-mapping.md#names-list). When the list may be for another executable, `names-list --apply` writes nothing unless you add `--confirm-uncalled-functions`. Service clients can import through [MCP](script-mcp.md).

[Mapping code and data](map-code-and-data.md) · [Checking, saving and undoing](project-saving.md) · [Documentation index](../index.md)
