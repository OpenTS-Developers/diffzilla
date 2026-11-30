# Checking imports and resources

The **Imports** and **Resources** tabs compare the import tables and resources of the original and the linked exe, entry by entry, and say what differs: a missing entry, a different order or different bytes. None of their findings change the file results or symbol scores.

Before you start: compare a linked exe as described in [Comparing linked executables](linked-compare.md). Neither tab needs a map or objects list.

## Imports tab

The **Imports** tab shows both files side by side, one row per DLL, with the original on the left. Delay imports are marked **Delay**.

1. Open the **Imports** tab. One line says whether the import checks agree.
2. Look for coloured rows. A DLL that has an entry missing from the other file, out of order, in a different slot of its table or with a different hint opens by itself, and **Note** says what differs.
3. To find an import, type part of its name, ordinal, address or value in the filter box. The filter is case-sensitive, and the other entries of a matching DLL are still shown.
4. Choose **Show original IAT slot** to open the selected slot's address in the mapper.

DLLs and entries pair by name or ordinal. When a table moves, every slot's address moves with it. That alone only colours the addresses.

Open **All records** to see each file's records as read, with every check listed separately: lookup and IAT addresses, hints, raw values, raw IAT words and bound imports. Only the checks that disagree are listed until you ask for all of them. Select a record to see all its fields and names, in hex and in escaped form. **Unknown** means the bytes available can't settle that check.

**Ctrl+C** copies the selected row in the order the columns are shown. The [imports and resources reference](../reference/linked-imports-resources.md#imports) lists every check and limit.

## Resources tab

The **Resources** tab compares resources by their full key: type, name and language. Numeric IDs and names are separate.

1. Open the **Resources** tab. **By key** shows the original and linked address and size of each resource, with separate findings for content, placement, codepage and reserved fields.
2. Select a row to compare the first bytes of both payloads in hex. **??** marks bytes the file doesn't back.
3. Use the previous and next difference buttons, or **Ctrl+Up** and **Ctrl+Down** while the resource view has focus, to move between changed or unknown resources.
4. Choose **Show original payload** to open the original payload in the mapper.

The other tabs show the same resources in other ways:

- **Findings** lists each check separately, such as tree order, timestamps, payload bytes and placement. **Unknown** means there isn't enough to decide. Equal payloads can still have different placement or tree order.
- **Structure** shows each directory and data entry once, with numbered links between them.
- **Statistics** gives the sizes and counts of both resource sections.

The filter searches escaped paths, addresses and states, and is case-sensitive. **Ctrl+C** copies the selected row. The [reference](../reference/linked-imports-resources.md#resources) explains each finding and limit.

## Trace resources to RES files

If you want to know which RES file each linked resource came from, give diffzilla a resources list: a JSON file that lists the RES files passed to the linker. It doesn't need a map.

1. Write the resources list as described in the [reference](../reference/linked-imports-resources.md#resources-list).
2. In **Inputs…**, choose it under **Resources list (JSON, optional)** and press F5.
3. Open **Resources > RES inputs**.

**Matches** compares each RES record with the linked resource of the same key. **Source records** lists the records in file order, with their raw header fields and file offsets. **Findings** gives each separate verdict with its counts. Previous and next difference visit matches that differ, are ambiguous or are unknown.

Select a match to compare the first 4,096 bytes of each payload, with changed bytes highlighted. Select a record under **Source records** to inspect a duplicate without choosing which one the linker used. **Show original resource key** opens the original payload when the key has one valid original payload.

**Compare > Set as project default** saves the resources list path with the other input paths, in this machine's settings. To share it with everyone who opens the project, set **Resources list (JSON)** in [Settings](project-settings.md#linked-exe) and choose **Shared**.

To turn resources back into a RES file, see [Saving resources as a RES file](linked-res-export.md).

## From the command line

Linked reports include the import and resource findings. Add `--resource-inputs` with the resources list for the RES input findings. See [Check imports and resources](linked-command-line.md#check-imports-and-resources).

[Comparing linked executables](linked-compare.md) · [Saving resources as a RES file](linked-res-export.md) · [Documentation index](../index.md)
