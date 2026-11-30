# Saving resources as a RES file

You can write the resources of the original or the linked exe to a RES file. You choose the RES header values and the record order, and you review the result before it's saved.

Before you start: compare a linked exe and press F5, as described in [Comparing linked executables](linked-compare.md). The export works from the files the page has read.

## Prepare a RES proposal

1. On the **Resources** tab, choose **Export PE resources…**. The **Export a RES proposal** dialog opens.
2. Choose the source: **Original image** or **Linked image**.
3. Under **Authored RES headers**, enter the defaults for each record: **Memory flags (16 bits)**, **Data version (32 bits)**, **Resource version (32 bits)** and **Characteristics (32 bits)**. Enter unsigned decimal or `0x` hexadecimal values. They start at zero, except memory flags at `0x30`.
4. Choose an order: **Declared RVA (proposal)** or **Lookup-tree order (proposal)**.
5. Choose **Prepare RES**.

The header values are defaults you set. They aren't recovered from the original RC settings. Each record takes its language from its resource key. Neither order claims to be the original RC order or the order the linker chose.

The review lists the source image and output SHA-256, and for each record its resource key, payload location, size, language, PE codepage and reserved words. Fields that exist only in the PE file are listed apart from the RES headers. **Copy review report** copies the proposal's JSON report.

## Edit resource records

After you prepare an automatic proposal, you can change single records.

1. Select a record and choose **Edit headers…** to give it its own four header values. **Use global headers** removes them again. A record without its own values follows later changes to the defaults.
2. Choose **Omit** to leave the selected record out, or **Move up** and **Move down** to change its place. The order becomes **Edited record order**.
3. Use **Undo record edit** and **Redo record edit** to step through your record changes. They don't undo mapper changes.
4. Make all the edits you want, then choose **Prepare RES** again to update the output, hashes and report.

Until you prepare again, the table shows your pending changes and the previous report is marked out of date. It can't be saved as the changed draft. The record headers you set are shown beside the key and language columns. Move or scroll the columns to see every field.

Choosing an automatic order again restores every source record, and your header values still apply. **Reset record draft** clears your record changes and their history. The defaults don't change.

You can't edit resource keys, languages or payloads, or generate RC source. The [reference](../reference/linked-imports-resources.md#res-export) has the rules for drafts and history.

## Save the RES file

1. Choose **Save RES…** and pick a file.
2. diffzilla writes the prepared bytes. An existing file is replaced only by the complete new file.

Cancelling, or a failure before the file is replaced, leaves the previous file as it was. Once replacing begins, the save finishes and reports how it went.

You have to prepare again after you change the defaults, the source, the order, or the files the page read. Mapping changes, switching to another application and builds you approved also make a prepared proposal out of date. After the **Linked exe** page refreshes, prepare from its new read. The dialog remembers your field choices.

Exporting doesn't edit the mapping, change scores or run a build.

## From the command line

`diffzilla export-resources` writes a RES file from the command line. See the [CLI reference](../reference/cli.md).

[Checking imports and resources](linked-imports-resources.md) · [Comparing linked executables](linked-compare.md) · [Documentation index](../index.md)
