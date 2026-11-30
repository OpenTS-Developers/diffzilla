# Linked imports and resources reference

This page lists what the **Imports** and **Resources** tabs and the linked report compare, the resources list format, and the rules for RES export. For how to use them, see [Checking imports and resources](../manual/linked-imports-resources.md) and [Saving resources as a RES file](../manual/linked-res-export.md). Import formats and declaration limits are in [supported PE imports](supported-formats.md#pe-imports).

None of these findings change the raw, masked or symbol results, the `--require` gates or the score thresholds. Masks do not apply to them.

## Imports

### What is compared

- **Pairing.** DLLs and entries pair by name or ordinal. Normal and delay imports are listed separately; delay imports are marked **Delay**.
- **Coloured entries.** An entry the other file lacks, one out of order, one in a different slot of its table, or one with a different hint is coloured, and **Note** says why. A DLL with such an entry opens by itself. When a table moves, every slot's address moves, which alone colours only the addresses.
- **Names.** Raw name bytes are shown in hex and as ASCII escapes, which lose nothing. Names are not demangled or decoded through the system code page. Ordinal imports and unavailable identities have their own labels.
- **Unknown identities.** Bound or aliased address storage can leave an import's identity unknown even when its IAT address and value are available. A known difference can still be reported when other identities are unknown.

### Checks

Each check is reported separately. One line says whether they agree, and only the ones that disagree are listed until you ask for all of them.

| **Check** | Compares |
|---|---|
| **DLL grouping / descriptor order** | The order and grouping of DLLs. |
| **Lookup import order** | The order of imports in the lookup tables. |
| **Hints in lookup order** | The hints. |
| **Physical IAT import order** | The order of slots in the IAT. |
| **IAT slot RVAs** | Each slot's address. |
| **Raw IAT values** | Each IAT word. |
| **Raw descriptor fields** | The descriptor fields. |
| **Declared IAT geometry**, **Declared IAT words**, **Declared IAT raw values** | The declared IAT, on its own. |
| **Normal + delay physical import order** | The combined physical order of normal and delay imports. |
| **Bound DLL grouping / order**, **Bound forwarder DLL order**, **Bound timestamp sequence**, **Bound raw record fields** | The bound import table. |

**Unknown** means the available bytes cannot settle that check. In JSON, each order flag is `true`, `false` or `null` for same, different or unknown.

### All records

**All records** lists each file's records as read: lookup and IAT RVAs, hints, raw DWORD values, raw IAT words and bound imports, with every check. Selecting a record shows all its fields and names, in hex and escaped form.

- **Bound imports.** Bound DLL groups include their forwarder DLL rows and a timestamp column; name offsets are in the details. An overlap flag records DLL names and records that share bytes. Bound data does not navigate to an IAT slot.
- **Reserved IAT storage** records its known lookup names and slot locations. A DWORD that is not backed, or only partly backed, reads **unavailable**. Raw-value comparisons of such slots are **unknown**, even for the same reserved slots.
- **Terminator.** The observed IAT terminator value and the value-completeness flags are in the record details.
- **Gaps.** Addresses in unallocated gaps of the image are refused.

### Page controls

- **Filter** on escaped names, ordinals, addresses or values. The other entries of a matching DLL or table are still shown. The filter is case-sensitive.
- **Ctrl+C** copies the selected row in the column order shown.
- **Show original IAT slot** opens a current original-side DWORD in the mapper. Linked addresses and bound values are observations only.
- **Refresh.** The tab uses the executable bytes already read after mapping edits.

### Limits

| Limit | Value |
|---|---|
| Descriptor, entry and IAT-word records shown per side on the page | 256, with a separate memory limit. The status says when rows are left out. |
| Import records per side on the command line | `--row-limit`, with a separate 4 MiB limit per side |

- **Counts.** Full counts and order findings always describe all the imports read.
- **Failures.** A malformed or limited part has its own diagnostics. A failed side does not erase the other, and the raw comparison is still available.
- **Capability.** Import findings add no whole-image symbolic matching.

The JSON form is `imports`, schema `diffzilla.pe-import-evidence`; see the [CLI reference](cli.md) and [supported PE imports](supported-formats.md#pe-imports).

## Resources

### Keys

Resources pair by their full key. Numeric IDs and names are separate. Named paths include every UTF-16 code unit, including NULs and unpaired surrogates, as ASCII escapes. Duplicates and ambiguous parent directories get no guessed pairing.

### Tabs

| **Tab** | Shows |
|---|---|
| **By key** | Original and linked RVAs and sizes for each key, with separate findings for content, placement, codepage and reserved fields. |
| **Findings** | Separate verdicts for raw metadata records, lookup-tree order, resource keys, directory fields, timestamps, payload bytes, placement, payload start order, codepages and reserved words. |
| **Structure** | Each unique directory and data node once, with ordered edges to node indexes. Shared subdirectories are graph references. Metadata offsets are relative to the resource DataDirectory. Payload locations are RVAs. |
| **Statistics** | The sum of unique data-description sizes, apart from the union of valid payload RVA ranges and their initialized, reserved and unmapped backing. Graph node counts and matched logical occurrences measure different things. |
| **RES inputs** | The resources list comparison. See [RES inputs](#res-inputs). |

- **Unknown** means there is not enough to decide. Equal payloads can have different placement or tree order.
- **Invalid extents and ambiguous keys** have their own diagnostics.

### Preview

Selecting a keyed row shows a two-column hex preview of up to 4,096 bytes per side, with each side's full declared size and initialized count. **??** marks unavailable backing; reserved bytes are not shown as zeros. The preview says when it is cut and gives no score for the full payload. The findings above cover the full content.

### Page controls

- **Filter** on escaped paths, addresses or states. Case-sensitive.
- **Ctrl+C** copies the selected row.
- **Previous and next difference**, or **Ctrl+Up** and **Ctrl+Down** while the resource view has focus, visit changed or unknown keyed rows.
- **Show original payload** opens a current original-side payload only.
- **Refresh.** Mapping changes reuse the bytes read and preserve the selection. A build, a focus change or an input change makes the display out of date and turns off navigation until the inputs are read again.

### Limits

| Limit | Value |
|---|---|
| Records per side, and per comparison, on the page | 512 |
| Presentation budget for each | 4 MiB |
| Command line | `--row-limit`, with the same byte limit |

Left-out rows are labelled. Full statistics and comparison counts are still shown. A refused part leaves the other metadata and the whole-file results available.

The JSON form is `resources`, schema `diffzilla.pe-resource-evidence`; see [linked resource evidence](supported-formats.md#linked-resource-evidence).

## Resources list

The resources list (the resource inputs manifest) lists the RES files the linker was given. It works without a map.

```json
{
  "schema": "diffzilla.resource-inputs",
  "schema_version": 1,
  "inputs": [{"id": "main-resources", "path": "game.res"}]
}
```

- **Paths** resolve from the manifest directory.
- **Pins.** An optional root `image_sha256` and an optional `sha256` per file detect outputs that do not match.
- **IDs** are unique. The array order and the physical order of RES records are recorded.
- **Ambiguity.** Duplicate records and repeated files are ambiguous.
- **Saved path.** `resource_inputs_path` in the [`[linked]` table](diff-settings.md#linked-outputs). **Compare > Set as project default** writes it to this machine's settings (`.local/diff.toml`) with the other input paths. In the Settings window, **Resources list (JSON)** under **Linked exe** can be saved on **This machine** or **Shared** (`diff.toml`).

## RES inputs

The report's `resource_inputs` section records keys, source flags, hashes and sizes. Read it with `--format json` or `--format text`.

- **Separate findings.** Key and value equality and agreement with the linked payload start order are separate findings.
- **Linker flags.** Flags the linker discards get no guessed PE equivalent.
- **Unknown content,** ambiguous parent directories and component limits are listed.
- **Row limits** can shorten the source and match rows shown; full counts are still shown.
- **No link selection.** These findings do not certify the final linker selection.

On the page, **Resources > RES inputs** has three tabs:

| **Tab** | Shows |
|---|---|
| **Matches** | Keyed comparisons of RES records with linked resources. |
| **Source records** | Records in file order, with raw header fields and file offsets. |
| **Findings** | Each separate verdict with its counts. |

- **Filter** on IDs, paths and metadata. Case-sensitive.
- **Previous and next input difference** visit changed, ambiguous or unknown match rows.
- **Preview.** A match previews up to 4,096 payload bytes per side, with changed bytes highlighted and **??** for unavailable backing. A prefix preview gives no score for the full payload.
- **Duplicates.** Selecting a physical record inspects a duplicate without choosing which one the linker used.
- **Show original resource key** works only when the key has one valid original payload. Out-of-date results turn it off.
- **Refresh.** The resources list and RES files already read are reused after mapping-only changes, without reopening build outputs. The focus check and the build stop apply to them as to other linked inputs.

## RES export

**Export PE resources…** on the **Resources** tab writes a RES file from the original or linked image as read.

### Header fields

| **Field** | Width | Initial value |
|---|---|---|
| **Memory flags (16 bits)** | 16 bits | `0x30` |
| **Data version (32 bits)** | 32 bits | 0 |
| **Resource version (32 bits)** | 32 bits | 0 |
| **Characteristics (32 bits)** | 32 bits | 0 |

Fields accept unsigned decimal or `0x` hexadecimal. They are defaults you set, not recovered RC settings. Each record's language comes from its resource key.

### Order

**Declared RVA (proposal)** and **Lookup-tree order (proposal)** are ordering proposals. Neither proves the original RC order or the final link selection. **Edited record order** is selected when you omit or move a record.

### Review and save

- **Review.** The source image and output SHA-256, and for each record its resource key, payload location, size, language, PE codepage and reserved words. PE-only metadata is listed apart from the RES headers.
- **Copy review report** copies the proposal's JSON provenance and the first records.
- **Save RES…** writes the prepared bytes. An existing file is replaced only by the complete staged result. Cancelling, or a failure before publication, leaves the previous file intact. Once the atomic publication begins, the save finishes and reports its outcome.
- **Prepare again** after a change to the defaults, the source, the inputs read or the order. Mapping changes, loss of application focus and approved builds make a prepared proposal out of date. Out-of-date review text is still shown and marked, and saving is off. The dialog remembers your field choices.
- **Refused.** Missing payload backing, unsupported names and ambiguous automatic paths refuse the export instead of guessing. See [native resource output](supported-formats.md#native-resource-output).
- **No reopening.** Preparation uses the bytes already read and does not reopen build outputs.
- **No side effects.** Export does not edit the mapping, change scores or run a build.
- **Limits.** Record rows are limited to 512, with a separate presentation byte limit. Counts and written bytes cover the complete proposal.

### Record edits

| **Control** | Effect |
|---|---|
| **Edit headers…** | All four fields become an override for that source record. |
| **Use global headers** | Removes the override. The record then follows later global changes. |
| **Omit** | Removes the record from the proposal. |
| **Move up**, **Move down** | Changes the record's place in the order. |
| **Undo record edit**, **Redo record edit** | Steps through record decisions, including an omitted record's header override. Does not undo mapper changes. |
| **Reset record draft** | Clears record decisions and their history. Global fields do not change. |

- **Not editable.** Resource keys, languages, payloads and PE-only metadata. RC source is not generated.
- **Automatic order.** Choosing an automatic proposal restores all source records. Header overrides still apply. The order is resolved at the next preparation.
- **Before editing.** Records can be edited after an automatic proposal is prepared. Records that are not reviewed yet need preparation first.
- **Pending edits** show in the record table. The previous report is marked out of date and cannot be saved as the changed draft. **Prepare RES** updates the output, hashes and JSON report.
- **History** covers the last 32 decisions, and can drop older steps sooner for large drafts.
- **Hidden records.** The draft has every record, even when only the first ones are shown. Hidden records are never omitted or reordered without your choice.
- **Changed source.** A changed source leaves edited decisions tied to the old image. Return to that source, or use **Reset record draft**. A fresh read of the same bytes can reuse the decisions.
- **Columns.** The record headers you set are shown beside the key and language columns.

[Linked comparison reference](linked-comparison.md) · [Checking imports and resources](../manual/linked-imports-resources.md) · [Documentation index](../index.md)
