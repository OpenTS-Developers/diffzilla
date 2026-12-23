# Project format reference

This page describes the files of a revision 2 project: the manifest, the mapping files, how records get their IDs, how tables are split into files, and what a save and the mapping digest cover. For saving in the desktop app, see [Saving a project](../manual/project-saving.md).

A project stores the mapping as UTF-8 TOML and CSV. The executable and generated objects are separate files. Project and entity IDs identify records whatever their display names and file placement.

| Page | Contents |
|---|---|
| This page | `project.toml`, mapping files, IDs, partitions, validation, saves, digest |
| [Comparison settings](diff-settings.md) | `diff.toml`, `.local/diff.toml` and `diff/*.csv`: paths, units, criteria, pairs, masks, build commands, linked outputs |
| [Mapping records](mapping-records.md) | Evidence record families: folds, grouped section names, library modules, generated roles, absolute references, weak externals, replicated definitions, post-link patches |
| [Storage proofs](storage-proofs.md) | Function-owned switch and comparison storage, and reference source classification |

## Project manifest

`project.toml` starts with `format = "diffzilla-project"` and `revision = 2`. The reader accepts revision 2 only.

| Key | Value |
|---|---|
| `id`, `name` | Project ID and display name, both strings. |
| `files` | Mapping file paths in sorted order, without duplicates. Leave out `project.toml` and the comparison settings. A listed file must exist. Other valid mapping files are read and added to the list on save. |
| `[image]` | Strings `id`, `name`, `sha256`, `format = "pe32"` and `machine = "i386"`. The unsigned 32-bit `image_base` and `image_size` are TOML integers. The path to the original is in the comparison settings, not here. |
| `[toolchain]` | Optional. One string, `compiler`: the compiler profile ID. See [Toolchain version](#toolchain-version). |
| `toolchain_version = 2` | Required with the compilers `watcom10.5` and `watcom10.6`, and refused with any other. The writer adds and removes it. |
| `create_module_version = 1` | Required when the mapping contains Create module records. |
| `comparison_storage_calls_version = 1` | The writer adds this when a comparison storage record lists more than 64 indirect call sites, and removes it when no such record is left. Required while such a record exists. |
| `absolute_symbol_module_version = 1` | The writer adds this when an absolute symbol has a defining module, and removes it when none is left. Required while one exists. See [Absolute symbol module version](#absolute-symbol-module-version). |
| `reference_alias_version = 1` | The writer adds this when a relocation records a library alias, and removes it when none is left. Required while one exists. See [Relocation alias version](#relocation-alias-version). |
| `common_allocation_version = 1` | The writer adds this when a contribution is a COMMON allocation, and removes it when none is left. Required while one exists. See [COMMON allocation version](#common-allocation-version). |
| `relocation_targets_version = 1` | The writer adds this when an `accepted` relocation has an empty `target` cell, and removes it when no such row is left. The reader also accepts those rows without the key. |

- **Toolchain profile IDs** have 1 to 64 ASCII letters, digits, dots, underscores or hyphens. `msvc5`, `msvc6`, `watcom10.5` and `watcom10.6` describe historical compiler families. Any other ID that starts with `watcom` is refused. Other valid IDs are generic knowledge, not permission to run a compiler. The table is mapping data and affects export provenance.
- **Features.** diffzilla derives which features a project uses from its records when it loads the project. It refuses unknown reserved record versions before processing a module selection.
- **Unknown version keys.** A `*_version` key this build does not know means the project has records from a newer build. The reader refuses the project and says that it needs a newer diffzilla.

## Mapping files

| Rule | Value |
|---|---|
| Encoding | UTF-8 without NUL bytes, LF line ends |
| CSV | Comma-separated, doubled quotes, one record per physical line |
| Line length | 64 KiB |
| File size | 512 KiB per mapping file. Not for `project.toml` or `sources.csv`. |
| Rows per CSV partition | 4,096 data rows. Not for `sources.csv`. |

The comparison settings have their own limits ([settings limits](diff-settings.md#limits)).

### Modules and types

- **`modules/*.toml`.** Each has the strings `id`, `name` and `object_path`, and optionally `origin`: how the module's bytes got into the binary, one of `object`, `library`, `import-library`, `resources` or `linker`. An absent `origin` means `object`, and a save never writes that value. Only an object module waits to be built; fill is calculated, so no record stores it.
- **`object_path`** is relative, uses forward slashes, and cannot contain parent components, drive specifications or an absolute root. File placement does not decide module identity.
- **`types/*.toml`.** Each contains several `[types."ID"]` tables with `kind = "opaque"`, and optional `name`, integer `size` and integer `alignment`. Missing values are unknown. The bundle file name is placement, not identity. Empty type directories are valid.

### CSV tables

| Location | Header |
|---|---|
| `sections.csv` | `id,name,start,end` |
| `contribs/*.csv` | `id,module,section,rva,size,kind,alignment,comdat,provenance` |
| `symbols/*.csv` | `id,name,display_name,contribution,rva,binding,kind,size,type,catalog,provenance` |
| `relocs/*.csv` | `id,contribution,source,kind,target,addend,observed_target,state,provenance` |
| `diagnostics/*.csv` | `severity,code,entity,module,message` |
| `sources.csv` | `id,label,sha256,records` |
| `aliases/*.csv` | `id,symbol,name,source,record` |
| `evidence/*.csv` | `id,kind,entity,source,record,detail` |
| `ranges/*.csv` | `id,module,section,start,end,locked,source,record` |

The headers must match. Other record families add their own tables and columns ([mapping records](mapping-records.md)).

| Cell | Values |
|---|---|
| Empty optional cell | Unknown or absent. |
| Numbers | Decimal or hexadecimal, including signed addends. Writers use hexadecimal for addresses, sizes, alignment and addends. |
| Booleans | `true` or `false`. |
| Contribution `kind` | `code`, `rodata`, `data`, `bss`. |
| Symbol `kind` | `function`, `data`. |
| Symbol `binding` | `external`, `local`. |
| Relocation `kind` | `dir32`, `rel32`. |
| Relocation `state` | `accepted`, `rejected`. `unresolved` is read from projects that an older version saved and is no longer written; see [`convert-relocations`](cli-project.md#convert-relocations). |
| Diagnostic `severity` | `warning`, `error`. |

- **COMDAT contributions** export as a COMDAT section with selection ANY. Such a contribution must be initialized and define exactly one external symbol, at its start. Its other symbols must be local and referenced only from inside it.
- **COMMON contributions** export as COMMON symbols and no section. The rules are in [COMMON allocations](mapping-records.md#common-allocations).
- **Symbols.** The `contribution` cell can be empty for an external or unallocated definition, whose original RVA can still be known. Size, type, catalog binding and display name are optional.
- **Relocation targets.** A symbol ID, or `anchor:CONTRIBUTION_ID`, which stands for a synthetic symbol at that contribution's start. The `anchor:` prefix is reserved. `observed_target` records the input image's target when known. Rebinding does not change the current binding target, which may differ from that observation.
- **Addresses.** Source addresses and image locations are RVAs. Section and mapping ranges are half-open.

### Sources, aliases and evidence

- **Provenance.** `provenance` cells give `SOURCE_ID:RECORD` in the saved sources. Record numbers start at one. Sources use portable labels and SHA-256 digests.
- **Aliases** record observed names without emitting them as extra COFF symbols.
- **Evidence.** Most evidence detail is descriptive source knowledge, not ownership. Evidence kinds outside the reserved families are descriptive and not checked further. The reserved families have the validation rules in [mapping records](mapping-records.md) and [storage proofs](storage-proofs.md). Names, prefixes and imported observations alone never prove those relations. Optional evidence entity and symbol references can be empty when no matching entity exists.
- **Mapping ranges** (`ranges/*.csv`) are historical records: an address range that an earlier mapping gave to a module. A range row claims no bytes. Current contributions decide what a module owns and exports. The `locked` cell is a historical hint and protects nothing; a locked row is edited like any other.
- **Ranges block module removal.** A range row still refers to its module, so a module cannot be removed while a range row refers to it. The refusal lists the rows. Remove each row or give it to another module first, with [`op = "range"`](edit-requests.md#historical-ranges) in an edit request.
- **Empty section.** A historical range can have an empty section ID when its original section no longer exists; record that original identity in evidence and a diagnostic instead of making up a current section.

### Claims and grades

| CSV family | Header |
|---|---|
| `claims/` | `id,section,start,end,owner,candidate_owner,content,reason,replica_group,replica_slot` |
| `claim-groups/` | `id,label,expected_copies,former_group` |
| `grades/` | `id,subject_kind,subject,axis,grade,basis,asserted_owner,asserted_name,start,end,witness_kind,witness_key` |
| `claim-origins/` | `id,symbol,former_claim,start,end,reason,replica_group,replica_slot` |

These optional UTF-8 tables use the stable ID partitions below. Any row in these families requires `claims_and_grades_version = 1` in `project.toml`. The manifest revision is 2 and the internal schema is 3 with required feature `claims-and-grades = 1`. Saving the last removal drops the marker and empty annotation families. Earlier readers refuse this format.

Full snapshot and change digests include the annotations. Saved comparisons and their object fragments can be reused after annotation edits. [Mapping records](mapping-records.md#unidentified-claims-and-evidence-grades)

## Created and seeded projects

These records are written by [`new` and `seed`](cli-project.md#new) and by the editor.

### New projects

- **Contents.** The image identity and one logical section per placed PE section, called by the PE section name, or `sectionN` if the name is empty. No module, allocation or symbol.
- **Derived IDs.** Identities are a function of the image digest. `derived_id` formats the first 32 hexadecimal digits of the SHA-256 of `diffzilla:pe:<image sha256>:<kind>:<key>` as `8-4-4-4-12`. Creating a project twice from one executable gives the same identities, and two projects of one image share them.

| Kind | Key |
|---|---|
| `project`, `image` | Empty |
| `section` | The one-based PE section index |
| `section-tail` | The identity it follows |
| `iat`, `import`, `evidence-import` | The slot RVA in `0x` hexadecimal |
| `source` | `imports` |

### Seeded imports

- **Table section.** The import address table becomes a logical section called `.idata$5`, carved out of the section that contained it. The parent section has the same ID and name, and the range before the table. A table in the middle of a section leaves a tail section with the parent's name, a new identity, and the allocations after the table.
- **Symbols.** Each imported function becomes one external data symbol of four bytes at its address table slot, with no contribution, because the loader writes those bytes and no module owns them. Terminator slots get nothing.
- **Named imports** take the prefix `__imp__` and the imported name as it is, without removing or adding an underscore: `GetStdHandle` becomes `__imp__GetStdHandle`.
- **Ordinal imports** have no name in the image and take `__imp__<library stem>_<decimal ordinal>`, as in `__imp__WSOCK32_23`. The stem is everything before the first dot of the library name. Characters other than ASCII letters, digits and underscore become underscores, and an empty stem becomes `ordinal`.
- **Records.** One `sources.csv` row labelled `<image>#imports` records the image digest and the import count. One `import` evidence row per symbol gives its library and the imported name or ordinal.

### Records the editor creates

Each derives its identity the same way, from a kind and a key:

| Record | Kind | Key |
|---|---|---|
| Allocation | `contribution` | `<logical section ID>:0x<start>` |
| Split allocation tail | `contribution` | `<parent ID>:0x<address>` |
| Split logical section | `section-tail` | `<parent ID>:0x<address>` |
| Module | `module` | Its name |
| Symbol | `symbol` | Its name, a colon and its address in `0x` hexadecimal, or its name alone without an address |
| Discovered reference | `reference` | Its source address in `0x` hexadecimal |
| Its evidence row | `evidence-scan` | The same key |
| Their shared source row | `source` | `scan` |

A derived identity that is already in use is derived again with `#2`, `#3` and so on appended to its key, so an identity is never reused.

## Discovered references

[`scan`](cli-mapping.md#scan) and reference discovery write `accepted` relocation rows.

- **Source.** One `sources.csv` row labelled `<image>#scan` records the analyzer runs in a project. Its record count only grows, so numbers are never reused.
- **Records.** Each candidate has that source in its `provenance`, and one `scan` evidence row per candidate records the operand, its instruction and the observed target, starting with the analyzer version.
- **Unbound candidates** are saved with an empty `target` and a zero `addend`. Such a candidate blocks its module's export until it is bound or struck out.
- **Withdrawal.** Withdrawing a candidate that the analyzer no longer proposes removes its row and its evidence.

## Partitions

| Table | File names | Placement |
|---|---|---|
| Contributions, symbols, relocations | `START-END.csv`, hexadecimal RVAs without a prefix; the exclusive end can have nine digits | Start with 256 KiB address partitions. Split an overflowing interval in halves until it fits. A contribution is stored by its starting RVA and is not split when it crosses a partition boundary. |
| Records without RVAs, and auxiliary tables | `idrange-START-END.csv` | By the first eight hexadecimal digits of the SHA-256 of the UTF-8 record ID, as an unsigned 32-bit value. Start with `[0, 0x100000000)` and split an overflowing interval in halves. Diagnostic rows have no ID and hash their encoded CSV row, including its final LF. A record that cannot be split is an error. |

- The row and byte limits usually give hundreds to a few thousand rows per table.
- **Saves** do not change existing address and hash-range boundaries, and split an affected partition only if it exceeds its budget.
- **Repacking.** [`repack`](cli-project.md#repack) writes a copy with the default placement, without changing IDs, values, evidence, or module and type file placement.

## Validation

- **Refused when loading:** unsupported project revisions, malformed fields, duplicate or dangling IDs, invalid paths and unsupported encodings.
- **Loadable as diagnostics:** known unresolved ownership and binding facts.
- **`check`** evaluates all metadata or one module's dependency closure ([`check`](cli-project.md#check)).
- **Export** fails for errors that affect that closure, and records the unknown-alignment fallback as a warning. Rejected references are still in the mapping and are left out of export. Unresolved active references block export for the modules they affect.

## Saves

- **New directory.** Saving to a new directory publishes only a complete project.
- **`sources.csv`.** An absent optional `sources.csv` is still absent after an ordinary save when there are no sources.
- **Rebinding** replaces one CSV row atomically after checking the loaded snapshot's digest. If the save must add or remove `relocation_targets_version`, the same transaction updates the manifest.
- **Unchanged files** and partition placement are left as they are. A save that changes nothing does not rewrite unrelated metadata.
- **Grouped edits** can update, add or remove several canonical files within the partition budgets.
- **Protocol.** [Transactions](../development/transactions.md) describes the save and recovery protocol. The C++ [snapshot and persistence APIs](../development/architecture.md) separate loaded metadata from editable drafts and define the cooperative-lock and recovery limits.

### Ordinary CSV edits

- **Unchanged:** row order, raw headers and the spelling of unchanged fields.
- **Changed numbers** use the existing radix and quote style.
- **New or moved-in records** are appended in stable-key order. Split children follow the relative order of their parent rows.
- **Repacking** uses canonical ordering.
- **Budgets.** The byte, row and line budgets apply to the output as written.
- **Undo.** Session undo restores record values; padded numbers or a plus sign can be normalized during an edit or its reversal. Reversing a durable receipt restores the exact before and after file bytes.

## Snapshot digest and local state

- **Mapping digest.** It hashes the canonical file bytes that were read, ordered by UTF-8 relative path. Each path and content is framed with an unsigned little-endian 64-bit byte length before SHA-256. It covers spellings and file placement as well as values, so reformatted metadata with the same meaning can have a different digest. The absolute local project root is not part of it.
- **What it leaves out.** `diff.toml` and `diff/` ([comparison settings](diff-settings.md)). The full saved-project digest includes the comparison settings and is used by Save, recovery and stale checks. Export packages record the mapping digest ([mapping identity](export-package.md#mapping-identity)).
- **Excluded trees.** `.git`, `.local` and the root `out` directory are local or output trees.
- **`.local/diffzilla`** contains the OS lock, the pending journal, durable undo receipts and the last desktop match report (`diff/match-report.json`). It is ignored local state and never part of the mapping or export digests.
- **Unknown files.** A TOML or CSV file does not become optional metadata because of its extension. Store requests, reports, caches and generated packages outside the canonical tree or under its excluded paths.

## Symbol lead version

A project with positive symbol leads declares `symbol_lead_version = 1` in
`project.toml`. Each symbol shard has a `lead` column. Blank means zero.
The loader requires the marker, column and positive values to agree.
Clearing the last lead removes the marker and column.

## Absolute symbol module version

A project in which an absolute symbol has a defining module declares
`absolute_symbol_module_version = 1` in `project.toml`. A symbol partition with
such a symbol has the header
`id,name,display_name,contribution,rva,binding,kind,size,type,catalog,provenance,absolute_value,lead,module`.
`module` is the ID of the defining module, and is blank for the other rows. In a
project without `symbol_lead_version`, `lead` is blank in every row. Other symbol
partitions are not changed. The loader requires the key and the defining modules
to agree. Clearing the last defining module removes the key, and a partition goes
back to its earlier header when it is next written. Builds without this key
refuse the project as one that needs a newer diffzilla.

## Relocation alias version

A project in which a relocation records a
[library alias of its target](mapping-records.md#alias-of-a-relocation) declares
`reference_alias_version = 1` in `project.toml`. A relocation partition with such
a relocation has the header
`id,contribution,source,kind,target,addend,observed_target,state,provenance,observed_absolute_value,alias`.
`alias` is the ID of the `weak-external-v1` record, and is blank for the other
rows. `observed_absolute_value` is blank where a relocation has none. Adding and
removing the column does not change the order or spelling of the rows. Other
relocation partitions are not changed. The loader requires the key and the
aliases to agree. Clearing the last alias of a partition removes the column, and
clearing the last one of the project removes the key. Older builds refuse a
project with this key.

## COMMON allocation version

A project with a [COMMON allocation](mapping-records.md#common-allocations)
declares `common_allocation_version = 1` in `project.toml`. A contribution
partition with such an allocation has the header
`id,module,section,rva,size,kind,alignment,comdat,provenance,common`. `common` is
`true` for a COMMON allocation and blank for the other rows. Adding and removing
the column does not change the order or spelling of the rows. Other contribution
partitions are not changed. The loader requires the key and the allocations to
agree. Clearing the last COMMON allocation of a partition removes the column, and
clearing the last one of the project removes the key. Builds without this key
refuse the project as one that needs a newer diffzilla.

## Toolchain version

A project of a Watcom compiler declares `toolchain_version = 2` in `project.toml`. No command sets the compiler, so write both parts by hand. The version belongs with the keys at the start of the file, before `[image]`:

```toml
format = "diffzilla-project"
revision = 2
toolchain_version = 2
```

and the compiler goes in its own table at the end:

```toml
[toolchain]
compiler = "watcom10.6"
```

The loader requires the two to agree, and gives the missing line when only the compiler is there. Builds without this key refuse the project as one that needs a newer diffzilla. Without it they would accept the compiler as an unknown one and read its names by Microsoft's rules. Projects of `msvc5`, `msvc6` and other compilers do not have the key.

[Saving a project](../manual/project-saving.md) · [Comparison settings reference](diff-settings.md) · [Documentation index](../index.md)
