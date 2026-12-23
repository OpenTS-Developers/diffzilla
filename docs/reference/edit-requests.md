# Edit requests reference

An edit request is a UTF-8 TOML file that describes one atomic group of mapping edits for `diffzilla edit`. The [command-line guide](../manual/script-command-line.md) shows how to use one, the [project commands reference](cli-project.md) lists the `edit` options and exit codes, and [transactions](../development/transactions.md) describes Save, undo and recovery.

## Request format

```toml
schema_version = 1
description = "Repoint the array-end reference"
base_digest = "COPY_THE_MAPPING_DIGEST_FROM_INSPECT"

[[edit]]
op = "rebind"
id = "REFERENCE_ID"
to = "ARRAY_SYMBOL_OR_CONTRIBUTION_ID"
```

The top level is closed. It has these keys and no others:

| Key | Value |
|---|---|
| `schema_version` | Integer `1`. |
| `description` | A string that is not empty. |
| `base_digest` | The mapping digest of the saved project that the request starts from, as `inspect` prints it. A saved base that no longer matches refuses publication. |
| `[[edit]]` | An ordered array of operations that is not empty. Each entry has an `op` key. |

| Limit | Value |
|---|---|
| File size | 256 MiB |
| Physical line | 64 KiB |
| Encoding | UTF-8 without BOM, LF line ends |

- **Decoding.** diffzilla decodes the whole TOML request before it applies one editor group. The operations then run in the listed order, and structural validation runs once, after the whole group.
- **Errors.** Unknown keys, wrong value types, missing IDs, ambiguous requests and unsupported operations are errors. Strings that contain decoded newlines or NUL bytes are refused.
- **Numbers.** Numeric fields are TOML integers, including hexadecimal integers and signed relocation addends.
- **Preview.** A preview reports digests, affected paths, file sizes and entity IDs and changes no canonical file.
- **Location.** Save requests outside the canonical metadata, or under `.local/`.
- **Gates.** Knowledge that is already unresolved, or that you leave unresolved on purpose, can still be inspected. `check` and `export` apply their own module gate.
- **One group.** For a boundary or ownership change, put every affected contribution, symbol, relocation and stored diagnostic change in the same request. A missing owner part-way through the group is allowed. An invalid final structure refuses the whole group.

## Record operations

The operations `symbol`, `contribution`, `section`, `module`, `type` and `relocation` update the record with the given `id` by default. Two flags change that:

| Flag | Requires | Allowed keys |
|---|---|---|
| (none) | An existing `id` | `op`, `id`, `clear` and the fields in the table below |
| `add = true` | An `id` that is not in the project | `op`, `id`, `add` and the fields in the table below |
| `remove = true` | An existing `id` | `op`, `id`, `remove` only |

The flags cannot be combined, and each must be `true` when present. IDs do not depend on names or file placement, and ordinary updates do not change them.

| `op` | Fields that can be set | Required for `add = true` |
|---|---|---|
| `symbol` | `name`, `display_name`, `contribution`, `rva`, `binding`, `kind`, `size`, `type`, `catalog`, `provenance`, `absolute_value`, `lead`, `module` | `name`, `binding`, `kind` |
| `contribution` | `module`, `section`, `rva`, `size`, `kind`, `alignment`, `comdat`, `common`, `provenance`, `deliberate` | `module`, `section`, `rva`, `size`, `kind` |
| `section` | `name`, `start`, `end` | `name`, `start`, `end` |
| `module` | `name`, `object_path`, `origin` | `name`, `object_path` |
| `type` | `name`, `size`, `alignment`, `bundle`, optional `kind = "opaque"` | None. A type can have no name and no size. |
| `relocation` | `contribution`, `source`, `kind`, `target`, `addend`, `observed_target`, `state`, `provenance`, `alias` | `contribution`, `source`, `kind`, `target`, `addend`, `state` |

### Values

Enum values match the [native format](project-format.md#mapping-files):

| Field | Values |
|---|---|
| Contribution `kind` | `code`, `rodata`, `data`, `bss` |
| Symbol `kind` | `function`, `data` |
| `binding` | `local`, `external` |
| Relocation `kind` | `dir32`, `rel32` |
| Relocation `state` | `accepted`, `rejected`. An older project can still contain `unresolved` records, but no request can set that state: it is refused with "Undecided is no longer a state". Run [`convert-relocations`](cli-project.md#convert-relocations) on such a project. |

- **New contributions** default to `comdat = false`, `common = false` and an unknown alignment.
- **New modules** get a file placement that storage generates.
- **Symbol `type`** is a stable type ID, not a type name.
- **New IDs.** The TOML reader requires an `id` cell when it adds a symbol or contribution, and the new record gets that ID, so later operations in the same request can refer to it. A JSON addition can leave the ID out or empty, and the native helper then derives one; read it from the returned effects. [Project format](project-format.md) describes how identities are derived.

### Clearing values

`clear = ["FIELD", ...]` removes optional numeric knowledge:

| Record | Fields that can be cleared |
|---|---|
| Symbol | `rva`, `size` |
| Contribution | `alignment` |
| Type | `size`, `alignment` |
| Relocation | `observed_target` |

A field cannot be both set and cleared in one operation, and a repeated `clear` entry is refused. Optional string fields are cleared with an empty string.

### Symbol checks

Creating or changing a symbol refuses:

- an empty name or a name with more than one line;
- an unknown allocation or type;
- an allocation when the symbol has no address;
- an address outside the allocation that the symbol declares. A symbol can sit one byte past its allocation's end;
- a `module` on a symbol without `absolute_value`, or a `module` that does not exist;
- a `contribution` on an absolute symbol. An absolute symbol has no bytes in the image, so the refusal gives the `module` to set instead: the module of that allocation.

`module` sets the module that defines an absolute symbol ([defining module](mapping-records.md#absolute-reference-feature)), and `module = ""` clears it. Preview, history and undo work as for the other symbol fields. In `draft.apply`, the same field is `"module"`.

```toml
[[edit]]
op = "symbol"
id = "SYMBOL_ID"
module = "MODULE_ID"
```

Changing a binding to `local` refuses while an accepted reference that another module owns targets the symbol, and the error gives how many. A conflict of that kind that the project already had does not block an unrelated change.

Moving a symbol's address moves the destination of every binding anchored on it. The stored observation does not change, so a verifier reports the difference.

A symbol update that sets `size`, and a symbol add that has an allocation and a `size`, is refused when the address plus the size ends past the end of the allocation, as it stands when that edit runs. An allocation resized earlier in the same request counts. A symbol without an address or allocation, a size of 0, and an update that leaves the size, address and allocation as they are, are not checked. The refusal reads `Symbol _name would end at VA 0x401024, past its allocation ID, which ends at VA 0x401020. Set a smaller size, or add grow = true to grow the allocation.` Add `grow = true` to the update, and a size past the allocation's end grows the allocation first, in the same group:

```toml
[[edit]]
op = "symbol"
id = "4e720b1f-6622-5307-8fde-67a1c6991dc6"
size = 8
grow = true
```

The allocation takes only free bytes after its end: the start or all of a following allocation of the same module, logical section and kind that owns no symbol, or a gap in the same logical section that no allocation owns. A whole allocation is merged and a partial one gives up its first bytes, as `merge` and `resize` do. It refuses with the reason when the size would cross the logical section's end, reach another module's or another kind's allocation, or take bytes that a symbol extent or a reference field covers, or part of an unidentified claim, that a reference to the taken allocation's anchor uses, or that an unbound reference points at. A reference bound to another symbol that lands in the bytes through its addend, such as a pointer past the end of an array, does not stop it. `grow` can't be combined with `rva`, `contribution` or `lead`. In `draft.apply`, the same operation is `{"op": "symbol", "id": "...", "size": 8, "grow": true}`.

Growth takes an unidentified claim whole when all of these are true:

- The claim lies entirely inside the bytes the allocation grows over.
- It has no `owner`.
- Its `candidate_owner` is empty or is the growing allocation's module (`module:ID`).
- It has no `replica_group`.

The claim is then removed in the same group, as `op = "claim"` with `remove = true` removes it, with its grades. A [claim origin](project-format.md#claims-and-grades) row gives the symbol, the former claim, its range and its reason, as `split-claim` writes one. `edit` lists each claim it removes, such as `Claim c1 at VA [0x402014, 0x402018) is removed.`, with `--preview` too, and `literal-names --symbol` and the **Symbol** tab say which claims the growth removes.

Any other claim on the bytes stops growth: one only partly inside them, one with an owner, one with another module as its candidate, or one in a replica group. The refusal gives the claim, its range and the number of bytes. Put a [`split-claim`](#claims-and-grades) or a claim removal before the `grow` update in the same request.

## Reference operations

| `op` | Fields | Effect |
|---|---|---|
| `rebind` | `id`, `to` only | Points the reference at another symbol ID or a contribution ID (its anchor), and does not change its current intended destination. The core operation computes the addend, including negative and one-past offsets. To bind references to a second linkage name at one address, see [A second name at one address](#a-second-name-at-one-address). |
| `relocation` | See [record operations](#record-operations) | Changes fields as given, including a new target or state that you choose. The input observation changes only when you set or clear it. |
| `decide` | `state` (`accepted` or `rejected`), and either `id` or `unbound_only = true` with an optional filter | Restores the selected relocations (`accepted`) or strikes them out (`rejected`). |

`decide` takes one of two forms, never both:

- **`id`** is one reference ID or an array of them. No other selection key is allowed with it.
- **`unbound_only = true`** selects every relocation that has no target, whatever its state. A target counts as missing when it is empty or refers to a symbol or allocation that is not in the project. The optional keys `module`, `contribution`, `target`, `kind`, and `start` with `end` narrow that selection. An address filter needs both bounds. Without `id`, a request that leaves out `unbound_only = true` is refused, also when it has filter keys.

`decide` refuses `state = "unresolved"`, an unknown identity, a selection that matches nothing, and accepting a relocation that has no owning allocation. A relocation without a target can be accepted; it then blocks its module's export until it has a target or is struck out.

### A second name at one address

Several symbols can share an address, and each relocation binds one target ID. To give rebuilt code a second linkage name for one original address, add a symbol at that address with `add = true` and `rebind` the relocations that use the second name. The steps, an example request and the limits are in [Give an address a second linkage name](../manual/map-code-and-data.md#give-an-address-a-second-linkage-name).

`scan` is the application's own group, like `seed`. It writes candidates, a source row and one evidence row for each candidate, so it previews, commits and undoes as one change.

## Allocation operations

Four operations change a boundary in one step. They move the affected symbols and reference fields with them, and they refuse instead of guessing.

| `op` | Fields | Effect |
|---|---|---|
| `split` | `id`, `at`, optional `tail`, `section`, `deliberate` | The head is still the same record and has everything below `at`. The tail has the rest, with the parent's module, kind, COMDAT flag and COMMON flag, an unknown alignment and no provenance. Symbols at or after `at`, including a one-past symbol, and reference fields at or after it move to the tail. |
| `merge` | `id`, `with` | Folds the allocation that directly follows into the first one. The result has the first record's alignment, COMDAT flag, COMMON flag and provenance. Symbols, owned fields and bindings to the folded anchor move. The addend of an anchor binding shifts so that its destination does not change. |
| `resize` | `id`, `start` or `end`, optional `deliberate` | Moves one or both boundaries. Every other field is unchanged. |
| `split-section` | `id`, `at`, optional `tail`, `name`, `deliberate` | The tail has the parent's name unless `name` gives another. Every allocation that starts at or after `at` moves with it. |

| `op` | Refuses |
|---|---|
| `split` | An address outside the allocation, a reference field across `at`, or a tail that no single logical section contains. Give `section` when the tail belongs somewhere the geometry cannot decide. |
| `merge` | Allocations that are not adjacent, or that differ in module, logical section or storage kind. Also a COMMON allocation with one that is not, unless the first is COMMON and the second has no symbol. |
| `resize` | An extent that no longer contains an owned symbol or reference field. |

- **Claim IDs.** `split`, `merge`, `resize` and a `contribution` update or removal refuse a claim's ID, and the refusal says to edit the claim with `op = "claim"`: a new `start` and `end`, or `remove = true`.
- **Discovered candidates.** A discovered candidate pins its allocation the way an accepted reference does. Changing, splitting or removing an allocation refuses while it would lose an owned field, whatever that field's state. Remove the record first with `op = "relocation"` and `remove = true`, or reject it and move it with the rest.
- **Overlap check.** Adding a contribution, changing its `rva`, `size` or `section`, and splitting a logical section can create an overlap or leave an allocation outside its section. The reader checks for these once, after the whole group has run, against the state the group started from. An overlap part-way through a group is never refused, and a conflict that the project already had never blocks an unrelated edit.
- **`deliberate = true`.** A group that means to create a conflict marks the responsible operation `deliberate = true`. `check` then reports it as `overlapping-contributions` or `logical-boundary` like any other.

### COMMON allocations

`common = true` on a `contribution` marks a [COMMON allocation](mapping-records.md#common-allocations), and `common = false` clears it. A range that breaks the rules is still accepted, so that a request can be applied in parts; `check` reports it and export refuses it.

For the warning `common-filler`, remove the allocation that has no symbol and set the size of the COMMON allocation before it, in one request. The warning gives the size, unless the COMMON allocation cannot cover the filler. This also works when the two belong to different modules, where `merge` refuses:

```toml
[[edit]]
op = "contribution"
id = "FILLER_ID"
remove = true

[[edit]]
op = "contribution"
id = "COMMON_ID"
size = 0x30
```

## Removing records

- **Linked rows.** Removing a record also removes its stored diagnostics and clears the evidence and alias cells that refer to it. The evidence and alias rows are still in the mapping, so you can read the source evidence for a removed allocation that has no owner.
- **Dangling references.** Structural validation refuses a group that leaves a symbol, reference or historical range pointing at a record that no longer exists. Move or reassign those in the same request: a symbol with `op = "symbol"`, a reference with `op = "rebind"`, and a historical range with [`op = "range"`](#historical-ranges). The check runs once, after the whole group, so the order inside the request does not matter.
- **Stored diagnostics.** `op = "diagnostic"` with `remove = true`, `code` and `entity` removes one stored diagnostic. Exactly one stored row must match. An empty `entity` selects a global diagnostic. Computed diagnostics come from the current metadata and cannot be removed this way. Removing a stored diagnostic does not repair the allocation it was about.

## Historical ranges

`op = "range"` removes one [historical range](project-format.md#sources-aliases-and-evidence) row or gives it to another module. A range row claims no bytes, but it still refers to its module, and a module cannot be removed while a range row refers to it. This example removes one row, gives another to a different module and then removes the old module:

```toml
[[edit]]
op = "range"
id = "RANGE_ID"
remove = true

[[edit]]
op = "range"
id = "OTHER_RANGE_ID"
module = "NEW_MODULE_ID"

[[edit]]
op = "module"
id = "OLD_MODULE_ID"
remove = true
```

| Action | Keys |
|---|---|
| Remove | `id`, `remove = true` only |
| Give to another module | `id`, `module`: a module in the mapping, or one that an earlier operation of the request adds |
| Add or split | Not supported. The rows are history; the fix for a wrong row is to remove it or give it to the right module. |

- **Other cells.** Section, start, end, `locked` and provenance do not change.
- **Locked rows.** The `locked` cell is a historical hint too. It does not protect the row, here or in the service, so a locked row is removed or reassigned like any other.
- **Service.** Typed clients use `op = "metadata"` with `family = "ranges"`, and either `remove = true` or `fields = {"module": "MODULE_ID"}`.
- **Refused** without changing the mapping: an ID that is not a range row, or that the request removed earlier; an unknown module; the module the row already refers to; both or neither of `remove` and `module`; and any other key.

## What requests cannot edit

The TOML reader does not edit the project or image identity, the internal file and line bookkeeping of references, or alias records. It changes a historical range record only with [`op = "range"`](#historical-ranges), which removes the row or gives it to another module. It adds and removes source records with [`op = "source"`](#provenance-sources), and it writes evidence records only through the operations in the sections below. The C++ editor can group changes to the other auxiliary tables where needed, under the same structural validation. Typed clients use `MetadataOperation`, which is not a TOML `[[edit]]` operation.

## Claims and grades

| `op` | Fields and effect |
|---|---|
| `claim` | `id`, `section`, `start`, `end`, `content`, `reason` and optional `owner`, `candidate_owner`, `replica_group`, `replica_slot`. Use `add = true` or `remove = true` for creation or removal. An update sets the supplied fields. An empty string clears an optional text field. Removing a claim removes its grades. |
| `claim-group` | `id`, `label`, `expected_copies` and optional `former_group`. Use the same add, update and remove forms. Redirect or remove live links in the batch that removes a group. |
| `grade` | `subject_kind` (`symbol` or `claim`), `subject` and `axis` (`identity` or `extent`). To set, give `grade` and `basis` with optional `asserted_owner`, `asserted_name`, `start`, `end`, `witness_kind` and `witness_key`. Use `clear = true` with the subject and axis to remove the row. |
| `split-claim` | `id` and `ranges = [{ start = RVA, end = RVA, symbol = "ID" }]`. Each range must be its symbol's extent, as recorded by the end of the batch, clipped to the claim's range before the split. A symbol that starts before the claim and runs into it takes the range from the claim's start to the symbol's end. Give `residual_ids` in RVA order to refer to new fragments in the batch. Omitted IDs are generated. |

When a symbol overlaps a claim, the refusal gives the `split-claim` range to pass, and the other choice: change the claim with `op = "claim"` and a new `start` and `end`, or remove it with `remove = true`.

A grade defaults to the current name and owner for identity, or the bounds currently recorded for extent. Give both bounds to grade a symbol without a stored size. A split records the reason and replica slot in each origin and residual. A residual inherits an applicable inferred identity. Set any extent grades for residuals and any grades for the named symbols in the batch.

Supply `--image EXE` to split a claim, change a claim's range or content, or edit native spans in an affected section. The final batch must satisfy the [claim and grade rules](mapping-records.md#unidentified-claims-and-evidence-grades). The batch can split a claim and add its symbols in either order.

## Provenance sources

`op = "source"` adds or removes one source record. Later operations in the same request can cite it in `provenance` as `SOURCE_ID:RECORD`.

```toml
[[edit]]
op = "source"
id = "map-2024"
add = true
label = "Linker MAP, retail build"
sha256 = "SHA256_OF_THE_SOURCE_FILE"
records = 120
```

| Action | Keys |
|---|---|
| Add | `id`, `add = true`, `label`, `sha256`, `records` (the number of records the source declares, as an integer) |
| Remove | `id`, `remove = true` only |
| Update | Not supported. Remove the record and add a new one in the same request. |

## Grouped section names

`op = "grouped-section"` adds or removes one [grouped section name](mapping-records.md#grouped-section-names).

```toml
[[edit]]
op = "grouped-section"
id = "crt-slot"
add = true
contribution = "slot"
name = ".CRT$XCU"
provenance = "SOURCE:1"
```

| Action | Keys |
|---|---|
| Add | `id`, `add = true`, `contribution`, `name`, `provenance` (`SOURCE_ID:RECORD`) |
| Remove | `id`, `remove = true` only. The ID must belong to a record of this kind. |
| Update | Not supported. Remove the record and add a new one in the same request. |

Refused without changing the mapping: invalid names, a second name for one contribution, unknown contributions and malformed provenance.

## Weak externals

`op = "weak-declaration"` adds or removes one [weak external](mapping-records.md#weak-external-storage-feature): a unit's weak name and the default it falls back to, as they are in the compiler's object. `op = "weak-reference"` links one reference to that declaration. Both take `provenance` (`SOURCE_ID:RECORD`). In this example a vtable slot refers to the weak vector deleting destructor, which defaults to the scalar one:

```toml
[[edit]]
op = "weak-declaration"
id = "weak-e"
add = true
unit_kind = "module"         # or "unit" for a comparison unit
unit = "vtables"
name = "??_EFoo@@UAEPAXI@Z"
fallback = "g-symbol"        # the default's symbol ID, or a fold member ID
fallback_kind = "symbol"     # or "member"
search = 2
provenance = "SOURCE:1"

[[edit]]
op = "weak-reference"
id = "weak-slot"
add = true
reference = "slot-reloc"
declaration = "weak-e"
context = "canonical"        # or "member"/"emission", with source = that ID
addend = 0
provenance = "SOURCE:2"
```

| `op` | Add keys |
|---|---|
| `weak-declaration` | `id`, `add = true`, `unit_kind` (`module` or `unit`), `unit`, `name`, `fallback` (symbol ID or fold member ID), `fallback_kind` (`symbol` or `member`), `search` (1 to 3), `provenance` |
| `weak-reference` | `id`, `add = true`, `reference`, `declaration`, `context` (`canonical`, `member` or `emission`), `source` (the member or emission ID, for those contexts), `addend`, `provenance` |

- **Destination.** The canonical target and addend do not change. The default plus `addend` must land where the canonical target does.
- **Remove.** Use `remove = true` with only the `id`. The ID must belong to a record of the given kind. Remove the references to a declaration in the same request, or before it.
- **Refused** without changing the mapping: a destination that moves, an unknown unit or fallback, a search mode outside 1 to 3, a duplicate weak name in one unit, and malformed provenance.

### Library alias

A [library alias](mapping-records.md#library-aliases) is a `weak-declaration` in a module that owns no contributions. [`link-aliases`](cli-mapping.md#link-aliases) writes these records from the library. By hand, one request adds the library's member as a module and declares its alias. In this example the mapping named the C runtime's `__wcsicmp` by its old name `_wcsicmp`, so the request also gives the symbol the library's real name:

```toml
[[edit]]
op = "source"
id = "oldnames"
add = true
label = "OLDNAMES.LIB (one record per byte)"
sha256 = "SHA256_OF_OLDNAMES_LIB"
records = 107946

[[edit]]
op = "module"
id = "oldnames-wcsicmp"
add = true
name = "oldnames/wcsicmp"
object_path = "oldnames/wcsicmp.obj"
origin = "library"

[[edit]]
op = "library-module"
id = "oldnames-wcsicmp-member"
add = true
module = "oldnames-wcsicmp"
archive = "OLDNAMES.LIB"
member = "wcsicmp.obj"
provenance = "oldnames:5121"

[[edit]]
op = "symbol"
id = "wcsicmp-function"
name = "__wcsicmp"

[[edit]]
op = "weak-declaration"
id = "oldnames-wcsicmp-alias"
add = true
unit_kind = "module"
unit = "oldnames-wcsicmp"
name = "_wcsicmp"
fallback = "wcsicmp-function"
fallback_kind = "symbol"
search = 3
provenance = "oldnames:5181"
```

After this request a rebuilt call to `_wcsicmp` or to `__wcsicmp` matches the original call. The module must own no contributions; a declaration in a module with contributions stays local to that object.

### Relocation alias

`alias` in a `relocation` operation records that the original call used a library alias of its target ([rules](mapping-records.md#alias-of-a-relocation)). Its value is the ID of the `weak-declaration`, and `alias = ""` clears it. This request records that one call used `_wcsicmp`, where the mapping's target is `__wcsicmp`:

```toml
[[edit]]
op = "relocation"
id = "RELOCATION_ID"
alias = "oldnames-wcsicmp-alias"
```

- **With a target.** One operation can set `target` and `alias` together. A new `target` without an `alias`, or a `rebind` to another target, clears the alias. `edit` prints each relocation that lost its alias this way.
- **Removing the declaration.** A request that removes or changes the `weak-declaration` also has to clear the `alias` of each relocation that uses it. The order of the operations does not matter.

## Replicated definitions

Three operations add or remove the [replicated-definition records](mapping-records.md#replicated-definition-storage-feature): one group for each definition, one copy for each unit, and the roles that belong to a copy. They record how the image was combined. Reviewing and recording a policy is a separate step, done with [`replicated`](cli-mapping.md#replicated).

```toml
[[edit]]
op = "replicated-group"
id = "group-x"
add = true
home_symbol = "x-in-a"       # the home copy's data symbol ID
home = "copy-a"              # the home copy's record ID
linkage = "?x@@3HA"
policy = "per-unit"          # or "single"
provenance = "SOURCE:1"

[[edit]]
op = "replicated-copy"
id = "copy-a"
add = true
group = "group-x"
symbol = "x-in-a"
unit_kind = "module"         # or "unit" for a comparison unit
unit = "a"
provenance = "SOURCE:2"
```

| `op` | Add keys |
|---|---|
| `replicated-group` | `id`, `add = true`, `home_symbol`, `home`, `linkage`, `policy`, `provenance` |
| `replicated-copy` | `id`, `add = true`, `group`, `symbol`, `unit_kind`, `unit`, `provenance` |
| `replicated-role` | `id`, `add = true`, `copy`, `role`, `entity` (a symbol, fold emission or reference ID), `entity_kind`, `unit_kind`, `unit`, `provenance`, optional `parent` |

- **Remove.** Use `remove = true` with only the `id`. The ID must belong to a record of the given kind.
- **Update.** Not supported. Remove the record and add a new one in the same request.
- **Values and checks.** The [mapping records reference](mapping-records.md#replicated-definition-storage-feature) gives the meaning of each field and the rules that structural validation applies to groups, copies and roles. A new group has an empty verification digest.
- **Refused** without changing the mapping: malformed provenance, and a request with neither `add = true` nor `remove = true`.

## Library modules

`op = "library-module"` adds or removes one [library module record](mapping-records.md#library-modules).

```toml
[[edit]]
op = "library-module"
id = "crt-fopen"
add = true
module = "fopen-module"
archive = "LIBCMT.LIB"
member = "fopen.obj"
provenance = "SOURCE:1"
```

| Action | Keys |
|---|---|
| Add | `id`, `add = true`, `module`, `archive`, `provenance`, optional `member` |
| Remove | `id`, `remove = true` only. The ID must belong to a record of this kind. |
| Update | Not supported. Remove the record and add a new one in the same request. |

Refused without changing the mapping: an archive with a path or without the `.lib` extension, a member with characters that cannot be printed, an unknown module, a second record for one module, and malformed provenance.

## Generated symbol roles

`op = "generated-role"` adds or removes one [generated symbol role](mapping-records.md#generated-symbol-roles).

```toml
[[edit]]
op = "generated-role"
id = "role-x"
add = true
symbol = "x"
role = "static-local"
owner = "f"
provenance = "SOURCE:1"
```

| Action | Keys |
|---|---|
| Add | `id`, `add = true`, `symbol`, `role`, `provenance` (`SOURCE_ID:RECORD`), and `owner` for roles that have one |
| Remove | `id`, `remove = true` only. The ID must belong to a record of this kind. |
| Update | Not supported. Remove the record and add a new one in the same request. |

Refused without changing the mapping: unknown roles, an owner of the wrong kind, a missing or extra owner, a second role for one symbol, and malformed provenance.

## Fold records

Revision 2 projects can store fold groups, fold members, comparison units, fold emissions and fold choices. Each of these operations supports updates, `add = true` and `remove = true`. Updates do not change IDs. If you leave out the ID when adding, diffzilla derives it from the image identity and stable entity keys.

| `op` | Add fields | Optional fields |
|---|---|---|
| `fold-group` | `body`, `contribution`, `start`, `size`, `evidence`, `provenance` | None |
| `fold-member` | `group`, `declaration_key`, `name`, `binding`, `size`, `name_evidence`, `declaration`, `provenance` | `scope`, `evidence` |
| `comparison-unit` | `module`, `name`, `object_path`, `provenance` | `translation_unit`, `source_view` |
| `fold-emission` | `member`, `unit`, `provenance` | `source_view`, `enabled`, `required` |
| `fold-choice` | `reference`, `unit`, `context`, `target_member`, `evidence`, `provenance` | `source` |

| Field | Values |
|---|---|
| `name` | The raw compiler linkage name. |
| `binding` | `external` or `local`. |
| `name_evidence` | `documented`, `inferred`, `compiler_generated` or `unknown`. |
| `declaration` | `provisional` or `reviewed`. Only the guarded `fold-verify` operation writes `verified`. |
| `context` | `canonical`, `member` or `emission`. |
| `source` | The member or emission ID for the `member` and `emission` contexts; empty for `canonical`. |

- **`fold-verify`** takes `id` and `expected_digest` only, with the digest from the image-backed verification preview. Run `edit` with the matching `--image`.
- **Provenance** uses existing Source record references within their declared count, and evidence IDs must refer to validated Evidence records.
- **Whole-group validation** checks dependency removals, duplicate routing choices, declarations, emissions and object paths.

## Editing a lead

Set the symbol's `lead` to the number of bytes before its linkage address.
Use zero to clear it. Omit the field to preserve the current lead.
A function can have a lead when the project's compiler puts jump tables in front of functions.
See [symbol lead geometry](mapping-records.md#symbol-lead).

[Documentation index](../index.md) · [README](../../README.md)
