# Diff report reference

This page lists the fields and states of the reports that `diffzilla diff` and `diff-deltas` write, and how aggregate reports count bytes. The options that produce them are in the [diff command reference](diff-command.md). What each score means is in the [comparison scores reference](comparison-scores.md).

Every report gives the effective criteria, the padding policy and the configuration and settings digests. Raw and policy scores, extent sources, diagnostics and padding observations are separate fields.

## Single-symbol reports

Text and JSON contain both scores and the incomplete, extent and placement state.

| Field | Meaning |
|---|---|
| Image and object hashes | The original image and the rebuilt object that were read. |
| Project and mapping digests | The full saved-project digest and the mapping digest. |
| Symbol ID | The native symbol ID that was compared. |
| Criteria | Every effective criterion. |
| `target_source_line`, `base_source_line` | The COFF line number of each row, or null when the object has no line records. |
| `data_statistics` | The data counters and state, or null for code ([data statistics](#data-statistics)). |
| `row_count` | All result rows. |
| `rows_complete` | Whether the report includes all rows. |
| `row_limit` | The effective row limit. |
| `complete` | Whether the analysis itself is complete, separately from row coverage. If instruction work stops early, `row_count` covers only the analyzed part. |
| `annotations` | Informational qualifications, separate from `diagnostics`, which report incomplete inputs. |
| Source provenance, criteria and threshold policy | Where the inputs came from and how the threshold is decided. |

### Data statistics

| Field | Meaning |
|---|---|
| `compared_bytes` | Split into `value_bytes`, `relocation_bytes` and `reserved_bytes`, with a count of equal bytes for each. BSS contributes reserved bytes. |
| `target_bytes`, `base_bytes` | The original and rebuilt sizes that were read. |
| `target_only_bytes`, `base_only_bytes` | Extra bytes on either side. |
| `target_fields`, `base_fields` | Comparable fields on each side. |
| `fields` | Each offset counted once, divided among `equal_fields`, `mapping_only_fields`, `missing_target_fields`, `missing_base_fields` and `different_fields`. |

### States

When the compared bytes agree but the size is still unconfirmed, the report can show `bytes-match`. Otherwise the state is the first that applies, in this order:

1. `incomplete`
2. `extent-unconfirmed`
3. `size-diff`
4. `reloc-diff`
5. `value-diff`
6. `placement-only`
7. `exact`

Only `exact` is fully matched. The on-screen label for each state is in the [state labels table](glossary.md#states).

### Import records

When the library member chosen for the symbol, with `--archive-member` or by the symbol, is an import record, nothing is compared and the command exits 3 ([archive members](diff-command.md#archive-members)). The text output is two lines:

```text
_BinkClose@4: not compared, supplied by the linker
binkw32.dll is an import record for BinkClose (by name, hint 3). LINK makes its thunk and IAT slot. Compare the import with --mode linked (Imports).
```

| Field | Meaning |
|---|---|
| `source` | `saved` or `package`. |
| `symbol` | The `--symbol` value. |
| `state`, `reason` | `not compared` and `supplied by the linker`. |
| `message` | The second line of the text output. |
| `base_archive` | The archive and member that were selected, with the same fields as for a compared member. |
| `import_record` | `dll`, `symbol`, `import_name` (null by ordinal), `by_ordinal`, `ordinal` or `hint` (the other is null), and `type`: `code`, `data` or `const`. A data or constant import has only an IAT slot, so the message says LINK makes its IAT slot. For an [OMF library](diff-command.md#omf-libraries), `hint` and `type` are null. |

## Aggregate reports

Saved-project unit and all-unit reports use the `diffzilla.diff-report` schema. They give stable identities, effective criteria, input and build hashes and unique physical coverage.

### How bytes are counted

- **Once.** Each original byte that can be scored is counted once.
- **Denominator.** It includes the original code and data that can be scored, rebuilt-only data and conflicting bytes. Rebuilt-only code has its own count.
- **Rebuilt-only data tails** add their bytes to the denominator once and earn no credit. The report weights the original bytes by their match percentage before adding the tail.
- **Overlaps.** When scopes overlap, the report uses the lowest included score. Bytes get exact-match credit only if all included comparisons for that range are exact.
- **No credit:** conflicts, and missing or incomplete comparisons.
- **Separate counts:** scopes set to ignored, library, view-only or optional. This applies to single scopes, not to library units: `summary` counts library units.
- **Zero denominator.** The percentages are null.
- **Missing definitions and uncertain extents** prevent a threshold from passing.

### Summary and capability fields

| Field | Meaning |
|---|---|
| `summary` | The overall totals for all units, library units included. |
| `decompilation` | Totals for project units only. |
| `library` | Totals for library units only; null without library modules. Rows of library units include `library`. |
| `measured` | Function progress for project units only. See [Comparison scores](comparison-scores.md). |

The text report gives the overall strict figure with its parts, for example `94.50% strict, all units (94.88% project units; 77.29% library units); 93.10% code-only`. Without library units, the library part is left out. With `--unit`, the line says `selected unit`. The `Project units:` line shows `measured`. A package report has no library units, so its line says only `all units` or `selected unit`.
| Capabilities | The JSON capabilities list includes layout order, masks and padding that was read. Layout alignment, wider objdiff extent inference and archive aggregates are unavailable. |

### Rows that are not scored

The report still shows two kinds of rebuilt-only row but excludes both from the `base-only` count and the denominator. Each has its own state, its own summary count and its own text line.

| State | When | Row fields |
|---|---|---|
| `discarded-duplicate` | An external symbol in a COMDAT section whose name the mapping gives another module and not this one. The linker selects one copy, so this copy is not missing from the original ([B48](../model/comparison.md)). A compiler-numbered name, a name the mapping does not record and a definition outside a COMDAT are still `base-only`. In linked mode, only a copy that the link dropped is discarded; a copy the linker selected is still `base-only`. | `discarded_duplicate: true`, `owner_module_id`, `owner_module_name` (the lowest module ID when several modules have the name) |
| `not-in-original` | A [diff/own.csv mark](diff-settings.md#not-in-the-original) matches the row. | `own: true`, `own_mark_id`, `own_note` |

| Field | Meaning |
|---|---|
| `summary.states.discarded-duplicate`, `summary.discarded_duplicate_bytes` | Count and rebuilt bytes of discarded COMDAT copies. |
| `summary.states.not-in-original`, `summary.not_in_original_bytes` | Count and rebuilt bytes of marked rows. |
| `comdat_copy_sha256` | On each rebuilt COMDAT row of a report of all units: a digest of its section's bytes and relocations. Numbered relocation targets count as equal. |
| `comdat_warnings` | Reports of all units only. One item per name: `kind`, `name`, `owner_module_id`, the units concerned and `text`. The same text is an annotation on each row concerned. |
| `unused_own` | Reports of all units, when diff/own.csv has marks: the marks that matched no row (`id`, `object`, `symbol`, `note`). They are also listed under `action_required`. |

`comdat_warnings` kinds:

- **`copy-from-another-object`**, text `copy from b.obj; mapping says a`: the module the mapping identifies as the owner has no rebuilt definition of the name, but another object has a copy. The owner row is still `target-only` and is counted.
- **`copies-differ`**, text `copies differ; link order decides`: the copies in different objects do not have the same bytes and relocations, so the copy the linker selects depends on the link order.

The text report adds lines such as these after the `Project units:` line:

```text
12 discarded COMDAT copies, 3456 bytes (the mapping gives each name to another module; not scored)
1 row marked not in the original (diff/own.csv), 120 bytes (not scored)
Unused not-in-original mark own-2: object:a.obj: ?gone@@YAXXZ
COMDAT copies: 2 names whose copies differ (link order decides); 1 name whose only copy is outside the module in the mapping
```

### Scopes that fail the exact check

A scope can be `exact` only when its analysis is complete, its extent is confirmed, its placement matches, its strict and code-only scores are 100, `target_bytes` equals `base_bytes`, it has no base-only ranges, and any separate target strict and code-only densities are 100. If a scope marked `exact` fails one of these conditions, the report does not stop. Instead:

- **State.** The scope gets the first state that applies, in the order of [States](#states): `incomplete`, `extent-unconfirmed`, `size-diff`, `value-diff`, then `placement-only`. It never counts as exact or as fully matched, and its bytes get no exact-match credit.
- **Row.** `unproven_exact` gives `conditions` (each failed condition with its values), `state` and `text`. The same `text` is also an annotation on the row.
- **`action_required`.** One item per scope: `kind: unproven-exact`, `unit_id`, `id`, `symbol_id`, `name`, `state`, `conditions` and `text`. Every unit, linked and package report has `action_required`, also a report of one unit; it is an empty list when nothing needs action.
- **Gate.** `threshold_ready` is false, so no `--fail-under` threshold passes.
- **Text report.** One line per scope, up to 20, then a count of the rest.
- **Exit status.** `diff` writes the whole report and exits 1, as it does for an object that cannot be read. The score for every other unit is unchanged.

For example:

```text
Unproven exact scope sym-12 in unit mod-a (?f@@YAXXZ): target_bytes 3 and base_bytes 5 differ; base-only ranges present: 1, first 0x10+0x2 in tail:test. Counted as size-diff, not exact.
```

A failed check points to a fault in diffzilla, not in your code. Include the row's `unproven_exact` field when you report it.

### Ignored flags in RTTI records

| Field | Meaning |
|---|---|
| `repeated_base_flag_ignored` | `true` on a row whose [repeated-base flag](comparison-evidence.md#the-repeated-base-flag-in-rtti-records) differs and doesn't count. Other rows don't have the field. An annotation gives both values. |
| `repeated_base_flags_ignored` | How many exact symbols have such a flag, for the whole report. In image reports it is `summary.repeated_base_flags_ignored` and counts matched symbols. Rows with `count_symbol: false`, such as further copies of a COMDAT, have the row field but are not in this number. |
| `note` | On an entry of `rows`: what else to know about it, such as this flag. It is not a mapping cause, so it isn't in `causes`. |

If there are any, the text report has a line such as `24 RTTI records match apart from a flag that VC6 sets or leaves out regardless of the class`.

### Numbered names fields

| Field | Meaning |
|---|---|
| `pairing_rule: link` | The row was paired by references. |
| `numbered_links` | How the original's numbers read in this object, per unit. |
| `numbered_unpaired` | The row has no partner. |
| `linked` | On a rebuilt-only row, where its reference landed. Under each row, the numbered data it leads to. |
| `numbered_labels` | Labels such as `$L903`. |
| `summary.numbered_links` | Totals. |
| `base_name` | The rebuilt name, to pass with `--base-symbol` to compare the symbol on its own. |
| `name_refused` | On an `_$E` row, the name pair that links refuse: the rebuilt symbol with that name (`base_name`, `base_symbol_index`) and where links put it (`linked_rva`). In image mode, `linked_rva` or `linked_here`, the rebuilt initializer links put at this address. |
| `initializer_pairing` | Per unit and for the report: how many `_$E` rows paired by slot place (`slot_place`), by use site (`use_site`) and by name (`name`), how many names links refused (`name_refused`), and how many have no pair (`no_pair`). `slot_targets_by_name` counts why a slot target has no slot pair: `unequal_slot_counts`, `slot_list_unknown` (a slot piece has a symbol, or a slot without a field), `unit_not_layout_owner`, `slot_omitted`, `slot_used_twice`, `rebuilt_slot_not_initializer` and `slot_not_in_unit_list`. The text report prints the totals after the set-aside lines. |

## Image reports

Image mode JSON uses version 49 of the `diffzilla.image-report` schema (`schema_version`). Saved Project page results written by another version are not reused.

| Field | Meaning |
|---|---|
| `pairing_rule` | How the row was paired: manual pair, linkage name or anonymous-namespace key. |
| `extent` | `mapped`, `inferred` or `provisional`. `summary.provisional_extents` counts provisional rows. |
| `observed` | References decoded from the original that the mapping does not have: offset, type, target symbol and addend. `summary.observed_references` counts them. |
| `strict_percent`, `code_only_percent` | Scores under the selected padding policy. |
| `raw_strict_percent`, `raw_code_only_percent` | Scores that include every byte. |
| `state` | The row state. `extent-unconfirmed` and `placement-only` are counted separately from `matched` in the summary. |
| `allocation_target_bytes`, `allocation_base_bytes`, `allocation_strict_percent` | The full allocation measures of a scoped data row. |
| `data_record_scope` | Version 2, on each scoped data row. |
| `overview` | Every section byte as coalesced RVA ranges, in the strongest state covering it: `matched`, `differing` (compared but not proved to match, including incomplete and extent-unconfirmed scopes), `mapped` (owned by a contribution but not compared) or `unmapped`. `summary.overview_bytes` totals them. |
| Candidates | With `--locate`, up to three per unpaired function, with `tied` on identical ones. |
| `skipped_library_files` | Files found in a `library_paths` folder that could not be read: `path`, `library_path` (the folder entry) and `error`. An [OMF library](diff-command.md#omf-libraries) with some unreadable modules has one row too, with their number in `unread_modules`; its other modules are inputs. They are not inputs and are not counted in `rejected_inputs`. `summary.skipped_library_files` counts them. Both are left out when no file was skipped. |

- **Tails.** Original unclassified tails are in the overview coverage; rebuilt-only tails are in the allocation measures.
- **Diagnostics and annotations** explain missing records and padding observations.

### Input context fields

Schema 2 added these, and later versions include them.

| Field | Meaning |
|---|---|
| Context source and candidates | How each input was matched to a unit, and the candidates considered. |
| Archive SHA-256 and member coordinates | The archive and member that were read. |
| Build identity version 3 | Also covers the unit association and the hash of a selected PDB, including a refused one. |
| `discovered_pdb` | The PDB that `--discover-type-pdb` found for the input. |
| `unapplied_type_units` | Selected units without a context. |
| `partial_unit_modules` | Modules of which only some units were supplied. Such a module cannot have whole-module `not_built` findings. |

Type refusals still give the raw geometry, without score or matched overview credit.

### Image report masks

| Field | Meaning |
|---|---|
| `strict_percent`, `code_only_percent`, `state`, exact counts, `overview` | Unmasked, under the selected padding policy. |
| `effective_strict_percent`, `effective_code_only_percent`, `effective_state` | The masked result. A `masked-match` is not a raw exact match. An `all-masked` scope has null effective percentages. |
| `masked`, `mask_binding` | Per row: whether masks applied, and the binding. |
| `summary.effective_states` | Counts of effective states. |
| `allocation_effective_strict_percent`, `allocation_effective_masked` | Masked data allocation measures, beside the unmasked ones. |
| `masking` | The registry: definitions, notes, observed coordinates, conservative usefulness, and full-allocation unions of each kind's own bytes. |
| `settings` | The effective mask policy and its source. |
| `captured_target_rva`, `captured_target_bytes` | The original range each row read. |
| `coverage_version`, `effective_overview`, `summary.effective_overview_bytes` | Coverage version 1, with its policy: a masked partition of the same PE sections, separate from the unmasked one, in the states `matching`, `differing`, `excluded`, `mapped` and `unmapped`. |

- **Excluded** means every comparison covering the byte excludes it. Other matching content gives no new logical exact credit.
- **Tails.** Unclassified original allocation tails are differing unless a mask excludes them. Counterpart exclusions follow the actual alignment.
- **Text** output includes both totals.

## Mask fields

### Single-symbol reports

| Field | Meaning |
|---|---|
| `strict_percent`, `code_only_percent` | Raw scores, with the raw row changes. |
| `effective_strict_percent`, `effective_code_only_percent`, `masked_measures` | The masked result. Null percentages when every compared byte is excluded. |
| `score_basis` | The score the threshold uses. |
| `mask_binding` | The settings digest that was read, the definitions, notes, each side's applied spans and resolution findings. For an archive member, also the rebuilt input and member identity and the selected file offset. |
| `mask_binding.usefulness` | Each stable decision ID, its state and each side's records. |
| `masked_measures.target_assessments`, `base_assessments` | Every supplied span before overlaps are combined, with analyzed, strict-different and unknown byte counts. |

- **Digest.** The `mask_binding` digest covers the sorted raw diff-setting paths and contents, each framed with an eight-byte little-endian length. It is separate from the full project and mapping digests.
- **Counting.** Each side counts overlapping bytes once; counts per kind can overlap. Rows include numeric offsets and lengths, effective changes and each side's own excluded-byte count.
- **Row limits.** These measures do not depend on the row limit; the assessments cover the full analysis even with `--row-limit 0`.

### Aggregate and package reports

| Field | Meaning |
|---|---|
| `summary` | Raw. |
| `effective_summary`, `mask_coverage`, `score_basis` | The masked result and which score the threshold uses. |
| `masks.definitions` | Each saved decision once, with its note, observed coordinate findings and usefulness across the report. |
| Scope bindings | Each scope has compact applied bindings, settings provenance, effective measures and optional effective row findings. |

- **Counting.** Own excluded-byte counts are combined by physical input and kind; counts per kind can overlap. Coverage counters give unique and scoped exclusions separately.
- **Package reports** also give the separate canonical mask-configuration digest, raw and effective summaries, exclusions and decision usefulness.

## Padding fields

| Field | Meaning |
|---|---|
| Selected policy | The `--padding` policy in effect. |
| `physical_comparison` | The physical comparison, separate from the policy scores, with the physical data statistics. |
| `padding_analysis` | The padding observations. |
| `probable_padding_bytes` | Padding that is probable, a separate record. Aggregate coverage records it as an observation that owns nothing. |
| `padding_left_out` | Bytes the policy left out. |
| `strict_percent_with_padding`, `code_only_percent_with_padding` | Scores that include the padding. |

Report denominators follow the selected content policy.

## PDB fields

| Field | Meaning |
|---|---|
| `base_sha256` | The raw COFF hash, unchanged by the PDB. |
| `comparison_input_identity` | Also covers the selected PDB bytes and the effective type-decoding budget. |
| `base_type_evidence` | The source of the types, the requested signature and age, and the selected PDB hash. |
| `base_type_hint` | With `--type-object`: the declared type, its members and the receipt's fingerprint. |
| Unit rows | In aggregate reports: the object hash, the separate comparison identity and the selected PDB hash when available. |

Text output gives the selected PDB hash.

## Package reports

| Field | Meaning |
|---|---|
| `project_digest` | Null. |
| Mapping digest | The package's mapping identity. |
| Identities | The export, unit, package symbol and object, base object, digest contract, effective criteria and threshold policy. |
| `target_bytes_verified` | `false` for a compiler-preimage package, because the raw PE alone does not verify restored bytes. |

## Delta reports

`diff-deltas` JSON uses schema `diffzilla.diff-score-deltas` version 1.

| Field or value | Meaning |
|---|---|
| `newly-exact`, `lost-exact`, `improved`, `regressed`, `added`, `removed` | The change of each symbol. |
| `context_changes` | Mapping, criteria, scope or toolchain changes between the reports. |

Linked report fields are in the [linked comparison reference](linked-comparison.md), and the import records in [supported PE imports](supported-formats.md#pe-imports).

[Diff command reference](diff-command.md) · [Comparison scores reference](comparison-scores.md) · [Documentation index](../index.md)
