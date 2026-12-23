# Export package reference

An export package is a directory with `export.toml`, CSV tables and one COFF object per exported unit. This page describes its files, fields, identity and the rules each optional part follows. The [exporting guide](../manual/project-exporting.md) shows how to make one, and the [export commands reference](cli-export.md) lists the options.

## Format and revision

- **Format and revision.** The manifest gives the format, `diffzilla-package`, and the revision, currently 2.
- **Optional parts.** Which optional parts a package uses (weak externals, replicated definitions, storage and data annotations, a compiler byte basis) follows from the tables and keys it contains, not from version numbers. See [optional parts](#optional-parts).
- **Contents.** The package records saved mapping knowledge and the original image identity. It does not replace the project's canonical metadata or receipt history.
- **Older packages.** Packages written before revision 1 have `schema_version` and `coff_writer_version` instead of a format name. They and revision 1 packages are not read or converted. The reader refuses them with "Package from an older version: export it again with this one"; export the project again.
- **Later revisions** are refused with "needs a newer diffzilla" instead of being read in part.

## Mapping identity

- **`mapping_digest`** hashes the canonical mapping files with the native path and content framing. It leaves out only the reserved `diff.toml` and `diff/` namespace. Toolchain knowledge in `project.toml` is included.
- **Project digest.** Save guards, receipt replay, recovery and stale-writer checks use the full project digest, which includes the diff settings. A save that changes only settings changes that digest but leaves export bytes and `export_id` unchanged.

## Scope, validation and publication

| Scope | Outcome |
|---|---|
| One module | A failing dependency gate refuses the export, and no package is published. |
| Whole project | Each failing unit is `blocked`, with diagnostics and no object. Other units continue. |
| A unit that owns no allocation, emission, weak declaration or [absolute definition](export-package-features.md#absolute-references) | `empty`, with no object. |
| A unit whose module defines an absolute symbol and owns nothing else | `exported`. Its object has no sections, only the absolute external. |

| Exit status | When |
|---|---|
| `0` | The package is published and no whole-project unit was blocked. |
| `1` | An ordinary validation or I/O failure. |
| `3` | A whole-project unit was blocked. The complete package is still published. |

### Validation

- **Image.** The original image must match the project's SHA-256, base and size.
- **Dependency closure.** Each module's dependency closure is validated before contribution bytes are read. A referenced anchor brings its owning allocation into that closure, even from another module.
- **Unrelated errors.** Ordinary errors in unrelated modules do not block a valid module that you select. Unsupported project revisions, features and reserved ownership versions are global errors.
- **Backing.** Initialized contributions need complete file backing.
- **Modules.** The project needs at least one module. Whole-project units are ordered by stable module ID.

### Object contents

- **Sections.** In physical layout each contribution becomes one COFF section. Unfolded emissions can slice and copy that layout, as described under [folded comparison](export-package-features.md#folded-comparison).
- **BSS** has its logical size, a zero raw-data pointer and no payload.
- **Alignment.** An unknown historical alignment is recorded as unknown. The comparison profile writes alignment 1 with a warning.
- **Externals.** A referenced external is still external. Its known original RVA is provenance, not a definition made up for this object.
- **Writer.** Output uses [the declared writer subset](../development/core.md) and indexes taken from the actual serialization.

### Publication

- **New destination.** The destination must not exist. Generation writes and checks a private sibling staging directory, then renames the complete directory into place. Existing output is never overwritten.
- **Repeatable.** Exporting again with the same saved project, image, exporter version and optional rebuilt bytes produces identical package files.
- **Snapshot.** The mapping digest identifies the saved mapping as it was loaded. Publication does not claim that the project files have not changed since loading.
- **Refusal.** When a limit is exceeded, or the export is refused or cancelled, the requested destination is not published and private staging is removed.
- **Location.** Store generated packages and reports under ignored output directories. Do not commit them as canonical mapping knowledge.

| Limit | Default | Notes |
|---|---|---|
| Files per package | 4,096 | Matches the reader's default ceiling. `ExportOptions.package_files` can lower it, not raise it. |
| Object size | 64 MiB | `ExportOptions` can lower it. |
| Staging | 512 MiB | `ExportOptions` can lower it. Owners, layout, origin windows, rebuilt inputs, serialization and hashing copies are charged before allocation and publication. |

## Ordering

- **COFF sections** are ordered by original RVA. Function and data symbols are ordered by known original address. Stable IDs break address ties.
- **Undefined dependencies** with known original RVAs take part in symbol ordering but are still undefined. Externals with no address follow, in ID order.
- **Unchanged.** Contribution bytes and section-relative symbol offsets do not change.
- **Tables.** `contributions.csv` and `symbols.csv` are ordered across all table parts by numeric original RVA, then unit ID, then record ID. Rows with no address come last. Unit rows follow ID order. `object-symbols.csv` lists the actual serialization order of each object and its raw-index joins.
- **Shared addresses.** Folded aliases and copied emissions can share an original address. Their ID tie-break does not mean they had separate physical positions in the original binary.
- **Linking.** Export order does not decide where a later linker places anything.

## Directory layout

```text
export.toml
units.csv
contributions.csv
symbols.csv
object-symbols.csv
relocations.csv
selected-emissions.csv
validation.csv
<optional tables, below>
objects/<module object_path>
rebuilt/<module object_path>       # only supplied pairs
```

- **Parts.** Each CSV family can continue in `NAME-1.csv`, `NAME-2.csv` and so on. Read every part in numeric order, starting with the file without a suffix.
- **Empty families** still have a first file with only the header.
- **Text.** Tables use UTF-8, LF, comma separation and double-quote escaping, with no multiline cells. Empty optional cells mean absent or unknown.

| Limit | Value |
|---|---|
| Data records per part | 4,096 |
| Bytes per part | 512 KiB |
| Encoded row | 4 KiB |

## Manifest

`export.toml` starts with these two lines:

```toml
format = "diffzilla-package"
revision = 2
```

A reader checks both values and that they are the first two lines. The remaining keys are closed: an unknown key, including a version marker from an older package, refuses the package.

| Field | Meaning |
|---|---|
| `format`, `revision` | `"diffzilla-package"` and integer `2`, on the first two lines. |
| `export_mode` | `"physical"` or `"unfolded"`. |
| `project_id`, `image_id` | Stable native identities. |
| `image_sha256`, `image_base` | Original image identity and base. The base is a TOML integer. |
| `image_format`, `machine` | `"pe32"`, `"i386"`. |
| `mapping_digest` | Saved [mapping digest](#mapping-identity). |
| `exporter_version` | Version of the application that wrote the package. |
| `export_scope` | `"module"` or `"project"`. |
| `units`, `exported`, `blocked`, `empty` | Integer counts of units and results. They must agree with `units.csv`. |
| `checks` | `project_structure`, `dependency_closure`, `image_identity`, `file_backing`, `coff_validation`. |
| `post_link_patch_set_sha256` | Optional. Present only for the [compiler-preimage byte basis](export-package-features.md#compiler-preimage-byte-basis). |
| `grouped_section_names` | Optional `true`. Present only when the project reviews [grouped section names](export-package-features.md#grouped-section-names). |
| `compiler` | Optional `"watcom10.5"` or `"watcom10.6"`. Present for every project with this compiler, and for no other. Comparisons with the package follow the compiler's rules. Builds from before Watcom support refuse such a package. |
| `comparison_unit_selection`, `emission_selection` | `"all"` or `"explicit"`. |
| `selected_unit_digest`, `selected_emissions`, `selected_emission_digest` | Selected unit and emission identities. Each digest hashes the sorted IDs, each followed by LF. |
| `export_id` | SHA-256 of the framed package files, as in [package identity](#package-identity). Always the last line. |

**Checks.** `checks` lists only the checks the exporter ran. It does not claim a separate object inspection, a link, a comparison run or a matching score. A comparison run must record its own tool, version, options and defaults, because a direct diff and report generation can have different defaults.

## Optional parts

A package includes an optional table only when it uses that part, and a reader works out the parts from the tables present. Each part comes as a complete set; a partial set refuses the package.

| Part | Tables | Present when |
|---|---|---|
| [Typed switch storage](export-package-features.md#function-owned-switch-storage) | `function-storage-v2` | At least one typed range is emitted. Never only a header. |
| [Physical comparison ownership](export-package-features.md#physical-comparison-ownership) | `function-comparison-storage-v1` | At least one comparison range is emitted. Never only a header. |
| [Reference source classification](export-package-features.md#reference-source-classification) | `reference-source-classification-v1` | At least one classification is emitted. Never only a header. |
| Ordinary data views | `ordinary-data-views-v1` | At least one view is emitted. Never only a header. |
| [Weak externals](export-package-features.md#weak-externals) | `weak-externals-v1`, `weak-reference-projections-v1`, `weak-ordinary-overrides-v2` | The project has weak records. All three are present, with only a header when empty. |
| [Replicated definitions](export-package-features.md#replicated-definitions) | `replicated-groups-v1`, `replicated-copies-v1`, `replicated-aliases-v1`, `replicated-omissions-v1`, `replicated-routes-v1` | The project has replicated records. All five are present. |

Weak packages also add columns to `symbols.csv` and `relocations.csv`, described with that part. The `-v1` and `-v2` suffixes are part of the table names from their history; they are not versions to negotiate.

## CSV headers

| Family | Header |
|---|---|
| `units` | `id,name,status,object_path,sha256,errors,warnings,rebuilt_path,rebuilt_sha256,module,translation_unit,source_view` |
| `contributions` | `unit,id,module,section,rva,size,kind,alignment,emitted_alignment,object_path,object_section,raw_offset,canonical_contribution,group,member,emission,verification_digest` |
| `symbols` | `unit,id,name,display_name,kind,binding,rva,file_offset,size,module,contribution,type,catalog,provenance,canonical_symbol,group,member,emission,definition_section,definition_offset,absolute_value` |
| `object-symbols` | `role,object_sha256,symbol_index,unit,section_index,offset,symbol` |
| `relocations` | `unit,id,reference,section,offset,kind,target_symbol,target_section,addend,original_source,original_destination,original_addend,source_member,source_emission,choice,target_member,object_path,object_sha256,target_symbol_index,provenance,original_absolute_destination,observed_absolute_value` |
| `selected-emissions` | `id,member,unit,source_view,required,provenance` |
| `validation` | `unit,severity,code,entity,module,message` |

### Units

| Column | Meaning |
|---|---|
| `id` | The export unit: the module ID, or a comparison-unit ID in unfolded mode. |
| `name` | The unit's saved name. |
| `module`, `translation_unit`, `source_view` | The unit's native identity. |
| `status` | `exported`, `blocked` or `empty`. |
| `object_path`, `rebuilt_path` | Package-relative paths with forward slashes. Empty for units that were not exported. |
| `sha256`, `rebuilt_sha256` | Hashes of those files. Empty for units that were not exported. |
| `errors`, `warnings` | Counts of the unit's diagnostics. |

### Contributions

| Column | Meaning |
|---|---|
| `unit` | The export unit that contains the section. |
| `id` | The contribution ID. |
| `module` | The owning module. |
| `section` | The native logical-section ID. |
| `rva`, `size`, `kind`, `alignment` | Native allocation facts, unchanged. |
| `emitted_alignment` | The actual COFF alignment, recorded separately. |
| `object_section` | The one-based COFF section number. |
| `raw_offset` | The section's file-data offset; zero for BSS. |
| `canonical_contribution`, `group`, `member`, `emission`, `verification_digest` | Fold columns; see [folded comparison](export-package-features.md#folded-comparison). |

A contribution is not split because it crosses a metadata partition. A COMMON allocation has no section, so it has no row here; see [COMMON symbols](export-package-features.md#common-symbols-v1).

### Symbols

| Column | Meaning |
|---|---|
| `unit` | The object in which this symbol was emitted. |
| `module` | The symbol's owning module when it has a contribution, or the module that defines an absolute symbol in that module's own object. It need not equal `unit`. External definitions and definitions without an owner can leave it empty. |
| `rva`, `file_offset`, `size`, `display_name`, `type`, `catalog`, `provenance` | Optional knowledge, not object layout made up by the exporter. `file_offset` is present only when the original RVA has file backing. |
| `absolute_value` | See [absolute references](export-package-features.md#absolute-references). |

- **Anchors.** Contribution anchors appear as emitted symbols with `anchor:` IDs and their contribution identity.
- **Aliases.** Saved alias rows do not become extra object symbols.

### Object-symbol joins

| Column | Meaning |
|---|---|
| `role` | `reference`. |
| `object_sha256`, `symbol_index` | Together, one raw COFF symbol-table slot. **The index counts section auxiliary slots and is not an objdiff symbol-array index.** |
| `unit` | The export unit. |
| `section_index` | One-based for a definition in a section. Zero for an undefined external, an absolute definition and a COMMON symbol. |
| `offset` | The section-relative value. Zero for an undefined external; the fixed value for an absolute definition; the size for a COMMON symbol. |
| `symbol` | The native symbol ID. |

Generated section symbols and auxiliary records have no native symbol IDs, so they have no rows here.

### Validation

| Column | Meaning |
|---|---|
| `unit` | The exported or blocked unit the diagnostic belongs to. |
| `module` | The diagnostic's own scope. It can differ from `unit`, or be empty for a global fact. |
| `entity` | Can be empty. |
| `severity` | `warning` or `error`. |

Read validation together with units: a complete whole-project package does not mean that every unit passed.

| Warning code | Meaning |
|---|---|
| `data-without-relocation-evidence` | Counts data symbols with no relocation evidence, outside modules with `origin = "resources"`. Their pointer values are exported as plain numbers. |
| `possible-pointers-without-relocation` | Counts possible pointers exported as plain numbers in data symbols that have relocation evidence for other fields. |
| `resource-tree-offset` | Counts image-relative fields in modules with `origin = "resources"` that point inside the loaded `.rsrc` section and export as plain numbers. Relinking `.rsrc` byte for byte requires a resource compiler step. The loader never relocates the resource tree, so these modules get no `data-without-relocation-evidence` warning. |

## Package identity

To reproduce `export_id`:

1. List every package file by its UTF-8 relative path with forward slashes, sorted by those path bytes.
2. For `export.toml`, leave out the final `export_id = ...` line. Other files are used unchanged.
3. For each file, append the path's byte length as an unsigned little-endian 64-bit value, the path bytes, the content's byte length in the same encoding, and the content bytes.
4. Hash the result with SHA-256.

- **Covered:** objects, copied rebuilt objects, the manifest and every diagnostics, join and table part.
- **Not covered:** job IDs, timestamps, input paths on the local machine and local receipt journals. None of these are in the package.
- **Meaning.** Hashes prove that the content is the same, not that it is correct.
- **Self-contained.** The package records no machine-local paths.

## Optional rebuilt pairing

- **One module.** `--rebuilt-object` belongs to a one-module export.
- **Whole project.** `--rebuilt-root` belongs to a whole-project export, where the exporter looks for each module's `object_path`. A missing file leaves that unit unpaired.
- **Inputs** must be ordinary i386 COFF objects. Their bytes are copied to `rebuilt/`, below the same module-relative path used under `objects/`.
- **No comparison.** Pairing does not run a comparison, and an export has no score threshold.

## Export verifier

[`tools/verify_export.py`](../../tools/verify_export.py) checks a native export against its saved project and the original image. It parses the COFF and package data on its own, evaluates the saved anchor and addend intent, and compares the original observations separately. [`verify_export_suite.py`](../../tools/verify_export_suite.py) audits a declared public profile and repeated packages. [Testing](../development/testing.md#native-export-verification) gives the commands and limitations.

## Feature tables

Optional parts of a package are described in the [export package feature tables reference](export-package-features.md):

- [Compiler-preimage byte basis](export-package-features.md#compiler-preimage-byte-basis)
- [Folded comparison](export-package-features.md#folded-comparison)
- [Function-owned switch storage](export-package-features.md#function-owned-switch-storage)
- [Physical comparison ownership](export-package-features.md#physical-comparison-ownership)
- [Reference source classification](export-package-features.md#reference-source-classification)
- [Grouped section names](export-package-features.md#grouped-section-names)
- [Absolute references](export-package-features.md#absolute-references)
- [Weak externals](export-package-features.md#weak-externals)
- [Replicated definitions](export-package-features.md#replicated-definitions)
- [Symbol leads](export-package-features.md#symbol-lead-v1)
- [Symbol places](export-package-features.md#symbol-places-v1)
- [COMMON symbols](export-package-features.md#common-symbols-v1)
- [Relocation aliases](export-package-features.md#reference-aliases-v1)

[Documentation index](../index.md) · [README](../../README.md)
