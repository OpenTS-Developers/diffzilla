# Export package reference

An export package is a directory: `export.toml`, CSV tables and one COFF object per exported unit. Its manifest specifies the format, `diffzilla-package`, and its revision, currently 2. Which optional parts a package uses (weak externals, replicated definitions, storage and data annotations, a compiler byte basis) follows from the tables and keys it contains, not from version numbers. The package records saved mapping knowledge and the original image identity; it does not replace canonical metadata or receipt history.

Packages written before revision 1 carry `schema_version` and `coff_writer_version` instead of a format name. They and revision 1 packages are not read or converted: the reader refuses them with "Package from an older version: export it again with this one", and the project is exported again.

## Mapping identity

`mapping_digest` hashes canonical mapping files with the native path/content framing, excluding only the reserved `diff.toml` and `diff/` namespace. Toolchain knowledge in `project.toml` remains included.

Save guards, receipt replay, recovery and stale-writer checks still use the full project digest, including diff settings. A settings-only save changes that identity but leaves export bytes and `export_id` unchanged.

## Scope, validation and publication

| Scope | Outcome |
|---|---|
| One module | A failing dependency gate refuses the export; no completed package is published |
| Whole project | Each failing unit is `blocked` with diagnostics and no object; other units continue |
| Unit owning no allocation, emission or weak declaration | empty, with no object |

Whole-project units are ordered by stable module ID. There must be at least one module. The CLI returns 3 if any whole-project unit was blocked, but still publishes the complete result; otherwise it returns 0. Ordinary validation/I/O failures return 1. See [CLI](cli.md) for exact arguments.

The original image must match project SHA-256, base and size. Each module's dependency closure is validated before contribution bytes are read. Referenced anchors bring their owning allocation into that closure, even across modules. Unrelated ordinary module errors do not block a valid named module; unsupported project revisions, features and reserved ownership versions are global errors. Initialized contributions require complete file backing. In physical layout each contribution becomes one COFF section; unfolded emissions can slice and copy that layout as described below. BSS has its logical size with a zero raw-data pointer and no payload. Unknown historical alignment remains recorded as unknown; the comparison profile emits alignment 1 with a warning.

A referenced external stays external; its known original RVA is provenance, not an invented definition in this object. Output uses [the declared writer subset](../development/core.md) and exact serialization-derived indices.

The package has at most 4,096 files, matching the default reader ceiling. Native ExportOptions.package_files can lower this ceiling; it cannot raise it. Exceeding it refuses publication and removes private staging.

The destination must be new. Generation writes and verifies private sibling staging, then renames the complete directory into place. Existing output is never overwritten. Repeating an export with identical saved project, image, exporter version and optional rebuilt bytes produces identical package files. The mapping digest identifies the loaded saved mapping projection; publication does not assert that project files have remained unchanged since loading.

## Ordering

COFF sections are ordered by original RVA and explicit function/data symbols by known original address. Stable IDs break address ties. Undefined dependencies with known original RVAs participate in symbol ordering but remain undefined; addressless externals follow in ID order. Contribution bytes and section-relative symbol offsets do not change.

`contributions.csv` and `symbols.csv` are globally ordered by numeric original RVA, then unit ID and record ID, across all table parts. Addressless rows come last. Unit rows follow ID order, and `object-symbols.csv` lists the actual per-object serialization order and raw-index joins.

Folded aliases and copied emissions can share an original address; their ID tie-break does not imply distinct physical positions in the original binary. Export order does not guarantee placement by a later linker.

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

Each CSV family may continue in `NAME-1.csv`, `NAME-2.csv`, and so on. Read every part in numeric order, starting with the unsuffixed file. Empty families still have a header-only first file. A part has at most 4,096 data records and 512 KiB; an encoded row is at most 4 KiB. Tables use UTF-8, LF, comma separation and double-quote escaping, without multiline cells. Empty optional cells mean absent/unknown.

## Manifest

`export.toml` starts with exactly these two lines:

```toml
format = "diffzilla-package"
revision = 2
```

A reader checks both values and that they are the first two lines. A later revision is refused ("needs a newer diffzilla") rather than read in part. The remaining keys are closed: an unknown key, including a version marker from an older package, refuses the package.

| Field | Meaning |
|---|---|
| `format`, `revision` | `"diffzilla-package"` and integer `2`, on the first two lines |
| `export_mode` | `"physical"` or `"unfolded"` |
| `project_id`, `image_id` | Stable native identities |
| `image_sha256`, `image_base` | Original image identity and base; base is a TOML integer |
| `image_format`, `machine` | `"pe32"`, `"i386"` |
| `mapping_digest` | Saved mapping digest, as above |
| `exporter_version` | Writer/package application version |
| `export_scope` | `"module"` or `"project"` |
| `units`, `exported`, `blocked`, `empty` | Integer unit/result counts; they must agree with `units.csv` |
| `checks` | `project_structure`, `dependency_closure`, `image_identity`, `file_backing`, `coff_validation` |
| `post_link_patch_set_sha256` | Optional; present exactly for the [compiler-preimage byte basis](#compiler-preimage-byte-basis) |
| `grouped_section_names` | Optional `true`; present exactly when the project reviews [grouped section names](#grouped-section-names) |
| `comparison_unit_selection`, `emission_selection` | `"all"` or `"explicit"` |
| `selected_unit_digest`, `selected_emissions`, `selected_emission_digest` | Selected unit and emission identities; digests hash sorted IDs, each followed by LF |
| `export_id` | SHA-256 of framed package files, defined below; always the last line |

The listed checks are only those the exporter performed. They do not claim independent object inspection, linking, a comparison run, or a matching score. Comparison runs must separately record tool/version/options/defaults: direct diff and report generation can have different defaults.

## Optional parts

A package includes an optional table only when it uses that part, and a reader derives the parts from the tables present. Each part comes as a complete set; a partial set refuses the package.

| Part | Tables | Present when |
|---|---|---|
| [Typed switch storage](#function-owned-switch-storage) | `function-storage-v2` | At least one emitted typed range; never header-only |
| [Physical comparison ownership](#physical-comparison-ownership) | `function-comparison-storage-v1` | At least one emitted comparison range; never header-only |
| [Reference source classification](#reference-source-classification) | `reference-source-classification-v1` | At least one emitted classification; never header-only |
| Ordinary data views | `ordinary-data-views-v1` | At least one emitted view; never header-only |
| [Weak externals](#weak-externals) | `weak-externals-v1`, `weak-reference-projections-v1`, `weak-ordinary-overrides-v2` | The project has weak records; all three are present, header-only when empty |
| [Replicated definitions](#replicated-definitions) | `replicated-groups-v1`, `replicated-copies-v1`, `replicated-aliases-v1`, `replicated-omissions-v1`, `replicated-routes-v1` | The project has replicated records; all five are present |

Weak packages also add columns to `symbols.csv` and `relocations.csv`, described with that part. Table names keep their historical `-v1`/`-v2` suffixes; they are names, not versions to negotiate.

## Exact CSV schemas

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

`id` is the export unit: the module ID, or an explicit comparison-unit ID in unfolded mode. `name` is its saved name, and `module`, `translation_unit` and `source_view` keep its native identity. `status` is `exported`, `blocked` or `empty`. Object/rebuilt paths are package-relative forward-slash paths, with their hashes in `sha256`/`rebuilt_sha256`. `errors` and `warnings` count that unit's diagnostics. Non-exported units have no object/pair paths or hashes.

### Contributions

`unit` is the export unit holding the section. `id` is the contribution ID, `module` its owning module, and `section` the native logical-section ID. `rva`, `size`, `kind`, `alignment` preserve native allocation facts; `emitted_alignment` records actual COFF alignment independently. `object_section` is the one-based COFF section number; `raw_offset` is its file-data offset, zero for BSS. An original contribution is not split merely because it crosses a metadata partition. The fold columns are described under [folded comparison](#folded-comparison).

### Symbols

`unit` identifies the object in which this symbol was emitted. `module` is the symbol's owning module when it has a contribution; it need not equal `unit`. External/ownerless definitions can have no owner. `rva`, `file_offset`, `size`, `display_name`, `type`, `catalog` and `provenance` describe optional knowledge, not object-layout inventions. Physical file offset is present only if the original RVA has backing. Contribution anchors appear as explicit emitted symbols with `anchor:` IDs and their contribution identity. Retained alias rows do not become additional object symbols. `absolute_value` is described under [absolute references](#absolute-references).

### Exact object-symbol joins

`role` is `reference`. `object_sha256` plus `symbol_index` identifies an exact raw COFF symbol-table slot. **It includes section auxiliary slots and is not an objdiff symbol-array index.** `unit` identifies the export unit, `section_index` is one-based for a definition and zero for an undefined external, and `offset` is the section-relative value or zero for an undefined external. `symbol` is the native explicit symbol ID. Generated section symbols/auxiliary records have no native explicit symbol IDs and therefore no rows here.

### Validation

`unit` assigns a diagnostic to the exported/blocked unit. `module` preserves the diagnostic's own scope, which can differ or be empty for a global fact. `entity` can be empty. Severity is `warning` or `error`. Read validation together with units; completion of a whole-project package does not mean every unit passed.

## Package identity

To reproduce `export_id`:

1. Enumerate every package file using its UTF-8 relative forward-slash path, sorted by those path bytes.
2. For `export.toml`, omit the final `export_id = ...` line. Other file bytes are unchanged.
3. For each file append its path-byte length as an unsigned little-endian 64-bit value, then path bytes, then content-byte length in the same encoding, then content bytes.
4. SHA-256 the concatenated framing.

This covers objects, copied rebuilt objects, manifest and every diagnostics/join/table part. Volatile job IDs, timestamps, machine-local input paths and local receipt journals are not part of the package. Hashes establish content identity, not semantic correctness by themselves.

## Optional rebuilt pairing

`--rebuilt-object` belongs to one-module export. `--rebuilt-root` belongs to whole-project export, where the exporter looks for each module's `object_path`. A missing file leaves that unit unpaired. Supplied inputs must be ordinary i386 COFF objects; bytes are copied to `rebuilt/` below the same module-relative path used under `objects/`.

Pairing does not run a comparison, and an export imposes no score threshold.

## Independent verification

[`tools/verify_export.py`](../../tools/verify_export.py) checks a native export against its saved project and the original image. It independently parses COFF/package data, evaluates saved anchor/addend intent and compares original observations separately. [`verify_export_suite.py`](../../tools/verify_export_suite.py) audits a declared public profile and repeated packages. See [testing](../development/testing.md#native-export-verification) for commands and limitations.

Store generated packages and reports under ignored output directories. Do not commit them as canonical mapping knowledge.

## Compiler-preimage byte basis

A package from a project with source-bound native `post-link-patches = 1` evidence
carries `post_link_patch_set_sha256 = "<64 lowercase hex>"`; no other package does.
`image_sha256` continues to identify the raw executable and `mapping_digest`
includes the patch declarations and preimage blocks. This does not change COFF
encoding. A missing or malformed digest refuses native capture and independent
verification.

Object bytes use complete known compiler preimages at original mapping
coordinates. Raw observations stay unchanged. Unknown bytes
intersecting an exported payload refuse it. A package reader checks internal
consistency and labels the compiler-byte basis. With an original image supplied,
reports verify source identity but leave restored `target_bytes_verified` false.
Saved and package CLI reports both expose `byte_basis`; a compiler package reports
`compiler-preimage-v1` with the captured patch-set identity. This label does not
upgrade raw image identity verification into verification of restored target bytes.

Weak records compose with this byte basis. Native and independent consumers audit
raw observations separately from compiler intent and validate selected fallback
dependencies, including unused declarations. Replica proof families use their
changed/unknown-byte gates. Weak link selection remains unclaimed. They do not
derive literal values from raw bytes for this basis.

The independent verifier requires the saved mapping and original executable. It
recomputes patch capture identity and verifies compiler bytes, raw observations,
patched reference intent and BSS backing independently. Hash consistency alone
cannot prove the author's historical preimage claim. Fold, ordinary-data,
source-classification, strict-v2 storage and comparison-v1 storage predicates replay
the compiler view and require its dependency seals. Unknown bytes needed by a
predicate or exported payload still refuse. Weak, replicated and unsupported storage
kinds use their changed/unknown-byte gates.

## Folded comparison

Native export defaults to unfolded mode and resolves enabled reviewed emissions.
Physical mode preserves module layout. Projects without fold records use their
ownership and layout. The manifest's selection keys record which units and
emissions were selected; `selected-emissions.csv` lists the emissions.

Each emission uses a dedicated section at its real original span. The owner unit
slices active folded spans out of its physical layout. The canonical function is
not emitted as an extra provider. Foreign-only emissions can leave the owner unit
empty. Native allocation records remain unchanged.

Established positive external Function extents produce ordinary function-definition
auxiliaries with TotalSize and next function primary index. Unknown extents stay
unknown. Local definitions use local binding and exact dedicated sections.
All raw indices count auxiliary slots.

Canonical references and destinations remain unchanged. Contextual choices select
logical names and derive signed emitted addends. Internal relative branches use
their target within the copy, using a section symbol when relocation is required.
Missing roles, ambiguous/local targets, stale proofs, crossing symbols/fields and
colliding identities refuse explicitly.

The initial subset is a contiguous i386 body of at most 64 KiB with complete
instruction and relocation coverage. Detached code, shared tails, inline tables,
EH/TLS packages, call-pop/internal-subroutine dependencies and processor-environment
instructions are unsupported. The independent decoder refuses unfamiliar encodings
rather than guessing a length. Physical export remains available.

Objects are limited to 64 MiB and staging to 512 MiB. Native ExportOptions can lower
these ceilings. Owners, layout, origin windows, rebuilt inputs, serialization and
hashing copies are charged before allocation/publication. Refusal or cancellation
leaves the requested destination unpublished.

The independent verifier derives expected copies, definitions and source-context
references from native records. It checks current proofs, decodes original control
flow, evaluates original arithmetic and validates bytes, auxiliary sizes, indices,
routing, addends and joins. Package joins are not their own proof.

## Function-owned switch storage

A reviewed switch range is internal storage of its owning function in `.text`, not a standalone object or function.
The export includes the original contribution bytes and all reference fields, omits the reviewed table primary symbols and joins,
and routes each dispatch to the owner function plus its exact byte offset. It does not emit replacement class-6 table symbols.
Compiler objects and their internal labels are never changed.

The native executable extent and `symbols.csv.size` remain the established instruction extent. The owner's COFF `TotalSize`
covers its reviewed comparison storage, including alignment and tables. Progress must use the executable extent, not this auxiliary size.
Ownership is the [v2 relation](project-format.md#reviewed-function-owned-switch-storage), exported as typed ranges in
`function-storage-v2.csv` parts. The table is present only when at least one range is emitted. Consumers must understand it;
ignoring it would lose the meaning of suppressed native storage identities.

The exact header is:

```text
unit,evidence,function,role,symbol,rva,size,executable_size,owner_size,comparison_size,dependency_digest
```

Each row describes one verified range, not a new function or object:

| Cell | Meaning |
|---|---|
| `unit`, `evidence`, `function` | Comparison unit, native ownership-evidence ID and owner Function ID |
| `role` | `executable`, `pointer`, `selector` or `padding` |
| `symbol` | Owner ID for executable ranges; retained native storage ID for pointer/selector ranges; empty for padding |
| `rva`, `size` | Exact original range geometry |
| `executable_size` | Sum of all executable spans for this owner |
| `owner_size` | Retained native Function size, unchanged in native/export `symbols.csv` |
| `comparison_size` | Complete envelope length from owner entry to exclusive storage end |
| `dependency_digest` | Native dependency freshness digest, not a semantic certificate |

The executable count, native owner size and comparison envelope are separate values. The owner's COFF function auxiliary uses the comparison envelope. Original bytes and canonical reference IDs/decisions/observations stay unchanged. Dispatch and selector operands are emitted against the owner plus their exact byte offsets; the original native anchor/addend remains recorded as provenance. Only proved internal storage primaries and joins are omitted. Case/code labels are not suppressed merely because they lie within the owner's envelope. Unrelated symbols, ordinary data and folded emissions keep their existing rules.

The [relation](project-format.md#reviewed-function-owned-switch-storage) preserves compound native identities and enumerates physical pointer slots from accepted canonical DIR32 records. Explicit code spans can include executable bytes after storage islands. Byte proof requires read-only original `.text` and flat PE32 addressing; equivalent reaching comparisons may merge at a shared unsigned guard. This is separate from folded-body copying: overlapping a reviewed fold remains a refusal. [Supported formats](supported-formats.md#reviewed-switch-storage) describes the current conservative proof grammar, unsupported control effects and prerequisites.

The independent verifier requires an already installed Capstone x86-32 decoder with skip-data disabled. It derives ranges, pointer fields, destinations and all-path bounds from native records and original bytes rather than accepting these annotations or a native verdict as proof. It checks exact typed rows, retained/suppressed definitions, relocation arithmetic, auxiliary sizes and raw indices. Missing Capstone is a verification prerequisite failure; neither native export nor the verifier downloads it. A successful package hash alone does not establish any of these semantic checks.

## Physical comparison ownership

An emitted `function-owned-comparison-storage-v1` relation adds `function-comparison-storage-v1*.csv` parts, and only then.
Switch-storage annotations and all ordinary allocation/symbol/relocation rules are unchanged. A reader must not
reinterpret the relation as a strict switch proof.

The exact header is the switch-storage range header followed by `index_domains,indirect_calls`:

```text
unit,evidence,function,role,symbol,rva,size,executable_size,owner_size,comparison_size,dependency_digest,index_domains,indirect_calls
```

Range cells use their switch-storage meanings. Each row repeats `index_domains = unproved` and the exact unresolved indirect CALL head RVAs,
ordered numerically and separated by semicolons (empty if none). Both executable and native owner sizes are code-only under this contract.
The raw COFF function auxiliary uses the separate comparison envelope. Owned tables keep their native identities without standalone
object definitions or joins. Dispatch operands and pointer entries preserve their original anchor/addend arithmetic through the owning function.
Ordinary writable data and callback definitions keep their normal objects and are never absorbed merely because code calls through them.

The independent verifier recognizes the required feature, rehashes the original PE, reconstructs dependency framing and physical ranges,
decodes original code with Capstone, enumerates all canonical pointer fields and indirect sites, and checks raw COFF bytes/fields/auxiliaries/joins.
It does not trust these rows, a native ready verdict or an uploaded CFG as a certificate. Rehashed annotation tampering, omitted sites/slots,
wrong arithmetic, stale dependencies, neighbor overlap and cross-relation substitution refuse. Strict switch all-path replay is still required
for strict switch rows, including in mixed packages. No runtime safety or index-bound result follows from physical comparison ownership.

## Reference source classification

An emitted `reference-source-classification-v1` claim adds `reference-source-classification-v1*.csv` parts, and only then. The exact header is:

```text
evidence,reference,classification,source,candidate_size,element_size,view_symbol,view_rva,view_size,dependency_digest
```

Each row joins the exact native Evidence, historical Reference and allocated view symbol. Source/view coordinates are original RVAs;
`candidate_size = 4` gives the numeric hint width and `element_size = 1` records the authenticated BYTE consumer role.
The historical rejected tuple, ordinary data symbol/object, source bytes and genuine consumer relocations remain unchanged.
The hint itself gains no COFF relocation or invented pointer object. Classification alone does not add code/data progress or runtime guarantees.

The independent verifier reconstructs the dependency closure and complete original consumer proof with Capstone, compares every annotation
cell and exact header, and checks ordinary raw COFF definitions, fields, auxiliary sizes and joins. A rehashed package cannot authenticate
changed annotation semantics. Missing or header-only tables, stale dependencies and altered historical tuples refuse.

## Grouped section names

A project with grouped-section records exports packages with `grouped_section_names = true`; other packages omit the key. The key covers the whole project, including units the package leaves out, so it is not derived from the section names present. Each contribution with a reviewed grouped name is emitted in a COFF section of that name, as are its slices and copied fold emissions. Names longer than eight bytes use the string table. Section order, alignment, storage, symbols and relocations are unchanged. The native reader refuses any value other than `true`. tools/verify_export.py rereads the records independently, requires the key exactly when the project has grouped-section records, and checks every emitted section name.

## Absolute references

`symbols.csv` ends with `absolute_value`. A populated cell denotes a known fixed 32-bit value. Its symbol has no RVA, file offset, storage extent, owning module, or contribution, and joins an undefined external COFF record with value zero.

`relocations.csv` ends with `original_absolute_destination` and `observed_absolute_value`. Fixed destinations leave `original_destination` empty. The expression is `absolute_value + addend`, with no image base; only DIR32 is supported. An optional saved fixed observation is checked against the original field independently. Ordinary image references leave these fields empty.

The writer emits the addend in the COFF field and leaves CRT resolution to the linker. Package captures restore the original fixed field value and use the target's domain for strict comparison. Physical units and unfolded copies use this same contract. Mapping identities and `export_id` cover these records.

## Weak externals

A project with weak records publishes a package with three weak tables, all
required even when their first files contain only a header:
`weak-externals-v1`, `weak-reference-projections-v1` and
`weak-ordinary-overrides-v2`. A package without weak records has none of them.
Objects containing weak primaries use the weak COFF encoding; other objects in
the same package do not change.

`symbols.csv` appends `weak_declaration` after `absolute_value`. It is empty for
ordinary symbols. A populated cell joins a synthetic weak primary with external
binding, raw storage class 105 and exactly one auxiliary. That primary has no
RVA, file offset, size, owning allocation, canonical symbol, group, member or
emission. Its definition section/offset are zero. Its reference to an ordinary
fallback is a resolver contract, not an intrinsic address.

`weak-externals-v1.csv` has these columns:

~~~text
unit,declaration,symbol,name,fallback,search,unit_kind,native_unit,fallback_kind,fallback_id,provenance
~~~

declaration is the stable native Evidence ID. symbol and fallback join emitted
symbol IDs in that unit. The auxiliary contains the fallback's exact raw primary
index, search characteristic 1/2/3, and ten zero reserved bytes. Auxiliary slots
participate in all subsequent raw indices. unit_kind is module or unit;
native_unit records the exact implicit-module or explicit-comparison-unit ID.
fallback_kind is symbol or member, and fallback_id records that native identity.
The fallback remains an ordinary defined/undefined external dependency with
known original image coordinates. It cannot be local, absolute, common or weak.

A unit containing only an unused weak declaration still exports an object and
its fallback dependency, even with no sections. Unused declarations are recorded
in this table. Unit weak declarations are compared separately from instruction
and data byte scores; an unused resolver declaration does not define a body.

`relocations.csv` appends `weak_declaration`, `weak_projection` and
`ordinary_override` after the two absolute-reference columns. Ordinary fields
leave them empty. A projected field records its canonical reference ID, source
occurrence, original destination and original addend. The emitted target/addend
are the separate reviewed weak expression; their arithmetic must reproduce the
declared original preimage.

`weak-reference-projections-v1.csv` has these columns:

~~~text
unit,projection,relocation,reference,declaration,context,source,addend,provenance
~~~

projection is the native Evidence ID; relocation identifies the emitted field;
reference identifies its canonical native reference. context is canonical,
member or emission. Canonical source is empty; copied contexts record the exact
member/emission ID. Only effective projections are emitted: emission overrides
member, and canonical does not spill into copies. A simultaneous fold choice
must identify the same fallback member. Internal copied branches and closed
function-storage fields follow their existing restrictions.

`weak-ordinary-overrides-v2.csv` records ordinary overrides. Its closed header is:

~~~text
unit,override,relocation,reference,unit_kind,native_unit,context,source,provenance
~~~

override identifies the native weak-reference-v2 Evidence row. relocation and
reference identify the emitted field and its accepted canonical reference.
unit_kind is module or unit; native_unit records the exact native scope ID and
equals the output unit. context is canonical, member or emission. Canonical
source is empty; copied contexts record the exact member/emission ID. provenance
records the reviewed Source ID and positive record number.

Each row describes an effective decision. Emission scope takes precedence over
a member default, whether the selected decision is weak or ordinary. An ordinary
decision stops weak inheritance while preserving the canonical target/addend and
applicable folded target choice. It does not delete unused declarations, expand
a member default into current copies, or define a new target. A disabled
occurrence can retain stored ordinary intent without emitting a row.

An ordinary field has a nonempty ordinary_override and empty weak_declaration /
weak_projection cells. A weak field has the converse. Sidecar and relocation IDs,
source contexts and arithmetic must agree, and every sidecar row must be
consumed. Unknown columns and reserved table families are refused.
Weak projections and ordinary overrides together have at most 65,536 effective
rows; declarations have at most 4,096. Existing CSV part/line bounds apply.

The package reader checks these joins against captured COFF primaries,
auxiliaries, source instances and addends. It restores the original bytes for
display while retaining the weak expression, and exposes the reviewed ordinary
ID on the restored original side. It never decorates a weak primary with an
unconditional address or value from its fallback. Reading the rebuilt object does
not attribute a mapping decision to the compiler output. Copied internal branches
use their section-relative targets. Fixed values keep their domain, including
ABS zero. CRT-owned __except_list remains an undefined external in emitted COFF;
the package does not synthesize its ABS definition or prove a linked destination.

Internal consistency and hashes do not prove that package claims match the
saved mapping. The independent verifier reconstructs declarations, mandatory
fallbacks, effective projections and ordinary decisions from native
Source/Evidence records, then checks every raw index, search mode, addend and
origin. Rehashed coherent changes to search mode, evidence IDs, provenance,
canonical-addend claims or omitted obligations still fail against that mapping.
No whole-link resolution is inferred; archive extraction and selected strong
definitions require separate link-context evidence. Retained live/saved-project
captures also apply reviewed weak projections.

## Replicated definitions

A project with a stored replica policy review publishes the replica tables:
`replicated-groups-v1`, `replicated-copies-v1`, `replicated-aliases-v1`,
`replicated-omissions-v1` and `replicated-routes-v1`. Every family has a first
CSV part, including empty families; a package with only some of them is refused.
Replicated records without a stored policy review cannot be exported. COFF object
encoding is unchanged, including with weak externals. Ordinary projects have no
replica tables and keep their output bytes.

Groups, copies and aliases list the complete original census even in a partial
package. Omissions include only selected units that actually lowered their layout,
including empty units; blocked-unit routes and omissions do not survive rollback.

Groups record review IDs, component digests, acknowledgements and the home
definition. Copies list native and effective unit identities, original owner
geometry, storage and linkage. Alias membership records its original name,
coordinates and extent alongside the projected output and canonical
representative. Coalesced aliases still have separate membership records.
A full-extent root alias can reuse the home definition.

Routing rows list the original target/anchor/addend/destination and the
projected symbol/anchor/emitted addend. An intentional home redirection is
validated through these records rather than requiring both destinations to
coincide. Weak routes keep the conditional primary and exact native declaration,
projection, fallback and source context. They do not establish a strong link
resolution. Fallback names must remain unchanged by placement.

Projected symbol rows use home coordinates and extents. Interior aliases are
views of the home allocation for statistics; they do not shorten its extent or
count its bytes again. Per-unit policies preserve native definitions and unknown
extents. Declarations alone cannot authorize publication. Unsupported Single
lifecycle/source dispositions remain refusals.

The publisher keeps using the snapshot and replica image it took before progress callbacks.
Replacing caller variables cannot change the selected mapping identity or image.
Staging, file/object limits, admission refusal and cancellation keep the existing
publication guarantees. Replica inventory/source and assembled routing memory
have explicit admission charges.

### Independent replica verification

tools/verify_export.py accepts replica tables only after independent replica
checks. It recomputes policy admission for every group from original records
and PE bytes, reconstructs the group/copy/alias/omission tables exactly, cuts
omitted spans from the selected unit's expected layout, maps every native copy
or placed alias to its home output, and derives each route row from the emitted
relocation. Slices after an omitted span keep only the alignment their offset
preserves. Redirected relocations must keep their original arithmetic and, for
ordinary routes, their signed addend at the projected output. Reviewed replica
linkage may not collide with another emitted identity. The report's
replicated_definitions section records these checks; runtime completeness and
strong weak-link resolution remain unclaimed.

Native capture checks package consistency, not authenticity of its source
claims; the independent verifier above checks package content against the
original records and image. Source-generated workflows independently check raw
objects and transported inventory. Runtime completeness remains outside the
verifier claim.

The capture reader also requires every projected definition in a selected,
exported home unit. A foreign undefined dependency cannot satisfy that requirement.
An omission must be absent from every captured original section range in its
unit, regardless of the section's declared owner ID. Interval checks record
unfolded overlaps and exact half-open boundaries without a quadratic scan.

[Documentation index](../index.md) · [README](../../README.md)
