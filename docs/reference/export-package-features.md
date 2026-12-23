# Export package feature tables reference

This page describes the optional parts of an [export package](export-package.md): the extra tables, columns and manifest keys a package has when its project uses folds, storage proofs, weak externals, replicated definitions, fixed values, grouped section names or post-link patches. The [exporting guide](../manual/project-exporting.md) shows how to make a package.

## Compiler-preimage byte basis

A project can declare that some bytes of the original were patched after linking, and give the bytes the compiler wrote there (the preimage). A package from such a project uses those compiler bytes for its objects.

- **Manifest key.** A package from a project with source-bound native `post-link-patches = 1` evidence has `post_link_patch_set_sha256 = "<64 lowercase hex>"`. No other package has it. A missing or malformed digest refuses native capture and the export verifier.
- **Identities.** `image_sha256` still identifies the raw executable. `mapping_digest` includes the patch declarations and preimage blocks. COFF encoding does not change.
- **Object bytes** use complete known compiler preimages at original mapping coordinates. Raw observations do not change. Unknown bytes that overlap an exported payload refuse it.
- **Package reader.** The reader checks internal consistency and labels the compiler-byte basis. With an original image supplied, reports verify the source identity but leave `target_bytes_verified` false for restored bytes.
- **`byte_basis`.** Saved and package CLI reports both include `byte_basis`. A compiler package reports `compiler-preimage-v1` with the patch-set identity that was read. This label does not turn raw image identity verification into verification of the restored target bytes.
- **Weak records** work with this byte basis. Native and verifier consumers audit raw observations separately from compiler intent, and validate the selected fallback dependencies, including unused declarations. Weak link selection is not claimed. Literal values are not derived from raw bytes for this basis.
- **Replica proof families** use their changed-byte and unknown-byte gates.
- **Export verifier.** The verifier needs the saved mapping and the original executable. It recomputes the patch identity and verifies compiler bytes, raw observations, patched reference intent and BSS backing on its own. Hash consistency alone cannot prove the author's historical preimage claim.
- **Proofs.** Fold, ordinary-data, source-classification, strict-v2 storage and comparison-v1 storage predicates replay the compiler view and require its dependency seals. Unknown bytes needed by a predicate or an exported payload still refuse. Weak, replicated and unsupported storage kinds use their changed-byte and unknown-byte gates.

The project records are described in [post-link patch mapping records](mapping-records.md#post-link-patch-mapping-records).

## Folded comparison

When one compiled function body serves several declarations (folded functions), unfolded export writes a separate copy of the body for each reviewed emission, so that each object can be compared with its own copy.

- **Modes.** Native export defaults to unfolded mode and resolves enabled reviewed emissions. Physical mode preserves the module layout. Projects with no fold records use their ownership and layout.
- **Selection.** The manifest's selection keys record which units and emissions were selected. `selected-emissions.csv` lists the emissions.
- **Sections.** Each emission uses its own section at its real original span. The owner unit slices active folded spans out of its physical layout. The canonical function is not emitted as an extra provider. Emissions that are all foreign can leave the owner unit empty. Native allocation records do not change.
- **Function auxiliaries.** Known positive external Function extents produce ordinary function-definition auxiliaries with TotalSize and the next function's primary index. Unknown extents are still unknown. Local definitions use local binding and their own sections. All raw indexes count auxiliary slots.
- **References.** Canonical references and destinations do not change. Contextual choices select logical names and derive signed emitted addends. Internal relative branches use their target inside the copy, with a section symbol when a relocation is required.
- **Refused:** missing roles, ambiguous or local targets, stale proofs, symbols or fields that cross a boundary, and identities that collide.
- **Supported bodies.** The first supported subset is a contiguous i386 body of at most 64 KiB with complete instruction and relocation coverage. Detached code, shared tails, inline tables, EH and TLS packages, call-pop and internal-subroutine dependencies and processor-environment instructions are not supported. The verifier's decoder refuses unfamiliar encodings instead of guessing a length. Physical export is still available.
- **Export verifier.** The verifier derives the expected copies, definitions and source-context references from native records. It checks current proofs, decodes original control flow, evaluates original arithmetic, and validates bytes, auxiliary sizes, indexes, routing, addends and joins. Package joins are not proof on their own.

The project records are described in [reviewed folds](mapping-records.md#reviewed-folds).

## Function-owned switch storage

A reviewed switch range is internal storage of the function that owns it in `.text`, not a separate object or function. The project record is the [v2 relation](storage-proofs.md#reviewed-function-owned-switch-storage).

- **Export.** The export includes the original contribution bytes and every reference field. It leaves out the reviewed table primary symbols and joins, and routes each dispatch to the owner function plus its byte offset. It writes no replacement class-6 table symbols.
- **Compiler objects** and their internal labels are never changed.
- **Sizes.** The native executable extent and `symbols.csv` `size` are the instruction extent. The owner's COFF `TotalSize` covers its reviewed comparison storage, including alignment and tables. Progress must use the executable extent, not this auxiliary size.
- **Table.** Ownership is exported as typed ranges in `function-storage-v2.csv` parts. The table is present only when at least one range is emitted. Consumers must understand it; ignoring it would lose the meaning of the native storage identities that are left out.

The header is:

```text
unit,evidence,function,role,symbol,rva,size,executable_size,owner_size,comparison_size,dependency_digest
```

Each row describes one verified range, not a new function or object:

| Cell | Meaning |
|---|---|
| `unit`, `evidence`, `function` | Comparison unit, native ownership-evidence ID and owner Function ID. |
| `role` | `executable`, `pointer`, `selector` or `padding`. |
| `symbol` | The owner ID for executable ranges; the native storage ID for pointer and selector ranges; empty for padding. |
| `rva`, `size` | The original range geometry. |
| `executable_size` | Sum of all executable spans of this owner. |
| `owner_size` | The native Function size, unchanged in native and export `symbols.csv`. |
| `comparison_size` | Length of the complete envelope, from the owner's entry to the exclusive storage end. |
| `dependency_digest` | Native dependency digest that shows whether the record is current. It is not a semantic certificate. |

- **Three sizes.** The executable count, the native owner size and the comparison envelope are separate values. The owner's COFF function auxiliary uses the comparison envelope.
- **Unchanged.** Original bytes and canonical reference IDs, decisions and observations do not change.
- **Operands.** Dispatch and selector operands are emitted against the owner plus their byte offsets. The original native anchor and addend are recorded as provenance.
- **Omitted symbols.** Only proved internal storage primaries and their joins are left out. Case and code labels inside the owner's envelope are not left out for that reason alone. Unrelated symbols, ordinary data and folded emissions follow their usual rules.
- **Relation.** The relation preserves compound native identities and enumerates physical pointer slots from accepted canonical DIR32 records. Code spans can include executable bytes after storage islands. The byte proof needs read-only original `.text` and flat PE32 addressing. Equal reaching comparisons can merge at a shared unsigned guard.
- **Folds.** This is separate from copying folded bodies. A range that overlaps a reviewed fold is refused.
- **Grammar.** [Supported formats](supported-formats.md#reviewed-switch-storage) describes the proof grammar, unsupported control effects and prerequisites.
- **Export verifier.** The verifier needs an installed Capstone x86-32 decoder with skip-data turned off. It derives ranges, pointer fields, destinations and all-path bounds from native records and original bytes, instead of accepting these annotations or a native verdict as proof. It checks the typed rows, the definitions written and left out, relocation arithmetic, auxiliary sizes and raw indexes. A missing Capstone is a failed prerequisite. Neither native export nor the verifier downloads it. A matching package hash alone proves none of these checks.

## Physical comparison ownership

A function that owns its tables for comparison only, through a `function-owned-comparison-storage-v1` relation, adds `function-comparison-storage-v1*.csv` parts. A package has these parts only then. The project record is described in [storage proofs](storage-proofs.md#reviewed-function-owned-comparison-storage-v1).

- **Other rules unchanged.** Switch-storage annotations and all ordinary allocation, symbol and relocation rules do not change. A reader must not read the relation as a strict switch proof.

The header is the switch-storage range header followed by `index_domains,indirect_calls`:

```text
unit,evidence,function,role,symbol,rva,size,executable_size,owner_size,comparison_size,dependency_digest,index_domains,indirect_calls
```

| Cell | Meaning |
|---|---|
| Range cells | As in [function-owned switch storage](#function-owned-switch-storage). |
| `index_domains` | Always `unproved`, repeated on each row. |
| `indirect_calls` | The unresolved indirect CALL head RVAs, in numeric order, separated by semicolons. Empty if there are none. |

- **Sizes.** Both the executable size and the native owner size count code only under this contract. The raw COFF function auxiliary uses the separate comparison envelope.
- **Tables.** Owned tables have their native identities, without separate object definitions or joins. Dispatch operands and pointer entries preserve their original anchor and addend arithmetic through the owning function.
- **Writable data.** Ordinary writable data and callback definitions are in their usual objects. They are never absorbed because code calls through them.
- **Export verifier.** The verifier recognizes the required feature, rehashes the original PE, rebuilds the dependency framing and physical ranges, decodes the original code with Capstone, lists every canonical pointer field and indirect site, and checks raw COFF bytes, fields, auxiliaries and joins. It does not trust these rows, a native ready verdict or an uploaded control-flow graph as a certificate. Rehashed changes to annotations, left-out sites or slots, wrong arithmetic, stale dependencies, overlap with neighbours and substitution of another relation refuse. Strict switch rows still need the strict all-path replay, including in mixed packages.
- **Not proved:** run-time safety and index bounds.

## Reference source classification

A `reference-source-classification-v1` claim adds `reference-source-classification-v1*.csv` parts, and only then. The project record is described in [storage proofs](storage-proofs.md#reviewed-reference-source-classification-v1). The header is:

```text
evidence,reference,classification,source,candidate_size,element_size,view_symbol,view_rva,view_size,dependency_digest
```

| Cell | Meaning |
|---|---|
| `evidence`, `reference`, `view_symbol` | Join the native Evidence, the historical Reference and the allocated view symbol. |
| `source`, `view_rva` | Original RVAs. |
| `candidate_size` | `4`, the width of the numeric hint. |
| `element_size` | `1`, the checked BYTE consumer role. |

- **Unchanged.** The historical rejected tuple, the ordinary data symbol and object, the source bytes and the real consumer relocations do not change.
- **No relocation.** The hint gains no COFF relocation and no made-up pointer object.
- **Progress.** Classification alone adds no code or data progress and no run-time guarantee.
- **Export verifier.** The verifier rebuilds the dependency closure and the complete original consumer proof with Capstone, compares every annotation cell and the header, and checks ordinary raw COFF definitions, fields, auxiliary sizes and joins. A rehashed package cannot make changed annotation meaning pass. Missing tables, tables with only a header, stale dependencies and altered historical tuples refuse.

## Grouped section names

- **Manifest key.** A project with grouped-section records exports packages with `grouped_section_names = true`. Other packages leave the key out. The key covers the whole project, including units the package leaves out, so it is not derived from the section names present. The native reader refuses any value other than `true`.
- **Section names.** Each contribution with a reviewed grouped name is emitted in a COFF section of that name, and so are its slices and copied fold emissions. Names longer than eight bytes use the string table.
- **Unchanged.** Section order, alignment, storage, symbols and relocations do not change.
- **Export verifier.** `tools/verify_export.py` reads the records again on its own, requires the key only when the project has grouped-section records, and checks every emitted section name.

The project records are described in [grouped section names](mapping-records.md#grouped-section-names).

## Absolute references

A reference can point at a fixed 32-bit value instead of an address in the image. The project records are described in [absolute-reference feature](mapping-records.md#absolute-reference-feature).

- **`symbols.csv`** ends with `absolute_value`. A filled cell is a known fixed 32-bit value. Its symbol has no RVA, file offset, storage extent or contribution, and joins an undefined external COFF record with value zero.
- **Defining module.** In the object of the module that defines an absolute symbol, the symbol is instead an external COFF record with section number -1 (`IMAGE_SYM_ABSOLUTE`) and the fixed value. Its `symbols.csv` row gives that module in `module`, `definition_section` 0 and `definition_offset` equal to the value. The object defines the symbol even when none of its own fields refer to it. Every other object still refers to it as an undefined external.
- **`relocations.csv`** ends with `original_absolute_destination` and `observed_absolute_value`. Fixed destinations leave `original_destination` empty. The expression is `absolute_value + addend`, with no image base. Only DIR32 is supported. An optional saved fixed observation is checked against the original field on its own. Ordinary image references leave these fields empty.
- **Writer.** The writer puts the addend in the COFF field and leaves CRT resolution to the linker.
- **Captures.** Package captures restore the original fixed field value and use the target's domain for strict comparison.
- **Scope.** Physical units and unfolded copies use the same contract. Mapping identities and `export_id` cover these records.

## Weak externals

A weak external is a symbol that the linker replaces with a default (fallback) symbol when nothing else defines it. The project records are described in [weak-external storage feature](mapping-records.md#weak-external-storage-feature).

- **Tables.** A project with weak records publishes a package with three weak tables, all required even when their first files have only a header: `weak-externals-v1`, `weak-reference-projections-v1` and `weak-ordinary-overrides-v2`. A package without weak records has none of them.
- **Objects.** Objects that contain weak primaries use the weak COFF encoding. Other objects in the same package do not change.

### Columns added to symbols and relocations

- **`symbols.csv`** adds `weak_declaration` after `absolute_value`. It is empty for ordinary symbols. A filled cell joins a synthetic weak primary with external binding, raw storage class 105 and one auxiliary. That primary has no RVA, file offset, size, owning allocation, canonical symbol, group, member or emission. Its definition section and offset are zero. Its reference to an ordinary fallback is a resolver contract, not an address of its own.
- **`relocations.csv`** adds `weak_declaration`, `weak_projection` and `ordinary_override` after the two absolute-reference columns. Ordinary fields leave them empty. A projected field records its canonical reference ID, source occurrence, original destination and original addend. The emitted target and addend are the separate reviewed weak expression; their arithmetic must reproduce the declared original preimage.
- **Field kinds.** An ordinary field has a filled `ordinary_override` and empty `weak_declaration` and `weak_projection` cells. A weak field has the reverse.

### weak-externals-v1

```text
unit,declaration,symbol,name,fallback,search,unit_kind,native_unit,fallback_kind,fallback_id,provenance
```

| Column | Meaning |
|---|---|
| `declaration` | The stable native Evidence ID. |
| `symbol`, `fallback` | Join emitted symbol IDs in that unit. |
| `search` | The search characteristic, 1, 2 or 3. |
| `unit_kind` | `module` or `unit`. |
| `native_unit` | The implicit-module or comparison-unit ID. |
| `fallback_kind` | `symbol` or `member`. |
| `fallback_id` | The native identity of the fallback. |

- **Auxiliary.** The auxiliary has the fallback's raw primary index, the search characteristic and ten zero reserved bytes. Auxiliary slots count in all later raw indexes.
- **Fallback.** The fallback is an ordinary defined or undefined external dependency with known original image coordinates. It cannot be local, absolute, common or weak.
- **Unused declarations.** A unit that has only an unused weak declaration still exports an object and its fallback dependency, even with no sections. Unused declarations are recorded in this table. Weak declarations are compared separately from instruction and data byte scores; an unused resolver declaration does not define a body.

### weak-reference-projections-v1

```text
unit,projection,relocation,reference,declaration,context,source,addend,provenance
```

| Column | Meaning |
|---|---|
| `projection` | The native Evidence ID. |
| `relocation` | The emitted field. |
| `reference` | The canonical native reference. |
| `context` | `canonical`, `member` or `emission`. |
| `source` | Empty for `canonical`; the member or emission ID for copied contexts. |

- **Effective rows only.** An emission overrides a member, and a canonical projection does not spill into copies.
- **Fold choices.** A fold choice on the same field must refer to the same fallback member.
- **Restrictions.** Internal copied branches and closed function-storage fields follow their usual restrictions.

### weak-ordinary-overrides-v2

This table records ordinary overrides. Its closed header is:

```text
unit,override,relocation,reference,unit_kind,native_unit,context,source,provenance
```

| Column | Meaning |
|---|---|
| `override` | The native `weak-reference-v2` Evidence row. |
| `relocation`, `reference` | The emitted field and its accepted canonical reference. |
| `unit_kind` | `module` or `unit`. |
| `native_unit` | The native scope ID. Equal to the output unit. |
| `context` | `canonical`, `member` or `emission`. |
| `source` | Empty for `canonical`; the member or emission ID for copied contexts. |
| `provenance` | The reviewed Source ID and positive record number. |

- **Effective decisions.** Each row is an effective decision. Emission scope takes precedence over a member default, whether the selected decision is weak or ordinary.
- **Ordinary decisions** stop weak inheritance and preserve the canonical target and addend and any folded target choice. They do not delete unused declarations, expand a member default into current copies or define a new target.
- **Disabled occurrences** can have saved ordinary intent without emitting a row.

### Weak limits and checks

| Limit | Value |
|---|---|
| Weak projections and ordinary overrides together | 65,536 effective rows |
| Declarations | 4,096 |
| CSV parts and lines | The usual [directory layout](export-package.md#directory-layout) limits |

- **Consistency.** Sidecar and relocation IDs, source contexts and arithmetic must agree, and every sidecar row must be used. Unknown columns and reserved table families are refused.
- **Package reader.** The reader checks these joins against the COFF primaries, auxiliaries, source instances and addends it reads. It restores the original bytes for display while showing the weak expression, and gives the reviewed ordinary ID on the restored original side. It never gives a weak primary an unconditional address or value from its fallback. Reading the rebuilt object does not attribute a mapping decision to the compiler output. Copied internal branches use their section-relative targets.
- **Fixed values** are still in their own domain, including ABS zero.
- **`__except_list`.** The CRT-owned `__except_list` is an undefined external in emitted COFF. The package does not make up its ABS definition or prove a linked destination.
- **Export verifier.** Internal consistency and hashes do not prove that package claims match the saved mapping. The verifier rebuilds declarations, mandatory fallbacks, effective projections and ordinary decisions from native Source and Evidence records, then checks every raw index, search mode, addend and origin. Rehashed but coherent changes to search mode, evidence IDs, provenance, canonical-addend claims or left-out obligations still fail against that mapping.
- **Linking.** No whole-link resolution is inferred. Archive extraction and selected strong definitions need separate link-context evidence.
- **Captures.** Live and saved-project captures also apply reviewed weak projections.

## Replicated definitions

A replicated definition is data that several units each define a copy of, such as a variable compiled into several objects. A reviewed policy (`per-unit` or `single`) decides how export treats the copies; routes can redirect references to the group's home copy. The project records are described in [replicated-definition storage feature](mapping-records.md#replicated-definition-storage-feature).

- **Tables.** A project with a stored replica policy review publishes `replicated-groups-v1`, `replicated-copies-v1`, `replicated-aliases-v1`, `replicated-omissions-v1` and `replicated-routes-v1`. Every family has a first CSV part, including empty families. A package with only some of them is refused.
- **Review required.** Replicated records without a stored policy review cannot be exported. Declarations alone cannot allow publication.
- **Unchanged.** COFF object encoding does not change, including with weak externals. Ordinary projects have no replica tables and their output bytes do not change.

### Replica table contents

| Table | Contents |
|---|---|
| Groups | Review IDs, component digests, acknowledgements and the home definition. |
| Copies | Native and effective unit identities, original owner geometry, storage and linkage. |
| Aliases | Membership with its original name, coordinates and extent, beside the projected output and canonical representative. Coalesced aliases still have separate membership records. A root alias over the full extent can reuse the home definition. |
| Omissions | Only selected units that lowered their layout, including empty units. |
| Routes | The original target, anchor, addend and destination, and the projected symbol, anchor and emitted addend. |

- **Census.** Groups, copies and aliases list the complete original census, even in a partial package.
- **Rollback.** Routes and omissions of a blocked unit are rolled back with it.
- **Home redirection.** An intended redirection to the home copy is validated through the route records, instead of requiring both destinations to be the same.
- **Weak routes** have the conditional primary and the native declaration, projection, fallback and source context. They do not prove a strong link resolution. Fallback names must not change with placement.
- **Projected symbols** use home coordinates and extents. Interior aliases are views of the home allocation for statistics. They do not shorten its extent or count its bytes again.
- **Per-unit policies** preserve native definitions and unknown extents.
- **Refused:** unsupported Single lifecycle or source dispositions.
- **Publication.** The publisher uses the snapshot and replica image it took before progress callbacks. Replacing caller variables cannot change the selected mapping identity or image. Staging, file and object limits, refusal at admission and cancellation follow the usual publication rules. Replica inventory and source, and assembled routing memory, are charged at admission.
- **Capture reader.** The reader requires every projected definition to be in a selected, exported home unit; a foreign undefined dependency does not count. An omission must be absent from every original section range read in its unit, whatever the section's declared owner ID. Interval checks record unfolded overlaps and half-open boundaries without a quadratic scan.
- **Native capture** checks package consistency, not whether its source claims are true.

### Replica verification

`tools/verify_export.py` accepts replica tables only after its own replica checks:

- It recomputes policy admission for every group from original records and PE bytes.
- It rebuilds the group, copy, alias and omission tables and compares them.
- It cuts omitted spans from the selected unit's expected layout, maps every native copy or placed alias to its home output, and derives each route row from the emitted relocation.
- Slices after an omitted span get only the alignment their offset preserves.
- Redirected relocations must preserve their original arithmetic and, for ordinary routes, their signed addend at the projected output.
- Reviewed replica linkage cannot collide with another emitted identity.

The report's `replicated_definitions` section records these checks. Source-generated workflows check raw objects and transported inventory separately. Run-time completeness and strong weak-link resolution are not claimed.

## symbol-lead-v1

The `symbol_lead_version = 1` manifest key enables `symbol-lead-v1.csv`.
Its columns are `unit`, `symbol` and `lead`. The raw COFF symbol value
locates linkage. The comparison starts `lead` bytes earlier in the
same section. A row for a function needs no size, and its lead has at least 4 bytes.

The lead of a function is the jump tables in front of it. Only a package with a
Watcom [`compiler`](export-package.md#manifest) has such a row. Each address in the tables, and each
address in the code that leads to them, needs an accepted relocation. Without one the
object would have a plain number there, so export blocks the module and gives the
address and the function. An original without relocations doesn't show these
addresses, and export blocks every module with such a function.

## symbol-places-v1

The `symbol_place_version = 1` manifest key enables `symbol-places-v1.csv`. Every package with a Watcom [`compiler`](export-package.md#manifest) has both when the mapping has a symbol. No other package has them.

| Column | Meaning |
|---|---|
| `rva` | The address of the symbol. Empty when the mapping gives it none. |
| `name` | Its linkage name |
| `binding` | `external`, `local`, or `alias` for an observed name in `aliases/` |
| `module` | The module that owns the symbol. Empty when no module does, and for an alias. |

The table lists every symbol of the mapping, also those outside the package's units and those without an address: two symbols with one name decide nothing, wherever they are. A comparison reads it for two rules: a constant without a name [doesn't match](comparison-evidence.md) an address that the mapping has a symbol for, and an operand can match by the mapped address of its symbol. A package without the table is from an earlier build. Its constants without a name differ, and a note says to export it again.

## common-symbols-v1

The `common_symbol_version = 1` manifest key enables `common-symbols-v1.csv`. A package has both only when an object defines a symbol of a [COMMON allocation](mapping-records.md#common-allocations).

| Column | Meaning |
|---|---|
| `unit`, `symbol` | The symbol's row in `symbols.csv` |
| `section`, `section_name` | The ID of the logical section, and the name that a section for the allocation would have |
| `allocation_rva`, `allocation_size` | The mapped range of the allocation |

- **Object.** Such a symbol is external data with section number zero and its size as the value. The object has no section for the allocation, so `contributions.csv` has no row for it.
- **Symbol row.** `definition_section` is `0` and `definition_offset` is the size, as in the object and in `object-symbols.csv`. The `rva`, `size`, `module` and `contribution` cells are filled in as for any other definition.
- **Reader.** Every COMMON symbol of an object under `objects/` needs a row, and every row needs such a symbol. The size has to agree with the object, and the symbol has to be inside the allocation. The rows of one allocation have the same section, name, address and size, and its symbols do not overlap.
- **Comparison.** The symbol and the references to it compare as a definition in BSS.

## reference-aliases-v1

The `reference_alias_version = 1` manifest key enables `reference-aliases-v1.csv`. A package has both only when an object refers to a target by its library alias, because a relocation records the [alias](mapping-records.md#alias-of-a-relocation). The table has one row for each such relocation in an object.

| Column | Meaning |
|---|---|
| `unit`, `relocation` | The relocation's row in `relocations.csv` |
| `reference` | The mapping's relocation. A copy of a folded function has the same one as its original. |
| `symbol` | The alias's symbol in the object: `alias:` and a record ID. Records with the same name share one symbol, with the lowest of their IDs. |
| `alias`, `name` | The `weak-external-v1` record that the relocation gives, and the alias's name |
| `default_symbol`, `default_name` | The relocation's target in the mapping, and its name |

- **Object.** The symbol is an ordinary undefined external: storage class 2, section 0 and value 0. The library defines the alias, so the object has no weak external for it. The target's own symbol is there only when the object defines it or refers to it in another way.
- **Symbol row.** `name` is the alias's name and `canonical_symbol` is the target. The other cells are those of the target, except `display_name`, which is blank.
- **Reader.** Every relocation to an alias symbol needs a row, and every row needs such a relocation. The row has to agree with the symbol in the object. Rows with the same record or the same name have the same target.
- **Not written.** A struck-out relocation, and a jump or call inside a copied function that needs no relocation, use no alias.

Export refuses the object of a relocation in these cases:

| Code | Case |
|---|---|
| `reference-alias-conflict` | A weak reference, a fold choice, a replicated definition, or a switch table that belongs to a function decides which symbol the object refers to. |
| `reference-alias-name` | The object has another symbol with the alias's name, also a local one. Or an object of this export defines the name, so a link would not use the library's alias. |

[Export package reference](export-package.md) · [Documentation index](../index.md)
