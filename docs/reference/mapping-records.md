# Mapping records reference

This page describes the record families that add knowledge to a mapping beyond contributions, symbols and references: reviewed folds, grouped section names, library modules, generated symbol roles, absolute references, weak externals, replicated definitions and post-link patches. It also has the rules for symbol leads and COMMON allocations. For recording them in the desktop app, see [Mapping code and data](../manual/map-code-and-data.md); for requests, see the [edit request reference](edit-requests.md). The base files are in the [project format reference](project-format.md).

Most families are rows of `evidence/*.csv` with a reserved `kind`, the entity the record is about, Source/record provenance, and a closed JSON `detail`. The project derives which features it uses from these rows. All of them are mapping knowledge and part of the mapping digest. The reader refuses unknown record versions.

| Family | Kind or table | Entity |
|---|---|---|
| [Reviewed folds](#reviewed-folds) | Five CSV tables | |
| [Grouped section names](#grouped-section-names) | `grouped-section-v1` | Contribution |
| [Library modules](#library-modules) | `library-module-v1` | Module |
| [Generated symbol roles](#generated-symbol-roles) | `generated-role-v1` | Symbol |
| [Absolute references](#absolute-reference-feature) | Extra symbol and relocation columns | |
| [Weak externals](#weak-external-storage-feature) | `weak-external-v1`, `weak-reference-v1`, `weak-reference-v2` | Symbol or fold member, reference |
| [Replicated definitions](#replicated-definition-storage-feature) | `replicated-*-v1` | Symbol, group, review |
| [Post-link patches](#post-link-patch-mapping-records) | `post-link-patch-v1`, `post-link-preimage-v1` | Image, patch |
| [Storage proofs](storage-proofs.md) | `function-owned-switch-storage-v2`, `function-owned-comparison-storage-v1`, `reference-source-classification-v1` | Function, reference |

## Unidentified claims and evidence grades

A claim records a half-open RVA range whose identity is unresolved. It needs a logical section, a reason and one content class.

| Content class | Image bytes |
|---|---|
| `nonzero-initialized` | The full range is file backed and at least one byte is nonzero. |
| `zero-bss` | All backed bytes are zero. The rest may be zero-filled storage. |

The range must fit in one logical section and one loaded PE section. Claims may touch. They may share space with contributions. A claim cannot cover another claim, a symbol start, a stored symbol extent, reachable function code, imports, resources or verified function storage.

Use `module:ID` or `unit:ID` for an owner. A claim can have one assigned owner, one candidate owner or neither. A replica group sets a positive copy count. Each linked claim has a group and slot. Fragments share their slot. Proven unit owners agree within a slot and differ between slots. A former group ID is historical.

| Grade axis | Assertion |
|---|---|
| `identity` | Owner and linkage name. An unnamed claim can have an inferred attribution with an empty name. An attested identity needs a assigned owner and name. |
| `extent` | Exact start and end RVAs, including when the symbol has no recorded size. |

Each axis can be `attested`, `inferred` or ungraded. An absent row means ungraded. A grade has a short basis and retains its assertion when the mapping changes.

| Witness kind | Witness key as a JSON array in one string |
|---|---|
| `retained-allocation` | `[contribution_id, source_id, source_sha256, record_number]` for a separate COFF or linker allocation the reviewer cites. The current bounds and any asserted owner must match. |
| `pe-record` | `["import" or "resource", start_rva, end_rva]` for an individual decoded record in the verified image. |
| `original-reference` | `[reference_id, source_rva, observed_target_rva, target_id, addend]` for an accepted original reference. |

A matching allocation or PE record can suggest **upgrade available** for an inferred extent. A missing or changed tracked witness can suggest **witness lost** for an attested grade. An original reference can show loss. The check uses available native inputs. The stored grade changes through an edit request. [Edit requests](edit-requests.md#claims-and-grades)

## Reviewed folds

A fold is one compiled function body that serves several declarations. These records say which declarations share the body and which comparison object compiles each one. They use the usual partitions ([partitions](project-format.md#partitions)).

| Family | Header |
|---|---|
| fold-groups | `id,body,contribution,start,size,evidence,provenance,verification_digest` |
| fold-members | `id,group,declaration_key,name,scope,binding,size,name_evidence,declaration,evidence,provenance` |
| comparison-units | `id,module,name,object_path,translation_unit,source_view,provenance` |
| fold-emissions | `id,member,unit,source_view,enabled,required,provenance` |
| fold-choices | `id,reference,unit,context,source,target_member,evidence,provenance` |

- **Groups** identify one existing physical function and allocation.
- **Members** stand for declarations. **Emissions** stand for their occurrences in comparison objects. One inline declaration can have several emissions without another physical allocation.
- **Name evidence** is `documented`, `inferred`, `compiler_generated` or `unknown`. **Declaration status** is separately `provisional`, `reviewed` or `verified`.
- **Not proof of a declaration:** shared bytes, aliases, coincident addresses and weak-alias resolution.
- **Required evidence.** Reviewed members need fold-correspondence evidence. Groups need fold-extent or fold-correspondence evidence. Evidence and Source/record references must exist, and their record numbers must be positive and within the source's declared count.
- **Comparison units** have a module, object path, translation-unit identity and optional source view. If a module has several translation units, its unit at the module object path has the ordinary physical layout. The other units contain their requested emissions.
- **Choices** refer to accepted canonical fields. The context is `canonical`, `member` or `emission`. Canonical choices have an empty source and apply only to original physical source instances; the others give a member or an emitted caller. Emission choices override member-wide choices. Contradictory choices in the same scope refuse instead of selecting the first match.
- **Verification** needs a preview read from the image and a guarded operation with its dependency digest ([`fold-verify`](cli-export.md#fold-verify)). Relevant edits make the proof stale. Ordinary updates cannot set the `verified` status. Dependent records must be repaired or removed in the same atomic edit.
- **IDs** derive from the image hash, the family and framed stable entity keys. Renames do not change IDs, and physical IDs do not change.
- **Numbers.** Numeric fields accept decimal or hexadecimal, and are written as decimal.
- **Export.** See [folded comparison](export-package-features.md#folded-comparison).

## Grouped section names

MSVC objects can name a section `BASE$SUFFIX`, such as `.CRT$XCU` or `.rdata$r`. The linker merges it into `BASE`, ordered by suffix, so the image contains only the merged section. For `.CRT$XC*` the suffix decides whether a static constructor runs at all. Record the name with one `grouped-section-v1` record per contribution:

```csv
id,kind,entity,source,record,detail
slot-group,grouped-section-v1,slot,SOURCE,1,"{""version"":1,""name"":"".CRT$XCU""}"
```

| Rule | Value |
|---|---|
| Entity | An existing contribution. |
| Detail | Integer `version = 1` and string `name`. |
| Name | 1 to 64 printable ASCII characters, no spaces, no leading `/`, a base and a `$` suffix that are not empty. |
| Base | Equals the base of the contribution's logical section (the text before any `$`). |
| Difference | The name differs from the logical section name. |
| Per contribution | At most one. A contribution without one uses its logical section name. |

Names are never inferred from addresses. Typed clients use metadata operations on the evidence family; edit requests use [`grouped-section`](edit-requests.md#grouped-section-names). Export: [grouped section names](export-package-features.md#grouped-section-names).

## Library modules

A module can come from a static library, such as the C runtime, a sound library or a DirectX helper, instead of a project translation unit. Record this with at most one `library-module-v1` record per module:

```csv
id,kind,entity,source,record,detail
crt-fopen,library-module-v1,fopen-module,SOURCE,1,"{""version"":1,""archive"":""LIBCMT.LIB"",""member"":""fopen.obj""}"
```

| Rule | Value |
|---|---|
| Entity | An existing module. |
| Detail | Integer `version = 1`, strings `archive` and `member`. |
| `archive` | A `.lib` file name of at most 255 printable characters, without a path. Comparisons find the file through `--library-root`, a configured unit path or the rebuilt root ([library modules](diff-command.md#library-modules)). |
| `member` | The archive member's name, up to 1,024 printable characters (members can include build paths). Empty selects the file name of the module's object path. Saved comparisons, reports and image mode find the member by the [member selector rules](diff-command.md#archive-members): either slash and any case for the whole name, or the file name alone when the value has no directory. A value with a directory never finds a member in another directory. |

Edit requests use [`library-module`](edit-requests.md#library-modules).

## Generated symbol roles

A compiler-generated symbol (a string literal, a dynamic initializer, a static local, an EH table) can record what it is and what it belongs to, with at most one `generated-role-v1` record per symbol:

```csv
id,kind,entity,source,record,detail
role-x,generated-role-v1,x,SOURCE,1,"{""version"":1,""role"":""static-local"",""owner"":""f""}"
```

| Role | Owner |
|---|---|
| `static-local`, `static-guard`, `eh-data`, `eh-funclet` | A function symbol. |
| `initializer`, `terminator` | A data symbol: their variable. |
| `string-literal`, `float-literal`, `label` | Empty. |

- **Entity.** An existing symbol. The detail has integer `version = 1` and strings `role` and `owner`.
- **Owners.** A symbol never owns itself. Validation checks owners against the current symbol kinds, so removing an owner, or changing its kind, refuses while a role refers to it.
- Edit requests use [`generated-role`](edit-requests.md#generated-symbol-roles). [`generated-roles`](cli-mapping.md#generated-roles) proposes records for review.

## Absolute-reference feature

Some symbols stand for a fixed number instead of an address in the image.

- **Absolute symbols** use external data binding and an optional 32-bit `absolute_value`. Their RVA, contribution and size are absent, and they own no image storage. Zero is a known value.
- **Defining module.** An absolute symbol can have a `module`: the ID of the module whose object defines it, such as `__except_list` in the C runtime's `exsup.obj`. It gives the symbol no RVA, range or coverage, and the symbol is never inside an allocation. Only an absolute symbol can have one, and the module must exist. Export writes the symbol into that module's object as an absolute external ([absolute references](export-package-features.md#absolute-references)). Symbol partitions with a defining module use the [module column](project-format.md#absolute-symbol-module-version).
- **Observations.** Reference records can store `observed_absolute_value` instead of an RVA observation.
- **Columns.** Affected symbol partitions append `absolute_value`; affected relocation partitions append `observed_absolute_value`. Partitions without these values can use the base headers.
- **Targets.** Only DIR32 can target a fixed value. Signed i386 addends must give a result from zero through `0xffffffff`, without image-base adjustment or wrapping.
- **Rebinding** does not change the intended destination, and refuses a change between fixed values and image addresses.
- **Edit requests** use the same field names; null clears an optional value.
- **History.** Saves, receipts, undo and redo and mapping digests record both fixed values and observations.
- Storage proofs can contain fixed operands ([fixed code operands](storage-proofs.md#fixed-code-operands-in-storage-proofs)). Export: [absolute references](export-package-features.md#absolute-references).

## Weak-external storage feature

A weak external is a symbol that the linker replaces with a fallback when nothing else defines it.

| Kind | Entity | Required detail fields |
|---|---|---|
| `weak-external-v1` | Fallback symbol or fold member ID | `version=1`, `unit_kind`, `unit`, `name`, `fallback_kind`, `search` |
| `weak-reference-v1` | Accepted canonical reference ID | `version=1`, `declaration`, `context`, `source`, `addend` |
| `weak-reference-v2` | Accepted canonical reference ID | `version=2`, `expression="ordinary"`, `unit_kind`, `unit`, `context`, `source` |

- **Declarations** use `unit_kind=module` for a module without comparison units, or `unit_kind=unit` for a comparison unit given by ID.
- **Fallbacks** are an external symbol or a folded member with original image coordinates. A declaration cannot use another weak declaration of its unit as a fallback.
- **`search`** is 1, 2 or 3.
- **Linkage.** Weak declarations have unique linkage per unit.
- **Projections** use their declaration's unit and a signed 32-bit addend that preserves the original destination through the fallback. Fixed-value fields cannot get an image weak projection. Canonical reference data is separate from the projected expression.

### Library aliases

A library such as VC6 `OLDNAMES.LIB` has members that define nothing and declare one weak external each: `open.obj` declares `_open` with the default `__open`. The link sees such a declaration for every object, so a call to `_open` reaches `__open`. Record it as what it is: a module with origin `library` that owns no contributions, with a `library-module-v1` record and a module-scoped `weak-external-v1` row.

```csv
id,kind,entity,source,record,detail
oldnames-open-member,library-module-v1,oldnames-open,oldnames,9,"{""version"":1,""archive"":""OLDNAMES.LIB"",""member"":""open.obj""}"
oldnames-open-alias,weak-external-v1,open,oldnames,69,"{""version"":1,""unit_kind"":""module"",""unit"":""oldnames-open"",""name"":""_open"",""fallback_kind"":""symbol"",""search"":3}"
```

Here the entity `open` is the mapping symbol `__open`. The source `oldnames` is the archive with one record per byte, so a record is a byte position in the archive, counted from 1: the member's header and the member's data.

An OMF library can also give one place several names, such as `free_` and `_nfree_` in Watcom's `clib3r.lib`. They are recorded in the same way: the name in the mapping is the default, with search type 3, and each other name is a declaration.

A declaration is a library alias when its module owns no contributions. This is true for search types 1, 2 and 3. A module that owns contributions is an object of the program, and its declarations stay local to that object.

| Rule | Value |
|---|---|
| Default | An external mapping symbol. A folded member is refused: "A library alias needs a symbol as its default, not a folded member". |
| One default | Two library aliases with one name and different defaults are refused: "The library alias `_open` already has the default `__open` in `ID`; one name can have one default". The same name with the same default is accepted. |
| No chains | A default that is itself a library alias is refused: "The default `__open` of the library alias `_open` is itself a library alias; chains of aliases are not supported". |
| `check` | A mapping symbol with an address or a fixed value that has a library alias's name gets the warning `library-alias-defined`: "Symbol `_open` has an address, so the library alias `_open` (default `__open`, record ID) has no effect. If this symbol is the library's own code, rename it to the library's real name". |

There is no format change and no new feature flag: these are ordinary `weak-externals` and `library-modules` records. Comparison uses them as [library aliases](diff-command.md#library-aliases). [`link-aliases`](cli-mapping.md#link-aliases) records them from the library, and edit requests can add them by hand ([example](edit-requests.md#library-alias)).

### Alias of a relocation

A relocation can record which library alias of its target the original object used. Its `target` is then still the library's real name, such as `__stricmp`, and its `alias` is the ID of the `weak-external-v1` record that declares the other name, such as `_stricmp`. Use it when the original source called the old name.

| Rule | Value |
|---|---|
| Record | A [library alias](#library-aliases) whose default is the relocation's target. A row of `aliases/*.csv` is refused, because it does not show that a linker can resolve the name. So is a declaration of a comparison unit or of a module with allocations. |
| State | The rule applies to every relocation with an alias, also a struck out one. |
| Another target | An edit that changes `target` clears the alias unless it also gives a new one. Edit results and previews list each alias that was cleared. |
| Other edits | The addend, the state, and the names of the target and of the alias do not change the alias. |
| Removing the record | Removing it, giving it another default, or giving its module an allocation is refused while a relocation uses it. The error gives the number of relocations and the first one. Clear their `alias` in the same request, in any order. |
| `check` | A relocation whose alias name is also a defined symbol, so that the link would not use the library's alias, gets the warning `reference-alias-defined`. |
| Export | The object refers to the alias's name instead of the target's, as the original object did. The name is an undefined external, so a link needs the library. Bytes, address and addend are the same as without the alias. [Relocation aliases in a package](export-package-features.md#reference-aliases-v1) lists the cases that export refuses. |

The alias changes no address, bytes or target, so stored proofs and reviews stay valid. Results that diffzilla saves for a mapping are made again after an alias changes. The file format is in [relocation alias version](project-format.md#relocation-alias-version), and the edit is in [relocation alias](edit-requests.md#relocation-alias).

### Ordinary weak-reference decisions (version 2)

A version 2 record says that a reference is ordinary, so it does not inherit a weak projection.

- **`context`** is `canonical`, `member` or `emission`. Canonical scope uses an empty `source`. The other scopes need a unit and the member or emission ID in `source`.
- **Disabled emissions** still store decisions.
- **One per scope.** A scope accepts one weak or ordinary decision.
- **Precedence.** An emission decision takes precedence over its member default, and an ordinary decision stops weak inheritance. Canonical decisions do not apply to folded copies.

### Weak limits

| Limit | Value |
|---|---|
| Declarations | 4,096 |
| Projections and overrides combined | 65,536 |
| Detail size | 4 KiB |
| Records visited | Four million |
| Working memory | 128 MiB |

Edits use the ordinary atomic history group. Post-link mappings need [compiler-byte replay](#post-link-patch-mapping-records) before weak records can be used as evidence about bytes. The package tables are in [weak externals](export-package-features.md#weak-externals).

## Replicated-definition storage feature

A replicated definition is data that several units define, each with its own copy. Each row has Source/record provenance and a closed JSON detail with integer version 1.

| Kind | Entity | Detail fields besides version |
|---|---|---|
| `replicated-definition-v1` | Home data symbol ID | `linkage`, `home`, `policy`, `verification_digest` |
| `replicated-copy-v1` | Data symbol ID | `group`, `unit_kind`, `unit` |
| `replicated-role-v1` | Symbol, fold emission or reference ID | `copy`, `role`, `entity_kind`, `unit_kind`, `unit`, `parent` |
| `replicated-policy-review-v1` | Group ID | `home`, `policy`, `linkage`, `image_sha256`, `data_digest`, `lifecycle_digest`, `comparison_digest`, `address_identity`, `initialization`, `destruction`, `runtime_scope`, `nonhome_initializers`, `nonhome_destructors`, `nonhome_slots`, `suppress_all_initializers` |
| `replicated-policy-pair-v1` | Policy review ID | `home`, `member`, `copy` |
| `replicated-policy-alias-v1` | Policy review ID | `alias`, `copy`, `linkage` |

- **Copies.** A group has at least two copies, with at most one per module or unit scope. Modules with comparison units use the unit form. A known copy size must be positive and fit its allocation. Separate unit records can refer to the same physical symbol.
- **`home`** is the group's home copy. **`policy`** is `per-unit` or `single`.
- **Membership.** Spelling alone does not make a symbol a member.
- **Roles.** Initializer and destructor roles have no parent. Helper and storage roles belong to their copy's matching function chain. An initializer slot belongs to its copy's initializer root and uses an accepted DIR32 field in a non-BSS allocation that resolves to the initializer entry.
- **Authority.** A stored marker alone grants no routing or omission. Deleted or reassigned correspondence IDs can leave a review stale.
- **Digests.** `data_digest`, `lifecycle_digest` and `comparison_digest` are fingerprints of the facts the review used. Adoption writes the second-generation form, which leaves out display names, symbol, module, unit and copy names, range rows and allocations that do not overlap a copy, role or field. A review is current when all three digests match in one generation. Records from 0.4.1 and earlier use the first form, which a rename makes stale; [`replicated --refresh`](cli-mapping.md#replicated) rewrites them when they still match.
- **Use.** A reviewed policy is used in saved comparisons and [replica export](export-package-features.md#replicated-definitions) where the selected source and policy support it. [`replicated`](cli-mapping.md#replicated) reviews and records policies.

| Limit | Value |
|---|---|
| Groups | 4,096 |
| Copies | 65,536 |
| Roles | 65,536 |
| Records visited | Four million |
| Working memory | 128 MiB |
| Each record field | 4 KiB |

## Post-link patch mapping records

Some executables were patched after linking. A patch declaration states which bytes changed, and preimage blocks give the bytes the compiler wrote, so that objects can be compared with the compiler's bytes. Their stable IDs and provenance are part of the mapping digest. Only v1 records are accepted.

### Patch declarations

A `post-link-patch-v1` row has the project image ID as `entity`.

| Detail field | Value |
|---|---|
| `version` | Unsigned integer `1`. |
| `location` | `"file"` or `"rva"`. |
| `offset` | Unsigned byte offset. |
| `size` | Positive. |
| `preimage_sha256` | 64 lowercase hexadecimal digits, or JSON null for an unknown preimage. |
| `note` | 1 to 512 UTF-8 bytes, with no ASCII control characters. |

Patch and block IDs, and the source IDs they refer to, are limited to 256 bytes. Source rows must exist, and the positive provenance record must be within their declared count.

### Preimage blocks

A `post-link-preimage-v1` row has the patch declaration ID as `entity`.

| Detail field | Value |
|---|---|
| `version` | Unsigned integer `1`. |
| `offset` | Relative byte offset. |
| `bytes` | 1 to 512 bytes as lowercase hexadecimal. |

- **Coverage.** Blocks can be in any row or file order. They must cover a known preimage exactly once, from zero to the declared size, with no gaps or overlaps, and match its SHA-256.
- **Unknown preimages** have no blocks. Partial knowledge needs separate ranges; missing bytes are never made up.
- **Refused:** duplicate keys, unknown fields or versions, nested JSON, and floats or booleans in integer fields.

### Checks and use

- **Metadata validation** refuses overlaps in the same coordinate domain.
- **With the executable,** a check also refuses file and RVA aliases of the same bytes, ranges outside the file, and missing initialized backing. Reading the image checks those limits. The supplied preimage is the author's declaration.
- **Export** reads the compiler bytes. Unknown bytes outside the required reads do not block export; unknown bytes in required proof or payload reads can block the affected unit.
- **Replay.** Supported strict-v2, comparison-v1 and weak records replay against the compiler bytes ([compiler byte basis in proofs](storage-proofs.md#storage-proof-compiler-dependency-fact)). Changed or unknown preimages are refused for replica records and for other proof families without compiler-byte replay.
- **Package.** See [the export byte basis](export-package-features.md#compiler-preimage-byte-basis).

| Limit | Default | Native API maximum |
|---|---|---|
| Patches | 65,536 | One million |
| Blocks | 131,072 | Two million |
| Preimage bytes | 64 MiB | 256 MiB |
| Working memory | 256 MiB | 512 MiB |
| Work steps | Eight million | 128 million |

Mapping validation needs at least 64 KiB of working memory. The general native file and row limits also apply.

## Symbol lead

A symbol with linkage RVA `rva`, forward size `size`, and `lead` owns the
bytes in `[rva - lead, rva + size)`. The linkage address is the anchor for
names, relocation addends and symbol-relative masks. An RVA or file mask
can cover the prefix.

A lead belongs to one of two kinds of symbol:

- **Data.** Sized, allocated, initialized data, such as a vftable with the
  locator slot in front of it.
- **A function with jump tables in front of it**, as Watcom compilers write
  them. The project's compiler has to be one of these, `watcom10.5` or
  `watcom10.6`. The lead has at least 4 bytes. It can also cover the case
  values that a `switch` searches, which are in front of its table, so it need
  not be a multiple of 4. The function needs neither a size
  nor a contribution, because a names list gives neither. No other function can
  start at the same address. A function with a lead cannot have a function
  storage record. [`symbol-leads`](cli-mapping.md#jump-tables-in-front-of-functions)
  and `names-list` find these leads. Until the lead is recorded, a comparison
  of the function is incomplete. An [export](export-package-features.md#symbol-lead-v1)
  of such a function needs an accepted relocation for each address in its tables.

The range fits
within its contribution, logical section and loaded PE section. The
prefix needs file backing and cannot overlap another symbol or a claim.
A rebuilt data definition needs separate COFF evidence for the prefix. For
a function, diffzilla finds the tables in the rebuilt object itself and
does not take their length from the mapping.
Comparison uses the full range when that evidence is available.

## COMMON allocations

An allocation with `common = true` is BSS that the linker allocated from COMMON symbols, such as the uninitialized globals of a C file. For how to mark one and what LINK does with it, see [Export COMMON symbols](../manual/project-exporting.md#export-common-symbols).

**Check mapping** and `check` report a broken rule with the code `common`, and export refuses it:

- **Storage.** The kind is BSS, and the allocation is not COMDAT.
- **Symbols.** There is at least one symbol. Every symbol is external data with a known size above zero and no lead.
- **Layout.** The symbols do not overlap, and each ends inside the allocation.
- **Filler.** Bytes that belong to no symbol, between two symbols or at the end, are fewer than 32 in each place. LINK aligns a COMMON symbol to at most 32 bytes, so a longer stretch cannot be alignment filler.
- **References.** No relocation targets the start of the allocation as an anchor. Rebind it to a symbol.
- **Other records.** The allocation is not in a replicated definition, and none of its symbols is the fallback of a weak external that the same object defines.

| Warning | Meaning | What to do |
|---|---|---|
| `common-filler` | An allocation of fewer than 32 bytes without a symbol directly follows a COMMON allocation, or other filler after one. The export writes it as a BSS section, although the linker makes this filler itself. | When the warning gives a size, remove the allocation and make the COMMON allocation longer, as in [the edit request reference](edit-requests.md#common-allocations). With several in a row, remove all that the warning lists in one request. It gives no size when the longer allocation would break a rule above or cross its logical section: look for a missing symbol there, and review the boundaries. |
| `common-name` | A COMMON symbol has the same linkage name as another mapped definition. LINK reports no error for this and allocates the name once. | Check which of the two ranges really has that name. |

**Export.** The object has no section for the allocation. Each symbol is external, with section number zero and the symbol's own size as the value, not the size of the allocation. The symbols are last in the symbol table, by descending address: LINK allocates the COMMON symbols of one object from the last to the first. References use the symbol and their addend as for any other data. The package adds a [`common-symbols-v1`](export-package-features.md#common-symbols-v1) table.

**Comparison.** Nothing changes. The mapping side is still the mapped BSS range.

[Mapping code and data](../manual/map-code-and-data.md) · [Project format reference](project-format.md) · [Documentation index](../index.md)
