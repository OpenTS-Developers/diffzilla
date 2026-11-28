# Native project format, revision 2

A project stores the mapping in UTF-8 TOML and CSV. The executable and generated objects are separate files. Project and entity IDs identify records independently of their display names and file placement.

## Project manifest

Start `project.toml` with `format = "diffzilla-project"` and `revision = 2`. The reader accepts revision 2.

| Key | Value |
|---|---|
| `id`, `name` | Project ID and display name, both strings. |
| `files` | Mapping file paths in sorted order, without duplicates. Omit `project.toml` and comparison settings. A listed file must exist. Additional valid mapping files are read and added to the list on save. |
| `[image]` | Strings `id`, `name`, `sha256`, `format = "pe32"` and `machine = "i386"`. The unsigned 32-bit `image_base` and `image_size` are TOML integers. The path to the original belongs in comparison settings. |
| `[toolchain]` | Optional compiler profile, described below. |
| `create_module_version = 1` | Required when the mapping contains Create module evidence. |
| `relocation_targets_version = 1` | The writer adds this when an `accepted` relocation has an empty `target` cell and removes it when no such row remains. The reader also accepts those rows without the key. |

diffzilla derives feature support from the records when it loads the project. It refuses unknown reserved record versions before processing a module selection.

## Mapping files

Mapping files use UTF-8 without NUL bytes and LF endings. CSV uses comma separation and doubled quotes, with one record per physical line. Mapping lines can be up to 64 KiB. Each mapping file can be up to 512 KiB and each CSV partition up to 4,096 data rows. The byte cap does not apply to `project.toml` or `sources.csv`, and the row cap does not apply to `sources.csv`. Comparison settings have their own limits under [Toolchain knowledge and diff settings](#toolchain-knowledge-and-diff-settings).

`modules/*.toml` each contain string `id`, `name`, and `object_path`, and optionally `origin`: how the module's bytes got into the binary, one of `object`, `library`, `import-library`, `resources` or `linker`. An absent `origin` means `object`, and a save never writes that value. Only an object module waits to be built; fill is calculated, so no record stores it. The output path is relative, uses forward slashes, and cannot contain parent components, drive specifications, or an absolute root. File placement is independent of module identity.

`types/*.toml` contain multiple `[types."ID"]` tables. Each has `kind = "opaque"`, with optional `name`, integer `size`, and integer `alignment`. Missing values remain unknown. The bundle filename is placement, not identity. Empty type directories are valid.

CSV tables use the following exact headers. Empty optional cells mean unknown or absent. Numeric CSV fields accept decimal or hexadecimal, including signed addends; writers use hexadecimal for addresses, sizes, alignment, and addends. Booleans are `true` or `false`.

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

Contribution kinds are `code`, `rodata`, `data`, and `bss`. A `comdat` contribution exports as a COMDAT section with selection ANY. It must be initialized and define exactly one external symbol, at its start; other symbols in it must be local and referenced only from inside it. Symbol kinds are `function` and `data`; bindings are `external` and `local`. Relocation kinds are `dir32` and `rel32`; states are `accepted`, `unresolved`, and `rejected`. Diagnostic severities are `warning` and `error`. The `contribution` cell of a symbol can be empty for an external or unallocated definition. Its original RVA can still be known. Symbol size, type, catalog binding, and display name are optional.

A relocation target is a symbol ID or `anchor:CONTRIBUTION_ID`. The latter denotes an explicit synthetic symbol at that contribution's start. The `anchor:` prefix is reserved. Source addresses and image locations are RVAs. Section and mapping ranges are half-open. `observed_target` records the input-image target when known; rebinding preserves the current binding target, which may differ from that observation.

`provenance` cells identify `SOURCE_ID:RECORD` in saved source metadata; record numbers start at one. Sources use portable labels and SHA-256 digests. Alias records preserve observed names without emitting them as additional COFF symbols. Most evidence detail is descriptive source knowledge, not ownership. The reserved reviewed fold and function-owned switch-storage records have the explicit validation contracts below; names, prefixes and imported observations alone never establish those relations. Mapping ranges and locked hints are historical evidence. A historical range may have an empty section ID when its original section no longer exists; record that original identity in evidence and a diagnostic rather than fabricating a current section. Current contributions determine export allocation. Optional evidence entity/symbol references may be empty when no corresponding entity exists.

Evidence kinds outside the reserved families are descriptive and are not checked further.

## Toolchain knowledge and diff settings

The optional `[toolchain]` table has one string, `compiler`. Profile IDs contain 1–64 ASCII letters, digits, dots, underscores or hyphens. `msvc5` and `msvc6` describe historical compiler families; other syntactically valid IDs remain generic knowledge, not permission to execute a compiler. This table is mapping data and affects export provenance.

`diff.toml` and the optional `diff/pairs.csv`, `diff/ignored.csv` and `diff/masks.csv` files store comparison settings. A separate `.local/diff.toml` can override settings for this machine. The settings reader accepts an optional integer `schema_version` of 1 or 2. This number applies only to settings.

| Setting | Fields |
|---|---|
| Paths | `original`, `source_root` (`source_folder`), `rebuilt_root` (`objects_folder`), and the `library_paths` array. |
| `[units]` or `[objects]` | Per-unit `object_path` (`path`), `source_path` (`source`), boolean `complete` and `type_pdb_path`. A configured PDB path resolves from the rebuilt root and supplies type evidence to supported CLI and workbench comparisons. |
| `[criteria]` | Independent booleans `name`, `mapped_address`, `data_value`, `addend`, `storage`, `type` and `relax_externals`. |
| `padding` | `ignore`, `report` or `objdiff`. See [padding controls](../manual/diffing.md#padding-after-a-symbol). |
| Tables | `[masks]`, `[build]` and `[linked]`, described below. |

Shared paths use forward slashes and can include `..`. Paths are at most 4,096 bytes. Unknown fields and wrong scalar types are refused.

Pair and ignore headers are `id,unit,target,base_symbol` and `id,unit,target,note`, respectively. Decisions use stable unit and target IDs and can refer to stale targets. Pairs must be one-to-one within a unit. Continuation files use `pairs-N.csv`, `ignored-N.csv` or `masks-N.csv` with positive decimal N and no leading zero. Each CSV part allows 512 KiB and 4,096 data rows. Settings TOML and decision CSV use a 4 KiB physical line limit. The settings TOML and the combined CSV collection can grow with the project.

Mask rows use `id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large`. Locations are `file`, `rva` or `symbol`; offsets and sizes are unsigned decimal or `0x` hexadecimal. Symbol-relative ranges require a stable symbol ID; other locations require an empty symbol cell. An empty unit applies across units. Sides are `target`, `base` or `both`. Kinds are `timestamp`, `debug`, `header-slack`, `compiler-junk`, `unsolved` or `post-link-patch`; the last requires a patch-record ID and other kinds require an empty patch cell. The note is required. Original image SHA-256 is 64 lowercase hexadecimal digits. Booleans are exactly `true` or `false`. IDs are unique across pairs, ignores and masks.

The optional `[masks]` table in `diff.toml` admits `enabled` (boolean, default true) and `confirmation_bytes` (integer, default 4096, range 1 through 67108864); `rules` is the nested table described below. A longer mask requires `confirmed_large=true`. Stale unit, symbol and patch IDs can remain saved. The resolver reports unavailable coordinates, missing/ambiguous anchors, out-of-bounds ranges and absent initialized backing. It never interprets COFF section offsets as RVAs or synthesizes BSS bytes. The kernel can compare explicitly resolved spans. Single-symbol saved-project CLI comparisons bind these decisions to the original image and actual rebuilt object, report raw measures and report separate effective measures. `--masks on|off` overrides the saved policy without saving. Applied-draft and saved-snapshot window comparisons also bind masks and expose raw/effective measures with a local Ignore masks control. The applied-draft window can add, edit and remove listed decisions through shared history; large-range confirmation is renewed when scope changes. Saved-project aggregate reports apply listed masks to effective coverage and scores. Post-link decisions exclude no bytes without supported patch records. See [listed masks](../manual/diffing.md#view-listed-masks).

`[masks.rules]` in `diff.toml` admits independent boolean fields:
`coff_timestamp`, `checksum`, `resource_timestamps`, `debug_timestamps`,
`debug_data`, `coff_symbols`, `rich_header`, `header_slack`, `section_padding`,
`overlay`, `certificates`. All default to false. `confirmed_large` is an optional
array of unique enabled rule names; it acknowledges rule unions larger than
`masks.confirmation_bytes`. Unknown names, duplicate acknowledgments, disabled
acknowledged rules and wrong scalar types refuse. Rules apply only to whole-PE
linked comparisons. Settings writers preserve unrelated mask policy and build
commands. These settings remain excluded from mapping/export provenance but
included in Save guards and shared history. See [PE rules](../manual/comparing-linked-executables.md#exclude-selected-pe-metadata).

### Shared build proposals

`[build]` also accepts a `command` string of at most 32,000 bytes and a `run_in` directory.

The optional `[build.all]` and `[build.unit]` tables require a `program` string and an
`arguments` array of strings. The `directory` is relative to the source root and defaults to that root.
Shared paths use forward slashes and can include parent components. Programs
with path components resolve against the source root. Resolve a bare program
to an absolute executable during local review.

Arguments preserve order and empty strings. `{unit}` and `{unit_name}` expand to
the exact unit ID and name. `{object_id}` and `{object_name}` are aliases. `{source}`
and `{object}` expand to absolute paths using the source and rebuilt roots.
Explicit unit paths take precedence over mapping defaults. Double braces
produce literal braces. Expansion requires the selected unit or path when used,
does not split arguments and does not rescan expanded text.

Each command allows 4,096 arguments and 16 KiB of combined program, directory
and argument text. Each argument allows 4 KiB before expansion. Unknown fields,
unknown placeholders and control characters are refused. Environment and
approval are machine-local. Proposals participate in Save, Undo and Redo and
are excluded from the mapping digest. The service and MCP refuse changes to
command definitions or an active command's source root.

### Linked outputs

The optional `[linked]` table stores `image_path`, `map_path`, `inputs_path` and
`resource_inputs_path`. It also accepts `exe` for `image_path` and `map` for `map_path`.
The `resource_inputs_path` selects the independent RES input manifest. It works without a MAP.
Each present value is a nonempty relative forward-slash path, resolved against
the project directory and its effective `rebuilt_root`; parent components are
allowed. These are read-only build-output selections, not commands or build
approval. Empty cells are removed by the settings writer. The linked CLI still
requires its explicit executable/MAP/manifest arguments. Native window clients
can use these defaults without opening the files. See the
[linked comparison workspace](../manual/linked-diff.md).

The full saved-project digest includes comparison settings for Save, recovery and stale guards. The mapping digest excludes `diff.toml` and `diff/`. Export packages record the mapping digest. See [export identity](export-package.md#mapping-identity).

## Created and seeded projects

A new project from an executable stores the image identity and one logical section per placed PE section. Each uses the PE section name, or `sectionN` if the name is empty. It owns no module, allocation, or symbol. Its identities are a function of the image digest: `derived_id` formats the first 32 hexadecimal digits of the SHA-256 of `diffzilla:pe:<image sha256>:<kind>:<key>` as `8-4-4-4-12`. The kinds are `project` and `image` with an empty key, `section` keyed by the one-based PE section index, `section-tail` keyed by the identity it follows, `iat`, `import` and `evidence-import` keyed by the slot RVA in `0x` hexadecimal, and `source` keyed by `imports`. Creating a project twice from one executable reproduces every identity, and two projects of one image share them.

Seeding imports adds the import address table as a logical section named `.idata$5`, carved out of the section that contained it. The parent preserves its ID, its name and the range before the table. A table in the middle of a section leaves a tail section with the parent's name, a new identity, and the allocations that follow the table. Each imported function becomes one external data symbol of four bytes at its address table slot, with no contribution, because the loader writes those bytes and no module owns them. A named import takes the literal prefix `__imp__` followed by the exact imported name, without stripping or adding an underscore from that name; `GetStdHandle` becomes `__imp__GetStdHandle`. An ordinal import has no name in the image and takes `__imp__<library stem>_<decimal ordinal>`, as in `__imp__WSOCK32_23`. The stem is everything before the library name's first dot; non-ASCII/non-alphanumeric characters other than underscore become underscores, and an empty stem becomes `ordinal`. Terminator slots get nothing. One `sources.csv` row labeled `<image>#imports` records the image digest and the import count, and one `import` evidence row per symbol lists its library and the imported name or ordinal.

An allocation the editor creates derives its identity the same way, with kind `contribution` and the key `<logical section ID>:0x<start>`; a split tail uses `<parent ID>:0x<address>`, a split logical section uses kind `section-tail` with that same key shape, a new module uses kind `module` keyed by its name, and a symbol the editor creates uses kind `symbol` keyed by its name, a colon and its address in `0x` hexadecimal, or by its name alone when it has no address. A discovered reference uses kind `reference` keyed by its source address in `0x` hexadecimal, its evidence row uses `evidence-scan` with the same key, and their shared source row uses kind `source` keyed `scan`. A derived identity already in use is rederived with `#2`, `#3` and so on appended to its key, so an identity is never reused.

## Discovered references

Reference discovery writes `accepted` relocation rows. One
`sources.csv` row labeled `<image>#scan` records runs of the analyzer in a
project; its record count only grows, so numbers are never reused. Each
candidate carries that source in its `provenance`, and one `scan` evidence row
per candidate records the operand, its instruction and the observed target,
beginning with the analyzer version. A candidate without a binding is saved
with an empty `target` and a zero `addend`. It blocks its module's export until
it is bound or struck out. Withdrawing a candidate the analyzer no longer
proposes removes its row and its evidence.

Dense contribution, symbol, and relocation files start with 256 KiB address partitions. Their filenames are `START-END.csv`, using hexadecimal RVAs without prefixes; the exclusive end may use nine digits. Subdivide an overflowing interval in halves until it fits. The row and byte limits usually produce hundreds to a few thousand rows per table. A contribution is stored by its starting RVA and remains whole when crossing a partition boundary.

Records without RVAs and auxiliary tables use `idrange-START-END.csv`. Membership is the first eight hexadecimal digits of the SHA-256 of the UTF-8 record ID, interpreted as an unsigned 32-bit value. Start with the full half-open interval `[0, 0x100000000)` and split an overflowing interval in halves. Diagnostic rows hash their encoded CSV row, including its final LF, because they have no ID of their own. An unsplittable record is an error.

Ordinary saves preserve existing address and hash-range partition boundaries and split an affected partition only if it exceeds its budget. `repack PROJECT --out NEW_DIRECTORY` writes a copy using the default placement without changing IDs, values, evidence, or module and type file placement.

Structural validation rejects unsupported project revisions, malformed fields, duplicate or dangling IDs, invalid paths, and unsupported encodings. Known unresolved ownership and binding facts remain loadable as diagnostics. `check` evaluates all metadata or one module's dependency closure. Export fails for errors affecting that closure and records unknown-alignment fallback as a warning. Rejected references stay in the mapping and are omitted from export. Unresolved active references block export for the affected modules.

Saving to a new directory publishes only a complete project. An absent optional `sources.csv` remains absent on an ordinary save when there are no sources. Rebinding replaces one CSV row atomically after checking the loaded project snapshot's digest. If this save needs to add or remove `relocation_targets_version`, the same transaction updates the manifest. Unchanged files and partition placement are preserved. A no-op save does not rewrite unrelated metadata.

The C++ [snapshot and persistence APIs](../development/architecture.md) keep loaded metadata separate from editable drafts and define the cooperative-lock and recovery limits.

Grouped edits may update, add or remove several canonical files within the partition budgets. `.local/diffzilla` contains the OS lock, pending journal, durable undo receipts and the last GUI match report (`diff/match-report.json`); it is ignored local state and never contributes to mapping/export digests. [Transactions](../development/transactions.md) owns the save and recovery protocol.

## Ordinary CSV edits

Ordinary saves preserve existing row order, raw headers, and unchanged field spellings. Changed numeric fields use the existing radix and quote style. New or moved-in records append in stable-key order; split children follow their parent rows' relative order. Explicit repacking uses canonical ordering. The byte/row/line budgets apply to the actual preserved output.

Session undo restores record values. Padded numbers or an explicit plus sign can normalize during an edit or reversal. Durable receipt reversal restores the exact before and after file bytes.

## Snapshot digest and local state

The mapping digest hashes captured canonical file bytes, ordered by UTF-8 relative paths. Each path and content is framed with an unsigned little-endian 64-bit byte length before SHA-256. It covers spellings and file placement as well as values; semantically equal reformatted metadata can have a different digest. The absolute local project root is not serialized or part of that framing.

`.git`, `.local` and the root `out` directory are excluded local/output trees. The OS lock, pending journal and receipts remain under `.local/diffzilla`; they are not native mapping/export content. Unknown canonical files do not become optional metadata merely by being TOML/CSV. Keep requests, reports, caches and generated packages outside the canonical tree or under its excluded paths.

[Documentation index](../index.md) · [README](../../README.md)

## Reviewed folds

The additional CSV families use the existing bounded partitions:

| Family | Header |
|---|---|
| fold-groups | id,body,contribution,start,size,evidence,provenance,verification_digest |
| fold-members | id,group,declaration_key,name,scope,binding,size,name_evidence,declaration,evidence,provenance |
| comparison-units | id,module,name,object_path,translation_unit,source_view,provenance |
| fold-emissions | id,member,unit,source_view,enabled,required,provenance |
| fold-choices | id,reference,unit,context,source,target_member,evidence,provenance |

A group identifies one existing physical Function and allocation. Members represent
declarations; emissions represent their occurrences in comparison objects. One
inline declaration can have several emissions without another physical allocation.

Name evidence is documented, inferred, compiler_generated or unknown. Declaration
status is independently provisional, reviewed or verified. Shared bytes, aliases,
coincident addresses and weak-alias resolution do not establish another declaration.
Reviewed members require explicit fold-correspondence Evidence; groups require
fold-extent or fold-correspondence Evidence. Evidence and Source/record references
must exist and satisfy the usual numeric bounds.

Comparison units carry a module association, object path, TU identity and optional
source view. If a module has several TUs, its unit at the module object path carries
the ordinary physical layout. Other TUs contain their requested emissions.

Choices reference accepted canonical fields. Context is canonical, member or
emission. Canonical choices have an empty source; other choices identify a member
or emitted caller. Emission choices override member-wide choices. Canonical choices
apply only to original physical source instances. Contradictory same-scope choices
refuse rather than selecting a first match.

Verification requires an image-backed preview and a guarded operation carrying its
dependency digest. Relevant edits invalidate the proof. Ordinary updates cannot
assign verified status. Dependent records must be repaired or removed atomically.

Fold IDs derive from the image hash, family and framed stable entity keys. Renames
preserve IDs; physical IDs remain unchanged. Fold numeric CSV fields accept decimal
or hexadecimal and currently serialize as decimal.

## Reviewed function-owned switch storage

The relation is an ordinary `evidence` row whose `entity` is the owning Function ID. The row's source and record must exist. There is one ownership relation per owner. Adopt through existing typed Source/Evidence metadata operations, not a separate ownership registry. The [MCP preview workflow](mcp.md#reviewed-switch-storage) prepares v2 detail without changing the live draft.

Switch-storage v2 uses evidence kind `function-owned-switch-storage-v2`.

### V2 detail

The root has exactly these fields:

| Field | Value |
|---|---|
| `version` | Integer `2` |
| `image_sha256` | Original image SHA-256 string |
| `owner_rva`, `owner_size` | Original owner entry and its recorded native symbol size |
| `executable_size` | Sum of the explicit executable-span sizes |
| `storage_end` | Exclusive end of the complete comparison-storage envelope |
| `code` | Array of objects with exactly `rva,size` |
| `tables` | Array of pointer-table objects described below |
| `aliases` | Exact reviewed internal-storage symbol IDs; an empty array is allowed |
| `dependency_digest` | Native dependency SHA-256 string; empty only as preview input |

All coordinates and sizes are unsigned decimal or `0x` hexadecimal strings. Unknown, missing or duplicate JSON keys are rejected. Each table has exactly `symbol,rva,size,dispatches,selectors`. `size` counts physical DWORD pointer bytes, not a compound native symbol's full size. `dispatches` lists exact native DIR32 operand-field IDs. Each selector has exactly `symbol,rva,size,lookups`; `size` counts selector bytes and `lookups` lists exact native DIR32 displacement-field IDs. Selectors do not create relocation fields for their individual bytes.

V2 does not repeat pointer-entry IDs in its JSON. Native canonical reference records enumerate physical slots in address order. Every slot needs exactly one accepted DIR32 field; missing, duplicate, extra, crossing, unresolved or rejected fields refuse the relation. The enumerated IDs remain unchanged in native metadata and the verified result.

### Geometry and freshness

The owner remains an external Function with a positive reviewed native size, allocated in Code storage in `.text`. The original envelope must have executable, file-backed `.text` bytes with no writable section flag; the proof uses flat PE32 addressing. `owner_size` must equal that recorded size; it is not globally reinterpreted as an executable-byte count. `code` spans separately declare executable coverage, including code after a storage island. Pointer, selector, executable and verified-padding ranges must cover the complete envelope without overlap or unknown gaps. A gap is at most 15 bytes and must replay as exact `90` NOP or `8B FF` padding.

Native local storage identities preserve their anchors and full sizes, including compound pointer/selector extents. An interior label or signed addend does not move the native label. Only explicitly proved storage identities are internal comparison ranges. Existing local case-label identities remain separate when their original/intended/optional-observed destinations agree and native decoding proves instruction heads. Fold overlap, foreign storage, alternate interior entries and branch/fallthrough into storage refuse.

A rejected reference whose bytes happen to read as an address inside the owner is still an alternate interior entry: an image without a base-relocation table cannot prove that some data is not a pointer. V2 and comparison storage can instead record the review decision with an optional `assumed_rejected` list of reference IDs (at most 64, no duplicates). Each listed reference must be rejected and must be exactly such an interior candidate; an unused or accepted entry refuses. The list is part of the dependency digest, and the digest already covers each candidate's state, so accepting one again, or changing its bytes, makes the proof stale. The digest stays the same for a relation without the field.

The dependency digest frames relevant native identities, geometry, references and their states/observations/provenance. Supporting aliases and evidence contribute their relevant Sources, as does relevant native-record provenance. Ownership proof rows and a Source used only by the new proof are excluded to avoid self-reference. Parser file/line locations, CSV shard placement and raw row order are transport details, not dependency facts. This differs from the saved mapping digest, which covers exact canonical file bytes.

A matching dependency digest establishes freshness, not byte or control-flow correctness. Metadata-only validation checks structure and freshness. A new or changed v2 proof row requires the matching image and semantic replay for adoption; unrelated descriptive edits can preserve unchanged proof rows with fresh digests without an image. Image-backed check and export validate original bytes and bounded control flow; [what adoption replays](#what-adoption-replays) says for which relations. Dependency edits require explicitly refreshed detail from a new preview; stale digests are refused, never silently refreshed. The one exception is a change of what a symbol is called or what kind it is. When an edit changes only symbol names, display names and kinds that a switch or comparison storage digest frames, and the original image is attached, the edit re-proves each affected owner on the image and records its new digest in the same undo step. The relation itself must come out unchanged. If anything else the digest covers changed as well, or no image is attached, the edit is refused as before.

### What adoption replays

Every edit, with or without an image, re-derives each relation and its digest on the edited model, so a stale digest refuses the edit however unrelated the relation is. With an image attached, a switch or comparison relation then replays on it only when the edit can affect it:

- The relation is new, or its evidence row changed in any way.
- A reference whose source, target or observed address falls in its envelope changed, or a symbol or contribution extent there did.
- A changed reference's original bytes decode into its envelope. The digest does not frame such a reference, because neither its record nor its target is the relation's, but the image proof reads it.
- A changed anchor contribution moves the target of a reference there, or a changed classification covers one. The digest frames only the reference's target spelling and its current classification row.
- The image identity, internal proof format, or the absolute-reference or post-link patch declarations changed. Any of these changes causes every relation to replay.

Every other relation stays in its existing review state. Adoption does not prove it again and does not vouch for it: a relation that never held on this image, for example from a hand-edited file with a recomputed digest, is refused by a later image-backed check or export that reaches it, not by adopting something unrelated. The same applies for a native change made while no image was attached.

What reaches a relation depends on the scope. A whole-project image check replays every relation on the image. A check or export of one module recomputes every digest but replays only the relations that module owns. A whole-project export prepares each comparison unit separately, each with its own budget, so no single invocation covers the project. Run a whole-project image check before relying on a project edited as above.

In the service, each apply compares one group with the state before it, and commit and rebase also compare the whole draft with its saved base, so changes spread over several groups are still selected.

### Bounds

| V2 boundary | Limit |
|---|---|
| Complete escaped evidence CSV row | 4,096 bytes; JSON depth 8 |
| Owner envelope | 64 KiB |
| Pointer tables / executable spans / total typed ranges per owner | 8 / 16 / 32 |
| Pointer slots per table | 256 |
| Dispatch / selector-lookup IDs per table | 8 / 8 |
| Selector bytes per range / owner | 1,024 / 8,192 |
| Reviewed internal aliases per owner | 16 |
| Owners / aggregate envelopes per invocation | 256 / 4 MiB |
| Instructions / edges / queued states per owner | 16,384 / 32,768 / 8,192 |
| Proof steps per owner / invocation | 262,144 / 16,777,216 |
| Charged retained / staging proof memory | 64 MiB / 128 MiB |
| Combined indexed native metadata records | 1,048,576 |

These limits are additional to normal metadata, service and export budgets. Exhaustion or cancellation refuses complete work rather than returning a truncated proof. The [supported-formats reference](supported-formats.md#reviewed-switch-storage) distinguishes the conservative grammar from evidence prerequisites; declaring this feature does not make every switch pattern exportable.

The memory limits count what is alive. A re-proof releases the staging behind its input guard and its BEFORE proof once their owners have died, and when an image proof replaces a structural proof of the same model, only one of the two stays charged.

All replay in one invocation counts toward its step limit. Adoption spends for the edit it compares and the relations it replays. A whole-project image check replays every relation under the same limit, so what it spends is the work of walking each relation's own code, plus one shared index build over the model. A module check or export recomputes every digest and spends that work only for the module's relations. A relation does not read the whole model again: it visits the records that can reach its envelope and applies the same checks to them. That index build is charged to the invocation and to no owner.

The relation count alone therefore stops at the 256-owner limit. The remaining limit is the total code to walk, at about 13.5 steps per instruction in straight-line code. A whole-project check refuses a project whose relations need more than the invocation limit in total, and so does a module check or export when one module's relations do, which takes about 4,900 instructions in each of 256 relations, or fewer relations with more code. Adoption does not look ahead for this: it can add a relation that takes a project past it, and the next such check or export reports the limit. Neither returns a partial result.

One owner's proof also costs about 15 steps per reference that reaches its envelope, or a whole-model scan per pass when that is cheaper, so on a model too large for those scans an owner is refused at about 18,000 such references. When only collecting those references shows that a scan is cheaper, the invocation pays for the collection and the owner pays for the scan.

Passes over one owner, such as the layout reads behind comparison, still scan the whole model and are held to the per-owner limit, so a very large model can refuse them while adoption and check succeed.

An edit that renames a symbol or changes its kind spends one invocation on deciding whether that can refresh a proof: it computes every relation's digest over one shared index, computes the digests that differ again with the old names and kinds restored, and re-proves those relations on the image. Other edits skip this. If that invocation runs out of budget, the edit is refused with a message saying so, and not with the stale dependency digest message, because whether a digest is stale is then unknown.


## Reviewed function-owned comparison storage v1

This separate contract proves original physical storage for comparison. It does not prove runtime guard/index domains, callback targets,
callee effects, reachability or execution safety.
There can be only one ownership relation per function across both families.

Use ordinary Source/Evidence metadata operations with kind `function-owned-comparison-storage-v1`, entity equal to the owner Function ID,
and an existing numeric Source record. Adoption requires the exact verified image. The existing read-only preview accepts this explicit JSON contract:

```json
{"contract":"function-owned-comparison-storage-v1","version":1,"image_sha256":"<original SHA-256>",
 "owner_rva":"0x1000","owner_size":"14","executable_size":"14","storage_end":"0x1018",
 "code":[{"rva":"0x1000","size":"14"}],
 "tables":[{"symbol":"<table ID>","rva":"0x1010","size":"8","dispatches":["<operand ID>"],"selectors":[]}],
 "aliases":[],"uncertainties":{"index_domains":"unproved","indirect_calls":["0x1000"]},"dependency_digest":""}
```

The root has exactly these keys. `version` is integer 1; `contract` is the exact evidence-kind string. Coordinates are original RVA strings.
Table, selector, alias and dependency fields use the v2 shapes above. `uncertainties` has exactly `index_domains,indirect_calls`:

- `index_domains` must be the literal `unproved`. No dispatch or selector guard/index domain is certified by this contract.
- `indirect_calls` lists every independently decoded ordinary indirect CALL r/m32 head in the code spans, as unique RVA strings (at most 64).
  Empty is valid only when there are no such calls. Missing, duplicate, foreign and invented sites refuse. The list states unresolved targets,
  not finite target sets or a promise that those calls return normally. An absolute indirect CALL's storage address requires its own genuine
  accepted DIR32 field with original arithmetic; that storage identity does not establish the runtime callee.

`owner_size` must equal the recorded native Function size and the sum of `code` bytes. Table and padding bytes do not increase that size.
The COFF comparison auxiliary may cover the complete storage envelope. The same read-only original `.text` backing, allocation exclusivity,
neighbor/fold overlap checks, complete physical slots, all-state incoming/source closure and canonical target/addend arithmetic remain required.
Every physical slot must be an accepted owner DIR32 targeting a decoded code head; every listed operand must be a real original instruction field.
All whole-owner indirect jump siblings must be declared indexed DWORD dispatches. Direct branches and fallthroughs cannot enter tables, padding,
unknown gaps or instruction interiors. Code, selectors, tables and exact padding cover the envelope without overlaps.

A dispatch's literal base may precede the physical table, point inside it or be one-past. It remains the original canonical target plus addend;
it must lie in the bounded owner envelope, between first-slot-minus-four and one-past, and differ from the first slot by a multiple of four. No native anchor is moved or invented
and no reachable index domain is inferred. A preserved owner or another proved internal table can supply that anchor. Arbitrary indirect jumps,
standalone data arrays and shared writable callback storage cannot become private table storage.

Unlike a strict proof, the owner here can be a static function, since comparison storage changes no export.

The additional exact alignment encodings are `8B C0` and `2E 8B C0` (MOV EAX,EAX), and the zero-displacement LEAs `8D 49 00`, `8D 64 24 00`, `8D 9B 00 00 00 00` and `8D A4 24 00 00 00 00`, alongside `90` and `8B FF`. They are admitted only in bounded
padding gaps with no field, symbol, direct target, slot destination or unknown incoming entry. This does not extend strict v1/v2 padding grammar.

The dependency hash uses domain `diffzilla/function-owned-comparison-storage/dependencies/v1`, length-frames the explicit uncertainties and the
same relevant native identity, reference, geometry and supporting-source closure. Calls are ordered by RVA for hashing. Ownership proofs are
excluded from their own dependency frame, but historical rejected/unresolved references are recorded and checked, not filtered.
A matching digest is freshness only; adoption, image-backed check/export and the independent verifier replay the selected byte basis.
Without post-link-patches that is the original image. Compiler mode checks original observations against raw bytes.
ASCII-looking candidate fields, unknown consumers, missing genuine fields and stale/conflicting facts remain refusals.

All existing v2 limits above apply jointly to v2 and comparison owners; no proof, staging or metadata budget is raised. Retained call-site vectors
and repeated export annotation strings are charged explicitly. Writer 6 is required for the separate
[comparison annotations](export-package.md#physical-comparison-ownership).

## Reviewed reference source classification v1

This contract classifies the original source-byte role of one historical rejected DIR32 hint. It does not remove or accept that reference.
Use ordinary Source/Evidence operations with kind `reference-source-classification-v1`, entity equal to the exact Reference ID, and an existing
Source/record. Adoption requires the verified image.
One classification is allowed per reference, independently of function storage ownership.

The closed JSON detail has exactly `contract,version,classification,image_sha256,reference,source,view,consumer,dependency_digest`.
`contract` is the evidence kind, `version` is integer 1, and `classification` is `nul-terminated-ascii-row-byte-span`.
Coordinates and quantities are unsigned decimal/hex strings in original RVA space; the saved addend remains signed.
Unknown, duplicate or missing keys refuse. The nested objects have these exact fields:

| Object | Fields |
|---|---|
| `reference` | `id,contribution,source,kind,target,addend,observed_target,state,provenance` |
| `source` | `rva,candidate_size,bytes,semantic_element_size` |
| `view` | `symbol,rva,row_count,row_stride,view_sha256,row_index,row_rva,row_sha256,token,offset,extent_claim` |
| `consumer` | `base_reference,base_field,callsite,call_target,caller_window,reader_window,byte_comparator_window,scalar_converter_window` |
| Each consumer window | `rva,size,sha256` |

Every saved reference cell must agree with the native tuple, including rejected state, target/addend, observed target and provenance.
The verified original four bytes must have the same DIR32 numeric observation. `candidate_size` is `4`, but `semantic_element_size` is `1`:
classification explains BYTE use, not a change in historical arithmetic. The candidate must lie wholly within the declared token plus its NUL.

The view starts at an allocated Data symbol in original nonexecutable file-backed ordinary data. It contains 1–127 rows of 1–64 bytes each,
each with printable ASCII followed by NUL and zero padding. `extent_claim` must be `accessed-view-only-not-native-object-capacity-or-backing`.
The view geometry comes from authenticated caller operands; it does not establish the native symbol's capacity or runtime bounds.

Four nonoverlapping x86 windows in the selected byte basis must match the supported complete register/stack/opcode grammar: caller 22 bytes, reader 71,
byte comparator 140, and scalar converter 252 (485 total). Every address/control operand requires one genuine accepted native field with
matching byte-basis intent, raw observations and Code allocation. The comparator reads row characters as BYTE; its converter receives scalars,
not row pointers. The converter can return an unchanged scalar, a masked byte, or a zero-extended WORD. It is not an always-BYTE converter.
No runtime lifetime, mutability, write closure, index domain, general callee effects or execution-safety claim follows.

All-state canonical references, crossing source fields, competing consumers, overlapping native symbols/allocations, folds and IAT ranges are
checked. A bounded scan of the entire physical byte view rejects any additional VA/RVA into the accessed view. Names, IDs, fixed original
addresses, ASCII appearance and uploaded use lists do not waive these checks. Unsupported consumer grammars refuse.

The dependency domain is `diffzilla/reference-source-classification/dependencies/v1`. It frames the closed descriptor, image identity, relevant
reference/symbol/contribution/module/section facts, supporting evidence/aliases and their Sources, including provenance Sources. Freshness is
not a semantic proof: adoption, image-backed check/export and independent replay authenticate the original consumers again. Relevant edits
require a new preview and atomic dependency/proof replacement; stale digests refuse. The rejected reference and original bytes remain intact.

With post-link-patches, consumer/view/candidate hashes and the whole-file scan use captured compiler bytes.
Historical rejected target/addend/observation/state cells remain raw-image facts. Accepted consumer fields separately check raw
observations and compiler intent. Original PE backing and IAT geometry remain authoritative. Unknown bytes cannot establish absence,
including in headers and overlays. Compiler dependency seals frame the declaration-family digest in their own domain;
no-feature framing is unchanged. File scans use bounded chunks with three-byte lookahead, including across patch boundaries.

The existing 4,096-byte escaped CSV row, depth-8 JSON and charged proof limits apply. Classification is limited to 64 subjects, four windows
of at most 256 bytes each, a 512-byte consumer cap, an 8,192-byte view cap, a 64 MiB original-image scan and 4,096 static address hits.
No retained proposal, new mutation endpoint, ownership registry or runtime certificate is created. Writer 6 emits the separate
[source classification annotation](export-package.md#reference-source-classification), not a relocation for the rejected hint.

## Absolute-reference feature

Absolute symbols use external data binding and an optional 32-bit `absolute_value`; their RVA, contribution and size are absent. They own no image storage. Reference records can store `observed_absolute_value` instead of an RVA observation. Zero is a known value.

Affected symbol CSV partitions append `absolute_value`; affected relocation partitions append `observed_absolute_value`. Partitions without these values can use the base headers.

Only DIR32 can target a fixed value. Signed i386 addends must produce a result from zero through `0xffffffff`, without image-base adjustment or wrapping. Rebinding preserves the intended destination and refuses a change between fixed and image domains. The edit-request fields use the same names; null clears an optional value. Saves, receipts, undo/redo and mapping digests record both fixed values and observations.


## Grouped section names

MSVC objects can name a section `BASE$SUFFIX`, such as `.CRT$XCU` or `.rdata$r`. The linker merges it into `BASE`, ordered by suffix, so the image contains only the merged section. For `.CRT$XC*` the suffix decides whether a static constructor runs at all. Record this choice with one `grouped-section-v1` evidence record per named contribution:

```csv
id,kind,entity,source,record,detail
slot-group,grouped-section-v1,slot,SOURCE,1,"{""version"":1,""name"":"".CRT$XCU""}"
```

The entity is an existing contribution, and source/record provenance is required. The detail is a closed JSON object with integer `version = 1` and string `name`. A name has 1–64 printable ASCII characters, no spaces, no leading `/`, a nonempty base and a nonempty `$` suffix. Its base equals the base of the contribution's logical section (the text before any `$`), and it differs from that logical name. A contribution has at most one name; a contribution without one uses its logical section name. Names are mapping knowledge and part of the mapping digest. They are never inferred from addresses.

The reader rejects unknown grouped-section record versions. Typed clients use metadata operations on the evidence family; edit requests use [`grouped-section`](edit-requests.md#grouped-section-names).


## Library modules

A module can come from a static library, such as the C runtime, a sound library or a DirectX helper, instead of a project translation unit. Record this with at most one `library-module-v1` evidence record per module:

```csv
id,kind,entity,source,record,detail
crt-fopen,library-module-v1,fopen-module,SOURCE,1,"{""version"":1,""archive"":""LIBCMT.LIB"",""member"":""fopen.obj""}"
```

The entity is an existing module, and source/record provenance is required. The detail is a closed JSON object with integer `version = 1`, string `archive` and string `member`. The archive is a `.lib` file name of at most 255 printable characters, without a path: comparisons locate the file through `--library-root`, a configured unit path or the rebuilt root. The member is the archive member's name, up to 1024 printable characters (members can carry build paths). An empty member selects the file name of the module's object path. Records are mapping knowledge and part of the mapping digest.

The reader rejects unknown library-module record versions. Edit requests use [`library-module`](edit-requests.md#library-modules).

## Generated symbol roles

A compiler-generated symbol (a string literal, a dynamic initializer, a static local, an EH table) can record what it is and what it belongs to. Record this with at most one `generated-role-v1` evidence record per symbol:

```csv
id,kind,entity,source,record,detail
role-x,generated-role-v1,x,SOURCE,1,"{""version"":1,""role"":""static-local"",""owner"":""f""}"
```

The entity is an existing symbol, and source/record provenance is required. The detail is a closed JSON object with integer `version = 1`, string `role` and string `owner`. The role is one of `string-literal`, `float-literal`, `initializer`, `terminator`, `static-local`, `static-guard`, `eh-data`, `eh-funclet` and `label`. Static locals, static guards, EH data and EH funclets name a function symbol as owner; initializers and terminators name a data symbol (their variable); the other roles have an empty owner. A symbol never owns itself. Roles are mapping knowledge and part of the mapping digest; validation checks owners against the current symbol kinds, so removing an owner, or changing its kind, refuses while a role refers to it.

The reader rejects unknown generated-role record versions. Edit requests use [`generated-role`](edit-requests.md#generated-symbol-roles); [`generated-roles`](cli.md) proposes records for review.


## Weak-external storage feature

The project derives weak support from these Evidence records. Each has a
closed JSON detail and ordinary Source/record provenance.

| Kind | Entity | Required detail fields |
|---|---|---|
| `weak-external-v1` | Fallback symbol or fold member ID | `version=1`, `unit_kind`, unit, name, `fallback_kind`, search |
| `weak-reference-v1` | Accepted canonical reference ID | `version=1`, declaration, context, source, addend |
| `weak-reference-v2` | Accepted canonical reference ID | `version=2`, `expression="ordinary"`, `unit_kind`, unit, context, source |

A declaration uses `unit_kind=module` for a module without explicit units or
`unit_kind=unit` for an exact comparison unit. A fallback is an external
symbol or exact folded member with original image coordinates. The search
value is 1, 2 or 3. Weak declarations have unique linkage per unit and cannot
use another weak declaration in that unit as a fallback.

A projection uses its declaration's unit and a signed 32-bit addend that
preserves the original destination through the fallback. Fixed-value fields
cannot acquire an image weak projection. Canonical reference data remains
separate from the projected expression.

### Explicit ordinary weak-reference decisions (version 2)

The `context` value is `canonical`, `member` or `emission`. Canonical scope
uses an empty `source`. The other scopes need an explicit unit and the exact
member or emission ID in `source`. Disabled emissions still store decisions.
A scope admits one weak or ordinary decision. An emission decision takes precedence over its
member default, and an explicit ordinary decision stops weak inheritance.
Canonical decisions do not apply to folded copies.

Capture limits are 4,096 declarations, 65,536 projections and overrides
combined, 4 KiB per detail, four million visited records and 128 MiB of
working memory. Edits use the ordinary atomic history group. Post-link mappings
require [compiler-byte replay](#post-link-patch-mapping-records) before weak
records can supply byte evidence. See [weak package tables](export-package.md#weak-externals)
for emitted fields and joins.

## Replicated-definition storage feature

The project derives replica support from these Evidence rows. Each row uses
ordinary Source/record provenance and a closed JSON detail with integer version 1.

| Kind | Entity | Detail fields besides version |
|---|---|---|
| `replicated-definition-v1` | Home data symbol ID | linkage, home, policy, verification_digest |
| `replicated-copy-v1` | Data symbol ID | group, unit_kind, unit |
| `replicated-role-v1` | Symbol, fold emission or reference ID | copy, role, entity_kind, unit_kind, unit, parent |
| `replicated-policy-review-v1` | Group ID | home, policy, linkage, image_sha256, data_digest, lifecycle_digest, comparison_digest, address_identity, initialization, destruction, runtime_scope, nonhome_initializers, nonhome_destructors, nonhome_slots, suppress_all_initializers |
| `replicated-policy-pair-v1` | Policy review ID | home, member, copy |
| `replicated-policy-alias-v1` | Policy review ID | alias, copy, linkage |

Each group has at least two copies, with at most one per exact module or unit
scope. Modules with explicit comparison units use the unit form. A known copy
size must be positive and fit its allocation. Distinct unit records can refer
to the same physical symbol. `home` identifies the group's exact home copy.
`policy` is `per-unit` or `single`. Spelling alone does not establish membership.

Initializer and destructor roles have no parent. Helper and storage roles
belong to their copy's corresponding function chain. An initializer slot
belongs to its copy's initializer root and uses an accepted DIR32 field in a
non-BSS allocation that resolves to the initializer entry.

Capture permits 4,096 groups, 65,536 copies, 65,536 roles, four million record
visits and 128 MiB of working memory. Each record field is limited to 4 KiB.
A stored marker alone grants no routing or omission authority. Deleted or
reassigned correspondence IDs can leave a review stale. Reviewed policy is
used in saved comparisons and [replica export](export-package.md#replicated-definitions)
where the selected source and policy support it.

## Post-link patch mapping records

Post-link patch declarations and preimage blocks use Evidence rows. Their
stable IDs and Source/record provenance participate in the mapping digest.
The project derives patch support from those rows. Only v1 records are accepted.

A `post-link-patch-v1` declaration has the project image ID as `entity`. The
closed JSON detail contains unsigned integer `version: 1`, `location: "file"`
or `"rva"`, unsigned byte `offset`, positive `size`, `preimage_sha256` and `note`.
The hash is either 64 lowercase hexadecimal digits or JSON null for unknown
preimages. Notes contain 1-512 UTF-8 bytes with no ASCII controls. Patch/block IDs and
referenced source IDs are limited to 256 bytes. Source rows must exist, and the
positive provenance record must be within their declared count.

A `post-link-preimage-v1` row has the patch declaration ID as `entity`. Its
closed JSON detail contains unsigned integer `version: 1`, a relative byte
`offset`, and `bytes` with 1-512 bytes encoded as lowercase hexadecimal. Blocks
may occur in any row/file order. They must cover a known preimage exactly once
from zero to the declared size, with no gaps/overlap and a matching SHA-256.
Unknown preimages have no blocks. Partial knowledge needs separate ranges;
missing bytes are never synthesized. Duplicate keys, unknown fields/versions,
nested JSON and floats/booleans in integer fields are refused.

Default limits are 65,536 patches, 131,072 blocks, 64 MiB of preimages,
256 MiB of working memory and eight million work steps. Native APIs cap
requests at one million patches, two million blocks, 256 MiB of preimages,
512 MiB of working memory and 128 million steps. Mapping validation requires
at least 64 KiB of working memory. General native file and row limits also apply.

Metadata validation rejects overlaps in the same coordinate domain.
Checking with the executable also rejects physical file/RVA aliases,
ranges outside the file and missing initialized backing. Image capture
checks those bounds. The supplied preimage is an author declaration.

Export reads the compiler-byte view. Unknown bytes outside required reads
do not block export. Unknown bytes in required proof or payload reads can
block the affected unit. Supported strict-v2, comparison-v1 and weak records
use compiler-byte replay. Changed or unknown preimages are refused for
replica records and other proof families without compiler-byte replay.
See [the export byte basis](export-package.md#compiler-preimage-byte-basis).

### Storage-proof compiler dependency fact

Strict-v2 and comparison-v1 native and independent predicates replay compiler bytes
when post-link-patches is enabled, preserving the original field observations and
executable geometry. In their existing length-framed dependency stream, compiler
mode inserts `function-storage-compiler-byte-basis-v1` and the declaration-family
hash after image ID/SHA-256 and before base/size. Each declaration contributes
`6;`, then the six raw UTF-8 cells (ID, kind, entity, source, record, detail), framed
as decimal byte length, a colon and bytes, ordered by declaration ID. Preimage block
contents must match their declared hashes when the source is captured. Without the
feature, dependency framing is unchanged. Even equal preimages need a fresh seal.

This does not change descriptor versions, index/control-flow rules or padding
recognition. Native previews and existing-proof refresh report the actual byte
basis. Saved observations still audit raw bytes.
Compiler-byte checks still apply to weak, replicated and unsupported storage records.

### Fixed code operands in storage proofs

Strict-v2 and comparison-v1 storage can contain an accepted
DIR32 instruction operand targeting an external Data symbol with absolute_value and
no RVA, contribution or extent. The four-byte field must match a decoded displacement
or nonrelative immediate exactly and must not overlap any other native reference.
Value plus signed 32-bit addend is checked in the fixed-value domain. An absolute
observation is a raw encoded word, never an image RVA; compiler mode audits it against
the original word and checks current intent against the preimage.

A fixed number equal to an RVA does not establish an image identity. Encoded VA
aliases into the owned function's interior still refuse. Table and selector fields
continue to require their native image-backed identities; this adds no storage to
ABS symbols and does not broaden instruction, bounds or padding grammar. Absolute
indirect CALL addresses are supported only by comparison-v1's existing unproved-call
contract; strict-v2 continues to reject indirect calls.
