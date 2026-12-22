# Storage proofs reference

This page describes the reviewed records that prove what original bytes belong to a function or how a rejected reference is read: function-owned switch storage, function-owned comparison storage and reference source classification. Use the [MCP review tools](mcp-reviews.md#reviewed-switch-storage) to preview these records. The [switch-storage command](cli-mapping.md#switch-storage) also previews and applies strict v2 switch storage. What the grammar supports is in [supported formats](supported-formats.md#reviewed-switch-storage), and the package annotations in [export package feature tables](export-package-features.md#function-owned-switch-storage). The other record families are in the [mapping records reference](mapping-records.md).

## What a storage proof does

Compilers can put switch jump tables and byte selectors inside a function's code. A storage proof records which of those bytes belong to the function, and diffzilla checks that claim against the original bytes.

| Proof | Evidence kind | Proves | Changes export |
|---|---|---|---|
| [Switch storage](#reviewed-function-owned-switch-storage) (strict-v2) | `function-owned-switch-storage-v2` | The tables, selectors and padding inside an external function's storage, with their control flow. | Yes |
| [Comparison storage](#reviewed-function-owned-comparison-storage-v1) (comparison-v1) | `function-owned-comparison-storage-v1` | The function's physical storage for comparison only. Index domains and call targets are not proved. | No |
| [Source classification](#reviewed-reference-source-classification-v1) | `reference-source-classification-v1` | That a rejected reference's bytes are read as NUL-terminated ASCII text, one byte at a time. | No relocation; an annotation only |

- **Records.** Each proof is an ordinary `evidence` row with a closed JSON `detail`, adopted through the existing typed Source/Evidence metadata operations; there is no separate ownership registry. Its source and record must exist.
- **Dependency digest.** Each proof records a digest of everything it depends on. An edit that changes any of it makes the proof stale, and a stale proof is refused until a new preview is adopted.
- **Freshness is not correctness.** A matching digest says the inputs are unchanged. Adoption, image-backed check and export, and the export verifier replay the bytes to prove the claim.
- **One relation per function.** A function has at most one ownership relation across switch and comparison storage.

## Reviewed function-owned switch storage

The relation is an `evidence` row with kind `function-owned-switch-storage-v2` whose `entity` is the owning function ID. There is one ownership relation per owner.

### V2 detail

The root has these fields and no others:

| Field | Value |
|---|---|
| `version` | Integer `2` |
| `image_sha256` | Original image SHA-256 string |
| `owner_rva`, `owner_size` | The original owner entry and its recorded native symbol size |
| `executable_size` | The sum of the executable span sizes |
| `storage_end` | The end, exclusive, of the complete comparison storage envelope |
| `code` | Array of objects with exactly `rva,size` |
| `tables` | Array of pointer-table objects, below |
| `aliases` | Reviewed internal-storage symbol IDs; an empty array is allowed |
| `dependency_digest` | Native dependency SHA-256 string; empty only as preview input |
| `assumed_rejected` | Optional; see [rejected interior candidates](#rejected-interior-candidates) |

| Object | Fields | Rules |
|---|---|---|
| Table | `symbol,rva,size,dispatches,selectors` | `size` counts the physical DWORD pointer bytes, not a compound native symbol's full size. `dispatches` lists the native DIR32 operand-field IDs. |
| Selector | `symbol,rva,size,lookups` | `size` counts selector bytes. `lookups` lists the native DIR32 displacement-field IDs. Selectors do not create relocation fields for their bytes. |

- **Numbers.** All coordinates and sizes are unsigned decimal or `0x` hexadecimal strings.
- **Refused:** unknown, missing or duplicate JSON keys.
- **Slots.** V2 does not repeat pointer-entry IDs in its JSON. The native reference records enumerate the physical slots in address order. Every slot needs exactly one accepted DIR32 field; missing, duplicate, extra, crossing, unresolved or rejected fields refuse the relation. The enumerated IDs do not change in native metadata or in the verified result.

### Geometry and freshness

- **Owner.** An external function with a positive reviewed native size, allocated in code storage in `.text`. `owner_size` must equal that recorded size; it is not read as an executable-byte count.
- **Envelope.** Executable, file-backed `.text` bytes with no writable section flag. The proof uses flat PE32 addressing.
- **Coverage.** `code` spans declare the executable coverage, including code after a storage island. Pointer, selector, executable and verified padding ranges must cover the complete envelope without overlap or unknown gaps.
- **Padding gaps** are at most 15 bytes and must replay as `90` NOP or `8B FF` padding.
- **Native identities.** Local storage identities do not change their anchors and full sizes, including compound pointer and selector extents. An interior label or signed addend does not move the native label. Only storage identities that the proof covers are internal comparison ranges.
- **Case labels.** Existing local case-label identities are separate when their original, intended and optional observed destinations agree and native decoding proves instruction heads.
- **Refused:** fold overlap, foreign storage, other interior entries, and branches or fallthrough into storage.

#### Rejected interior candidates

A rejected reference whose bytes read as an address inside the owner still counts as an interior entry, because an image without a base-relocation table cannot prove that some data is not a pointer. V2 and comparison storage can record the review decision with an optional `assumed_rejected` list of reference IDs.

- At most 64 IDs, no duplicates.
- Each listed reference must be rejected and must be such an interior candidate. An unused or accepted entry refuses.
- The list is part of the dependency digest, which already covers each candidate's state, so accepting one again, or changing its bytes, makes the proof stale. A relation without the field has the same digest as before.

#### The dependency digest

- **Covered:** the relevant native identities, geometry, references and their states, observations and provenance. Supporting aliases and evidence add their Sources, and so does the provenance of relevant native records.
- **Left out:** the ownership proof rows, and a Source used only by the new proof, to avoid self-reference. Parser file and line locations, CSV partition placement and raw row order are transport details.
- **Difference from the mapping digest,** which covers the canonical file bytes.

#### Checks and refreshes

- **Without an image,** validation checks structure and freshness.
- **Adoption** of a new or changed v2 proof needs the matching image and a semantic replay. Unrelated descriptive edits can leave unchanged proof rows with fresh digests in place without an image.
- **Image-backed check and export** validate the original bytes and the limited control flow ([what adoption replays](#what-adoption-replays)).
- **Dependency edits** need refreshed detail from a new preview. Stale digests are refused, never refreshed silently. The error gives the record's contract and evidence ID, and the owner's name and RVA. To renew the proof, preview it with the edit as a prerequisite ([existing proof refresh](mcp-reviews.md#existing-proof-refresh)), then apply the edit and the new detail together. This works while the stored proof is still fresh, so do it before the edit is saved.
- **Records the owner only refers to** are covered as well. For example, recording the size of a function that the owner calls changes the digest of the owner's proof, although the proof does not use that size.
- **Names, kinds and sizes** are the exception to the refusal. When they are all that made a switch or comparison storage proof stale, and the original image is attached, the edit proves each affected owner again on the image and records its new digest in the same undo step. The relation itself must come out unchanged. This applies to edit requests, `draft.apply`, names lists and the GUI.
  - **Names, display names and kinds** of any symbol that the digest covers.
  - **Sizes** that are set, changed or cleared, for a symbol that the owner refers to and that is outside the owner's storage. The edit is refused when the size belongs to the owner, one of its tables or a label inside it, or when the symbol overlaps the owner's storage before or after the edit.
  - **Anything else** that the digest covers, changed in the same edit, refuses the edit.
  - **Without the image** the edit is refused. The error says when attaching the image lets the same edit renew the proof. The owner still has to pass the proof on the image.

Two cases are always refused and need another way:

- **`record-sizes`** renews no proof, because it also adds an evidence row for each record that it sizes. The error lists the records whose sizes a proof depends on. Set those sizes first with an [edit request](edit-requests.md) and `--image`, then run `record-sizes` again.
- **[Source classification](#reviewed-reference-source-classification-v1) proofs** are not renewed by an edit. The error gives the evidence ID and the reference ID. Preview the proof with the edit ([existing proof refresh](mcp-reviews.md#existing-proof-refresh)), then apply both together.

### What adoption replays

Every edit, with or without an image, derives each relation and its digest again on the edited model, so a stale digest refuses the edit however unrelated the relation is. With an image attached, a switch or comparison relation is then replayed on it only when the edit can affect it:

- The relation is new, or its evidence row changed in any way.
- A reference whose source, target or observed address is in its envelope changed, or a symbol or contribution extent there did.
- A changed reference's original bytes decode into its envelope. The digest does not cover such a reference, because neither its record nor its target is the relation's, but the image proof reads it.
- A changed anchor contribution moves the target of a reference there, or a changed classification covers one. The digest covers only the reference's target spelling and its current classification row.
- The image identity, the internal proof format, or the absolute-reference or post-link patch declarations changed. Any of these makes every relation replay.

- **Other relations** are left in their review state. Adoption does not prove them again and does not vouch for them: a relation that never held on this image, for example from a hand-edited file with a recomputed digest, is refused by a later image-backed check or export that reaches it, not by adopting something unrelated. The same applies to a native change made while no image was attached.
- **Scope.** A whole-project image check replays every relation on the image. A check or export of one module recomputes every digest but replays only the relations that module owns. A whole-project export prepares each comparison unit separately, each with its own budget, so no single invocation covers the project. Run a whole-project image check before relying on a project edited as above.
- **Service.** Each apply compares one group with the state before it, and commit and rebase also compare the whole draft with its saved base, so changes spread over several groups are still selected.

### Bounds

| V2 limit | Value |
|---|---|
| Complete escaped evidence CSV row | 4,096 bytes; JSON depth 8 |
| Owner envelope | 64 KiB |
| Pointer tables / executable spans / total typed ranges per owner | 8 / 16 / 32 |
| Pointer slots per table | 256 |
| Dispatch / selector-lookup IDs per table | 8 / 8 |
| Selector bytes per range / owner | 1,024 / 8,192 |
| Reviewed internal aliases per owner | 16 |
| Owners / combined envelopes per invocation | 256 / 4 MiB |
| Instructions / edges / queued states per owner | 16,384 / 32,768 / 8,192 |
| Proof steps per owner / invocation | 262,144 / 16,777,216 |
| Charged retained / staging proof memory | 64 MiB / 128 MiB |
| Combined indexed native metadata records | 1,048,576 |

- **Additional.** These limits come on top of the normal metadata, service and export budgets. Running out, or cancelling, refuses the complete work instead of returning a truncated proof. Declaring this feature does not make every switch pattern exportable ([supported formats](supported-formats.md#reviewed-switch-storage)).
- **Memory** counts what is alive. A new proof releases the staging behind its input guard and its earlier proof once their owners are gone, and when an image proof replaces a structural proof of the same model, only one of the two is charged.

#### Step budget

- **Charging.** All replay in one invocation counts toward its step limit. Adoption spends for the edit it compares and the relations it replays. A whole-project image check replays every relation under the same limit, so it spends the work of walking each relation's own code, plus one shared index build over the model, which is charged to the invocation and to no owner. A module check or export recomputes every digest and spends that work only for the module's relations. A relation does not read the whole model again: it visits the records that can reach its envelope and applies the same checks to them.
- **What runs out.** The relation count alone stops at the 256-owner limit. The remaining limit is the total code to walk, at about 13.5 steps per instruction in straight-line code. A whole-project check refuses a project whose relations need more than the invocation limit in total, and so does a module check or export when one module's relations do: about 4,900 instructions in each of 256 relations, or fewer relations with more code. Adoption does not look ahead for this. It can add a relation that takes a project past the limit, and the next such check or export reports it. Neither returns a partial result.
- **References.** One owner's proof also costs about 15 steps per reference that reaches its envelope, or a whole-model scan per pass when that is cheaper. On a model too large for those scans, an owner is refused at about 18,000 such references. When collecting those references shows that a scan is cheaper, the invocation pays for the collection and the owner for the scan.
- **Per-owner passes,** such as the layout reads behind comparison and the recheck of an existing proof, build the same indexes as the preview when the model is large. That build is charged to the read and to no owner, so the owner limit covers only the relation's own records, as it does in the preview.
- **Renewing proofs in an edit.** An edit that changes a symbol's name, kind or size spends one invocation on renewing proofs. It computes every relation's digest over one shared index, computes the digests that differ again with the old names, kinds and sizes restored, and proves those relations again on the image. The cost of the digests does not grow with the number of symbols the edit changes. Other edits skip this. So does an edit that changes only sizes when no relation refers to those symbols, which takes one pass over the references to find out.
- **When renewing runs out of budget,** the edit is refused and nothing changes. The message says whether the budget ran out while computing the digests or while proving the owners again, and does not call a digest stale. An edit that changes fewer symbols may affect fewer owners.

## Reviewed function-owned comparison storage v1

This contract proves a function's original physical storage for comparison only. It does not prove runtime guard or index domains, callback targets, callee effects, reachability or execution safety. Because comparison storage changes no export, the owner can be a static function, unlike a switch storage proof.

- **Record.** Kind `function-owned-comparison-storage-v1`, entity equal to the owner function ID, and an existing numeric Source record. One relation per function across both storage families.
- **Adoption** needs the verified image. The read-only preview accepts this JSON:

```json
{"contract":"function-owned-comparison-storage-v1","version":1,"image_sha256":"<original SHA-256>",
 "owner_rva":"0x1000","owner_size":"14","executable_size":"14","storage_end":"0x1018",
 "code":[{"rva":"0x1000","size":"14"}],
 "tables":[{"symbol":"<table ID>","rva":"0x1010","size":"8","dispatches":["<operand ID>"],"selectors":[]}],
 "aliases":[],"uncertainties":{"index_domains":"unproved","indirect_calls":["0x1000"]},"dependency_digest":""}
```

### Detail

| Field | Value |
|---|---|
| `contract` | The evidence kind string. |
| `version` | Integer `1`. |
| Coordinates | Original RVA strings. |
| Tables, selectors, aliases, `dependency_digest` | The [v2 shapes](#v2-detail). |
| `owner_size` | Equals the recorded native function size and the sum of the `code` bytes. Table and padding bytes do not add to it. |
| `uncertainties.index_domains` | The literal `unproved`. No dispatch or selector guard or index domain is certified. |
| `uncertainties.indirect_calls` | Every ordinary indirect `CALL r/m32` head decoded in the code spans, as unique RVA strings, at most 256. Empty only when there are none. Missing, duplicate, foreign and made-up sites refuse. The record must also fit the 4,096-byte row limit. A relation with more than 64 sites adds `comparison_storage_calls_version = 1` to `project.toml`, which older builds refuse. |

The root has these keys and no others.

- **Indirect calls.** The list states targets that are not resolved. It is not a finite set of targets or a promise that the calls return normally. An absolute indirect CALL's storage address needs its own real accepted DIR32 field with original arithmetic; that storage identity does not prove the runtime callee.

### Checks

- **Same as v2:** read-only original `.text` backing, allocation exclusivity, neighbour and fold overlap checks, complete physical slots, closure over incoming and source references in every state, and canonical target and addend arithmetic.
- **Slots.** Every physical slot must be an accepted owner DIR32 targeting a decoded code head. Every listed operand must be a real original instruction field.
- **Dispatches.** All indirect jumps of the owner must be declared indexed DWORD dispatches. Direct branches and fallthrough cannot enter tables, padding, unknown gaps or instruction interiors.
- **Coverage.** Code, selectors, tables and padding cover the envelope without overlaps. The COFF comparison auxiliary can cover the complete storage envelope.
- **Dispatch base.** A dispatch's literal base can precede the physical table, point inside it or be one past it. It is still the original canonical target plus addend, must lie in the owner envelope between the first slot minus four and one past the end, and must differ from the first slot by a multiple of four. No native anchor is moved or made up, and no reachable index domain is inferred. A preserved owner or another proved internal table can supply that anchor.
- **Not table storage:** arbitrary indirect jumps, standalone data arrays and shared writable callback storage.
- **More padding.** Besides `90` and `8B FF`, comparison storage accepts `8B C0` and `2E 8B C0` (MOV EAX,EAX), and the zero-displacement LEAs `8D 49 00`, `8D 64 24 00`, `8D 9B 00 00 00 00` and `8D A4 24 00 00 00 00`, only in limited padding gaps with no field, symbol, direct target, slot destination or unknown incoming entry. This does not extend the strict v1 or v2 padding grammar.
- **Refused:** candidate fields that only look like ASCII, unknown consumers, missing real fields, and stale or conflicting facts.

### Digest and replay

- **Domain** `diffzilla/function-owned-comparison-storage/dependencies/v1`. The digest length-frames the uncertainties and the same native identity, reference, geometry and supporting-source closure as v2. Calls are ordered by RVA. Ownership proofs are left out of their own frame, but historical rejected and unresolved references are recorded and checked, not filtered.
- **Replay.** Adoption, image-backed check and export, and the export verifier replay the selected byte basis: the original image, or with post-link patches the compiler bytes. Compiler mode checks original observations against the raw bytes.
- **Limits.** All v2 limits apply jointly to v2 and comparison owners; no proof, staging or metadata budget is raised. Retained call-site lists and repeated export annotation strings are charged.
- **Export.** Writer 6 is needed for the separate [comparison annotations](export-package-features.md#physical-comparison-ownership).

## Reviewed reference source classification v1

This contract classifies how the original bytes at one historical rejected DIR32 hint are used: as NUL-terminated ASCII text read one byte at a time. It does not remove or accept the reference.

- **Record.** Kind `reference-source-classification-v1`, entity equal to the reference ID, and an existing Source record. Adoption needs the verified image.
- **One per reference,** separately from function storage ownership.

### Detail

The closed JSON detail has exactly `contract,version,classification,image_sha256,reference,source,view,consumer,dependency_digest`.

| Field | Value |
|---|---|
| `contract` | The evidence kind. |
| `version` | Integer `1`. |
| `classification` | `nul-terminated-ascii-row-byte-span`. |
| Coordinates and quantities | Unsigned decimal or hex strings in original RVA space. The saved addend is still signed. |

| Object | Fields |
|---|---|
| `reference` | `id,contribution,source,kind,target,addend,observed_target,state,provenance` |
| `source` | `rva,candidate_size,bytes,semantic_element_size` |
| `view` | `symbol,rva,row_count,row_stride,view_sha256,row_index,row_rva,row_sha256,token,offset,extent_claim` |
| `consumer` | `base_reference,base_field,callsite,call_target,caller_window,reader_window,byte_comparator_window,scalar_converter_window` |
| Each consumer window | `rva,size,sha256` |

Unknown, duplicate or missing keys refuse.

### Checks

- **Reference.** Every saved reference cell must agree with the native record, including the rejected state, target and addend, observed target and provenance. The verified original four bytes must have the same DIR32 numeric observation.
- **Sizes.** `candidate_size` is `4` and `semantic_element_size` is `1`: the classification explains byte use, not a change in historical arithmetic. The candidate must lie wholly within the declared token and its NUL.
- **View.** Starts at an allocated data symbol in original non-executable, file-backed ordinary data. It contains 1 to 127 rows of 1 to 64 bytes each, each with printable ASCII followed by NUL and zero padding. `extent_claim` must be `accessed-view-only-not-native-object-capacity-or-backing`. The view geometry comes from authenticated caller operands; it does not prove the native symbol's capacity or runtime limits.
- **Consumers.** Four x86 windows in the selected byte basis that do not overlap must match the supported complete register, stack and opcode grammar: caller 22 bytes, reader 71, byte comparator 140 and scalar converter 252 (485 in total). Every address or control operand needs one real accepted native field with matching byte-basis intent, raw observations and a code allocation.
- **What the consumers do.** The comparator reads row characters as BYTE. The converter receives scalars, not row pointers, and can return an unchanged scalar, a masked byte or a zero-extended WORD; it is not always a BYTE converter. No claim follows about runtime lifetime, mutability, writes, index domains, general callee effects or execution safety.
- **Also checked:** canonical references in every state, crossing source fields, competing consumers, overlapping native symbols or allocations, folds and IAT ranges. A limited scan of the whole physical byte view refuses any other VA or RVA into the accessed view. Names, IDs, fixed original addresses, ASCII appearance and uploaded use lists do not waive these checks. Unsupported consumer grammars refuse.

### Digest, patches and limits

- **Domain** `diffzilla/reference-source-classification/dependencies/v1`. It frames the closed descriptor, the image identity, the relevant reference, symbol, contribution, module and section facts, and the supporting evidence and aliases with their Sources, including provenance Sources.
- **Replay.** Freshness is not a semantic proof: adoption, image-backed check and export, and the export verifier authenticate the original consumers again. Relevant edits need a new preview and replace the dependency and proof atomically; stale digests refuse. The rejected reference and the original bytes do not change.
- **Post-link patches.** Consumer, view and candidate hashes and the whole-file scan use the compiler bytes. Historical rejected target, addend, observation and state cells are still raw-image facts. Accepted consumer fields check raw observations and compiler intent separately. The original PE backing and IAT geometry still decide; the compiler bytes do not replace them. Unknown bytes cannot prove absence, including in headers and overlays. Compiler dependency seals frame the declaration-family digest in their own domain; framing without the feature does not change. File scans use limited chunks with three bytes of lookahead, including across patch boundaries.

| Limit | Value |
|---|---|
| Escaped CSV row, JSON depth, proof limits | As for v2: 4,096 bytes, depth 8, the charged proof limits |
| Subjects | 64 |
| Consumer windows | Four, at most 256 bytes each |
| Consumer total | 512 bytes |
| View | 8,192 bytes |
| Original image scan | 64 MiB |
| Static address hits | 4,096 |

No retained proposal, mutation endpoint, ownership registry or runtime certificate is created. Writer 6 writes the separate [source classification annotation](export-package-features.md#reference-source-classification), not a relocation for the rejected hint.

## Storage-proof compiler dependency fact

With post-link patches enabled ([post-link patch records](mapping-records.md#post-link-patch-mapping-records)), the strict-v2 and comparison-v1 native checks and the export verifier replay the compiler bytes, without changing the original field observations or executable geometry.

- **Framing.** In their length-framed dependency stream, compiler mode inserts `function-storage-compiler-byte-basis-v1` and the declaration-family hash after the image ID and SHA-256 and before base and size. Each declaration contributes `6;`, then the six raw UTF-8 cells (ID, kind, entity, source, record, detail), each framed as decimal byte length, a colon and the bytes, ordered by declaration ID.
- **Blocks.** Preimage block contents must match their declared hashes when the source is read.
- **Without the feature,** dependency framing does not change. Even equal preimages need a fresh seal.
- **Unchanged:** descriptor versions, index and control-flow rules, and padding recognition. Native previews and existing-proof refresh report the byte basis in use. Saved observations still check raw bytes.
- **Other records.** Compiler-byte checks still apply to weak, replicated and unsupported storage records.

## Fixed code operands in storage proofs

Strict-v2 and comparison-v1 storage can contain an accepted DIR32 instruction operand that targets an external data symbol with `absolute_value` and no RVA, contribution or extent ([absolute references](mapping-records.md#absolute-reference-feature)).

- **Field.** The four-byte field must match a decoded displacement or non-relative immediate, and must not overlap any other native reference.
- **Arithmetic.** Value plus signed 32-bit addend is checked as a fixed value. An absolute observation is a raw encoded word, never an image RVA. Compiler mode checks it against the original word and checks the current intent against the preimage.
- **No image identity.** A fixed number equal to an RVA does not prove an image identity. Encoded VA aliases into the owned function's interior still refuse.
- **Unchanged:** table and selector fields still need their native image-backed identities. This adds no storage to absolute symbols, and does not widen the instruction, limits or padding grammar.
- **Indirect calls.** Absolute indirect CALL addresses are supported only by comparison-v1's unproved-call contract. Strict-v2 still rejects indirect calls.

[Mapping records reference](mapping-records.md) · [Project format reference](project-format.md) · [Documentation index](../index.md)
