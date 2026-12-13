# MCP review tools reference

This page lists the MCP tools that discover functions and preview reviewed proofs, with their arguments, replies, adoption rules and limits; the service, values and the tool catalog are in the [MCP reference](mcp.md), jobs are in the [MCP jobs reference](mcp-jobs.md), and the steps are in the [MCP guide](../manual/script-mcp.md).

## Reviewed function discovery

Discovery proposes a function's extent from an entry address on the verified original image. Promotion then adds the reviewed function to a draft. Discovery returns evidence that is not saved: it never changes a draft, history, decode seeds or saved metadata. This flow uses native discovery, with its limits, and `promote_function_proposal`, not the linear sweep; `listing.sweep` does not change.

| Native method | MCP tool | Purpose |
|---|---|---|
| `function.discover` | `diffzilla_function_discover` | Read a saved view or a draft generation and retain a proposal |
| `function.list` | `diffzilla_function_list` | Page the proposals of a project coordinator, also to recover after a lost discovery reply |
| `function.results` | `diffzilla_function_results` | Read evidence pages, which can be read again and do not change |
| `function.close` | `diffzilla_function_close` | Release the proposal |
| `draft.promote_function` | `diffzilla_draft_promote_function` | Apply a reviewed proposal as one guarded draft group |

### Discovery results

`function.discover` accepts the usual `ctx`, an entry `address`, an optional `address_space` and optional lower `limits`. Its compact result includes:

- **Identity:** `proposal`, the source kind, handle and generation, and the project and image identity.
- **Digests:** the saved `base_digest` and the effective `input_digest`. The effective digest of an edited draft is not its saved-base digest.
- **Extent:** `entry_rva`, and `primary` with an exclusive `end_rva`.
- **Analysis:** the limits used, the native completeness, layout, ambiguity and limit flags, counters and evidence counts. `complete` does not mean that function membership is certain or that ownership is safe.

`function.results` takes `proposal`, `collection` and an optional `page`. The collections are `executable`, `alignment`, `tables`, `table_destinations`, `edges`, `exits`, `detached`, `reused`, `frontier` and `diagnostics`.

- **Tables.** A table header gives a destination count. Destination rows are separate and have `table_index`, `destination_index` and `target_rva`.
- **Pages** use the usual `total`, `offset`, `entries`, `next_offset` envelope, 128 rows by default and 256 at most. Pages can be read again; they are not consumed. An offset equal to the total returns an empty last page; an offset beyond the total is refused. Native facts are never cut short to fit a response.

### Promotion request

`draft.promote_function` takes the current draft and generation, the proposal, a description that is not empty, and `review`:

| `review` field | Meaning |
|---|---|
| `name`, `module`, `section` | Required. The new Function symbol's name, module and logical section. |
| `binding` | Required. `local` or `external`. |
| `end` | Optional. The primary exclusive end; defaults to the discovered end. It can extend the discovered interval but not shrink it. |
| `size` | Optional or `null`. A symbol size separate from the storage; `null` or omitted leaves it unset. |
| `review_uncertainty` | Default `false`. Set it only after you review incomplete, unsafe or ambiguous membership, or a primary end you extended. It does not excuse structural or layout hazards. |
| `detached_roots` | Default empty. Detached roots that you select; they are never selected automatically. |
| `address_space` | `end` and detached roots are VAs by default; set `rva` for RVA values. |

Discovery parameters with a VA, and a promotion request (the addresses and handles are examples):

```json
{"ctx":{"draft":"<draft>","generation":"0x1"},"address":"0x401000"}
```

```json
{"draft":"<draft>","generation":"0x1","proposal":"<proposal>","description":"Define reviewed switch function","review":{"name":"_switch","module":"<module-id>","section":"<section-id>","binding":"external","review_uncertainty":true,"detached_roots":[]}}
```

### Promotion rules

- **What the service derives.** The service derives the entry and start, the Function kind, Code storage, limits and native facts itself. Uploaded proposals, control-flow graphs, evidence, other starts and deliberate conflict bypasses are rejected.
- **Existing owners** are never resized or duplicated by promotion.
- **What promotion does.** It runs the native analysis again and compares the facts, creates the primary inline code and table allocation and the Function symbol, creates only the safe detached allocations that you selected, and scans the new allocations, all in one atomic history group.
- **Reply.** The reply includes the updated draft info, the primary definition IDs and every created effect.
- **After promotion.** New relocations can lack a target. Review them, then check and preview. Commit separately with the usual operation ID, and export only the saved snapshot that results.
- **Unsupported analysis.** Unsupported or limited analysis is always reported. A recognizable switch pattern does not supply missing reviewed prerequisites.
- **Closing.** Close proposals you no longer need. `function.list` takes a live project alias and an optional page, and can recover a handle after a lost discovery reply. Closing a proposal never deletes saved artifacts or an installed promotion history group.

### Identity, replay and lifetime

- **Saved-view proposals** own their saved input, image and coordinator, separately from public view, snapshot and project-alias closure. They promote only into a clean draft that matches that saved state and image.
- **Draft proposals** need the original live draft, its generation, its saved base and its effective input digest. An edit, undo or redo, rebase, consumed commit or discard prevents a stale promotion, even if the bytes later look the same.
- **Evidence** can be read until you close the proposal.
- **Wrong coordinators or drafts** are refused. No facts move only because addresses or native analysis happen to match.
- **Sealed result.** Promotion stores a sealed complete result with separate guards for the saved base and for the effective state before it. Private work and caller observers run outside the draft lock; the final adoption checks the live draft, generation and input again. Preview and commit replay need that input, including earlier draft edits.
- **Changed base.** A commit on a changed base, or a rebase, refuses and needs a new discovery and review. Reviewed ownership is never reinterpreted without notice. Later edits, undo and redo, and closing the proposal are all still valid.
- **Failure.** Failure or cooperative cancellation before adoption leaves the live draft, history, redo, generation and preparation unchanged.
- **Concurrent close.** Closing a handle while an accepted operation runs can let that operation finish. Draft-generation checks still serialize competing promotions.
- **Lifetime.** Proposals have no time limit and are never evicted without notice. They end when you close them or when the native host restarts, not when an MCP client disconnects.
- **Lost replies.** The adapter classes discovery, close and promotion as stateful for lost-response handling, although discovery edits no metadata. They do not get commit operation-ID retry behaviour. After a lost promotion reply, read `draft.info` and history. Never repeat the promotion automatically or claim that a transport cancellation rolled it back.

### Function resource limits

| Native analysis limit | Default |
|---|---|
| Analyzed bytes | 64 KiB |
| Instructions / blocks | 16,384 |
| Edges | 32,768 |
| Queue | 8,192 |
| Table entries | 4,096 |
| Tables | 64 |
| Result records | 65,536 |
| Proof steps | 262,144 |

These native defaults are the service's discovery limits. A request can lower a positive limit, but cannot raise or clear it. Limited analysis reports its native warning flags. Record counts alone do not limit serialized bytes.

| Service limit | Default |
|---|---|
| Retained proposals | 32 in total, 8 per coordinator |
| Evidence | 4 MiB per proposal, 32 MiB in total |
| Charged retained inputs and sealed models | 128 MiB |
| Private staging | 128 MiB |
| Concurrent function operations | 4 |
| Evidence rows / pages | 4 KiB / 1 MiB |
| Each reviewed allocation | 1 MiB |
| Selected detached roots | 8 |
| Newly claimed storage, including a primary-end extension | 4 MiB in total |
| Discovery and promotion deadline | 30 seconds, cooperative |

- **Exhaustion** refuses; reviewed facts are never dropped without notice. Use smaller pages if a byte limit refuses a page.
- **Reported values.** `service.capabilities.functions` reports the configured service values. Native `ServiceLimits` can lower the budgets for embedded hosts and tests. These are accounting and admission limits, not a ceiling on process memory.
- **Deadline.** The deadline is owned by the service and checked at the native task checkpoints, including promotion's reference scan and layout checks. Hashing, copying or validation work can finish before the next checkpoint. It does not kill work at a fixed time and does not cancel the transport request.
- **Response size.** A response-budget refusal is checked before a live promotion is adopted. A discovery reply that is too large releases its new handle.
- **Publication** to files is separate and follows the commit and outcome rules.

## Reviewed switch storage

A storage preview checks, against the verified image, a proof that you want to record, and changes nothing. It covers three kinds of proof: a function's ownership of its switch tables (strict v2), physical storage for comparison (comparison storage v1), and the byte role of a rejected reference (reference source classification v1). When the preview is ready, you adopt the returned proof with ordinary Source and Evidence metadata operations in a draft. The [storage proofs reference](storage-proofs.md#reviewed-function-owned-switch-storage) defines the proofs.

`inspect.switch_storage_preview` (`diffzilla_inspect_switch_storage_preview`) reads an immutable view, or a draft at its current generation, and its verified image. It is read-only: it creates no retained handle, accepts no references, changes no native metadata or history, and does not advance the draft generation.

### Preview arguments

| Argument | Meaning |
|---|---|
| `ctx` | Required. A view, or a draft and its current generation. |
| `owner_id` | Required. The Function ID. For a source classification, the Reference ID. |
| `detail` | Required. A string that contains the closed [v2 JSON relation](storage-proofs.md#v2-detail), the [comparison-storage-v1 contract](storage-proofs.md#reviewed-function-owned-comparison-storage-v1) or the [reference-source-classification-v1 contract](storage-proofs.md#reviewed-reference-source-classification-v1), with an empty `dependency_digest`. It uses native RVA and size strings, although other service addresses default to VA. |
| `prerequisite_operations` | Optional. At most 1,023 ordinary typed operations, one fewer than a draft group. They change only a private copy used for this preview, and cannot install, edit or remove reserved storage or classification proof rows. |

When you prepare a refresh for an existing subject, the preview can replace that subject's relation in its private candidate. The live proof does not change.

### Preview reply

| Field | Meaning |
|---|---|
| `project_id`, `owner_id`, `source_handle` | What was previewed |
| `base_digest` | The saved base |
| `input_digest` | The input **before** the optional prerequisites |
| `image_sha256` | The raw original image, also when compiler bytes were used |
| `generation` | Hexadecimal draft generation |
| `ready` | `false` for a semantic refusal |
| `detail`, `dependency_digest` | The canonical detail and digest to adopt. They describe the private final candidate, after the prerequisites. |
| `refusals` | Reasons, up to a limit |
| `byte_basis` | `raw-image` or `compiler-preimage-v1` |
| `post_link_patch_set_sha256` | Nullable hash of the post-link patch set |

- **Refusals.** A semantic refusal has `ready:false`. A missing image, stale generation, admission failure, cancellation or exhausted proof limit is an error, never a partial ready result.
- **Canonical form.** For the proposed owner, the native preview reuses the byte proof tied to its inputs and checks that canonical JSON serialization leaves the descriptor unchanged. That check does not run a second whole-project byte replay and does not raise any proof limit. Adoption, image-backed check and export still replay the relation on their own.
- **Byte basis.** A source classification uses the compiler bytes rebuilt from post-link patch records when the project requires post-link-patches; saved observations and `image_sha256` still identify the raw original image. A refusal reports the patch-set hash when the compiler bytes could be read. A prerequisite refusal reports the input byte basis with a null hash. Strict switch and comparison previews report their raw-image basis. These annotations do not change the stored descriptor or excuse proof checks.
- **Check and export** replay source classifications against the compiler bytes. Unknown bytes, stale dependencies and an invalid consumer grammar still refuse. The compiler-proof restrictions of switch and comparison storage, weak records and replica records are separate.
- **Not export verification.** A preview does not replace the separate export verification.

### Adoption rules

- **Inspect first.** Before a preview, inspect the owner's bounds, Code allocation, local table and selector identities, and reference decisions. A recognizable switch pattern does not supply missing reviewed prerequisites.
- **Use the returned values.** With `ready:true`, adopt the returned canonical `detail` and `dependency_digest`. Do not make up or refresh a digest yourself.
- **Same prerequisites.** If the preview used prerequisite operations, submit the same operations for adoption, together with the Source and Evidence metadata operations, through `draft.apply` at the draft generation the preview used. A dependency refresh includes the same prerequisites and the returned proof in one `draft.apply` group.
- **What adoption replays.** Each apply checks every relation's digest and replays, with the pinned image, each relation that the group can affect. Commit and rebase check the whole draft against its saved base the same way. See [what adoption replays](storage-proofs.md#what-adoption-replays).
- **No ownership endpoint.** There is no separate ownership mutation endpoint or ownership registry, and no extra tool. New reference decisions need their own review operations.
- **Then check, commit and export.** Inspect, check and preview the draft, commit with a unique `operation_id`, then export the saved snapshot. A whole-project check replays every relation, including the ones adoption did not replay; a module check or export replays that module's relations.
- **New preview needed.** A dependency edit or a stale generation needs a new preview.
- **Comparison storage** uses the same preview method, Source and Evidence operations, generation guards and image-backed adoption. Its required uncertainties cannot be turned into runtime claims by changing descriptive metadata.
- **Source classification** uses the same guarded preview and adoption, but its subject is a rejected Reference ID. It preserves every historical cell of the reference and adds no reference decision. It is not an ASCII heuristic and not a way to hide a reference that nobody reviewed. Native proof replay checks the declared byte basis and the complete set of consumers; publication has a separate capability gate.

### Capabilities and admission

`service.capabilities` reports:

| Capability | Meaning |
|---|---|
| `native_schema_versions` | Native schema versions |
| `supported_required_features` | The latest supported required-feature version of each feature, including `function-owned-comparison-storage = 1`, `comparison-storage-calls = 1` and `reference-source-classification = 1` |
| `switch_storage` | Proof limits |
| `comparison_storage` | Version 1; the service also reports writer 6 |
| `reference_source_classification` | Version 1, with four consumer windows, 512 consumer bytes, 8,192 view bytes and `runtime_claims = unproved` |
| `switch_storage_reproof_version` | 3; see [Existing proof refresh](#existing-proof-refresh) |
| `synchronous` | Admission and deadline settings |
| `package_format`, `package_revision` | The export package format this build writes and reads (revision 2) |
| `weak_externals` | `object_emission` and `live_projection` |

- **Synchronous admission.** Shared synchronous work runs two operations at a time by default. New or existing v2 and comparison work reserves 128 MiB of proof staging, plus the charged model copies, against a 512 MiB synchronous staging budget, and has a 30-second cooperative deadline. Native synchronous callers that supply `NativeTaskControl` also use that deadline when no v2 work is involved.
- **Other operations.** Ordinary and bulk operations without v2 work have their earlier byte and deadline limits. V2 admission does not lower the bulk-import limit.
- **Proof limits.** V2 also has its own proof-memory and all-path analysis limits, listed in the [storage proof bounds](storage-proofs.md#bounds).
- **Weak externals.** Generic metadata edits can upgrade a v1 project atomically to an ordinary decision, with shared Undo and Redo, commit and export.
- **No build authority.** These capabilities give no authority to approve or run builds.

## Existing proof refresh

`inspect.switch_storage_reproof_preview` checks existing proofs again after their inputs changed, and returns updated details to adopt. It accepts existing strict-v2, comparison-v1, ordinary-data-view-v1 and reference-source-classification-v1 Evidence roots. Capability `switch_storage_reproof_version = 3` reports this support.

| Argument | Meaning |
|---|---|
| `ctx` | View, or draft and generation |
| `roots` | Selections, each with exactly `owner_id`, `evidence_id` and `detail`. A classification uses its Reference ID as `owner_id`. Each `detail` must equal the stored descriptor with only `dependency_digest` replaced by an empty string. |
| `prerequisite_operations` | Optional, ordered. They cannot edit or install proof roots or fold proofs. |

At most 64 selections and 1,024 combined operations.

- **Before state.** Every root must already pass image-backed validation before the change.
- **Replay order.** The private candidate replays the selected classification, ordinary-view and switch or comparison predicates, in that order. Every affected root must be selected. The final full validation also refuses backward or cyclic proof dependencies.
- **What does not change.** Descriptor versions, topology and historical source observations. Dependency framing without post-link-patches does not change; compiler-backed roots add the declared byte basis as a dependency fact.
- **Preserved decisions.** The service preserves the references that the completed native predicates read before the change, not a list that the caller supplies. Historical classification tuples and proof-dependency decisions cannot change. Other reference decisions that you reviewed use ordinary typed operations.
- **Reply.** Canonical detail updates for the same Evidence IDs, with the input and final candidate digests. Each update also gives its `byte_basis` and nullable `post_link_patch_set_sha256`. All four root families can use compiler bytes; saved observations and the original image identity are still raw. A mixed response labels each root separately. Byte-basis annotations are response fields, not proof inputs or metadata operations.
- **Adoption.** Adopt the unchanged ordered prerequisites and the returned Evidence detail updates together through a guarded `draft.apply`.
- **Refusal.** A refusal returns no partial seals and no prerequisite effects. The preview itself creates no history or metadata change.

## Reviewed data aliases

`inspect.data_view_preview` (`diffzilla_inspect_data_view_preview`) checks an ordinary data view proof against a snapshot, or a draft at its current generation, and its verified image. It accepts `ctx`, `owner_id` and an ordinary-data-view-v1 `detail` string with an empty `dependency_digest`. It does not edit metadata, history or reference decisions.

- **Reply.** The usual preview guards, the canonical detail, the digest and refusals, plus `byte_basis` (`raw-image` or `compiler-preimage-v1`) and nullable `post_link_patch_set_sha256`.
- **Identities.** `image_sha256` always identifies the original PE. The patch-set hash identifies the patch records read, not a rebuilt historical executable. A compiler-mode refusal reports that hash when the compiler bytes could be read, and null otherwise.
- **Unknown bytes.** Ready geometry does not make unknown payload bytes readable.
- **Adoption.** Adopt the reviewed Source and Evidence operations through `draft.apply` at the originating generation. The stored descriptor and its version do not change.

## Reviewed folded comparisons

- **Catalogs.** `catalog.query` accepts the `fold-group`, `fold-member`, `comparison-unit`, `fold-emission` and `fold-choice` catalogs, with `id`, `group`, `member`, `unit`, `reference`, `text` and `status` filters. Pages have at most 256 rows.
- **`inspect.fold`** returns the typed identity, the physical body and allocation, and the current dependency proof where one applies.
- **`inspect.reference`** includes a page of `contextual_choices`. Further pages use the `fold-choice` catalog with the `reference` filter.
- **`fold.verify_preview`** takes `ctx`, `id` and an optional diagnostic page. It is read-only.
- **Adoption.** Adopt through `draft.apply` with a `fold-verify` operation whose `expected_digest` is the returned `dependency_digest`.
- **History.** Typed record operations share the draft generations, Undo and Redo, preview and commit operation IDs, and outcome recovery.
- **Rebase.** Changes to separate identities can rebase. Overlapping declarations, routing, allocation changes and stale proofs conflict. Do not retry writes after a transport failure.
- **Export.** Export jobs select folded layouts with the [export options](mcp-jobs.md#export-options).

## Symbol lead review

Call `inspect.symbol_leads_preview` with a pinned context and a verified
image attached. Add a `selected` array of reviewed rows to the returned
plan and pass it as `symbol_lead_plan` to `draft.apply` at the reviewed
generation. The apply checks the evidence again. Save the draft through
the usual commit action. Rows follow the rules of [symbol-leads](cli-mapping.md#symbol-leads).

[MCP reference](mcp.md) · [Documentation index](../index.md)
