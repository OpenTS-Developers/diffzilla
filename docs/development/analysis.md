# Listing, discovery and analysis

`Listing` in [`include/diffzilla/listing.hpp`](../../include/diffzilla/listing.hpp) provides owned row DTOs with no Qt dependency. It reads mapping records and the attached image, decodes code on demand, and answers paged queries about references, owners and symbols. Function discovery and reference scanning propose changes, which reach the project only through an editor group.

## Listing lifetime

The listing borrows a structurally valid `Project` and an optional immutable `PeImage`. Both must outlive the listing's operations. Call `reset` after every edit, undo, redo or image replacement. Reset does not read the old borrowed project, and leaves the listing unavailable if rebuilding fails. A matching image digest preserves the decoded bytes; seed checkpoints, navigation, reference indexes and annotations are rebuilt.

## Pages and continuations

The address domain is `[0, SizeOfImage)`. A seek to its exclusive end returns an empty terminal page. A page returns at most 256 rows and feeds at most 64 KiB of input to the decoder. `pending` pages contain no rows: resume their continuation to continue seeking. Normal pages may end before the row limit, and provide a continuation for the following address. A continuation belongs to one listing generation and can be used once. When more than 32 cursors are outstanding, the oldest expire. A UI can seek again by address when a cursor expires.

## Code decoding

Code decoding starts at the one code contribution that contains the address, or at a requested seed. Checkpoints decoded forward set the later starts. A seek to an interior address returns its containing instruction with a note. Navigation to the previous instruction uses cached forward starts or rows already returned. It does not guess a predecessor by decoding backward, and an unknown predecessor returns no address. Invalid encodings advance one byte.

Ordinary decoding stops at contribution boundaries and physical file-backing boundaries, including when another mapped section follows. A probe may read up to 15 physically backed bytes to find a contribution crossing. In that case it emits only raw bytes up to the boundary, with a warning, and no partial instruction. The next contribution uses its own decode seed. A parent contribution split by another ownership boundary is shown as raw bytes when its original seed cannot reach the requested address without crossing that boundary.

## Decode seeds and sweeps

`set_decode_seeds` supplies addresses to decode from although no allocation owns them. A seed is used only while it is file-backed and outside every sized allocation, so an edit that claims it drops it. `decode_seed` reports the seed that covers an address. A seed decodes until the next boundary or the next seed, whichever comes first. Its rows are instructions marked `tentative`, with no owner. An instruction that would run past that limit falls back to raw bytes with the usual crossing note. Seeds are view state: they change no metadata and appear in no saved file, and a caller that rebuilds the listing supplies them again.

`sweep(start, stop_at_transfer)` decodes forward from an address without reading or writing a seed. It returns the extent, the instruction count and why it stopped. When asked, it ends after a return or an unconditional jump. It always ends before padding (`int3`), an invalid encoding, the end of its file backing, the next boundary, a jump table that belongs to a function in a project with a Watcom compiler, or the end of its own decode budget. Its result is a proposal for a definition: nothing in the project changes.

## Raw, BSS and data rows

Overlapping claims produce raw rows. Unassigned spans are still visible. BSS rows describe allocation, and may include up to 16 original file bytes as observations. Virtual zero-fill and unbacked image gaps have no invented byte payload. Without an image, allocations, labels, reference markers and target search still work. Every returned row covers a positive address span.

For initialized data, including read-only data, a saved DIR32 or REL32 source field can form a four-byte row. The field must have one matching data contribution owner, no overlapping relocation field, and complete physical backing inside the contribution and mapping boundaries. The row's `relocation_field` flag is true, and its text is `dd` followed by the original little-endian DWORD. The GUI shows the saved target and addend separately: the current binding does not replace the numeric value. Saved state does not affect this layout, and accepted, unresolved and rejected records are all left in their saved state. The layout creates no references, and infers no pointer, array or structure type.

An interior seek into a field that can form such a row returns the complete field row. Adjacent fields become separate rows. Other initialized spans are raw rows of up to 16 bytes, with boundaries at labels and reference fields. Fields that overlap, have the wrong owner, are unsupported, cross a boundary or are not completely backed are raw rows with a note. Navigation to the previous row can derive a data-field start or a raw-data row from these boundaries before any forward visit, without decoding code backward.

## Offsets, labels and reference fields

`file_offset` is the physical offset of the row's first byte when backing is available. An interior cursor adds its displacement within that row; the VA instead adds the image base to the cursor RVA. No offset is invented for virtual zero-fill, unbacked spans or rows with only metadata. The GUI uses these coordinates for the status of the selected cursor and for contribution offsets. The [editor guide](../manual/map-editor.md#move-through-addresses) describes how they are shown and grouped.

Labels and reference fields are indexed by address. Each row lists up to 16 labels, owners and reference IDs, with total counts and a marker when the list is cut short. Reference fields that overlap a row are included even when they are rejected or have no owner.

`reference(id)` returns the saved state, the observation, the binding, the anchor RVA and the checked intended target. It also reports an unknown source owner, a source field outside its declared owner, and overlapping contribution claims that touch the source field. `references_to` still requires an identical target ID and returns up to 256 entries. Search covers symbol IDs and names and contribution anchors, with ASCII case folding, and leaves UTF-8 text unchanged. Search also returns up to 256 entries.

## Function discovery and mixed Code storage

`discover_function` and `Listing::discover_function` return transient `FunctionProposal` facts. A deterministic worklist explores both arms of a conditional branch, LOOP/JECXZ and internal direct jumps. A return or trap ends only the path it is on. Instruction starts and occupied byte intervals detect loops, reconvergence, interior targets and conflicting streams. Another known Function entry is an exit; aliases at the selected entry are not boundaries. Shared interiors mapped to one owner, and detached targets, are reported without taking their storage. Ordinary calls supply callee evidence and fallthrough. Unknown indirect, far or exceptional transfers are reported as unresolved exits, and no call is guessed to be non-returning. Jumps without a symbol have a membership warning, which covers possible thunks and epilogue or tail transfers.

Three facts are decided separately: whether exploration completed, whether function membership is certain, and whether the allocation layout is safe. The primary interval covers verified reachable code, confirmed inline tables, and safe NOP/INT3 alignment between them. Unknown gaps need a review by someone; an address envelope alone proves nothing. Discovery never resizes an existing allocation, and the symbol size is separate from storage. The compiler's real allocation cannot be guaranteed for an arbitrary image.

The first confirmed table form is `jmp [index*4 + absolute table]`. An edge guarded by an unsigned `cmp` with JA or JBE must dominate the dispatch, with a capped bound and an index value whose full width has not changed. The supported MSVC stack form compares a 32-bit EBP/ESP slot, and on the guarded edge immediately loads that same slot into the dispatch register. Every later write to the index, including partial-register writes and calls, defeats the proof. Every complete DWORD and case instruction must be readable, inside the limited storage and free of conflicts. Missing domination, incomplete entries or excessive bounds leave the table unresolved or provisional. Relative-offset tables, dispatch through a register load, byte-index tables and allocations inferred for external tables are not supported, and no DWORD relocations are invented for them.

Default ceilings per job are 64 KiB of unique analysed bytes, 16,384 instructions or blocks, 32,768 edges, 8,192 queued starts, 4,096 table entries in total, 64 tables, 65,536 result records and 262,144 proof steps. Each can be configured up to a fixed maximum, and none depends on how warm the decode cache is. Jobs check for cancellation and report resource exhaustion. A scanner that reaches a ceiling refuses its incomplete scan before it edits or withdraws candidates.

Classifying the mapped listing uses the same analyser, read-only and on demand, with ceilings of 2,048 instructions or blocks and 8,192 edges or results. It advances in resumable slices and caches up to three contribution classifications. Opening a listing decodes no image bytes. A generation reset or image replacement invalidates the ownership and table interpretation, even when the instruction bytes of an unchanged image are still cached. Only confirmed inline table entries become observed `dd` rows before any scan, saved relocation or label exists. Their `inline_table` flag tells them apart from DIR32 fields in instruction operands, which are still shown as instructions. Cold interior seeks, continuations and backward navigation respect DWORD boundaries, and decoding resumes after tables. Unreached bytes in mixed layouts, and tentative tables, are raw rows. Inline code, tables and alignment belong to their original Code owner.

`promote_function_proposal` checks the current facts again and applies the reviewed primary and detached allocations, a Function symbol and limited reference scans in one `ProjectEditor::apply` group. It never duplicates shared owners and never accepts candidates on its own. Short branches and implicit fallthrough that cross separate contributions are real hazards in the output. A rel32 edge between contributions that the mapping represents needs accepted fields. The same image-based checks run through `check_project` for both export paths and after reload. Ordinary indirect IAT or vtable calls, and uncertain membership on its own, are not export errors. Function proposals are transient: native metadata saves neither a CFG nor chunk ownership.

## Reference discovery

`scan_references` in [`include/diffzilla/scan.hpp`](../../include/diffzilla/scan.hpp) proposes references from decoded operands and stored data words, and writes them into a draft as accepted relocations, with or without a target. It takes one scope: a module, one allocation or an address range. It refuses an executable that does not match the project, an unknown or ambiguous scope, and a scope that owns no allocation. Like `seed_imports`, it is meant for one editor group.

### Code allocations

A code allocation is decoded by following its control flow, not by sweeping it. The allocation's start and the Function symbols inside it are entry points; Data and table labels are not execution seeds. A run ends at a return or unconditional transfer, at padding, at an invalid or truncated encoding, at the allocation's end, or where an earlier run has already been.

- **Branches inside the allocation.** A relative branch whose target lies inside the same allocation adds an entry point. It proposes nothing when the branch and its target are in one mapped function, because a field inside one section needs no relocation.
- **Calls and tail transfers.** A call to the start of a mapped Function symbol in the allocation, or a jump to the start of a mapped function other than the one that contains it (a tail transfer), proposes `rel32` (analyser version 4). A rebuilt function-level object places each function in its own section and relocates that field, so an unrelocated field would compare as an internal branch offset. Destinations that are not the start of a mapped function are internal.
- **Shared code.** Watcom functions share code, so in a project with a Watcom compiler a jump into the middle of another mapped function also proposes `rel32`, to that function with an offset.
- **Branches that leave the allocation.** A branch that leaves through a 32-bit field proposes `rel32`. Through an 8-bit field it is only noted, since no relocation can express it. Coverage follows internal call targets within the same owner, unlike function-ownership discovery.
- **Addresses in operands.** A 32-bit displacement that is an image address proposes `dir32`, whatever registers the operand also uses. A 32-bit immediate does so only when an allocation owns the address it points to, because an integer that happens to fall inside the image is weak evidence.
- **Jump tables.** An indirect jump through a scaled table inside the allocation walks that table. Each aligned entry that points into the allocation is a `dir32` candidate and a new entry point. The walk stops at the first entry that does not, and the table's bytes are never decoded as instructions.

### Data allocations

An initialized data or read-only allocation proposes `dir32` for each file-backed four-byte word, at a multiple of four from its start, whose value binds to something. Uninitialized allocations are not scanned. Values inside the image that no allocation owns are counted and reported instead of proposed.

### Binding, records and repeated scans

`ReferenceBinder` in [`include/diffzilla/reference.hpp`](../../include/diffzilla/reference.hpp) chooses each candidate's anchor, in this order:

1. the nearest preceding symbol inside the narrowest allocation that owns the target,
2. that allocation's anchor when no symbol precedes the target,
3. an unowned symbol at that address,
4. a one-past binding to an allocation that ends there.

A code candidate whose target binds to nothing is stored with no target. It blocks its module's export until the target is defined and the scan is repeated, or until the candidate is rejected.

Candidates include their evidence. One `sources.csv` row per project records the analyser run. One evidence row per candidate lists the operand, the instruction it came from and the observed target, with the analyser version in its text.

A repeated scan matches by source field:

- An unchanged proposal counts as unchanged, whatever its state.
- A relocation that the analyser itself wrote without a target is rebound or re-encoded when its target changed.
- A relocation that Create module wrote without a target gets one, if the analyser proposes the same field, kind and destination.
- A candidate it no longer proposes is withdrawn with its evidence.
- A saved record it disagrees with is reported as differing and never rewritten.
- A saved record it does not propose at all is reported as unproposed.

`decide_references` moves records between `accepted`, `rejected` and `unresolved` by identity or by filter. It refuses to accept a record with no owner or no target.

## Metadata queries

`query_references` prepares a reusable `ListingQueryHandle`. Its selector and the optional saved-state and source-module filters run before the optional caller predicate. The predicate receives a `const ProjectReference&` synchronously during construction, and is not stored. Callers can use their own name, alias or module indexes without a Qt dependency in the listing library. A predicate that throws produces no handle, and earlier handles can still be used. Leave out the state filter to include accepted, unresolved and rejected records.

| `ReferenceQueryMode` | Required selector fields | Match |
|---|---|---|
| `TargetIdentity` | `id` | The saved symbol ID, or `anchor:<contribution ID>` written out |
| `TargetContribution` | `id` | The contribution's anchor, plus every symbol whose declared owner is that contribution |
| `TargetAddress` | `begin` | Checked intended target equals this RVA |
| `TargetRange` | `begin`, `end` | Checked intended target lies in `[begin,end)` |
| `SourceOwner` | `id` | Saved source contribution ID equals this contribution |
| `SourceFieldsTouching` | `begin`, `end` | Saved four-byte source span intersects `[begin,end)` |

Contribution selectors take the stored contribution ID. An identity selector does not silently turn that ID into an anchor. Unknown identities, unknown contributions and unknown nonempty source-module IDs are rejected. The selected mode ignores the other selector fields. The source-module filter follows the declared source owner; it does not assign an unowned source to a contribution that contains it geometrically.

Binding identity and resolved address are separate. `array + 0x40`, a different symbol at the same address, and `anchor:array + 0x40` can all match one address query, and still have three target identities. `TargetContribution` includes bindings whose signed addends point outside that contribution. Owned one-past symbols are still owned symbols, and half-open address ranges exclude their end address. Different IDs are never merged because their names or RVAs are the same.

Resolution uses the saved anchor RVA and the signed addend. An unknown external RVA is still unknown even when an observed target exists. Sums that are negative or above 32 bits report overflow, and have no resolved address. A representable target outside `SizeOfImage` reports its RVA with `target_outside_image=true`. Address queries can inspect it, but a listing seek still requires an address inside the image. Saved state does not change resolution. Original observations and decoded operands never replace unknown saved intent.

Range ends are 64-bit exclusive bounds, and may equal `2^32`. Empty ranges match nothing. Reversed ranges and ends above `2^32` are rejected. Source-field spans use checked-width arithmetic, so a malformed field near the top of the RVA domain cannot wrap to zero. Source-owner queries include misplaced fields and BSS fields, and touching queries include unowned fields. Queries do not promote these records to accepted relocations.

Reference matches are prepared once, ordered by source RVA and then by stable reference ID. `handle.total()` is the count after all filters. `reference_page(handle, offset, limit)` returns owned records and `next_offset`. Pages can be requested again, and return up to 256 entries. Zero limits and offsets beyond the total are rejected; an offset equal to the total returns an empty terminal page. `reference_position(handle,id)` finds the filtered rank of a selected record without fetching the pages before it.

Handles are not decoding continuations. They are not used up, copies share the prepared index vector, and they do not expire after 32 requests. Paging checks the handle's record kind and its listing generation, which is unique across all listings. Reset, a failed reset, or use with another listing invalidates the handle. Pages already returned own their data, and survive a reset or the destruction of the previous project. Callers release handles when their queries are no longer needed. The index vectors that handles retain are outside the decoder cache budget.

## Contribution inspection

`contribution(id)` returns the contribution, its module, its logical section, its exclusive end, the number of symbols it owns and the number of contributions that overlap it. It also returns counts by saved state for three groups: incoming bindings, outgoing fields it owns by declaration, and source spans that touch it physically. The incoming count uses the `TargetContribution` rules. These counts include unresolved and rejected records, and need no full export validation.

With an attached image, source coverage is split into file-backed, virtual zero-fill, unbacked in-image and outside-image bytes. The four categories add up to the contribution size. `file_offset` gives the contribution's first byte only when it is physically backed. BSS is still an allocation kind even if the original executable has file bytes at that RVA. Without an image, `image_attached=false`, physical coverage is unknown and the first three totals are zero; the outside-image total still follows the saved image extent. Inspection does not read, invent or classify payload bytes.

`query_owned_symbols(contribution_id,predicate)` and `symbol_page` return the real symbol records, ordered by known RVA and then by stable ID, with unknown RVAs last. They follow declared ownership, including one-past and unresolved symbol locations, and do not insert a synthetic anchor as a saved symbol. `query_owners(address)` and `contribution_page` return every nonempty contribution that contains that RVA, ordered by start RVA and then by stable ID. They use the same totals, reusable paging and generation checks as reference queries, without the limit of 16 per row. A zero-sized contribution owns no bytes, and a contribution that ends at the requested address is left out.

## Decoder observations and cache

Instruction operand targets are observations from the original bytes. Relative immediates and absolute flat memory addresses can include a VA, an in-image RVA, and the offset and size of their encoded field. FS/GS memory addresses and operands that depend on registers at run time are not resolved. A memory address gives an operand location, including the pointer slot of an indirect call; it does not resolve where the indirect branch goes. Decoding does not create or accept project references.

Decoded records use an LRU cache that counts retained storage conservatively and is limited to less than 32 MiB, including the navigation and continuation bookkeeping. Project indexes and returned DTOs are separate from this cache. `stats()` reports decoder work and the cache accounting, for tests and benchmarks. Formatted rows are created on demand; opening the listing performs no decoding.

Zydis 4.1.1 is pinned to `a2278f1d254e492f6a6b39f6cb5d1f5d515659dc`, with Zycore `0b2432ced0884fd152b471d97ecf0258ff4d859f`. Their source notices and provenance are under `third_party/zydis` and `third_party/zycore`. This listing uses legacy 32-bit mode, 32-bit stack width, full operand decoding and Intel formatting. Encoding is disabled.

## Presentation and native facts

The [editor](../manual/map-editor.md) labels unowned seed rows that decoded successfully **Code preview (unassigned)**. **Code (unverified)** is for tentative instructions inside an existing Code allocation but outside verified executable spans; those rows still list their owner. Neither label sets function boundaries. A fallback to invalid or raw bytes is data, not a claim that instructions were decoded.

Listing observations, saved bindings and contribution ownership are separate native facts. GUI demangling, colours, grouped headings, the choice of row window and remembered paths do not change them. See [supported formats](../reference/supported-formats.md) for the decoder and writer limits, and [testing](testing.md) for verification on source-generated inputs.

[Documentation index](../index.md) · [README](../../README.md)
