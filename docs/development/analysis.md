# Listing, discovery and analysis

`Listing` in [`include/diffzilla/listing.hpp`](../../include/diffzilla/listing.hpp) provides Qt-independent, owned row DTOs. It borrows a structurally valid `Project` and an optional immutable `PeImage`; both must outlive operations. Call `reset` after every edit, undo, redo, or image replacement. Reset does not read the old borrowed project and leaves the listing unavailable if rebuilding fails. A matching image digest preserves decoded bytes, while seed checkpoints, navigation, reference indexes, and annotations are rebuilt.

The address domain is `[0, SizeOfImage)`. Seeking exactly to its exclusive end returns an empty terminal page. A page returns at most 256 rows and feeds at most 64 KiB of input to the decoder. `pending` pages contain no rows: resume their continuation to continue seeking. Normal pages may end before the row limit and provide a continuation for the following address. Continuations belong to one listing generation, are consumed once, and the oldest expire after 32 outstanding cursors. A UI can seek again by address when a cursor expires.

Code decoding starts at the unique containing code contribution, or at a requested seed. Forward-decoded checkpoints establish subsequent starts. An interior-address seek returns its containing instruction with a note. Previous code navigation uses cached forward starts or previously returned rows; it does not guess a predecessor by decoding backward. Unknown code predecessors return no address. Invalid encodings advance one byte. Ordinary decoding stops at contribution and physical file-backing boundaries, including when another mapped section follows. A probe may read up to 15 physically backed bytes to identify a contribution crossing; that case emits only raw bytes up to the boundary with a warning, not a partial instruction. The next contribution uses its own decode seed. A parent contribution separated by another ownership boundary is shown as raw bytes when its original seed cannot reach the requested address without crossing that boundary.

`set_decode_seeds` supplies addresses to decode from although no allocation owns them. A seed is kept only while it is file-backed and outside every sized allocation, so an edit that claims one drops it; `decode_seed` reports the seed covering an address. A seed decodes until the next boundary or the next seed, whichever comes first, and its rows are instructions marked `tentative` with no owner. An instruction that would run past that limit falls back to raw bytes with the usual crossing note. Seeds are view state: they change no metadata, appear in no saved file, and a caller that rebuilds the listing re-supplies them.

`sweep(start, stop_at_transfer)` decodes forward from an address without reading or writing a seed and returns the extent, the instruction count and why it stopped. It ends after a return or unconditional jump when asked, and always before padding (`int3`), an invalid encoding, the end of its file backing, the next boundary, or its own decode budget. It is a proposal for a definition, not a decision: nothing in the project changes.

Overlapping claims produce raw rows. Unassigned spans remain visible. BSS rows describe allocation and may include up to 16 original file bytes as observations. Virtual zero-fill and unbacked image gaps have no fabricated byte payload. Without an image, allocations, labels, reference markers, and target search remain available. Every returned row covers a positive address span.

For initialized data, including read-only data, a saved DIR32 or REL32 source field can form a four-byte row. It must have one matching data contribution owner, no overlapping relocation field, and complete physical backing inside the contribution and mapping boundaries. The row's `relocation_field` flag is true and its text is `dd` followed by the original little-endian DWORD. The GUI presents the saved target and addend separately; the numeric value is not replaced with the current binding. State does not affect this layout: accepted, unresolved, and rejected records stay in their saved state. The layout creates no references and infers no pointer, array, or structure type.

An interior seek into an eligible field returns the complete field row. Adjacent fields become separate rows. Other initialized spans remain raw, with up to 16 bytes per row and boundaries at labels and reference fields. Overlapping, misowned, unsupported, boundary-crossing, or incompletely backed fields remain raw with a note. Previous navigation can derive a data-field start or raw-data row from these boundaries before any forward visit, without decoding code backward.

`file_offset` is the physical offset of the row's first byte when backing is available. An interior cursor adds its displacement within that row; VA instead adds the image base to the cursor RVA. No offset is fabricated for virtual zero-fill, unbacked spans, or metadata-only rows. The GUI uses these coordinates for its selected-cursor status and contribution offsets; [GUI](../manual/editor.md#browse-addresses-and-ownership) owns the display and grouping behavior.

Labels and reference fields are indexed by address. Each row exposes up to 16 labels, owners, and reference IDs, with total counts and an explicit truncation marker. Reference fields that overlap a row are included even when rejected or unowned. `reference(id)` returns the saved state, observation, binding, anchor RVA, and checked intended target. It also reports an unknown source owner, a source field outside its declared owner, and overlapping contribution claims touching the source field. `references_to` uses its original exact-target-ID behavior and 256-entry cap. Search includes symbol IDs/names and contribution anchors, with ASCII case folding and exact UTF-8 preservation; this search API is also capped at 256 entries.

## Function discovery and mixed Code storage

`discover_function` and `Listing::discover_function` return transient `FunctionProposal` facts. A deterministic worklist explores both conditional arms, LOOP/JECXZ, and internal direct jumps, ending only the relevant path on a return or trap. Instruction starts and occupied byte intervals detect loops, reconvergence, interior targets and conflicting streams. Another known Function entry is an exit; aliases at the selected entry are not boundaries. Uniquely mapped shared interiors and detached targets are reported without acquiring their storage. Ordinary calls supply callee evidence and fallthrough. Unknown indirect/far/exceptional transfers remain explicit unresolved exits; no non-returning call is guessed. Unsymbolized jumps carry a membership warning, including possible thunks and epilogue/tail transfers.

Exploration completion, function-membership certainty and safe allocation layout are independent facts. The primary interval covers verified reachable code, confirmed inline tables and safe intervening NOP/INT3 alignment. Unknown gaps require explicit review; an address envelope alone proves nothing. Existing allocations are never resized by discovery, and symbol size remains independent of storage. The exact compiler allocation cannot be guaranteed for an arbitrary image.

Initially confirmed tables use `jmp [index*4 + absolute table]`. An unsigned `cmp`/JA or JBE guarded edge must dominate dispatch, with a capped bound and an unchanged full-width index value. The supported MSVC stack form compares a 32-bit EBP/ESP slot and immediately loads that exact slot into the dispatch register on the guarded edge. Every later index write, including partial-register writes and calls, defeats the proof. Every complete DWORD and case instruction must be readable, inside the bounded storage and conflict-free. Missing domination, incomplete entries or excessive bounds remain unresolved/provisional. Relative-offset tables, register-load dispatches, byte-index tables and external-table allocation inference are unsupported; no DWORD relocations are invented for them.

Default per-job ceilings are 64 KiB unique analyzed bytes, 16,384 instructions/blocks, 32,768 edges, 8,192 queued starts, 4,096 total table entries, 64 tables, 65,536 result records and 262,144 proof steps. All are configurable within explicit maximum ceilings, independent of decode-cache warmth. Jobs check cancellation and report resource exhaustion. A scanner that hits a ceiling refuses its incomplete scan before editing or withdrawing candidates.

Mapped listing classification uses the same analyzer read-only, on demand, with 2,048 instruction/block and 8,192 edge/result ceilings. It advances in resumable slices and caches at most three contribution classifications; opening a listing decodes no image bytes. Generation reset/image replacement invalidates ownership/table interpretation even when unchanged-image instruction bytes remain cached. Only confirmed inline table entries become observed `dd` rows before any scan, saved relocation or label exists. Their `inline_table` flag distinguishes them from instruction operand DIR32 fields, which remain instructions. Cold interior seeks, continuation and backward navigation respect DWORD boundaries; decoding resumes after tables. Unreached bytes in mixed layouts and tentative tables remain raw. Inline code/table/alignment stay in their original Code owner.

`promote_function_proposal` revalidates current facts and applies reviewed primary/detached allocations, a Function symbol and bounded reference scans in one `ProjectEditor::apply` group. It never duplicates shared owners or auto-accepts candidates. Short branches and implicit fallthrough crossing separate contributions are concrete output hazards; represented cross-contribution rel32 edges require accepted fields. The same image-based checks run through `check_project` for both export paths and after reload. Ordinary indirect IAT/vtable calls and uncertain membership alone are not export errors. Function proposals are transient; native metadata persists neither a CFG nor chunk ownership.

## Reference discovery

`scan_references` in [`include/diffzilla/scan.hpp`](../../include/diffzilla/scan.hpp) proposes references from decoded
operands and stored data words and writes them into a draft as undecided
candidates. It takes exactly one scope: a module, one allocation, or an address
range. It refuses an executable that does not match the project, an unknown or
ambiguous scope, and a scope that owns no allocation. Like `seed_imports` it is
meant for one editor group.

A code allocation is decoded by following its control flow rather than
sweeping it: the allocation's start and Function symbols inside it are entry
points (Data/table labels are not execution seeds), and a run ends at a return or unconditional transfer, at padding, at an
invalid or truncated encoding, at the allocation's end, or where an earlier run
has already been. A relative branch whose target lies inside the same
allocation adds an entry point. It proposes nothing when it stays inside one
mapped function, because a field inside one section needs no relocation. A call
to the start of a mapped Function symbol in the allocation, or a jump to the
start of a mapped function other than the one containing it (a tail transfer),
proposes `rel32` (analyzer version 4): a rebuilt function-level object places
each function in its own section and relocates that field, so an unrelocated
field would compare as an internal branch offset. Destinations that are not a
mapped function start stay internal. One that leaves the allocation through a 32-bit
field proposes `rel32`; through an 8-bit field it is only noted, since no
relocation can express it. Coverage follows internal call targets within the same owner, unlike function-ownership discovery. A 32-bit displacement that is an image address
proposes `dir32` whatever registers the operand also uses, and a 32-bit
immediate does so only when an allocation owns the address it points to, because an
integer that merely falls inside the image is weak evidence. An indirect jump
through a scaled table inside the allocation walks that table: each aligned
entry pointing into the allocation is a `dir32` candidate and a new entry
point, the walk stops at the first entry that is not, and the table's bytes are
never decoded as instructions.

An initialized data or read-only allocation proposes `dir32` for each
file-backed four-byte word at a multiple of four from its start whose value
binds to something. Uninitialized allocations are not scanned. Values inside
the image that no allocation owns are counted and reported rather than
proposed.

`ReferenceBinder` in [`include/diffzilla/reference.hpp`](../../include/diffzilla/reference.hpp) chooses each candidate's
anchor: the nearest preceding symbol inside the narrowest allocation owning the
target, that allocation's anchor when no symbol precedes it, an unowned symbol
at exactly that address, or a one-past binding to an allocation that ends
there. A code candidate whose target binds to nothing is stored with no target,
so it blocks its module's export until the target is defined and the scan is
repeated, or the candidate is rejected.

Candidates carry their evidence. One `sources.csv` row per project records the
analyzer run, and one evidence row per candidate lists the operand, the
instruction it came from and the observed target, with the analyzer version in
its text. Repeating a scan matches by source field: an unchanged proposal
counts as unchanged whatever its state, a candidate the analyzer itself left
undecided is rebound or re-encoded when its target changed, and one it no
longer proposes is withdrawn with its evidence. A saved record it disagrees
with is reported as differing and never rewritten, and a saved record it does
not propose at all is reported as unproposed. `decide_references` moves records
between `accepted`, `rejected` and `unresolved` by identity or by filter, and
refuses to accept a record with no owner or no target.

## Metadata queries

`query_references` prepares a reusable `ListingQueryHandle`. Its selector and optional saved-state and source-module filters run before the optional caller predicate. The predicate receives a `const ProjectReference&` synchronously during construction and is not stored; callers can use their own name, alias, or module indexes without a Qt dependency in the listing library. A throwing predicate produces no handle and leaves earlier handles usable. Omit the state filter to include accepted, unresolved, and rejected records.

| `ReferenceQueryMode` | Required selector fields | Match |
|---|---|---|
| `TargetIdentity` | `id` | Exact saved symbol ID or explicit `anchor:<contribution ID>` |
| `TargetContribution` | `id` | Explicit anchor plus every symbol whose declared owner is that contribution |
| `TargetAddress` | `begin` | Checked intended target equals this RVA |
| `TargetRange` | `begin`, `end` | Checked intended target lies in `[begin,end)` |
| `SourceOwner` | `id` | Saved source contribution ID equals this contribution |
| `SourceFieldsTouching` | `begin`, `end` | Saved four-byte source span intersects `[begin,end)` |

Contribution selectors take the stored contribution ID; an identity selector does not silently turn that ID into an anchor. Unknown identities, contributions, and nonempty source-module IDs are rejected. Other selector fields are unused by the selected mode. The source-module filter follows the declared source owner; it does not assign an unowned source to a geometrically containing contribution.

Binding identity and resolved address remain separate. `array + 0x40`, a distinct symbol at the same address, and `anchor:array + 0x40` can match one address query while retaining three target identities. `TargetContribution` includes bindings whose signed addends point outside that contribution. Owned one-past symbols remain owned symbols; half-open address ranges exclude their end address. Distinct IDs are never merged because names or RVAs coincide.

Resolution uses the saved anchor RVA and signed addend. An unknown external RVA stays unknown even when an observed target exists. Negative or above-32-bit sums report overflow and have no resolved address. A representable target outside `SizeOfImage` reports its RVA with `target_outside_image=true`; address queries can inspect it, but a listing seek still requires an in-image address. Saved state does not change resolution. Original observations and decoded operands never substitute for unknown saved intent.

Range ends are 64-bit exclusive bounds and may equal `2^32`; empty ranges match nothing. Reversed ranges or ends above `2^32` are rejected. Source-field spans use checked-width arithmetic, so a malformed field near the top of the RVA domain cannot wrap to zero. Source-owner queries include misplaced and BSS fields, while touching queries include unowned fields. Queries do not promote these records to accepted relocations.

Reference matches are prepared once, ordered by source RVA and then stable reference ID. `handle.total()` is exact after all filters. `reference_page(handle, offset, limit)` returns owned records and `next_offset`; pages are reusable and capped at 256 entries. Zero limits and offsets beyond the total are rejected; an offset equal to the total returns an empty terminal page. `reference_position(handle,id)` finds a selected record's filtered rank without fetching intervening pages.

Handles are distinct from decoding continuations: they are not consumed, share their prepared index vector when copied, and do not expire after 32 requests. Paging checks the handle's record kind and globally unique listing generation. Reset, failed reset, or use with another listing invalidates the handle. Already returned pages own their data and survive reset or destruction of the previous project. Callers release handles when queries become obsolete; their retained index vectors are outside the decoder cache budget.

## Contribution inspection

`contribution(id)` returns the contribution, module, logical section, exclusive end, owned-symbol count, overlapping contribution count, and saved-state counts for incoming bindings, outgoing declared-owner fields, and physically touching source spans. Its incoming count uses `TargetContribution` semantics. These counts preserve unresolved and rejected records and require no full export validation.

With an attached image, source coverage is split into file-backed, virtual zero-fill, unbacked in-image, and outside-image bytes. The categories sum to the contribution size. `file_offset` identifies the contribution's first byte only when physically backed. BSS remains an allocation kind even if the original executable has file bytes at that RVA. Without an image, `image_attached=false`, physical coverage is unknown and the first three totals stay zero; the outside-image total still follows the saved image extent. Inspection does not read, fabricate, or classify payload bytes.

`query_owned_symbols(contribution_id,predicate)` and `symbol_page` return actual symbol records ordered by known RVA then stable ID, with unknown RVAs last. They follow declared ownership, including one-past or unresolved symbol locations, and do not insert a synthetic anchor as a saved symbol. `query_owners(address)` and `contribution_page` expose every nonempty contribution containing that RVA, ordered by start RVA then stable ID. They use the same exact totals, reusable paging, and generation fences as reference queries, without the row annotation limit of 16. A zero-sized contribution owns no bytes, and a contribution ending at the requested address is excluded.

## Decoder observations and cache

Instruction operand targets are observations from original bytes. Relative immediates and absolute flat memory addresses can carry a VA, an in-image RVA, and their encoded field offset/size. FS/GS memory addresses and runtime register-dependent operands are not resolved. A memory address identifies an operand location, including an indirect-call pointer slot; it does not resolve the indirect branch destination. Decoding does not create or accept project references.

Decoded records use an LRU cache with conservative retained-storage accounting below 32 MiB, including bounded navigation and continuation bookkeeping. Project indexes and returned DTOs are separate from this cache. `stats()` exposes decoder work and retained-cache accounting for tests and benchmarks. Formatted rows are created on demand; opening the listing performs no decoding.

Zydis 4.1.1 is pinned to `a2278f1d254e492f6a6b39f6cb5d1f5d515659dc`, with Zycore `0b2432ced0884fd152b471d97ecf0258ff4d859f`. Their source notices and provenance are retained under `third_party/zydis` and `third_party/zycore`. This listing uses legacy 32-bit mode, 32-bit stack width, full operand decoding, and Intel formatting. Encoding is disabled.

## Presentation and native facts

The [editor](../manual/editor.md) labels successfully decoded unowned seed rows **Code preview (unassigned)**. **Code (unverified)** instead describes tentative instructions inside an existing Code allocation but outside verified executable spans; those rows still list their owner. Neither label establishes function boundaries. Invalid/raw fallback remains data rather than a claim of instruction decoding.

Listing observations, saved bindings and contribution ownership remain separate native facts. GUI demangling, colors, grouped headings, row-window selection and remembered paths do not alter them. See [supported formats](../reference/supported-formats.md) for decoder/writer limits and [testing](testing.md) for source-generated verification.

[Documentation index](../index.md) · [README](../../README.md)
