# Supported formats and limits

diffzilla records reviewed ownership and symbolic references from an original image, then writes deterministic comparison objects. It reads images as data and never executes them. Windows x64 is the primary host/test target; inputs and generated objects are **32-bit i386**, regardless of host architecture.

| Surface | Supported contract | Boundary |
|---|---|---|
| Original image | PE32, `IMAGE_FILE_MACHINE_I386`, checked section layout/RVA backing, entry point, data directories and bounded ordinary/delay import observations | No PE32+/PE64 or other machine support; attaching an image must match SHA-256, image base and size |
| Canonical project | [Revision 2 TOML/CSV](project-format.md), stable identities, bounded shards, opaque types and reviewed folds | Only revision 2 projects are supported |
| Listing/analysis | Legacy 32-bit x86 decoding, 32-bit stack, full operands and Intel formatting | No instruction encoding, backward-code guessing, runtime indirect target evaluation or guaranteed original compiler boundaries |
| Object output | Ordinary little-endian i386 COFF, code/rodata/data/BSS, local/external data/functions, DIR32/REL32; [COMDAT ANY sections](../manual/exporting.md#relink-with-rebuilt-objects) for COMDAT contributions | No bigobj, other COMDAT selections, COMDAT BSS, common symbols, other relocations or overflow encodings |
| Export package | [Revision 2 comparison packages](export-package.md), physical/unfolded units, exact joins and optional copied rebuilt objects | Optional typed switch ranges use `function-storage-v2` tables. Package publication does not establish independent verification or a score. |
| Rebuilt pairing | Explicit i386 COFF object (ordinary or `/bigobj`) or [flat 32-bit OMF object](../development/omf-objects.md), or per-module object paths below an explicit root | Pairing does not invoke a compiler or comparator; missing all-module pairs stay absent |
| Linked comparison | [PE32/i386 file, same-RVA image and listed-mask identity](../manual/linked-diff.md#read-the-four-results), with scalar header fields | [MAP evidence](../manual/comparing-linked-executables.md#add-a-map-from-the-real-link) supplies validated placement. [Explicit COFF and archive inputs](../manual/comparing-linked-executables.md#check-the-objects-used-for-the-link) add relocation checks and support [selected-symbol](../manual/comparing-linked-executables.md#compare-a-mapped-symbol) and [mapped-unit](../manual/comparing-linked-executables.md#compare-mapped-units) scores. Whole-image symbolic matching and final link selection are unavailable. |
| MCP | [Fixed tool catalog](mcp.md#complete-tool-catalog), authenticated loopback HTTP and stdio bridge to shared native service | Optional SDK; read-only proof preview does not adopt metadata; no arbitrary shell/model calls or public hosting contract |

### PE imports

Import observations preserve raw names, binding provenance and logical
descriptors. Automatic seeding/naming uses known ASCII identities and one row
per agreeing physical IAT slot; conflicting/overlapping claims refuse the
mapping projection. Reserved IAT slots record allocated geometry and nullable
observed values, with no synthesized raw DWORD credit. See
[Inspect imports](../manual/comparing-linked-executables.md#inspect-imports)
for linked report fields and limits.
Bound DLL/forwarder records record grouping, timestamps, offsets and reserved
fields independently of imported function identities and binding validity.

Library-assisted IAT naming compares complete DLL names, case-insensitively
for ASCII only. Long records require validated descriptor metadata from the
same archive; this separate reader supports observed 0/224-byte optional
headers and section-class records without making them comparable objects.
Short records supply the full DLL name. Long records need a unique descriptor
and one DIR32NB relocation to backed `.idata$6` hint/name data for a named
import. An ordinal uses an unrelocated word with its ordinal flag set and
reserved bits clear. Descriptor limits are 1 MiB, 64 sections, 4,096 symbol
slots and 4,096 relocations per section. A descriptor name can have up to
512 bytes before the terminating zero byte. Missing or ambiguous evidence
leaves the existing linkage unchanged.

## Ownership, names and types

A contribution is an owned half-open storage interval. Its extent is independent of a symbol's optional size. Multiple symbols at the same name or address remain distinct IDs; aliases record observed names without emitting extra symbols. An explicit `anchor:CONTRIBUTION_ID` represents the contribution start. There is no implicit same-address or name-based identity merge.

Native type records describe opaque types with optional name, size and alignment. The GUI can show demangled names while using the saved linkage names for export.

## Reference arithmetic

Both supported encodings have four-byte fields and signed 32-bit byte addends:

| Kind | COFF type | Link-time value |
|---|---|---|
| `dir32` | `IMAGE_REL_I386_DIR32`, `0x0006` | `symbol VA + addend` |
| `rel32` | `IMAGE_REL_I386_REL32`, `0x0014` | `symbol VA + addend - (field VA + 4)` |

The writer stores the addend's two's-complement 32-bit representation. Negative and one-past addends are valid. Saved intended destination, saved observation and independently decoded original field are separate facts. Rebind preserves current saved intent, not an old observation. Unknown external addresses remain unknown and are not filled from observations. Unknown-RVA external symbols can still be exported symbolically.

Accepted references are emitted, rejected references are recorded but omitted, and unresolved active references block their affected module. Fields must fit complete initialized backing and their source allocation; overlapping fields and BSS source fields are invalid. BSS targets are valid.

## Reviewed switch storage

Reviewed switch tables and byte selectors stay inside their function's comparison storage, while retaining native identities and exact reference intent. Merely finding table bytes, importing a label or recognizing an instruction pattern does not authorize ownership. The owner needs a reviewed positive native Function size, external binding, one Code allocation in logical/original `.text`, and accepted fields with original/intended/optional-observed destinations in agreement. V2 additionally requires read-only, file-backed executable bytes in the original `.text` and assumes flat PE32 addressing.

Switch storage uses a [reviewed v2 record](project-format.md#reviewed-function-owned-switch-storage). The engine proves a bounded control-flow graph for the whole function and tracks register ranges and live comparison flags.

- Pointer dispatch is an absolute displacement plus one 32-bit index scaled by four. Byte-selector lookup uses an absolute displacement plus a scale-one index. Native operand IDs must identify the actual DIR32 displacement fields.
- `MOVZX` byte-to-32-bit selector loads are admitted when every path proves the complete selector domain. A low-byte `MOV`, such as `MOV DL`, additionally needs proved zero high bits, for example after `XOR EDX,EDX`. Every selector byte must name a physical pointer slot.
- Bounds require reaching unsigned comparison/control facts, including a nonadjacent constant transferred through supported 32-bit `MOV`s. An immediate `AND` can establish a bounded index domain. Calls, register aliases, relevant flag changes, implicit writes and disagreeing merges discard facts; they cannot make an unsafe path appear bounded.
- Every indirect sibling needs an explicit reviewed dispatch. Direct branches and fallthrough must reach proved code heads, never pointers, selectors or unknown gaps. Explicit executable spans can describe code after storage islands; they do not permit detached/shared tails or alternate address-taken interior entries.

Equivalent reaching `CMP` facts for the same 32-bit index and unsigned bound can merge at a shared `JA` guard in v2. For example, this control-flow sketch has two paths supplying the same bound for an eight-slot table:

```text
path_a: CMP EAX,7
        JMP guard
path_b: CMP EAX,7
guard:  JA default
        JMP DWORD PTR [EAX*4+pointer_table]
```

Every incoming path must preserve that comparison's flags and index; a bypass, clobber or different reaching bound refuses. A second four-slot dispatch must independently prove an index below four, for example with a bound of three.

Indirect/nonrelative calls, calls into the owner's envelope including its entry, 16-bit relative control transfers, interrupt/syscall/sysret/RTM controls and segment-selector writes are unsupported and refuse. A 32-bit relative call to a callee outside the owner is allowed but kills register/flag facts. Ordinary FS-relative memory reads are not selector writes and remain allowed; this does not authorize FS-relative selector lookups or selector-register changes.

Physical pointer slots are recorded even if a proved mask makes one unreachable. Compound pointer/selector symbol sizes and anchors remain native facts; a signed addend must resolve to the actual physical range, not a relocated label. Existing case-label targets remain distinct only with destination equality and instruction-head proof. Only reviewed internal storage aliases are suppressed in comparison objects. An overlapping fold, foreign/EH symbol or unaccounted extent refuses.

Advanced CRT-style `NEG`/`SHR`/`AND`/`ADD` sequences and negative-index dispatch addressing are not accepted just because their bytes match a known routine; the current range/effective-address proof can refuse them as unsupported or incomplete. Compiler-backed locality is a separate evidence prerequisite: externally bound or unreviewed table identities, missing owner bounds and unresolved/rejected pointer fields still block otherwise recognized compressed forms. No catalog entry or family count establishes that an individual owner is ready.

Use [read-only preview](mcp.md#reviewed-switch-storage), review its result, adopt ordinary metadata operations, then check, commit and export the saved snapshot. Preview is not reference acceptance. V2 independent export verification requires an already installed Capstone; it refuses missing decoder prerequisites rather than downloading them. [Project format](project-format.md#bounds) lists the exact v2 caps, and [export packages](export-package.md#function-owned-switch-storage) separates native size, executable weight and comparison extent.

## Resource ceilings

| Boundary | Limit |
|---|---|
| Native metadata file/physical line/CSV data rows | 512 KiB per mapping file, 64 KiB per mapping line and 4,096 rows per CSV partition. See [mapping file limits and exceptions](project-format.md#mapping-files). |
| TOML edit request | 512 KiB file / 4 KiB physical line |
| Listing page/decode work | 256 rows / 64 KiB input; pending seeks use resumable continuations |
| Native function discovery defaults | 64 KiB unique bytes; 16,384 instructions/blocks; 32,768 edges; queue 8,192; 4,096 table entries; 64 tables; 65,536 result records; 262,144 proof steps |
| COFF writer | 32,767 sections; 65,535 relocations per section; 32-bit file offsets/lengths/string table/symbol counts; decimal long-section-name references at most seven digits |

Service retention/page/staging budgets are additional to native limits; [MCP](mcp.md) documents them and capabilities report effective settings. Bounds refuse complete work rather than silently truncating facts or splitting an unreviewed transaction.

The tests use generated bytes, metadata and freestanding compiled fixtures. See [Testing](../development/testing.md) for their coverage.

[Documentation index](../index.md) · [README](../../README.md)


### Physical comparison ownership

The separate [comparison-storage-v1 contract](project-format.md#reviewed-function-owned-comparison-storage-v1) uses a reviewed evidence row. It proves exact read-only original code/table/padding allocation, physical fields and preserved arithmetic while recording
unproved dispatch indices and all indirect CALL sites explicitly. Native adoption/check/export and independent original-byte/COFF verification
are supported together. Missing physical facts and historical numeric character hints without an
independent consumer classification still refuse; unknown callback targets do not turn shared writable data into private function storage.

### Historical reference source classification

The separate [source-classification-v1 contract](project-format.md#reviewed-reference-source-classification-v1) supports one bounded
NUL-terminated ASCII-row BYTE consumer grammar. Native Zydis and independent Capstone replay authenticate all four original code windows,
genuine accepted operand fields, exact caller/view geometry, full-image address-consumer closure and the complete historical rejected tuple.
The evidence subject is the exact Reference ID, never a name/VA waiver. IAT, folds, overlap, competing all-state consumers and stale dependencies refuse.

Adoption, checking and export require the original image.
Independent verification also checks exact annotation/header/marker and ordinary raw COFF/data/relocation joins. The hint remains rejected
and unrelocated. Native data definitions and original bytes remain ordinary data. The scalar converter is not restricted to a BYTE result:
it can produce a zero-extended WORD or unchanged scalar. Capacity, lifetime, runtime indices, writable-data immutability and general callee
side effects remain unproved. Other consumer grammars are unsupported, even if their initial bytes look like text.

### Linked resource evidence

Linked-image reports include optional `diffzilla.pe-resource-evidence` schema 1
under `resources`. The outer linked report remains schema 1. The
`structured_resources` capability means resource observations were requested;
per-side capture and graph states determine which facts are available.
Resource keys use framed numeric IDs or exact length-prefixed UTF-16 code units.
Names are presented as UTF-16LE hex and lossless ASCII-escaped paths. Shared
unique graph nodes store indexed edges; no recursive graph flattening is used.

Raw metadata, lookup-tree order, key multiset, timestamps, content, placement,
payload start order, codepages and reserved words have independent nullable
findings. Full native statistics distinguish declared-size sums from distinct
payload RVA unions. Presentation row/byte limits do not recompute those findings.
Resources are unmasked observations and do not alter raw/masked/symbol scores.
See [Inspect resources](../manual/linked-diff.md#inspect-resources).

### Explicit resource input evidence

`--resource-inputs` accepts a separate closed `diffzilla.resource-inputs` manifest,
schema 1, with ordered ID/path records and optional file/image SHA-256 pins.
It captures ordinary Win32 RES files independently of MAP/COFF inputs. Linked
reports add optional `diffzilla.resource-input-evidence` schema 1 with exact source
fields, key-multiset/content/order findings, ambiguity and bounded row prefixes.
The outer linked report remains schema 1. Input observations do not establish
final link selection or alter raw/masked/symbol scores and gates. See
[Inspect supplied RES inputs](../manual/linked-diff.md#inspect-supplied-res-inputs).

### Native resource output

The library's `emit_resource_file` encodes explicit ordered Win32 RES records.
Numeric identifiers fit 16 bits; names preserve representable raw UTF-16 units.
Embedded NULs and leading ordinal markers refuse. Header fields, extensions,
payloads, empty entries and duplicate occurrences are recorded; alignment
padding is generated as zero. Memory/output/work bounds and callback ownership
are explicit. This encoder performs no IO, mapping edit or automatic build.
PE extraction supplies owned records with pinned routes and explicit defaults
and order choices. See [resource export and authoring](../manual/linked-diff.md#save-a-resource-input-proposal).
