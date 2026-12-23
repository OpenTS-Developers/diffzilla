# Supported formats and limits

This page lists the inputs diffzilla reads, the outputs it writes, the proof grammars it accepts and its resource limits. For a first walk through the tool, see [Getting started](../manual/getting-started.md).

diffzilla records reviewed ownership and symbolic references from an original image, then writes deterministic comparison objects. It reads images as data and never runs them. Windows x64 is the main host and test target. Inputs and generated objects are **32-bit i386**, whatever the host architecture.

## Inputs and outputs

| Surface | Supported | Not supported or limited |
|---|---|---|
| **Original image** | PE32, `IMAGE_FILE_MACHINE_I386`, checked section layout and RVA backing, entry point, data directories, and ordinary and delay import observations up to fixed limits | PE32+/PE64 and other machines. An attached image must match the project's SHA-256, image base and size. |
| **Names in the original** | The debug information of Watcom's linkers in a PE32 file, read as a [names list](cli-mapping.md#watcom-debug-information) | Types, line numbers and local symbols. DOS executables. |
| **Project** | [Revision 2 TOML and CSV](project-format.md), stable identities, size-limited partitions, opaque types and reviewed folds | Projects of any other revision. |
| **Listing and analysis** | Legacy 32-bit x86 decoding, 32-bit stack, full operands, Intel formatting | Instruction encoding, guessing code backwards, evaluating indirect targets at run time, and recovering the original compiler's function boundaries for certain. |
| **Object output** | Ordinary little-endian i386 COFF; code, rodata, data and BSS; local and external data and functions; DIR32 and REL32; COMDAT sections with selection ANY for COMDAT contributions ([exporting](../manual/project-exporting.md)); COMMON symbols for [COMMON allocations](mapping-records.md#common-allocations) | bigobj, other COMDAT selections, COMDAT BSS, other relocation types, overflow encodings. |
| **Export package** | [Revision 2 comparison packages](export-package.md), physical and unfolded units, exact joins (including raw COFF symbol-index joins), optional copies of rebuilt objects | Optional typed switch ranges use `function-storage-v2` tables. Publishing a package does not verify it or give it a score. |
| **Rebuilt objects** | One i386 COFF object (ordinary or `/bigobj`) or [flat 32-bit OMF object](../development/omf-objects.md) that you give, or per-module object paths below a root folder that you give. Libraries can be COFF archives or [OMF libraries](diff-command.md#omf-libraries). | Pairing does not run a compiler or a comparison. A module with no object in an all-module run has no pair. |
| **Linked comparison** | PE32/i386 file, same-RVA image and listed-mask identity, with scalar header fields ([comparing linked executables](../manual/linked-compare.md)) | A MAP file from MS LINK or [WLINK 10.x](linked-inputs.md#wlink-maps) adds checked placement. COFF and archive inputs that you list add relocation checks and support selected-symbol and mapped-unit scores. Whole-image symbolic matching and final link selection are not available. |
| **MCP** | [Fixed tool catalog](mcp.md#complete-tool-catalog), authenticated loopback HTTP, and a stdio bridge to the shared native service | The SDK is optional. A read-only proof preview does not adopt metadata. No arbitrary shell or model calls, and no contract for public hosting. |

## PE imports

- **Observations.** Import observations record raw names, binding provenance and logical descriptors.
- **Seeding and naming.** Automatic seeding and naming use known ASCII identities and one row for each physical IAT slot whose observations agree. Conflicting or overlapping claims refuse the mapping projection.
- **Reserved IAT slots** record their allocated geometry and observed values that can be null. They get no made-up raw DWORD credit.
- **Bound imports.** Bound DLL and forwarder records give grouping, timestamps, offsets and reserved fields, separately from imported function identities and from whether the binding is valid.
- **Report record.** Linked reports include `imports`, schema `diffzilla.pe-import-evidence` version 2. It lists normal and delay groups, raw names in hex and as escapes, ordinals, hints, lookup and IAT coordinates and words, and the bound DLL and forwarder groups in order, with raw timestamps and name offsets.
- **Nullable values.** IAT values and the observed IAT terminator value can be null. Reserved slots report geometry and backed lookup identities without made-up file values. Value-completeness flags are separate from the structural read state, and each order flag is `true`, `false` or `null` for same, different or unknown.
- **What the record proves.** Being able to inspect imports does not mean every component or identity is known. Import findings do not change score or identity gates. `--row-limit` limits each side's listed records on its own; the full counts and order results are unchanged.
- **Linked comparison.** The checks, page controls and limits are in the [linked imports reference](linked-imports-resources.md#imports).

### Import library naming

`import-names` matches imports against an import library:

- **DLL names** are compared in full. When no import has the library's exact spelling, case is ignored for ASCII letters in COFF libraries ([DLL names that differ only in case](cli-mapping.md#import-names)).
- **Short import records** give the full DLL name.
- **OMF import definitions** (comment class `A0`, subtype 1) give the linkage name, the DLL, and the import name or ordinal. An empty import name is the linkage name. A module with several definitions, or with one and code or data, is not used.
- **Long import records** need checked descriptor metadata from the same archive. This separate reader supports observed optional headers of 0 or 224 bytes and section-class records, without making them comparable objects. A long record needs one matching descriptor and, for a named import, one DIR32NB relocation to backed `.idata$6` hint and name data.
- **Ordinals** use an unrelocated word with its ordinal flag set and its reserved bits clear.
- **Missing or ambiguous records** leave the existing linkage name unchanged.

| Descriptor limit | Value |
|---|---|
| Descriptor size | 1 MiB |
| Sections | 64 |
| Symbol slots | 4,096 |
| Relocations per section | 4,096 |
| Descriptor name | 512 bytes before the terminating zero byte |

## Ownership, names and types

- **Contributions.** A contribution is an owned half-open storage interval. Its extent does not depend on a symbol's optional size.
- **Symbols.** Several symbols with the same name or address are still separate IDs. diffzilla never merges identities because they share an address or a name.
- **Aliases** record observed names without writing extra symbols to objects.
- **Anchors.** `anchor:CONTRIBUTION_ID` stands for the start of that contribution.
- **Types.** Native type records describe opaque types with an optional name, size and alignment.
- **Names on screen.** The GUI can show demangled names. Export uses the saved linkage names. See [readable names](#readable-names).

### Readable names

The GUI makes these forms for display and search only. **View > Show raw symbol names** turns them off. The command line and MCP always use the linkage names.

| Linkage name | Shown as | When |
|---|---|---|
| `?End@Clock@@QAEXXZ` | `Clock::End` | Always, on Windows |
| `W?End$:Clock$n()v` | `Clock::End` | Always |
| `_Open@8`, `@Fast@12` | `Open`, `Fast` | Always |
| `main_`, `_count` | `main`, `count` | The project's compiler is `watcom10.5` or `watcom10.6` |

Two different names can have the same readable form, such as `_Open@8` and `@Open@8`. Where the GUI shows an original name next to a new one, it then shows both linkage names.

For Watcom names:

- **Static variables in a function** show the function and the number of the block: `Run::.0::last`.
- **Objects that the compiler makes** say what they are: `` Unit::`vftable' ``, `` Unit `type signature' ``, `` Unit::`destructor for an array of 12' ``. A vtable that isn't at the start of the class also shows the offset of its pointer.
- **Signatures** leave out `near`, which Watcom's own tools write everywhere, because all code and data of a 32-bit Windows program is near. `__far` is shown.
- **Unnamed structures** have the name that the compiler gives them, such as `__3qns5Settings`.
- **A name with an underscore on both sides**, such as `_exit_`, shows as it is, because nothing says which one the compiler added. So does a name with two in front, such as the runtime's `__CHK`, and so do the segments `_TEXT`, `_DATA` and `_BSS`.
- **A name longer than Watcom allows** starts with `T?`. The compiler cut off its end, so it shows as it is. So does any name that can't be read completely.

## Reference arithmetic

Both supported encodings have four-byte fields and signed 32-bit byte addends:

| Kind | COFF type | Link-time value |
|---|---|---|
| `dir32` | `IMAGE_REL_I386_DIR32`, `0x0006` | `symbol VA + addend` |
| `rel32` | `IMAGE_REL_I386_REL32`, `0x0014` | `symbol VA + addend - (field VA + 4)` |

- **Addends.** The writer stores the addend as a two's-complement 32-bit value. Negative and one-past addends are valid.
- **Three separate facts.** The saved intended destination, the saved observation and the field decoded from the original are separate facts. Rebind does not change the current saved intent; it does not go back to an old observation.
- **Unknown addresses.** An unknown external address is still unknown; diffzilla does not fill it in from observations. External symbols with no known RVA can still be exported by name.
- **States.** Accepted references are written to objects. Rejected references are recorded and left out. Accepted references without a target, and undecided references from an older project, block their module.
- **Fields** must fit complete initialized backing and their source allocation. Overlapping fields and fields in BSS are invalid. A target in BSS is valid.

## Reviewed switch storage

A function's switch jump tables and byte selectors can count as part of that function's comparison storage, once you review and adopt a proof record for it. The tables still have their own native identities and reference intent. Only the patterns below are accepted; anything else is refused. The record is described in [storage proofs](storage-proofs.md#reviewed-function-owned-switch-storage).

### Requirements

- **No ownership by appearance.** Finding table bytes, importing a label or recognizing an instruction pattern does not give ownership.
- **Owner.** The owner needs a reviewed positive native Function size, external binding, one Code allocation in the logical and original `.text`, and accepted fields whose original, intended and optional observed destinations agree.
- **Bytes.** Version 2 also requires read-only, file-backed executable bytes in the original `.text`, and assumes flat PE32 addressing.

### Proof grammar

The engine proves a control-flow graph for the whole function, up to fixed limits, and tracks register ranges and live comparison flags.

- **Pointer dispatch** is an absolute displacement plus one 32-bit index scaled by four. **Byte-selector lookup** is an absolute displacement plus an index with scale one. Native operand IDs must refer to the actual DIR32 displacement fields.
- **Selector loads.** `MOVZX` byte-to-32-bit selector loads are accepted when every path proves the whole selector domain. A low-byte `MOV`, such as `MOV DL`, also needs proof that the high bits are zero, for example after `XOR EDX,EDX`. Every selector byte must refer to a physical pointer slot.
- **Bounds** need unsigned comparison and control facts that reach the dispatch, including a constant that is not adjacent and is moved through supported 32-bit `MOV`s. An immediate `AND` can limit an index domain. Calls, register aliases, relevant flag changes, implicit writes and merges that disagree discard facts; they cannot make an unsafe path look limited.
- **Siblings and branches.** Every indirect sibling needs a reviewed dispatch. Direct branches and fallthrough must reach proved code heads, never pointers, selectors or unknown gaps. Code spans that you declare can describe code after storage islands. They do not allow detached or shared tails, or other address-taken entries inside the function.
- **Shared guards.** In version 2, equal `CMP` facts for the same 32-bit index and unsigned bound can merge at a shared `JA` guard. In this sketch, two paths supply the same bound for an eight-slot table:

```text
path_a: CMP EAX,7
        JMP guard
path_b: CMP EAX,7
guard:  JA default
        JMP DWORD PTR [EAX*4+pointer_table]
```

Every incoming path must preserve that comparison's flags and index. A bypass, a clobber or a different bound refuses. A second dispatch with four slots must prove an index below four on its own, for example with a bound of three.

### Unsupported instructions

- **Refused:** indirect and nonrelative calls, calls into the owner's envelope including its entry, 16-bit relative control transfers, interrupt, syscall, sysret and RTM controls, and segment-selector writes.
- **Allowed:** a 32-bit relative call to a callee outside the owner. It clears register and flag facts.
- **FS reads.** Ordinary FS-relative memory reads are not selector writes and are allowed. This does not allow FS-relative selector lookups or changes to selector registers.
- **CRT-style sequences.** Advanced `NEG`/`SHR`/`AND`/`ADD` sequences and dispatch addressing with a negative index are not accepted based on matching a known routine's bytes alone. The current range and effective-address proof can refuse them as unsupported or incomplete.

### Storage rules

- **Slots.** Physical pointer slots are recorded even if a proved mask makes one unreachable.
- **Native facts.** Compound pointer and selector symbol sizes and anchors do not change. A signed addend must resolve to the actual physical range, not a relocated label.
- **Case labels** are still separate targets only when their destinations are equal and they are proved instruction heads.
- **Aliases.** Only reviewed internal storage aliases are left out of comparison objects.
- **Refused:** an overlapping fold, a foreign or EH symbol, or an extent that is not accounted for.
- **Prerequisites.** Locality backed by the compiler is a separate prerequisite. Table identities that are externally bound or unreviewed, missing owner bounds, and unresolved or rejected pointer fields still block compressed forms that are otherwise recognized. No catalog entry or family count means that a particular owner is ready.

### Workflow and limits

- **Preview.** A [read-only preview](mcp-reviews.md#reviewed-switch-storage) prepares the record. After you review it, adopt it with ordinary metadata operations, then check, commit and export the saved snapshot. A preview does not accept references.
- **Verifier.** Export verification of version 2 records needs Capstone already installed. It refuses when the decoder is missing and does not download it.
- **Limits.** [Storage proofs](storage-proofs.md#bounds) lists the version 2 limits.
- **Sizes.** [Export packages](export-package-features.md#function-owned-switch-storage) explains the difference between native size, executable size and comparison extent.

## Physical comparison ownership

A function can also own its tables for comparison only, through the separate [comparison-storage-v1 record](storage-proofs.md#reviewed-function-owned-comparison-storage-v1). It uses a reviewed evidence row.

- **What it proves:** read-only original code, table and padding allocation, physical fields and preserved arithmetic.
- **What it records without proving:** dispatch indexes, and every indirect CALL site.
- **Support.** Native adoption, check and export, and the export verifier's checks of original bytes and COFF, all support it.
- **Refused:** missing physical facts, and historical numeric character hints without a consumer classification. Unknown callback targets do not turn shared writable data into private function storage.

## Historical reference source classification

The separate [source-classification-v1 record](storage-proofs.md#reviewed-reference-source-classification-v1) explains a rejected reference whose bytes look like an address but are read one byte at a time as text. It supports one consumer grammar: rows of NUL-terminated ASCII text read as BYTE values, up to fixed limits.

- **Replay.** Native Zydis and Capstone in the export verifier both check all four original code windows, the real accepted operand fields, the caller and view geometry, every consumer of an address in the whole image, and the complete historical rejected tuple.
- **Subject.** The evidence subject is the Reference ID. A name or VA does not waive a check.
- **Refused:** IAT ranges, folds, overlap, competing consumers in any state and stale dependencies.
- **Image.** Adoption, checking and export need the original image.
- **Verifier.** The export verifier also checks the annotation, header and marker, and the ordinary raw COFF, data and relocation joins.
- **Unchanged.** The hint is still rejected and unrelocated. Native data definitions and original bytes are still ordinary data.
- **Converter.** The scalar converter is not limited to a BYTE result. It can produce a zero-extended WORD or return the scalar unchanged.
- **Not proved:** capacity, lifetime, run-time indexes, that writable data never changes, and general side effects of callees.
- **Other grammars** are not supported, even when their first bytes look like text.

## Linked resource evidence

- **Schema.** Linked-image reports include optional `diffzilla.pe-resource-evidence` schema 1 under `resources`. The outer linked report is still schema 1.
- **Capability.** The `structured_resources` capability means that resource observations were requested. The capture and graph state of each side decide which facts are available.
- **Keys** use framed numeric IDs or exact length-prefixed UTF-16 code units.
- **Names** are shown as UTF-16LE hex and as ASCII-escaped paths that lose nothing.
- **Graph.** Shared graph nodes are stored once with indexed edges. The graph is not flattened.
- **Findings.** Raw metadata, lookup-tree order, key multiset, timestamps, content, placement, payload start order, codepages and reserved words each have their own finding, which can be null.
- **Statistics.** Full native statistics separate the sum of declared sizes from the union of distinct payload RVAs. Row and byte limits for display do not recompute those findings.
- **Scores.** Resources are unmasked observations and do not change raw, masked or symbol scores.
- **Guide.** See [comparing linked executables](../manual/linked-compare.md).

## Resource input evidence

- **Manifest.** `--resource-inputs` accepts a separate closed `diffzilla.resource-inputs` manifest, schema 1, with ordered ID and path records and optional file and image SHA-256 pins.
- **Inputs.** It reads ordinary Win32 RES files, separately from MAP and COFF inputs.
- **Report.** Linked reports add optional `diffzilla.resource-input-evidence` schema 1, with source fields, key-multiset, content and order findings, ambiguity, and row prefixes up to a limit. The outer linked report is still schema 1.
- **Effect.** Input observations do not decide the final link selection and do not change raw, masked or symbol scores and gates.
- **Guide.** See [comparing linked executables](../manual/linked-compare.md).

## Native resource output

- **Encoder.** The library's `emit_resource_file` encodes Win32 RES records in the order given.
- **Identifiers.** Numeric identifiers fit 16 bits. Names preserve raw UTF-16 units that can be represented. Embedded NULs and leading ordinal markers refuse.
- **Recorded.** Header fields, extensions, payloads, empty entries and duplicate occurrences are recorded. Alignment padding is written as zero.
- **Limits.** Memory, output and work limits and callback ownership are stated in the call.
- **No side effects.** The encoder does no I/O, edits no mapping and starts no build.
- **PE extraction** supplies owned records with pinned routes and with the defaults and order choices set.
- **Guide.** See [comparing linked executables](../manual/linked-compare.md).

## Resource ceilings

| Limit | Value |
|---|---|
| Native metadata | 512 KiB per mapping file, 64 KiB per mapping line and 4,096 rows per CSV partition. Exceptions are in [mapping files](project-format.md#mapping-files). |
| TOML edit request | 256 MiB per file, 64 KiB per physical line |
| Listing page and decode work | 256 rows, 64 KiB input. Pending seeks use continuations that resume. |
| Native function discovery defaults | 64 KiB of unique bytes; 16,384 instructions and blocks; 32,768 edges; a queue of 8,192; 4,096 table entries; 64 tables; 65,536 result records; 262,144 proof steps |
| COFF writer | 32,767 sections; 65,535 relocations per section; 32-bit file offsets, lengths, string table and symbol counts; decimal long-section-name references of at most seven digits |

- **Service limits.** Service retention, page and staging limits come on top of native limits. [MCP](mcp.md) lists them, and the capabilities report gives the settings in effect.
- **No truncation.** A limit refuses the whole piece of work instead of silently truncating facts or splitting an unreviewed transaction.
- **Tests** use generated bytes, metadata and freestanding compiled fixtures. See [Testing](../development/testing.md) for their coverage.

[Documentation index](../index.md) · [README](../../README.md)
