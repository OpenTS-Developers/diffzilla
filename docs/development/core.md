# C++ core model and COFF writer

The C++ API is declared in [`include/diffzilla/model.hpp`](../../include/diffzilla/model.hpp). `ExportPlan` owns sections, symbols, relocations and fold sources. It exposes const spans. Rebinding returns a new plan. Callers supply stable IDs as opaque strings, independent of display names and addresses.

Sections distinguish initialized bytes from uninitialized allocation size. Nonempty physical sections occupy disjoint image ranges. Multiple symbols can refer to the same section. Derived fold sections identify their group, member and emission and use original image coordinates without claiming physical ownership. Empty sections may share an RVA. A section's exclusive end may reach 2^32. Defined symbols can sit at that end if the address fits a 32-bit RVA.

`validate_plan` checks IDs, names, enums, storage/kind consistency, alignment, ownership ranges, symbol locations, and relocation fields. It rejects common symbols, local undefined symbols, and addends outside the signed 32-bit range. Relocations use four bytes and may end exactly at a section boundary; overlapping fields and sources in BSS are rejected. Relocations targeting BSS are valid.

An initialized physical section with `comdat = true` emits as COFF COMDAT `ANY`. It must define exactly one external symbol, at offset zero. The writer orders that symbol before local labels at the same address. BSS and derived fold sections cannot use COMDAT. A relocation from another section must use the external symbol as its anchor. Local symbols and direct section targets are available to relocations within the COMDAT. Relocations to the external anchor still need a signed 32-bit addend.

An undefined external can be exported without an original RVA. `symbol_rva` and `intended_target` require a known RVA. `symbol_target`, `intended_value` and rebinding also support known fixed absolute values. An intended-value query for a weak reference evaluates its declared fallback. The linker resolves the emitted weak symbol.

`rebind_reference(plan, relocation_id, target_symbol_id)` preserves the current intended input-image target and computes the signed byte addend from the selected new anchor. An end-of-array reference can bind to the array with an addend equal to its size even if a neighboring symbol begins there. A contribution anchor is an explicit symbol with a stable ID and chosen linkage name. Renaming a linkage name does not change identity.

Invalid input raises `ValidationError` with the relevant identity or condition. Memory allocation failures remain standard C++ allocation exceptions. Plan construction itself does not validate; validate at input boundaries, and the writer validates before serialization. Direct address queries assume unambiguous IDs from a validated plan.

The writer API is `write_coff(const ExportPlan&)` in [`include/diffzilla/coff.hpp`](../../include/diffzilla/coff.hpp). It validates and preflights the complete output, then returns an owned byte vector. It has no filesystem side effects and never patches input buffers. A thrown exception returns no object. Applications that later save this buffer must handle file publication separately.

The writer emits little-endian i386 COFF with a zero timestamp and no optional header. Its version is 8 for ordinary objects and 9 for objects with weak externals. Sections sort by original RVA and explicit symbols by known original RVA, including undefined symbols that have one. Stable IDs break ties after COMDAT key priority. Symbols without an RVA follow in stable-ID order. Relocations sort by field offset and ID. Section symbols and their auxiliary records precede explicit symbols. Relocation indices include auxiliary slots. Raw blocks and the symbol table align to four-byte file boundaries. The section characteristics carry the section's own alignment.

Code, read-only data, writable data and BSS receive their own COFF flags. The BSS section header and auxiliary record give its logical size. Its raw-data pointer is zero and it has no payload. Repeated section names are valid. Long names and slash-prefixed section names use the string table. Exact eight-byte inline names need no terminator.

DIR32 (`0x0006`) and REL32 (`0x0014`) store the signed byte addend in the four-byte field. The linker adds the target VA for DIR32. REL32 also subtracts the field VA plus four. Undefined externals have section number and value zero. Defined symbols use section-relative offsets and their local or external binding. Function symbols use COFF type `0x20`. A defined external function with a known extent gets an 18-byte auxiliary record with `TotalSize` and the next defined external function's raw index, when one exists. Weak externals have an auxiliary record with their fallback's raw index and search characteristic. All counts and joins use raw slots, including auxiliary records.

The writer supports up to 32,767 sections and 65,535 relocations per section. File offsets, section lengths, string-table lengths and symbol counts use 32 bits. Decimal string-table offsets for section names use at most seven digits. Output uses ordinary COFF and COMDAT `ANY`, with explicit target IDs. A failed emission throws an exception.

`emit_coff` returns the bytes, writer version and exact section and symbol indices from serialization. Section indices start at one. Symbol indices start at zero and include auxiliary slots. The native [project layer](../reference/project-format.md) handles image identity, module allocation, evidence, opaque types and editable references.

## Public value types and calls

The public interfaces are in the `diffzilla` namespace. `StableId` is an opaque `std::string`; `Rva` contains a `std::uint32_t`. IDs are unique within each plan record family. Names and RVAs never substitute for target IDs.

| Value | Fields and ownership |
|---|---|
| `Section` | `id`, linkage `name`, `original_rva`, `alignment`, `kind`, owned `storage`, `comdat` |
| `InitializedData` / `UninitializedData` | Owned byte vector / unsigned 64-bit logical size; BSS requires the latter, other kinds the former |
| `Symbol` | `id`, linkage `name`, local/external `binding`, data/function `kind`, location variant, optional established function `size` |
| `DefinedSymbol` | Exact `section_id` and unsigned 64-bit section-relative `offset` |
| `UndefinedSymbol` | Optional original RVA or fixed absolute value |
| `WeakUndefinedSymbol` | Exact fallback symbol ID and search characteristic |
| `CommonSymbol` | Public representation with size, but rejected by this writer subset |
| `Relocation` | `id`, `source_section_id`, section-relative field `offset`, `kind`, exact `target_symbol_id` or `target_section_id`, signed `addend` |
| `ExportPlan` | Owns input records and fold sources and exposes const spans |
| `CoffArtifact` | Owned `bytes`, section and symbol records, and writer version |

`SectionKind` is `Code`, `ReadOnlyData`, `Data`, `Bss`; `SymbolBinding` is `Local`/`External`; `SymbolKind` is `Data`/`Function`; `RelocationKind` is `Dir32`/`Rel32`. Section alignment must be a power of two from 1 through 8192. Kind/storage disagreement, missing/duplicate IDs, malformed names, invalid offsets and unsupported enum values raise `ValidationError`.

| Call | Result and boundary |
|---|---|
| `section_size(section)` | Initialized byte count or uninitialized logical size |
| `validate_plan(plan)` | Validate core input without modifying it or reading files |
| `symbol_rva(plan,id)` | Checked, known original RVA |
| `intended_target(plan,id)` | Validate plan and resolve saved anchor plus signed addend within the 32-bit RVA domain |
| `symbol_target(plan,id)`, `intended_value(plan,id)` | Resolve a symbol or relocation in its original RVA or absolute address domain |
| `rebind_reference(plan,reference_id,target_symbol_id)` | New validated owned plan with the same intended destination and representable signed addend |
| `emit_coff(plan)` | Complete deterministic object plus exact emitted section/explicit-symbol joins |
| `write_coff(plan)` | Byte-only wrapper around the same emission |

The core has no original-image verification, module validation, source evidence, saved-origin digest, persistence, transaction recovery or comparator. Those belong to the [project/package layer](../reference/export-package.md) and [transaction layer](transactions.md). A caller supplying a hand-built plan must validate it at its boundary even though package planning also checks native metadata.

[Documentation index](../index.md) · [README](../../README.md)
