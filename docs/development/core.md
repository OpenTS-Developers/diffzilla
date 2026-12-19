# C++ core model and COFF writer

The core turns an export plan into a deterministic i386 COFF object. The C++ API is declared in [`include/diffzilla/model.hpp`](../../include/diffzilla/model.hpp) and [`include/diffzilla/coff.hpp`](../../include/diffzilla/coff.hpp). The core does not read files or the original image; the [project layer](../reference/project-format.md) prepares the plan.

## Export plans

`ExportPlan` owns sections, symbols, relocations and fold sources, and exposes them as const spans. Rebinding returns a new plan. Callers supply stable IDs as opaque strings, separate from display names and addresses.

Sections tell initialized bytes apart from an uninitialized allocation size. Nonempty physical sections occupy disjoint image ranges. Several symbols can refer to the same section. Derived fold sections identify their group, member and emission, and use original image coordinates without claiming physical ownership. Empty sections may share an RVA. A section's exclusive end may reach 2^32. Defined symbols can sit at that end if the address fits a 32-bit RVA.

## Validation

`validate_plan` checks IDs, names, enums, consistency of storage and kind, alignment, ownership ranges, symbol locations and relocation fields. It rejects the `CommonSymbol` location, local undefined symbols, and addends outside the signed 32-bit range. Relocations use four bytes and may end at a section boundary. Overlapping fields and sources in BSS are rejected. Relocations that target BSS are valid.

Invalid input raises `ValidationError` with the identity or condition involved. Memory allocation failures are still standard C++ allocation exceptions. Building a plan does not validate it: validate at input boundaries. The writer validates before serialization. Direct address queries assume unambiguous IDs from a validated plan.

## COMDAT sections

An initialized physical section with `comdat = true` is emitted as COFF COMDAT `ANY`. It must define one external symbol, at offset zero, and no other. The writer orders that symbol before local labels at the same address. BSS and derived fold sections cannot use COMDAT. A relocation from another section must use the external symbol as its anchor. Relocations within the COMDAT can use local symbols and direct section targets. Relocations to the external anchor still need a signed 32-bit addend.

## COMMON sections

A BSS section with `common = true` is storage that the linker allocates from COMMON symbols. The plan has the section, with its original RVA and size, so that comparisons read the mapped BSS range. `emit_coff` writes no section for it. Each of its symbols becomes an external with section number zero and `DefinedSymbol::common_size` as the value. `validate_plan` requires at least one symbol, and external data symbols only, without a lead, each with a size that fits the section. The symbols cannot overlap, a relocation cannot use the section as its target, and a weak external cannot use one of the symbols as its fallback.

`CoffArtifact` has no entry for such a section. The entries of its symbols have `section_index` zero and the size as `offset`. A consumer that joins artifact records to the plan has to look up `DefinedSymbol::section_id` in the plan for them. The package writer does this for [`common-symbols-v1`](../reference/export-package-features.md#common-symbols-v1).

`detail::check_validated_project` has the rules for the mapping (`common`, `common-filler` and `common-name`). They are diagnostics and not structure rules, so a project that breaks one still loads and can be repaired. Export refuses the errors.

## Undefined and weak symbols

An undefined external can be exported without an original RVA. `symbol_rva` and `intended_target` require a known RVA. `symbol_target`, `intended_value` and rebinding also support known fixed absolute values. An intended-value query for a weak reference evaluates its declared fallback. The linker resolves the emitted weak symbol.

## Rebinding references

`rebind_reference(plan, relocation_id, target_symbol_id)` preserves the current intended target in the input image, and computes the signed byte addend from the new anchor. An end-of-array reference can bind to the array, with an addend equal to its size, even if a neighbouring symbol begins there. A contribution anchor is a symbol in the plan, with a stable ID and a chosen linkage name. Renaming a linkage name does not change identity.

## Writing the object

The writer API is `write_coff(const ExportPlan&)` in `coff.hpp`. It validates and preflights the complete output, then returns an owned byte vector. It has no filesystem side effects and never patches input buffers. A thrown exception returns no object. An application that later saves this buffer handles file publication itself.

`emit_coff` returns the bytes, the writer version, and the section and symbol indices from serialization. Section indices start at one. Symbol indices start at zero and include auxiliary slots.

### Layout

The writer emits little-endian i386 COFF with a zero timestamp and no optional header. Its version is 8 for ordinary objects and 9 for objects with weak externals.

- **Order.** Sections sort by original RVA. Symbols in the plan sort by known original RVA, including undefined symbols that have one. Stable IDs break ties after COMDAT key priority. Symbols without an RVA follow in stable-ID order. COMMON symbols come last, by descending original RVA, because LINK allocates the COMMON symbols of one object from the last to the first. Relocations sort by field offset and ID. Section symbols and their auxiliary records come before the plan's symbols. Relocation indices include auxiliary slots.
- **Alignment.** Raw blocks and the symbol table align to four-byte file boundaries. The section characteristics include the section's own alignment.
- **Sections.** Code, read-only data, writable data and BSS get their own COFF flags. The BSS section header and auxiliary record give its logical size; its raw-data pointer is zero and it has no payload. Repeated section names are valid. Long names and section names that start with a slash use the string table. Inline names that are eight bytes long need no terminator.

### Relocations and symbols

DIR32 (`0x0006`) and REL32 (`0x0014`) store the signed byte addend in the four-byte field. For DIR32, the linker adds the target VA. REL32 also subtracts the field VA plus four.

Undefined externals have section number and value zero. Defined symbols use section-relative offsets and their local or external binding. Function symbols use COFF type `0x20`. A defined external function with a known extent gets an 18-byte auxiliary record with `TotalSize` and, when one exists, the raw index of the next defined external function. Weak externals have an auxiliary record with their fallback's raw index and search characteristic. All counts and joins use raw slots, including auxiliary records.

### Limits

The writer supports up to 32,767 sections and 65,535 relocations per section. File offsets, section lengths, string-table lengths and symbol counts use 32 bits. Decimal string-table offsets for section names use at most seven digits. Output uses ordinary COFF and COMDAT `ANY`, with the target IDs from the plan. A failed emission throws an exception.

## Public value types and calls

The public interfaces are in the `diffzilla` namespace. `StableId` is an opaque `std::string`; `Rva` contains a `std::uint32_t`. IDs are unique within each plan record family. Names and RVAs never replace target IDs.

| Value | Fields and ownership |
|---|---|
| `Section` | `id`, linkage `name`, `original_rva`, `alignment`, `kind`, owned `storage`, `comdat`, `common` |
| `InitializedData` / `UninitializedData` | Owned byte vector / unsigned 64-bit logical size; BSS requires the latter, other kinds the former |
| `Symbol` | `id`, linkage `name`, local/external `binding`, data/function `kind`, location variant, optional confirmed function `size` |
| `DefinedSymbol` | The `section_id`, the unsigned 64-bit section-relative `offset`, and for a COMMON section the `common_size` |
| `UndefinedSymbol` | Optional original RVA or fixed absolute value |
| `WeakUndefinedSymbol` | The fallback symbol ID and search characteristic |
| `CommonSymbol` | Public representation with size, but rejected by this writer subset. COMMON output uses a `Section` with `common = true` |
| `Relocation` | `id`, `source_section_id`, section-relative field `offset`, `kind`, a `target_symbol_id` or `target_section_id`, signed `addend` |
| `ExportPlan` | Owns input records and fold sources and exposes const spans |
| `CoffArtifact` | Owned `bytes`, section and symbol records, and writer version |

`SectionKind` is `Code`, `ReadOnlyData`, `Data`, `Bss`; `SymbolBinding` is `Local`/`External`; `SymbolKind` is `Data`/`Function`; `RelocationKind` is `Dir32`/`Rel32`. Section alignment must be a power of two from 1 through 8192. Disagreement between kind and storage, missing or duplicate IDs, malformed names, invalid offsets and unsupported enum values raise `ValidationError`.

| Call | Result and boundary |
|---|---|
| `section_size(section)` | Initialized byte count or uninitialized logical size |
| `validate_plan(plan)` | Validate core input without modifying it or reading files |
| `symbol_rva(plan,id)` | Checked, known original RVA |
| `intended_target(plan,id)` | Validate plan and resolve saved anchor plus signed addend within the 32-bit RVA domain |
| `symbol_target(plan,id)`, `intended_value(plan,id)` | Resolve a symbol or relocation in its original RVA or absolute address domain |
| `rebind_reference(plan,reference_id,target_symbol_id)` | New validated owned plan with the same intended destination and a representable signed addend |
| `emit_coff(plan)` | Complete deterministic object, plus the indices of the emitted sections and of the plan's symbols |
| `write_coff(plan)` | Byte-only wrapper around the same emission |

## What the core leaves to other layers

The core has no original-image verification, module validation, source evidence, saved-origin digest, persistence, transaction recovery or comparator. Those belong to the [project and package layer](../reference/export-package.md) and the [transaction layer](transactions.md). The native [project layer](../reference/project-format.md) handles image identity, module allocation, evidence, opaque types and editable references. A caller that supplies a hand-built plan must validate it at its boundary, even though package planning also checks native metadata.

[Documentation index](../index.md) · [README](../../README.md)
