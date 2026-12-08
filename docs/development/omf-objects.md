# OMF objects

diffzilla reads flat 32-bit OMF objects wherever it reads COFF objects, so that assembler output can be compared without a conversion step. The first version covers what Turbo Assembler's flat-model output uses. This page records what is supported, why the reader is split in two, and what Borland and Watcom compilers would need later.

The format is described by the *Tool Interface Standard Relocatable Object Module Format 1.1*.

## Structure

An object takes this path:

1. `parse_coff` ([diff_coff.cpp](../../src/diff_coff.cpp)) checks the first byte. `0x80` or `0x82` is an OMF module header; i386 COFF starts with `0x4c`, bigobj with `0x00`. Every caller gets OMF support through this one check.
2. `omf::read_module` ([omf_records.cpp](../../src/omf_records.cpp)) decodes the records. It knows the format and nothing about comparison. It counts every record type and comment class it sees, including those it doesn't decode.
3. `read_omf_object` ([diff_omf.cpp](../../src/diff_omf.cpp)) maps the module onto the `Section`, `Symbol` and `Relocation` model that comparisons read. It refuses, by name, anything the model can't represent.
4. `parse_coff` finishes both formats the same way: incoming addresses, the hash and debug types.

Refusing matters more here than in most parsers. A dropped fixup would compare as a byte difference, and a dropped symbol as an unbuilt function, so a partly read object would give believable wrong scores.

## How a module maps onto the model

| OMF | Model | Notes |
|---|---|---|
| Segment | Section, plus an anchor symbol | The name is used as written, such as `_TEXT`. Class `CODE`, `DATA`, `CONST` or `BSS` sets the storage. |
| `LEDATA`, `LIDATA` | `Object::bytes` | OMF scatters and repeats section data, so the sections are rebuilt in memory. `raw_bytes()` and the hash still cover the file as it is on disk. Unwritten bytes read as zero. |
| `PUBDEF` | Defined symbol with no size | A public in a code segment counts as a function. |
| `EXTDEF` | Undefined external | |
| `FIXUPP`, 32-bit offset, FLAT frame | DIR32 relocation | |

Four consequences:

- **Sizes.** OMF records no symbol sizes or types, so a symbol ends at the next public name in its segment. Its extent is `Inferred`, and the comparison reports it as unconfirmed. Storage analysis uses that bound for routines with inline jump tables: if control flow and padding account for every byte up to it, the routine gets a checked layout. A routine without tables is still unconfirmed, because nothing shows that the next public really is its end.
- **Alignment.** An assembler's `ALIGN` between instructions decodes as code in the image too, so only a gap right before inline data counts as storage. Otherwise those bytes would be rows on one side only.
- **Section offsets.** `Section::raw_offset` indexes the rebuilt sections and isn't a file offset. `Object::sections_in_file()` is false, and mask bindings don't offer file offsets for these objects.
- **Field contents.** Each relocated field is rewritten to contain the relocation's addend, as a COFF assembler would have written it, so later code reads both formats the same way.

## Segment references

Most fixups in assembler output refer to a segment and an offset, not a symbol. A comparison matches names, and the image side has names, so `_DATA+4` would read as a difference from `_dwDiffTable`.

The reader therefore looks in the same module for the last public name at or below that offset, and uses that name and the remaining offset as the target. If no public name qualifies, or the offset is past the end of the segment, the reference still points at the segment's anchor symbol.

This doesn't prove identity between files. It only reads the module's own statement of what lies at an offset, in the same way a linker does.

## Not supported yet

Each of these refuses the object with a message naming the feature. The record reader already reports all of them.

| Feature | Refused as | What supporting it takes |
|---|---|---|
| Self-relative fixups | `self-relative fixups` | Map to REL32. Confirm the stored value against a real object first, because the assemblers sampled so far emit none. |
| Other fixup sizes | `fixups other than 32-bit offsets` | Needs a real use. The model has no 16-bit or segment-base expressions that compare. |
| Frames other than FLAT | `fixups without a FLAT frame` | Decide what a `DGROUP` frame means for a flat image. |
| Fixups targeting a group | `fixups that target a group` | Resolve the group to its base. |
| Fixups on `LIDATA` | `fixups on repeated data` | Apply the fixup once per iteration. |
| `COMDAT`, `LINSYM` | `COMDAT records` | Make each COMDAT a section with a selection. Storage analysis then applies to whole-COMDAT functions, which can give confirmed sizes. |
| `COMDEF`, `LCOMDEF` | `communal data records` | Map to `Location::Common`. These number into the external table, so decode them before relying on an external index. |
| `CEXTDEF` | `COMDAT external records` | Decode with COMDAT. |
| `LPUBDEF`, `LEXTDEF` | `local public symbols`, `local external symbols` | Already decoded. Map to class 3 symbols. |
| Weak and lazy externals | `weak externals` | Decode the comment records into `Symbol::weak`. The weak-declaration code reads raw COFF symbol records, so it needs a format check first. |
| 16-bit segments | `16-bit segments` | Out of scope while the tool only reads PE32 images. |
| `BAKPAT`, `NBKPAT`, `ALIAS`, `VERNUM`, `VENDEXT`, other types | By name or number | Add on demand. |

These are read but not used, because they can't change a comparison:

- **`LINNUM` records.** Decoding them into `Symbol::source_lines` would fill Diff's line column.
- **Comment classes other than those above**, such as debug notes and Borland's dependency list.

OMF `.lib` files, which start with `0xf0`, are a different container, and the archive reader doesn't accept them. Their members are OMF modules, so this reader would serve them once the archive reader splits them.

## Borland and Watcom

These compilers write OMF natively, so a project built with them would go through this reader. No objects from either have been tested. What follows comes from knowledge of the formats and needs checking against real output.

**Expected in their objects:** self-relative calls, fixup threads, COMDAT records, `LINNUM`, many unnamed statics, and communal data. Unnamed statics will still point at segment anchors, so those references need a rule of their own, possibly comparing by what the address contains.

**Outside this reader:**

- **Linker maps.** `parse_link_map` reads Microsoft's format. `TLINK32` and `wlink` write their own.
- **Names.** Borland's `@foo$qv` and Watcom's `W?foo$n()v` need demangling, and Watcom's register convention appends an underscore (`foo_`).
- **Generated names.** The rules for `__real@`, `??_C@`, `$SG` and `_$E1` are Microsoft's.
- **Debug information.** Borland and Watcom have their own formats. `read_object_debug_types` reads CodeView, so typed data would be unavailable until they're read.
- **Builds.** Response capture, recorded builds and compiler proof all assume Microsoft tools.

**Suggested order:** get a real object from each compiler, add self-relative fixups and `COMDAT` to the mapping, and then measure what's left. Both compilers can run locally, which lets each new mapping be checked against a real linker's result.

## Tests

`tests/diff_omf_tests.cpp` writes its modules record by record, so no real object is needed. It covers the mapping, name lookup, fixup threads, repeated data, every named refusal, limits and 20,000 corrupted inputs.

Those tests only show that the reader agrees with its author's reading of the specification, so a change to the mapping should also be checked against a real conversion. VC6's `LIB` converts OMF to COFF and warns `LNK4033`; the Visual Studio 2022 `lib.exe` refuses OMF with `LNK1107`, so the check can't be part of the regular test run. To compare the reader's view of an object with that conversion:

```
LIB /MACHINE:IX86 /OUT:object.lib object.obj
LIB /EXTRACT:object.obj /OUT:object.coff.obj object.lib
diffzilla_diff_omf_tests --same-as-converted object.obj object.coff.obj
```

It compares section sizes, storage, alignment and bytes, every relocation's offset, type and final destination, and each symbol's location, value and class. The conversion doesn't mark OMF publics as functions, so that one difference is expected and isn't reported.
