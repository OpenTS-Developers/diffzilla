# Compare linked executables

Use your project's real linked output with its required compiler and linker
options. This page describes the CLI; the [Linked exe page](linked-diff.md) of
the comparison workspace also compares against the applied or the saved mapping. Both read PE32/i386 files as data
and run neither file.

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --format json
```

The standalone `-` form needs no mapping. A saved project verifies that the
original matches its image identity and supplies its saved masks. Unsaved mapper
edits are not included.

The report lists raw file identity, same-RVA PE representation identity,
masked file identity and symbolic scores separately. Without `--map`, the
capability is **raw-only**. A supplied MAP adds **incomplete** symbol/group evidence; symbolic scores use the mapped symbol or unit selections below. Timestamp and
stack-reserve differences have named header fields. The PE records add named
fields for the Rich header entries, the DOS stub, the debug directory and its
CodeView PDB identity, base relocation blocks by page and the overlay, so a
relink that differs only in its PDB age reads as `Debug[0].CodeView.Age: 0x00000001 vs
0x00000002`. Other content remains covered by raw byte ranges. A same-RVA
match is not a claim of runtime loader equivalence.

## List what stands between you and a byte-identical file

```text
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --all --format todo
```

`--format todo` prints what to fix and accounts for every other byte. Only a
raw file that matches byte for byte reads `byte-identical`; masks don't change
that verdict. Each differing byte lands in one class, and the report prints how
many it classified out of the raw difference:

| Class | Meaning |
| --- | --- |
| shifted | Equal once realigned; an earlier cause moved it. |
| moved address | A relocated field that points to the paired symbol. |
| fill | Padding between pieces. |
| follows layout | Header, directory or table contents that follow from the layout. |
| masked | A rule or mask you turned on hides it. |
| cause | A listed item accounts for it. |
| not proved | Nothing here can say whether the address is right. |
| unexplained | No rule claimed it. These bytes are listed by address. |

The list groups causes: what moves things in address order (a size change, extra
or unmapped code, code out of order, a changed gap, something missing), code that
differs at the same size, data that differs, imports and link settings. A size
change is one item, and everything it pushes along stays out of the list. Fields
that aren't proved have their own group and don't count as things to fix.
Runtime and library code is listed apart from your own objects.

Without a MAP or input list the report still classifies what it can and leaves
the rest unexplained.

A symbol pairs by name, except for numbered names such as `$T1`, whose numbers say
nothing across a build. Between symbols, code with no mapping realigns by content:
matching stretches of at least 16 bytes place it, and a moved address counts as
right if both ends hold the same or mostly the same content. Those two rules read
the bytes themselves, so treat them as evidence rather than proof.

## Inspect imports

Text and JSON reports include captured normal/delay DLL groups, names or
ordinals, hints, lookup/IAT RVAs and raw values. JSON preserves raw name bytes
in hex and lossless ASCII escapes. Bound or aliased address storage can leave
an import identity unknown even when its IAT address and value are available.

Independent order flags distinguish DLL grouping/order, lookup order, hints,
physical IAT order, IAT slot RVAs, raw IAT words and descriptor fields.
Declared IAT geometry/words and combined normal/delay order are separate.
JSON flags use `true`, `false` or `null` for same, different or unknown.
Import evidence is independent of masks, raw identity gates and symbol scores.
It adds no whole-image symbolic matching capability.

`--row-limit` limits each side's displayed import records, with a separate
4 MiB accounting bound per side. Counts and order findings describe the full
capture. Malformed or limited components include diagnostics; raw comparison
remains available. See [supported PE imports](../reference/supported-formats.md#pe-imports)
for import formats and declaration limits.

## Add a MAP from the real link

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --format json
```

The MAP must match the rebuilt executable's COFF timestamp and preferred base.
Inconsistent entry/segment addresses refuse; masks cannot override these checks. The entry check accepts verified bounded relative jump chains used by the selected VC6 incremental linker. Unanchored entry segments remain unknown.
The current reader supports the MS LINK PE32 dialect, including the recorded
VC5/VC6 formats. It never changes your build flags.

## Use a MAP from a variant link

If your real build writes no MAP, link the same objects with the same options a
second time, adding `/MAP` and writing into a separate directory. Leave the real
build unchanged. The variant's MAP has the variant's timestamp, so name the
variant image and the PE rules under which it must equal the real executable:

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map variant/rebuilt.map --variant-exe variant/rebuilt.exe --mask-rules coff_timestamp --format json
```

```text
real link      rebuilt.exe          no MAP
variant link   variant/rebuilt.exe  variant/rebuilt.map    (same objects, options + /MAP)
check          variant == real outside the selected rules  ->  MAP describes rebuilt.exe
```

The comparison refuses the MAP unless both images have the same geometry and
the same bytes outside the selected rules, applied at the same offsets on both
sides. Listed masks never take part in this check. The MAP timestamp is then
checked against the variant. The report's `link_map.variant` records the variant
image hash, its timestamp, the rules and the excluded byte count.

With VC5 and VC6 LINK, a plain link differs from its `/MAP` variant only in the
COFF timestamp, so `coff_timestamp` is enough. A variant linked with other
inputs, another object order or other options is refused. Debug and incremental
links can differ in more than the timestamp; VC5 `/DEBUG /INCREMENTAL:YES`
disables incremental linking when `/MAP` is added. Select broader rules only
when you know which bytes legitimately differ.

The report lists public/static names, raw object provenance, point locations,
unknown lines and declared group coverage. Duplicate names/addresses remain
separate records. Unanchored groups and symbol extents stay unknown. Group
coverage gives no matching-byte credit. A timestamp match does not prove that an
external executable/MAP/object set came from the same completed build.

Capability is **incomplete** with MAP input. Symbolic normalization still needs
linked object relocations and extent evidence. All three raw identity results
and `--require` gates remain independent of these missing facts. MAP origin
paths are inspection text; the tool does not open those objects automatically.

## Check the objects used for the link

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --format json
```

Create a JSON manifest with `schema` set to `diffzilla.link-inputs`,
`schema_version` set to the integer `1`, and a nonempty `inputs` array.

```json
{
  "schema": "diffzilla.link-inputs",
  "schema_version": 1,
  "inputs": [
    {"id": "module", "map_object": "module.obj", "path": "build/module.obj"},
    {"id": "helper", "map_object": "runtime.lib:helper.obj",
     "path": "build/runtime.lib", "member": "helper.obj"}
  ]
}
```

Each input needs a unique `id`, a `path`, and the exact, case-sensitive MAP origin
in `map_object`. For raw origin bytes that cannot be written as UTF-8, use
`map_object_hex` with two hex digits per byte in place of `map_object`. Paths
can be absolute or relative to the manifest directory. For an archive, set
`member` to the exact member name or `id:IDENTITY`. If several members have
the same name, select by ID. The optional `unit` binds the input to an exact
comparison-unit ID. The tool reads only the listed objects and archive members.

Optional root keys `map_sha256` and `image_sha256` pin the MAP and rebuilt
executable. An input's `object_sha256` pins the object bytes, including when
the object is an archive member. `container_sha256` pins the full archive and
requires `member`. Each hash uses 64 lowercase hex digits.

Use `"map_lines": [42, 57]` to select specific public or static symbol rows
by their 1-based line numbers in the MAP. This requires `map_sha256`. Each row
must have the input's exact origin, and a row can only be claimed once.

The reader rejects unknown and duplicate JSON keys and caps nesting at depth 8.
Each `map_lines` list allows 1 to 4,096 entries. Reading the manifest and its
inputs uses a shared memory budget.

On the Linked exe page, **Prepare objects list** on the **To do**, **Objects** or **Code / data** tab does this for you: it writes the list beside the MAP, never over an earlier one, and starts using it. To do it from the command line, let the project fill in what it already knows:

```text
diffzilla link-inputs PROJECT --map rebuilt.map --rebuilt-root build --library-root lib --out inputs.json
```

A relink that takes a library instead of a reference object lists its members
in the MAP as `LIB:member.obj`. When the module has a [library record](diffing.md#library-code),
the draft points that origin at the member of the recorded archive and binds it
to the library module's unit. Without a record, the draft finds the member in
the archive by its file name and writes the name the archive stores, which can
include the path LIB was given, and binds it to the unit with the member's file
name (or, if several units have it, the one in a folder named after the archive).
Ordinary objects bind to the unit with the same object file name, and the path
comes from `diff.toml` when it gives one for that unit. Without `--library-root`,
an archive is looked for in the rebuilt root, its parent and the MAP's folder.
Anything the project cannot bind or find is reported and left out. Give the CRT library too (for VC5/VC6 `LIBC.lib`): its members define
absolute symbols such as `__except_list` that the MAP does not list. See the [CLI reference](../reference/cli.md#native-commands).

The report places uniquely anchored sections, compares their literal bytes and
checks DIR32/REL32 fields. ABS zero stays an absolute value, including one
another input defines, such as `__except_list` from the CRT. A field that points to
a public COMDAT whose copy in its own object the linker discarded (selection
any, same size, exact match or largest) takes the address of the one MAP public
of that name, the copy the linker kept (`selected-comdat-copy`).

A section the MAP doesn't list, such as exception tables and file statics, is
placed from the fields that name it. Every field in a placed section says where
its target ended up, so when all of them agree on one address and the section's
non-zero bytes are there, it takes that address (`field-placed-section`). Placed
sections lend their fields in turn, which is how a function reaches its exception
stub and the stub reaches its tables. This is weaker evidence than a MAP line, so
it has its own name in the report, along with counts of sections placed this way,
of sections whose fields disagreed and of sections whose bytes weren't there. A
section whose public name the MAP lists is never placed this way, and neither is
reserved storage such as `.bss`, which has no bytes to check.

Unplaced/ambiguous sections, static targets nothing places, and weak/unsupported
expressions stay visible. The manifest can pin
hashes and select exact MAP lines for ambiguous origins.

These are checks of the provided inputs against the rebuilt image. They add no
original matching credit by themselves. A selected symbolic comparison is described below. Parent raw
identity gates keep their meaning. Masks do not hide object-equation failures.
A mismatch may also expose an unsupported linker transform or stale build set.

## Compare a mapped symbol

```text
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --link-input unit --symbol SYMBOL_ID --fail-under 100 --format json
```

Choose the exact manifest input ID with `--link-input`. Use `--unit` when the
mapping needs an explicit comparison unit, and `--base-symbol` to choose a
specific rebuilt linkage name. Saved manual pairs and project comparison
checkboxes also apply. The tool compares the mapped original bytes with the
actual executable bytes, using independently sized COFF definitions and verified
linked relocations. Original and rebuilt addresses can move without becoming
code differences.

A verified zero-addend jump path can account for an incremental entry or two
import stubs using the same declared IAT slot. Its raw relocation word remains
visible, and `thunk_fields` counts it separately from direct equation matches.
Other named entries, distinct IAT slots and unresolved paths prevent this
normalization.

The result shows strict/code-only scores, data statistics, relocation findings
and the selected symbol's RVA delta. Unknown extents, ambiguous placement, stale
objects and unresolved linker transformations stay incomplete. Ordinary data
without an independent rebuilt extent can show 100% observed bytes but cannot
pass a threshold. Masks cannot make a failed object equation complete.

`--score strict|code-only` selects the score for `--fail-under`. A missed threshold
or incomplete/unconfirmed result returns exit 3. Combining a threshold with a
raw `--require` needs both to pass. No selected score establishes whole-image
symbolic coverage; capability remains **incomplete**.

## Compare mapped units

Add an exact `unit` ID to each manifest input, independently of its `id`:

```json
{"id":"compiler-output","unit":"unit-id","map_object":"unit.obj","path":"build/unit.obj"}
```

```text
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --all --format json
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --unit UNIT --fail-under 100
```

The collection uses saved pairs, criteria, ignores, fold routing and record/data
statistics. Missing unit bindings remain incomplete; IDs and filenames do not
imply ownership. It reads actual executable bytes and counts shared physical data
tails once. `--type-pdb-map CSV` selects PDBs by exact unit ID (`unit,pdb` header);
project defaults also apply. A refused type selection remains incomplete.

Scores and thresholds cover mapped definitions. The original-section inventory
also shows unmapped, unexamined and unresolved bytes. A scoped 100% score does
not establish whole-image symbolic coverage or raw identity. `--require` provides
its independent gate. The default reports counts without instruction rows;
`--row-limit` adds bounded detail.

## Exclude reviewed differences

Use saved project masks or supply an explicit native-column listed-mask CSV:

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --mask-file masks.csv
```

The external file replaces project masks for this invocation. It is not imported
or saved. Masks must name the original image hash, coordinate and side. Global
file masks use executable offsets; global RVA masks translate through each
side's file backing. Unit-specific object masks, symbol anchors and post-link
patch masks cannot apply without the evidence needed to resolve them. Their
status remains visible. Use `--masks off` to inspect raw differences without
applying listed exclusions.

With captured linked objects and a project, symbol masks can refer to neighboring
symbols, data views, folded members or emitted occurrences. The two sides resolve
their own addresses. Use a member or emission ID when a canonical folded body has
several linked placements. Ambiguous pairings, missing placement and unavailable
backing remain explicit; a mask cannot establish them. Unsized anchors do not
establish object extents, and BSS masks cannot exclude fabricated byte contents.
The whole-file result requires an unambiguous symbol location on each side.
Use a unit or emission ID when a canonical body has several linked locations.
A saved project resolves original symbol locations without a MAP. Rebuilt
locations need explicitly bound inputs. Whole-file resolution uses the current
row's base choice local and reports missing or ambiguous anchors.

A masked match means only that the files match outside exclusions. Both raw
results remain available. Excluding every byte gives no identity result and
cannot pass a gate.

## Exclude selected PE metadata

All PE rules default to off. Select each category independently:

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --mask-rules coff_timestamp,debug_timestamps,debug_data --require masked-file
```

The names are `coff_timestamp`, `checksum`, `resource_timestamps`,
`debug_timestamps`, `debug_data`, `coff_symbols`, `rich_header`, `header_slack`,
`section_padding`, `overlay` and `certificates`. Each file uses its own metadata
locations; these are not offsets copied from the other image. Raw results and
header differences remain visible. Rules affect the whole-file masked result,
not symbol scores, source boundaries, mapping records or exported objects.

A rule exceeding `masks.confirmation_bytes` is reported as
`confirmation-required` with its proposed spans. Use
`--confirm-large-rules NAME,...` to acknowledge specific enabled rules for this
invocation. `--mask-rules` replaces the saved selection and clears saved
acknowledgments. `none` clears either list. `--masks off` disables both listed
and rule exclusions without changing the saved choices.

Save defaults in the project's `diff.toml`:

```toml
schema_version = 1
[masks.rules]
coff_timestamp = true
debug_timestamps = true
debug_data = true
confirmed_large = ["debug_data"]
```

The report lists every rule's state, detected/applied byte counts and ranges for
each side. Invalid or conflicting metadata leaves that rule unapplied on that
side; another valid rule or listed mask can still cover overlapping bytes.
Check those findings before interpreting a masked match. Category counts can
overlap; the physical union is counted once. Selecting `debug_data` does not
select `debug_timestamps`. Broad overlay and section-tail exclusions are explicit
reporting choices, not proof that the bytes are unused. Reproducible-build stamps
can be hashes rather than times; no rule is enabled automatically.

The [Linked exe page](linked-diff.md#select-masks-and-comparison-criteria)
exposes each rule independently and shows per-side findings and proposals.

## Require a particular identity

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --require raw-file
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --mask-file masks.csv --require masked-file
```

`--require` accepts `raw-file`, `raw-image` or `masked-file`. A failed or unavailable
identity returns exit 3. Without `--require`, a completed comparison returns 0
even when the files differ. Argument errors return 2 and input/output failures
return 1. Percentage thresholds and symbolic score options require a selected mapped
symbol or mapped-unit collection.

Use `--row-limit 0..8192` to limit the output differences. The report still counts every difference.
`--report NEW_FILE` writes the same output printed to stdout and refuses
an existing destination. It does not change mapping, executable or mask files.

Symbolic scores cover selected mapped symbols and units. Linked comparison does not resolve every linker selection or thunk in the image.
