# Historical diff-toolchain observations

The probes use the adjacent `probe.cpp` and `entry.c` as inputs. The collector inspects the generated images without executing them. The adjacent JSON files identify the compiler and linker binaries by hash.

## Reproduce

Run `tools/probe_diff_toolchain.py` from the repository with explicit absolute `--compiler`, `--linker`, `--dumpbin` paths, one `--bin-dir` per required tool/DLL directory, a new `--out` directory, and `--profile msvc5` or `msvc6`. The runner uses a private copy of these sources in that output directory. It clears inherited `CL`, `_CL_`, `LINK`, `_LINK_`, `INCLUDE`, `LIB` and `LIBPATH`; no headers or libraries are needed for the fixture compiles and freestanding links. The separately inspected `LIBCMT.LIB` is found next to the selected compiler installation, never linked into a runnable fixture.

The runner records complete commands, tool hashes, source hashes, per-object primary symbols/auxiliaries/relocations and raw dumpbin logs in `observations.json` and its directory. It also produces portable `summary.json`. The two `*-observed.json` files here are those summaries, recorded by the final `vc5-final`/`vc6-final` runs under ignored `build/diff-p0/`. The two `*-grouped.json` files hold grouped-section facts that `tools/probe_grouped_sections.py` derived from the `observations.json` of later `vc5-grouped-v2`/`vc6-grouped-v2` runs. Those runs used the same collector and reproduced the pinned summaries except for the research PDB prefix. Each file names the collector, observation and deriver hashes. The collector itself stays unchanged because weak-link evidence pins its hash. The numbered earlier runs there retain intermediate probe controls and are not the pinned fixtures.

`tests/diff_toolchain_probe_tests.py` checks the pinned summaries without invoking historical tools. Its `--evidence FILE` mode checks a freshly generated summary. Negative controls corrupt weak search semantics to ensure this is not a fixture-presence check.

## Tool identities and commands

- VC5 banner: **11.00.7022**; VC6 banner: **12.00.8168**.
- Each JSON records SHA-256 of CL, C1, C1XX, C2, LINK and LIBCMT (including VC6's `C2.DLL`, not an assumed `C2.EXE`). Raw observations also identify the independent modern dumpbin used for corroborating symbols and disassembly.
- Common compile flags: `/nologo /c /W3 /GX /GR /Gy /Zl` and private `/Fo` and `/Fd` outputs.
- Variants: `/Od`, `/O1`, `/O2`, `/O2 /Z7`, `/O2 /Zd`, `/O2 /DPROBE_ARRAY_DELETE`, `/Od /GF`, `/O2 /Zi`.
- `entry.c` uses `/Od /Zl`; links use `/nodefaultlib /entry:entry /subsystem:console /fixed /base:0x400000`. Three links use the same output name, adding only `/MAP` or `/DEBUG /MAP` for the research controls. Each output is retained before the next link.

## Findings

| Question | Observed in both toolchains unless stated otherwise |
|---|---|
| Scalar/vector deleting destructor | The ordinary case has weak `??_EBase@@UAEPAXI@Z` with search characteristic **2** and fallback `??_GBase@@UAEPAXI@Z`. The array-construction control (`new Base[2]` plus `delete[]`) instead defines a real `??_E` and has no weak record for it. A `delete[]` call alone did not force this change in the earlier control. |
| Grouped sections | Every variant has exactly one `.CRT$XCU` contribution: 4 bytes, 4-byte alignment, characteristics `0xC0300040` (initialized, read/write data), no COMDAT selection and one DIR32 to its `_$E…` initializer. RTTI records use COMDAT-any (2) `.rdata$r` contributions of 24, 5, 16 and 20 bytes. Only the array-construction control adds associative (5) `.text$x` (calling `___CxxFrameHandler`) and `.xdata$x`. The `$` suffix exists only in the object; the linked image shows the merged base section. |
| SEH list relocation | Direct DIR32 (6) fields target **`__except_list`**. Modern dumpbin disassembly shows the FS-qualified operands. The selected LIBCMT symbol tables contain an **ABS 0** external definition, as well as references from other members. This confirms this fixture pattern, not every FS access. |
| Float literals | VC6 emits `__real@8@3fffa000000000000000` for stored double 1.25 (`000000000000f43f`) and `__real@4@3fffa000000000000000` for float 1.25 (`0000a03f`), alongside 0.1 and zero names. **VC5 uses numbered `$T…` symbols in this fixture, not `__real@`**. A profile cannot assume the VC6 scheme for VC5. |
| User-named constant | `named_ratio` remains a distinct data symbol; the fixture takes its address. Do not classify it as a float literal from its value or an x87 load. |
| String pooling | `/Od` gives `$SG…` labels. `/O1`, `/O2` and explicit `/Od /GF` give `??_C@` names, including separate embedded-NUL and wide strings. Source `"a\0b"` has meaningful bytes after the first NUL. |
| Generated static guard | This fixture names the guard `_$S5$S255` in VC5 and `_$S5` in VC6. Do not impose a single modern guard spelling. Initializers use `_$E…`. |
| Debug records | `/Z7` produces `.debug$S` and `.debug$T` with leading signature **2** on their root contribution. Subsequent associative `.debug$S` contributions begin with a record, not another root signature. **`/Zi` also produces a `.debug$T` contribution with signature 2 here**, so “types only with /Z7” is not a valid reader assumption. Complete type dependency on the PDB is not established by that signature. |
| Optimized metadata relocations | Optimized objects contain `.debug$F` and **DIR32NB (7)** even without `/Z7`. Debug objects also use SECTION (10) and SECREL (11). A code-only reader must preserve these instead of rejecting the object. |
| CodeView records (`*-codeview.json`) | Derived by `tools/probe_codeview.py` from the same runs' `z7.obj`/`zi.obj`. Both toolchains use CodeView 5 records with 32-bit type indices: data symbols are `S_LDATA32_ST` (0x1007) and `S_GDATA32_ST` (0x1008), each with SECREL and SECTION relocations to its COFF definition; types include `LF_STRUCTURE_ST` (0x1005), `LF_ARRAY_ST` (0x1003, VC5), `LF_POINTER` (0x1002) and `LF_MODIFIER` (0x1001), with forward references resolved by name. `/Z7` types are object-local; `/Zi` `.debug$T` holds only `LF_TYPESERVER` (0x16) naming the PDB, so only primitive types have sizes there. Sizes: `Record` 16, `const double` 8, `Constructed` 4, the static-local guard byte 1. |
| `/Zd` (`*-lines.json`) | Produces COFF line records (21 for this fixture), derived by `tools/probe_lines.py` from the same runs' `zd.obj`. Each function's COMDAT section starts its line records with an entry whose line is 0 and whose address is the function's symbol-table index. The function's auxiliary record names its `.bf` symbol, whose auxiliary line (offset 4) is the line of the definition. Later entries hold a section offset and a line relative to that `.bf` line; `seh_probe` has records at 0x26, 0x39, 0x4a and 0x59 for lines 37, 39, 38 and 39. Records are not sorted by line. `.lf` holds the record count and `.ef` the function size. Both toolchains emit the same records here. `diffzilla_diff_coff_tests --lines zd.obj` prints the records the native reader attributes; for both pinned objects they equal these facts. |
| `/Z7` neutrality | The normalized non-debug section/payload/relocation tuples differ between `/O2` and `/O2 /Z7` for this fixture in **both** toolchains. No code-neutrality guarantee is justified. This does not change the real-build policy: never add flags to the real build for the diff. |
| Fixed RTTI records | `??_R1` = 24, `??_R3` = 16, `??_R4` = 20 in the single-base fixture. Type descriptor = 19 here. **The `??_R2` section is 5 bytes for one four-byte base pointer**, not an unconditional count × 4 section extent. Preserve that distinction; do not trim the extra byte as an ABI guarantee. |
| `/MAP` | In the paired same-output-name controls, adding `/MAP` produced byte-identical images (`map_difference_ranges = []`) in both runs. This is narrow evidence, not permission to change another project's link. |
| `/DEBUG` | Changes the linked image. Both linkers produce a **Microsoft C/C++ program database 2.00** prefix. Installed DbgHelp's ability to read these PDBs has not been tested. |

## Still gated

The corpus does not yet establish special floating-point cases (NaN payloads, infinity, signed zero canonicalization and source precision collapsing to stored precision), full `??_C@` hash reconstruction, multiple-inheritance RTTI geometry, all weak search modes or a strong definition in another archive, PCH/debug dependency replay, resource compiler behavior beyond the recorded resource-only controls, historical import selection/order, or installed DbgHelp support. These must remain unavailable or provisional until their focused fixtures exist. Pattern recognition alone must not install native evidence or enable a bulk fix.

The local raw evidence is reproducible but is not a distributable Microsoft toolchain. Only source and portable observations are tracked.

## Import-library metadata

The four *-import-library.json fixtures record synthetic LIB outputs for VC5,
VC6 default, VC6 /LINK50COMPAT and current MSVC. Named ProbeOne and ordinal
ProbeOrdinal are emitted for fixture.dll, fixture.extra.dll and fixture.ocx.
Every descriptor has a DIR32NB Name field and storage-class 104 records whose
values are characteristics. VC5/VC6 descriptor members have 224-byte optional
headers; the recorded current MSVC member has none. DLL extensions remain
distinct even when descriptor symbols share a stem.

Run tools/probe_import_libraries.py with explicit absolute --librarian,
--dumpbin and required --bin-dir paths, a new absolute --out directory, and
--profile msvc5, msvc6 or msvc2022. Add --link50compat for the VC6 compatibility
control. It records tool/collector hashes, DEF hashes, archive/member facts
and raw dumpbin logs. Only authored synthetic inputs are compiled into import
metadata; no generated output is executed.

Derive path-free facts with tests/import_library_probe_tests.py --record
OBSERVATIONS_JSON --out FACTS_JSON. Its default mode checks the four pinned
fact files and negative controls without requiring historical tools. Tool
hashes identify these exact installations, not every release/service pack.
Raw proof outputs remain in ignored import-probe-*-final directories.

## Resource compiler and payload order

The three *-resources.json files record two resource-only DLL controls per
installed toolchain. RC banners are 5.00.1472.1 (VC5), 5.00.1641.1 (VC6), and
10.0.10011.16384 (the selected current SDK). Tool hashes identify the exact
installations. Three declarations are reversed with the same IDs and payloads.
RES record order and linked payload placement follow those declarations; the
PE lookup tree and keyed bytes remain unchanged in these controls.

Run tools/probe_resource_toolchain.py with explicit absolute --rc, --linker,
--native-checker and a new --out directory, plus --profile and any required
--bin-dir. The checker is the Release or Debug diffzilla_pe_resources_probe_tests
test target. Its --check IMAGE FACTS path validates an independently decoded
TSV; --compare LEFT RIGHT exposes the separate native conclusions. Generated
DLLs are parsed as data and never executed or passed to resource-loading APIs.

The collector records source, tools, environment-helper, native-checker and
collector hashes. tests/resource_toolchain_probe_tests.py --record observations.json
--out facts.json derives path-free facts; its default mode validates all three
fixtures without installed historical tools. Raw evidence is in ignored
resource-probe-*-final directories. These controls establish neither every RC
option/editor behavior nor a unique original RC or complete link order.

The native RES reader also replays `resource-files.json`, a source-only hex
capture of the same six synthetic compiler outputs. Each case is pinned to its
existing RC-source/RES hash and the complete portable observation-file hash.
`tests/resource_file_toolchain_tests.py` independently decodes physical order,
identifiers, fixed header fields and payload hashes before invoking the native
reader probe. No historical compiler or executable/resource loading is needed.
