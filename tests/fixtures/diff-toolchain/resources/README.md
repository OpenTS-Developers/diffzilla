# VC5 and VC6 PCH and compiler-output observations

The eight C/C++/header inputs in this folder are synthetic and use no platform headers or libraries. The two JSON summaries record 42 controlled cases each for VC5 11.00.7022 and VC6 12.00.8168 on Windows ACP 1251. Generated outputs were inspected and never executed. Only source text, portable commands, diagnostics, emitted integer values and output names/sizes/hashes are retained here. Raw binaries, environments, machine paths and logs stay in the private observation directory.

Run `tools/probe_compile_resources.py` with an explicit `--compiler`, its repeated `--bin-dir` support paths, `--profile msvc5|msvc6` and a new `--out` directory. The collector clears inherited compiler/linker option and include/library variables, then compiles in separate case directories. Header mutations receive timestamps later than all existing outputs to avoid coarse-timestamp ambiguity. Normal tests need no historical compiler: `tests/compile_resource_observations.py` checks the summaries, source/tool identities, semantic outcomes and negative controls.

These observations concern the named compiler builds and fixtures. They are evidence for future adapters, not a complete option grammar or a claim that MSDEV replay, dependency discovery or source-triggered builds is implemented.

| Controlled behavior | Observed result |
|---|---|
| Explicit `/Yc` then `/Yu` | Creator writes the PCH; consumer retains it unchanged. |
| Direct or nested header changed after `/Yc` | `/Yu` succeeds using the old value 41; a fresh non-PCH compile emits 97. A successful exit does not establish current header inputs. |
| `/YX` automatic PCH | Initially creates the PCH, reuses it for another source, and refreshes it after a newer direct or nested header edit. Automatic PCH is potentially a writer. |
| `/Yc` and `/Yu` together | Creation wins in both tested orders. It is not ordinary last-option-wins behavior. |
| `/Y-` before or after `/Yu` | Unknown-option warning D4002; the missing PCH still causes C1083. It does not disable PCH in these builds. |
| Repeated `/Fp` or `/Fo` | Later path wins with D4025. |
| Default named-header PCH | `pch.pch` for the selected `pch.h`. Automatic/default-directory PCH uses `vc50.pch` or `vc60.pch`. |
| `/Fp` or `/Fd` with no extension | Adds `.pch` or `.pdb` in these cases. Directory forms use the profile's default basename. |
| `/Zi` shared PDB | Both unit compiles update the same PDB. Default names differ: `vc50.pdb` versus `vc60.pdb`. |
| `/Z7 /Fd...` | This fixture produces no external PDB. |
| `/Gi` without debug in the C++ fixture | VC5 writes `shared.idb`; VC6 produces no IDB in this case. |
| `/Gm /Zi`, also with explicit PCH | Writes shared IDB and PDB files in both profiles. |
| Browse/listing outputs | `/FR`, `/Fr`, `/FA` and `/Fa` can add outputs; specifying `/Fa` alone enables a listing in this fixture. Directory forms use the source basename. |
| Multiple sources | Directory `/Fo` creates one object per source; a single object-file path is refused with D2036. |
| `/P`, `/E`, `/Zs` | Can succeed without an object. `/P` writes a source-basename `.i` file in the working directory. |
| PDB paths in `CL`, argv and `_CL_` | The suffix environment's path wins in the tested sequence. |

A scheduler must account for shared PCH/PDB/IDB and auxiliary outputs, preserve the exact options and environment, and distinguish a PCH consumer from a possible creator. These fixtures do not establish complete include dependencies, macro equivalence, concurrent writer safety, all incremental/PCH modes, path aliases, mixed C/C++ compatibility or parity with an MSDEV project build.
