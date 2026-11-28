# VC6 switch-label observation

`switch.c` is freestanding synthetic input. Objects are inspected, never executed or checked in. `vc6-observed.json` records the exact installed compiler hash, source hash and observed `/O2` and `/Od` output. These facts describe this compiler build, not all MSVC versions.

Compile with the common flags in the JSON plus the variant flag and a private `/Fo` output. Clear inherited compiler/linker flags and use a configured VC6 environment. Inspect with `dumpbin /symbols /relocations /disasm`. The optimized artifact uses six case labels and one table label with COFF storage class 6, and `mov edi, edi` between the reachable code and table. The unoptimized table is unaligned and has no intervening filler.

The portable native `diff_coff_storage` controls generate equivalent label/section-anchor forms. For local historical replay, pass both compiled object paths to `diffzilla_diff_coff_storage_tests`; it checks the independent layout, function-relative local expressions, six unchanged external calls and complete self-comparison. Generated artifacts stay in ignored build output.
