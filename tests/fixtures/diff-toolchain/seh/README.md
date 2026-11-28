# Focused VC5/VC6 absolute-reference evidence

`natural.cpp` compiles SEH read/finally and C++ EH functions under `/Od`, `/O1`, `/O2`, and `/O2 /Oy-`, with `/GX /Gy /Zl`. `controls.cpp` separately emits explicit symbolic and numeric PUSH/POP assembler controls. Generated objects are inspected, never executed.

The selected VC5 11.00.7022 produces 28 compiler-generated MOV fields; VC6 12.00.8168 produces 26. Both CRT symbol dumps establish `__except_list` as ABS zero. Every natural field is four-byte DIR32 to the undefined external `__except_list`, with zero addend.

The symbolic assembler controls produce four PUSH and four POP relocations per toolchain. Numeric PUSH/POP and `fs:[18h]` controls have no `__except_list` relocation. These controls prove encodings and the need to review candidates. They do not establish automatic compiler-generated PUSH/POP discovery, which remains disabled.

Run `tools/probe_diff_toolchain.py --seh-only` with the same explicit compiler/linker/dumpbin/bin-directory arguments as the parent corpus and a fresh output directory. Portable summaries contain source/tool hashes, object symbols, relocation facts and exact instruction fields. Raw logs and generated objects stay under ignored build output. `tests/seh_toolchain_probe_tests.py` checks the portable summaries without Microsoft tools.

`isolated.cpp` names the confirmed MOV operands explicitly in a bounded naked function. It emits all four supported MOV encodings, permitting complete native and stock-objdiff acceptance without relying on EH storage classification. These are assembler acceptance controls; `natural.cpp` remains the evidence for automatic compiler SEH discovery. Full natural SEH bodies can score 100% strict while the independent storage reader conservatively reports incomplete EH classification.

The bounded acceptance function places five reachable NOPs before RET, ending at a 32-byte boundary. This avoids compiler-added unreachable tail padding and requires an actual 100% stock score, with no trailing-filler exception.
