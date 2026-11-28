# Literal naming observations

The freestanding `probe.cpp` is compiled as data-only research input. Generated COFF is inspected, never linked or executed. Only source and portable observations are tracked; Microsoft tools and outputs stay local.

`tools/probe_diff_literals.py` requires an explicit compiler, support-bin paths and a new output directory. It clears inherited compiler/linker/include/library settings, uses private outputs and temp paths, and records compiler/backend hashes, banner, source/collector/reader hashes, commands and object hashes. Variants are `/Od` and `/O2` with `/nologo /c /W3 /Gy /Zl`, private `/Fo` and `/Fd`. No real project build is changed.

The recorded builds are VC5 11.00.7022, VC6 12.00.8168 and the installed VS2022 x86 compiler (see each banner/hash). Across both variants:

- VC6 emits exact finite IEEE payloads under `__real@4@<80-bit hex>` and `__real@8@<80-bit hex>`. Cases include 0.1, negative values, pi, the next value after one, smallest normal/subnormal and largest finite values.
- The modern compiler uses raw-bit names. It preserves the negative zero in these source-return cases; the older fixtures emitted positive zero. Name checks must follow stored bits, not a universal source-zero rule.
- VC5 uses numbered `$T` records here. The VC6 naming scheme must not be imposed on them.
- User-named float/double records keep their own names, including the historical numbered suffixes.
- The embedded-NUL narrow and wide strings retain bytes after their first NUL. Old empty-string contributions have reserved storage in these observations; an empty byte payload must not be turned into initialized zeros by a reader.

The modern spelling also follows [LLVM's COFF constant-emission implementation](https://github.com/llvm/llvm-project/blob/main/llvm/lib/CodeGen/TargetLoweringObjectFileImpl.cpp#L2015-L2097), which handles integer constants as well as floating-point constants. A raw-bit `__real@` spelling therefore supplies a width/value convention, not a floating-point type proof.

Legacy non-finite spellings, full pooled-string hash validation and general compiler-role/owner discovery remain gated. A matching value name does not prove source intent, immutability or type. The runtime keeps structural conflicts and rejects unsupported formats rather than rounding names to nearby values.
