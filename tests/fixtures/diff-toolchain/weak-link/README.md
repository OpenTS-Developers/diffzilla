# Weak-external linker controls

These records cover the installed LINK 5.00.7022 and LINK 6.00.8447 toolsets,
with their corresponding LIB executables. The collector first checks a
compiler-generated object for the weak deleting-destructor symbol
`??_EBase@@UAEPAXI@Z` with fallback `??_GBase@@UAEPAXI@Z`, type 0x20,
storage class 105 and search mode 2.

The actual link inputs are small synthetic COFF objects made by
tools/probe_weak_link.py. Their CALL/RET and MOV/RET bytes distinguish which
definition the linker chose. They are not compiler-generated destructor bodies.
Search modes 1 and 3 are explicit linker controls, not newly observed compiler
output. Generated images are parsed as data and never executed.

Each profile has 32 outcomes: 22 successful images with inspected CALL
destinations and 10 expected linker refusals. Direct strong definitions win in
all three modes. A strong archive member is extracted by the weak reference
itself only under mode 2. Pulling that member through its companion symbol
selects the strong body under modes 2 and 3, but produces a duplicate-definition
error under mode 1. The fallback must still resolve when a direct strong
definition exists. A local-only fallback is not sufficient in these controls.

A weak declaration is therefore not an unconditional name alias. An archive
index and a set of symbol names do not establish its link result.

## Reproduce

Supply absolute tool and DLL-directory paths, an object containing the compiler's
weak record, and a new output directory. For example, from the checkout root:

    python -B tools/probe_weak_link.py --profile msvc6 --linker "C:/Toolchain/VC98/Bin/LINK.EXE" --librarian "C:/Toolchain/VC98/Bin/LIB.EXE" --bin-dir "C:/Toolchain/VC98/Bin" --bin-dir "C:/Toolchain/Common/MSDev98/Bin" --reference-object "C:/Generated/vc6/od.obj" --out build/weak-msvc6-new

The collector never changes a real project's command, flags or link order.
It clears inherited compiler/linker option variables, uses private temporary
storage, checks collector/helper/tool/reference identities and records commands
and raw logs only in that new directory. It requires no SDK or original game
image. It refuses an existing output directory.

Only observed.json is curated here. It has no machine paths or environment
values. Images, objects, archives, maps and raw logs stay outside tracked source.

The portable weak_link_probe CTest validates both records, recipe/helper hashes,
negative evidence controls, COFF primary/auxiliary joins, bounded PE inspection
and native reader admission of all eleven synthetic objects. It runs without
legacy tools. Structural COFF admission is separate from successful linking;
the deliberately failing local-fallback control remains readable as raw input.

See [weak-external records](../../../../docs/reference/project-format.md#weak-external-storage-feature).


## Native core emitter controls

The msvc5-native-core-observed.json and msvc6-native-core-observed.json records
cover actual output from the core writer profile 9. There are 12 controls per
linker: function/data weak primaries, search modes 1/2/3, and defined/external
fallbacks. Independent ordinary provider objects satisfy external fallbacks.

All 24 links succeed. File-backed CALL/load inspection agrees with exact MAP
publics and the fallback marker. MAP timestamps match the image header.
The collector rejects six corrupted image/MAP controls per case (144 total).
No generated image is executed. These are basic fallback controls, separate
from the earlier strong/archive-resolution corpus.

To recollect, build diffzilla_coff_weak_tests, supply absolute host-driver, LINK
and DLL-directory paths, and choose a new private output directory:

    python -B tools/probe_native_weak_coff.py --profile msvc6 --driver "C:/Build/Release/diffzilla_coff_weak_tests.exe" --linker "C:/Toolchain/VC98/Bin/LINK.EXE" --bin-dir "C:/Toolchain/VC98/Bin" --bin-dir "C:/Toolchain/Common/MSDev98/Bin" --out build/native-weak-msvc6-new

Only path-free observations are retained here. The portable
native_weak_core_probe check reconstructs current inputs, validates their exact
hashes and the observer recipe, and rejects contradictory observation records.
Producer source hashes identify the recorded run; current output equality is
checked independently. The observer hashes and the two producer path keys were
updated for a rename of the product word without a new run. The producer hash
values still describe the files as they were at the recorded run. Default tests
need no historical linker.
