# Saved VC6 diff-loop fixture

These freestanding C sources use no SDK headers or CRT. `tools/verify_vc6_diff_loop.py` combines them with `../diff-coff-storage/switch.c`, compiles both `/O2` and `/Od`, links a private inspection-only PE and derives the mapping from those exact build outputs. Generated objects and images are never checked in or executed.

The fixture exercises several COMDAT functions, a loop with conditional branches, external references with nonzero addends, initialized data and common BSS across five translation units. A mapping-name error and repair exercise the saved CLI workflow. Eleven scopes per variant must complete; the ordinary-data extent and unreviewed original switch-storage cases stay explicitly recorded as incomplete. See the development testing guide for invocation and acceptance limits.

Pass the built `diffzilla_diff_incremental_tests` as `--incremental-driver` to add seeded retained/full input comparisons, deep history replay and alias/decorated-reference lifetime checks for each compiler variant. The report keeps this coverage separate from the still-unproved GUI, fold/layout and large-mapping gates.

Pass both `--comparison-driver` (the built `diffzilla_diff_objdiff_compare`) and `--objdiff` (an absolute trusted objdiff 3.8.3 executable) to compare the ten code functions per variant with the reference. The supplied-object mode keeps the original artifacts unchanged, records raw scores/rows and checks an explicit expected verdict. A negative control asks for a difference between equal artifacts and must fail. BSS remains covered by the native geometry checks.

Raw parity and categorized policy differences are separate results. A trailing-filler category requires identical captured bytes, complete native comparison, independent bounded unreachable-gap evidence covering the entire shortened tail, identical paired body rows and the exact deletion-only reference penalty. It changes no native extent, score or byte. Unexpected body differences and unknown tails still fail.
