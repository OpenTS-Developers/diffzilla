# Legacy compiler access observations

These source-generated inputs test file-access tracing with VC5 11.00.7022 and
VC6 12.00.8168. Generated COFF files are inspected as data and never executed.
The C# observation host is built from repository source, separately from the
legacy compiler fixtures. It uses an explicitly selected installed Microsoft
BuildXL tracking SDK; no SDK binaries are stored in the repository.

`tools/probe_type_accesses.py` requires a new `--out` directory. Supply absolute
`--compiler`, repeated optional `--bin-dir`, `--sdk` and `--host-compiler` paths,
plus `--profile msvc5` or `msvc6`. The host compiler is the .NET Framework C#
compiler; the selected SDK must supply its BuildXL managed assemblies and x86/x64
native tracking DLLs. The probe clears inherited compiler options and include/
library paths, keeps logs private and never writes to the compiler installation.
The facts bind the source, collector, host source, compiler, C# compiler and SDK
hashes. They describe these installations only. The collector and host source
pins were updated for a rename of the product word without a new run;
`pins_rebased` records the hashes the recorded run used.

Six controls are recorded for each compiler:

- Baseline reads the source and two nested headers, and reports failed lookups in
  earlier include locations. A spoofed `#line` name is not a physical read.
- Adding an earlier header changes `_probe` from four bytes to eight while all
  previously read input hashes remain equal. Positive hashes alone miss this.
- A missing header produces failed lookups and a nonzero compiler exit.
- With no message semaphores, zero counters do not establish confirmation.
- Injecting an extra message-count discrepancy prevents confirmation.
- A read-only directory listing reports enumeration of `search-first`.

The baseline traced and untraced COFF bytes agree after clearing only the COFF
header timestamp. That observation is limited to these synthetic commands.

The installed SDK reports a negative confirmed-message difference on ordinary
successful runs (VC5 baseline -94; VC6 baseline -75). Its public process factory's
result fields are not used as confirmation: the host creates the semaphores and
queries the process counters after completion. Those queries mutate the counters;
the lost-message control deliberately queries twice. The cause of the ordinary
negative difference remains unresolved, so `transport_confirmed` is false.

Compiler PE imports independently name `mspdb50.dll` or `mspdb60.dll`, but the
baseline successful-read records omit that startup DLL. Neither DLL import names
nor tracing these fixtures establish the full compiler-support closure. Dependency
coverage, compiler-support coverage and Current type provenance all remain false.
The probe has no application execution endpoint and grants no command approval.

`tests/type_access_probe_tests.py` checks these portable facts and their negative
controls without a compiler, the tracking SDK or any generated executable.
Raw records, logs, executable host and objects remain under the private output.
