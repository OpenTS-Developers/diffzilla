# VC5/VC6 output sharing observations

The fixture is repository-authored C++ without headers or runtime dependencies.
No generated object is executed. The JSON files describe only CL 11.00.7022 and
12.00.8168 on the observed Windows filesystem; they are not universal toolchain
or filesystem guarantees.

Run tools/probe_type_outputs.py with explicit --compiler, --bin-dir, --profile,
--out NEW_DIRECTORY and --facts FILE arguments. The collector hashes itself,
the source and the chosen compiler. Full compiler output remains in --out.
The portable facts contain no compiler-installation or workspace paths.

The /Z7 compile writes the precreated object, browse and listing files without
replacing their file identities. /Fd and /Fp placeholders stay untouched.
A metadata-only file handle does not enforce its apparent share restrictions.
A real read handle sharing reads/writes blocks delete access and permits these
compilers to write. A read handle denying writes or a delete-access handle
prevents compilation. A real read directory handle also blocks delete access;
a metadata-only directory handle does not.

The two-read-handles trial retains an independent metadata object reference,
closes the read guard after the compiler returns, then uses ReOpenFile on that
reference to obtain delete access. It marks the original object for deletion
without reopening its pathname. All five synthetic files are removed. This is
an API-sharing experiment, not a private workspace implementation, a complete
output-isolation proof, dependency coverage or execution approval.

type_output_observations validates the recorded facts and negative controls
without requiring a historical compiler or Windows in CI.

Directory guards must share writes as well as reads. A GENERIC_READ directory
handle with FILE_SHARE_READ alone blocks child rename/publication. Adding
FILE_SHARE_WRITE permits the observed child rename while still blocking delete
access to the directory itself. Input file-content leases retain their stricter
read-only sharing. The response-cache ready-marker regression checks this
publication boundary in addition to the direct directory access check.
