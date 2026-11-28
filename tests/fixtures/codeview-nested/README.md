# Nested CodeView sanity input

Compile only in a new private output directory with the selected VC5 or VC6
compiler, cleared inherited compiler options/include paths, and `/c /Z7 /Zl`.
A separate `/c /Zi /Zl` trial writes its own private type-server PDB.
Redirect `/Fo`, `/Fd` and `/Fp` into that directory. Never execute the object.

The default 32-bit VC5/VC6 layout has `Outer` size 24: lead at 0, inner at 4,
choice at 12, pointer at 16 and values at 20. Inner is eight bytes, with count at
0 and tag at 4. Choice is four bytes and both alternatives start at zero.
Thus root-relative descendants are inner.count at 4, inner.tag at 8, and both
choice.integer and choice.real at 12. The pointer does not expand the object
again; values remains one array field. Padding bytes remain raw comparison bytes.

`diffzilla_diff_codeview_tests --dump OBJ` prints FIELD and NESTED records for manual
or scripted inspection. For `/Zi`, pass the separately captured PDB as a final
argument: `diffzilla_diff_codeview_tests --dump OBJ PDB`. `tools/probe_codeview.py` independently reads aggregate
sizes and immediate member layouts from the same COFF bytes. Synthetic malformed,
PDB, cycle and limit cases are authored directly in the normal native suite.

Both modes were checked against installed VC5 11.00.7022 and VC6 12.00.8168.
The native descendants agree with independent aggregate/member records in the
objects, and `/Zi` root layouts and comparison identities also agree with
`tools/probe_pdb_types.py`. This confirms these synthetic records, not complete
build-input provenance or general compiler neutrality.
