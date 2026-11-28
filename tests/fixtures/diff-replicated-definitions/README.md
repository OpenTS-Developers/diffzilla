# Replicated-definition observation inputs

These synthetic C++98 sources exercise a named scalar, an eight-byte array with
embedded NULs, and a class with dynamic initialization and destruction. Units A
and B also initialize unrelated objects. The home unit owns an external
counter, which makes changes to initialization/destruction count observable in
the source. Generated objects are inspected; they must never be executed.

The default header gives each translation unit its own local definitions.
REPLICA_SINGLE instead declares external data and defines it in home.cpp.
This second build is a layout/topology control. It does not establish that
changing a real project to one definition preserves its runtime behavior.

Run tools/probe_replicated_definitions.py with explicit compiler, dumpbin and
support-directory paths, a profile label and a new --out directory. The
collector clears inherited compiler/linker/include/library option variables,
copies only these four sources into the private directory, and records all
commands and tool/source hashes. It builds /Od and /O2 both with explicit /Gy and with their default function-packaging settings. Every command is recorded.
No SDK headers, libraries, linker or generated-image execution are needed.

Full object/dumpbin evidence stays under ignored build output. Portable
observations are tied to the exact tool hashes and source files. COFF section
offsets and available section tails are not original-image addresses or
established object extents. Initializer association must account for combined
functions, other initialized objects, destructor callbacks and any related
exception metadata before an export policy can omit code or slots.
