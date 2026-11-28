# VC5 and VC6 response-file observations

`response.c` is synthetic. The two JSON summaries record 46 controlled cases each for the installed VC5 11.00.7022 and VC6 12.00.8168 compilers on Windows with ANSI code page 1251. They include hashes of the compiler components, source, collector and independent COFF reader. Generated objects were inspected and never executed. No generated object, private tool binary, command environment or machine path is included here.

Recollect with `tools/probe_compile_responses.py`, an explicit compiler, its support directories, the matching `--profile msvc5|msvc6` and a new `--out` directory. Raw commands and logs stay in that output directory. Normal tests require no historical compiler. `compile_response_observations.py` checks both summaries, controlled inputs and negative controls; with `--lexer` it also exercises the native byte lexer. Its optional `--compiler`, repeated `--bin-dir`, `--profile` and new `--out` compare native-expanded arguments with actual compiler results. That flattening is a test oracle, not production replay. With `--capture` naming the native graph test driver and `--staged`, it instead uses the staging planner, deletes original response inputs and compares paired compiler outputs in the same directory. Only the ordinary COFF header timestamp is omitted from that byte comparison.

Observed distinctions in both builds:

- Options are processed as CL prefix, structured command arguments, then _CL_ suffix. All three may reference response files. Repeated files retain their order.
- Nested response names and source paths are relative to the command working directory. Windows DOS dot-component normalization precedes link traversal. The configured build-path resolver has a different contract and cannot substitute for compiler path handling.
- Response quoting resets at LF. A CR immediately before LF belongs to that line ending; lone CR is whitespace outside quotes and remains within grouped words. Environment option strings retain quoted CR/LF instead of resetting grouping per line.
- NUL truncates its response text line; the next line continues. DOS EOF stops the response file. Empty grouped words survive. Backslashes, escaped quotes and doubled quotes have distinct effects.
- A BOM is not stripped or interpreted as an encoding declaration. The UTF-8 and UTF-16 test inputs return success while the requested macro stays unset. Exit success alone is insufficient evidence of equivalent options.
- Percent signs and hashes in response filenames are literal. The compiler's `/DNAME#value` interpretation is separate from lexical processing. Comment-looking tokens have no comment syntax.
- A structured `@filename with spaces` argument works. Adding literal quotes to that already-structured argument fails. Non-ASCII names in the tested ANSI code page work.

These are observations of the named builds and code page, not a grammar for every MSVC version, DBCS code page, linker, shell or make tool. For command-line capture, see [recorded builds](../../../../docs/reference/cli.md#recorded-builds).
