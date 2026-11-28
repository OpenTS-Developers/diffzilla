# Contributing

Distinguish original observations, reviewed ownership, symbol knowledge and accepted references. Changes to persistence or export must preserve stable identities and explicit relocation targets and addends.

## Build and verify

Start with the [development guides](docs/index.md#develop). Read [building](docs/development/building.md) and [testing](docs/development/testing.md). The primary development target is Windows x64 with C++20; the GUI and MCP adapter are optional components with explicitly supplied dependencies. Public tests use source-generated inputs.

For behavior changes:

- Add focused synthetic regression cases before broad refactoring.
- Test Debug and Release configurations relevant to the change.
- Preserve GUI-off/native builds and optional-component boundaries.
- Check exact-byte navigation, reference decisions, stale-state guards and publication outcomes when changing editor workflows.
- Independently verify emitted object structure/relocations; matching two frontends is not an independent correctness proof.
- Report executed tests and capability skips accurately. Never execute a generated PE as part of a mapping test.

## Source and documentation rules

Read and write text explicitly as UTF-8. Preserve each existing file's CRLF or LF line endings. In Python, use `encoding="utf-8"` and `newline=""`; in PowerShell, pass `-Encoding utf8` to text file cmdlets. Do not round-trip text through the Windows system code page. Run `python tools/check_text_encoding.py` before committing text changes.

- Do not add original executables, proprietary game assets/objects/SDKs, disassembler databases, credentials, personal data, environments or build/proof output.
- Curated documentation illustrations must use synthetic inputs, exclude personal paths, and explain what the real UI shows. Keep raw capture logs outside tracked source.
- Write user docs around tasks and check statements against the implementation.
- Match surrounding C++/Python naming and idioms; preserve dependency license and provenance notices.
- For GUI changes, follow the [design guide](docs/development/design-guide.md). It covers tokens, colour meanings, shared components, tooltip wording and how to add a theme.
- Avoid unrelated edits, silent mutation retries or weakening input/ownership/path checks to make a fixture pass.

Project/image bytes remain separate from mapping metadata. Changes to native storage versions, import semantics or supported formats need explicit design and compatibility coverage.

## Licensing

Application source is [MIT licensed](LICENSE). Vendored dependencies and optional Qt/runtime components have their own terms and notices. Do not assume the application license grants rights to third-party code, external inputs or binary dependencies.

Public publication, releases and redistribution require an explicit review of the chosen source tree, dependency terms and packaged artifacts.
