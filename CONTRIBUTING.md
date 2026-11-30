# Contributing

diffzilla records several kinds of fact, and code must not mix them: what the original executable shows, ownership that someone reviewed, what is known about symbols, and references that were accepted. A change to persistence or export must preserve stable identities, and the saved relocation targets and addends.

## Build and verify

Start with the [development guides](docs/index.md#develop), then read [Building](docs/development/building.md) and [Testing](docs/development/testing.md). The primary development target is Windows x64 with C++20. The GUI and the MCP adapter are optional components, and you supply their dependencies yourself. Public tests use source-generated inputs.

For a change in behaviour:

- Add focused synthetic regression cases before a broad refactoring.
- Test the Debug and Release configurations that the change affects.
- Do not break builds with the GUI off or native-only builds, or the boundaries of optional components.
- When you change editor workflows, check navigation to exact bytes, reference decisions, the guards against stale state, and what publication produces.
- Check the structure and relocations of emitted objects with a separate implementation. Two frontends that agree with each other do not prove that either is correct.
- Report which tests ran and which were skipped because a capability was missing. Never run a generated PE as part of a mapping test.

## Source rules

Read and write text as UTF-8, and say so in the code. Do not change a file's CRLF or LF line endings. In Python, use `encoding="utf-8"` and `newline=""`. In PowerShell, pass `-Encoding utf8` to text file cmdlets. Do not round-trip text through the Windows system code page. Run `python tools/check_text_encoding.py` before you commit text changes.

- Do not add original executables, proprietary game assets, objects or SDKs, disassembler databases, credentials, personal data, environments, or build or proof output.
- Match the naming and idioms of the surrounding C++ and Python code. Do not remove dependency licence and provenance notices.
- For GUI changes, follow the [design guide](docs/development/design-guide.md). It covers tokens, colour meanings, shared components, tooltip wording and how to add a theme.
- Avoid unrelated edits. Do not retry a failed change silently, and do not weaken input, ownership or path checks to make a fixture pass.

Project and image bytes are separate from mapping metadata. A change to native storage versions, import semantics or supported formats needs its own design and compatibility coverage.

## Documentation rules

Follow the [docs style guide](docs/development/docs-style.md).

- Write user docs around tasks, and check every statement against the implementation.
- Illustrations in the docs must use synthetic inputs, contain no personal paths, and explain what the real UI shows. Do not add the raw logs of a screenshot run to tracked source.

## Licensing

Application source is [MIT licensed](LICENSE). Vendored dependencies and the optional Qt and runtime components have their own terms and notices. Do not assume that the application licence grants rights to third-party code, external inputs or binary dependencies.

A public publication, release or redistribution needs a review of the chosen source tree, the dependency terms and the packaged files first.
