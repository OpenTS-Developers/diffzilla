# diffzilla

**Map code and data, compare rebuilt output, and export objects.**

diffzilla helps you work on a Windows decompilation project. Start with the original PE32/x86 executable and map its functions, data and references to the objects built from your source.

- Map code, read-only data, writable data and BSS in the desktop editor. Use a CSV names list to label known addresses.
- Compare instructions, data bytes and relocations against rebuilt objects. Inspect data fields using available CodeView type information.
- Compare the original and rebuilt executables. Add a linker MAP and object inputs to compare mapped symbols and units.
- Export mapped code and data as i386 COFF objects with symbols, relocations and a package of mapping metadata.

Save mappings as [revision 2 projects](docs/reference/project-format.md) in UTF-8 TOML and CSV. The original executable and build outputs are separate files.

## Get started

The [Windows x64 build guide](docs/development/building.md) covers the CLI, Qt desktop app and optional service. Enable `DIFFZILLA_BUILD_GUI` for the [desktop walkthrough](docs/manual/getting-started.md), which takes you from the original executable to your first object comparison.

Use the [command-line guide](docs/manual/command-line.md) for scripted workflows or browse the [manual and reference](docs/index.md).

![The Symbol page compares the original function on the left with the rebuilt object on the right. Changed instructions are marked in the rows.](docs/images/comparison-symbol.png)

## Development

[Contributing](CONTRIBUTING.md) · [Architecture](docs/development/architecture.md) · [Supported formats](docs/reference/supported-formats.md) · [Changelog](CHANGELOG.md)

## License

Application source is [MIT licensed](LICENSE). Vendored dependencies and the optional Qt runtime have separate notices under [third_party/](third_party/).
