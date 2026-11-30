# diffzilla

**Map code and data, compare rebuilt output, and export objects.**

diffzilla is a Windows desktop app and command-line tool for decompilation projects. Use it when you rebuild a 32-bit Windows program (a PE32/x86 executable) from source and want to see which parts of your build match the original. You map the original's functions, data and references to the objects built from your source, then compare them.

- **Map** code, read-only data, writable data and BSS in the desktop editor. Label known addresses from a CSV names list.
- **Compare objects:** instructions, data bytes and relocations against your rebuilt objects. Inspect data fields with the CodeView type information that is available.
- **Compare executables:** the original against your rebuilt executable. Add a linker MAP and object inputs to compare mapped symbols and units.
- **Export** mapped code and data as i386 COFF objects, with symbols, relocations and a package of mapping metadata.

A mapping is saved as a [revision 2 project](docs/reference/project-format.md) of UTF-8 TOML and CSV files. The original executable and your build outputs are separate files.

![The Symbol page compares the original function on the left with the rebuilt object on the right. Changed instructions are marked in the rows.](docs/images/comparison-symbol.png)

## Where to start

1. Build diffzilla with the [Windows x64 build guide](docs/development/building.md). It covers the CLI, the Qt desktop app and the optional service. Turn on `DIFFZILLA_BUILD_GUI` to build the desktop app.
2. Follow [Getting started](docs/manual/getting-started.md), which takes you from the original executable to your first object comparison.
3. Browse the [documentation index](docs/index.md) for the rest of the manual and reference. For scripted workflows, see the [command-line guide](docs/manual/script-command-line.md).

## Development

[Contributing](CONTRIBUTING.md) · [Architecture](docs/development/architecture.md) · [Supported formats](docs/reference/supported-formats.md) · [Changelog](CHANGELOG.md)

## License

Application source is [MIT licensed](LICENSE). Vendored dependencies and the optional Qt runtime have separate notices under [third_party/](third_party/).
