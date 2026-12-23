# Build command-line reference

This page lists the commands that prepare a compiler environment, read compile records and record or replay a build. None of them runs or changes the commands of the desktop build panel, and no `diffzilla` command adds, changes or removes the shared build commands saved in the project. Argument rules and exit statuses shared by all commands are in the [CLI reference](cli.md). The rules of the desktop build panel, toolchain profiles and Developer Studio import are in the [build commands reference](build-commands.md). For isolated type builds, see [`type-build`](diff-types.md#type-builds).

## toolchain-env

```text
diffzilla toolchain-env INSTALL_ROOT --profile msvc5|msvc6|watcom10.5|watcom10.6 [--format text|json]
diffzilla toolchain-env SCRIPT --capture [--arguments TEXT] [--format text|json]
```

Prints the environment variables a compiler needs.

### From a profile

`--profile` derives the variables of a [toolchain profile](build-commands.md#toolchain-profiles) from an install root. It runs nothing.

- **Text output** gives each variable with its directories, `;%NAME%` where the inherited value is appended, the variables removed, and each derived directory that does not exist.
- **JSON** uses schema `diffzilla.toolchain-environment` version 1: the profile, the root, the source of the values, and per variable its entries (`path`, `exists`), `append_inherited` and `removed`.

### From a setup script

`--capture` runs a vendor setup script such as `vcvars32.bat` once, through `cmd.exe` on Windows, and lists the variables it set, changed or removed compared with the same shell without the script. Because it runs the script, it is a separate option from `--profile`.

| Rule | Value |
|---|---|
| Script path | An absolute `.bat` or `.cmd` path. |
| `--arguments TEXT` | Passed after the script name, for example `--arguments x86`. |
| Characters in the path and arguments | Printable ASCII, without `%`, `"`, `^`, `&`, `|`, `<` or `>`. |
| Values read | Must be ASCII. |
| Output | The variables, the script's exit status and what it printed. |
| JSON | Schema `diffzilla.toolchain-environment-capture` version 1. Removed variables are `null`. |

Run it again after the script changes.

## msdev-import

```text
diffzilla msdev-import PROJECT.dsp|EXPORTED.mak [--configuration NAME] [--compile-commands NEW_FILE] [--format text|json]
```

Reads the compile commands of one configuration from a VC5 or VC6 `.dsp` project or its exported `.mak` file, up to 64 MiB. It runs no build. The configuration choice and the option rules are in [Developer Studio import](build-commands.md#developer-studio-import).

- **Text output.** The project, the selected configuration, the number of compile records and skipped sources, a note when the default configuration was not declared, the list of configurations with the selected one marked `*`, and each skipped source with its reason.
- **`--format json`** prints `project`, `configurations`, `configuration`, `configuration_note`, `compile_commands` and `skipped`.
- **Exit status.** 2 for another file extension or format; 1 when the import refuses.

## record-build

```text
diffzilla record-build PROGRAM --real-tools DIR --log NEW_FILE [--arguments TEXT] [--directory DIR]
```

Runs a build and records each compiler, linker, librarian and assembler call.

- **Stand-ins.** On Windows, the command puts copies of `diffzilla-record.exe` first on the child's `PATH` as `cl.exe`, `link.exe`, `lib.exe` and `ml.exe`, for the tools present in `--real-tools DIR`. Install `diffzilla-record.exe` beside `diffzilla.exe`. The stand-in directory is removed when the build ends.
- **Log.** Created at `--log`.
- **Output and status.** The build's output is streamed, and the command returns the build's exit status.
- **`PROGRAM`** is the absolute path of a build program such as `nmake.exe` or `cmd.exe`.
- **`--arguments TEXT`** is split with Microsoft C runtime rules, and each argument is passed separately. Put shell syntax such as `&&` in a batch file and run it with `--arguments '/d /c "build.cmd"'`.
- **Environment.** The build inherits the environment of the shell, with the recording settings added. Run from a prepared shell, or apply a toolchain environment first.
- **Not recorded:** tool calls by absolute path, which bypass the stand-ins. Run MSDEV with `/USEENV`, so that it takes `PATH` from the environment and finds the stand-ins.

### Manual setup

To record without `record-build`, put the stand-ins in a separate directory first on `PATH`, and set:

| Variable | Value |
|---|---|
| `DIFFZILLA_RECORD_LOG` | The absolute path of the log. |
| `DIFFZILLA_RECORD_REAL` | The absolute directory of the real tools. |

A missing setting, an unsupported tool name, or a path back to the stand-in exits with 9009 before the tool starts.

### Log records

Each call appends one `diffzilla.tool-invocation` version 1 JSON line.

- **Contents:** the real tool, the working directory, the raw command tail, the parsed arguments, the response files, the environment and the exit code.
- **Response files.** The stand-in reads command-line `@file` arguments before the tool starts: UTF-16LE when the file has a byte-order mark, otherwise the Windows ANSI code page. The record gives an error in place of the text for files that cannot be read and files larger than 4 MiB.
- **Environment variables read:** `CL`, `_CL_`, `INCLUDE`, `LIB`, `LIBPATH`, `LINK`, `_LINK_`, `ML`, `_ML_` and `PATH`. Unset variables are null.

## record-log

```text
diffzilla record-log LOG [--compile-commands NEW_FILE] [--batch NEW_FILE.cmd] [--makefile NEW_FILE.mak] [--cmake NEW_DIR] [--format text|json]
```

Reads a log from [`record-build`](#record-build) and reports each call. It can also write compile records and replay scripts.

- **Parsing.** Response text and tool-option variables are parsed with Microsoft C runtime quoting rules. The tool's variables decide whether environment options go before or after the command-line options.
- **Skipped calls.** The report gives a reason for each one, including failed calls and calls with nested or unread response files.
- **Compile records.** A successful `cl` or `ml` call gives one compile database entry per source. The object path comes from `/Fo` or the source stem.
- **Link and lib.** The report gives the expanded arguments, the inputs in command order and `/OUT:` when present.
- **Implicit link.** A `cl` call without `/c` reports its implicit link as a note.
- **JSON** uses schema `diffzilla.recorded-build` version 1.

| Option | Writes |
|---|---|
| `--compile-commands NEW_FILE` | A new `compile_commands.json` with the compile records, for [compile record import](build-commands.md#compile-record-import). It does not contain the recorded environment. |
| `--batch NEW_FILE.cmd` | A script that replays the build without diffzilla. |
| `--makefile NEW_FILE.mak` | An NMAKE makefile with one rule per successful call. The path must be absolute. |
| `--cmake NEW_DIR` | A new directory with the same rules as a `CMakeLists.txt`. |

### Batch replay

- **Each successful call, in order,** changes to its recorded directory, sets its recorded variables, and runs its recorded real tool with its recorded command line.
- **Failure.** The script stops with the first failing tool's status.
- **Response files.** Each response file read during recording is written beside the script as `NAME.INVOCATION.N.rsp`, and the command line uses that copy, so temporary files that the build deleted are not needed.
- **Failed calls** are left in as comments.
- **`PATH`.** The recorded `PATH` still starts with the stand-in directory, which no longer exists by then.

### Makefile replay

- **Rules.** Each rule's target is the call's output (`/Fo`, the source's object name, or `/OUT:`). Its step is a `NAME.INVOCATION.cmd` script beside the makefile that does what the batch script does for that call.
- **Compile prerequisites.** A compile depends on its source and, for C and C++, on the existing headers that an `#include` scan finds through the recorded `/I` directories and `INCLUDE` (not with `/X`). The scan ignores conditionals, so it can list more headers than the compile reads.
- **Archive and link prerequisites.** Their inputs that exist as files or that another rule builds. A library found through `LIB` is not a prerequisite.
- **Inference rules.** `.SUFFIXES:` clears the NMAKE inference rules.
- **Order.** The steps and response files are written first, and the makefile last.

### CMake replay

- **Rules.** One `add_custom_command` per call, and a `replay` target, built by default, that depends on every output. The steps are `replay.INVOCATION.cmd`.
- **Languages.** The project enables none, so configuring it needs no compiler.
- **Visual Studio generators.** A new build tree runs every step again once, and the MSBuild up-to-date check ignores outputs under `%TEMP%`.

### Replay refusals

| Option | Refuses |
|---|---|
| All replay options | An existing script or response file. A response file that was not read. A file name with characters other than letters, digits, `-`, `_` and `.`. Directories, variables or command lines that a batch file cannot pass on unchanged: control characters, or a double quote in a directory or tool path. |
| `--makefile`, `--cmake` | A call with several outputs or none. Two calls that build the same file. More than 200,000 files read by the include scan. |
| `--cmake` | A path that contains `;`. |

[CLI reference](cli.md) · [Build commands reference](build-commands.md) · [Documentation index](../index.md)
