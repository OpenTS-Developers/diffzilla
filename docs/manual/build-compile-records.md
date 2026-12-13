# Filling a command from compile records

A `compile_commands.json` file lists the compile line of each source file in your build. diffzilla reads it in two places: **Build > Build types…** picks the record of the open object to build its types, and you can copy a record's compile line into a build command.

If your build is a Developer Studio project, or it passes options in response files, make the file first (see [Get a compile database from your build](#get-a-compile-database-from-your-build)).

## Use a compile line as a build command

1. Open `compile_commands.json` in a text editor and find the record for one object.
2. Copy its compile line into **Build one object** in **Build commands** (see [Building from the comparison workspace](build-from-workspace.md#the-build-commands-window)).
3. Replace the parts that change per object with placeholders, such as `{source}` for the source file and `{object}` for the `/Fo` output.
4. Check the preview line for a few objects with **Preview for**, then save.

The database doesn't record the compiler's environment. Add the VC5 or VC6 variables under **Environment**, or start the command with the setup script (see [Setting up the build environment](build-environment.md)).

## Pick a record for a type build

**Build > Build types…** on the **Symbol** page asks for a `compile_commands.json` file and shows its records.

1. Narrow the list: filter by source file or declared output, or by an option such as `/Od`.
2. Select a row to see its original arguments, and choose the configuration with the compiler options you need.

The file is read and matched in the background. Cancel the loading dialog to stop. The picker shows the open object's resolved source and object paths and compares the paths each record declares with them. When it can compare all of them, it offers **Only matching object paths**. If only the source matches, or a path can't be resolved, the full list is still shown.

Repeated records are listed separately, even when they have the same source and output. A matching path doesn't prove which configuration built an earlier object, so check the options yourself.

## Records the picker can't use

The picker shows every record, but you can't select some of them:

- **Shell syntax.** A `command` string that uses `&`, `|`, `<`, `>` or `^` outside quotes, or doubles a quote inside quotes.
- **Response files.** A record that passes options in an `@file`. Record the build instead and use the expanded record (see below).

The [compile record rules](../reference/build-commands.md#compile-record-import) give the full list and how a `command` string is split.

## Get a compile database from your build

Some builds don't write `compile_commands.json`, or write one that refers to response files:

- **A Developer Studio project.** `diffzilla msdev-import` reads a VC5 or VC6 `.dsp` file, or the `.mak` file it exports, and writes the compile commands for one configuration. It doesn't run a build.
- **MSDEV response files.** MSDEV writes each compile's options to a temporary response file and deletes it once the compiler has run, so the command can't be replayed later. `diffzilla record-build` runs the build with stand-ins that read each response file before the real tool starts. `diffzilla record-log` then turns the log into compile records with the response files written out in full.

The steps are in [Prepare compile records for the build panel](script-command-line.md#prepare-compile-records-for-the-build-panel).

## From the command line

`msdev-import`, `record-build` and `record-log` write `compile_commands.json`. Their options are in the [CLI reference](../reference/cli.md), and the Developer Studio rules are in [Developer Studio import](../reference/build-commands.md#developer-studio-import).

[Building from the comparison workspace](build-from-workspace.md) · [Sharing build commands with the project](build-shared-commands.md) · [Documentation index](../index.md)
