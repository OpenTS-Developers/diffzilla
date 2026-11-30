# Filling a command from compile records

If your build can write a `compile_commands.json` file, you don't have to type compile lines into diffzilla. The **Review build command** dialog can fill a command from one record in that file, and you then check and approve it like any other command.

Before you start: open the **Review build command** dialog with **Configure…** in the [build panel](build-from-workspace.md). If your build is a Developer Studio project, or it passes options in response files, make the file first (see [Get a compile database from your build](#get-a-compile-database-from-your-build)).

## Import a compile record

1. In the **Review build command** dialog, choose **Import compilation database…** and open your `compile_commands.json`.
2. Narrow the list: filter by source file or declared output, or by an option such as `/Od`.
3. Select a row to see its original arguments, and choose the configuration with the compiler options you need.
4. If the record gives a bare compiler name, such as `cl`, enter the compiler's absolute path.
5. Check the environment. The database doesn't record the compiler's environment (see [Setting up the build environment](build-environment.md)).
6. Approve the command, or save it without running.

The file is read and matched in the background. Cancel the loading dialog to stop the import.

The imported command is a proposal you can edit. It doesn't reproduce the environment your original build ran in.

## Match records to the selected object

When an object of the current project is selected, the picker shows that object's resolved source and object paths. It compares the paths each record declares with them. When it can compare all of them, it offers **Only matching object paths**. If only the source matches, or a path can't be resolved, the full list is still shown.

The object path comes from a path set for that object or from the **Objects folder** in Settings. An export filename alone isn't enough.

Repeated records are listed separately, even when they have the same source and output. A matching path doesn't prove which configuration built an earlier object, so check the options yourself. Some Windows paths can't be matched for certain: paths that lead somewhere different depending on whether links or `..` are resolved first, and case variants of files that haven't been built yet.

Choosing a record doesn't approve anything. In **Object command** mode, you can save the reviewed command for that object after its paths are validated. The command still goes through the review and environment steps.

## Records the picker can't use

The picker shows every record, but you can't select some of them:

- **Shell syntax.** A `command` string that uses `&`, `|`, `<`, `>` or `^` outside quotes, or doubles a quote inside quotes.
- **Response files.** A record that passes options in an `@file`. You can see it, but you can't save or approve it. Record the build instead and import the expanded record (see below).

The [compile record rules](../reference/build-commands.md#compile-record-import) give the full list and how a `command` string is split.

## Get a compile database from your build

Some builds don't write `compile_commands.json`, or write one that the panel can't replay:

- **A Developer Studio project.** `diffzilla msdev-import` reads a VC5 or VC6 `.dsp` file, or the `.mak` file it exports, and writes the compile commands for one configuration. It doesn't run a build.
- **MSDEV response files.** MSDEV writes each compile's options to a temporary response file and deletes it once the compiler has run, so the command can't be replayed later. `diffzilla record-build` runs the build with stand-ins that read each response file before the real tool starts. `diffzilla record-log` then turns the log into compile records with the response files written out in full. Those records refer to no response files, so the panel can use them.

The steps are in [Prepare compile records for the build panel](script-command-line.md#prepare-compile-records-for-the-build-panel).

## From the command line

`msdev-import`, `record-build` and `record-log` write the `compile_commands.json` that this dialog imports. Their options are in the [CLI reference](../reference/cli.md), and the Developer Studio rules are in [Developer Studio import](../reference/build-commands.md#developer-studio-import).

[Building from the comparison workspace](build-from-workspace.md) · [Sharing build commands with the project](build-shared-commands.md) · [Documentation index](../index.md)
