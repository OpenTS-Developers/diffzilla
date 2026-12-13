# Sharing build commands with the project

A shared build command is saved in the project's `diff.toml`, so everyone who opens the project gets the same **Build one object** and **Build everything** commands. Each person still sees and approves a command on their own machine before it first runs.

Before you start: set the source folder, the **Objects folder** and any per-object paths in [Settings](project-settings.md#settings-window). Then open the [build panel](build-from-workspace.md).

## Save a command for everyone

1. In the build panel, choose **Set up…**. **Build commands** opens.
2. Enter **Build one object**, **Build everything** or both. Use placeholders for the parts that change per object, such as `{object_id}` or `{source_rel}`, and check the preview line for a few objects with **Preview for**.
3. Leave **Run in** relative, such as `..\build`, so it works on other machines. An absolute path in a shared setting shows **Other people may not have this path.**
4. Under **Save in**, choose **Shared with the project (diff.toml)**.
5. Choose **Save**, then **File > Save** to write the project.

Saving is part of the mapper's Undo and Redo history. It approves the commands you typed on your machine, and builds nothing unless you choose **Save and build**.

Placeholders are filled on each machine at each build, so absolute paths such as `{source}` work for everyone. The saved command keeps the placeholder.

Settings saved under **This machine** win over the shared ones. Saving to Shared removes your machine's build commands that would hide them.

## Give one object its own command

Expand **This object only** in **Build commands**, pick the object in **Preview for**, and enter its command. It runs in place of **Build one object** when that object is built. It is saved in `[units]` with the object, in the file chosen in **Save in**.

## When someone else changes a command

A command that arrives in `diff.toml`, from a pull or a copied project, asks once before it first runs on your machine. The question shows the command as written and the line it becomes for the open object. When the text changes later, it asks again and shows the text you approved before. To approve every command from the settings files at once, choose **Approve all shared commands…** in **Build commands**; it lists each one in full.

An approval covers the command text, not what it runs: a makefile, batch file or script in **Run in** that changes in a pull runs without asking. See [approval](../reference/build-commands.md#approval).

## Commands shared by an earlier version

Projects saved by diffzilla 0.4.3 or earlier can have `[build.all]` and `[build.unit]` tables, each with a program, arguments and a folder. **Build commands** shows them as lines under **Found a command saved by an earlier version**. Choose **Use**, check the line, and **Save**: the new keys are written and the old tables are removed. Until then, nothing changes on disk.

## From the command line

No `diffzilla` command adds, changes or removes a build command, and the MCP service refuses such a change. Use **Build commands** in the desktop app. The `[build]` keys and their limits are in [build settings](../reference/diff-settings.md#build-settings).

[Building from the comparison workspace](build-from-workspace.md) · [Rebuilding when a source file changes](build-on-source-change.md) · [Documentation index](../index.md)
