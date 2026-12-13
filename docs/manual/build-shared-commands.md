# Sharing build commands with the project

A shared build command is saved in the project, so everyone who opens it gets the same **Build all** and **Build one object** commands. Each person still reviews and approves the command on their own machine before it runs.

Before you start: set the source folder, the **Objects folder** and any per-object paths in [Settings](project-settings.md#settings-window). Then open the [build panel](build-from-workspace.md).

## Shared commands dialog

1. In the build panel, expand **Advanced** and choose **Shared commands…**.
2. For **Build all**, **Build one object** or both, turn on **Use a shared command**.
3. Enter the **Program**, the **Run in** folder and the arguments as a JSON array. A relative path starts at the source folder.
4. In the arguments, use placeholders for the parts that change per object:

   | Placeholder | Becomes |
   |---|---|
   | `{object_id}` | The object's stable ID (`{unit}` also works) |
   | `{object_name}` | The object's name (`{unit_name}` also works) |
   | `{source}` | The absolute path of the object's source file |
   | `{object}` | The absolute path of the object file |

   `{{` and `}}` insert one brace.
5. Choose **Apply**, then **File > Save** to write the project.

These edits are part of the mapper's Undo and Redo history. **Apply** changes the open project. Applying never builds anything or approves a command.

Paths in the project use forward slashes and can use `..`. The source folder and objects folder are relative to the project folder. A command's **Run in** folder, and each object's source path, are relative to the source folder. Each object's object path is relative to the objects folder. To use the default object file name of a mapping object, set an **Objects folder** first, or enter the object path yourself.

## Review a shared command

1. Under **Advanced**, choose **Project command**.
2. Choose **Review full project build…** for **Build all**, or **Review object command…** for **Build one object**.
3. If the command uses an object, choose it with **Choose object…**. By default it follows the symbol or emission selected in the mapping.
4. If the program is a bare name, enter its absolute path on this machine.
5. Check the command in the review, then approve and run it.

The review fills in each placeholder inside its own argument. It doesn't split arguments, add options or change their order. The panel labels where the reviewed command came from.

**Choose object…** accepts an object's stable ID or its unique name, from the current project. You don't need an original image, a target symbol or a rebuilt object for it. Clear the choice to follow the mapping selection again. A module with several translation units needs you to choose one of them. The label shows the chosen object's stable ID. The choice also works while you view a saved target or an export package, but it always picks from the current project: a package has no build object, and diffzilla doesn't work out a command from it.

Loading a project doesn't search `PATH` or run the program.

## Shared and local commands

What you change in the review is local to your machine. To change the command for everyone, use **Shared commands…** again. After you review a shared command, **Configure…** opens its review again for the open object; it does not turn it into a local command.

When you open another object, the reviewed **Build one object** command no longer matches it. **Build** then fills in the placeholders for the open object and shows the review. Approving it runs the build. Each object needs its own review. With no object open, the panel shows the command as written and does not build.

Your approval covers the final program, arguments, **Run in** folder and environment. It is cleared when the shared command, the source or objects folder, or the object paths it uses change. Changing masks or display preferences doesn't clear it. Before each build starts, diffzilla checks the resolved paths again, so a folder or program link that now points elsewhere needs a new review. An older shared approval, saved before diffzilla checked these paths, needs one new review to save them.

A build that is already running uses the command you reviewed. A change stops later builds from starting until you review it, and a changed command that is still waiting to start is cancelled.

## From the command line

No `diffzilla` command adds, changes or removes a shared build command, and the MCP service refuses such a change. Use the **Shared commands** dialog in the desktop app. The `[build.all]` and `[build.unit]` tables and their limits are in [shared build proposals](../reference/diff-settings.md#shared-build-proposals).

[Building from the comparison workspace](build-from-workspace.md) · [Rebuilding when a source file changes](build-on-source-change.md) · [Documentation index](../index.md)
