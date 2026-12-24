# Rebuilding when a source file changes

The build panel can run your approved command each time you save a source file or a header it includes. The build runs while you are still in your editor, and the workspace reads the new object when you switch back to diffzilla (see [Check the result after a build](build-from-workspace.md#check-the-result-after-a-build)).

Before you start: set up a command in the [build panel](build-from-workspace.md). Only an approved command runs: if the command came from a settings file and hasn't run on this machine yet, turning the option on asks about it first.

## Turn on the trigger

1. In the build panel, turn on **Build when a source file changes**.
2. Wait while the panel scans the includes. The status then says how many files it watches, in how many folders.
3. Edit and save a source file. The build starts, and its output begins with the file that started it.

The option is off each time the panel opens. What it watches depends on the command:

- **Build one object** (or **This object only**): the open object's source and the headers it may include. A change builds that object.
- **Build everything**, when it is what **Build** runs: every object that has a source path in the project settings. A change runs **Build everything**, such as an NMAKE or MSDEV build, and that build decides what to rebuild.

The panel searches for headers beside the including file and the source, then in `INCLUDE`, then in the source folder. A header given relative to the source folder, such as `"project/unit.h"` or `<shared.h>`, is found that way. A command line gives no compiler options, so `/I` folders in it aren't searched.

The scan also counts includes inside `#if` blocks and block comments, so a few extra files may be watched. It watches the places where a new header would hide the one in use: creating `x.h` beside the source, where the search looks first, counts as a change.

## What starts a build

The panel waits until the watched folders have been quiet for 750 ms, then runs the command the usual way. Other files in those folders start nothing, including the objects and PDBs the build itself writes. If a build is already running, the change waits and the command runs again when that build exits, even if you changed the file back in the meantime, because the compiler may have read the other version. After each build the panel scans the includes again, and a header that you edited during the build is built even if that build was the first to include it.

A file that is saved without a change starts nothing. This also covers a build that writes one of its own headers again with the same text.

In two cases the trigger does something else:

- **An `#include` uses a macro.** Some inputs are then unknown, and the status says so. A changed C or C++ file that no object reads still runs the command, and the output notes that the change may not affect it.
- **Folder notifications were lost.** The command runs once, since any watched file may have changed.

## When a build waits

If files change during several builds in a row, the next builds wait longer: 5 seconds after the last build at first, then 10, 20 and at most 30. The first four builds don't wait, so a few saves during builds are built as usual. The status gives the changed file and the time of the next build. **Build** starts it at once.

The waiting build always reads the newest text of your files. The waits end once a build finishes and no file has changed during it.

If this happens without edits of yours, the build itself writes one of the watched files, such as a header with a build number or the time. Let it write that file only when its text changes.

If another build uses the project or the folder under **Run in**, the change waits too, and the panel tries again every 5 seconds.

## When the trigger stops

The trigger stops when the command, the open object, its paths or its approval change, when the source paths or the source root in the project settings change, and when you forget approvals. Other mapping edits don't stop it. A change made while the mapping is busy runs once the mapping is ready again.

It watches up to 256 folders. Links and other aliases aren't resolved, so a file you edit through another spelling of its path isn't seen. The [source-change trigger rules](../reference/build-commands.md#source-change-trigger) list the limits.

[Building from the comparison workspace](build-from-workspace.md) · [Comparing objects and symbols](compare-objects.md) · [Documentation index](../index.md)
