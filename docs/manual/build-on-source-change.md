# Rebuilding when a source file changes

The build panel can run your approved command each time you save a source file or a header it includes. The build runs while you are still in your editor, and the workspace reads the new object when you switch back to diffzilla (see [Check the result after a build](build-from-workspace.md#check-the-result-after-a-build)).

Before you start: approve a command in the [build panel](build-from-workspace.md). The option is available only for an approved command.

## Turn on the trigger

1. In the build panel, turn on **Build when a source file changes**.
2. Wait while the panel scans the includes. The status then says how many files it watches, in how many folders.
3. Edit and save a source file. The build starts, and its output begins with the file that started it.

The option is off each time the panel opens. What it watches depends on the command:

- **Object command:** the selected object's source and the headers it may include. A change runs that object's command.
- **Project command:** every object that has a source path in the project settings. A change runs the project command, such as an NMAKE or MSDEV build, and that build decides what to rebuild.

The panel searches for headers the way `cl` does. For an object command it uses that command's `/I` options, and `INCLUDE` unless `/X` is given. A project command has no compiler options of its own, so the panel searches the source folders, `INCLUDE` and then the source root. A header given relative to the source root, such as `"project/unit.h"` or `<shared.h>`, is found even without an `/I` option for it. To use options from response files, import expanded compile records (see [Filling a command from compile records](build-compile-records.md)).

The scan also counts includes inside `#if` blocks and block comments, so a few extra files may be watched. It watches the places where a new header would hide the one in use: creating `x.h` beside the source, where the search looks first, counts as a change.

## What starts a build

The panel waits until the watched folders have been quiet for 750 ms, then runs the command the usual way. Other files in those folders start nothing, including the objects and PDBs the build itself writes. If a build is already running, the change waits and the command runs again when that build exits. After each build the panel scans the includes again.

In three cases the trigger does something else:

- **A precompiled-header input changed** in an object that uses a PCH (`/Yu`). Rebuilding only that object would fail, so for an object command the panel asks you for a full build instead. A project command builds the PCH and the files that use it in its own order, so it runs as usual.
- **An `#include` uses a macro.** Some inputs are then unknown, and the status says so. A changed C or C++ file that no object reads still runs the command, and the output notes that the change may not affect it.
- **Folder notifications were lost.** The command runs once, since any watched file may have changed.

## When the trigger stops

The trigger stops when the command, the object, its paths or its approval change, when the source paths or the source root in the project settings change, and when you revoke approval. Other mapping edits don't stop it. A change made while the mapping is busy runs once the mapping is ready again.

It watches up to 256 folders. Links and other aliases aren't resolved, so a file you edit through another spelling of its path isn't seen. The [source-change trigger rules](../reference/build-commands.md#source-change-trigger) list the limits.

[Building from the comparison workspace](build-from-workspace.md) · [Comparing objects and symbols](compare-objects.md) · [Documentation index](../index.md)
