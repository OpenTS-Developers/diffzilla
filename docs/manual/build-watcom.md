# Working on a Watcom program

diffzilla reads executables, objects, libraries and linker maps from Watcom C/C++ 10.5 and 10.6. This page goes from the original executable to a first function that matches. The steps are those of [Getting started](getting-started.md), with what is different for Watcom.

Before you start: you need the original, the Watcom version it was built with, and source for at least one function. If you don't know the version, build one object with each and use the one that compares better.

![Build commands with a wpp386 command for one object, and the Watcom C/C++ 10.6 environment.](../images/build-watcom-setup.png)

## Create the project and set its compiler

1. Choose **File > New project…**, choose the original and create the project.
2. Close the project, set the compiler with the [`set-compiler` command](#from-the-command-line), and open the project again.

The compiler tells diffzilla how to read the original. Names then follow Watcom's rules, and the jump tables in front of a function belong to that function. Set it before you import names or create modules.

## Name the functions

1. Choose **File > Import names list…**.
2. If the original was linked with debug information, choose the original itself. It has the names of its functions and variables. See [Use the names in a Watcom executable](map-importing.md#use-the-names-in-a-watcom-executable).
3. Otherwise choose a CSV names list, or define the first function by hand in the mapper.

A name has to be the one in your object. Watcom adds an underscore after a C name (`update_`), and writes a C++ name as `W?update$n(i)v`.

## Build one object

1. Choose **View > Compare objects**. In **Settings…**, set the **Objects folder** and the **Source folder**.
2. In the build panel, choose **Set up…**.
3. Expand **Environment** and choose **Add the compiler's PATH, INCLUDE and other variables from**. Pick **Watcom C/C++ 10.6** or **Watcom C/C++ 10.5**, and enter the folder that contains `binnt` and `h`.
4. Set **Run in** to the folder that the original makefile ran in.
5. In **Build one object**, enter one of the commands below, with the options of your program.
6. Choose **Save**, open the object and press **F7**.

| Tool | Command for one object |
|---|---|
| C++ | `wpp386 {source} -zq -bt=nt -5r -s -otxan -fo={object}` |
| C | `wcc386 {source} -zq -bt=nt -5r -s -otxan -fo={object}` |
| Turbo Assembler | `tasm32 /ml /m /zd {source}, {object}` |
| Your makefile | `wmake -h {object_rel}` |

If one object needs another tool or other options, give it a command under **This object only**.

- **Slashes.** The compilers and Turbo Assembler read `/` as the start of an option, also inside a path. `{source}` and `{object}` have backslashes. `{source_rel}` and `{object_rel}` have slashes between folders, so use them only for files directly in the source or objects folder. `wmake` accepts both.
- **`__FILE__`.** This is the path in the command. If the original has file names in it, such as those of an `assert`, use the same path as the original build. When the file is directly in the source folder and **Run in** is that folder, `{source_rel}` is the name alone.
- **Spaces.** The compilers and Turbo Assembler don't accept a path in quotation marks. Use folders without spaces.

The messages of the compilers, `wlink`, `wmake` and Turbo Assembler appear on the **Issues** tab with their file and line. `wlink` calls an undefined name a warning, but the build fails because of it.

After the build, diffzilla compares the object again. Change the source and press **F7** until the function matches. Then choose **Create module…** to give the object its place in the mapping. See [Fixing differences](compare-fixing.md).

## Link exported objects with WLINK

`wlink` can link the objects that [Export](project-exporting.md) writes, together with your own. Use a `file` line for each, as for a Watcom object.

1. In the mapper, split the PE sections into Watcom's segments, such as `BEGTEXT` and `_TEXT`, or `CONST`, `CONST2`, `_DATA` and `XI`. The segment table of a linker map has their addresses. `wlink` puts parts with the same segment name together, and an exported section has the name of its logical section.
2. Export the objects.
3. Remove `option eliminate` from the link file. With it, `wlink` 10.5 and 10.6 can run forever when they read a COFF object.
4. Add the libraries and the startup code to the link file. A Watcom object asks for them itself. An exported object doesn't, because the original doesn't show it.
5. Link, and [compare the linked executable](linked-compare.md) with the original.

What `wlink` reads in an exported object, and the lines for step 4, are in [Exported objects in WLINK](../reference/linked-inputs.md#exported-objects-in-wlink).

## From the command line

`diffzilla set-compiler PROJECT --compiler watcom10.6` sets the compiler of a project, and `diffzilla undo` takes it back ([set-compiler](../reference/cli-project.md#set-compiler)). `diffzilla toolchain-env C:\WATCOM --profile watcom10.6` prints the variables that a build gets ([toolchain-env](../reference/cli-build.md#toolchain-env)).

[Setting up the build environment](build-environment.md) · [Exporting objects](project-exporting.md) · [Documentation index](../index.md)
