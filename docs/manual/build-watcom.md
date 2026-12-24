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
2. If the original was linked with debug information, choose the original itself. It has the names of its functions and variables, and says which of them are statics. See [Use the names in a Watcom executable](map-importing.md#use-the-names-in-a-watcom-executable).
3. Otherwise choose a CSV names list, or define the first function by hand in the mapper. If you have source for much of the program and no names, let your objects [name the original](map-without-names.md).

In a CSV list that you make from the linker map of your own build, set `binding` to `local` for each static, and put the first name in `second_name_of` for each further name at an address. A map that was linked with `option statics` has an `s` behind the address of each static. Without `binding`, a static of your object doesn't pair with the name in the mapping. Without `second_name_of`, the second name isn't added, and calls that use it differ, such as `operator delete[]` beside `operator delete` or `_nfree_` beside `free_`. See the [names list columns](../reference/cli-mapping.md#file-format).

- **Addresses.** The map gives a section and an offset, such as `0001:00000030`. The list needs the virtual address: add the offset to the address where that section starts in the original. If the first section starts at `0x401000`, `0001:00000030` is `0x401030`.
- **A static beside another name.** A second name in a list is always external, and an address with a static can't get one. So a list can add only one name there: put in the one that your objects use most. If they use the other too, add it with an [edit request](map-code-and-data.md#give-an-address-a-second-linkage-name), with `binding = "local"` for a static.
- **Static initializers.** Every object with one has its own `W?.fn_init$n()v`. A list that you make by hand can't say which object each belongs to, so leave them out. Name the other functions first, and the [name proposals](map-without-names.md) then add each initializer for its own object.
- **Sizes.** Neither a map nor the debug information has sizes. For functions, see [Make a function match](#make-a-function-match). Variables get theirs from the `size` column, or from your objects with the [name proposals](#make-a-function-match).

A name has to be the one in your object. Watcom puts an underscore behind the name of a C function (`update_`) and in front of the name of a C variable (`_factor`). It writes a C++ name as `W?update$n(i)v`.

Leave strings and other constants without a name when your object has none for them. Watcom gives them no name, and diffzilla matches them [by their contents](../reference/comparison-evidence.md). An operand that uses a named string differs, and the row gives the name. Before you export a module, [give it its strings](#give-a-module-its-strings).

## Set up the build

1. Choose **View > Compare objects**. In **Settings…**, set the **Objects folder** and the **Source folder**.
2. In the build panel, choose **Set up…**.
3. Expand **Environment** and choose **Add the compiler's PATH, INCLUDE and other variables from**. Pick **Watcom C/C++ 10.6** or **Watcom C/C++ 10.5**, and enter the folder that contains `binnt` and `h`. Its path can't contain a space.
4. Set **Run in** to the folder that the original makefile ran in.
5. In **Build one object**, enter one of the commands below, with the options of your program.
6. In **Build everything**, enter the command that builds all your objects, such as `wmake`. If you have only one source file so far, write its command out with real paths, such as `wpp386 update.cpp -zq -bt=nt -5r -s -otxan -fo=..\obj\update.obj`.
7. Choose **Save**.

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
- **Long paths.** Turbo Assembler 4.0 cuts a path after 79 characters and then can't find the file. Use a short folder.

## Build and compare the first object

**F7** builds the open object, and it needs a module and a source file. So the first build is one of everything.

1. Choose **Build everything**, or press **Ctrl+F7**. You can also build the object in a console.
2. Choose **Compare everything**, and open the object from the tree. It has no module yet, and its functions are paired by name.
3. Choose **Create module…**, look through the list and create the module. See [Create a module from your object](compare-fixing.md#create-a-module-from-your-object).
4. For a command with `{source}` or `{source_rel}`, open **Settings…** and expand **Objects read from elsewhere**. Choose the object, press **Add paths for this object** and enter its **Source file**, starting from the source folder.
5. Choose **File > Save**.
6. Open the object again and press **F7**. diffzilla builds it and compares it again.

The messages of the compilers and Turbo Assembler appear on the **Issues** tab with their file and line. Those of `wlink` and `wmake` appear there without one, because the tools don't give it. `wlink` calls an undefined name a warning. diffzilla shows it as an error, because the program can't run.

## Add the library objects

The original also has functions from Watcom's libraries. To compare them, put their objects into the objects folder.

1. Find out which library modules are in the original. A linker map lists them behind `Module:`, such as `clib3r.lib(cstrtwnt)`.
2. Copy the library to an empty folder and extract these modules there with `wlib`, such as `wlib clib3r.lib *cstrtwnt`. It writes `cstrtwnt.obj`.
3. Put the files into a folder of their own below the objects folder, such as `clib3r\cstrtwnt.obj`. That path becomes the path of the module when you create it.

- **Only modules that were linked.** Take an object that the original doesn't have out of the folder. Its names compete with those of the other objects, and the report then has rows that say that several objects define a symbol.
- **Objects that can't be read.** **Create module** leaves them out and says which. This includes 16-bit modules and objects in the Easy OMF format, such as those of `emu387.lib`. Take them out of the folder. While they are there, variables, statics and constants start unticked, because an object that can't be read can have them too. Libraries that can't be read in a folder of **Library paths** don't have this effect: they are only noted.

## Make a function match

Change the source and press **F7** until the function matches. See [Fixing differences](compare-fixing.md).

Names lists don't give sizes for functions. The Project and Object pages find most sizes themselves: a function at 100% is exact when the original's code ends where yours does and only fill comes before the next function. A function that they can't settle reads **bytes match (size unknown)**, and **Code exact** doesn't count it. The tooltip of its state says why, and what to do in the mapping. The most common reasons:

- **Bytes that belong to nothing** come before the next function. If a function starts there, add it to the mapping.
- **Jump tables** in front of the next function are not recorded. See `symbol-leads` below.
- **The code at an address may call or point to the next function**, but diffzilla can't follow the code there. Add the function around that address, or its jump tables, to the mapping.
- **No call or pointer to the next function was found**, so it could be a part of this one. This solves itself when the next function matches too, unless it is very short. In an original without relocations, only calls can be found.
- **The code ends earlier** than your object's function. Often the rest is only used by other functions that jump there, or follows a jump to a calculated address in assembler code.

If you know the size, you can enter it in **Size** on the Symbol tab.

The rules are in [Sizes settled by the original's code](../reference/comparison-scores.md#sizes-settled-by-the-originals-code).

A function with a `switch` has its jump table in front of it. If the `switch` searches for its case (`repne scas`), the list of case values is in front of the table. Its symbol needs a [lead](../reference/mapping-records.md#symbol-lead), so that the list and the table are compared with the function. A names list import records the leads itself. **Create module** gives a module the tables whose leads are recorded, and records none. For a function that you named by hand, or before you set the compiler:

1. Save the project and close it.
2. Run `diffzilla symbol-leads PROJECT --image EXE --preview`, and save its output as a JSON file.
3. Copy the rows you agree with from `rows` into a new array with the name `selected`.
4. Run `diffzilla symbol-leads PROJECT --image EXE --apply --plan FILE`, and open the project again.

[symbol-leads](../reference/cli-mapping.md#symbol-leads) lists the reasons for a row that can't be applied.

Not every function can be completed. The comparison of any jump table in an original without relocations is incomplete, and so is that of a `switch` whose list of values can't be proven or lies between the code of its function, as in builds with `-od`. Compare the rows of such a function by eye and go on with the next one.

A linker map doesn't have the names that the compiler makes for vtables, type data, some helper functions, the first contents of a local array (`$Wsi`) and the flag that a local static is set up (`$Wbi`), and gives no address for an imported function. Until the mapping has them, a function that uses one differs at that operand, although the bytes are the same. diffzilla doesn't match such an operand by itself: a flag has no contents to compare, only a place. Your objects show these names once the code around them matches. To take them from there, close the project and use the command line:

1. Run `diffzilla diff PROJECT --image EXE --mode image --rebuilt-root OBJECTS --name-proposals names.csv`. Add `--locate` to also find functions by their code.
2. Look through the file. Only rows with 1 in the `ticked` column are used.
3. Run `diffzilla names-list PROJECT --image EXE --file names.csv --apply`.
4. Run `diffzilla scan PROJECT --image EXE --all`, so that the operands that use these addresses get their relocations.

In the window, **Apply names in the mapping…** on the Object page does the first three steps for the open object.

These names make the functions match. The file also says which of them are statics, such as `$Wsi` and `$Wbi`, and `names-list` adds those as statics. To compare the contents of an array too, give its static a module with **Create module**.

[Naming an original without names](map-without-names.md) repeats these steps until nothing is left to propose.

Watcom's libraries give some functions two names, such as `free_` and `_nfree_`. [link-aliases](../reference/cli-mapping.md#link-aliases) records the second one from the library.

## Give a module its strings

Watcom gives strings and other constants no name, so no symbol shows where they are. **Create module** proposes the ranges of bytes for them. A module needs them before you can export it: without them, **Check mapping** reports `This relocation has no target` for each reference to a string.

1. In the comparison workspace, open an object and choose **Create module…**. If the object has a module already, the button says **Add … to module**, and the same review adds what is missing.
2. Look at the rows with **(no name)**. Each is a range such as `CONST+0 to CONST+4e6`, which is a segment of your object and two offsets in it.
3. Leave the ticks as they are, or tick more ranges after you read their reasons, and confirm.
4. Go to the mapper, select the module and choose **Edit > Scan module for relocations**. The references now lead to the ranges, and the strings still need no names. A reference to a string that no range has stays without a target.

diffzilla finds the ranges from the code. When two functions use two strings, both sides give the distance between them, and Watcom's linker never moves or merges the parts of a segment. A ticked range is one that code or data of this module leads to in the original, or that is between two such places. Its bytes are the same as in your object.

These ranges are not ticked:

| Reason | What to do |
|---|---|
| Nothing in this module leads to the bytes. | They are the same as yours, at the start or the end of the segment. Often it is a file name that `__FILE__` left behind. Tick the range if the next module starts behind it. |
| The bytes differ, or your object has nothing there, between two constants of this module. | A string in your source is another one, or is missing. Correct the source, or tick the range to give the module the original's bytes. |
| Only one constant shows the place. | The function that uses it is not identical, or the other strings of the module are together elsewhere. Compare the function first, or check the string by eye. |
| A pointer in the range leads to something that the mapping does not have. | Add the name, then open the review again. A static variable without a name has none: check the pointer in the mapper, then tick the range. |
| A name without a size is in front of the range. | Give that symbol its size, then open the review again. |
| Another module or a name is in the range, or functions disagree. | Look at those bytes in the mapper. To decide yourself, select the rows of the range there and choose **Edit > Create allocation…**. |

A pointer from the module's data to a string, as in a table of messages, stays a number. See [Find and decide references](map-code-and-data.md#find-and-decide-references).

## Link exported objects with WLINK

`wlink` can link the objects that [Export](project-exporting.md) writes, together with your own. Use a `file` line for each, as for a Watcom object.

1. In the mapper, split the PE sections into Watcom's segments, such as `BEGTEXT` and `_TEXT`, or `CONST`, `CONST2`, `_DATA` and `XI`. The segment table of a linker map has their addresses. `wlink` puts parts with the same segment name together, and an exported section has the name of its logical section.
2. Export the objects.
3. Remove `option eliminate` from the link file. With it, `wlink` 10.5 and 10.6 can run forever when they read a COFF object.
4. Add the libraries and the startup code to the link file. A Watcom object asks for them itself. An exported object doesn't, because the original doesn't show it.
5. Look for pointers that the mapping doesn't have. A pointer without an accepted relocation is exported as a number, the address in the original. The link gives no warning, and the program can crash when something has moved. See [Find and decide references](map-code-and-data.md#find-and-decide-references). Export warns about such pointers in data, but not in code.
6. Link, and [compare the linked executable](linked-compare.md) with the original.

What `wlink` reads in an exported object, and the lines for step 4, are in [Exported objects in WLINK](../reference/linked-inputs.md#exported-objects-in-wlink).

## From the command line

`diffzilla set-compiler PROJECT --compiler watcom10.6` sets the compiler of a project, and `diffzilla undo` takes it back ([set-compiler](../reference/cli-project.md#set-compiler)). `diffzilla toolchain-env C:\WATCOM --profile watcom10.6` prints the variables that a build gets ([toolchain-env](../reference/cli-build.md#toolchain-env)).

[Setting up the build environment](build-environment.md) · [Exporting objects](project-exporting.md) · [Documentation index](../index.md)
