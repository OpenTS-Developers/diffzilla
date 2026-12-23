# Naming an original without names

When the original has no debug information and you have no names list, your own objects can name it. diffzilla looks for the code of each object in the original, adds the names it can prove, and finds more from there.

Before you start: build as much of your source as you can, with the compiler and options of the original. A function has to have the same code in both to be found, so a program that is close to finished gives the most names.

![A comparison writes names from your objects to a list. Importing the list adds them to the mapping, and Create module gives them modules and relocations. Then compare again, until no new row is ticked.](../images/map-without-names.svg)

## Create the project

1. Run `diffzilla new PROJECT --image EXE --name NAME`.
2. Run `diffzilla set-compiler PROJECT --compiler watcom10.6`, with the compiler of your program. Do this before you add names, because the compiler tells diffzilla how to read them.
3. Run `diffzilla seed PROJECT --image EXE` to add the functions that the original imports.
4. Run `diffzilla import-names PROJECT --image EXE --library LIB` for each import library of the original's link. It gives the imports the names that your objects use.

The original's import table shows which DLLs it uses. For a Watcom program, take `nt.lib`, `kernel32.lib`, `user32.lib`, `gdi32.lib`, `advapi32.lib` and `winmm.lib` from the compiler's `lib386\nt` folder. Add the libraries of any other DLL, such as `ddraw.lib` or `dsound.lib`, in the version that the program was linked with. A library that has none of the imports changes nothing.

In the window, **File > New project…** does the first and third step. The compiler can only be set with the command.

## Add the first names

1. Run `diffzilla diff PROJECT --image EXE --mode image --rebuilt-root OBJECTS --locate --name-proposals names.csv`. In a large program this takes some minutes.
2. Look through `names.csv`. Rows with 1 in the `ticked` column are proven. The others have the reason in the `reason` column.
3. Run `diffzilla names-list PROJECT --image EXE --file names.csv --preview` to see what it would add.
4. Run it again with `--apply` in place of `--preview`.

A function is ticked when its code is in one place in the original, no other name fits there, and what it refers to agrees with the mapping. Short functions often have the same code as others, and get their names in a later round, from the functions that call them. All rules are in the [reference](../reference/diff-command.md#names-from-your-objects).

## Find more names

1. Run `diffzilla create-module PROJECT --image EXE --rebuilt-root OBJECTS --all --preview`, then the same with `--apply`.
2. Run `diffzilla scan PROJECT --image EXE --rva START --end END` over all the code, with the RVAs where the code sections start and end. It finds the relocations that no object explains.
3. Repeat [Add the first names](#add-the-first-names) with a new file name.
4. Stop when no new row is ticked.

Each command saves the project as one change. If a round adds something you don't want, `diffzilla undo` takes it back.

## Decide what is left

An unticked row is a suggestion to check by eye. To accept one, compare the function with the original at that address and change its `ticked` column to 1 before you import the file. A row with 0 in the `selectable` column can't be accepted.

- **Several places have the same code.** Look at the functions around each place. Objects are linked one after another, and the functions of one object usually have the order of your source.
- **The code here is the most similar.** Your source differs from the original. Change the source until the code is the same, or accept the row and [fix the differences](compare-fixing.md) in the comparison.
- **Nothing shows that a function starts here.** Check that the function before it ends at that address.
- **Several objects have a static with the name.** A names list can add a name once, and nothing shows yet whose static it is. Define the function by hand in the mapper, in the module of its object.

A function that has no row has no similar code in the original, or your objects don't define it.

## Work on one object in the window

1. In the comparison workspace, choose **Options…** and tick **Find similar code for functions with no pair**.
2. Choose **Compare everything** and open an object.
3. Choose **Apply names in the mapping…**. **Details** says how a name was found, or why it isn't ticked.
4. Apply the names, then choose **Create module…**.

## From the command line

The first steps need the command line, and the window can take over after any of them. See [names from your objects](../reference/diff-command.md#names-from-your-objects) and the [names list columns](../reference/cli-mapping.md#names-list).

[Importing a names list](map-importing.md) · [Working on a Watcom program](build-watcom.md) · [Documentation index](../index.md)
