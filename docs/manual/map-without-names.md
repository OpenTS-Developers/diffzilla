# Naming an original without names

When the original has no debug information and you have no names list, your own objects can name it. diffzilla looks for the code of each object in the original, adds the names it can prove, and finds more from there.

Before you start: build as much of your source as you can, with the compiler and options of the original. A function has to have the same code in both to be found, so a program that is close to finished gives the most names.

The window can do this for one object at a time. For a whole program, use the commands on this page. Save and close the project in the window first.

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
2. Look through `names.csv`. Rows with 1 in the `ticked` column are used. The others have the reason in the `reason` column. Leave them unticked until the rounds end.
3. Run `diffzilla names-list PROJECT --image EXE --file names.csv --preview` to see what it would add.
4. Run it again with `--apply` in place of `--preview`.

`diff` exits with 3 in each round, because the program doesn't match completely yet. The file is written all the same.

A function is ticked when its code is in one place in the original, nothing speaks against that place, and something confirms it: the functions next to it, everything it refers to, or a large amount of code. Short functions often have the same code as others, and get their names in a later round, from the functions around them and those that call them. All rules are in the [reference](../reference/diff-command.md#names-from-your-objects).

## Find more names

1. Run `diffzilla create-module PROJECT --image EXE --rebuilt-root OBJECTS --all --preview > modules.json`, then the same with `--apply` in place of `--preview` and no file. This also gives the modules the [ranges of their strings](build-watcom.md#give-a-module-its-strings), which have no names in your objects either.
2. Run `diffzilla scan PROJECT --image EXE --all`. It finds the relocations that no object explains. If it exits with 3, it has listed some code that it left out, and saved the rest.
3. Repeat [Add the first names](#add-the-first-names) with a new file name.
4. Stop when no new row is ticked. Then do steps 1 and 2 once more, because the last names can show where more strings are.

The preview of a whole program is very long. Search the file for `"counts"` to see how many modules, symbols and relocations it adds, and for the name of an object to see its `note` or `reason`. Everything in it comes from names that you have already accepted, so you can also apply it without reading it.

Between the rounds, `diffzilla check` reports thousands of errors in a large program. Most are `relocation-without-target`: a scan finds an address in the code before anything there has a name. The first rounds lower the number the most, and some errors are left at the end. Only the modules that have them can't be exported.

Each command saves the project as one change and prints its ID. If a round adds something you don't want, run `diffzilla undo PROJECT --change CHANGE_ID`, with the last change first.

## Use objects of another version

You can start from the objects of a related program, such as an earlier version or a sister game built from the same source. Functions that didn't change get their names, usually fewer than with objects of the program itself.

Such objects also have functions that the original doesn't have, and some of them look like others in it. For this reason a function is ticked only when something confirms it. Check these yourself:

- A function that has another name or other parameters in the original gets the name from your objects, because nothing in the original shows its real name.
- A function that nothing confirms stays in the list. Compare what it calls before you accept it.

A wrong name is rare, but it can still happen:

- Two classes made in the same way, such as two list classes, can have a run of short methods with the same code. If the original has both and your objects have only one, its names can go to the other class.
- A function can be the same in both versions except that it calls another function at one place. The function there then gets the name of the one that yours calls.

Give the comparison as many objects of the other version as you have, and look at a name again if the functions around it belong to something else.

## Decide what is left

When no new row is ticked, look at the unticked ones. Each is a suggestion to check by eye. To accept one, compare the function with the original at that address and change its `ticked` column to 1 before you import the file. A row with 0 in the `selectable` column can't be accepted.

- **Nothing confirms that it is this function.** The row says what is missing, and which functions of the same object are nearest. If they are close and in the order of your source, the name is probably right.
- **The matching functions use only parts of a variable.** In another version, a part can be at another offset, and then the address is wrong. Look for code that uses the start of the variable.
- **Several places have the same code.** Look at the functions that the row lists for each place. Objects are linked one after another, and the functions of one object usually have the order of your source.
- **The code here is the most similar.** Your source differs from the original. Change the source until the code is the same, or accept the row and [fix the differences](compare-fixing.md) in the comparison.
- **Nothing shows that a function starts here.** Check that the function before it ends at that address.
- **Several objects have a static with the name.** A names list can add a name once, and nothing shows yet whose static it is. Define the function by hand in the mapper, in the module of its object. Watcom's static initializers `W?.fn_init$n()v` are an exception: every object can get its own. If such a row isn't ticked, name the function that follows the initializer in the object and compare again. If you tick it without that, its comparison stays incomplete.

A function that has no row has no similar code in the original, or your objects don't define it.

## Work on one object in the window

1. In the comparison workspace, choose **Options…** and tick **Find similar code for functions with no pair**.
2. Choose **Compare everything** and open an object.
3. Choose **Apply names in the mapping…**. **Details** says how a name was found, or why it isn't ticked. The filter and a click on a column title help to find rows, and **Tick selected** ticks several rows together.
4. Apply the names, then choose **Create module…**.

## From the command line

The window can take over after any of these steps. See [names from your objects](../reference/diff-command.md#names-from-your-objects) and the [names list columns](../reference/cli-mapping.md#names-list).

[Importing a names list](map-importing.md) · [Working on a Watcom program](build-watcom.md) · [Documentation index](../index.md)
