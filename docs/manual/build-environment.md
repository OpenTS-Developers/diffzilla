# Setting up the build environment

An old compiler such as VC6 needs `PATH`, `INCLUDE` and `LIB` set before it runs. In the **Review build command** dialog you can give a build command these variables without starting diffzilla from a prepared toolchain shell.

Before you start: open the **Review build command** dialog with **Configure…** in the [build panel](build-from-workspace.md).

## Read the environment line

A line in the dialog always says which environment the command gets. By default, the command inherits the environment that diffzilla was started with. Expand **Environment** to change it:

- **Inherit the environment used to start diffzilla** turns inheritance on or off. If you start diffzilla from a prepared toolchain shell, the command gets that shell's variables.
- The overrides field lists your own changes as `[name, value]` pairs. `null` as the value removes a variable, and `""` sets it to an empty string: `[["INCLUDE", "C:\\inc"], ["CL", null]]`.

Every change to the environment needs your approval before the command can run again.

## Derive the environment for VC5 or VC6

For VC5 and VC6, diffzilla can work out the variables from the install folder, without running the setup script.

1. Choose the profile: **msvc6** for VC6, **msvc5** for VC5.
2. Enter the install root:

   | Profile | Install root | Example |
   |---|---|---|
   | **msvc6** | The folder that contains `Common` and `VC98` | `C:\Program Files\Microsoft Visual Studio` |
   | **msvc5** | The `DEVSTUDIO` folder that contains `SharedIDE` and `VC` | `C:\Program Files\DevStudio` |

3. Choose **Derive toolchain environment**.

The panel adds `PATH`, `INCLUDE`, `LIB` and variables such as `MSVCDir` to the overrides, and replaces overrides that have the same names. It lists any derived folder that doesn't exist. The inherited part of `PATH`, `INCLUDE` and `LIB` comes from the environment the command would inherit, or from the frozen environment when inheritance is off. Deriving doesn't start the build.

The VC6 values follow its setup script. The VC5 values come from the VS97 install layout and haven't been checked against a VC5 setup script, so review them before you use them. The [toolchain profiles table](../reference/build-commands.md#toolchain-profiles) lists every variable.

## Run a setup script

For any other toolchain, such as VS2005, diffzilla can run its setup script once and copy what it sets.

1. Enter the setup script, for example `vsvars32.bat`, and any arguments it takes.
2. Choose **Run setup script**.

The panel runs the script once through `cmd`, over the environment the command would get. It adds each variable the script set or removed to the overrides, and replaces overrides with the same names. This runs the script, so use it only with a script you trust.

diffzilla saves the result with the command on this machine, together with the script's SHA-256. If the script changes later, **Build** refuses to start and says so. Open the review again: it offers the same script. Choose **Run setup script** again, and approve the changed environment.

## Freeze the environment

**Freeze effective environment** saves the current environment, with inheritance and overrides applied, as a complete list on this machine. The preview lists its entries.

Later builds use the frozen list plus any overrides you add afterwards. Starting diffzilla from a different shell then doesn't change what the build gets. To go back to inheriting, turn **Inherit the environment used to start diffzilla** on again, which clears the frozen list. Freezing doesn't approve or run the command. An [object command](build-from-workspace.md#give-an-object-its-own-command) needs a frozen environment before it can be validated.

Frozen lists contain environment values, so they are saved only in this machine's settings, never in the project.

## From the command line

`diffzilla toolchain-env INSTALL_ROOT --profile msvc6` prints the derived values without the GUI, and `toolchain-env SCRIPT --capture` runs a setup script the same way. See [Prepare compile records](script-command-line.md#prepare-compile-records-for-the-build-panel) and the [CLI reference](../reference/cli.md).

[Building from the comparison workspace](build-from-workspace.md) · [Filling a command from compile records](build-compile-records.md) · [Documentation index](../index.md)
