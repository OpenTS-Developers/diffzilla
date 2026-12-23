# Setting up the build environment

An old compiler such as VC6 needs `PATH`, `INCLUDE` and `LIB` set before it runs. You can give your build command these variables without starting diffzilla from a prepared toolchain shell.

Before you start: open **Build commands** with **Set up…** in the [build panel](build-from-workspace.md).

## Use the environment diffzilla started with

By default, a build command gets the environment that diffzilla was started with. If you start diffzilla from a prepared toolchain shell, the command gets that shell's variables. **Environment** in **Build commands** shows **Use the environment diffzilla started with**.

## Add the variables of VC5, VC6 or Watcom

For VC5, VC6 and Watcom C/C++ 10.5 and 10.6, diffzilla can work out the variables from the install folder, without running the setup script.

1. In **Build commands**, expand **Environment**.
2. Choose **Add the compiler's PATH, INCLUDE and other variables from**, and pick the compiler.
3. Enter the install root, or choose it with **Choose…**:

   | Version | Install root | Example |
   |---|---|---|
   | **Visual C++ 6** | The folder that contains `Common` and `VC98` | `C:\Program Files\Microsoft Visual Studio` |
   | **Visual C++ 5** | The `DEVSTUDIO` folder that contains `SharedIDE` and `VC` | `C:\Program Files\DevStudio` |
   | **Watcom C/C++ 10.6** or **10.5** | The folder that contains `binnt` and `h` | `C:\WATCOM`. The path can't contain a space, because `wlink` stops at it |

4. Choose **Save**.

At each build, diffzilla puts the compiler's folders in front of the `PATH`, `INCLUDE` and `LIB` it was started with, and sets variables such as `MSVCDir`. For Watcom it sets `WATCOM`, `EDPATH`, `PATH` and `INCLUDE`. The install root is a path on your machine, so this setting is saved only in `.local/diff.toml`, never in the shared settings. It isn't part of a command's approval.

The VC6 values follow its setup script. The VC5 values come from the VS97 install layout and haven't been checked against a VC5 setup script, so review them before you use them. Watcom has no setup script; its values are the folders that its installer adds. The [toolchain profiles table](../reference/build-commands.md#toolchain-profiles) lists every variable.

## Run a setup script

For any other toolchain, such as VS2005, run its setup script in the command itself:

```
call "C:\Program Files\Microsoft Visual Studio 8\Common7\Tools\vsvars32.bat" && nmake {object_rel}
```

The script then runs before each build, so a change to it takes effect at once. diffzilla 0.4.3 and earlier could capture a script's variables once or freeze a complete environment; those saved environments aren't carried over.

## From the command line

`diffzilla toolchain-env INSTALL_ROOT --profile msvc6` prints the derived values without the GUI, and `toolchain-env SCRIPT --capture` shows what a setup script sets. See [Prepare compile records](script-command-line.md#prepare-compile-records-for-the-build-panel) and the [CLI reference](../reference/cli.md).

[Building from the comparison workspace](build-from-workspace.md) · [Working on a Watcom program](build-watcom.md) · [Filling a command from compile records](build-compile-records.md) · [Documentation index](../index.md)
