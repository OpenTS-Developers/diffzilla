# Comparing linked executables from the command line

`diffzilla diff --mode linked` compares your project's real linked output with the original and prints a report, so you can script the check or gate a build on it. It reads both PE32/i386 files as data and runs neither. The desktop app's [Linked exe page](linked-compare.md) makes the same comparison, and can also compare against the applied or the saved mapping.

Every option is described in the [linked comparison reference](../reference/linked-comparison.md#command-line-options) and the [CLI reference](../reference/cli.md).

## Compare two executables

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --format json
```

The `-` form needs no mapping. With a saved project, diffzilla checks that the original matches the project's image and uses its saved masks. Mapping edits you haven't saved aren't included.

The report gives the raw file, same-RVA image, masked file and symbol results separately. Header differences have named fields, so a relink that differs only in its PDB age reads as `Debug[0].CodeView.Age: 0x00000001 vs 0x00000002`. Other differences are listed as raw byte ranges.

## List what to fix

```text
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --all --format todo
```

`--format todo` prints what stands between you and a byte-identical file, grouped by cause, and accounts for every other differing byte. It's the same list as the [To do tab](linked-todo.md#to-do-tab). Without a map or objects list, the report still classifies what it can and leaves the rest unexplained. The [reference](../reference/linked-comparison.md#to-do-report) lists the groups and byte classes.

## Add a MAP from the real link

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --format json
```

The map must come from the same link as the executable. diffzilla never changes your build flags. See [linker map](../reference/linked-inputs.md#linker-map) for the checks.

## Use a MAP from a variant link

If your real build writes no map, make a second link that does:

1. Link the same objects with the same options a second time, adding `/MAP` and writing into a separate directory. Leave the real build as it is.
2. Pass the variant's map with `--map`, the variant executable with `--variant-exe`, and the PE rules under which the variant must equal the real executable with `--mask-rules`.

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map variant/rebuilt.map --variant-exe variant/rebuilt.exe --mask-rules coff_timestamp --format json
```

```text
real link      rebuilt.exe          no MAP
variant link   variant/rebuilt.exe  variant/rebuilt.map    (same objects, options + /MAP)
check          variant == real outside the selected rules  ->  MAP describes rebuilt.exe
```

With VC5 and VC6 LINK, a plain link differs from its `/MAP` variant only in the COFF timestamp, so `coff_timestamp` is enough. Debug and incremental links can differ in more: VC5 `/DEBUG /INCREMENTAL:YES` turns off incremental linking when `/MAP` is added. Select broader rules only when you know which bytes differ for a good reason. See [variant links](../reference/linked-inputs.md#variant-links) for what is checked.

## Check the objects used for the link

```text
diffzilla link-inputs PROJECT --map rebuilt.map --rebuilt-root build --library-root lib --out inputs.json
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --format json
```

`link-inputs` drafts the objects list from the map and the project. Review the bindings before you use the draft. Without `--library-root`, it also looks in the folders of the project's `library_paths`. With `--library-root`, libraries are looked for only in the folders you give, so also give the folder that has the C runtime library (for VC5 and VC6, `LIBC.lib`), or copy the library into one of them. Its members define absolute symbols such as `__except_list` that the map doesn't list. On the Linked exe page, **Prepare objects list** does the same.

With `--link-inputs`, the report places each object's sections in the executable, compares their bytes and checks their relocated addresses. See the [objects list format](../reference/linked-inputs.md#objects-list), [drafted objects lists](../reference/linked-inputs.md#drafted-objects-lists) and [object checks](../reference/linked-inputs.md#object-checks).

## Compare a mapped symbol

```text
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --link-input unit --symbol SYMBOL_ID --fail-under 100 --format json
```

`--link-input` chooses the objects list entry by its ID. Saved pairs and the project's comparison criteria apply. The result shows the scores, data statistics, relocation findings and how far the symbol moved. See [one mapped symbol](../reference/linked-inputs.md#one-mapped-symbol).

## Compare mapped objects

Give each objects list entry the ID of its comparison object in `unit`:

```json
{"id":"compiler-output","unit":"unit-id","map_object":"unit.obj","path":"build/unit.obj"}
```

```text
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --all --format json
diffzilla diff PROJECT --mode linked --image original.exe --rebuilt-exe rebuilt.exe --map rebuilt.map --link-inputs inputs.json --unit UNIT --fail-under 100
```

`--all` compares every mapped object, and `--unit` one of them. See [mapped objects](../reference/linked-inputs.md#mapped-objects).

## Exclude reviewed differences

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --mask-file masks.csv
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --mask-rules coff_timestamp,debug_timestamps,debug_data --require masked-file
```

`--mask-file` replaces the project's listed masks for this run. `--mask-rules` selects PE rules. `--masks off` shows the raw differences. To save PE rules as project defaults, set them in `diff.toml`:

```toml
schema_version = 1
[masks.rules]
coff_timestamp = true
debug_timestamps = true
debug_data = true
confirmed_large = ["debug_data"]
```

Check the rule findings in the report before you trust a masked match. See [PE rule masks](../reference/linked-comparison.md#pe-rule-masks) and [listed masks](../reference/linked-comparison.md#listed-masks).

## Require an identity

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --require raw-file
diffzilla diff - --mode linked --image original.exe --rebuilt-exe rebuilt.exe --mask-file masks.csv --require masked-file
```

`--require` makes the command fail with exit status 3 unless the chosen result matches. Without it, a finished comparison returns 0 even when the files differ. See [gates and exit status](../reference/linked-comparison.md#gates-and-exit-status).

## Check imports and resources

Text and JSON reports include the import and resource findings. To trace resources to the RES files passed to the linker, add a resources list:

```text
diffzilla diff - --mode linked --image original.exe --rebuilt-exe build/game.exe --resource-inputs build/resources.json --format json
```

See the [imports and resources reference](../reference/linked-imports-resources.md).

[Comparing linked executables](linked-compare.md) · [CLI reference](../reference/cli.md) · [Documentation index](../index.md)
