# Export commands reference

This page lists the commands that write export packages and resource files, list and verify reviewed folds, and draft objects lists for linked comparisons. Argument rules and exit statuses shared by all commands are in the [CLI reference](cli.md). For the desktop steps, see [Exporting](../manual/project-exporting.md).

## export

```text
diffzilla export PROJECT --image EXE --out NEW_DIRECTORY --module NAME_OR_ID [--rebuilt-object OBJ]
diffzilla export PROJECT --image EXE --out NEW_DIRECTORY --all [--rebuilt-root DIRECTORY]
                 [--mode physical|unfolded] [--comparison-unit ID[,ID...]] [--emission ID[,ID...]]
```

Writes an [export package](export-package.md). Both forms write the same package shape; one module is one unit row, not a different layout.

| Option | Meaning | Default |
|---|---|---|
| `--image EXE` | The original executable. It must match the project. | |
| `--out NEW_DIRECTORY` | The package directory. It must be new; existing output is never overwritten. | |
| `--module NAME_OR_ID` | Export one module. A failing gate refuses the export. | |
| `--all` | Export every module into one package. A module whose own gate fails is recorded with its diagnostics and no object; a module that owns no allocation is recorded as empty, unless it is the module of an [absolute symbol](mapping-records.md#absolute-reference-feature): then its object defines that symbol; the rest still export. A [library alias](mapping-records.md#library-aliases) module with origin `library` is left out: it owns no bytes, and the link takes its member from the library. `--module` still writes its object with the weak externals. A library module that is the module of an absolute symbol is not left out, because no other object defines that symbol. | |
| `--rebuilt-object OBJ` | With `--module`: one rebuilt object to pair with the unit. | |
| `--rebuilt-root DIRECTORY` | With `--all`: a directory searched for each module's `object_path`. A missing file leaves that unit without a comparison side. | |
| `--mode physical\|unfolded` | `physical` writes the canonical allocation layout. `unfolded` also writes a copy for each configured, enabled reviewed emission ([folded comparison](export-package-features.md#folded-comparison)). | `unfolded` |
| `--comparison-unit ID[,ID...]` | The comparison units to export. | All |
| `--emission ID[,ID...]` | The enabled emissions to export. | All configured, enabled emissions |

- **Selectors.** Each selector list has at most 256 entries. Unknown, duplicate or incompatible IDs refuse. One rebuilt object needs one selected comparison unit. When you leave a selection out, the complete set is used and its digest is recorded in the package.
- **Output.** One line per module.
- **Exit status.** `--all` returns 3 when any module was blocked and 0 otherwise; the package is published either way. The other statuses are in [scope, validation and publication](export-package.md#scope-validation-and-publication).
- **Pairing.** Rebuilt objects are copied into the package, and no comparison runs ([optional rebuilt pairing](export-package.md#optional-rebuilt-pairing)).

## export-resources

```text
diffzilla export-resources PROJECT --image EXE --out NEW_FILE [--report NEW_FILE]
```

Writes the original's resources as a RES file, the same export as in the desktop app ([RES export](linked-imports-resources.md#res-export)).

- **Image.** It must be the project's; a different SHA-256 refuses.
- **`--report NEW_FILE`** also writes the export report.
- **Output.** The number of resources and payload bytes, the SHA-256 of the file, and the order used: by declared address, because the original's own record order is not known.
- Both files must be new.

## folds

```text
diffzilla folds PROJECT --family fold-group|fold-member|comparison-unit|fold-emission|fold-choice
                [--id ID] [--group ID] [--member ID] [--unit ID] [--reference ID] [--search TEXT]
                [--status STATUS] [--offset N] [--limit 1..256]
```

Lists the [reviewed fold records](mapping-records.md#reviewed-folds) of one family. It writes nothing.

| Option | Meaning |
|---|---|
| `--family` | `fold-group`, `fold-member`, `comparison-unit`, `fold-emission` or `fold-choice`. Required. |
| `--id`, `--group`, `--member`, `--unit`, `--reference` | Filter by that ID. |
| `--search TEXT` | Filter by text. |
| `--status STATUS` | Filter by status. |
| `--offset N`, `--limit 1..256` | One page of results. |

```text
diffzilla folds PROJECT --family fold-member --group GROUP_ID --limit 128
diffzilla folds PROJECT --family fold-choice --reference REFERENCE_ID
```

## fold-verify

```text
diffzilla fold-verify PROJECT --group ID --image EXE [--expected-digest DIGEST [--preview]] [--offset N] [--limit 1..256]
```

Checks the proof of one fold group against the original image.

| Form | Effect |
|---|---|
| Without `--expected-digest` | Prints a read-only preview and its `dependency_digest`. An invalid preview returns 3. |
| `--expected-digest DIGEST` | Adopts the reviewed proof. Give the digest that the preview printed. A stale proof or image refuses without adoption. |
| `--expected-digest DIGEST --preview` | The guarded publication preview: shows the adoption and writes nothing. |
| `--offset N`, `--limit 1..256` | One page of the preview. |

An edit request that contains `fold-verify` operations also needs `--image` ([edit](cli-project.md#edit)).

## link-inputs

```text
diffzilla link-inputs PROJECT --map MAP [--rebuilt-root DIRECTORY] [--library-root DIRECTORY]... [--out NEW_JSON]
```

Drafts the [objects list](linked-inputs.md#objects-list) (`--link-inputs` manifest) for a relink from its MAP file. Each object origin in the MAP becomes one input, in MAP order. How each origin binds to a file and a unit is in [drafted objects lists](linked-inputs.md#drafted-objects-lists).

| Option | Meaning | Default |
|---|---|---|
| `--map MAP` | The linker map. | |
| `--rebuilt-root DIRECTORY` | Where unit objects are found. | The project's configured rebuilt root |
| `--library-root DIRECTORY` | Where archives are found. Can repeat; the roots are searched in order, and only they are searched. | The rebuilt root, its parent, the MAP's folder and the folders of `library_paths` |
| `--out NEW_JSON` | Writes the draft to a new file. | Printed |

- **Left out:** an origin whose file does not exist, that several units or records match, or that is not ASCII, because the manifest refuses missing inputs. Each one is listed on stderr with the counts.
- **MAP hash.** The draft pins the MAP hash.
- **No object bytes.** The command reads no object bytes, searches no other directories and runs nothing. Review the bindings before you use the draft.

[CLI reference](cli.md) · [Export package reference](export-package.md) · [Documentation index](../index.md)
