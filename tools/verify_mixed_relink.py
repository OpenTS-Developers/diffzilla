"""Explicit VC5/VC6 acceptance for COMDAT output in mixed relinks (plan 6.10).

Two synthetic C++ units share an inline function, which the compiler emits as a
COMDAT ANY section in both objects. The original link keeps unit a's copy. The
harness derives a mapping, exports unit a, and relinks that exported object with
unit b's real compiler object:

* with an ordinary (non-COMDAT) contribution, LINK must refuse the duplicate;
* with the contribution marked COMDAT, LINK must resolve it, and the relink must
  equal the original except for its link timestamp.

Tool paths are explicit. Outputs stay under a new work directory. Generated
executables are read as data and never run. Normal CTest does not require VC5/VC6.
"""
import argparse
import json
from pathlib import Path
import subprocess
import time

import derive_ground_truth
from probe_diff_toolchain import environment, run as build_command
import verify_export as verifier

SOURCES = {
    "a": "inline int helper(int x) { return x * 3 + 1; }\nint first(int x) { return helper(x) + 2; }\n",
    "b": ("inline int helper(int x) { return x * 3 + 1; }\nint first(int);\n"
          "extern \"C\" int entry() { return first(1) + helper(2); }\n"),
}
COMPILE = ("/nologo", "/c", "/X", "/Zl", "/TP", "/O2", "/Ob0", "/Gy")
LINK = ("/nologo", "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
        "/base:0x400000", "/incremental:no", "/opt:noref", "/opt:noicf")
HELPER = "?helper@@YAHH@Z"


def run(args, cwd, env, accepted=(0,)):
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env, capture_output=True,
                            encoding="utf-8", errors="replace", timeout=180)
    assert result.returncode in accepted, (args, result.returncode, result.stdout, result.stderr)
    return result


def link(paths, env, directory, objects, name, accepted=(0,)):
    return run([paths["linker"], *LINK, "/map:" + name + ".map", "/out:" + name + ".exe",
                *[str(p) for p in objects]], directory, env, accepted)


def mark_comdat(cli, project, image, env, contribution):
    request = project.parent / "comdat.toml"
    fields = "".join(f"{key} = {json.dumps(contribution[key])}\n" for key in ("module", "section", "kind", "provenance"))
    alignment = f"alignment = {int(contribution['alignment'], 0)}\n" if contribution["alignment"] else ""
    request.write_text('schema_version = 1\ndescription = "Mark the shared inline function COMDAT"\n'
                       "base_digest = " + json.dumps(verifier.project_digest(project)) + "\n"
                       '[[edit]]\nop = "contribution"\nid = ' + json.dumps(contribution["id"]) + "\n" + fields
                       + f"rva = {int(contribution['rva'], 0)}\nsize = {int(contribution['size'], 0)}\n" + alignment
                       + "comdat = true\n", encoding="utf-8", newline="\n")
    run([cli, "edit", project, "--changes", request, "--image", image], project.parent, env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("msvc5", "msvc6"), required=True)
    for name in ("compiler", "linker", "cli", "work-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    args = parser.parse_args()
    directory = args.work_dir.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    paths = {"compiler": args.compiler.resolve(), "linker": args.linker.resolve(), "cli": args.cli.resolve()}
    assert all(path.is_file() for path in paths.values()), "Missing explicitly selected tool"
    env = environment([paths["compiler"].parent, *[p.resolve() for p in args.bin_dir]])

    objects = []
    for name, text in SOURCES.items():
        (directory / (name + ".cpp")).write_text(text, encoding="ascii", newline="\n")
        build_command([paths["compiler"], *COMPILE, "/Fo" + name + ".obj", name + ".cpp"], directory, env,
                      directory / (name + "-compile.txt"))
        objects.append(directory / (name + ".obj"))
    link(paths, env, directory, objects, "original")
    project = directory / "project"
    derive_ground_truth.derive(directory / "original.exe", directory / "original.map", objects, project,
                               "Mixed relink acceptance")
    manifest = project / "project.toml"
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text + '\n[toolchain]\ncompiler = '
                        + json.dumps(args.profile) + "\n", encoding="utf-8", newline="\n")
    image = directory / "original.exe"
    run([paths["cli"], "check", project, "--image", image], directory, env)

    symbols = {row["name"]: row for row in verifier.rows_at(project, "symbols", True)}
    contributions = {row["id"]: row for row in verifier.rows_at(project, "contribs", True)}
    shared = contributions[symbols[HELPER]["contribution"]]
    assert shared["comdat"] == "false", "Derived contribution unexpectedly COMDAT"
    modules = {row["id"]: row for row in verifier.rows_at(project, "modules", True)} \
        if (project / "modules.csv").exists() else None
    owner = shared["module"]
    module_name = modules[owner]["name"] if modules else owner.removeprefix("module-")
    assert module_name == "a", ("The original link should keep unit a's copy", owner)

    def relink(label):
        package = directory / ("package-" + label)
        run([paths["cli"], "export", project, "--image", image, "--module", module_name, "--out", package],
            directory, env)
        exported = package / "objects" / "a.obj"
        out = directory / label
        out.mkdir()
        return link(paths, env, out, [exported, directory / "b.obj"], "mixed", (0, 1, 1169, 62)), out

    plain, _ = relink("plain")
    assert plain.returncode != 0 and "LNK2005" in plain.stdout, plain.stdout
    time.sleep(1.1)
    mark_comdat(paths["cli"], project, image, env, shared)
    run([paths["cli"], "check", project, "--image", image], directory, env)
    resolved, out = relink("comdat")
    assert resolved.returncode == 0, resolved.stdout
    compared = json.loads(run([paths["cli"], "diff", project, "--image", image, "--mode", "linked",
                               "--rebuilt-exe", out / "mixed.exe", "--format", "json"],
                              directory, env, (0, 1, 3)).stdout)
    fields = sorted(row["field"] for row in compared["headers"]["rows"])
    original, mixed = image.read_bytes(), (out / "mixed.exe").read_bytes()
    print(json.dumps({"profile": args.profile, "plain_link": "LNK2005", "comdat_link": "resolved",
                      "different_header_fields": fields,
                      "raw_different_bytes": compared["results"]["raw_file"]["different_bytes"]}, indent=2))
    # An exported object has no @comp.id, so LINK's Rich block can be shorter and
    # shift the PE header. Section bytes and every other header field must match.
    assert set(fields) <= {"COFF.TimeDateStamp", "DOS.PEHeaderOffset"} and "COFF.TimeDateStamp" in fields, fields
    headers = int.from_bytes(original[0x3C:0x40], "little") + 24
    optional = int.from_bytes(original[headers - 4:headers - 2], "little")
    first = min(int.from_bytes(original[headers + optional + 40 * n + 20:headers + optional + 40 * n + 24], "little")
                for n in range(int.from_bytes(original[headers - 18:headers - 16], "little")))
    assert len(original) == len(mixed) and original[first:] == mixed[first:], "Section bytes differ"
    print("Mixed relink acceptance passed: an exported COMDAT ANY copy resolves next to the compiler's "
          "copy, and every section byte matches the original image.")


if __name__ == "__main__":
    main()
