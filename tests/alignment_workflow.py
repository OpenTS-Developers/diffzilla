"""Contribution alignment from padding evidence and rebuilt sections; the PE is never executed.

On the authored synthetic image: _demo_helper at 0x1040 follows a 41-byte int3
run and _demo_switch at 0x1100 a 180-byte run, which fix their alignments to
exactly 64 and 256. _demo_main starts its section, so only a rebuilt section
declaring an alignment inside the open interval decides it. A declared
alignment outside the interval conflicts, and code bytes before a contribution
are unexplained, never padding.
"""
import argparse
import csv
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from support.synthetic_fixture import image_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-alignment-") as directory:
        root = Path(directory)
        image = root / "image.exe"
        image.write_bytes(image_bytes())

        def run(*arguments, ok=True, code=None):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True,
                                    encoding="utf-8", timeout=120)
            passed = result.returncode == code if code is not None else (result.returncode == 0) == ok
            assert passed, (arguments, result.returncode, result.stdout[-800:], result.stderr[-800:])
            return result

        def export(project, out):
            # Every module is exported; bytes no module claims stay out of every object and exit 3.
            result = run("export", project, "--image", image, "--all", "--out", out, code=3)
            assert "Not complete:" in result.stdout and " blocked" not in result.stdout, result.stdout

        def edit(project, operations):
            digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                          if line.startswith("Mapping snapshot"))
            text = f'schema_version = 1\ndescription = "align"\nbase_digest = "{digest}"\n'
            for operation in operations:
                text += "\n[[edit]]\n" + "".join(
                    f"{k} = {'true' if v is True else v if isinstance(v, int) else json.dumps(v)}\n"
                    for k, v in operation.items())
            request = root / "request.toml"
            request.write_text(text, encoding="utf-8", newline="\n")
            run("edit", project, "--changes", request)

        def alignments(project):
            return {r["id"]: r["alignment"] for p in sorted(project.glob("contribs/*.csv"))
                    for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))}

        def files(project):
            return {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*")
                    if p.is_file() and ".local" not in p.relative_to(project).parts}

        project = root / "project"
        run("new", project, "--image", image)
        text = next(line for line in (project / "sections.csv").read_text().splitlines() if ",.text," in line)
        section = text.split(",")[0]
        edit(project, [{"op": "module", "id": "m", "add": True, "name": "Demo", "object_path": "demo.obj"}]
             + [{"op": "contribution", "id": cid, "add": True, "module": "m", "section": section, "rva": rva,
                 "size": size, "kind": "code"} for cid, rva, size in (("main", 0x1000, 0x17), ("helper", 0x1040, 0xC),
                                                                       ("switch", 0x1100, 0x28))]
             + [{"op": "symbol", "id": "s-" + cid, "add": True, "name": name, "contribution": cid, "rva": rva,
                 "binding": "external", "kind": "function"}
                for cid, name, rva in (("main", "_demo_main", 0x1000), ("helper", "_demo_helper", 0x1040),
                                       ("switch", "_demo_switch", 0x1100))])
        # A rebuilt object whose section for _demo_main declares 16-byte alignment.
        aligned = root / "aligned"
        shutil.copytree(project, aligned, ignore=shutil.ignore_patterns(".local"))
        edit(aligned, [{"op": "contribution", "id": "main", "alignment": 16}]
             + [{"op": "relocation", "id": rid, "add": True, "contribution": cid, "source": source, "kind": kind,
                 "target": target, "addend": addend, "observed_target": observed, "state": "accepted"}
                for rid, cid, source, kind, target, addend, observed in (
                    ("call", "main", 0x100D, "rel32", "s-helper", 0, 0x1040),
                    ("table", "switch", 0x1108, "dir32", "s-switch", 0x20, 0x1120),
                    ("case0", "switch", 0x1120, "dir32", "s-switch", 0x10, 0x1110),
                    ("case1", "switch", 0x1124, "dir32", "s-switch", 0x18, 0x1118))])
        export(aligned, root / "rebuilt")

        # A contribution with no symbol and only fill is padding, whoever owns it.
        owned = root / "owned-fill"
        shutil.copytree(project, owned, ignore=shutil.ignore_patterns(".local"))
        section = next(line for line in (owned / "sections.csv").read_text().splitlines() if ",.text," in line).split(",")[0]
        edit(owned, [{"op": "contribution", "id": "pad", "add": True, "module": "m", "section": section, "rva": 0x1017,
                      "size": 0x29, "kind": "code"}])
        report = run("align", owned, "--image", image, "--preview").stdout
        assert "[64, 64] gap 0 none fill 41 -> 64" in report, report

        before = files(project)
        report = run("align", project, "--image", image, "--preview").stdout
        assert "3 contributions: 2 proposed, 0 current, 1 intervals" in report, report
        assert "[64, 64] gap 41 int3 -> 64" in report and "[256, 256] gap 180 int3 -> 256" in report, report
        assert files(project) == before, "Preview changed the mapping"
        # Alignment fixes are suggested/heuristic: no bulk application.
        result = run("align", project, "--image", image, ok=False)
        assert "requires --contribution" in result.stderr and files(project) == before, result
        report = run("align", project, "--image", image, "--rebuilt-root", root / "rebuilt" / "objects",
                     "--contribution", "main,helper").stdout
        assert "3 proposed" in report and "[1, 4096] gap 0 none rebuilt 16 -> 16" in report, report
        assert alignments(project) == {"main": "0x10", "helper": "0x40", "switch": ""}, alignments(project)
        result = run("align", project, "--image", image, "--contribution", "main", ok=False)
        assert "has no alignment proposal (current)" in result.stderr, result
        run("align", project, "--image", image, "--contribution", "switch")
        assert alignments(project) == {"main": "0x10", "helper": "0x40", "switch": "0x100"}, alignments(project)
        evidence = [r for p in project.glob("evidence/*.csv") for r in csv.DictReader(io.StringIO(p.read_text()))
                    if r["kind"] == "alignment"]
        assert len(evidence) == 3 and any("rebuilt section declares it" in r["detail"] for r in evidence), evidence
        run("check", project)
        stable = files(project)
        report = run("align", project, "--image", image, "--preview").stdout
        assert "0 proposed, 3 current" in report and files(project) == stable, report
        controls = 4

        # A declared alignment the evidence excludes is a conflict and is kept.
        edit(project, [{"op": "contribution", "id": "helper", "alignment": 128}])
        stable = files(project)
        report = run("align", project, "--image", image, "--preview").stdout
        assert "1 conflicting" in report and "mapped 128" in report and files(project) == stable, report
        controls += 1

        # Code bytes before a contribution are not padding.
        edit(project, [{"op": "contribution", "id": "main", "size": 0x10},
                       {"op": "contribution", "id": "helper", "clear": ["alignment"]}])
        report = run("align", project, "--image", image, "--preview").stdout
        assert "unexplained helper 0x1040" in report and "gap 48 other" in report, report
        controls += 1

    print(f"Alignment: interval evidence and rebuilt sections; {controls} controls passed")


if __name__ == "__main__":
    main()
