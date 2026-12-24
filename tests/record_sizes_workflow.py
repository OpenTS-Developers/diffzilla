"""Profile-confirmed RTTI record sizes in the native mapping; no fixture is executed.

Uses the record-scope fixture: an unsized msvc6 R3 record in a 32-byte
allocation and an R2 array. record-sizes sets only the fixed 16-byte R3 size,
with evidence; declared sizes are current or conflicting and never changed, a
symbol inside the record refuses the boundary and R2 lengths are not guessed.
"""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()

    def run(*arguments, ok=True):
        result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True, encoding="utf-8",
                                timeout=120)
        assert (result.returncode == 0) == ok, (arguments, result.stdout[-800:], result.stderr[-800:])
        return result

    def files(project):
        return {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*")
                if p.is_file() and ".local" not in p.relative_to(project).parts}

    def symbols(project):
        return {r["id"]: r for p in sorted(project.glob("symbols/*.csv"))
                for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))}

    def edit(project, operation, *options):
        digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        body = "".join(f"{k} = {v if isinstance(v, int) and not isinstance(v, bool) else json.dumps(v)}\n"
                       for k, v in operation.items()).replace("= True", "= true")
        request = project.parent / "request.toml"
        request.write_text(f'schema_version = 1\ndescription = "x"\nbase_digest = "{digest}"\n\n[[edit]]\n{body}',
                           encoding="utf-8", newline="\n")
        run("edit", project, "--changes", request, *options)

    with tempfile.TemporaryDirectory(prefix="diffzilla-record-sizes-") as directory:
        root = Path(directory)
        subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(root)], check=True, capture_output=True)
        project, image = root / "project", root / "original.exe"
        pristine = root / "pristine"
        shutil.copytree(project, pristine, ignore=shutil.ignore_patterns(".local"))
        controls = 0

        before = files(project)
        report = run("record-sizes", project, "--image", image, "--preview").stdout
        assert "1 RTTI records (msvc6): 1 sized" in report and "sized ??_R3Base@@8 record profile 16" in report, report
        assert files(project) == before, "Preview changed the mapping"
        run("record-sizes", project, "--image", image)
        rows = symbols(project)
        assert rows["record"]["size"] in ("0x10", "16") and rows["array"]["size"] == "", rows
        evidence = [r for p in project.glob("evidence/*.csv") for r in csv.DictReader(io.StringIO(p.read_text()))
                    if r["kind"] == "record-size"]
        assert len(evidence) == 1 and evidence[0]["entity"] == "record" and "16 bytes" in evidence[0]["detail"]
        source = next(r for r in csv.DictReader(io.StringIO((project / "sources.csv").read_text()))
                      if r["id"] == evidence[0]["source"])
        assert source["label"].endswith("#record-sizes") and source["records"] == "1", source
        run("check", project)
        stable = files(project)
        report = run("record-sizes", project, "--image", image).stdout
        assert "0 sized, 1 current" in report and files(project) == stable, report
        # The mapped size now bounds the comparison like any declared extent.
        compared = json.loads(run("diff", project, "--image", image, "--rebuilt-object", root / "rebuilt.obj",
                                  "--unit", "unit", "--symbol", "record", "--format", "json").stdout)
        assert compared["target_bytes"] == 16 and compared["strict_percent"] == 100, compared["target_bytes"]
        controls += 2

        # A different declared size conflicts and is kept.
        edit(project, {"op": "symbol", "id": "record", "size": 20})
        stable = files(project)
        report = run("record-sizes", project, "--image", image).stdout
        assert "1 conflicting" in report and "mapped 20" in report and files(project) == stable, report
        controls += 1

        # An edit in a section with a claim needs the original, and the command has it.
        claimed = root / "claimed"
        shutil.copytree(pristine, claimed)
        section = next(r["id"] for r in csv.DictReader(io.StringIO((claimed / "sections.csv").read_text(encoding="utf-8")))
                       if r["name"] == ".rdata")
        data = bytearray(image.read_bytes())
        header = data.index(b".rdata\0")
        rva, _, raw = (int.from_bytes(data[header + at:header + at + 4], "little") for at in (12, 16, 20))
        data[raw + 0x2200 - rva] = 1  # The rest of the section has only zeros, and a claim needs something else.
        original = root / "claimed.exe"
        original.write_bytes(data)
        manifest = claimed / "project.toml"
        manifest.write_text(manifest.read_text(encoding="utf-8").replace(hashlib.sha256(image.read_bytes()).hexdigest(),
                            hashlib.sha256(data).hexdigest()), encoding="utf-8", newline="\n")
        edit(claimed, {"op": "claim", "id": "open", "add": True, "section": section, "start": 0x2200, "end": 0x2204,
                       "content": "nonzero-initialized", "reason": "Unknown bytes"}, "--image", original)
        run("record-sizes", claimed, "--image", original)
        assert symbols(claimed)["record"]["size"] in ("0x10", "16"), symbols(claimed)["record"]
        controls += 1

        # A symbol inside the record forbids the profile boundary.
        bounded = root / "bounded"
        shutil.copytree(pristine, bounded)
        edit(bounded, {"op": "symbol", "id": "inner", "add": True, "name": "_inner", "contribution": "allocation",
                       "rva": 0x2108, "binding": "local", "kind": "data"})
        stable = files(bounded)
        report = run("record-sizes", bounded, "--image", image).stdout
        assert "1 refused" in report and "crosses" in report and files(bounded) == stable, report
        controls += 1

        # Without a confirmed compiler profile nothing is inferred.
        plain = root / "plain"
        shutil.copytree(pristine, plain)
        manifest = plain / "project.toml"
        text = manifest.read_text().replace("toolchain = 1\n", "").replace("[toolchain]\ncompiler = 'msvc6'\n", "")
        manifest.write_text(text, newline="\n")
        stable = files(plain)
        result = run("record-sizes", plain, "--image", image, ok=False)
        assert "toolchain msvc5 or msvc6" in result.stderr + result.stdout and files(plain) == stable, result
        controls += 1
    print(f"Record sizes: profile-confirmed R3 size with evidence; {controls} controls passed")


if __name__ == "__main__":
    main()
