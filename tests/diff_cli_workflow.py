"""Saved-project diff CLI workflow; generated binaries are only read as data."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def original_pairs(args, root):
    """Two definitions of the original image, compared without a rebuilt object."""
    subprocess.run([str(args.driver.resolve()), "--emit-pair-fixture", str(root)], check=True, timeout=30)
    base = [str(args.cli.resolve()), "diff", str(root / "project"), "--image", str(root / "original.exe")]

    def run(extra, expected=0):
        result = subprocess.run(base + extra, capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert result.returncode == expected, (result.returncode, result.stdout, result.stderr)
        return result
    same = json.loads(run(["--symbol", "first", "--against-symbol", "third", "--format", "json",
                           "--fail-under", "100"]).stdout)
    assert same["source"] == "original-pair" and same["strict_percent"] == 100 and same["complete"], same
    assert same["target_rva"] == 0x1000 and same["base_rva"] == 0x1020 and same["base_symbol_id"] == "third", same
    different = json.loads(run(["--symbol", "first", "--against-symbol", "second", "--format", "json",
                                "--fail-under", "100"], 3).stdout)
    assert different["strict_percent"] < 100 and different["rows"][0]["change"] != 0, different
    unified = run(["--symbol", "first", "--against-symbol", "second", "--format", "unified"], 3).stdout.splitlines()
    assert unified[1] == "--- original/_first" and unified[2] == "+++ original/_second", unified
    assert any(line.startswith("-mov") and line.endswith("1") for line in unified), unified
    assert any(line.startswith("+mov") and line.endswith("2") for line in unified), unified
    run(["--symbol", "first", "--against-symbol", "first"], 1)
    run(["--symbol", "first", "--against-symbol", "second", "--rebuilt-object", str(root / "x.obj")], 2)
    run(["--against-symbol", "second"], 2)

    # Address ranges stand in for either side: a range inside a contribution,
    # and bytes no contribution maps (the fill after each function).
    ranged = json.loads(run(["--range", "0x1000+6", "--against-symbol", "third", "--format", "json",
                             "--fail-under", "100"]).stdout)
    assert ranged["strict_percent"] == 100 and ranged["target_rva"] == 0x1000 and ranged["extent_confirmed"], ranged
    partial = json.loads(run(["--range", "0x1000+5", "--against-range", "0x1010+5", "--format", "json",
                              "--fail-under", "100"], 3).stdout)
    assert partial["strict_percent"] < 100 and partial["base_rva"] == 0x1010, partial
    gap = json.loads(run(["--range", "1006+0xa", "--against-range", "0x1026+0xa", "--format", "json"], 3).stdout)
    assert gap["complete"] and gap["target_rva"] == 0x1006, gap
    assert "--- original/range_401000_6" in run(["--range", "0x1000+6", "--against-symbol", "second",
                                                 "--format", "unified"], 3).stdout
    crossing = run(["--range", "0x1004+8", "--against-symbol", "second"], 1).stderr
    assert "crosses the boundary of contribution code-first" in crossing, crossing
    run(["--range", "0x1000+6", "--against-range", "0x1000+6"], 1)
    run(["--range", "0x1000"], 2)
    run(["--range", "0x1000+6", "--symbol", "first", "--against-symbol", "second"], 2)
    assert "RVA+SIZE" in run(["--range", "0x1000+0", "--against-symbol", "second"], 1).stderr


def static_scope(args, root):
    """Entry calls your own static _Helper, and the mapping's only _Helper, at the original's call target, is in this
    module or another. No project has explicit comparison units."""
    subprocess.run([str(args.driver.resolve()), "--emit-static-scope-fixture", str(root)], check=True, timeout=30)
    problems = []

    def run(extra, expected=(0,)):
        result = subprocess.run([str(args.cli.resolve())] + extra, capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert result.returncode in expected, (extra, result.returncode, result.stdout, result.stderr)
        return result.stdout
    for module in ("other", "unit"):
        for binding in ("external", "static"):
            for call in ("relocated", "assembled"):
                case = f"{module}-{binding} {call}"
                project = [str(root / f"{module}-{binding}"), "--image", str(root / "static-scope.exe")]
                rebuilt = ["--rebuilt-object", str(root / f"{call}.obj")]
                one = json.loads(run(["diff"] + project + rebuilt + ["--symbol", "entry", "--format", "json"], (0, 3)))
                image = json.loads(run(["diff"] + project + rebuilt + ["--mode", "image", "--input-unit", "unit",
                                                                     "--format", "json"], (0, 3)))
                row = next(row for row in image["symbols"] if row.get("symbol_id") == "entry")
                for way, score in (("diff", one["code_only_percent"]), ("image mode", row["code_only_percent"])):
                    if (score == 100) != (module == "unit"):
                        problems.append(f"{case}: {way} scored {score} code-only")
                report = run(["missing-references"] + project + rebuilt + ["--symbol", "entry", "--preview"])
                added = "add +0x1 rel32 -> _Helper" in report
                if added != (module == "unit" and call == "relocated"):
                    problems.append(f"{case}: missing-references gave {report}")
                if module == "other" and call == "relocated" and "a static of your object" not in report:
                    problems.append(f"{case}: missing-references gave no reason: {report}")
    assert not problems, "\n".join(problems)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-diff-cli-") as temporary:
        root = Path(temporary)
        subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(root)], check=True, timeout=30)
        command = [str(args.cli.resolve()), "diff", str(root / "project"), "--image", str(root / "original.exe"),
                   "--rebuilt-object", str(root / "rebuilt.obj"), "--symbol", "entry"]
        settings = root / "project" / "diff.toml"
        settings.write_text("schema_version=1\nobjects_foler='obj'\n", encoding="utf-8")
        typo = subprocess.run(command + ["--format", "json"], capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert "line 2" in typo.stderr and "objects_folder" in typo.stderr, typo.stderr
        settings.unlink()
        before = {str(p.relative_to(root / "project")): p.read_bytes() for p in (root / "project").rglob("*")
                  if p.is_file() and ".local" not in p.parts}
        def run(extra, expected=0):
            result = subprocess.run(command + extra, capture_output=True, text=True, encoding="utf-8", timeout=30)
            assert result.returncode == expected, (result.returncode, result.stdout, result.stderr)
            return result
        result = json.loads(run(["--format", "json", "--fail-under", "100"]).stdout)
        local = root / "project" / ".local" / "diff.toml"
        local.parent.mkdir(exist_ok=True)
        local.write_text("schema_version=1\n[criteria]\nstorage=false\n", encoding="utf-8")
        assert json.loads(run(["--format", "json"]).stdout)["criteria"]["storage"] is False
        local.write_text("schema_version=1\npadding='report'\n", encoding="utf-8")
        image_command = [str(args.cli.resolve()), "diff", str(root / "project"), "--image", str(root / "original.exe"),
                         "--mode", "image", "--rebuilt-object", str(root / "rebuilt.obj"), "--input-unit", "unit",
                         "--padding", "ignore", "--format", "json"]
        explicit = subprocess.run(image_command, capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert explicit.returncode == 0, (explicit.stdout, explicit.stderr)
        assert json.loads(explicit.stdout)["settings"]["padding"] == "ignore"
        local.write_text("[broken", encoding="utf-8")
        bad_local = run(["--format", "json"])
        assert ".local/diff.toml line 1: malformed TOML" in bad_local.stderr, bad_local.stderr
        assert json.loads(bad_local.stdout)["strict_percent"] == 100
        assert not (local.parent / ".gitignore").exists(), "Reading created local ignore file"
        local.unlink()
        if sys.platform == "win32":
            settings = root / "project/diff.toml"
            previous = settings.read_bytes() if settings.exists() else None
            settings.write_text("schema_version=1\nrebuilt_root='/objects'\n", encoding="utf-8")
            refused_root = run(["--format", "json"], 1)
            assert "drive" in refused_root.stderr.lower(), refused_root.stderr
            if previous is None:
                settings.unlink()
            else:
                settings.write_bytes(previous)
        assert result["strict_percent"] == 100 and result["code_only_percent"] == 100
        assert result["complete"] and result["extent_confirmed"] and result["symbol_id"] == "entry"
        assert len(result["rows"]) == 2 and len(result["base_sha256"]) == 64
        assert result["data_statistics"] is None
        assert result["weak_reference_rules"] == {
            "version": 3, "resolver_contracts": True, "link_resolution": False, "native_projections": True}
        maximum = json.loads(run(["--format", "json", "--row-limit", "100000", "--fail-under", "100"]).stdout)
        assert maximum["row_limit"] == 100000 and maximum["rows_complete"] and maximum["row_count"] == len(maximum["rows"]) == 2
        assert "mov" in run(["--format", "text"]).stdout
        run(["--report", str(root / "single-report.json")], 2)
        assert not (root / "single-report.json").exists()
        run(["--format", "invalid"], 1)
        run(["--fail-under", "nan"], 1)
        run(["--base-symbol", "absent"], 1)
        # Change mov eax,1 into mov eax,2 in the object payload, not the mapping.
        data = bytearray((root / "rebuilt.obj").read_bytes())
        import struct
        raw = struct.unpack_from("<I", data, 40)[0]
        data[raw + 1] = 2
        (root / "rebuilt.obj").write_bytes(data)
        changed = json.loads(run(["--format", "json", "--fail-under", "100"], 3).stdout)
        assert changed["strict_percent"] < 100 and changed["rows"][0]["change"] != 0
        # The same rows as a unified diff; the gate still applies.
        unified = run(["--format", "unified", "--fail-under", "100"], 3).stdout.splitlines()
        assert "strict" in unified[0] and unified[1].startswith("--- original/") and unified[2].startswith("+++ rebuilt/")
        assert unified[3].startswith("@@ -1,2 +1,2 @@ 0x0"), unified
        assert unified[4].startswith("-mov") and unified[5].startswith("+mov") and unified[4] != unified[5], unified
        assert unified[6].startswith(" ") and len(unified) == 7, unified
        assert run(["--format", "unified"], 3).stdout.count("\n@@") == 1
        original_pairs(args, root / "pairs")
        static_scope(args, root / "static-scope")
        report_command = [str(args.cli.resolve()), "diff", str(root / "project"), "--image", str(root / "original.exe"),
                          "--all", "--rebuilt-root", str(root), "--format", "unified"]
        refused = subprocess.run(report_command, capture_output=True, text=True, timeout=30)
        assert refused.returncode == 1 and "one-symbol comparison" in refused.stderr, refused
        after = {str(p.relative_to(root / "project")): p.read_bytes() for p in (root / "project").rglob("*")
                 if p.is_file() and ".local" not in p.parts}
        assert before == after, "Diff changed canonical mapping files"
        data[raw + 1] = 1
        (root / "rebuilt.obj").write_bytes(data)
        project = root / "project"
        symbol_file = next((project / "symbols").glob("*.csv"))
        symbol_file.write_bytes(symbol_file.read_bytes().replace(b"Entry", b"MappedEntry"))
        (project / "diff.toml").write_text("schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='rebuilt.obj'\n"
            "[criteria]\nname=false\nmapped_address=true\nstorage=false\nrelax_externals=false\n", encoding="utf-8", newline="\n")
        (project / "diff").mkdir()
        (project / "diff/pairs.csv").write_text("id,unit,target,base_symbol\npair,unit,entry,Entry\n", encoding="utf-8", newline="\n")
        command = command[:5] + command[7:]  # Read the configured object path instead.
        configured = json.loads(run(["--format", "json", "--fail-under", "100"]).stdout)
        assert configured["target_name"] == "MappedEntry" and configured["base_name"] == "Entry"
        assert configured["project_digest"] != configured["mapping_digest"] and configured["mapping_identity_version"] == 2
        assert configured["criteria"]["mapped_address"] and not configured["criteria"]["name"]
        assert not configured["criteria"]["storage"] and not configured["criteria"]["relax_externals"]
        run(["--base-symbol", "absent"], 1)
        (project / "diff/pairs.csv").write_text("id,unit,target,base_symbol\npair,unit,entry,RemovedBase\n", encoding="utf-8", newline="\n")
        run(["--format", "json"], 1)
        run(["--base-symbol", "Entry", "--format", "json"])
        (project / "diff/pairs.csv").unlink()
        (project / "sources.csv").write_text("id,label,sha256,records\nobserved,Recorded linkage," + configured["image_sha256"] + ",1\n",
            encoding="utf-8", newline="\n")
        (project / "aliases").mkdir(exist_ok=True)
        alias_file = next((project / "aliases").glob("*.csv"), project / "aliases/idrange-00000000-100000000.csv")
        alias_file.write_text("id,symbol,name,source,record\nold-name,entry,Entry,observed,1\n", encoding="utf-8", newline="\n")
        alias = json.loads(run(["--format", "json", "--fail-under", "100"]).stdout)
        assert alias["target_name"] == "MappedEntry" and alias["base_name"] == "Entry"
    with tempfile.TemporaryDirectory(prefix="diffzilla-diff-unit-cli-") as temporary:
        root = Path(temporary)
        subprocess.run([str(args.driver.resolve()), "--emit-unit-fixture", str(root)], check=True, timeout=30)
        project = root / "multiple-project"
        before = {str(p.relative_to(project)): p.read_bytes() for p in project.rglob("*") if p.is_file() and ".local" not in p.parts}
        command = [str(args.cli.resolve()), "diff", str(project), "--image", str(root / "original.exe"),
                   "--rebuilt-object", str(root / "rebuilt.obj"), "--symbol", "entry", "--format", "json", "--fail-under", "100"]
        selected = subprocess.run(command + ["--unit", "primary-tu"], capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert selected.returncode == 0, (selected.stdout, selected.stderr)
        value = json.loads(selected.stdout)
        assert value["unit_id"] == "primary-tu" and value["strict_percent"] == 100 and value["complete"]
        for extra in ([], ["--unit", "secondary-tu"], ["--unit", "missing"], ["--unit", ""]):
            refused = subprocess.run(command + extra, capture_output=True, text=True, encoding="utf-8", timeout=30)
            assert refused.returncode == 1, (extra, refused.stdout, refused.stderr)
        subprocess.run([sys.executable, "-B", str(Path(__file__).resolve().parents[1] / "tools/verify_export.py"),
            "--project", str(project), "--image", str(root / "original.exe"), "--export", str(root / "multiple-package"),
            "--module", "primary-tu"], check=True, capture_output=True, text=True, encoding="utf-8", timeout=60)
        after = {str(p.relative_to(project)): p.read_bytes() for p in project.rglob("*") if p.is_file() and ".local" not in p.parts}
        assert before == after, "TU selection changed canonical mapping metadata"
    with tempfile.TemporaryDirectory(prefix="diffzilla-diff-anonymous-cli-") as temporary:
        root = Path(temporary)
        subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(root)], check=True, timeout=30)
        original, rebuilt = "?Check@?A0x1234abcd@@YAXXZ", "?Check@?A0xABCD9876@@YAXXZ"
        project = root / "project"
        symbol_file = next((project / "symbols").glob("*.csv"))
        symbol_file.write_bytes(symbol_file.read_bytes().replace(b"Entry", original.encode("ascii")))
        data = bytearray((root / "rebuilt.obj").read_bytes())
        import struct
        symbols_at, count = struct.unpack_from("<II", data, 8)
        slot = 0
        while slot < count:
            at = symbols_at + slot * 18
            if bytes(data[at:at + 8]).rstrip(b"\0") == b"Entry":
                strings = symbols_at + count * 18
                length = struct.unpack_from("<I", data, strings)[0]
                struct.pack_into("<II", data, at, 0, length)
                data.extend(rebuilt.encode("ascii") + b"\0")
                struct.pack_into("<I", data, strings, length + len(rebuilt) + 1)
                break
            slot += 1 + data[at + 17]
        else:
            raise AssertionError("Generated entry symbol missing")
        (root / "rebuilt.obj").write_bytes(data)
        command = [str(args.cli.resolve()), "diff", str(project), "--image", str(root / "original.exe"),
                   "--rebuilt-object", str(root / "rebuilt.obj"), "--symbol", "entry", "--format", "json", "--fail-under", "100"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, (result.stdout, result.stderr)
        value = json.loads(result.stdout)
        assert value["pairing_rule"] == "MSVC anonymous namespace" and value["target_name"] == original and value["base_name"] == rebuilt
        assert any("Pairing rule: MSVC anonymous namespace" in item for item in value["annotations"])
        package = root / "package"
        subprocess.run([str(args.cli.resolve()), "export", str(project), "--module", "unit", "--image", str(root / "original.exe"),
                        "--out", str(package)], check=True, capture_output=True, text=True, timeout=30)
        command = [str(args.cli.resolve()), "diff", "-", "--target", "package:" + str(package), "--unit", "unit", "--symbol", "entry",
                   "--rebuilt-object", str(root / "rebuilt.obj"), "--format", "json", "--fail-under", "100"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert json.loads(result.stdout)["pairing_rule"] == "MSVC anonymous namespace"
    with tempfile.TemporaryDirectory(prefix="diffzilla-diff-data-cli-") as temporary:
        import csv
        root = Path(temporary)
        subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(root)], check=True, timeout=30)
        project = root / "project"
        # Declare these initialized bytes as ordinary data. The rebuilt COFF
        # remains code, so placement is a separate finding at 100% byte equality.
        for family in ("contribs", "symbols"):
            file = next((project / family).glob("*.csv"))
            with file.open(newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle); fields = reader.fieldnames; rows = list(reader)
            rows[0]["kind"] = "data"
            if family == "symbols": rows[0]["size"] = ""
            with file.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n"); writer.writeheader(); writer.writerows(rows)
        command = [str(args.cli.resolve()), "diff", str(project), "--image", str(root / "original.exe"),
                   "--rebuilt-object", str(root / "rebuilt.obj"), "--symbol", "entry"]
        result = subprocess.run(command + ["--format", "json"], capture_output=True, text=True, timeout=30)
        assert result.returncode == 3, (result.stdout, result.stderr)  # Placement-only is a finding.
        value = json.loads(result.stdout); stats = value["data_statistics"]
        # The mapped end is the allocation's, the rebuilt one records the same size and every byte matches, so the
        # size is confirmed and only the placement differs.
        assert value["strict_percent"] == 100 and value["extent_confirmed"] and not value["placement_matches"]
        assert value["extent_settled_by"] == "sizes-and-bytes"
        assert stats["state"] == "placement-only" and not stats["fully_matched"]
        assert stats["value_bytes"] == stats["equal_value_bytes"] == stats["target_bytes"] == stats["base_bytes"] == 6
        assert stats["fields"] == stats["relocation_bytes"] == stats["reserved_bytes"] == 0
        result = subprocess.run(command + ["--format", "text"], capture_output=True, text=True, timeout=30)
        assert result.returncode == 3 and "values 6/6 bytes" in result.stdout, (result.stdout, result.stderr)
        result = subprocess.run(command + ["--row-limit", "0", "--fail-under", "100"], capture_output=True, text=True, timeout=30)
        assert result.returncode == 3, (result.stdout, result.stderr)
    with tempfile.TemporaryDirectory(prefix="diffzilla-diff-row-limit-") as temporary:
        root=Path(temporary)
        subprocess.run([str(args.driver.resolve()),"--emit-row-fixture",str(root)],check=True,timeout=30)
        command=[str(args.cli.resolve()),"diff",str(root/"project"),"--image",str(root/"original.exe"),
                 "--rebuilt-object",str(root/"rebuilt.obj"),"--symbol","entry"]
        for limit in (0,1,8192):
            result=subprocess.run(command+["--format","json","--row-limit",str(limit),"--fail-under","100"],capture_output=True,text=True,timeout=30)
            assert result.returncode==3,(result.stdout,result.stderr)
            value=json.loads(result.stdout)
            assert value["complete"] and value["extent_confirmed"] and not value["rows_complete"]
            assert value["row_count"]==8997 and value["row_limit"]==limit and len(value["rows"])==limit
            assert value["strict_percent"]<100 and value["placement_matches"]
            assert all(row["change"]==0 for row in value["rows"]),"Expected difference beyond displayed prefix"
        result=subprocess.run(command+["--row-limit","0","--format","text"],capture_output=True,text=True,timeout=30)
        assert result.returncode==3 and "Rows retained: 0/8997" in result.stdout and "INCOMPLETE" not in result.stdout
        # Restore the hidden last instruction. No display rows are needed for
        # a complete threshold decision; canonical source/image bytes stay fixed.
        import struct
        data=bytearray((root/"rebuilt.obj").read_bytes());raw=struct.unpack_from("<I",data,40)[0];data[raw+9000]=0xc3
        (root/"rebuilt.obj").write_bytes(data)
        result=subprocess.run(command+["--row-limit","0","--format","json","--fail-under","100"],capture_output=True,text=True,timeout=30)
        assert result.returncode==0,(result.stdout,result.stderr)
        value=json.loads(result.stdout);assert value["complete"] and not value["rows_complete"] and value["strict_percent"]==100 and not value["rows"]
        for bad in ("-1","+1","1.5","100001","184467440737095516160", ""):
            result=subprocess.run(command+["--row-limit",bad],capture_output=True,text=True,timeout=30)
            assert result.returncode!=0,(bad,result.stdout,result.stderr)
        package=root/"package"
        subprocess.run([str(args.cli.resolve()),"export",str(root/"project"),"--image",str(root/"original.exe"),"--module","unit","--out",str(package)],capture_output=True,check=True,timeout=30)
        package_command=[str(args.cli.resolve()),"diff","-","--target","package:"+str(package),"--unit","unit","--symbol","entry",
                         "--rebuilt-object",str(root/"rebuilt.obj"),"--row-limit","0","--format","json","--fail-under","100"]
        result=subprocess.run(package_command,capture_output=True,text=True,timeout=30);assert result.returncode==0,(result.stdout,result.stderr)
        value=json.loads(result.stdout);assert value["complete"] and not value["rows_complete"] and value["row_count"]==8997 and not value["rows"]
    print("diff_cli_workflow: passed")


if __name__ == "__main__":
    main()
