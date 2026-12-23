"""Explicit linked inputs are data; masks never excuse their relocation equations."""
import argparse
import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile

from omf_library_workflow import function, library


def archive_member(name, data):
    header = (name + "/").ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8) + str(len(data)).ljust(10) + "`\n"
    assert len(header) == 60
    return b"!<arch>\n" + header.encode("ascii") + data + (b"\n" if len(data) % 2 else b"")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-link-objects-cli-") as temporary:
        root = Path(temporary) / "case"
        subprocess.run([str(args.driver.resolve()), "--emit", str(root)], check=True, timeout=30)
        base, target, obj, map_file, manifest = [root / n for n in ("linked.exe", "original.exe", "unit.obj", "linked.map", "inputs.json")]
        target.write_bytes(base.read_bytes())
        original_map, original_obj, original_exe = map_file.read_bytes(), obj.read_bytes(), base.read_bytes()
        map_hash = hashlib.sha256(original_map).hexdigest()
        proposal = {"schema": "diffzilla.link-inputs", "schema_version": 1,
                    "inputs": [{"id": "unit", "map_object": "unit.obj", "path": "unit.obj"}]}
        sources = [base, target, obj, map_file, manifest]

        def save(value):
            manifest.write_bytes(json.dumps(value).encode("utf-8"))

        save(proposal)

        def run(extra=(), expected=0):
            before = {p: p.read_bytes() for p in sources if p.exists()}
            command = [str(args.cli.resolve()), "diff", "-", "--mode", "linked", "--image", str(target),
                       "--rebuilt-exe", str(base), "--map", str(map_file), "--link-inputs", str(manifest), *extra]
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=30)
            assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
            assert before == {p: p.read_bytes() for p in before}, "Linked input analysis mutated a source"
            return result

        def report(extra=(), expected=0):
            result = json.loads(run(["--format", "json", *extra], expected).stdout)
            assert result["capability"] == "incomplete" and result["capabilities"]["linked_object_equations"]
            assert not result["results"]["symbolic"]["available"]
            e = result["linked_objects"]
            assert e["manifest_sha256"] == hashlib.sha256(manifest.read_bytes()).hexdigest()
            assert e["image_sha256"] == hashlib.sha256(base.read_bytes()).hexdigest()
            assert not e["final_link_resolution"] and not e["build_set_verified"] and e["matching_original_byte_credit"] == 0
            return result

        first = report(["--require", "raw-file"])
        evidence = first["linked_objects"]
        assert first["gate"]["passed"] and evidence["summary"]["matched_fields"] == 3
        assert evidence["summary"]["consistent_sections"] == 3 and evidence["summary"]["reserved_sections"] == 1
        assert evidence["summary"]["consistent_initialized_bytes"] == 26 and evidence["summary"]["consistent_reserved_input_bytes"] == 64
        fields = evidence["fields"]["rows"]
        assert [f["expected"] for f in fields] == [0x403004, 0xf6, 0]
        assert [f["addend"] for f in fields] == [4, 0, 0]
        assert fields[-1]["target_name"] == "__except_list" and fields[-1]["target_source"] == "object-absolute"
        assert fields[-1]["target_value"] == 0 and fields[-1]["source_rva"] == 0x100c
        zero = report(["--row-limit", "0"])["linked_objects"]
        assert zero["summary"] == evidence["summary"] and zero["fields"]["rows"] == [] and not zero["fields"]["rows_complete"]
        visible=run().stdout
        assert "Relocation equations: 3 matched" in visible and "MAP only" not in visible
        assert "not supplied" not in visible and "pending" in visible
        output = root / "report.json"
        saved = run(["--format", "json", "--report", str(output)])
        assert output.read_bytes() == saved.stdout.encode("utf-8")
        run(["--report", str(output)], 1)

        # A listed mask can change masked identity but cannot hide a wrong object equation.
        bad = bytearray(original_exe)
        bad[0x201] ^= 1
        base.write_bytes(bad)
        mismatch = report(expected=3)
        assert not mismatch["results"]["masked_file"]["identical"]
        assert mismatch["linked_objects"]["summary"]["mismatched_fields"] == 1
        mask = root / "mask.csv"
        stream = io.StringIO(newline="")
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["id", "image_sha256", "unit", "location", "symbol", "offset", "size", "side", "kind", "note", "patch", "confirmed_large"])
        writer.writerow(["field", hashlib.sha256(target.read_bytes()).hexdigest(), "", "file", "", "513", "4", "both", "unsolved", "Reviewed test range", "", "false"])
        mask.write_bytes(stream.getvalue().encode("utf-8"))
        masked = report(["--mask-file", str(mask), "--require", "masked-file"])
        assert masked["gate"]["passed"] and masked["linked_objects"]["summary"]["mismatched_fields"] == 1
        base.write_bytes(original_exe)

        pinned = copy.deepcopy(proposal)
        pinned["map_sha256"] = map_hash
        pinned["image_sha256"] = hashlib.sha256(original_exe).hexdigest()
        pinned["inputs"][0]["object_sha256"] = hashlib.sha256(original_obj).hexdigest()
        save(pinned)
        assert report()["linked_objects"]["summary"] == evidence["summary"]
        for key in ("map_sha256", "image_sha256"):
            wrong = copy.deepcopy(pinned)
            wrong[key] = "a" * 64
            save(wrong)
            run([], 1)
        wrong = copy.deepcopy(pinned)
        wrong["inputs"][0]["object_sha256"] = "a" * 64
        save(wrong)
        failed_output = root / "must-not-exist.json"
        run(["--report", str(failed_output)], 1)
        assert not failed_output.exists()

        duplicate = copy.deepcopy(proposal)
        duplicate["inputs"].append({**duplicate["inputs"][0], "id": "duplicate"})
        save(duplicate)
        ambiguous = report()["linked_objects"]
        assert ambiguous["summary"]["ambiguous_sections"] == 8 and ambiguous["summary"]["matched_fields"] == 0
        # Explicit line ownership reserves those records before unscoped origin matching.
        duplicate["map_sha256"] = map_hash
        baseline_map = first["link_map"]["symbols"]["rows"]
        duplicate["inputs"][0]["map_lines"] = [s["line"] for s in baseline_map]
        save(duplicate)
        scoped = report()["linked_objects"]
        assert scoped["summary"]["ambiguous_sections"] == 0 and scoped["summary"]["unplaced_sections"] == 4
        assert scoped["summary"]["matched_fields"] == 3
        no_pin = copy.deepcopy(duplicate)
        del no_pin["map_sha256"]
        save(no_pin)
        run([], 1)

        coff = root / "objects.lib"
        coff.write_bytes(archive_member("unit.obj", original_obj))
        sources.append(coff)
        archived = copy.deepcopy(proposal)
        archived["inputs"][0].update(path="objects.lib", member="unit.obj", container_sha256=hashlib.sha256(coff.read_bytes()).hexdigest())
        save(archived)
        archive_report = report()["linked_objects"]
        assert archive_report["summary"] == evidence["summary"]
        origin = archive_report["inputs"][0]["archive"]
        assert origin["sha256"] == hashlib.sha256(coff.read_bytes()).hexdigest() and origin["member_name"] == "unit.obj"
        archived["inputs"][0]["member"] = "id:" + origin["member_identity"]
        save(archived)
        assert report()["linked_objects"]["summary"] == evidence["summary"]
        archived["inputs"][0]["member"] = "absent.obj"
        save(archived)
        run([], 1)

        # The same list with a module of an OMF library, which the MAP doesn't place.
        omf = root / "omf.lib"
        omf.write_bytes(library([function("C:\\build\\helper.c", "helper_", b"\xc3")]))
        sources.append(omf)
        listed = copy.deepcopy(proposal)
        listed["inputs"].append({"id": "helper", "map_object": "omf:helper.obj", "path": "omf.lib", "member": "helper.c"})
        save(listed)
        both = report()["linked_objects"]
        assert both["summary"]["matched_fields"] == evidence["summary"]["matched_fields"]
        assert both["inputs"][1]["archive"]["member_name"] == "C:\\build\\helper.c", both["inputs"][1]
        listed["inputs"][1]["member"] = "helper.obj"
        save(listed)
        assert "OMF library input: member name is missing" in run([], 1).stderr

        raw_origin = copy.deepcopy(proposal)
        del raw_origin["inputs"][0]["map_object"]
        raw_origin["inputs"][0]["map_object_hex"] = b"unit\xe9.obj".hex()
        map_file.write_bytes(original_map.replace(b"unit.obj", b"unit\xe9.obj"))
        save(raw_origin)
        assert report()["linked_objects"]["summary"] == evidence["summary"]
        map_file.write_bytes(original_map)

        invalid = []
        for version in (True, 1.0, 2):
            value = copy.deepcopy(proposal)
            value["schema_version"] = version
            invalid.append(value)
        for key, value in (("build", "never"), ("path", ""), ("map_object", ""), ("member", ""),
                           ("map_object_hex", "xx"), ("container_sha256", "a" * 64), ("map_lines", [1])):
            bad = copy.deepcopy(proposal)
            bad["inputs"][0][key] = value
            invalid.append(bad)
        bad = copy.deepcopy(proposal)
        bad["inputs"].append(copy.deepcopy(bad["inputs"][0]))
        invalid.append(bad)
        for value in invalid:
            save(value)
            run([], 1)
        manifest.write_bytes(b'{"schema":"diffzilla.link-inputs","schema":"diffzilla.link-inputs","schema_version":1,"inputs":[]}')
        run([], 1)
        manifest.write_bytes(b" " * (1024 * 1024 + 1))
        run([], 1)
        save(proposal)
        missing_map = subprocess.run([str(args.cli.resolve()), "diff", "-", "--mode", "linked", "--image", str(target),
                                     "--rebuilt-exe", str(base), "--link-inputs", str(manifest)], capture_output=True, timeout=30)
        assert missing_map.returncode == 2
        wrong_mode = subprocess.run([str(args.cli.resolve()), "diff", "-", "--link-inputs", str(manifest)], capture_output=True, timeout=30)
        assert wrong_mode.returncode == 2
        assert base.read_bytes() == original_exe and obj.read_bytes() == original_obj and map_file.read_bytes() == original_map
    print("Linked input manifest, archive, relocation, mask and read-only workflow checks passed.")


if __name__ == "__main__":
    main()
