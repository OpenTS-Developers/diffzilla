"""Package CLI comparisons use captured provenance, independent of a project."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import tomllib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-package-cli-") as directory:
        root = Path(directory) / "case"
        subprocess.run([str(args.driver.resolve()), "--work-dir", str(root)], check=True, timeout=90)
        packet = root / "routing-package"
        manifest = tomllib.loads((packet / "export.toml").read_text(encoding="utf-8"))
        context = root / "not-a-project"
        context.mkdir()
        (context / "project.toml").write_text("deliberately invalid TOML [", encoding="utf-8")
        packets = (packet, root / "manifest-1", root / "bss-package", root / "storage-package", root / "partial/partial-package",
                   root / "comparison-storage-package",
                   root / "data-views-package", root / "bss-views-package", root / "rejected-views-package")
        before = {str(path): path.read_bytes() for folder in packets for path in folder.rglob("*") if path.is_file()}
        view_metadata_before = {str(path): path.read_bytes() for name in ("data-views", "bss-views")
                                for path in (root / f"{name}-project").rglob("*")
                                if path.is_file() and path.suffix in (".toml", ".csv")}

        def compare(unit="unit-a", symbol="incoming", *, source=packet, base=None, image=None,
                    extra=(), expected=0, output_format="json"):
            if base is None:
                base = source / "objects" / ("unit.obj" if unit == "unit-a" else "other.obj")
            command = [str(args.cli.resolve()), "diff", str(context), "--target", f"package:{source}",
                       "--unit", unit, "--symbol", symbol, "--rebuilt-object", str(base), "--format", output_format]
            if image is not None:
                command += ["--image", str(image)]
            result = subprocess.run(command + list(extra), capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert result.returncode == expected, (command, result.stdout, result.stderr)
            return json.loads(result.stdout) if output_format == "json" and expected in (0, 3) else result

        # Member names are inert; duplicate names need content-bound identities.
        archived = bytearray(b"!<arch>\n")
        offsets = []
        original_object = (packet / "objects/unit.obj").read_bytes()
        def import_record(symbol, dll, hint):
            # A short import record for code, imported by its undecorated name.
            names = symbol.encode() + b"\0" + dll.encode() + b"\0"
            return struct.pack("<HHHHIIHH", 0, 0xFFFF, 0, 0x14C, 0, len(names), hint, 3 << 2) + names

        for name, payload in (("../unit.obj/", original_object), ("same.obj/", original_object),
                              ("same.obj/", original_object), ("opaque/", b"not an object"),
                              ("fixture.dll/", import_record("_Function@8", "fixture.dll", 42)),
                              ("fixture.dll/", import_record("_Other@4", "fixture.dll", 7)),
                              ("fixture.dll/", original_object)):
            offsets.append(len(archived))
            header = (name.encode().ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
                      + b"100644".ljust(8) + str(len(payload)).encode().ljust(10) + b"`\n")
            assert len(header) == 60
            archived.extend(header + payload)
            if len(archived) % 2:
                archived.extend(b"\n")
        library = root / "compiled.lib"
        library.write_bytes(archived)
        library_hash = hashlib.sha256(archived).hexdigest()
        archive_value = compare(base=library, extra=("--archive-member", "name:../unit.obj", "--fail-under", "100"))
        assert archive_value["strict_percent"] == 100
        provenance = archive_value["base_archive"]
        assert provenance["sha256"] == library_hash and provenance["member_identity"] == f"{library_hash}:{offsets[0]}"
        assert provenance["member_sha256"] == archive_value["base_sha256"] == hashlib.sha256(original_object).hexdigest()
        duplicate = compare(base=library, extra=("--archive-member", "same.obj"), expected=1)
        assert "ambiguous member name" in duplicate.stderr and "id:" in duplicate.stderr
        second = compare(base=library, extra=("--archive-member", f"id:{library_hash}:{offsets[2]}", "--fail-under", "100"))
        assert second["base_archive"]["member_index"] == 2 and second["strict_percent"] == 100
        # A name in another directory does not fall back to the file name.
        for member in ("missing.obj", "opaque", "id:" + "0" * 64 + ":8", "other/unit.obj"):
            compare(base=library, extra=("--archive-member", member), expected=1)
        # A member name matches with the other slash, in another case, or by its file name alone.
        for member in ("..\\UNIT.obj", "unit.obj"):
            spelled = compare(base=library, extra=("--archive-member", member, "--fail-under", "100"))
            assert spelled["base_archive"]["member_index"] == 0 and spelled["strict_percent"] == 100
        # An import record is not compared: LINK makes its thunk and IAT slot.
        record = compare(base=library, extra=("--archive-member", "fixture.dll", "--base-symbol", "_Function@8"), expected=3)
        assert record["state"] == "not compared" and record["reason"] == "supplied by the linker", record
        assert record["base_archive"]["member_index"] == 4 and record["symbol"] == "incoming", record
        assert record["import_record"] == {"dll": "fixture.dll", "symbol": "_Function@8", "import_name": "Function",
                                           "by_ordinal": False, "ordinal": None, "hint": 42, "type": "code"}, record
        assert record["message"] == ("fixture.dll is an import record for Function (by name, hint 42). LINK makes its "
                                     "thunk and IAT slot. Compare the import with --mode linked (Imports)."), record
        shown_record = compare(base=library, extra=("--archive-member", "FIXTURE.DLL", "--base-symbol", "__imp__Other@4"),
                               expected=3, output_format="text")
        assert shown_record.stdout.startswith("incoming: not compared, supplied by the linker\n"), shown_record.stdout
        assert "fixture.dll is an import record for Other (by name, hint 7)" in shown_record.stdout, shown_record.stdout
        by_id = compare(base=library, extra=("--archive-member", f"id:{library_hash}:{offsets[4]}"), expected=3)
        assert by_id["import_record"]["symbol"] == "_Function@8"
        unchosen = compare(base=library, extra=("--archive-member", "fixture.dll"), expected=1)
        assert "ambiguous member name; 3 members match" in unchosen.stderr, unchosen.stderr
        assert "import record for _Function@8" in unchosen.stderr, unchosen.stderr
        compare(base=library, expected=1)
        replaced = root / "changed-container.lib"
        changed_container=bytearray(archived)
        changed_container[offsets[3]+60]^=1
        replaced.write_bytes(changed_container)
        compare(base=replaced, extra=("--archive-member", f"id:{library_hash}:{offsets[0]}"), expected=1)
        reselection=compare(base=replaced, extra=("--archive-member", "../unit.obj", "--fail-under", "100"))
        assert reselection["base_archive"]["sha256"] != library_hash and reselection["base_sha256"] == provenance["member_sha256"]
        for arguments in (["--target", f"package:{packet}", "--unit", "unit-a"],
                          ["--image", str(root / "routing.exe"), "--unit", "unit-a"]):
            refused=subprocess.run([str(args.cli.resolve()), "diff", str(context), *arguments,
                                    "--rebuilt-object", str(library), "--archive-member", "../unit.obj"],
                                   capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert refused.returncode == 2 and not refused.stdout and "single-symbol" in refused.stderr
        saved_command=[str(args.cli.resolve()),"diff",str(root/"routing-project"),"--image",str(root/"routing.exe"),
                       "--symbol","incoming","--unit","unit-a","--rebuilt-object",str(library),
                       "--archive-member","../unit.obj","--format","json","--fail-under","100"]
        saved_result=subprocess.run(saved_command,capture_output=True,text=True,encoding="utf-8",timeout=60)
        assert saved_result.returncode==0,(saved_result.stdout,saved_result.stderr)
        saved_value=json.loads(saved_result.stdout)
        assert saved_value["source"]=="saved" and saved_value["strict_percent"]==100
        assert saved_value["base_archive"]==provenance and saved_value["mask_binding"]["base_input_sha256"]==library_hash
        record_command=[("fixture.dll" if part=="../unit.obj" else part) for part in saved_command[:-2]]
        saved_record=subprocess.run(record_command+["--base-symbol","_Function@8"],
                                    capture_output=True,text=True,encoding="utf-8",timeout=60)
        assert saved_record.returncode==3,(saved_record.stdout,saved_record.stderr)
        saved_record_value=json.loads(saved_record.stdout)
        assert saved_record_value["source"]=="saved" and saved_record_value["state"]=="not compared"
        assert library.read_bytes() == archived and not (root / "unit.obj").exists()
        value = compare(extra=("--fail-under", "100"))
        assert value["source"] == "package" and value["export_id"] == manifest["export_id"]
        assert value["project_digest"] is None and value["mapping_identity_version"] == 2
        assert value["package_format"] == "diffzilla-package" and value["package_revision"] == 2 and not value["image_verified"]
        assert value["weak_externals"] is False and value["replicated_definitions"] is False
        assert value["score"] == "strict" and value["fail_under"] == 100 and value["package_symbol_id"] == "incoming"
        assert value["package_object_sha256"] == hashlib.sha256((packet / "objects/unit.obj").read_bytes()).hexdigest()
        assert value["criteria"]["relax_externals"], "Package comparison inherited draft settings"
        value = compare(image=root / "routing.exe", extra=("--fail-under", "100"))
        assert value["image_verified"] and value["complete"] and value["strict_percent"] == 100
        value = compare(unit="unit-b", symbol="caller-b-copy", image=root / "routing.exe", extra=("--fail-under", "100"))
        assert value["symbol_id"] == "caller" and value["member_id"] == "caller-b" and value["emission_id"] == "caller-b-copy"
        # A package from before the format name is refused with advice to export again.
        old = compare(source=root / "manifest-1", expected=1)
        assert "Package from an older version: export it again with this one" in old.stderr, old.stderr
        value = compare(symbol="data-symbol", extra=("--fail-under", "100"), expected=3)
        assert value["strict_percent"] == 100 and not value["extent_confirmed"]
        value = compare(unit="unit", symbol="reserved", source=root / "bss-package", base=root / "bss-package/objects/unit.obj")
        assert value["strict_percent"] == 100 and value["complete"]
        value = compare(unit="module", symbol="function", source=root / "storage-package",
                        base=root / "storage-package/objects/module.obj", extra=("--fail-under", "100"))
        assert value["complete"] and value["strict_percent"] == 100 and value["annotations"]
        assert not any(".padding" in row["target"] for row in value["rows"] if row["target"])
        shown=compare(unit="module",symbol="function",source=root/"storage-package",
                      base=root/"storage-package/objects/module.obj",extra=("--show-padding","--fail-under","100"))
        assert shown["strict_percent"]==value["strict_percent"] and shown["show_padding"]
        assert any(".padding" in row["target"] for row in shown["rows"] if row["target"])
        for name, image in (("storage", root / "storage.exe"), ("comparison-storage", root / "comparison-storage.exe")):
            source = root / f"{name}-package"
            value = compare(unit="module", symbol="function", source=source, base=source / "objects/module.obj",
                            image=image, extra=("--fail-under", "100"))
            assert value["complete"] and value["strict_percent"] == 100 and value["image_verified"]
            if name == "comparison-storage":
                assert any("unproved" in note for note in value["annotations"])
                assert sum(".byte" in row["target"] for row in value["rows"] if row["target"]) == 3
        different = root / "different-storage.obj"
        changed_header = bytearray((root / "storage-package/objects/module.obj").read_bytes())
        changed_header[4] ^= 1
        different.write_bytes(changed_header)
        value = compare(unit="module", symbol="function", source=root / "storage-package", base=different,
                        extra=("--fail-under", "100"))
        assert value["complete"] and value["strict_percent"] == 100
        assert any("COFF-derived" in note for note in value["annotations"])
        for name in ("data-views", "bss-views"):
            source = root / f"{name}-package"
            for symbol in ("owner", "view", "same", "unknown", "partial", "head"):
                unknown = symbol in ("same", "unknown")
                partial = name == "data-views" and symbol in ("partial", "head")
                value = compare(unit="owner-module", symbol=symbol, source=source, base=source / "objects/owner.obj",
                                image=root / f"{name}.exe", extra=("--fail-under", "100"),
                                expected=3 if unknown or partial else 0)
                assert value["image_verified"] and value["annotations"]
                assert value["extent_confirmed"] != unknown
                if partial:
                    assert not value["complete"] and any("part of a relocation" in note for note in value["diagnostics"])
                else:
                    assert value["complete"] and value["strict_percent"] == 100
            for symbol in ("unknown", "view", "partial"):
                saved_view = subprocess.run([str(args.cli.resolve()), "diff", str(root / f"{name}-project"),
                    "--target", "saved", "--symbol", symbol, "--image", str(root / f"{name}.exe"),
                    "--rebuilt-object", str(source / "objects/owner.obj"), "--format", "json", "--fail-under", "100"],
                    capture_output=True, text=True, encoding="utf-8", timeout=60)
                # The view's end in the saved mapping is its owner's, found without the object. It equals the size the
                # object records and every byte matches, so it is confirmed; the others stay unconfirmed.
                settled = symbol == "view"
                assert saved_view.returncode == (0 if settled else 3), (saved_view.stdout, saved_view.stderr)
                saved_value = json.loads(saved_view.stdout)
                assert saved_value["source"] == "saved" and saved_value["extent_confirmed"] == settled
                assert saved_value.get("extent_settled_by") == ("sizes-and-bytes" if settled else None)
                assert any("Mapping-declared ordinary data view of owner" in note for note in saved_value["annotations"])
                if symbol == "unknown":
                    assert any("preview limited to the owner" in note for note in saved_value["annotations"])
                if name == "data-views" and symbol == "partial":
                    assert not saved_value["complete"] and any("Crossing or competing reference field" in note
                                                              for note in saved_value["diagnostics"])
        rejected_source = root / "rejected-views-package"
        for symbol in ("owner", "partial", "head"):
            value = compare(unit="owner-module", symbol=symbol, source=rejected_source,
                            base=rejected_source / "objects/owner.obj", image=root / "rejected-views.exe",
                            extra=("--fail-under", "100"))
            assert value["complete"] and value["strict_percent"] == 100 and value["code_only_percent"] == 100
            assert not any("Crossing or competing reference field" in note for note in value["diagnostics"])
        compare(image=root / "partial/original.exe", expected=1)
        compare(symbol="absent", expected=1)
        compare(extra=("--base-symbol", "absent"), expected=1)
        compare(extra=("--module", "unit"), expected=1)
        compare(extra=("--fail-under", "NaN"), expected=1)
        text = compare(output_format="text")
        assert f"Package {manifest['export_id']}" in text.stdout and "100.00% strict" in text.stdout

        changed = root / "changed.obj"
        raw = bytearray((packet / "objects/other.obj").read_bytes())
        with (packet / "contributions.csv").open(encoding="utf-8", newline="") as stream:
            contribution = next(row for row in csv.DictReader(stream) if row["emission"] == "caller-b-copy")
        offset = int(contribution["raw_offset"], 16)
        assert raw[offset] == 0xE8
        raw[offset] = 0xE9
        changed.write_bytes(raw)
        value = compare(unit="unit-b", symbol="caller-b-copy", base=changed, extra=("--fail-under", "100"), expected=3)
        assert value["strict_percent"] < 100 and value["base_sha256"] == hashlib.sha256(raw).hexdigest()

        saved = subprocess.run([str(args.cli.resolve()), "diff", str(root / "routing-project"), "--target", "saved",
            "--symbol", "incoming", "--image", str(root / "routing.exe"), "--rebuilt-object", str(packet / "objects/unit.obj"),
            "--format", "json", "--fail-under", "100"], capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert saved.returncode == 0, (saved.stdout, saved.stderr)
        saved_value = json.loads(saved.stdout)
        assert saved_value["source"] == "saved" and not saved_value["criteria"]["relax_externals"]
        for target in ("draft", "package:"):
            invalid = subprocess.run([str(args.cli.resolve()), "diff", "-", "--target", target, "--symbol", "incoming"],
                capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert invalid.returncode == 2, (invalid.stdout, invalid.stderr)
        after = {str(path): path.read_bytes() for folder in packets for path in folder.rglob("*") if path.is_file()}
        assert after == before, "Package CLI changed source artifacts"
        view_metadata_after = {str(path): path.read_bytes() for name in ("data-views", "bss-views")
                               for path in (root / f"{name}-project").rglob("*")
                               if path.is_file() and path.suffix in (".toml", ".csv")}
        assert view_metadata_after == view_metadata_before, "Saved data-view comparison changed mapping metadata"
        assert list(context.iterdir()) == [context / "project.toml"] and (context / "project.toml").read_text() == "deliberately invalid TOML ["
    print("diff_package_cli_workflow: passed")


if __name__ == "__main__":
    main()
