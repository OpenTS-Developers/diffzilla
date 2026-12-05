"""Explicit PDB selection; synthetic object/PDB/image bytes are never executed."""
import argparse
import hashlib
import json
import shutil
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--types-reader", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-pdb-cli-") as temporary:
        root = Path(temporary)
        subprocess.run([str(args.driver), "--emit-pdb-fixture", str(root)], check=True, timeout=30)
        subprocess.run([str(args.types_reader), "--emit-pdb-fixture", str(root)], check=True, timeout=30)
        project = root / "data-project"
        before = {str(p.relative_to(project)): p.read_bytes() for p in project.rglob("*") if p.is_file() and ".local" not in p.parts}
        command = [str(args.cli), "diff", str(project), "--image", str(root / "original.exe"),
                   "--rebuilt-object", str(root / "server.obj"), "--symbol", "record"]
        def run(extra, expected=0, prefix=None):
            result = subprocess.run((prefix or command) + extra, capture_output=True, encoding="utf-8", timeout=60)
            assert result.returncode == expected, (result.returncode, result.stdout, result.stderr)
            return result
        raw = json.loads(run(["--format", "json"], 3).stdout)
        assert raw["base_bytes"] == 16 and raw["strict_percent"] == 75, raw
        assert raw["comparison_input_identity"] == raw["base_sha256"]
        assert raw["base_type_evidence"]["source"] == "type-server" and raw["base_type_evidence"]["pdb_sha256"] is None
        selected = json.loads(run(["--type-pdb", str(root / "selected.pdb"), "--format", "json"]).stdout)
        pdb_hash = hashlib.sha256((root / "selected.pdb").read_bytes()).hexdigest()
        assert selected["strict_percent"] == 100 and selected["base_bytes"] == selected["target_bytes"] == 12, selected
        assert selected["base_sha256"] == raw["base_sha256"]
        assert selected["comparison_input_identity"] != selected["base_sha256"]
        assert selected["base_type_evidence"] == dict(source="resolved-type-server", requested_signature=0x6ad81982,
                                                       requested_age=1, pdb_sha256=pdb_hash)
        assert "PDB type evidence " + pdb_hash in run(["--type-pdb", str(root / "selected.pdb")]).stdout
        equal = json.loads(run(["--type-pdb", str(root / "equal.pdb"), "--format", "json"]).stdout)
        assert equal["strict_percent"] == 100 and equal["comparison_input_identity"] != selected["comparison_input_identity"]
        for name, message in (("older.pdb", "older"), ("wrong.pdb", "signature"), ("absent.pdb", "PDB")):
            refused = run(["--type-pdb", str(root / name)], 1)
            assert message in refused.stderr, refused.stderr
        # No embedded path lookup: the base remains readable without --type-pdb.
        assert json.loads(run(["--format", "json"], 3).stdout)["base_bytes"] == 16
        aggregate = [str(args.cli), "diff", str(project), "--image", str(root / "original.exe"), "--all"]
        assert "single-symbol" in run(["--type-pdb", str(root / "absent.pdb")], 2, aggregate).stderr
        image = [str(args.cli), "diff", str(project), "--image", str(root / "original.exe"), "--mode", "image", "--rebuilt-object", str(root / "server.obj")]
        assert "single-symbol" in run(["--type-pdb", str(root / "absent.pdb")], 2, image).stderr
        payload = (root / "server.obj").read_bytes()
        header = f"{'unit.obj/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(payload):<10}`\n".encode("ascii")
        assert len(header) == 60
        (root / "unit.lib").write_bytes(b"!<arch>\n" + header + payload + (b"\n" if len(payload) % 2 else b""))
        archived = command.copy()
        archived[archived.index("--rebuilt-object") + 1] = str(root / "unit.lib")
        archive = json.loads(run(["--archive-member", "unit.obj", "--type-pdb", str(root / "selected.pdb"), "--format", "json"], prefix=archived).stdout)
        assert archive["strict_percent"] == 100 and archive["base_archive"] is not None
        assert archive["comparison_input_identity"] == selected["comparison_input_identity"]
        comdat = command.copy()
        comdat[comdat.index("--rebuilt-object") + 1] = str(root / "comdat.obj")
        logical = json.loads(run(["--type-pdb", str(root / "selected.pdb"), "--format", "json"], prefix=comdat).stdout)
        assert logical["strict_percent"] == 100 and logical["base_bytes"] == 12, logical
        scope = logical["data_record_scope"]
        assert scope["version"] == 2 and scope["base"]["state"] == "codeview-object"
        assert scope["base"]["allocation_bytes"] == 32 and scope["base"]["unclassified_trailing_bytes"] == 20
        assert scope["allocation_comparison"]["strict_percent"] == 37.5
        # The original's end, found without the object, equals the size the record states and every byte matches.
        assert scope["record_comparison"]["strict_percent"] == 100 and logical["extent_confirmed"], logical
        assert logical["extent_settled_by"] == "sizes-and-bytes"
        physical = json.loads(run(["--type-pdb", str(root / "selected.pdb"), "--data-scope", "allocation", "--format", "json"], 3, prefix=comdat).stdout)
        assert physical["strict_percent"] == 37.5 and physical["base_bytes"] == 32 and physical["data_scope"] == "allocation"
        package = root / "package"
        subprocess.run([str(args.cli), "export", str(project), "--module", "unit", "--image", str(root / "original.exe"), "--out", str(package)], check=True, capture_output=True, timeout=60)
        packaged = [str(args.cli), "diff", "-", "--target", "package:" + str(package), "--unit", "unit", "--symbol", "record", "--rebuilt-object", str(root / "server.obj")]
        result = json.loads(run(["--type-pdb", str(root / "selected.pdb"), "--format", "json"], prefix=packaged).stdout)
        assert result["strict_percent"] == 100 and result["base_bytes"] == 12 and result["base_type_evidence"] == selected["base_type_evidence"]
        assert result["comparison_input_identity"] == selected["comparison_input_identity"]
        package_comdat = packaged.copy()
        package_comdat[package_comdat.index("--rebuilt-object") + 1] = str(root / "comdat.obj")
        logical_package = json.loads(run(["--type-pdb", str(root / "selected.pdb"), "--format", "json"], prefix=package_comdat).stdout)
        assert logical_package["strict_percent"] == 100 and logical_package["base_bytes"] == 12
        assert logical_package["data_record_scope"]["base"]["unclassified_trailing_bytes"] == 20
        physical_package = json.loads(run(["--type-pdb", str(root / "selected.pdb"), "--data-scope", "allocation", "--format", "json"], 3, prefix=package_comdat).stdout)
        assert physical_package["strict_percent"] == 37.5 and physical_package["base_bytes"] == 32
        selection = root / "unit-types.csv"
        selection.write_text("unit,pdb\nunit,selected.pdb\n", encoding="utf-8")
        aggregate_comdat = comdat.copy()
        at = aggregate_comdat.index("--symbol"); del aggregate_comdat[at:at+2]
        aggregate_comdat += ["--unit","unit"]
        batch = json.loads(run(["--type-pdb-map",str(selection),"--format","json"], 3, prefix=aggregate_comdat).stdout)
        assert batch["units"][0]["base_type_evidence"] == selected["base_type_evidence"]
        assert batch["units"][0]["object_sha256"] == logical["base_sha256"]
        assert batch["units"][0]["comparison_input_identity"] == logical["comparison_input_identity"]
        assert batch["summary"]["denominator"] == 32 and batch["summary"]["logical_symbols"] == 1
        # Opt-in discovery: the recorded PDB name beside the rebuilt object.
        undiscovered = json.loads(run(["--discover-type-pdb","--format","json"], 3, prefix=aggregate_comdat).stdout)
        assert undiscovered["units"][0]["discovered_pdb"] is None
        assert any("not found" in d for d in undiscovered["units"][0]["diagnostics"])
        # This fixture records c:\build\not-the-selected-name.pdb.
        beside = root / "not-the-selected-name.pdb"
        assert any(str(beside.as_posix()) + ": not found" in d for d in undiscovered["units"][0]["diagnostics"])
        shutil.copyfile(root / "selected.pdb", beside)
        found = json.loads(run(["--discover-type-pdb","--format","json"], 3, prefix=aggregate_comdat).stdout)
        assert found["units"][0]["base_type_evidence"] == selected["base_type_evidence"]
        assert found["units"][0]["discovered_pdb"].endswith("not-the-selected-name.pdb")
        assert found["units"][0]["comparison_input_identity"] == batch["units"][0]["comparison_input_identity"]
        assert json.loads(run(["--format","json"], 3, prefix=aggregate_comdat).stdout)["units"][0]["base_type_evidence"]["source"] == "type-server"
        beside.unlink()
        package_batch = package_comdat.copy()
        at = package_batch.index("--symbol"); del package_batch[at:at+2]
        packaged_types = json.loads(run(["--type-pdb-map",str(selection),"--format","json"], 3, prefix=package_batch).stdout)
        assert packaged_types["units"][0]["comparison_input_identity"] == batch["units"][0]["comparison_input_identity"]
        configured_project = root / "configured-project"
        shutil.copytree(project,configured_project)
        (configured_project / "diff.toml").write_text("schema_version=1\nrebuilt_root='..'\n[units.unit]\ntype_pdb_path='selected.pdb'\n",encoding="utf-8",newline="\n")
        configured_single = comdat.copy(); configured_single[2] = str(configured_project)
        default_single = json.loads(run(["--format","json"],prefix=configured_single).stdout)
        assert default_single["base_type_evidence"] == selected["base_type_evidence"]
        assert default_single["mapping_digest"] == logical["mapping_digest"]
        configured_batch = aggregate_comdat.copy(); configured_batch[2] = str(configured_project)
        default_batch = json.loads(run(["--format","json"],3,prefix=configured_batch).stdout)
        assert default_batch["units"][0]["base_type_evidence"] == selected["base_type_evidence"]
        selection.write_text("unit,pdb\n",encoding="utf-8")
        cleared = json.loads(run(["--type-pdb-map",str(selection),"--format","json"],3,prefix=configured_batch).stdout)
        assert cleared["units"][0]["base_type_evidence"]["source"] == "type-server"
        selection.write_text("unit,pdb\nunit,wrong.pdb\n", encoding="utf-8")
        bad_types = json.loads(run(["--type-pdb-map",str(selection),"--format","json"], 3, prefix=aggregate_comdat).stdout)
        assert not bad_types["summary"]["analysis_complete"] and not bad_types["threshold_ready"]
        assert bad_types["units"][0]["object_sha256"] == logical["base_sha256"]
        assert bad_types["units"][0]["comparison_input_identity"] is None
        run(["--type-pdb-map",str(selection),"--fail-under","0"],3,prefix=aggregate_comdat)
        image_inputs = root / "image-inputs"
        image_inputs.mkdir()
        shutil.copyfile(root / "comdat.obj", image_inputs / "server.obj")
        image_scan = image.copy()
        at = image_scan.index("--rebuilt-object"); image_scan[at:at+2] = ["--rebuilt-root",str(image_inputs)]
        selection.write_text("unit,pdb\nunit,selected.pdb\n",encoding="utf-8")
        image_types = json.loads(run(["--type-pdb-map",str(selection),"--format","json"],prefix=image_scan).stdout)
        assert image_types["inputs"][0]["unit_id"] == "unit" and image_types["inputs"][0]["type_server_selected"]
        assert image_types["inputs"][0]["sha256"] == logical["base_sha256"]
        assert image_types["inputs"][0]["base_type_evidence"] == selected["base_type_evidence"]
        image_record = next(r for r in image_types["symbols"] if r["name"] == "_record")
        assert image_record["base_bytes"] == 12 and image_record["allocation_base_bytes"] == 32
        # Image-mode discovery beside the scanned object; plain runs stay unchanged.
        plain_image = json.loads(run(["--format","json"],3,prefix=image_scan).stdout)
        assert "discovered_pdb" not in plain_image["inputs"][0]
        missing_image = json.loads(run(["--discover-type-pdb","--format","json"],3,prefix=image_scan).stdout)
        assert missing_image["inputs"][0]["discovered_pdb"] is None
        assert "not found" in missing_image["inputs"][0]["type_discovery_problem"]
        discover_cache = ["--discover-type-pdb", "--format", "json", "--cache", str(root / "discovery-cache")]
        assert json.loads(run(discover_cache, 3, prefix=image_scan).stdout) == missing_image
        missing_hit = run(discover_cache, 3, prefix=image_scan)
        assert "reused from the cache" in missing_hit.stderr and json.loads(missing_hit.stdout) == missing_image
        shutil.copyfile(root / "wrong.pdb", image_inputs / "not-the-selected-name.pdb")
        wrong_image = json.loads(run(["--discover-type-pdb","--format","json"],3,prefix=image_scan).stdout)
        assert wrong_image["inputs"][0]["discovered_pdb"] is None and wrong_image["inputs"][0]["base_type_evidence"]["source"] == "type-server"
        shutil.copyfile(root / "selected.pdb", image_inputs / "not-the-selected-name.pdb")
        found_image = json.loads(run(["--discover-type-pdb","--format","json"],prefix=image_scan).stdout)
        assert found_image["inputs"][0]["discovered_pdb"].endswith("image-inputs/not-the-selected-name.pdb")
        assert found_image["inputs"][0]["base_type_evidence"] == selected["base_type_evidence"]
        assert found_image["inputs"][0]["comparison_input_identity"] == image_types["inputs"][0]["comparison_input_identity"]
        found_record = next(r for r in found_image["symbols"] if r["name"] == "_record")
        assert found_record["base_bytes"] == 12 and found_record["allocation_base_bytes"] == 32
        found_miss = run(discover_cache, prefix=image_scan)
        assert "cache missed" in found_miss.stderr and json.loads(found_miss.stdout) == found_image
        found_hit = run(discover_cache, prefix=image_scan)
        assert "reused from the cache" in found_hit.stderr and json.loads(found_hit.stdout) == found_image
        (image_inputs / "not-the-selected-name.pdb").unlink()
        assert "image mode" in run(["--discover-type-pdb"], 2).stderr
        selection.write_text("unit,pdb\nunit,wrong.pdb\n",encoding="utf-8")
        image_bad = json.loads(run(["--type-pdb-map",str(selection),"--format","json"],3,prefix=image_scan).stdout)
        assert image_bad["inputs"][0]["comparison_input_identity"] is None
        assert next(r for r in image_bad["symbols"] if r["name"] == "_record")["state"] == "incomplete"
        run(["--type-pdb-map",str(selection)],2,prefix=image)
        selection.write_text("unit,pdb\nunit,selected.pdb\n",encoding="utf-8")
        explicit_image=json.loads(run(["--input-unit","unit","--type-pdb-map",str(selection),"--format","json"],3,prefix=image).stdout)
        assert explicit_image["inputs"][0]["unit_context"]=="explicit-unit"
        assert explicit_image["inputs"][0]["base_type_evidence"]==selected["base_type_evidence"]
        image_member=image.copy();image_member[image_member.index("--rebuilt-object")+1]=str(root/"unit.lib")
        member_types=json.loads(run(["--input-unit","unit","--archive-member","name:unit.obj","--type-pdb-map",str(selection),"--format","json"],3,prefix=image_member).stdout)
        assert len(member_types["inputs"])==1 and member_types["inputs"][0]["member_identity"]
        assert member_types["inputs"][0]["base_type_evidence"]==selected["base_type_evidence"]
        run(["--input-unit","unit"],1,prefix=image_member)
        run(["--input-unit","Unit"],1,prefix=image)
        run(["--input-unit","unit"],2,prefix=image_scan)
        run(["--archive-member","unit.obj"],2,prefix=image_scan)
        run(["--input-unit","unit"],2)

        selection.write_text("unit,pdb\nunknown,absent.pdb\n", encoding="utf-8")
        run(["--type-pdb-map",str(selection)],1,prefix=aggregate_comdat)
        run(["--type-pdb-map",str(selection)],2)
        after = {str(p.relative_to(project)): p.read_bytes() for p in project.rglob("*") if p.is_file() and ".local" not in p.parts}
        assert before == after, "PDB selection changed mapping metadata"


if __name__ == "__main__":
    main()
