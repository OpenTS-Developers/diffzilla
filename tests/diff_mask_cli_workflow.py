"""Saved masks affect explicit CLI scores without changing mapping/export inputs."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from support.native_model import canonical_bytes, mapping_digest


def framed(files):
    digest = hashlib.sha256()
    for name, data in sorted(files.items()):
        for value in (name.encode("utf-8"), data):
            digest.update(struct.pack("<Q", len(value)))
            digest.update(value)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-mask-cli-") as temporary:
        root = Path(temporary) / "case"
        subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(root)], check=True, timeout=45)
        project, image, obj = root / "project", root / "original.exe", root / "rebuilt.obj"
        mask_path = project / "diff/masks.csv"
        initial = list(csv.DictReader(io.StringIO(mask_path.read_text(encoding="utf-8"))))
        assert len(initial) == 1
        original_mask = initial[0]
        fields = list(original_mask)
        mapping = mapping_digest(canonical_bytes(project), projection=True)
        input_images = (image.read_bytes(), obj.read_bytes())

        def save_mask(**changes):
            row = {**original_mask, **changes}
            stream = io.StringIO(newline="")
            writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
            writer.writeheader()
            writer.writerow(row)
            mask_path.write_text(stream.getvalue(), encoding="utf-8", newline="\n")

        def compare(expected=0, **extra):
            options = {"--image": str(image), "--rebuilt-object": str(obj), "--symbol": "entry",
                       "--format": "json", "--row-limit": "0", "--fail-under": "100"}
            options.update(extra)
            before = canonical_bytes(project)
            command = [str(args.cli.resolve()), "diff", str(project)]
            for key, value in options.items():
                if value is not None:
                    command.extend([key, str(value)])
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
            after = canonical_bytes(project)
            assert before == after and mapping_digest(after, projection=True) == mapping
            assert input_images == (image.read_bytes(), obj.read_bytes())
            if options["--format"] != "json" or expected not in (0, 3):
                return result.stdout
            value = json.loads(result.stdout)
            assert value["mapping_digest"] == mapping
            assert value["project_digest"] == framed(before)
            assert value["mask_binding"]["configuration_digest"] == framed(
                {name: data for name, data in before.items() if name == "diff.toml" or name.startswith("diff/")})
            return value

        report = compare()
        assert report["complete"] and report["extent_confirmed"] and report["rows"] == []
        assert report["strict_percent"] < 100 and report["effective_strict_percent"] == 100
        assert report["score_basis"] == "masked" and report["mask_binding"]["target"]["masked_bytes"] == 1
        assert report["mask_binding"]["definitions"][0]["note"] == original_mask["note"]
        assert report["mask_binding"]["usefulness"][0]["state"] == "covers-difference"
        save_mask(offset="2")
        unused = compare(3)
        assert unused["mask_binding"]["usefulness"][0]["state"] == "no-longer-needed"
        assert unused["mask_binding"]["usefulness"][0]["target"]["different_bytes"] == 0
        assert "no longer needed" in compare(3, **{"--format": "text"})
        save_mask(location="file", symbol="", offset="0x202", size="16")
        partial = compare(3)
        assert partial["mask_binding"]["usefulness"][0]["state"] == "matches-here"
        assert not partial["mask_binding"]["usefulness"][0]["target_covers_decision"]
        save_mask()
        raw = compare(3, **{"--masks": "off"})
        assert raw["complete"] and raw["score_basis"] == "raw" and raw["masked_measures"] is None
        assert not raw["mask_binding"]["enabled"]
        compare(**{"--score": "code-only"})
        text = compare(**{"--format": "text", "--row-limit": "8192"})
        assert "Effective:" in text and "[masked 1/0 B]" in text and original_mask["note"] in text and "Mask kinds" in text
        limited = compare(**{"--row-limit": "1"})
        assert limited["masked_measures"] == report["masked_measures"] and not limited["rows_complete"]

        def aggregate(expected=0, **extra):
            options = {"--image": str(image), "--unit": "unit", "--rebuilt-object": str(obj),
                       "--format": "json", "--fail-under": "100", "--row-limit": "0"}
            options.update(extra)
            before = canonical_bytes(project)
            command = [str(args.cli.resolve()), "diff", str(project)]
            for key, value in options.items():
                command.extend([key, str(value)])
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
            assert canonical_bytes(project) == before
            assert mapping_digest(before, projection=True) == mapping
            if options["--format"] != "json":
                return result.stdout
            value = json.loads(result.stdout)
            assert value["capabilities"]["masks"] is True
            return value

        raw_report = aggregate()
        assert raw_report["summary"]["analysis_complete"] and raw_report["gate"]["passed"]
        assert raw_report["score_basis"] == "masked" and raw_report["summary"]["strict_percent"] < 100
        assert raw_report["effective_summary"]["strict_percent"] == 100
        assert raw_report["mask_coverage"]["target_excluded_bytes"] == 1
        assert raw_report["masks"]["definitions"][0]["usefulness"] == "covers-difference"
        assert raw_report["masks"]["resolved_own_target_bytes"] == 1
        off = aggregate(3, **{"--masks": "off"})
        assert off["score_basis"] == "raw" and off["summary"]["analysis_complete"]
        assert off["summary"] == off["effective_summary"]
        assert off["settings_sha256"] != raw_report["settings_sha256"]
        assert off["settings"]["masks_enabled"] is False and raw_report["settings"]["masks_enabled"] is True
        published = root / "masked-report.json"
        delivered = aggregate(**{"--report": str(published)})
        assert json.loads(published.read_text(encoding="utf-8")) == delivered
        for limit in (1, 8192):
            displayed = aggregate(**{"--row-limit": limit})
            assert displayed["summary"] == raw_report["summary"]
            assert displayed["effective_summary"] == raw_report["effective_summary"]
            assert any(row.get("target_masked_bytes") == 1 for symbol in displayed["symbols"]
                       for row in symbol.get("rows", []))
        aggregate_text = aggregate(**{"--format": "text"})
        assert "Own mask bytes by kind" in aggregate_text
        # One selected unit, no library units: the figures say so and omit the library part.
        assert "\nEffective: 100.00% strict, selected unit (100.00% project units); " in aggregate_text, aggregate_text
        assert "% strict, selected unit (" in aggregate_text.split("\nEffective:")[0], aggregate_text
        assert "library units" not in aggregate_text and "\nProject units: Code " in aggregate_text, aggregate_text
        save_mask(offset="2")
        unused_report = aggregate(3)
        assert unused_report["masks"]["definitions"][0]["usefulness"] == "no-longer-needed"
        save_mask(side="both")
        missing = aggregate(3, **{"--rebuilt-object": str(root / "missing.obj")})
        assert not missing["gate"]["passed"] and not missing["summary"]["analysis_complete"]
        assert missing["mask_coverage"]["target_excluded_bytes"] == 1
        assert "missing-input" in missing["masks"]["definitions"][0]["observed_coordinates"]
        assert missing["masks"]["definitions"][0]["usefulness"] == "unknown"
        changed_name = root / "other.obj"
        assert obj.read_bytes().count(b"Entry\0\0\0") == 1
        changed_name.write_bytes(obj.read_bytes().replace(b"Entry\0\0\0", b"Other\0\0\0"))
        unmatched = aggregate(3, **{"--rebuilt-object": str(changed_name), "--fail-under": "0"})
        assert not unmatched["gate"]["passed"] and unmatched["mask_coverage"]["target_excluded_bytes"] == 1
        raw_start = struct.unpack_from("<I", changed_name.read_bytes(), 20 + 20)[0]
        save_mask(location="file", symbol="", offset=str(raw_start + 1), side="base")
        extra_base = aggregate(3, **{"--rebuilt-object": str(changed_name), "--fail-under": "0"})
        assert extra_base["mask_coverage"]["base_only_excluded_bytes"] == 1
        assert extra_base["masks"]["resolved_own_base_bytes"] == 1 and not extra_base["gate"]["passed"]
        save_mask(offset="0", size="6", side="both")
        empty_report = aggregate(3, **{"--fail-under": "0"})
        assert empty_report["effective_summary"]["strict_percent"] is None
        assert empty_report["summary"]["analysis_complete"] and not empty_report["gate"]["passed"]
        save_mask()
        for changes in ({"image_sha256": "0" * 64}, {"unit": "missing-unit"}, {"symbol": "missing-symbol"}):
            save_mask(**changes)
            unavailable = aggregate(3)
            assert unavailable["mask_coverage"]["target_excluded_bytes"] == 0
            assert unavailable["summary"] == unavailable["effective_summary"]
        save_mask()
        save_mask(side="both")
        both = compare()
        assert both["mask_binding"]["base"]["applied"][0]["offset"] == 1
        assert both["mask_binding"]["base_rva"] is False and both["base_section_offset"] == 0
        save_mask(side="base")
        base = compare()
        assert base["masked_measures"]["target_masked_bytes"] == 0 and base["masked_measures"]["base_masked_bytes"] == 1
        save_mask(location="rva", symbol="", offset="0x1001", side="both")
        rva = compare()
        assert rva["mask_binding"]["base"]["findings"][0]["state"] == "coordinate-unavailable"
        save_mask(location="rva", symbol="", offset="1", side="base")
        compare(3)
        save_mask(location="file", symbol="", offset="0x201")
        compare()
        for changes, state in [({"image_sha256": "0" * 64}, "other-image"),
                               ({"unit": "missing-unit"}, "other-unit"),
                               ({"symbol": "missing-symbol"}, "missing-anchor"),
                               ({"offset": "100"}, "outside-anchor"),
                               ({"kind": "post-link-patch", "patch": "missing-patch"}, "missing-patch")]:
            save_mask(**changes)
            stale = compare(3)
            assert stale["complete"] and stale["effective_strict_percent"] == stale["strict_percent"]
            if state == "other-unit":
                assert stale["warnings"] == ['Mask "review" refers to unknown object "missing-unit". Correct the mask\'s object in settings.']
                assert stale["mask_binding"]["definitions"] == []
                assert stale["mask_binding"]["target"]["findings"] == []
                assert stale["mask_binding"]["base"]["findings"] == []
            else:
                assert stale["mask_binding"]["target"]["findings"][0]["state"] == state
        save_mask(offset="0", size="6", side="both")
        empty = compare(3)
        assert empty["complete"] and empty["effective_strict_percent"] is None
        save_mask()
        library=root/"compiled.lib"
        coff=obj.read_bytes();raw_start=struct.unpack_from("<I",coff,40)[0]
        decoy=bytearray(coff);decoy[raw_start+1]=1
        library_bytes=bytearray(b"!<arch>\n");origins=[]
        for name,payload in ((b"decoy.obj/",decoy),(b"chosen.obj/",coff)):
            origins.append(len(library_bytes)+60)
            header=name.ljust(16)+b"0".ljust(12)+b"0".ljust(6)+b"0".ljust(6)+b"100644".ljust(8)+str(len(payload)).encode().ljust(10)+b"`\n"
            assert len(header)==60
            library_bytes.extend(header+payload)
            if len(library_bytes)%2:library_bytes.extend(b"\n")
        library.write_bytes(library_bytes)
        archive_options={"--rebuilt-object":str(library),"--archive-member":"name:chosen.obj"}
        save_mask(location="file",symbol="",side="base",offset=str(origins[1]+raw_start+1))
        archived=compare(**archive_options)
        assert archived["strict_percent"]<100 and archived["effective_strict_percent"]==100
        assert archived["mask_binding"]["base_file_offset"]==origins[1]+raw_start
        assert archived["mask_binding"]["base_input_sha256"]==archived["base_archive"]["sha256"]==hashlib.sha256(library_bytes).hexdigest()
        assert archived["mask_binding"]["base_member_identity"]==archived["base_archive"]["member_identity"]
        save_mask(location="file",symbol="",side="base",offset=str(raw_start+1))
        wrong_origin=compare(3,**archive_options)
        assert wrong_origin["mask_binding"]["base"]["applied"]==[]
        save_mask(side="base")
        symbolic=compare(**archive_options)
        assert symbolic["mask_binding"]["base"]["applied"][0]["offset"]==1
        save_mask(location="file",symbol="",offset="0x201")
        compare(**archive_options)
        compare(3,**{**archive_options,"--masks":"off"})
        save_mask()
        config_path = project / "diff.toml"
        config_path.write_text("schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='compiled.lib'\n",encoding="utf-8",newline="\n")
        configured_archive=compare(**{**archive_options,"--rebuilt-object":None})
        assert configured_archive["base_archive"]==archived["base_archive"]
        config_path.unlink()
        assert library.read_bytes()==library_bytes
        config_path = project / "diff.toml"
        config_path.write_text("schema_version=1\n[masks]\nenabled=false\n", encoding="utf-8", newline="\n")
        disabled = compare(3)
        assert not disabled["mask_binding"]["configured_enabled"] and not disabled["mask_binding"]["enabled"]
        enabled = compare(**{"--masks": "on"})
        assert not enabled["mask_binding"]["configured_enabled"] and enabled["mask_binding"]["enabled"]
        aggregate(3)
        overridden = aggregate(**{"--masks": "on"})
        assert not overridden["masks"]["configured_enabled"] and overridden["masks"]["enabled"]
        config_path.unlink()
        invalid = subprocess.run([str(args.cli.resolve()), "diff", str(project), "--image", str(image),
                                  "--symbol", "entry", "--rebuilt-object", str(obj), "--masks", "invalid"],
                                 capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert invalid.returncode not in (0, 3) and "on or off" in invalid.stderr
    print("diff_mask_cli_workflow: passed")


if __name__ == "__main__":
    main()
