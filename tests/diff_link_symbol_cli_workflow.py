"""Real linked bytes, scoped pairing, independent raw gates and symbolic scores."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def csv_bytes(fields, rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = str(args.cli.resolve())
    with tempfile.TemporaryDirectory(prefix="diffzilla-link-symbol-cli-") as temporary:
        root = Path(temporary) / "case"
        subprocess.run([str(args.driver.resolve()), "--emit", str(root)], check=True, timeout=30)
        project, original, base, mapping, manifest, obj = [root / n for n in
            ("project", "original.exe", "linked.exe", "linked.map", "inputs.json", "unit.obj")]
        base_bytes, object_bytes, manifest_bytes = base.read_bytes(), obj.read_bytes(), manifest.read_bytes()
        raw = [cli, "diff", str(project), "--mode", "linked", "--image", str(original), "--rebuilt-exe", str(base),
               "--map", str(mapping), "--link-inputs", str(manifest)]

        # The relinked file never matches the original byte for byte, so the masked
        # file comparison finds something and every run exits 3 or worse.
        def run(extra=(), symbol="entry", expected=3, json_format=True):
            before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
            command = [*raw, "--symbol", symbol, "--link-input", "unit", *extra]
            if json_format:
                command += ["--format", "json"]
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=30)
            assert result.returncode == expected, (command, result.returncode, result.stderr, result.stdout[-4000:])
            assert before == {p: p.read_bytes() for p in before}, "Selected diff modified an existing input"
            return json.loads(result.stdout) if json_format and result.stdout else result

        first = run(["--fail-under", "100"])
        value = first["results"]["symbolic"]
        assert first["capability"] == "incomplete" and first["capabilities"]["symbolic_selected_symbol"]
        assert value["available"] and value["scope"] == "selected-symbol" and not value["whole_image"]
        assert value["complete"] and value["extent_confirmed"] and value["gate_ready"]
        assert value["strict_percent"] == value["code_only_percent"] == 100
        assert value["verified_fields"] == 3 and value["unavailable_fields"] == 0
        assert value["target_rva"] == value["base_rva"] == 0x1000 and value["rva_delta"] == 0
        assert not first["results"]["raw_file"]["identical"] and first["gate"]["passed"]
        tokens = [t["text"] for r in value["rows"] for side in ("target", "base") for t in r[side]["tokens"]]
        assert "Data" in tokens and "Callee" in tokens and "__except_list" in tokens
        zero = run(["--row-limit", "0", "--fail-under", "100"])["results"]["symbolic"]
        assert zero["rows"] == [] and zero["row_count"] == value["row_count"] and zero["score"] == 100
        assert not zero["rows_complete"]
        text = run(["--fail-under", "100"], json_format=False).stdout
        assert "Symbolic selected symbol:" in text and "Symbolic: unavailable" not in text and "pass" in text
        mixed = run(["--fail-under", "100", "--require", "raw-file"], expected=3)
        assert not mixed["gate"]["passed"] and not mixed["gate"]["raw_passed"] and mixed["gate"]["symbolic"]["passed"]
        moved = run(["--unit", "unit", "--fail-under", "100"], symbol="callee")["results"]["symbolic"]
        assert moved["base_rva"] == 0x1100 and moved["target_rva"] == 0x1180 and moved["rva_delta"] == -0x80
        # The linked sizes come from the object, which records none, but they equal the sizes the mapping
        # records and every byte matches, so they are confirmed.
        for name in ("data", "bss"):
            data = run(["--fail-under", "100"], symbol=name, expected=3)["results"]["symbolic"]
            assert data["available"] and data["extent_confirmed"] and data["gate_ready"], data
            assert data["extent_settled_by"] == "sizes-and-bytes"
            assert data["data_statistics"]["state"] == "exact"
        invalid_output = root / "not-published.json"
        run(["--base-symbol", "missing", "--report", str(invalid_output)], expected=1)
        assert not invalid_output.exists()
        missing_id = [*raw, "--symbol", "entry", "--link-input", "missing"]
        result = subprocess.run(missing_id, capture_output=True, timeout=30)
        assert result.returncode == 1


        # Keep actual encoded words and raw identity separate from a proven
        # zero-addend path. A public name at the intermediate entry vetoes it.
        thunk = bytearray(base_bytes)
        struct.pack_into("<I", thunk, 0x206, 0x1040 - 0x100a)
        thunk[0x240] = 0xe9
        struct.pack_into("<I", thunk, 0x241, 0x1100 - 0x1045)
        base.write_bytes(thunk)
        redirected = run(["--fail-under", "100"])
        view = redirected["results"]["symbolic"]
        assert view["gate_ready"] and view["strict_percent"] == 100 and view["thunk_fields"] == 1
        assert view["verified_fields"] == 3 and not redirected["results"]["raw_file"]["identical"]
        facts = redirected["linked_objects"]
        assert facts["summary"]["thunk_fields"] == 1 and facts["summary"]["matched_fields"] == 2
        field = next(f for f in facts["fields"]["rows"] if f["target_name"] == "Callee")
        assert field["actual"] != field["expected"] and field["thunk_accepted"]
        assert field["state"] == "verified-thunk-alias" and field["thunk"]["equivalent_paths"]
        proof = field["thunk"]
        assert proof["relation"] == "actual-reaches-declared-entry"
        assert proof["image_sha256"] == hashlib.sha256(thunk).hexdigest()
        assert proof["actual"]["start_rva"] == 0x1040 and proof["expected"]["start_rva"] == 0x1100
        assert proof["actual"]["steps"] == [{"kind": "jmp-rel32", "source_rva": 0x1040,
                                             "size": 5, "target_rva": 0x1100, "iat_slot_rva": None}]
        run(["--fail-under", "100", "--require", "raw-file"], expected=3)
        original_map = mapping.read_bytes()
        mapping.write_bytes(original_map + b" 0001:00000040 OtherFunction 00401040 f other.obj\n")
        blocked = run(["--fail-under", "100"], expected=3)
        field = next(f for f in blocked["linked_objects"]["fields"]["rows"] if f["target_name"] == "Callee")
        assert field["thunk"]["equivalent_paths"] and field["thunk_named_conflict"] is not None
        assert not field["thunk_accepted"] and not blocked["results"]["symbolic"]["gate_ready"]
        mapping.write_bytes(original_map)
        struct.pack_into("<I", thunk, 0x241, 0xfffffffb)
        base.write_bytes(thunk)
        cyclic = run(["--fail-under", "100"], expected=3)
        assert not cyclic["results"]["symbolic"]["gate_ready"]
        base.write_bytes(base_bytes)

        # A stale object cannot symbolically hide a wrong pointer, even if masked.
        wrong = bytearray(base_bytes)
        wrong[0x201] ^= 1
        base.write_bytes(wrong)
        bad = run(["--fail-under", "100"], expected=3)
        assert bad["linked_objects"]["summary"]["mismatched_fields"] == 1
        assert not bad["results"]["symbolic"]["complete"] and bad["results"]["symbolic"]["unavailable_fields"] == 1
        assert bad["results"]["symbolic"]["code_only_percent"] < 100
        masks = root / "masks.csv"
        fields = ["id", "image_sha256", "unit", "location", "symbol", "offset", "size", "side", "kind", "note", "patch", "confirmed_large"]
        row = dict(zip(fields, ["pointer", hashlib.sha256(original.read_bytes()).hexdigest(), "unit", "symbol", "entry",
                                "1", "4", "both", "unsolved", "Reviewed field", "", "false"]))
        masks.write_bytes(csv_bytes(fields, [row]))
        masked = run(["--mask-file", str(masks), "--fail-under", "100"], expected=3)["results"]["symbolic"]
        assert masked["masking"]["target"]["masked_bytes"] == masked["masking"]["base"]["masked_bytes"] == 4
        assert not masked["complete"] and not masked["gate_ready"]
        base.write_bytes(base_bytes)

        # A real input change stays a complete code difference; a reviewed mask
        # may exclude it without altering raw scores or the linked input checks.
        variant = bytearray(object_bytes)
        count = struct.unpack_from("<H", variant, 2)[0]
        found = False
        for n in range(count):
            at = 20 + n * 40
            if bytes(variant[at:at + 8]).rstrip(b"\0") == b".text":
                payload = struct.unpack_from("<I", variant, at + 20)[0]
                variant[payload + 16] = 0xcb
                found = True
        assert found
        obj.write_bytes(variant)
        changed = bytearray(base_bytes)
        changed[0x210] = 0xcb
        base.write_bytes(changed)
        difference = run(["--fail-under", "100"], expected=3)["results"]["symbolic"]
        assert difference["complete"] and difference["extent_confirmed"] and difference["strict_percent"] < 100
        # Both sizes are recorded, so nothing else settled the size and the key is left out.
        assert "extent_settled_by" not in difference, difference
        row.update(id="return", offset="16", size="1", note="Reviewed code difference")
        masks.write_bytes(csv_bytes(fields, [row]))
        effective = run(["--mask-file", str(masks), "--fail-under", "100"])["results"]["symbolic"]
        assert effective["strict_percent"] == 100 and effective["unmasked_strict_percent"] < 100 and effective["gate_ready"]
        assert effective["masking"]["base"]["masked_bytes"] == 1
        run(["--mask-file", str(masks), "--masks", "off", "--fail-under", "100"], expected=3)
        row.update(offset="0", size="17")
        masks.write_bytes(csv_bytes(fields, [row]))
        all_masked = run(["--mask-file", str(masks), "--fail-under", "0"], expected=3)["results"]["symbolic"]
        assert all_masked["score"] is None and not all_masked["gate_ready"]
        obj.write_bytes(object_bytes)
        base.write_bytes(base_bytes)

        # Archive payload coordinates must never replace executable offsets.
        library = root / "parts.lib"
        header = ("unit.obj/").ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8) + str(len(object_bytes)).ljust(10) + "`\n"
        assert len(header) == 60
        library.write_bytes(b"!<arch>\n" + header.encode("ascii") + object_bytes + (b"\n" if len(object_bytes) % 2 else b""))
        map_bytes = mapping.read_bytes()
        mapping.write_bytes(map_bytes.replace(b"unit.obj", b"parts.lib:unit.obj"))
        archived = json.loads(manifest_bytes)
        archived["inputs"][0].update(path="parts.lib", member="unit.obj", map_object="parts.lib:unit.obj")
        manifest.write_bytes(json.dumps(archived).encode("utf-8"))
        row.update(id="archive-return", location="file", symbol="", offset="528", size="1", side="base")
        masks.write_bytes(csv_bytes(fields, [row]))
        from_archive = run(["--mask-file", str(masks), "--fail-under", "100"])
        assert from_archive["linked_objects"]["inputs"][0]["archive"]["member_name"] == "unit.obj"
        view = from_archive["results"]["symbolic"]
        assert view["base_file_offset"] == 512 and view["masking"]["base"]["spans"] == [{"offset": 16, "size": 1}]
        assert view["masking"]["target"]["masked_bytes"] == 0
        mapping.write_bytes(map_bytes)
        manifest.write_bytes(manifest_bytes)

        # Retained project pairing and independent comparison checkboxes apply.
        renamed = False
        for p in (project / "symbols").glob("*.csv"):
            records = list(csv.DictReader(io.StringIO(p.read_bytes().decode("utf-8"))))
            if any(r["id"] == "entry" for r in records):
                for r in records:
                    if r["id"] == "entry": r["name"] = "MappedEntry"
                p.write_bytes(csv_bytes(list(records[0]), records))
                renamed = True
        assert renamed
        run(expected=1)
        explicit = run(["--base-symbol", "Entry", "--fail-under", "100"])["results"]["symbolic"]
        assert explicit["pairing_rule"] == "explicit selection"
        (project / "diff").mkdir()
        (project / "diff/pairs.csv").write_bytes(b"id,unit,target,base_symbol\npair,unit,entry,Entry\n")
        (project / "diff.toml").write_bytes(b"schema_version = 1\n[criteria]\nname = false\nmapped_address = true\n")
        saved = run(["--fail-under", "100", "--score", "code-only"])["results"]["symbolic"]
        assert saved["pairing_rule"] == "saved manual pair" and not saved["criteria"]["name"] and saved["criteria"]["mapped_address"]
        assert saved["score_kind"] == "code-only" and saved["score"] == 100

        # Selection remains explicit and mode-specific.
        for extra in (["--symbol", "entry"], ["--link-input", "unit"], ["--fail-under", "100"]):
            result = subprocess.run([*raw, *extra], capture_output=True, timeout=30)
            assert result.returncode == 2
        standalone = [cli, "diff", "-", *raw[3:], "--symbol", "entry", "--link-input", "unit"]
        assert subprocess.run(standalone, capture_output=True, timeout=30).returncode == 2
        assert original.read_bytes() and mapping.read_bytes() and manifest.read_bytes() == manifest_bytes
    print("Linked selected-symbol normalization, gates, data extents, masks and saved pairing passed.")


if __name__ == "__main__":
    main()
