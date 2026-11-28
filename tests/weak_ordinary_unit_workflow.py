"""Inspect ordinary/weak unit output independently; generated input images/objects are never executed."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)

def run(command, success=True):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=180)
    assert (result.returncode == 0) == success, (command, result.returncode, result.stdout, result.stderr)
    return result

class Object:
    def __init__(self, path):
        self.data = path.read_bytes()
        machine, sections, _, table, count, optional, _ = struct.unpack_from("<HHIIIHH", self.data)
        assert machine == 0x14c and optional == 0 and sections > 0
        strings = table + count * 18
        length = struct.unpack_from("<I", self.data, strings)[0]
        assert length >= 4 and strings + length == len(self.data)
        self.symbols = {}
        index = 0
        while index < count:
            at = table + index * 18
            raw = self.data[at:at + 8]
            if raw[:4] == bytes(4):
                offset = struct.unpack_from("<I", raw, 4)[0]
                assert 4 <= offset < length
                end = self.data.index(b"\0", strings + offset, strings + length)
                name = self.data[strings + offset:end].decode("ascii")
            else:
                name = raw.rstrip(b"\0").decode("ascii")
            value, section, kind, storage, auxiliaries = struct.unpack_from("<IhHBB", self.data, at + 8)
            assert index + auxiliaries < count
            aux = self.data[at + 18:at + (auxiliaries + 1) * 18]
            self.symbols[index] = dict(name=name, value=value, section=section, type=kind, storage=storage, aux=aux)
            index += 1 + auxiliaries
        self.sections = []
        self.relocations = []
        for n in range(sections):
            at = 20 + n * 40
            size, raw, records = struct.unpack_from("<III", self.data, at + 16)
            number = struct.unpack_from("<H", self.data, at + 32)[0]
            assert raw + size <= len(self.data) and records + number * 10 <= len(self.data)
            self.sections.append(dict(size=size, raw=raw))
            for k in range(number):
                offset, target, kind = struct.unpack_from("<IIH", self.data, records + k * 10)
                assert target in self.symbols and kind in (6, 20) and offset + 4 <= size and raw
                self.relocations.append((n + 1, offset, target, kind, struct.unpack_from("<i", self.data, raw + offset)[0]))

    def named(self, name):
        found = [(index, symbol) for index, symbol in self.symbols.items() if symbol["name"] == name]
        assert len(found) == 1, (name, found)
        return found[0]

    def field(self, name, offset, target_name, kind):
        _, owner = self.named(name)
        assert owner["section"] > 0 and owner["type"] == 0x20 and len(owner["aux"]) == 18
        fields = [r for r in self.relocations
                  if r[0] == owner["section"] and r[1] == owner["value"] + offset]
        assert len(fields) == 1, fields
        _, _, target, actual_kind, addend = fields[0]
        assert actual_kind == kind and addend == 0 and self.symbols[target]["name"] == target_name, fields
        return owner, self.symbols[target]

def evidence(project):
    return [row for path in sorted(project.glob("evidence/*.csv"))
            for row in csv.DictReader(path.read_text(encoding="utf-8").splitlines())]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--old-reader", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-ordinary-unit-") as temporary:
        root = Path(temporary) / "cases"
        run([args.driver.resolve(), "--work-dir", root])
        before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
        for file, target, weak in (("ordinary.obj", "_target-a", True), ("weak.obj", "_Weak", True),
                                   ("neutral.obj", "_target-a", False)):
            obj = Object(root / file)
            owner, field = obj.field("_caller-a", 1, target, 20)
            assert struct.unpack_from("<I", owner["aux"], 4)[0] == 6
            payload = obj.sections[owner["section"] - 1]["raw"] + owner["value"]
            assert obj.data[payload:payload + 6] == bytes.fromhex("e800000000c3")
            records = [s for s in obj.symbols.values() if s["storage"] == 105]
            assert len(records) == int(weak), records
            if weak:
                index, primary = obj.named("_Weak")
                assert primary["section"] == 0 and primary["value"] == 0 and len(primary["aux"]) == 18
                fallback, search = struct.unpack_from("<II", primary["aux"])
                assert obj.symbols[fallback]["name"] == "_target-a" and search == 2
                assert primary["aux"][8:] == bytes(10)
                if file == "ordinary.obj":
                    assert not any(r[2] == index for r in obj.relocations), "Unused declaration was accidentally applied"
            else:
                assert field["storage"] == 2
        absolute = Object(root / "absolute/absolute.obj")
        owner, target = absolute.field("Entry", 2, "__except_list", 6)
        # Native export leaves the CRT-owned definition to the real linker.
        assert target["section"] == 0 and target["value"] == 0 and target["storage"] == 2, target
        defined_absolute = Object(root / "absolute/absolute-definition.obj")
        _, defined_target = defined_absolute.field("Entry", 2, "__except_list", 6)
        assert defined_target["section"] == -1 and defined_target["value"] == 0 and defined_target["storage"] == 2
        start = absolute.sections[owner["section"] - 1]["raw"] + owner["value"]
        assert absolute.data[start:start + 7] == bytes.fromhex("64a100000000c3")
        assert not any(s["storage"] == 105 for s in absolute.symbols.values())

        project = root / "ordinary-project"
        manifest = project_format.derived_manifest(project)
        assert manifest["required_features"]["weak-externals"] == 1
        rows = evidence(project)
        marker = next(r for r in rows if r["kind"] == "weak-reference-v2")
        detail = json.loads(marker["detail"])
        assert detail == dict(version=2, expression="ordinary", unit_kind="unit", unit="unit-a",
                              context="emission", source="caller-a-copy")
        assert marker["entity"] == "call"
        assert any(r["kind"] == "weak-reference-v1" and json.loads(r["detail"])["context"] == "member" for r in rows)
        canonical = [r for path in project.glob("relocs/*.csv")
                     for r in csv.DictReader(path.read_text(encoding="utf-8").splitlines()) if r["id"] == "call"]
        assert len(canonical) == 1 and canonical[0]["target"] == "target" and int(canonical[0]["addend"], 0) == 0
        assert canonical[0]["state"] == "accepted"
        published = tomllib.loads((root / "ordinary-package/export.toml").read_text(encoding="utf-8"))
        assert published["revision"] == 2 and (root / "ordinary-package/weak-externals-v1.csv").is_file()
        with (root / "ordinary-package/weak-ordinary-overrides-v2.csv").open(encoding="utf-8", newline="") as stream:
            ordinary_rows = list(csv.DictReader(stream))
        assert len(ordinary_rows) == 1 and ordinary_rows[0]["override"] == "ordinary"
        assert ordinary_rows[0]["relocation"] == "copy:caller-a-copy:call" and ordinary_rows[0]["source"] == "caller-a-copy"

        if args.old_reader:
            # Positive control: the same host reader accepts this v1 fixture.
            legacy_project = root / "v1-project"
            legacy_header = project_format.derived_manifest(legacy_project)
            assert legacy_header["required_features"]["weak-externals"] == 1
            legacy_image = root / "routing.exe"
            assert hashlib.sha256(legacy_image.read_bytes()).hexdigest() == legacy_header["image"]["sha256"]
            run([args.old_reader.resolve(), "check", legacy_project, "--image", legacy_image])
            refused = run([args.old_reader.resolve(), "check", project], success=False)
            assert "weak-externals" in refused.stderr + refused.stdout
            older = Path(temporary) / "downgraded"
            shutil.copytree(project, older)
            header = older / "project.toml"
            text, count = re.subn(r'(?m)^(\s*(?:"weak-externals"|weak-externals)\s*=\s*)2\s*$', r"\g<1>1",
                                  header.read_text(encoding="utf-8"))
            assert count == 1
            # Native metadata requires LF; platform newline conversion would
            # test text admission rather than reserved-record compatibility.
            header.write_text(text, encoding="utf-8", newline="\n")
            refused = run([args.old_reader.resolve(), "check", older], success=False)
            assert "weak" in (refused.stderr + refused.stdout).lower(), (refused.stdout, refused.stderr)
            print("Old-reader compatibility: v1 accepted; v2 feature and header-downgraded v2 record refused")
        assert all(hashlib.sha256(p.read_bytes()).hexdigest() == h for p, h in before.items()), "Read-only checks changed inputs"
    print("Ordinary unit controls: independent raw COFF targets, unused weak auxiliary, CRT extern/ABS distinction and native metadata passed")

if __name__ == "__main__":
    main()
