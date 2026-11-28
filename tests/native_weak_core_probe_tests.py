"""Portable gate for native weak-emitter objects observed with legacy LINK."""
import argparse
import copy
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from probe_native_weak_coff import DATA, MARKER, provider
from coff_weak_workflow import inspect, require

HERE = ROOT / "tests/fixtures/diff-toolchain/weak-link"
OBSERVER_SOURCES = {"tools/probe_native_weak_coff.py", "tools/probe_diff_toolchain.py",
                    "tools/coff_reader.py", "tests/coff_weak_workflow.py"}
PRODUCER_SOURCES = {"tests/coff_weak_tests.cpp", "src/model.cpp", "src/coff.cpp",
                    "include/diffzilla/model.hpp", "include/diffzilla/coff.hpp"}
EXPECTED = {f"{search}-{'function' if function else 'data'}-{'defined' if defined else 'external'}":
            (search, function, defined) for search in (1, 2, 3) for function in (False, True) for defined in (False, True)}
ROOT_KEYS = {"schema", "profile", "tools", "source_sha256", "objects", "cases", "generated_images_executed"}
CASE_KEYS = {"case", "search", "function", "defined", "exit", "errors", "entry_rva", "target_rva",
             "field_kind", "fallback", "marker", "source_file_offset", "target_file_offset",
             "image_sha256", "negative_controls", "map_sha256"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def validate(record, profile, objects):
    require(set(record) == ROOT_KEYS and type(record["schema"]) is int and record["schema"] == 1, "observation schema")
    require(record["profile"] == profile and record["generated_images_executed"] is False, "profile/no execution")
    require(set(record["tools"]) == {"driver", "linker"} and all(digest(x) for x in record["tools"].values()), "tool hashes")
    previous = json.loads((HERE / (profile + "-observed.json")).read_text(encoding="utf-8"))
    require(record["tools"]["linker"] == previous["tools"]["LINK.EXE"], "same recorded legacy LINK binary")
    require(set(record["source_sha256"]) == OBSERVER_SOURCES | PRODUCER_SOURCES
            and all(digest(x) for x in record["source_sha256"].values()), "source identity set")
    # Observer recipe must match. Producer source hashes describe that recorded
    # run; current producer behavior is established by exact emitted object bytes.
    for name in OBSERVER_SOURCES:
        require(record["source_sha256"][name] == sha((ROOT / name).read_bytes()), "observer recipe identity")
    require(record["objects"] == {name: sha(data) for name, data in objects.items()}, "current emitted controls differ")
    rows = record["cases"]
    require(isinstance(rows, list) and len(rows) == len(EXPECTED)
            and {row.get("case") for row in rows} == set(EXPECTED), "complete unique observed cases")
    for row in rows:
        require(set(row) == CASE_KEYS, "closed case fields")
        search, function, defined = EXPECTED[row["case"]]
        require(type(row["search"]) is int and row["search"] == search and type(row["function"]) is bool
                and row["function"] == function and type(row["defined"]) is bool and row["defined"] == defined,
                "fixed case facts")
        require(type(row["exit"]) is int and row["exit"] == 0 and row["errors"] == [], "expected successful link")
        require(row["field_kind"] == ("REL32" if function else "DIR32"), "field kind")
        require(row["fallback"] == ("??_GBase@@UAEPAXI@Z" if function else "_GlobalData")
                and row["marker"] == (MARKER if function else DATA).hex(), "resolved fallback")
        require(type(row["negative_controls"]) is int and row["negative_controls"] == 6, "negative controls")
        require(digest(row["image_sha256"]) and digest(row["map_sha256"]), "linked artifact hashes")
        for name in ("entry_rva", "target_rva", "source_file_offset", "target_file_offset"):
            require(type(row[name]) is int and 0 < row[name] < 2**32, "bounded image coordinate")
        inspect(objects["objects/" + row["case"] + ".obj"], search, function, defined)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-native-weak-probe-") as temporary:
        out = Path(temporary) / "objects"
        reply = subprocess.run([str(args.driver.resolve()), "--emit-fixtures", str(out)], capture_output=True,
                               text=True, timeout=45)
        require(reply.returncode == 0, reply.stdout + reply.stderr)
        with (out / "objects.csv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        require(len(rows) == 12 and {row["case"] for row in rows} == set(EXPECTED), "native control set")
        for row in rows:
            search, function, defined = EXPECTED[row["case"]]
            require((row["search"], row["function"], row["defined"], row["writer"]) ==
                    (str(search), str(int(function)), str(int(defined)), "9"), "native artifact profile")
        objects = {"objects/" + name + ".obj": (out / (name + ".obj")).read_bytes() for name in EXPECTED}
        objects.update({"provider-function.obj": provider(True), "provider-data.obj": provider(False)})
        negatives = 0
        for profile in ("msvc5", "msvc6"):
            record = json.loads((HERE / (profile + "-native-core-observed.json")).read_text(encoding="utf-8"))
            validate(record, profile, objects)
            controls = []
            bad = copy.deepcopy(record); bad["cases"].pop(); controls.append(bad)
            bad = copy.deepcopy(record); bad["cases"][1] = copy.deepcopy(bad["cases"][0]); controls.append(bad)
            bad = copy.deepcopy(record); bad["cases"][0]["search"] = True; controls.append(bad)
            bad = copy.deepcopy(record); bad["cases"][0]["exit"] = 1; controls.append(bad)
            bad = copy.deepcopy(record); bad["cases"][0]["negative_controls"] = 0; controls.append(bad)
            bad = copy.deepcopy(record); bad["cases"][0]["field_kind"] = "ABS"; controls.append(bad)
            bad = copy.deepcopy(record); bad["cases"][0]["marker"] = "00"; controls.append(bad)
            bad = copy.deepcopy(record); bad["generated_images_executed"] = True; controls.append(bad)
            bad = copy.deepcopy(record); bad["tools"]["linker"] = "0" * 64; controls.append(bad)
            bad = copy.deepcopy(record); bad["source_sha256"]["tools/probe_native_weak_coff.py"] = "0" * 64; controls.append(bad)
            bad = copy.deepcopy(record); bad["objects"][next(iter(objects))] = "0" * 64; controls.append(bad)
            for bad in controls:
                try:
                    validate(bad, profile, objects)
                except (ValueError, KeyError, TypeError):
                    negatives += 1
                    continue
                raise AssertionError("Contradictory weak observation accepted")
    print(f"native_weak_core_probe: 24 recorded successful links, 144 linked-image/MAP counterexamples; {negatives} observation controls passed")


if __name__ == "__main__":
    main()
