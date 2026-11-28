"""Derive portable grouped-section facts from probe_diff_toolchain.py observations.

The collector records every section of every probe object in observations.json.
This deriver reads that file only; it runs no tool. Its output pins the
collector, the observations and itself by SHA-256, so the facts stay bound to
the evidence they came from.
"""
import argparse
import hashlib
import json
from pathlib import Path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def derive(observations_bytes):
    result = json.loads(observations_bytes)
    variants = {}
    for name, obj in result["objects"].items():
        # The '$' suffix orders contributions inside the linked base section.
        variants[name] = [{"name": s["name"], "size": s["size"], "alignment": s["alignment"], "flags": s["flags"],
                           "selection": s["selection"],
                           "relocation_targets": [r["target"] for r in s["relocations"]]}
                          for s in obj["sections"] if "$" in s["name"] and not s["name"].startswith(".debug$")]
    return {"schema": 1, "profile": result["profile"], "collector_sha256": result["collector_sha256"],
            "coff_reader_sha256": result["coff_reader_sha256"], "source_hashes": result["sources"],
            "observations_sha256": sha(observations_bytes),
            "deriver_sha256": sha(Path(__file__).read_bytes()), "variants": variants}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new summary file")
    args = parser.parse_args()
    summary = derive(args.observations.read_bytes())
    with args.out.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
