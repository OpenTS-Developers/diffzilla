"""Independently reconstruct captured original data and symbolic words. No generated image execution."""
import argparse
import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

def frame(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return str(len(value)).encode("ascii") + b":" + value

def rows(root, pattern):
    return [r for p in sorted(root.glob(pattern)) for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]

def verify(directory, report):
    image = (directory/"original.exe").read_bytes()
    assert hashlib.sha256(image).hexdigest() == report["image"]
    pe = struct.unpack_from("<I", image, 0x3c)[0]
    count, optional_size = struct.unpack_from("<H", image, pe+6)[0], struct.unpack_from("<H", image, pe+20)[0]
    table = pe+24+optional_size
    image_base = struct.unpack_from("<I", image, pe+24+28)[0]
    sections = [struct.unpack_from("<IIII", image, table+n*40+8) for n in range(count)]
    def at(rva, size):
        matches = [raw+(rva-base) for virtual,base,length,raw in sections
                   if base <= rva and rva+size <= base+length]
        assert len(matches) == 1, (rva,size,matches)
        return matches[0]
    symbols = {r["id"]: r for r in rows(directory/"project", "symbols/*.csv")}
    original_fields = {r["id"]: r for r in rows(directory/"project", "relocs/*.csv")}
    assert report["payload_equal"] and report["fields_consistent"] and report["ordinary_routable"]
    forms = []
    for record in report["copies"]:
        symbol = symbols[record["symbol"]]
        assert symbol["name"] == record["name"] and int(symbol["rva"],0) == record["rva"]
        assert record["size"] == 8 and record["backed"] and record["unique"] and record["valid"]
        start, size = record["rva"], record["size"]
        payload = image[at(start,size):at(start,size)+size]
        assert record["raw"] == hashlib.sha256(payload).hexdigest()
        source = sorted([f for f in report["fields"] if record["id"] in f["source_copies"]], key=lambda r:r["source"])
        form = frame(str(record["storage"])) + frame(str(size))
        cursor = 0
        for field in source:
            assert field["symbolic"] and field["consistent"] and field["state"] == 0
            native = original_fields[field["id"]]
            assert native["target"] == field["target"] and int(native["addend"],0) == field["addend"]
            assert native["kind"] == "dir32"
            offset = field["source"]-start
            assert offset >= cursor and offset+4 <= size
            word = struct.unpack_from("<I",payload,offset)[0]
            assert word == field["word"] and word-image_base == start+field["addend"]
            assert field["target"] == record["symbol"], "No address-based self inference"
            form += frame(payload[cursor:offset]) + frame("symbolic-field") + frame(str(field["kind"]))
            form += frame("self-copy") + frame("image") + frame(str(field["addend"]))
            cursor = offset+4
        form += frame(payload[cursor:])
        assert record["normalized"] == hashlib.sha256(form).hexdigest()
        forms.append(form)
    assert len(forms) == 2 and forms[0] == forms[1]
    assert report["copies"][0]["name"] != report["copies"][1]["name"]
    for field in report["fields"]:
        native = original_fields[field["id"]]
        assert field["target"] == native["target"] and field["addend"] == int(native["addend"],0)
        word = struct.unpack_from("<I",image,at(field["source"],4))[0]
        destination = int(symbols[field["target"]]["rva"],0)+field["addend"]
        assert word-image_base == destination == field["observed"] == field["intended"]
        assert field["name"] == symbols[field["target"]]["name"]
    evidence = next(r for r in rows(directory/"project","evidence/*.csv") if r["id"] == "group")
    assert json.loads(evidence["detail"])["verification_digest"] == "", "Data capture adopted a policy marker"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver",type=Path,required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-replicated-data-") as parent:
        root=Path(parent)/"case"
        result=subprocess.run([str(args.driver.resolve()),"--work-dir",str(root)],capture_output=True,
                              text=True,encoding="utf-8",timeout=180)
        assert result.returncode == 0,(result.returncode,result.stdout,result.stderr)
        controls=0
        for kind in ("raw","symbolic"):
            directory=root/kind
            report=json.loads((directory/"review.json").read_text(encoding="utf-8"))
            verify(directory,report)
            for mutation in ("hash","raw_name","addend"):
                bad=copy.deepcopy(report)
                if mutation=="hash":bad["copies"][0]["normalized"]="0"*64
                elif mutation=="raw_name":bad["copies"][0]["name"]="_Other"
                else:bad["fields"][0]["addend"]+=1
                try:verify(directory,bad)
                except AssertionError:controls+=1
                else:raise AssertionError("Contradiction accepted: "+mutation)
        assert controls==6
    print("Replicated data review: 2 independent original-image reconstructions and 6 contradiction controls passed")
if __name__=="__main__":
    main()
