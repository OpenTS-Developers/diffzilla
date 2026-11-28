"""Check portable facts from synthetic import-library probes.

Historical tool binaries are not required for the default test. --record reads
a fresh observation JSON and writes only path-free facts from that observation.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import struct

ROOT=Path(__file__).resolve().parents[1]
FILES=("msvc5-import-library.json","msvc6-import-library.json",
       "msvc6-compat-import-library.json","msvc2022-import-library.json")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def facts(path):
    raw=path.read_bytes()
    observed=json.loads(raw)
    result={k:observed[k] for k in ("profile","compatibility","tool_sha256","collector_sha256","dumpbin_sha256","banner")}
    result.update(schema_version=1,observations_sha256=sha(raw),deriver_sha256=sha(Path(__file__).read_bytes()),controls=[])
    for case in observed["cases"]:
        descriptor=None
        imports=[]
        for member in case["members"]:
            if "short_import" in member:
                item=member["short_import"];public,dll=item["strings"]
                mode=item["flags"]>>2
                name=public
                if mode>=2 and name[:1] in ("_","?","@"):
                    name=name[1:]
                if mode==3:
                    name=name.split("@",1)[0]
                imports.append({"form":"short","public":"__imp_"+public,"dll":dll,
                                "kind":"ordinal" if mode==0 else "name",
                                "name":None if mode==0 else name,
                                "ordinal":item["ordinal_or_hint"] if mode==0 else None,
                                "hint":item["ordinal_or_hint"] if mode else None,"expression_kind":None})
                continue
            obj=member.get("object")
            if not obj:
                continue
            symbols={s["index"]:s for s in obj["symbols"]}
            for symbol in obj["symbols"]:
                if symbol["storage"]!=2 or symbol["section"]<=0:
                    continue
                section=obj["sections"][symbol["section"]-1]
                if symbol["name"].startswith("__IMPORT_DESCRIPTOR_"):
                    field=next(r for r in section["relocations"] if r["offset"]==symbol["value"]+12)
                    target=symbols[field["target_index"]]
                    data=bytes.fromhex(obj["sections"][target["section"]-1]["payload_hex"])
                    raw_name=bytes.fromhex(section["payload_hex"])
                    offset=target["value"]+struct.unpack_from("<i",raw_name,symbol["value"]+12)[0]
                    dll=data[offset:data.index(0,offset)].decode("ascii")
                    optional=bytes.fromhex(obj["optional_header_hex"])
                    descriptor={"symbol":symbol["name"],"dll":dll,"optional_bytes":len(optional),
                                "optional_magic":struct.unpack_from("<H",optional)[0] if optional else None,
                                "name_expression_kind":field["kind"],
                                "section_class_values":sorted({s["value"] for s in symbols.values() if s["storage"]==104})}
                elif symbol["name"].startswith("__imp_") and section["name"]==".idata$5":
                    payload=bytes.fromhex(section["payload_hex"])
                    expression=next((r for r in section["relocations"] if r["offset"]==symbol["value"]),None)
                    if expression:
                        target=symbols[expression["target_index"]]
                        data=bytes.fromhex(obj["sections"][target["section"]-1]["payload_hex"])
                        offset=target["value"]+struct.unpack_from("<i",payload,symbol["value"])[0]
                        name=data[offset+2:data.index(0,offset+2)].decode("ascii")
                        ordinal=None;hint=struct.unpack_from("<H",data,offset)[0]
                    else:
                        name=None;hint=None;ordinal=struct.unpack_from("<I",payload,symbol["value"])[0]&65535
                    imports.append({"form":"long","public":symbol["name"],"kind":"name" if expression else "ordinal",
                                    "name":name,"ordinal":ordinal,"hint":hint,
                                    "expression_kind":expression["kind"] if expression else None,
                                    "descriptor_reference":next(s["name"] for s in symbols.values()
                                        if s["name"].startswith("__IMPORT_DESCRIPTOR_") and not s["section"])})
        result["controls"].append({"dll":case["dll"],"descriptor":descriptor,"imports":imports,
                                   "dumpbin_log_sha256":case["dumpbin_log_sha256"]})
    return result

def validate(value):
    assert value["schema_version"]==1
    for field in ("tool_sha256","collector_sha256","dumpbin_sha256","observations_sha256","deriver_sha256"):
        assert re.fullmatch("[0-9a-f]{64}",value[field]),field
    profile=value["profile"]
    assert profile in ("msvc5","msvc6","msvc2022")
    long_form=profile=="msvc5" or value["compatibility"]
    optional=0 if profile=="msvc2022" else 224
    assert [c["dll"] for c in value["controls"]]==["fixture.dll","fixture.extra.dll","fixture.ocx"]
    for control in value["controls"]:
        dll=control["dll"];descriptor=control["descriptor"]
        assert descriptor["dll"]==dll
        assert descriptor["symbol"]=="__IMPORT_DESCRIPTOR_"+dll.rsplit(".",1)[0]
        assert descriptor["optional_bytes"]==optional
        assert descriptor["optional_magic"]==(0x10b if optional else None)
        assert descriptor["name_expression_kind"]==7
        assert descriptor["section_class_values"]==[0xc0000040]
        assert re.fullmatch("[0-9a-f]{64}",control["dumpbin_log_sha256"])
        imports=control["imports"]
        assert len(imports)==2
        for index,item in enumerate(imports):
            assert item["form"]==("long" if long_form else "short")
            assert item["public"]==("__imp__ProbeOne" if index==0 else "__imp__ProbeOrdinal")
            assert item["kind"]==("name" if index==0 else "ordinal")
            assert item["name"]==("ProbeOne" if index==0 else None)
            assert item["ordinal"]==(None if index==0 else 23)
            assert item["hint"]==(0 if index==0 else None)
            assert item["expression_kind"]==(7 if long_form and index==0 else None)
            if long_form:
                assert item["descriptor_reference"]==descriptor["symbol"]
            else:
                assert item["dll"]==dll

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--record",type=Path)
    parser.add_argument("--out",type=Path)
    args=parser.parse_args()
    if args.record:
        value=facts(args.record);validate(value)
        assert args.out
        args.out.write_bytes(json.dumps(value,indent=2).encode("utf-8")+b"\n")
        return
    for name in FILES:
        value=json.loads((ROOT/"tests/fixtures/diff-toolchain"/name).read_bytes())
        validate(value)
        for field,bad in (("optional_bytes",8),("name_expression_kind",6),("section_class_values",[0]),("dll","wrong.dll")):
            wrong=copy.deepcopy(value)
            wrong["controls"][0]["descriptor"][field]=bad
            try:validate(wrong)
            except AssertionError:pass
            else:raise AssertionError("Fixture validator accepted corrupt descriptor facts")
    print("Import-library facts: four tool modes / twelve DLL controls checked")
if __name__=="__main__":
    main()
