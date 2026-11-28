"""Independently check lifecycle ranges, original fields and direct flow. Never execute generated images."""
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

def rows(project, pattern):
    return [r for p in sorted(project.glob(pattern)) for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]

def verify(directory, report, mode):
    image=(directory/"original.exe").read_bytes()
    assert hashlib.sha256(image).hexdigest()==report["image"]
    pe=struct.unpack_from("<I",image,0x3c)[0]
    count=struct.unpack_from("<H",image,pe+6)[0]
    opt=struct.unpack_from("<H",image,pe+20)[0]
    base=struct.unpack_from("<I",image,pe+24+28)[0]
    headers=struct.unpack_from("<I",image,pe+24+60)[0]
    sections=[struct.unpack_from("<IIII",image,pe+24+opt+n*40+8) for n in range(count)]
    def at(rva,size):
        if rva<headers and size<=headers-rva:return rva
        matches=[raw+rva-start for virtual,start,length,raw in sections if start<=rva<start+length and size<=start+length-rva]
        assert len(matches)==1,(rva,size,matches)
        return matches[0]
    project=directory/"project"
    symbols={r["id"]:r for r in rows(project,"symbols/*.csv")}
    fields={r["id"]:r for r in rows(project,"relocs/*.csv")}
    evidence={r["id"]:r for r in rows(project,"evidence/*.csv")}
    owners={r["id"]:r for r in rows(project,"contribs/*.csv")}
    copies={key:symbols[row["entity"]] for key,row in evidence.items()
            if row["kind"]=="replicated-copy-v1" and json.loads(row["detail"])["group"]=="group"}
    def overlaps(a,b,c,d):
        return a<d and c<b
    for node in report["nodes"]:
        assert node["extent"] and node["backed"] and node["unique"]
        owner=owners[node["owner"]]
        assert int(owner["rva"],0)<=node["rva"] and node["rva"]+node["size"]<=int(owner["rva"],0)+int(owner["size"],0)
        assert sum(overlaps(node["rva"],node["rva"]+node["size"],int(r["rva"],0),int(r["rva"],0)+int(r["size"],0))
                   for r in owners.values())==1
        payload=image[at(node["rva"],node["size"]):at(node["rva"],node["size"])+node["size"]]
        assert node["hash"]==hashlib.sha256(payload).hexdigest()
        assert all(report["roles"][i]["id"] in evidence for i in range(len(report["roles"])))
    by_role={r["id"]:r for r in report["roles"]}
    for role in report["roles"]:
        raw=evidence[role["id"]]
        detail=json.loads(raw["detail"])
        assert role["entity"]==raw["entity"] and role["parent"]==detail["parent"] and role["copy"]==detail["copy"]
        node=report["nodes"][role["node"]]
        assert role["id"] in node["roles"] and role["copy"] in node["copies"]
        if detail["entity_kind"]=="reference":
            ref=fields[role["entity"]]
            word=struct.unpack_from("<I",image,at(int(ref["source"],0),4))[0]
            parent=by_role[role["parent"]]
            assert role["observed"] and word-base==parent["rva"]
            assert ref["target"]==parent["entity"] and int(ref["addend"],0)==0
        else:
            symbol=symbols[role["entity"]]
            assert int(symbol["rva"],0)==role["rva"] and symbol["name"]==role["name"]
    for edge in report["edges"]:
        expected_nodes=set();expected_copies=set();expected_owners=set()
        native=fields[edge["ref"]] if edge["ref"] else None
        if native and native["state"]=="accepted":
            target=native["target"]
            if target.startswith("anchor:"):
                owner=target[7:]
                expected_nodes={i for i,n in enumerate(report["nodes"]) if n["owner"]==owner}
                expected_copies={key for key,row in copies.items() if row["contribution"]==owner}
                if expected_nodes or expected_copies:expected_owners={owner}
            else:
                symbol=symbols[target];begin=int(symbol["rva"],0);end=begin+int(symbol["size"] or "1",0)
                expected_nodes={i for i,n in enumerate(report["nodes"]) if overlaps(begin,end,n["rva"],n["rva"]+n["size"])}
                expected_copies={key for key,row in copies.items() if row["id"]==target or
                                 overlaps(begin,end,int(row["rva"],0),int(row["rva"],0)+int(row["size"],0))}
        assert set(edge["symbolic_nodes"])==expected_nodes,(mode,edge["ref"],expected_nodes)
        assert set(edge["symbolic_copies"])==expected_copies,(mode,edge["ref"],expected_copies)
        assert set(edge["symbolic_owners"])==expected_owners,(mode,edge["ref"],expected_owners)
        if edge["destination"] is None or edge["fixed"]:continue
        if edge["ref"]:
            native=fields[edge["ref"]]
            assert int(native["source"],0)==edge["source"]
            word=struct.unpack_from("<I",image,at(edge["source"],4))[0]
            actual=edge["source"]+4+struct.unpack("<i",struct.pack("<I",word))[0] if native["kind"]=="rel32" else word-base
            assert actual==edge["destination"]
            if native["state"]=="accepted":
                value=int(owners[native["target"][7:]]["rva"],0) if native["target"].startswith("anchor:") else int(symbols[native["target"]]["rva"],0)
                assert value+int(native["addend"],0)==actual
            if native["state"]=="rejected" and edge["kind"] in (0,4):assert not edge["strong"]
        if edge["kind"]==1:
            assert edge["instruction"] is not None and edge["source"]==edge["instruction"]+1 and edge["width"]==4
            assert image[at(edge["instruction"],1)]==0xe8
            displacement=struct.unpack_from("<i",image,at(edge["source"],4))[0]
            assert edge["source"]+4+displacement==edge["destination"] and edge["strong"]
        for target in edge["target_nodes"]:
            node=report["nodes"][target]
            assert node["rva"]<=edge["destination"]<node["rva"]+node["size"]
    assert report["data_equal"] and report["relationships"] and report["unscanned_bytes"]>0
    if mode=="plain":
        assert report["closed"]
        assert report["roles"][0]["node"]!=by_role["role-helper-b"]["node"]
        assert by_role["role-init-a"]["name"]==by_role["role-helper-b"]["name"], "Helper-number reuse fixture changed"
    elif mode=="outside":
        assert not report["closed"]
        use=[e for e in report["edges"] if e["source_function"]=="outside" and e["kind"]==1]
        assert len(use)==1 and not use[0]["ref"] and not use[0]["source_nodes"]
        assert all(not report["nodes"][n]["candidate"] and report["nodes"][n]["retained_use"] for n in use[0]["target_nodes"])
    elif mode=="numeric":
        assert report["closed"] and report["hints"]>0
        assert any(e["ref"]=="numeric" and not e["strong"] for e in report["edges"])
    elif mode in ("symbolic-outside","symbolic-copy","anchor-outside"):
        use=next(e for e in report["edges"] if e["ref"]=="outside-symbol" and e["kind"]==0)
        assert not use["target_nodes"] and not use["target_copies"] and use["strong"] and use["consistent"]
        if mode=="symbolic-copy":
            assert use["symbolic_copies"]==["copy-b"] and not use["symbolic_nodes"]
        else:
            assert not report["closed"] and use["symbolic_nodes"]
            assert all(not report["nodes"][n]["candidate"] and report["nodes"][n]["retained_use"] for n in use["symbolic_nodes"])
            assert (set(use["symbolic_owners"])=={"code-b"})==(mode=="anchor-outside")
    else:
        assert report["proof_steps"]>0 and report["indirect"]>0
        assert report["nodes"][by_role["native-helper"]["node"]]["decoded"]
        assert by_role["native-table"]["observed"]
    assert json.loads(evidence["group"]["detail"])["verification_digest"]==""

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--driver",type=Path,required=True);args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-life-") as parent:
        root=Path(parent)/"case"
        result=subprocess.run([str(args.driver.resolve()),"--work-dir",str(root)],capture_output=True,text=True,encoding="utf-8",timeout=180)
        assert result.returncode==0,(result.returncode,result.stdout,result.stderr)
        controls=0
        for mode in ("plain","outside","numeric","native-storage","symbolic-outside","symbolic-copy","anchor-outside"):
            directory=root/mode;report=json.loads((directory/"lifecycle.json").read_text(encoding="utf-8"))
            verify(directory,report,mode)
            bad=copy.deepcopy(report);bad["nodes"][0]["hash"]="0"*64
            try:verify(directory,bad,mode)
            except AssertionError:controls+=1
            else:raise AssertionError("Bad range hash accepted")
            bad=copy.deepcopy(report)
            call=next(e for e in bad["edges"] if e["kind"]==1 and e["destination"] is not None)
            call["destination"]+=1
            try:verify(directory,bad,mode)
            except AssertionError:controls+=1
            else:raise AssertionError("Bad decoded destination accepted")
            if mode in ("symbolic-outside","symbolic-copy","anchor-outside"):
                bad=copy.deepcopy(report)
                field=next(e for e in bad["edges"] if e["ref"]=="outside-symbol" and e["kind"]==0)
                key="symbolic_copies" if mode=="symbolic-copy" else "symbolic_owners" if mode=="anchor-outside" else "symbolic_nodes"
                field[key]=[]
                try:verify(directory,bad,mode)
                except AssertionError:controls+=1
                else:raise AssertionError("Lost linkage dependency accepted")
            if mode=="symbolic-outside":
                bad=copy.deepcopy(report)
                field=next(e for e in bad["edges"] if e["ref"]=="outside-symbol" and e["kind"]==0)
                field["target_nodes"]=field["symbolic_nodes"][:]
                try:verify(directory,bad,mode)
                except AssertionError:controls+=1
                else:raise AssertionError("Linkage identity treated as physical use")
        assert controls==18
    print("Lifecycle review: 7 independent image/role/field/linkage reconstructions and 18 contradiction controls passed")
if __name__=="__main__":
    main()
