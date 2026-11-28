"""Observe synthetic import libraries from an explicitly selected librarian.

All outputs are private data. No generated object, library or image is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from probe_diff_toolchain import environment

def sha(data):
    return hashlib.sha256(data).hexdigest()

def inspect_member(data):
    # This observer accepts the optional header emitted in VC5 descriptor
    # members. It does not weaken the production ordinary-object parser.
    machine,count,stamp,symbols_at,symbol_count,optional,flags = struct.unpack_from("<HHIIIHH",data)
    strings_at=symbols_at+symbol_count*18
    size=struct.unpack_from("<I",data,strings_at)[0]
    if strings_at+size>len(data):
        raise ValueError("Truncated string table")
    strings=data[strings_at:strings_at+size]
    def name(raw):
        if raw[:4]==bytes(4):
            offset=struct.unpack_from("<I",raw,4)[0]
            return strings[offset:strings.index(0,offset)].decode("ascii")
        return raw.split(bytes(1),1)[0].decode("ascii")
    symbols=[]
    raw_to_name={}
    index=0
    while index<symbol_count:
        raw,value,section,type_,storage,aux=struct.unpack_from("<8sIhHBB",data,symbols_at+index*18)
        value_name=name(raw);raw_to_name[index]=value_name
        symbols.append({"index":index,"name":value_name,"value":value,"section":section,
                        "type":type_,"storage":storage,"aux_count":aux})
        index+=1+aux
    sections=[]
    for index in range(count):
        raw,virtual,rva,size,file,reloc,line,nreloc,nline,flags_=struct.unpack_from("<8sIIIIIIHHI",data,20+optional+index*40)
        if size>4096 or file+size>len(data):
            raise ValueError("Unexpected synthetic section extent")
        relocations=[]
        for n in range(nreloc):
            at,target,type_=struct.unpack_from("<IIH",data,reloc+n*10)
            relocations.append({"offset":at,"target_index":target,"target":raw_to_name[target],"kind":type_})
        sections.append({"index":index+1,"name":name(raw),"virtual":virtual,"rva":rva,"flags":flags_,
                         "payload_hex":data[file:file+size].hex(),"relocations":relocations})
    return {"machine":machine,"flags":flags,"optional_header_hex":data[20:20+optional].hex(),
            "symbols":symbols,"sections":sections}

def members(data):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("Expected an ordinary archive")
    at = 8
    result = []
    while at < len(data):
        header = data[at:at+60]
        if len(header) != 60 or header[58:] != bytes((96,10)):
            raise ValueError("Truncated archive header")
        size = int(header[48:58].strip())
        payload = data[at+60:at+60+size]
        if len(payload) != size:
            raise ValueError("Truncated archive member")
        row = {"header_offset":at,"header_name":header[:16].decode("ascii").strip(),"bytes":size,"sha256":sha(payload)}
        if len(payload)>=20 and payload[:2]==b"\x4c\x01":
            row["object"] = inspect_member(payload)
        elif payload[:4]==bytes((0,0,255,255)) and len(payload)>=20:
            row["short_import"] = {"version":struct.unpack_from("<H",payload,4)[0],
                                   "machine":struct.unpack_from("<H",payload,6)[0],
                                   "ordinal_or_hint":struct.unpack_from("<H",payload,16)[0],
                                   "flags":struct.unpack_from("<H",payload,18)[0],
                                   "strings":[s.decode("ascii") for s in payload[20:].split(b"\0") if s]}
        result.append(row)
        at += 60+size+(size&1)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--librarian",type=Path,required=True)
    parser.add_argument("--bin-dir",type=Path,action="append",default=[])
    parser.add_argument("--dumpbin",type=Path)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--profile",required=True)
    parser.add_argument("--link50compat",action="store_true")
    args=parser.parse_args()
    if not args.librarian.is_absolute() or not args.librarian.is_file():
        raise ValueError("Choose an absolute ordinary librarian path")
    if not args.out.is_absolute():
        raise ValueError("Choose a new absolute output directory")
    if args.dumpbin and (not args.dumpbin.is_absolute() or not args.dumpbin.is_file()):
        raise ValueError("Choose an absolute dumpbin path")
    args.out.mkdir()
    env=environment([args.librarian.parent,*args.bin_dir])
    banner=subprocess.run([str(args.librarian),"/?"],cwd=args.out,env=env,capture_output=True,timeout=30)
    (args.out/"version.txt").write_bytes(banner.stdout+banner.stderr)
    observed={"schema_version":1,"profile":args.profile,"tool_sha256":sha(args.librarian.read_bytes()),
              "banner":(banner.stdout+banner.stderr).decode("ascii",errors="replace").splitlines()[:4],
              "compatibility":args.link50compat,"cases":[]}
    observed["collector_sha256"]=sha(Path(__file__).read_bytes())
    observed["dumpbin_sha256"]=sha(args.dumpbin.read_bytes()) if args.dumpbin else None
    for label,dll in (("dll","fixture.dll"),("dotted","fixture.extra.dll"),("ocx","fixture.ocx")):
        root=args.out/label
        root.mkdir()
        source=f"LIBRARY {dll}\nEXPORTS\n    ProbeOne\n    ProbeOrdinal @23 NONAME\n".encode("ascii")
        (root/"probe.def").write_bytes(source)
        command=[str(args.librarian),"/nologo","/machine:ix86","/def:probe.def","/out:probe.lib"]
        if args.link50compat:
            command.append("/link50compat")
        process=subprocess.run(command,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30)
        (root/"librarian.txt").write_bytes(process.stdout)
        if process.returncode:
            raise RuntimeError(f"Librarian failed for {label}: {process.returncode}; inspect {root}")
        data=(root/"probe.lib").read_bytes()
        if len(data)>8*1024*1024:
            raise ValueError("Unexpected synthetic archive size")
        dump_hash=None
        if args.dumpbin:
            inspection=subprocess.run([str(args.dumpbin),"/headers","/symbols","/relocations","probe.lib"],
                                      cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30)
            (root/"dumpbin.txt").write_bytes(inspection.stdout)
            if inspection.returncode:
                raise RuntimeError(f"dumpbin failed for {label}")
            dump_hash=sha(inspection.stdout)
        observed["cases"].append({"dll":dll,"source_sha256":sha(source),"archive_sha256":sha(data),
                                  "arguments":command,"members":members(data),"dumpbin_log_sha256":dump_hash})
    (args.out/"observations.json").write_bytes(json.dumps(observed,indent=2).encode("utf-8")+b"\n")
    print(f"{args.profile}: captured {len(observed['cases'])} synthetic DLL-name controls")
if __name__=="__main__":
    main()
