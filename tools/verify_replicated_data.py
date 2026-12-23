"""Independent native replica data checks.

Only saved mapping records, original PE bytes and verified compiler captures are
inputs. This component does not validate lifecycle/policy proofs or authorize package publication.
"""
import csv
import stat
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import tomllib
import importlib.util

_spec = importlib.util.spec_from_file_location("project_format", Path(__file__).with_name("project_format.py"))
project_format = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(project_format)

STORAGE = {"code": 0, "rodata": 1, "data": 2, "bss": 3}
BINDING = {"local": 0, "external": 1}
SYMBOL = {"data": 0, "function": 1}
STATE = {"accepted": 0, "unresolved": 1, "rejected": 2}
CONTEXT = {"canonical": 0, "member": 1, "emission": 2}
NAME = {"documented": 0, "inferred": 1, "compiler_generated": 2, "unknown": 3}
DECLARATION = {"provisional": 0, "reviewed": 1, "verified": 2}
REVIEW = ("replicated-policy-review-v", "replicated-policy-pair-v", "replicated-policy-alias-v")
PRIMARY = {"contribs", "symbols", "relocs", "fold-groups", "fold-members", "fold-emissions",
           "fold-choices", "comparison-units"}
IGNORED = {".git", ".local", "out", "diff"}
# project.toml declares this key when an absolute symbol records the module that defines it.
ABSOLUTE_MODULE_KEY = "absolute_symbol_module_version"
# project.toml declares this key when a symbol has a lead: bytes it owns before its address.
SYMBOL_LEAD_KEY = "symbol_lead_version"
# project.toml declares this key when a contribution is an allocation of COMMON symbols.
COMMON_KEY = project_format.COMMON_ALLOCATION_KEY
# project.toml declares this key when a relocation records a library alias.
ALIAS_KEY = project_format.REFERENCE_ALIAS_KEY

def need(ok, why):
    if not ok:
        raise ValueError("Independent replica data: " + why)

def num(value):
    need(type(value) is str and len(value) <= 32, "bounded numeric text")
    need(re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|[0-9]+)", value), "integer syntax")
    result = int(value, 16 if "0x" in value else 10)
    need(-(1<<63) <= result <= (1<<64)-1, "integer range")
    return result

def optional(value):
    return "" if value is None or value == "" else str(num(value) if isinstance(value,str) else value)

def strict_json(text):
    def unique(items):
        result = {}
        for key,value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    need(len(text.encode("utf-8")) <= 4096, "JSON record bound")
    try:
        value = json.loads(text, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))
    except (RecursionError,UnicodeError) as error:
        raise ValueError("Independent replica data: invalid JSON") from error
    def check(node,depth=0):
        need(depth <= 8, "JSON depth bound")
        if type(node) is dict:
            for key,child in node.items():
                check(key,depth+1)
                check(child,depth+1)
        elif type(node) is list:
            for child in node: check(child,depth+1)
        elif type(node) is str:
            need(not any(ord(c)<32 for c in node), "control in JSON string")
            node.encode("utf-8")
    check(value)
    return value

def object_record(row, keys, types=None):
    value = strict_json(row["detail"])
    need(type(value) is dict and set(value)==set(keys) and type(value.get("version")) is int and value["version"]==1,
         "closed record/version: "+row["id"])
    expected={key:str for key in keys}
    expected["version"]=int
    expected.update(types or {})
    need(all(type(value[key]) is kind for key,kind in expected.items()),"record field types: "+row["id"])
    return value


def frame(value):
    if not isinstance(value,bytes):
        value = str(value).encode("utf-8")
    return str(len(value)).encode("ascii")+b":"+value

class Budget:
    def __init__(self, visits=4000000, retained_bytes=512*1024*1024):
        need(type(visits) is int and type(retained_bytes) is int and visits>=0 and retained_bytes>=0,
             "nonnegative integer limits")
        self.work_left, self.bytes_left = visits, retained_bytes
    def step(self, count=1):
        need(type(count) is int and count>=0 and count<=self.work_left, "work limit exceeded")
        self.work_left-=count
    def retain(self, count):
        need(type(count) is int and count>=0 and count<=self.bytes_left, "retained-byte limit exceeded")
        self.bytes_left-=count

def real_bytes(name):
    if not name.startswith("__real@"):
        return None
    rest=name[7:]
    if re.fullmatch(r"(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{16})",rest):
        return int(rest,16).to_bytes(len(rest)//2,"little")
    if not re.fullmatch(r"[48]@[0-9a-fA-F]{20}",rest):
        return None
    width=int(rest[0]); header=int(rest[2:6],16); mantissa=int(rest[6:],16)
    exponent=header&0x7fff; precision,bias=(23,127) if width==4 else (52,1023)
    if exponent==0x7fff:
        return None
    bits=(header>>15) << (precision+(8 if width==4 else 11))
    if exponent or mantissa:
        if not exponent or not (mantissa>>63):
            return None
        e=exponent-16383; minimum=1-bias
        shift=63-precision if e>=minimum else 63+minimum-precision-e
        if e>bias or not 0<=shift<64 or mantissa&((1<<shift)-1):
            return None
        fraction=mantissa>>shift
        if e>=minimum:
            bits|=(e+bias)<<precision | fraction&((1<<precision)-1)
        else:
            if not 0<fraction<(1<<precision): return None
            bits|=fraction
    return bits.to_bytes(width,"little")


HEADERS = {key: value.split(",") for key,value in {
    "sections":"id,name,start,end",
    "sources":"id,label,sha256,records",
    "contribs":"id,module,section,rva,size,kind,alignment,comdat,provenance",
    "symbols":"id,name,display_name,contribution,rva,binding,kind,size,type,catalog,provenance",
    "relocs":"id,contribution,source,kind,target,addend,observed_target,state,provenance",
    "diagnostics":"severity,code,entity,module,message",
    "aliases":"id,symbol,name,source,record",
    "evidence":"id,kind,entity,source,record,detail",
    "ranges":"id,module,section,start,end,locked,source,record",
    "fold-groups":"id,body,contribution,start,size,evidence,provenance,verification_digest",
    "fold-members":"id,group,declaration_key,name,scope,binding,size,name_evidence,declaration,evidence,provenance",
    "comparison-units":"id,module,name,object_path,translation_unit,source_view,provenance",
    "fold-emissions":"id,member,unit,source_view,enabled,required,provenance",
    "fold-choices":"id,reference,unit,context,source,target_member,evidence,provenance",
}.items()}


def metadata_family(relative):
    if relative in ("project.toml","sections.csv","sources.csv"):
        return relative.split(".")[0]
    parts=relative.split("/")
    need(len(parts)==2,"native metadata path depth")
    family,leaf=parts
    if family in ("modules","types"):
        need(leaf.endswith(".toml"),"native TOML family")
    else:
        need(family in HEADERS and family not in ("sections","sources") and leaf.endswith(".csv"),"native CSV family")
    return family


def placement(family,relative,header,rows):
    """File-placement proof independent of row identity or payload equality."""
    if family in ("sections","sources"):
        return None
    leaf=relative.split("/")[1]
    dense=family in ("contribs","symbols","relocs")
    is_hash=leaf.startswith("idrange-")
    # Revision 1 reads only address and hash ranges; an old ID-prefix shard ("ids-*.csv") is refused.
    need(is_hash or dense and not leaf.startswith("ids-"),"native partition is an address or hash range")
    token=leaf[8:-4] if is_hash else leaf[:-4]
    match=re.fullmatch(r"([0-9a-fA-F]+)-([0-9a-fA-F]+)",token)
    need(match is not None,"native interval filename")
    a,b=match.groups()
    if is_hash:
        need(len(a)==8 and len(b) in (8,9),"hash-range spelling")
    lower,upper=int(a,16),int(b,16)
    width=upper-lower
    need(0<=lower<upper<=1<<32 and width<=(1<<32 if is_hash else 0x40000) and
         width&(width-1)==0 and lower%width==0,"native partition interval")
    descriptor=("hash" if is_hash else "address",lower,upper)
    for values in rows:
        row=dict(zip(header,values))
        value=(row["rva"] if family in ("symbols","contribs") else row["source"] if family=="relocs" else "")
        address=None if value=="" else num(value)
        if family=="diagnostics":
            stream=io.StringIO(newline="")
            csv.writer(stream,lineterminator="\n").writerow(values)
            identity=stream.getvalue()
        else:
            identity=row["id"]
        if descriptor[0]=="address":
            need(address is not None and lower<=address<upper,"record address partition")
        else:
            need(address is None,"addressed record in ID partition")
            digest=hashlib.sha256(identity.encode("utf-8")).hexdigest()
            need(lower<=int(digest[:8],16)<upper,"record ID partition")
    return descriptor


def partition_sets(parts):
    for family,values in parts.items():
        hashes=sorted((v[1],v[2]) for v in values if v[0]=="hash")
        addresses=sorted((v[1],v[2]) for v in values if v[0]=="address")
        for intervals in (hashes,addresses):
            need(all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:])),"overlapping native partitions")




def toml_shape(value,required,optional=()):
    need(type(value) is dict and set(required)<=set(value)<=set(required)|set(optional),"closed native TOML fields")


def native_text(value,empty=True):
    need(type(value) is str and (empty or bool(value)) and not any(c in value for c in "\r\n\0"),"native text field")
    value.encode("utf-8")


def toml_record(family,value):
    if family=="project":
        toml_shape(value,("format","revision","id","name","files","image"),
                   ("toolchain",project_format.RELOCATION_TARGETS_KEY,ABSOLUTE_MODULE_KEY,SYMBOL_LEAD_KEY,COMMON_KEY,ALIAS_KEY,project_format.TOOLCHAIN_KEY))
        need(value["format"]==project_format.FORMAT and value["revision"]==project_format.REVISION,"native format revision")
        need(project_format.supports_relocation_targets_version(value),"unsupported relocation_targets_version")
        for key in (ABSOLUTE_MODULE_KEY,SYMBOL_LEAD_KEY,COMMON_KEY,ALIAS_KEY):
            need(value.get(key,1)==1 and type(value.get(key,1)) is int,"unsupported "+key)
        for key in ("id","name"):native_text(value[key],False)
        files=value["files"]
        need(type(files) is list and all(type(f) is str for f in files) and files==sorted(set(files))
             and "project.toml" not in files,"native file list in path order")
        image=value["image"]
        toml_shape(image,("id","name","format","machine","sha256","image_base","image_size"))
        for key in ("id","name"):native_text(image[key],False)
        need(image["format"]=="pe32" and image["machine"]=="i386" and
             type(image["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",image["sha256"]),"native image identity")
        need(type(image["image_base"]) is int and 0<=image["image_base"]<=0xffffffff and
             type(image["image_size"]) is int and 0<image["image_size"]<=0xffffffff,"native image coordinates")
        if "toolchain" in value:
            toml_shape(value["toolchain"],("compiler",))
            compiler=value["toolchain"]["compiler"]
            need(type(compiler) is str and re.fullmatch("[A-Za-z0-9_.-]{1,64}",compiler),"native toolchain profile")
        need(project_format.agrees_with_toolchain_version(value),project_format.TOOLCHAIN_KEY+" disagrees with the compiler")
    elif family=="modules":
        toml_shape(value,("id","name","object_path"),("origin",))
        for v in value.values():native_text(v,False)
    else:
        toml_shape(value,("types",))
        need(type(value["types"]) is dict,"native opaque type table")
        for identity,row in value["types"].items():
            native_text(identity,False)
            toml_shape(row,("kind",),("name","size","alignment"))
            need(row["kind"]=="opaque","native opaque type kind")
            if "name" in row:native_text(row["name"])
            if "size" in row:need(type(row["size"]) is int and 0<=row["size"]<(1<<64),"opaque size")
            if "alignment" in row:
                n=row["alignment"]
                need(type(n) is int and 0<n<=8192 and n&(n-1)==0,"opaque alignment")


def validate_row(family,row):
    unsigned_fields = {
        "sections":(("start",0xffffffff),("end",1<<32)),
        "contribs":(("rva",0xffffffff),("size",0xffffffff),("alignment",8192)),
        "symbols":(("rva",0xffffffff),("size",(1<<64)-1),("absolute_value",0xffffffff),("lead",0xffffffff)),
        "relocs":(("source",0xffffffff),("observed_target",0xffffffff),("observed_absolute_value",0xffffffff)),
        "sources":(("records",(1<<64)-1),),
        "aliases":(("record",(1<<64)-1),),
        "evidence":(("record",(1<<64)-1),),
        "ranges":(("start",(1<<64)-1),("end",(1<<64)-1),("record",(1<<64)-1)),
        "fold-groups":(("start",0xffffffff),("size",(1<<64)-1)),
        "fold-members":(("size",(1<<64)-1),),
    }
    for key,limit in unsigned_fields.get(family,()):
        if row.get(key,"")!="":
            value=num(row[key]);need(0<=value<=limit,"native numeric field domain")
            if key=="alignment":need(value>0 and value&(value-1)==0,"native alignment")
    enums={
        "contribs":{"kind":set(STORAGE),"comdat":{"true","false"}},
        "symbols":{"binding":set(BINDING),"kind":set(SYMBOL)},
        "relocs":{"kind":{"dir32","rel32"},"state":set(STATE)},
        "diagnostics":{"severity":{"warning","error"}},
        "ranges":{"locked":{"true","false"}},
        "fold-members":{"binding":set(BINDING),"name_evidence":set(NAME),"declaration":set(DECLARATION)},
        "fold-emissions":{"enabled":{"true","false"},"required":{"true","false"}},
        "fold-choices":{"context":set(CONTEXT)},
    }
    for key,choices in enums.get(family,{}).items():
        need(row[key] in choices,"native field enum")
    if family=="contribs":need(row.get("common","") in ("","true","false"),"native field enum")
    if family=="relocs":
        need(-(1<<31)<=num(row["addend"])<(1<<31),"signed i386 addend")
    if family=="sources":
        need(re.fullmatch("[0-9a-f]{64}",row["sha256"]),"source SHA-256")
    need(not any(any(c in value for c in "\r\n\0") for value in row.values()),"native single-line cells")


class Native:
    """Bounded catalogs for dependency replay, not a full native-schema validator.

    Extra CSV facts retain saved cell spelling. Package verification must also
    validate native relationships and lifecycle/policy semantics before acceptance.
    """
    def __init__(self, directory, budget=None):
        self.root=Path(directory).absolute(); self.budget=budget or Budget()
        self.tables={name:{} for name in PRIMARY|{"sections","sources","evidence","aliases","ranges"}}
        self.modules={};self.types={};self.documents=[];self.diagnostics=[];self.partitions={};self.absolute_columns=False
        lead_columns={}
        need(self.root.is_dir() and not self.root.is_symlink() and not (hasattr(self.root,'is_junction') and self.root.is_junction()),'ordinary native root')
        paths=[]
        for folder,dirs,files in os.walk(self.root,followlinks=False):
            self.budget.step()
            dirs[:]=sorted(d for d in dirs if Path(folder)!=self.root or d not in IGNORED)
            for d in dirs:
                p=Path(folder)/d
                need(not p.is_symlink() and not (hasattr(p,"is_junction") and p.is_junction()),"linked native directory")
            for name in sorted(files):
                p=Path(folder)/name
                if p.suffix not in (".csv",".toml") or p.relative_to(self.root).as_posix()=="diff.toml":continue
                need(not p.is_symlink(),"linked native file")
                self.budget.step()
                need(len(paths)<65536,"native file-count bound")
                self.budget.retain(512+len(str(p).encode("utf-8"))*4)
                paths.append(p)
        total=0;rows=0;self.manifest=None
        for p in sorted(paths):
            self.budget.step()
            info=p.stat()
            need(stat.S_ISREG(info.st_mode),"ordinary native metadata file")
            size=info.st_size;total+=size
            # project.toml lists every file and sources.csv is one list, so neither has the per-file bound.
            need((size<=512*1024 or p.relative_to(self.root).as_posix() in ("project.toml","sources.csv"))
                 and total<=128*1024*1024,"native file/input bound")
            self.budget.retain(size*4+256)
            with p.open("rb") as stream:
                raw=stream.read(size+1)
            need(len(raw)==size,"native input changed while reading")
            need(not any(len(line)>4096 for line in raw.splitlines()),"native line bound")
            text=raw.decode("utf-8");need("\0" not in text and "\r" not in text,"unsupported native line breaks")
            relative=p.relative_to(self.root).as_posix();family=metadata_family(relative)
            if p.suffix==".toml":
                try:
                    value=tomllib.loads(text)
                except RecursionError as error:
                    raise ValueError("Independent replica data: TOML nesting limit") from error
                pending=[(value,0)]
                while pending:
                    node,depth=pending.pop()
                    self.budget.step();self.budget.retain(128)
                    need(depth<=16,"TOML nesting limit")
                    if type(node) is dict:
                        self.budget.retain(len(node)*64)
                        pending.extend((child,depth+1) for child in node.values())
                    elif type(node) is list:
                        self.budget.retain(len(node)*64)
                        pending.extend((child,depth+1) for child in node)
                toml_record(family,value)
                if relative=="project.toml":self.manifest=value
                elif family=="modules":
                    need(value["id"] not in self.modules,"duplicate module")
                    self.modules[value["id"]]={**value,"file":relative}
                elif family=="types":
                    for key,item in value["types"].items():
                        need(key not in self.types,"duplicate type")
                        self.types[key]={**item,"bundle":relative}
                else:
                    need(False,"unknown native TOML family")
                continue
            try:
                reader=csv.reader(io.StringIO(text),strict=True)
                parsed=[]
                for row in reader:
                    need(len(parsed)<4097 and len(row)<=64,"CSV row/cell budget")
                    parsed.append(row)
            except csv.Error as error:
                raise ValueError("Independent replica data: invalid CSV") from error
            need(parsed,"CSV header required")
            header=parsed[0];need(len(set(header))==len(header),"duplicate CSV header")
            family="sections" if relative=="sections.csv" else "sources" if relative=="sources.csv" else family
            need(family in self.tables or family=="diagnostics","unknown native CSV family")
            canonical=HEADERS[family]
            extension={"symbols":"absolute_value","relocs":"observed_absolute_value"}.get(family)
            # A symbol partition can add a lead column, with or without the absolute value before it, and the module
            # of an absolute symbol after both. project.toml declares each key that its rows use; see the checks below.
            with_lead=family=="symbols" and header in (canonical+["lead"],canonical+[extension,"lead"],
                                                       canonical+[extension,"lead","module"])
            with_common=family=="contribs" and header==canonical+["common"]
            with_alias=family=="relocs" and header==canonical+[extension,"alias"]
            need(header==canonical or extension is not None and header==canonical+[extension] or with_lead or with_common or with_alias,"closed native CSV header")
            # A partition with an alias has the absolute value column even where no row has a value.
            at=header.index(extension) if with_alias else None
            self.absolute_columns |= any(len(row)>at and row[at] for row in parsed[1:]) if with_alias else \
                extension is not None and extension in header
            # The module header always has a lead column, so it says nothing about the project's leads.
            if family=="symbols" and header[-1]!="module":lead_columns[relative]=header[-1]=="lead"
            self.budget.step(len(parsed))
            part=placement(family,relative,header,parsed[1:])
            if part is not None:self.partitions.setdefault(family,[]).append(part)
            if family in {"sources","evidence","aliases","ranges"}:
                self.documents.append((relative,header,parsed[1:]))
            for line,values in enumerate(parsed[1:],2):
                self.budget.step();self.budget.retain(768+sum(len(c.encode("utf-8")) for c in values)*2)
                need(len(values)==len(header),"CSV record width")
                rows+=1;need(rows<=1048576,"native row bound")
                row=dict(zip(header,values))
                validate_row(family,row)
                if family=="diagnostics":
                    self.diagnostics.append(row)
                    continue
                if family=="relocs":row.update(_file=relative,_line=line)
                need(row["id"] not in self.tables[family],"duplicate native ID")
                self.tables[family][row["id"]]=row
        need(self.manifest is not None,"native manifest")
        # Comparison settings (diff.toml, diff/) are not mapping files, so the list leaves them out.
        listed=set(self.manifest["files"])
        present={p.relative_to(self.root).as_posix() for p in paths}-{"project.toml"}
        need(listed<=present,"native files listed but missing: "+", ".join(sorted(listed-present)[:8]))
        # Only an absolute symbol records a defining module, which must exist; the key says whether any does.
        defining=[row for row in self.tables["symbols"].values() if row.get("module")]
        need(all(row["absolute_value"] and row["module"] in self.modules for row in defining),"absolute symbol module")
        need((ABSOLUTE_MODULE_KEY in self.manifest)==bool(defining),ABSOLUTE_MODULE_KEY+" disagrees with the symbols")
        common={row["id"] for row in self.tables["contribs"].values() if row.get("common")=="true"}
        need((COMMON_KEY in self.manifest)==bool(common),COMMON_KEY+" disagrees with the contributions")
        aliased=any(row.get("alias") for row in self.tables["relocs"].values())
        need((ALIAS_KEY in self.manifest)==aliased,ALIAS_KEY+" disagrees with the relocations")
        # A lead is a positive byte count; the key says whether any symbol has one.
        leads=[row for row in self.tables["symbols"].values() if row.get("lead")]
        need(all(num(row["lead"])>0 for row in leads),"symbol lead")
        need((SYMBOL_LEAD_KEY in self.manifest)==bool(leads),SYMBOL_LEAD_KEY+" disagrees with the symbols")
        # As in the native loader, every other symbol file has a lead column exactly when the key is there.
        for relative,present in sorted(lead_columns.items()):
            need(present==(SYMBOL_LEAD_KEY in self.manifest),relative+": the lead column disagrees with "+SYMBOL_LEAD_KEY)
        # The tool derives the schema and features from the records; so does this verifier.
        absolute=any(row.get("absolute_value") for row in self.tables["symbols"].values()) or \
            any(row.get("observed_absolute_value") for row in self.tables["relocs"].values())
        kinds=[row["kind"] for row in self.tables["evidence"].values()]
        features=project_format.features_from(kinds,absolute,self.manifest.get("toolchain",{}).get("compiler"))
        folds=any(self.tables[f] for f in ("fold-groups","fold-members","comparison-units","fold-emissions","fold-choices"))
        self.manifest={**self.manifest,"schema_version":project_format.schema_from(features,folds),"required_features":features}
        self.budget.step(sum(len(parts)*max(1,len(parts).bit_length()) for parts in self.partitions.values()))
        partition_sets(self.partitions)
        self.tables["modules"]=self.modules;self.tables["types"]=self.types

def overlap(a,b,c,d):
    return a<d and c<b

class DataReplay:
    def __init__(self, model, image, group_id):
        self.model,self.image,self.budget=model,image,model.budget
        self.budget.step(len(image.sections)+(len(image.data)+4095)//4096)
        self.budget.retain(len(image.data)+512*len(image.sections))
        t=model.tables;self.group_id=group_id
        feature=model.manifest.get("required_features",{}).get("post-link-patches")
        self.compiler=feature is not None
        if self.compiler:
            need(type(feature) is int and feature==1 and model.manifest["schema_version"]==3,
                 "compiler feature/schema")
            capture=getattr(image,"post_link_patch_set_sha256",None)
            need(getattr(image,"post_link_verified",False) is True and
                 type(capture) is str and re.fullmatch("[0-9a-f]{64}",capture),
                 "replica review requires verified compiler capture")
        need(model.manifest["image"]["sha256"]==hashlib.sha256(image.data).hexdigest() and
             model.manifest["image"]["image_base"]==image.base and model.manifest["image"]["image_size"]==image.size,
             "original image identity")
        version=model.manifest.get("required_features",{}).get("replicated-definitions")
        need(type(version) is int and version==1 and model.manifest["schema_version"]==3,"replica feature")
        records=t["evidence"];need(group_id in records,"unknown exact group")
        record=records[group_id];need(record["kind"]=="replicated-definition-v1","group record kind")
        self.group=object_record(record,("version","home","linkage","policy","verification_digest"))
        need(self.group["policy"] in ("single","per-unit"),"group policy")
        self.copy_records={};self.roles=[]
        for row in records.values():
            self.budget.step()
            if row["kind"]=="replicated-copy-v1":
                detail=object_record(row,("version","group","unit_kind","unit"))
                if detail["group"]==group_id:self.copy_records[row["id"]]=(row,detail)
        need(2<=len(self.copy_records)<=4096 and self.group["home"] in self.copy_records,"copy census/home")
        for row in records.values():
            self.budget.step()
            if row["kind"]=="replicated-role-v1":
                detail=object_record(row,("version","copy","role","entity_kind","unit_kind","unit","parent"))
                if detail["copy"] in self.copy_records:
                    need(detail["entity_kind"]!="symbol" or not t["symbols"].get(row["entity"],{}).get("lead"),
                         "replicated participants cannot have a symbol lead")
                    self.roles.append((row,detail))
        self.copies=[];self.ranges=[]
        for cid,(row,c) in self.copy_records.items():
            self.budget.step()
            s=t["symbols"][row["entity"]];owner=t["contribs"][s["contribution"]]
            need(c["unit_kind"] in ("module","unit"),"copy unit kind")
            module=c["unit"] if c["unit_kind"]=="module" else t["comparison-units"][c["unit"]]["module"]
            need(module==owner["module"] and s["kind"]=="data" and s["rva"],"copy original owner")
            need(not s.get("lead"),"replicated participants cannot have a symbol lead")
            extent=num(s["size"]) if s["size"] else model.types.get(s.get("type",""),{}).get("size")
            literal=real_bytes(s["name"])
            if extent is None and literal is not None:extent=len(literal)
            start=num(s["rva"])
            bounded=extent is not None and extent>0 and start+extent<=1<<32
            admitted=bounded and num(owner["rva"])<=start and start+extent<=num(owner["rva"])+num(owner["size"]) and start+extent<=image.size
            copy={"id":cid,"symbol":s,"owner":owner,"unit":c["unit"],"module":module,"size":extent,"start":start,
                  "admitted":admitted}
            self.budget.retain(2048)
            self.copies.append(copy)
            if admitted:
                need(owner["kind"]=="bss" or extent<=1024*1024,"copy payload bound")
                self.ranges.append((start,start+extent,cid))
        copy_ids={c["symbol"]["id"] for c in self.copies}
        self.aliases=[]
        for s in t["symbols"].values():
            self.budget.step()
            if not s["rva"] or s["id"] in copy_ids:continue
            start=num(s["rva"]);size=num(s["size"]) if s["size"] else 1
            end=min(1<<32,start+size)
            self.budget.step(len(self.ranges))
            touched=[cid for a,b,cid in self.ranges if overlap(start,end,a,b)]
            if touched:
                self.budget.retain(2048+len(touched)*128)
                self.aliases.append((s,touched))
        need(len(self.aliases)<=65536,"alias bound")
        self.fields=[]
        for r in t["relocs"].values():
            self.budget.step()
            self.budget.step(len(self.ranges))
            source=num(r["source"]);sources=[cid for a,b,cid in self.ranges if overlap(source,source+4,a,b)]
            intended=self.target(r);actual=self.observed(r,intended)
            compiler_actual=self.observed(r,intended,compiler=True) if self.compiler else actual
            # A field naming a symbol outside every copy is that symbol's: its name explains an address equal to its
            # intent (an array's end, the base of array[i-1]); an observation that differs still counts.
            named=t["symbols"].get(r["target"]) if r["target"] and not r["target"].startswith("anchor:") and r["target"] not in copy_ids else None
            named_elsewhere=bool(named and named["rva"] and not named.get("absolute_value")) and \
                not any(a<=num(named["rva"])<b for a,b,_ in self.ranges)
            def explained(v):
                return named_elsewhere and intended is not None and not intended[1] and intended[0]==v
            targets=[]
            for copy in self.copies:
                self.budget.step()
                relevant=r["target"]==copy["symbol"]["id"]
                for value in (intended,actual,compiler_actual):
                    relevant |= value is not None and not value[1] and not explained(value[0]) and copy["size"] is not None and copy["start"]<=value[0]<copy["start"]+copy["size"]
                if r["observed_target"] and copy["size"] is not None and not explained(num(r["observed_target"])):
                    relevant |= copy["start"]<=num(r["observed_target"])<copy["start"]+copy["size"]
                if relevant:targets.append(copy["id"])
            if sources or targets:
                self.budget.retain(2048+128*(len(sources)+len(targets)))
                self.fields.append({"row":r,"sources":sources,"targets":targets,"intended":intended,"observed":actual,
                                    "compiler_observed":compiler_actual})
        need(len(self.fields)<=100000,"field bound")
        # Generation 2 first; generation 1 is what records written by 0.4.1 and earlier store.
        self.digest,self.digest_v1=self.dependencies()

    def target(self,r):
        if not r["target"]:return None
        t=self.model.tables
        s=t["contribs"].get(r["target"][7:]) if r["target"].startswith("anchor:") else t["symbols"].get(r["target"])
        need(s is not None,"missing exact reference target")
        absolute=bool(s.get("absolute_value"))
        base=s.get("absolute_value") if absolute else s.get("rva")
        if not base:return None
        value=num(base)+num(r["addend"])
        return (value,absolute) if 0<=value<=0xffffffff else None

    def observed(self,r,intended,compiler=False):
        need(r["kind"] in ("dir32","rel32"),"supported original relocation kind")
        self.budget.step(len(self.image.sections)+1)
        at=self.image.file_offset(num(r["source"]),4)
        if at is None:return None
        bits=struct.unpack("<I",self.image.read(num(r["source"]),4))[0] if compiler else struct.unpack_from("<I",self.image.data,at)[0]
        if intended and intended[1]:return (bits,True) if r["kind"]=="dir32" else None
        value=bits-self.image.base if r["kind"]=="dir32" else num(r["source"])+4+struct.unpack("<i",struct.pack("<I",bits))[0]
        return (value,False) if 0<=value<=0xffffffff else None

    def dependencies(self):
        t=self.model.tables;m=self.model.manifest
        symbols={c["symbol"]["id"] for c in self.copies};modules={c["module"] for c in self.copies}
        roles=set(self.copy_records)|{self.group_id};refs={f["row"]["id"] for f in self.fields}
        symbols.update(f["row"]["target"] for f in self.fields if f["row"]["target"] and not f["row"]["target"].startswith("anchor:"))
        symbols.update(s["id"] for s,_ in self.aliases)
        emissions=set();members=set();groups=set();types=set()
        for row,role in self.roles:
            roles.add(row["id"])
            module=role["unit"] if role["unit_kind"]=="module" else t["comparison-units"][role["unit"]]["module"]
            modules.add(module)
            if role["entity_kind"]=="symbol":symbols.add(row["entity"])
            elif role["entity_kind"]=="emission":emissions.add(row["entity"])
        for s in t["symbols"].values():
            self.budget.step()
            if s["kind"]=="function" and s["rva"] and s["size"]:
                for f in self.fields:
                    self.budget.step()
                    if overlap(num(s["rva"]),min(1<<32,num(s["rva"])+num(s["size"])),
                               num(f["row"]["source"]),num(f["row"]["source"])+4):symbols.add(s["id"])
            if s["id"] in symbols and s.get("type"):types.add(s["type"])
        members.update(e["member"] for e in t["fold-emissions"].values() if e["id"] in emissions)
        groups.update(x["group"] for x in t["fold-members"].values() if x["id"] in members)
        for g in t["fold-groups"].values():
            for f in self.fields:
                self.budget.step()
                if overlap(num(g["start"]),num(g["start"])+num(g["size"]),
                           num(f["row"]["source"]),num(f["row"]["source"])+4):groups.add(g["id"])
        members.update(x["id"] for x in t["fold-members"].values() if x["group"] in groups)
        review_sources=set();shared=set()
        for path,header,rows in self.model.documents:
            for row in rows:
                self.budget.step()
                if path.startswith(("evidence/","aliases/")):
                    (review_sources if path.startswith("evidence/") and row[1].startswith(REVIEW) else shared).add(row[3])
                elif path.startswith("ranges/"):shared.add(row[6])
        for family in ("symbols","relocs","contribs","fold-groups","fold-members","fold-emissions","fold-choices","comparison-units"):
            for row in t[family].values():
                value=row.get("provenance","")
                if ":" in value and value.rsplit(":",1)[0] in review_sources:shared.add(value.rsplit(":",1)[0])
        review_sources-=shared
        self.budget.retain(512*(len(symbols)+len(modules)+len(roles)+len(refs)+len(emissions)+len(members)+len(groups)+len(types)+len(review_sources)+len(shared)))
        self.budget.step(sum(len(v) for v in t.values()))
        # Generation 2 frames only the allocations that own what the group reads, plus any allocation that
        # overlaps it. Validation reports overlapping allocations but does not refuse them.
        owners=set();spans=[]
        def span(start,size):
            room=(1<<32)-min(start,0xffffffff)
            spans.append((start,start+(min(size,room) if size else 1)))
        for c in self.copies:
            owners.add(c["owner"]["id"]);span(c["start"],c["size"])
        for row,role in self.roles:
            self.budget.step()
            if role["entity_kind"]=="symbol":
                s=t["symbols"][row["entity"]];owners.add(s["contribution"])
                span(num(s["rva"]),num(s["size"]) if s["size"] else None)
            elif role["entity_kind"]=="emission":
                e=t["fold-emissions"][row["entity"]];member=t["fold-members"][e["member"]]
                g=t["fold-groups"][member["group"]];owners.add(g["contribution"])
                span(num(g["start"]),num(member["size"]))
            else:
                r=t["relocs"][row["entity"]];owners.add(r["contribution"]);span(num(r["source"]),4)
        for f in self.fields:
            r=f["row"];owners.add(r["contribution"])
            if r["target"].startswith("anchor:"):owners.add(r["target"][7:])
            span(num(r["source"]),4)
        for s in t["symbols"].values():
            if s["id"] in symbols:
                if s["contribution"]:owners.add(s["contribution"])
                if s["rva"]:span(num(s["rva"]),num(s["size"]) if s["size"] else None)
        for g in t["fold-groups"].values():
            if g["id"] in groups:
                owners.add(g["contribution"]);span(num(g["start"]),num(g["size"]))
        for r in t["contribs"].values():
            if r["id"] in owners:continue
            rva=num(r["rva"]);size=num(r["size"])
            end=rva+(min(size,(1<<32)-rva) if size else 1)
            self.budget.step(len(spans))
            if any(overlap(rva,end,a,b) for a,b in spans):owners.add(r["id"])
        self.budget.retain(256*len(owners))
        facts=[];facts2=[];cited=set()
        def cite(provenance):
            if ":" in provenance:cited.add(provenance.rsplit(":",1)[0])
        def add(*cells):
            self.budget.step()
            value=b"".join(frame(c) for c in cells);self.budget.retain(len(value)*2+128);facts.append(value)
        def add2(*cells):
            value=b"".join(frame(c) for c in cells);self.budget.retain(len(value)+128);facts2.append(value)
        def both(*cells):
            add(*cells);add2(*cells)
        def number(row,key):return optional(row.get(key))
        image_sha=hashlib.sha256(self.image.data).hexdigest();compiler=m.get("toolchain",{}).get("compiler","")
        add("replicated-data-review-v1",m["id"],m["image"]["id"],image_sha,
            self.image.base,self.image.size,m["name"],m["schema_version"],compiler)
        add2("replicated-data-review-v2",m["id"],m["image"]["id"],image_sha,
             self.image.base,self.image.size,m["schema_version"],compiler)
        if self.compiler:
            from verify_data_views import compiler_declaration_digest
            both("compiler-source-v1",self.image.post_link_patch_set_sha256,compiler_declaration_digest(t))
        # The replicated level follows from the review records the digest is stored in, so it is not framed.
        for name,version in sorted(m.get("required_features",{}).items()):
            if name!="replicated-definitions":both("feature",name,version)
        for r in t["sections"].values():
            add("section",r["id"],r["name"],number(r,"start"),number(r,"end"))
            add2("section",r["id"],number(r,"start"),number(r,"end"))
        for r in self.model.modules.values():
            if r["id"] in modules:
                add("module",r["id"],r["name"],r["object_path"],r["file"]);add2("module",r["id"])
        for r in t["contribs"].values():
            cells=("owner",r["id"],r["module"],r["section"],number(r,"rva"),number(r,"size"),STORAGE[r["kind"]],
                   number(r,"alignment"),"1" if r["comdat"]=="true" else "0",r["provenance"])
            add(*cells)
            if r["id"] in owners:add2(*cells);cite(r["provenance"])
        for r in t["symbols"].values():
            if r["id"] in symbols:
                rest=(number(r,"rva"),number(r,"absolute_value"),BINDING[r["binding"]],SYMBOL[r["kind"]],number(r,"size"),
                      r["type"],r["catalog"],r["provenance"])
                add("symbol",r["id"],r["name"],r["display_name"],r["contribution"],*rest)
                add2("symbol",r["id"],r["contribution"],*rest)
                if r.get("lead"):both("symbol-lead-v1",r["id"],number(r,"lead"))
                cite(r["provenance"])
        for f in self.fields:
            r=f["row"]
            both("reference",r["id"],r["contribution"],number(r,"source"),0 if r["kind"]=="dir32" else 1,r["target"],
                 number(r,"addend"),number(r,"observed_target"),number(r,"observed_absolute_value"),STATE[r["state"]],
                 r["provenance"],r["_file"],r["_line"])
            cite(r["provenance"])
        for key,r in self.model.types.items():
            if key in types:
                add("type",key,r.get("name",""),optional(r.get("size")),optional(r.get("alignment")),r["bundle"])
                add2("type",key,optional(r.get("size")),optional(r.get("alignment")),r["bundle"])
        for r in t["fold-groups"].values():
            if r["id"] in groups:
                both("fold",r["id"],r["body"],r["contribution"],number(r,"start"),number(r,"size"),
                     r["evidence"],r["provenance"],r["verification_digest"])
                cite(r["provenance"])
        for r in t["fold-members"].values():
            if r["id"] in members:
                rest=(r["scope"],BINDING[r["binding"]],number(r,"size"),NAME[r["name_evidence"]],DECLARATION[r["declaration"]],
                      r["evidence"],r["provenance"])
                add("member",r["id"],r["group"],r["declaration_key"],r["name"],*rest)
                add2("member",r["id"],r["group"],r["declaration_key"],*rest);cite(r["provenance"])
        for r in t["fold-emissions"].values():
            if r["member"] in members:
                both("emission",r["id"],r["member"],r["unit"],r["source_view"],
                     "1" if r["enabled"]=="true" else "0","1" if r["required"]=="true" else "0",r["provenance"])
                cite(r["provenance"])
        for r in t["fold-choices"].values():
            if r["reference"] in refs or r["target_member"] in members:
                both("choice",r["id"],r["reference"],r["unit"],CONTEXT[r["context"]],r["source"],r["target_member"],
                     r["evidence"],r["provenance"])
                cite(r["provenance"])
        for r in t["comparison-units"].values():
            if r["module"] in modules:
                add("unit",r["id"],r["module"],r["name"],r["object_path"],r["translation_unit"],r["source_view"],r["provenance"])
                add2("unit",r["id"],r["module"],r["source_view"],r["provenance"]);cite(r["provenance"])
        source_rows=[]
        for path,header,rows in self.model.documents:
            family=path.split("/")[0]
            for r in rows:
                self.budget.step()
                if family=="sources.csv" and r[0] in review_sources:continue
                if family=="evidence" and r[1].startswith(REVIEW):continue
                if family=="evidence" and len(r)==6 and r[0] not in roles and r[2] not in symbols and r[2] not in refs:continue
                if family=="aliases" and len(r)==5 and r[1] not in symbols:continue
                values=list(r)
                if family=="evidence" and len(r)==6 and r[0]==self.group_id:
                    value=strict_json(r[5]);value["verification_digest"]=""
                    values[5]=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"))
                add(family,*values)
                # Range rows are historical and decide nothing; a source row is framed once a framed fact cites it.
                if family=="ranges":continue
                if family=="sources.csv":source_rows.append(r);continue
                if family in ("evidence","aliases") and len(r)>3:cited.add(r[3])
                add2(family,*(v for i,v in enumerate(values) if not (family=="aliases" and len(r)==5 and i==2)))
        for r in source_rows:
            if len(r)==4 and r[0] in cited:add2("sources.csv",r[0],r[2],r[3])
        levels=max(0,len(facts).bit_length()-1);self.budget.step(len(facts)*levels)
        def digest(rows):return hashlib.sha256(b"".join(frame(f) for f in sorted(rows))).hexdigest()
        return digest(facts2),digest(facts)


def check_stored_data(replay):
    """Check this component only; lifecycle/comparison proofs remain unchecked."""
    rows=[r for r in replay.model.tables["evidence"].values()
          if r["kind"]=="replicated-policy-review-v1" and r["entity"]==replay.group_id]
    need(len(rows)==1,"one stored review for exact group")
    keys=("version","home","policy","linkage","image_sha256","data_digest","lifecycle_digest","comparison_digest",
          "address_identity","initialization","destruction","runtime_scope","nonhome_initializers",
          "nonhome_destructors","nonhome_slots","suppress_all_initializers")
    booleans=("address_identity","initialization","destruction","runtime_scope","suppress_all_initializers")
    counts=("nonhome_initializers","nonhome_destructors","nonhome_slots")
    detail=object_record(rows[0],keys,{**dict.fromkeys(booleans,bool),**dict.fromkeys(counts,int)})
    need(all(0<=detail[k]<(1<<64) for k in counts),"stored review counts")
    need(all(re.fullmatch("[0-9a-f]{64}",detail[k]) for k in
             ("image_sha256","data_digest","lifecycle_digest","comparison_digest")),"stored review digest syntax")
    need((detail["home"],detail["policy"],detail["linkage"])==
         (replay.group["home"],replay.group["policy"],replay.group["linkage"]),"stored group identity")
    need(detail["image_sha256"]==hashlib.sha256(replay.image.data).hexdigest(),"stored original image")
    # A record stores all three digests in one generation; the lifecycle and comparison checks use this one.
    generation=2 if detail["data_digest"]==replay.digest else 1 if detail["data_digest"]==replay.digest_v1 else 0
    need(generation,"stale stored data dependency proof")
    replay.stored_generation=generation
    return detail

def load_image(path, pe_type, budget=None):
    """Bounded original-image capture; never execute input bytes."""
    path=Path(path)
    need(not path.is_symlink() and stat.S_ISREG(path.stat().st_mode),"ordinary image file")
    size=path.stat().st_size
    need(0<size<=512*1024*1024 and (budget is None or size<=budget.bytes_left),"original image input bound")
    with path.open("rb") as stream:
        data=stream.read(size+1)
    need(len(data)==size,"original image changed while reading")
    return pe_type(data)


def main():
    import argparse
    import importlib.util
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project",type=Path,required=True)
    parser.add_argument("--image",type=Path,required=True)
    parser.add_argument("--group",required=True)
    parser.add_argument("--check-stored",action="store_true")
    parser.add_argument("--check-payload",action="store_true")
    parser.add_argument("--check-records",action="store_true")
    parser.add_argument("--check-lifecycle",action="store_true")
    parser.add_argument("--check-policy-receipt",action="store_true")
    parser.add_argument("--check-role-comparisons",action="store_true")
    parser.add_argument("--check-alias-placements",action="store_true")
    parser.add_argument("--check-weak-contexts",action="store_true")
    parser.add_argument("--check-policy-admission",action="store_true",
                        help="Recompute saved selected-policy merge admission; not schema/output/runtime proof.")
    args=parser.parse_args()
    if args.check_policy_admission:args.check_weak_contexts=True
    spec=importlib.util.spec_from_file_location("replica_image_reader",Path(__file__).with_name("verify_export.py"))
    try:
        base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
        model=Native(args.project)
        if args.check_records:
            from verify_replicated_records import ReplicaRecords
            records=ReplicaRecords(model)
        replay=DataReplay(model,load_image(args.image,base.Pe,model.budget),args.group)
        if args.check_stored:check_stored_data(replay)
        report={"group":args.group,"data_digest":replay.digest,"copies":len(replay.copies),
                "aliases":len(replay.aliases),"fields":len(replay.fields),
                "stored_data_current":args.check_stored,"data_equivalence_checked":args.check_payload,
                "replica_records_checked":args.check_records,
                "native_schema_checked":False,"lifecycle_checked":False,"policy_checked":False}
        payload=None
        if args.check_payload:
            from verify_replicated_payload import PayloadReplay
            payload=PayloadReplay(replay)
            payload.require_equivalent()
            report["data"]=payload.summary()
        if args.check_lifecycle or args.check_policy_receipt or args.check_role_comparisons or args.check_alias_placements or args.check_weak_contexts:
            from verify_replicated_lifecycle import LifecycleReplay, check_stored_lifecycle
            lifecycle=LifecycleReplay(replay,records=records if args.check_records else None,payload=payload)
            if args.check_stored:check_stored_lifecycle(lifecycle)
            report["lifecycle"]=lifecycle.summary()
            report["lifecycle_checked"]=True
        if args.check_policy_receipt or args.check_role_comparisons or args.check_alias_placements or args.check_weak_contexts:
            from verify_replicated_policy import check_stored_policy_receipt
            report["policy_receipt"]=check_stored_policy_receipt(lifecycle)
            report["policy_receipt_checked"]=True
        if args.check_role_comparisons:
            from verify_replicated_roles import stored_role_comparisons
            roles=stored_role_comparisons(lifecycle)
            roles.require_equivalent()
            report["roles"]=roles.summary()
            report["role_comparisons_checked"]=True
        if args.check_alias_placements:
            from verify_replicated_aliases import stored_alias_placements
            placements=stored_alias_placements(lifecycle)
            report["aliases"]=placements.summary()
            report["alias_placement_checked"]=True
        if args.check_weak_contexts:
            from verify_replicated_weak_data import stored_weak_contexts
            contexts=stored_weak_contexts(lifecycle)
            report["weak"]=contexts.summary()
            report["weak_contexts_checked"]=True
        if args.check_policy_admission:
            from verify_replicated_admission import PolicyAdmission
            admission=PolicyAdmission(contexts,report["policy_receipt"]["acknowledgements"])
            admission.require_admitted()
            report["admission"]=admission.summary()
            report["policy_admission_checked"]=True
        print(json.dumps(report))
        return 0
    except (ValueError,KeyError,OSError,UnicodeError,TypeError,OverflowError,ImportError) as error:
        print(str(error),file=__import__("sys").stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
