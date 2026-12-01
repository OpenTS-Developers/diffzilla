"""Independent known-consumer lifecycle replay for replicated definitions.

Saved native records, original PE bytes and verified compiler captures are inputs. Capstone
decodes code independently of native Zydis. This graph does not certify all runtime
uses or authorize policy adoption, omission or package output.
"""
import bisect
import collections
import hashlib
import struct

from verify_replicated_data import Budget, STATE, frame, need, num, check_stored_data
from verify_replicated_payload import ImageGeometry, Intervals, PayloadReplay
from verify_replicated_records import FUNCTION, ReplicaRecords
import verify_export as common


class LifecycleReplay:
    MAXIMUM = dict(nodes=4096,edges=100000,functions=100000,instructions=1000000,
                   function_bytes=65536,total_code_bytes=16*1024*1024,storage_owners=64)

    def __init__(self,data,records=None,payload=None,budget=None,_original_runtime=None,**limits):
        self.data,self.model,self.image=data,data.model,data.image
        self.t=self.model.tables
        self.runtime_parent=_original_runtime
        self.runtime_pass=_original_runtime is not None
        need(not self.runtime_pass or type(_original_runtime) is LifecycleReplay and
             _original_runtime.data is data,"runtime audit must reuse its checked compiler input")
        self.uses_compiler=data.compiler and not self.runtime_pass
        self.original_runtime=None
        self.records=records or ReplicaRecords(self.model)
        self.payload=payload or PayloadReplay(data)
        self.budget=budget or Budget(visits=16000000,retained_bytes=128*1024*1024)
        need(set(limits)<=set(self.MAXIMUM),"closed lifecycle limits")
        self.limits={**self.MAXIMUM,**limits}
        need(all(type(v) is int and 0<=v<=self.MAXIMUM[k] for k,v in self.limits.items()),"lowered lifecycle limits")
        need(self.budget.work_left<=16000000 and self.budget.bytes_left<=128*1024*1024,"lowered lifecycle budgets")
        self.geometry=ImageGeometry(self.image,self.budget)
        self.nodes,self.roles,self.edges,self.facts,self.diagnostics=[],[],[],[],[]
        self.facts_v2=[]
        self.covered=[];self.functions=0;self.instructions=0;self.code_bytes=0
        self.unscanned=0;self.indirect=0;self.hints=0;self.node_bytes=0
        self.home_init=False;self.nonhome_init=False
        self.contextual={r["reference"] for r in self.t["fold-choices"].values()}
        if not self.runtime_pass and "weak-externals" in self.model.manifest.get("required_features",{}):
            from verify_weak_externals import Contracts, compiler_contracts
            try:
                weak=compiler_contracts(common,self.model.manifest,self.t,self.image) if data.compiler else Contracts(common,self.model.manifest,self.t)
            except AssertionError as error:
                raise ValueError(str(error)) from error
            self.budget.step(weak.visits);self.budget.retain(weak.charged)
            self.contextual.update(r["reference"] for r in weak.projections.values())
            self.contextual.update(r["reference"] for r in weak.ordinary.values())
        self.storage_functions={r["entity"] for r in self.t["evidence"].values() if r["kind"] in (
            "function-owned-switch-storage-v2","function-owned-comparison-storage-v1")}
        self.fields=collections.defaultdict(list)
        owner_rows=[];accepted=[]
        self.budget.retain(256*(len(self.t["relocs"])+len(self.t["symbols"])+len(self.t["contribs"])))
        for r in self.t["relocs"].values():
            self.budget.step()
            at=num(r["source"]);self.fields[at].append(r)
            if r["state"]=="accepted":accepted.append((at,at+4,r["id"]))
        for r in self.t["contribs"].values():
            self.budget.step()
            if num(r["size"]):owner_rows.append((num(r["rva"]),num(r["rva"])+num(r["size"]),r["id"]))
        self.budget.step(len(self.fields)*max(1,len(self.fields).bit_length()))
        self.budget.retain(128*len(self.fields))
        self.field_sources=sorted(self.fields)
        self.owner_index=Intervals(owner_rows,self.budget)
        self.accepted_index=Intervals(accepted,self.budget)
        self.copy_rows={r["id"]:r for r in data.copies}
        self.copy_index=Intervals([(r["start"],r["start"]+r["size"],r["id"]) for r in data.copies
                                   if r["size"] is not None and 0<r["size"]<=(1<<32)-r["start"]],self.budget)
        pe=self.image.unpack("<I",0x3c)[0];optional=pe+24
        self.entry=self.image.unpack("<I",optional+16)[0]
        declared=self.image.unpack("<I",optional+92)[0]
        self.directories=[self.image.unpack("<II",optional+96+8*n) if n<declared else (0,0) for n in range(16)]
        self.capture_nodes()
        self.node_index=Intervals([(r["rva"],r["rva"]+r["size"],i) for i,r in enumerate(self.nodes) if r["extent"]],self.budget)
        self.symbolic_nodes={};self.symbolic_copies={};self.owner_nodes={};self.owner_copies={}
        self.index_symbolic()
        self.native_edges()
        self.scan()
        if self.runtime_pass:
            self.relationships_observed=False;self.closed=False
        else:self.relationships()
        self.finish()
        if self.uses_compiler:self.audit_original_runtime()

    def issue(self,code,identity):
        need(len(self.diagnostics)<4096,"lifecycle diagnostic bound")
        self.budget.step();self.budget.retain(512+2*len(identity.encode("utf-8")))
        self.diagnostics.append((code,identity))

    def fact(self,*values,second=None):
        """A fact framed as `values` in generation 1 and as `second` (default the same) in generation 2."""
        self.budget.step(len(values))
        encoded=b"".join(frame(v) for v in values)
        self.budget.retain(4*len(encoded)+256)
        self.facts.append(encoded)
        if second is not None:
            encoded=b"".join(frame(v) for v in second);self.budget.retain(len(encoded)+128)
        self.facts_v2.append(encoded)

    def capture_nodes(self):
        physical={}
        chosen=[r for r in self.records.roles.values() if self.records.copies[r["copy"]]["group"]==self.data.group_id]
        selected={r["id"] for r in chosen}
        for role in chosen:
            self.budget.step();self.budget.retain(4096)
            kind=0 if role["role"] in FUNCTION else 2 if role["entity_kind"]=="reference" else 1
            size=role["size"] or 0;start=role["rva"];owner=self.t["contribs"][role["owner"]]
            key=(start,size,role["owner"],kind)
            if key not in physical:
                need(len(self.nodes)<self.limits["nodes"],"lifecycle node limit")
                extent=bool(size and start+size<=1<<32 and num(owner["rva"])<=start and
                            start+size<=num(owner["rva"])+num(owner["size"]) and start+size<=self.image.size)
                node=dict(owner=owner["id"],rva=start,size=size,kind=kind,roles=[],copies=[],other_roles=[],aliases=[],
                          hash="",extent=extent,backed=False,unique=False,decoded=False,shared=False,
                          contextual=False,image_root=False,candidate=False,retained_use=False)
                if extent:
                    node["unique"]=all(o==owner["id"] for o in self.owner_index.touching(start,start+size))
                    at=self.geometry.file_offset(start,size)
                    node["backed"]=at is not None
                    if at is None and kind==1 and owner["kind"]=="bss" and self.geometry.zero_fill(start,size):
                        node["backed"]=True;node["hash"]=hashlib.sha256(("bss:"+str(size)).encode()).hexdigest()
                    elif at is not None:
                        need(size<=self.limits["total_code_bytes"]-self.node_bytes,"lifecycle node-byte limit")
                        self.node_bytes+=size;self.budget.step((size+4095)//4096)
                        node["hash"]=hashlib.sha256(self.image.read(start,size) if self.uses_compiler else self.image.data[at:at+size]).hexdigest()
                    node["image_root"]=start<=self.entry<start+size or any(
                        n and start<d+n and d<start+size for d,n in self.directories)
                physical[key]=len(self.nodes);self.nodes.append(node)
            index=physical[key];node=self.nodes[index]
            node["roles"].append(role["id"]);node["copies"].append(role["copy"])
            node["contextual"] |= role["entity_kind"]=="emission"
            self.roles.append(dict(id=role["id"],copy=role["copy"],entity=role["entity"],parent=role["parent"],
                                   rva=start,name=role["name"],node=index,observed=False,enabled=role["enabled"],
                                   original=role))
            if role["role"]=="initializer":
                if role["copy"]==self.data.group["home"]:self.home_init=True
                else:self.nonhome_init=True
        for index,node in enumerate(self.nodes):
            self.budget.step()
            start,end=node["rva"],node["rva"]+node["size"]
            for role in self.records.roles.values():
                self.budget.step()
                stop=min(1<<32,role["rva"]+(role["size"] if role["size"] is not None else 1))
                if role["id"] not in selected and start<stop and role["rva"]<end:
                    self.budget.retain(256);node["other_roles"].append(role["id"])
                    self.fact("other-role",role["id"],role["copy"],role["entity"],role["unit"],role["owner"],
                              role["rva"],role["size"] if role["size"] is not None else "unknown",int(role["enabled"]))
            node["shared"]=(self.data.group["home"] in node["copies"] and
                            any(c!=self.data.group["home"] for c in node["copies"])) or bool(node["other_roles"])
            self.budget.step(len(self.t["fold-groups"]))
            node["contextual"] |= any(start<num(g["start"])+num(g["size"]) and num(g["start"])<end
                                       for g in self.t["fold-groups"].values())
            for symbol in self.t["symbols"].values():
                self.budget.step()
                if not symbol["rva"]:continue
                at=num(symbol["rva"]);stop=min(1<<32,at+(num(symbol["size"]) if symbol["size"] else 1))
                if not (start<stop and at<end):continue
                self.budget.step(len(self.roles))
                if not any(r["node"]==index and r["original"]["entity_kind"]=="symbol"
                                                    and r["entity"]==symbol["id"] for r in self.roles):
                    self.budget.retain(256);node["aliases"].append(symbol["id"])
            node["candidate"]=bool(any(c!=self.data.group["home"] for c in node["copies"]) and
                                   self.data.group["home"] not in node["copies"] and not node["shared"] and
                                   not node["contextual"] and node["extent"] and node["backed"] and node["unique"] and
                                   not node["image_root"])

    def put(self,mapping,key,value):
        self.budget.step();self.budget.retain(128)
        values=mapping.setdefault(key,[])
        self.budget.step(len(values))
        if value not in values:values.append(value)

    def index_symbolic(self):
        for r in self.roles:
            if r["original"]["entity_kind"]=="symbol":self.put(self.symbolic_nodes,r["entity"],r["node"])
        for i,n in enumerate(self.nodes):
            self.put(self.owner_nodes,n["owner"],i)
            for identity in n["aliases"]:self.put(self.symbolic_nodes,identity,i)
        for copy in self.data.copies:
            self.put(self.symbolic_copies,copy["symbol"]["id"],copy["id"])
            self.put(self.owner_copies,copy["owner"]["id"],copy["id"])
        for alias,copies in self.data.aliases:
            for copy in copies:self.put(self.symbolic_copies,alias["id"],copy)

    def nodes_at(self,start,end):
        values=list(self.node_index.touching(start,end))
        self.budget.retain(32*len(values));self.budget.step(len(values)*max(1,len(values).bit_length()))
        return sorted(values)

    def copies_at(self,value):
        if value is None or value[1]:return []
        values=list(self.copy_index.touching(value[0],value[0]+1))
        self.budget.retain(128*len(values))
        # Preserve declared membership order, not physical-address coincidence.
        found=set(values)
        self.budget.step(len(self.data.copies))
        return [r["id"] for r in self.data.copies if r["id"] in found]

    def target(self,r):
        self.budget.step()
        if not r["target"]:return None
        row=self.t["contribs"][r["target"][7:]] if r["target"].startswith("anchor:") else self.t["symbols"][r["target"]]
        fixed=bool(row.get("absolute_value"))
        raw=row.get("absolute_value") if fixed else row.get("rva")
        if not raw:return None
        value=num(raw)+num(r["addend"])
        return (value,fixed) if 0<=value<=0xffffffff else None

    def actual(self,r,original=False):
        at=self.geometry.file_offset(num(r["source"]),4)
        if at is None:return None
        bits=(struct.unpack("<I",self.image.read(num(r["source"]),4))[0] if self.uses_compiler and not original
              else struct.unpack_from("<I",self.image.data,at)[0]);want=self.target(r)
        if want is not None and want[1]:return (bits,True) if r["kind"]=="dir32" else None
        value=bits-self.image.base if r["kind"]=="dir32" else num(r["source"])+4+struct.unpack("<i",struct.pack("<I",bits))[0]
        return (value,False) if 0<=value<=0xffffffff else None

    def original(self,r):
        self.budget.step()
        actual=self.actual(r);raw=self.actual(r,original=True);at=num(r["source"])
        if self.geometry.file_offset(at,4) is None:return False,actual
        owner=self.t["contribs"].get(r["contribution"])
        if owner is None or owner["kind"]=="bss" or not num(owner["rva"])<=at or at+4>num(owner["rva"])+num(owner["size"]):
            return False,actual
        if any(o!=owner["id"] for o in self.owner_index.touching(at,at+4)):return False,actual
        if any(i!=r["id"] for i in self.accepted_index.touching(at,at+4)):return False,actual
        if r["state"]=="rejected":return True,actual
        want=self.target(r)
        okay=r["state"]=="accepted" and (self.runtime_pass or want is not None and actual==want)
        if r["observed_target"]:okay &= raw is not None and not raw[1] and num(r["observed_target"])==raw[0]
        if r.get("observed_absolute_value"):okay &= raw is not None and raw[1] and num(r["observed_absolute_value"])==raw[0]
        return bool(okay),actual

    def symbolic(self,r):
        if self.runtime_pass or r is None or r["state"]!="accepted":return [],[],[]
        target=r["target"];anchor=target.startswith("anchor:");key=target[7:] if anchor else target
        nodes=(self.owner_nodes if anchor else self.symbolic_nodes).get(key,[])
        copies=(self.owner_copies if anchor else self.symbolic_copies).get(key,[])
        self.budget.step(len(nodes)+len(copies))
        self.budget.retain(64*(len(nodes)+len(copies)+1))
        return list(nodes),list(copies),[key] if anchor and (nodes or copies) else []

    def edge(self,kind,source,width,destination,strong,consistent=True,original=None,instruction=None,function="",indexed=False):
        self.budget.step()
        target_nodes=self.nodes_at(destination[0],destination[0]+1) if destination is not None and not destination[1] else []
        target_copies=self.copies_at(destination)
        source_nodes=self.nodes_at(source,source+max(width,1))
        sn,sc,so=self.symbolic(original)
        raw=self.actual(original,original=True) if self.uses_compiler and original is not None else None
        raw_relevant=raw is not None and not raw[1] and (self.nodes_at(raw[0],raw[0]+1) or self.copies_at(raw))
        if not (target_nodes or target_copies or source_nodes or sn or sc or raw_relevant):return
        need(len(self.edges)<self.limits["edges"],"lifecycle edge limit")
        self.budget.retain(4096+128*(len(sn)+len(sc)+len(source_nodes)+len(target_nodes)+len(target_copies)))
        contextual=(original is not None and original["id"] in self.contextual or
                    any(self.nodes[i]["contextual"] for i in source_nodes+target_nodes+sn) or len(sc)>1)
        self.edges.append(dict(kind=kind,source=source,width=width,instruction=instruction,
                               ref=original["id"] if original is not None else "",
                               state=STATE[original["state"]] if original is not None else None,
                               destination=destination[0] if destination is not None else None,
                               fixed=destination is not None and destination[1],source_nodes=source_nodes,target_nodes=target_nodes,
                               target_copies=target_copies,symbolic_nodes=sn,symbolic_copies=sc,symbolic_owners=so,
                               source_function=function,strong=bool(strong),consistent=bool(consistent),
                               contextual=bool(contextual),indexed=indexed,original=original))
        if self.uses_compiler:
            self.edges[-1]["original_destination"]=raw[0] if raw is not None else None
            self.edges[-1]["original_fixed"]=raw is not None and raw[1]
        if not strong:self.hints+=1

    def native_edges(self):
        for r in self.t["relocs"].values():
            self.budget.step();source=num(r["source"]);actual=self.actual(r)
            sn,sc,_=self.symbolic(r)
            source_nodes=self.nodes_at(source,source+4)
            raw=self.actual(r,original=True) if self.uses_compiler else None
            raw_relevant=raw is not None and not raw[1] and (self.nodes_at(raw[0],raw[0]+1) or self.copies_at(raw))
            if not (source_nodes or self.copies_at(actual) or sn or sc or raw_relevant or
                    actual is not None and not actual[1] and self.nodes_at(actual[0],actual[0]+1)):
                continue
            okay,actual=self.original(r)
            for index in source_nodes:
                node=self.nodes[index]
                if source<node["rva"] or source+4>node["rva"]+node["size"]:
                    node["candidate"]=False;self.issue("lifecycle-crossing-field",r["id"])
            if not okay:self.issue("lifecycle-field",r["id"])
            self.edge(0,source,4,actual,okay and actual is not None and r["state"]=="accepted",okay,r)

    def storage_layouts(self):
        if hasattr(self,"layouts"):return
        if self.runtime_pass:
            self.layouts=getattr(self.runtime_parent,"layouts",{})
            self.layout_failed=getattr(self.runtime_parent,"layout_failed",set())
            return
        self.layouts={};self.layout_failed=set()
        # The existing independent storage verifier predates replicas. Only its
        # feature dispatcher receives this projection. Every metadata row and
        # byte proof remains present; ReplicaRecords has already checked the
        # removed declaration. No replica/package capability is granted here.
        import verify_switch_storage as storage
        manifest=dict(self.model.manifest)
        manifest["required_features"]={k:v for k,v in manifest.get("required_features",{}).items() if k!="replicated-definitions"}
        modules={self.t["contribs"][self.t["symbols"][identity]["contribution"]]["module"]
                 for identity in self.storage_functions if identity in self.t["symbols"] and
                 self.t["symbols"][identity]["contribution"] in self.t["contribs"]}
        self.budget.step(len(self.t["evidence"])+len(modules))
        for module in sorted(modules):
            try:
                owners,_=storage.reviewed_switch_storage(common,manifest,self.t,self.t["sections"],self.image,module)
                self.layouts.update(owners)
            except (ValueError,AssertionError,KeyError) as error:
                self.layout_failed.add(module)
                self.issue("lifecycle-native-storage",module)
        need(len(self.layouts)<=self.limits["storage_owners"],"lifecycle storage owner limit")
        self.budget.step(sum(1+len(r.get("ranges",())) for r in self.layouts.values()))
        self.budget.retain(16384*len(self.layouts))

    def executable_ranges(self,s):
        start,size=num(s["rva"]),num(s["size"])
        if s["id"] not in self.storage_functions:return [(start,start+size)],True
        self.storage_layouts()
        layout=self.layouts.get(s["id"])
        module=self.t["contribs"][s["contribution"]]["module"]
        if module in self.layout_failed or layout is None:return [],False
        if self.runtime_pass:
            length=max([layout["size"]]+[at+size-layout["start"] for _,at,size,_ in layout.get("ranges",())])
            self.budget.step((length+4095)//4096+1);self.budget.retain(2*length)
            try:
                same=self.image.read(layout["start"],length)==self.image.raw_image.read(layout["start"],length)
            except (ValueError,AssertionError):same=False
            if not same:
                self.issue("runtime-native-partition",s["id"])
                return [],False
        ranges=layout.get("ranges")
        if ranges is None:
            # Legacy v1 has one executable prefix and reviewed trailing storage.
            end=layout["start"]+layout["size"];code_end=layout["start"]+layout["executable"]
            if code_end<end:self.covered.append((code_end,end))
            return [(layout["start"],code_end)],True
        result=[]
        for kind,at,length,_ in ranges:
            self.budget.step();self.budget.retain(64)
            (result if kind=="executable" else self.covered).append((at,at+length))
        return result,True

    def decoded_edge(self,s,instruction,source,width,kind,destination,certain,indexed=False):
        original=None
        if width==4 and len(self.fields.get(source,()))==1:
            candidate=self.fields[source][0]
            if candidate["kind"]==("rel32" if kind in (1,2) else "dir32"):original=candidate
        consistent=True;strong=certain
        if original is not None:
            consistent,actual=self.original(original)
            if not certain:strong=consistent and original["state"]=="accepted"
            if actual is not None and actual[1] and not certain:destination=actual
        self.edge(kind,source,width,destination,strong,consistent,original,instruction,s["id"],indexed)

    def scan(self):
        import capstone
        from capstone import x86
        decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);decoder.detail=True
        functions={}
        for s in self.t["symbols"].values():
            self.budget.step()
            if s["kind"]!="function" or not s["rva"]:continue
            at=num(s["rva"]);size=num(s["size"]) if s["size"] else 0
            if not size or size>self.limits["function_bytes"] or size>(1<<32)-at or not s["contribution"]:
                self.unscanned+=1;continue
            key=(at,size,s["contribution"]);old=functions.get(key)
            self.budget.retain(128)
            prefer_storage=old is not None and s["id"] in self.storage_functions and old["id"] not in self.storage_functions
            same_storage=old is not None and (s["id"] in self.storage_functions)==(old["id"] in self.storage_functions)
            if old is None or prefer_storage or same_storage and s["id"]<old["id"]:
                functions[key]=s
        for key,s in sorted(functions.items()):
            self.budget.step()
            need(self.functions<self.limits["functions"],"lifecycle function scan limit")
            start,size,owner_id=key;owner=self.t["contribs"][owner_id]
            if owner["kind"]!="code" or start<num(owner["rva"]) or start+size>num(owner["rva"])+num(owner["size"]):
                self.unscanned+=1;continue
            ranges,complete=self.executable_ranges(s)
            decoded_fields={}
            for a,b in ranges:
                self.budget.step()
                need(b-a<=self.limits["total_code_bytes"]-self.code_bytes,"lifecycle code-byte limit")
                file=self.geometry.file_offset(a,b-a)
                if file is None or not self.geometry.executable(a,b-a):complete=False;continue
                raw=self.image.read(a,b-a) if self.uses_compiler else self.image.data[file:file+b-a];self.code_bytes+=b-a
                self.budget.retain(2*(b-a)+256)
                code=hashlib.sha256(raw).hexdigest()
                # Generation 2 leaves out the function's name and its allocation.
                self.fact("function",s["id"],s["name"],s["contribution"],a,b-a,code,second=("function",s["id"],a,b-a,code))
                offset=0
                while offset<len(raw):
                    self.budget.step();self.instructions+=1
                    need(self.instructions<=self.limits["instructions"],"lifecycle instruction limit")
                    instruction=next(decoder.disasm(raw[offset:offset+15],a+offset,count=1),None)
                    if instruction is None:complete=False;break
                    at=instruction.address
                    call=instruction.group(capstone.CS_GRP_CALL)
                    branch=instruction.group(capstone.CS_GRP_JUMP) or instruction.id in (x86.X86_INS_LOOP,x86.X86_INS_LOOPE,x86.X86_INS_LOOPNE,x86.X86_INS_JECXZ,x86.X86_INS_JCXZ)
                    relative=instruction.group(capstone.CS_GRP_BRANCH_RELATIVE)
                    direct=False
                    operands=() if instruction.id in (x86.X86_INS_LCALL,x86.X86_INS_LJMP) else instruction.operands
                    for operand in operands:
                        self.budget.step()
                        if operand.type==x86.X86_OP_MEM and instruction.disp_size==4:
                            self.budget.retain(128);decoded_fields[at+instruction.disp_offset]="dir32"
                        if operand.type==x86.X86_OP_IMM and instruction.imm_size==4:
                            self.budget.retain(128);decoded_fields[at+instruction.imm_offset]="rel32" if relative else "dir32"
                        if operand.type==x86.X86_OP_IMM and relative:
                            direct=True
                            # Relative arithmetic stays in the original RVA
                            # domain. Ordinary out-of-domain results are unknown;
                            # a 16-bit operand truncates IP (except XBEGIN).
                            width=instruction.imm_size;field=at+instruction.imm_offset
                            need(width in (1,2,4),"recognized relative field width")
                            bits=instruction.bytes[instruction.imm_offset:instruction.imm_offset+width]
                            value=at+instruction.size+int.from_bytes(bits,"little",signed=True)
                            if 0x66 in instruction.prefix and instruction.id!=x86.X86_INS_XBEGIN:
                                value &= 0xffff
                            destination=(value,False) if 0<=value<=0xffffffff else None
                            if destination is None:complete=False
                            self.decoded_edge(s,at,field,width,1 if call else 2,destination,call or branch)
                        elif operand.type==x86.X86_OP_MEM and instruction.disp_size==4 and operand.mem.base==0 and operand.mem.segment not in (x86.X86_REG_FS,x86.X86_REG_GS):
                            value=operand.mem.disp&0xffffffff
                            if self.image.base<=value<self.image.base+self.image.size:
                                self.decoded_edge(s,at,at+instruction.disp_offset,4,3,(value-self.image.base,False),True,operand.mem.index!=0)
                        elif operand.type==x86.X86_OP_IMM and not relative and instruction.imm_size==4:
                            value=operand.imm&0xffffffff
                            if self.image.base<=value<self.image.base+self.image.size:
                                self.decoded_edge(s,at,at+instruction.imm_offset,4,4,(value-self.image.base,False),False)
                    if (call or branch) and not direct:self.indirect+=1
                    offset+=instruction.size
            self.budget.step(2*max(1,len(self.field_sources).bit_length()))
            lower=bisect.bisect_left(self.field_sources,max(0,start-3))
            upper=bisect.bisect_left(self.field_sources,start+size)
            for source in self.field_sources[lower:upper]:
                for ref in self.fields[source]:
                    self.budget.step()
                    if ref["state"]=="rejected":continue
                    if any(source<b and a<source+4 for a,b in ranges) and (
                            ref["state"]!="accepted" or decoded_fields.get(source)!=ref["kind"]):complete=False
            if complete:self.covered.extend(ranges)
            self.functions+=1
            if not complete:self.unscanned+=1
            for node in self.nodes:
                self.budget.step()
                if node["kind"]==0 and (node["rva"],node["size"],node["owner"])==key:
                    node["decoded"]=complete
                    if not complete:node["candidate"]=False;self.issue("lifecycle-decode",node["roles"][0])
        for node in self.nodes:
            if node["kind"]==0 and not node["decoded"]:node["candidate"]=False

    def relationships(self):
        by_role={r["id"]:r for r in self.roles}
        self.relationships_observed=True
        for role in self.roles:
            self.budget.step()
            original=role["original"]
            if not role["parent"]:role["observed"]=True;continue
            parent=by_role[role["parent"]]
            if original["role"]=="initializer-slot":
                self.budget.step(len(self.edges))
                role["observed"]=any(e["ref"]==role["entity"] and e["strong"] and e["consistent"] and not e["contextual"]
                                     and parent["original"]["entity_kind"]=="symbol" and e["original"]["target"]==parent["entity"]
                                     and num(e["original"]["addend"])==0 for e in self.edges)
            else:
                pending=collections.deque([parent["node"]]);seen={parent["node"]}
                while pending and not role["observed"]:
                    current=pending.popleft();self.budget.step()
                    for edge in self.edges:
                        self.budget.step(1+len(edge["source_nodes"]))
                        if not edge["strong"] or not edge["consistent"] or edge["contextual"] or current not in edge["source_nodes"]:continue
                        for target in edge["target_nodes"]:
                            self.budget.step()
                            if target==role["node"]:role["observed"]=True;break
                            self.budget.step(len(self.nodes[target]["copies"]))
                            if original["copy"] in self.nodes[target]["copies"] and target not in seen:
                                self.budget.retain(128);seen.add(target);pending.append(target)
            if not role["observed"]:self.relationships_observed=False;self.issue("lifecycle-parent-use",role["id"])
        for node in self.nodes:
            if node["contextual"] or not node["extent"] or not node["backed"] or not node["unique"]:node["candidate"]=False
        changed=True
        while changed:
            changed=False
            for edge in self.edges:
                self.budget.step()
                if not edge["strong"] and not edge["symbolic_nodes"]:continue
                self.budget.step(len(edge["source_nodes"]))
                retained=not edge["source_nodes"] or edge["contextual"] or not edge["consistent"] or any(
                    not self.nodes[n]["candidate"] for n in edge["source_nodes"])
                if not retained:continue
                targets=(edge["target_nodes"] if edge["strong"] else [])+edge["symbolic_nodes"]
                for target in targets:
                    self.budget.step();node=self.nodes[target]
                    if node["candidate"]:
                        node["candidate"]=False;node["retained_use"]=True;changed=True
            for a in self.nodes:
                if not a["candidate"]:continue
                for b in self.nodes:
                    self.budget.step()
                    if b is a or b["candidate"]:continue
                    if a["rva"]<b["rva"]+b["size"] and b["rva"]<a["rva"]+a["size"]:
                        a["candidate"]=False;a["retained_use"]=True;changed=True;break
        entries=[r for r in self.roles if r["copy"]!=self.data.group["home"] and r["enabled"]
                 and r["original"]["role"] in ("initializer","destructor","initializer-slot")]
        self.budget.step(len(self.edges)+len(self.nodes))
        self.closed=bool(entries and self.relationships_observed and self.roles and
                         all(e["consistent"] for e in self.edges) and
                         all(n["kind"]!=0 or n["decoded"] for n in self.nodes) and
                         all(self.nodes[r["node"]]["candidate"] for r in entries))

    def finish(self):
        self.budget.step(len(self.covered)*max(1,len(self.covered).bit_length()))
        self.budget.retain(128*len(self.covered))
        merged=[]
        for a,b in sorted(self.covered):
            if not merged or a>merged[-1][1]:merged.append([a,b])
            else:merged[-1][1]=max(merged[-1][1],b)
        self.unscanned_bytes=0
        for a,b,raw_end,raw,flags in self.geometry.ranges:
            self.budget.step()
            if not flags&0x20000020:continue
            self.budget.step(len(merged))
            covered=sum(max(0,min(b,y)-max(a,x)) for x,y in merged)
            self.unscanned_bytes+=b-a-covered
        self.image_roots=sum(bool(size) and n not in (5,6) for n,(rva,size) in enumerate(self.directories))
        image_sha=hashlib.sha256(self.image.data).hexdigest()
        self.fact("replicated-lifecycle-v2",self.data.digest_v1,image_sha,
                  second=("replicated-lifecycle-v3",self.data.digest,image_sha))
        for role in self.roles:
            o=role["original"]
            # A role's raw name is its entity's name in the mapping, so generation 2 leaves it out.
            self.fact("role",role["id"],role["copy"],role["entity"],role["parent"],o["unit"],role["name"],
                      int(role["enabled"]),int(role["observed"]),
                      second=("role",role["id"],role["copy"],role["entity"],role["parent"],o["unit"],
                              int(role["enabled"]),int(role["observed"])))
        for n in self.nodes:
            self.fact("node",n["owner"],n["rva"],n["size"],n["hash"],int(n["candidate"]),int(n["shared"]),int(n["contextual"]))
        for e in self.edges:
            r=e["original"];dest=e["destination"]
            self.fact("edge",e["source"],e["kind"],r["id"] if r else "",r["target"] if r else "",
                      num(r["addend"]) if r else "",0 if r and r["kind"]=="dir32" else 1 if r else "",
                      STATE[r["state"]] if r else "",dest if dest is not None else "","fixed" if e["fixed"] else "image",
                      int(e["strong"]),int(e["consistent"]),int(e["contextual"]))
            if self.uses_compiler and r is not None:
                self.fact("compiler-reference-v1",r["id"],r["contribution"],
                          num(r["observed_target"]) if r["observed_target"] else "",
                          num(r["observed_absolute_value"]) if r.get("observed_absolute_value") else "",
                          r["provenance"],r["_file"],r["_line"])
            if self.uses_compiler:
                self.fact("original-edge",e["source"],e["kind"],e["ref"],
                          e["original_destination"] if e["original_destination"] is not None else "",
                          "fixed" if e["original_fixed"] else "image")
            for index in e["symbolic_nodes"]:
                n=self.nodes[index];self.fact("symbolic-node",e["ref"],n["owner"],n["rva"],n["size"])
            for identity in e["symbolic_copies"]:self.fact("symbolic-copy",e["ref"],identity)
            for identity in e["symbolic_owners"]:self.fact("symbolic-owner",e["ref"],identity)
        self.fact("coverage",self.unscanned,self.unscanned_bytes,self.indirect,self.image_roots)
        self.budget.step(len(self.facts)*max(1,len(self.facts).bit_length()))
        self.digest_v1=hashlib.sha256(b"".join(frame(f) for f in sorted(self.facts))).hexdigest()
        self.digest=hashlib.sha256(b"".join(frame(f) for f in sorted(self.facts_v2))).hexdigest()

    def audit_original_runtime(self):
        work,space=self.budget.work_left,self.budget.bytes_left
        raw_budget=Budget(visits=work,retained_bytes=space)
        raw=LifecycleReplay(self.data,records=self.records,payload=self.payload,budget=raw_budget,
                            _original_runtime=self,**self.limits)
        need(len(raw.nodes)==len(self.nodes),"runtime physical node roster")
        candidates=[]
        raw_budget.retain(2*len(raw.nodes))
        for node,expected in zip(raw.nodes,self.nodes,strict=True):
            raw_budget.step()
            need(all(node[k]==expected[k] for k in ("owner","rva","size","kind")),"runtime physical node identity")
            candidates.append(bool(expected["candidate"] and node["extent"] and node["backed"] and node["unique"] and
                                   (node["kind"]!=0 or node["decoded"])))
        def retained(edge):
            raw_budget.step(len(edge["source_nodes"])+1)
            return not edge["source_nodes"] or not edge["consistent"] or any(not candidates[n] for n in edge["source_nodes"])
        changed=True
        while changed:
            changed=False
            for edge in raw.edges:
                raw_budget.step()
                if not edge["strong"] or not retained(edge):continue
                for n in edge["target_nodes"]:
                    raw_budget.step()
                    if candidates[n]:candidates[n]=False;changed=True
            for a,one in enumerate(raw.nodes):
                if not candidates[a]:continue
                for b,two in enumerate(raw.nodes):
                    raw_budget.step()
                    if a==b or candidates[b]:continue
                    if one["rva"]<two["rva"]+two["size"] and two["rva"]<one["rva"]+one["size"]:
                        candidates[a]=False;changed=True;break
        checked=not raw.unscanned and all(n["extent"] and n["backed"] and n["unique"] and
            (n["kind"]!=0 or n["decoded"]) for n in raw.nodes) and all(e["consistent"] for e in raw.edges)
        pieces=[]
        def fact(*values):
            raw_budget.step(len(values))
            for value in values:
                cell=frame(value);raw_budget.retain(4*len(cell)+64);pieces.append(cell)
        fact("replicated-original-runtime-v1",self.digest_v1,raw.digest_v1,int(checked))
        # Both generations share the facts after this header.
        header_v1=len(pieces)
        header_v2=b"".join(frame(v) for v in ("replicated-original-runtime-v2",self.digest,raw.digest,int(checked)))
        retained_roles=[];data_uses=[];unrouted=[]
        for n,node in enumerate(raw.nodes):
            raw_budget.step()
            node["candidate"]=candidates[n]
            node["retained_use"]=bool(self.nodes[n]["candidate"] and not candidates[n])
            if node["retained_use"]:
                for role in node["roles"]:
                    raw_budget.retain(128+4*len(role.encode("utf-8")));retained_roles.append(role)
                    fact("retain-role",role)
        compiler_fields={}
        for edge in self.edges:
            raw_budget.step()
            if edge["kind"]==0 and edge["original"] is not None and edge["consistent"] and not edge["contextual"]:
                raw_budget.retain(128);compiler_fields[edge["ref"]]=edge
        for n,edge in enumerate(raw.edges):
            raw_budget.step()
            if not edge["strong"] or not retained(edge):continue
            raw_budget.step(len(edge["target_copies"]))
            if any(copy!=self.data.group["home"] for copy in edge["target_copies"]):
                raw_budget.retain(16);data_uses.append(n)
                fact("nonhome-data",edge["source"],edge["kind"],edge["ref"])
                matched=False
                if edge["original"] is not None and edge["original"]["state"]=="accepted":
                    raw_budget.step();compiled=compiler_fields.get(edge["ref"])
                    matched=compiled is not None and (compiled["destination"],compiled["fixed"])==(edge["destination"],edge["fixed"])
                if not matched:
                    raw_budget.retain(16);unrouted.append(n)
                    fact("unrouted-data",edge["source"],edge["kind"],edge["ref"])
        digest_v1=hashlib.sha256(b"".join(pieces)).hexdigest()
        digest=hashlib.sha256(header_v2+b"".join(pieces[header_v1:])).hexdigest()
        self.original_runtime=dict(digest=digest,nodes=raw.nodes,
            edges=[{k:v for k,v in e.items() if k!="original"} for e in raw.edges],
            retained_roles=retained_roles,nonhome_data_uses=data_uses,unrouted_data_uses=unrouted,scope_checked=bool(checked),
            omissions_compatible=bool(checked and not retained_roles),instructions=raw.instructions,
            functions=raw.functions,unscanned=raw.unscanned,indirect=raw.indirect,code_bytes=raw.code_bytes,
            unscanned_bytes=raw.unscanned_bytes)
        self.budget.step(work-raw_budget.work_left);self.budget.retain(space-raw_budget.bytes_left)
        joined=b"".join(frame(v) for v in ("replicated-lifecycle-with-runtime-v1",self.digest_v1,digest_v1))
        joined_v2=b"".join(frame(v) for v in ("replicated-lifecycle-with-runtime-v2",self.digest,digest))
        self.budget.step(3);self.budget.retain(4*len(joined)+256)
        self.digest_v1=hashlib.sha256(joined).hexdigest()
        self.digest=hashlib.sha256(joined_v2).hexdigest()

    def summary(self):
        return dict(group=self.data.group_id,image=hashlib.sha256(self.image.data).hexdigest(),digest=self.digest,
                    data_equal=self.payload.payload_equivalent,relationships=self.relationships_observed,closed=self.closed,
                    home_init=self.home_init,nonhome_init=self.nonhome_init,instructions=self.instructions,functions=self.functions,
                    unscanned=self.unscanned,unscanned_bytes=self.unscanned_bytes,indirect=self.indirect,hints=self.hints,
                    image_roots=self.image_roots,nodes=self.nodes,
                    roles=[{k:v for k,v in r.items() if k!="original"} for r in self.roles],
                    edges=[{k:v for k,v in e.items() if k!="original"} for e in self.edges],diagnostics=self.diagnostics,
                    lifecycle_checked=True,native_schema_checked=False,policy_checked=False,runtime_complete=False,
                    **({"compiler_patch_set_sha256":self.image.post_link_patch_set_sha256} if self.uses_compiler else {}),
                    **({"original_runtime":self.original_runtime} if self.original_runtime is not None else {}))


def check_stored_lifecycle(replay):
    detail=check_stored_data(replay.data)
    need(detail["lifecycle_digest"]==(replay.digest if replay.data.stored_generation==2 else replay.digest_v1),
         "stale stored lifecycle dependency proof")
    return detail
