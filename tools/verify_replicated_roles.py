"""Independent original-role equality for replicated-definition reviews.

Instruction operands and reviewed storage bytes are decoded from the original PE.
This proves selected comparisons only, not policy admission or package output.
"""
from verify_replicated_data import Budget, need, num, real_bytes
from verify_replicated_payload import Intervals
from verify_replicated_policy import PolicyDependencies, check_stored_policy_receipt


class RoleComparisons:
    MAXIMUM = dict(input_bytes=16*1024*1024, fields=100000, records=8192, instructions=1000000)

    def __init__(self, selection, budget=None, **limits):
        self.selection, self.lifecycle = selection, selection.lifecycle
        self.data, self.model = selection.data, selection.data.model
        self.t = self.model.tables
        self.budget = budget or Budget(visits=8000000,retained_bytes=128*1024*1024)
        need(self.budget.work_left<=8000000 and self.budget.bytes_left<=128*1024*1024,"lowered role budgets")
        need(set(limits)<=set(self.MAXIMUM),"closed role comparison limits")
        self.limits = {**self.MAXIMUM,**limits}
        need(all(type(v) is int and 0<=v<=self.MAXIMUM[k] for k,v in self.limits.items()),
             "lowered role comparison limits")
        self.inputs, self.results, self.literals = {}, [], {}
        self.input_bytes, self.instructions, self.selected_fields = 0,0,0
        self.facts = {r["id"]:r for r in self.lifecycle.roles}
        self.observations = {e["ref"]:e for e in self.lifecycle.edges if e["kind"]==0 and e["ref"]}
        self.budget.step(len(self.lifecycle.roles)+len(self.lifecycle.edges))
        self.budget.retain(512*(len(self.facts)+len(self.observations)))
        for pair in selection.pairs:
            for identity in pair:
                if identity not in self.inputs:
                    self.capture(identity)
        self.fields()
        for identity,value in self.inputs.items():
            self.tokens(value)
        for home,member in selection.pairs:
            a,b = self.inputs[home],self.inputs[member]
            complete = not a["problems"] and not b["problems"]
            extent = a["extent"] and b["extent"]
            placement = a["storage"]==b["storage"]
            # Code sequences may have different encoding lengths (e.g. jumps).
            geometry = a["storage"]=="code" and b["storage"]=="code" or a["size"]==b["size"]
            raw_equal = complete and extent and placement and geometry and self.same(a,b,"raw")
            equal = complete and extent and placement and geometry and self.same(a,b,"canonical")
            self.results.append(dict(home=home,member=member,complete=complete,extent_confirmed=extent,
                                     equal=equal,raw_equal=raw_equal,
                                     problems=list(a["problems"])+list(b["problems"])))
            self.budget.retain(2048)

    def issue(self,value,message):
        self.budget.step()
        if message not in value["problems"]:
            self.budget.retain(256+4*len(message.encode("utf-8")))
            value["problems"].append(message)

    @staticmethod
    def same_payload(a,b):
        # A call into its own function needs no reference. If a copy has none, both have to lead to the same row.
        own = [p[0]=="own-call" for p in (a,b)]
        if not any(own):
            return a==b
        stored = [p[2] if q else p if p[0]=="symbol" else None for p,q in zip((a,b),own)]
        if all(stored):
            return stored[0]==stored[1]
        if not all(own) or any(stored) and (a[3] or b[3]):
            return False
        return a[1] is not None and a[1]==b[1]

    def same(self,a,b,form):
        left,right = a[form],b[form]
        if not a["own_calls"] and not b["own_calls"]:
            return left==right
        self.budget.step(len(left)+len(right))
        return len(left)==len(right) and all(
            x[0]==y[0] and len(x[1])==len(y[1]) and all(
                p[0]==q[0] and self.same_payload(p[1],q[1]) for p,q in zip(x[1],y[1]))
            for x,y in zip(left,right))

    def literal(self,symbol):
        if not symbol["name"].startswith("__real@"):
            return True
        identity = symbol["id"]
        if identity in self.literals:
            return self.literals[identity]
        self.budget.step(len(symbol["name"]));self.budget.retain(256)
        literal = real_bytes(symbol["name"])
        owner = self.t["contribs"].get(symbol["contribution"])
        valid = literal is not None and symbol["kind"]=="data" and symbol["rva"] and not symbol.get("absolute_value")
        if valid:
            start,size = num(symbol["rva"]),len(literal)
            valid = owner is not None and owner["kind"]!="bss" and (not symbol["size"] or num(symbol["size"])==size)
            if valid:
                valid = num(owner["rva"])<=start and start+size<=num(owner["rva"])+num(owner["size"])
            if valid:
                need(size<=self.limits["input_bytes"]-self.input_bytes,"literal input-byte limit")
                self.input_bytes+=size;self.budget.step(size)
            at = self.lifecycle.geometry.file_offset(start,size) if valid else None
            valid = at is not None and (self.lifecycle.image.read(start,size) if self.lifecycle.data.compiler else self.lifecycle.image.data[at:at+size])==literal
        self.literals[identity] = bool(valid)
        return bool(valid)

    def capture(self,identity):
        self.budget.step();self.budget.retain(4096)
        fact = self.facts[identity];role = fact["original"]
        node = self.lifecycle.nodes[fact["node"]]
        owner = self.t["contribs"][node["owner"]]
        value = dict(id=identity,start=node["rva"],size=node["size"],extent=node["extent"],
                     owner=node["owner"],storage=owner["kind"],ranges=[],fields={},rejected=set(),own_calls=False,
                     problems=[],bytes=b"",raw=[],canonical=[])
        self.inputs[identity] = value
        if role["entity_kind"]=="symbol" and not self.literal(self.t["symbols"][role["entity"]]):
            self.issue(value,"Compiler value-name disagrees with original bytes or extent")
        if not node["extent"] or not node["backed"] or not node["unique"]:
            self.issue(value,"Original role geometry is incomplete or ambiguous")
        if node["contextual"] or role["entity_kind"]=="emission":
            self.issue(value,"Folded occurrence requires contextual routing")
        if node["kind"]==0 and not node["decoded"]:
            self.issue(value,"Original function or native storage is not completely checked")
        if value["problems"]:
            return
        if node["kind"]==0 and role["entity"] in self.lifecycle.storage_functions:
            self.lifecycle.storage_layouts()
            layout = self.lifecycle.layouts.get(role["entity"])
            need(layout is not None,"proved role native storage is missing")
            start,end = layout["start"],layout["start"]+layout["size"]
            need(start==value["start"] and end>=start+value["size"],"native envelope contains original role")
            value["size"] = end-start
            if "ranges" in layout:
                value["ranges"] = [(kind,at-start,size) for kind,at,size,_ in layout["ranges"] if kind!="executable" and size]
            else:
                cursor = layout["executable"]
                for table in layout["tables"]:
                    at,size = num(table["rva"])-start,num(table["size"])
                    self.budget.step();self.budget.retain(256)
                    if cursor<at:
                        value["ranges"].append(("padding",cursor,at-cursor))
                    value["ranges"].append(("data",at,size));cursor=at+size
                need(cursor==layout["size"],"proved legacy table envelope")
        elif node["kind"]!=0 and owner["kind"]=="code":
            value["ranges"] = [("data",0,value["size"])]
        if owner["kind"]!="bss":
            size = value["size"]
            need(size<=self.limits["input_bytes"]-self.input_bytes,"role input-byte limit")
            self.input_bytes+=size;self.budget.step((size+4095)//4096);self.budget.retain(4*size)
            at = self.lifecycle.geometry.file_offset(value["start"],size)
            need(at is not None,"complete original comparison envelope backing")
            value["bytes"] = self.lifecycle.image.read(value["start"],size) if self.lifecycle.data.compiler else self.lifecycle.image.data[at:at+size]

    def fields(self):
        index = Intervals([(v["start"],v["start"]+v["size"],k) for k,v in self.inputs.items() if v["size"]],self.budget)
        for ref in self.t["relocs"].values():
            self.budget.step()
            at = num(ref["source"]);selected = list(index.touching(at,at+4))
            if not selected:
                continue
            self.selected_fields+=1
            need(self.selected_fields<=self.limits["fields"],"selected role field limit")
            for identity in selected:
                self.budget.step();value = self.inputs[identity]
                if at<value["start"] or at+4>value["start"]+value["size"] or ref["contribution"]!=value["owner"]:
                    if ref["state"]!="rejected":
                        self.issue(value,"Reference crosses or competes with the role")
                    continue
                offset = at-value["start"]
                if ref["state"]=="rejected":
                    value["rejected"].add(offset)
                    self.budget.retain(64)
                    continue
                observation = self.observations.get(ref["id"])
                if observation is None or not observation["consistent"] or observation["contextual"]:
                    self.issue(value,"Original reference requires consistent noncontextual evidence")
                if ref["state"]!="accepted":
                    self.issue(value,"Original reference decision is unresolved")
                target = ref["target"]
                if target and not target.startswith("anchor:") and not self.literal(self.t["symbols"][target]):
                    self.issue(value,"Referenced compiler value-name disagrees with bytes or extent")
                if offset in value["fields"]:
                    self.issue(value,"Overlapping original reference fields")
                value["fields"][offset] = ref
                self.budget.retain(512)
        for value in self.inputs.values():
            previous = -4
            self.budget.step(len(value["fields"])*max(1,len(value["fields"]).bit_length()))
            for at in sorted(value["fields"]):
                self.budget.step()
                if at<previous+4:
                    self.issue(value,"Overlapping original reference fields")
                previous = at

    def symbol(self,ref,canonical):
        target = ref["target"]
        name,storage,fixed = target,None,None
        if target and not target.startswith("anchor:"):
            s = self.t["symbols"][target];name = s["name"]
            if s.get("absolute_value"):
                fixed = num(s["absolute_value"])
            elif s["contribution"]:
                storage = self.t["contribs"][s["contribution"]]["kind"]
        identity = self.selection.identities.get(target,target) if canonical else name
        self.budget.step(len(target)+len(identity)+len(ref["kind"])+len(ref["addend"])+1)
        self.budget.retain(4*(len(identity.encode("utf-8"))+(7 if canonical else 0))+256)
        if canonical:
            name = "native:"+identity
        return ("symbol",name,ref["kind"],num(ref["addend"]),storage,fixed,ref["state"])

    def tokens(self,value):
        if value["problems"]:
            return
        if value["storage"]=="bss":
            if value["fields"]:
                self.issue(value,"Reference in uninitialized storage has no backing")
            value["raw"] = value["canonical"] = [("bss",value["size"])]
            return
        if value["storage"]!="code":
            self.data_tokens(value)
            return
        import capstone
        from capstone import x86
        decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);decoder.detail=True
        raw = value["bytes"];offset = 0;records = [];boundaries = {};code = {}
        ranges = sorted(value["ranges"],key=lambda r:r[1])
        self.budget.step(len(ranges)*max(1,len(ranges).bit_length()))
        range_index = 0
        ordinals = [];counts = {}
        for kind,at,size in ranges:
            self.budget.step();need(0<=at and 0<size<=len(raw)-at,"bounded reviewed storage range")
            ordinals.append(counts.get(kind,0));counts[kind]=counts.get(kind,0)+1
        for left,right in zip(ranges,ranges[1:]):
            need(left[1]+left[2]<=right[1],"nonoverlapping reviewed storage")
        used_fields = set()
        while offset<len(raw):
            self.budget.step()
            need(len(records)<self.limits["records"],"role record limit")
            while range_index<len(ranges) and offset>=ranges[range_index][1]+ranges[range_index][2]:
                range_index+=1
            r = ranges[range_index] if range_index<len(ranges) and ranges[range_index][1]<=offset else None
            available = (r[1]+r[2] if r else ranges[range_index][1] if range_index<len(ranges) else len(raw))-offset
            boundaries[offset] = len(records)
            ref = value["fields"].get(offset)
            if ref is not None and available>=4:
                tag = ("storage",r[0],ordinals[range_index],offset-r[1]) if r else ("inline-data",)
                records.append((tag,[("field",ref)]));used_fields.add(offset);offset+=4
                continue
            if r:
                records.append((("storage",r[0],ordinals[range_index],offset-r[1]),[("number",raw[offset])]))
                offset+=1;continue
            self.instructions+=1
            need(self.instructions<=self.limits["instructions"],"role instruction limit")
            ins = next(decoder.disasm(raw[offset:offset+min(available,15)],self.lifecycle.image.base+value["start"]+offset,count=1),None)
            if ins is None:
                self.issue(value,"Invalid original instruction");break
            if ins.id in (x86.X86_INS_LCALL,x86.X86_INS_LJMP):
                self.issue(value,"Unsupported far operand");break
            operands = []
            relative = ins.group(capstone.CS_GRP_BRANCH_RELATIVE)
            call = ins.group(capstone.CS_GRP_CALL)
            for operand in ins.operands:
                self.budget.step()
                if operand.type==x86.X86_OP_REG:
                    operands.append(("register",operand.size,ins.reg_name(operand.reg)))
                    continue
                if operand.type not in (x86.X86_OP_IMM,x86.X86_OP_MEM):
                    self.issue(value,"Unsupported original operand");continue
                field_offset,field_size = (ins.imm_offset,ins.imm_size) if operand.type==x86.X86_OP_IMM else (ins.disp_offset,ins.disp_size)
                field = offset+field_offset
                ref = value["fields"].get(field) if field_size else None
                if ref is not None:
                    if field_size!=4:
                        self.issue(value,"Reference does not cover an encoded 32-bit field");ref=None
                    else:
                        used_fields.add(field)
                        expected = "rel32" if operand.type==x86.X86_OP_IMM and relative else "dir32"
                        if ref["kind"]!=expected:
                            self.issue(value,"Relocation kind disagrees with encoded operand")
                branch = None
                if operand.type==x86.X86_OP_IMM and relative:
                    need(field_size in (1,2,4),"relative operand field width")
                    destination = ins.address+ins.size+int.from_bytes(ins.bytes[field_offset:field_offset+field_size],"little",signed=True)
                    if 0x66 in ins.prefix and ins.id!=x86.X86_INS_XBEGIN:
                        destination &= 0xffff
                    local = destination-(self.lifecycle.image.base+value["start"])
                    if 0<=local<value["size"]:
                        branch = local
                    if destination<0 or destination>(1<<64)-1:
                        self.issue(value,"Relative destination outside address domain")
                if branch is not None:
                    payload = ("call",branch,ref,field in value["rejected"]) if call else ("branch",branch)
                elif ref is not None:
                    payload = ("field",ref)
                elif operand.type==x86.X86_OP_IMM:
                    payload = ("number",destination if relative else operand.imm)
                else:
                    payload = ("number",operand.mem.disp)
                if operand.type==x86.X86_OP_IMM:
                    shape = ("immediate",operand.size,field_size)
                else:
                    memory = operand.mem
                    segment = ins.reg_name(memory.segment) if memory.segment else (
                        "ss" if ins.reg_name(memory.base) in ("ebp","esp","bp","sp") else "ds")
                    shape = ("memory",operand.size,segment,ins.reg_name(memory.base),
                             ins.reg_name(memory.index),memory.scale if memory.index else 0)
                operands.append(("operand",shape,payload))
            # Decoder operand lists alone can omit mask/rounding or HLE state.
            # Keep the decoded control attributes and the complete vector prefix.
            encoded = bytes(ins.bytes);prefix = 0
            while prefix<len(encoded) and encoded[prefix] in (0xf0,0xf2,0xf3,0x2e,0x36,0x3e,0x26,0x64,0x65,0x66,0x67):
                prefix+=1
            vector = b""
            if prefix<len(encoded):
                opcode = encoded[prefix]
                if opcode in (0xc4,0xc5,0x62,0x8f) and ins.id not in (
                        x86.X86_INS_LES,x86.X86_INS_LDS,x86.X86_INS_BOUND,x86.X86_INS_POP):
                    length = 2 if opcode==0xc5 else 4 if opcode==0x62 else 3
                    need(prefix+length<=len(encoded),"complete vector encoding prefix")
                    vector = encoded[prefix:prefix+length]
            code[offset] = (len(records),encoded,any(at in value["fields"] for at in range(offset,offset+ins.size)))
            controls = (ins.sse_cc,ins.xop_cc,ins.avx_cc,ins.avx_sae,ins.avx_rm,vector)
            records.append((("instruction",ins.id,ins.mnemonic,tuple(ins.prefix),ins.addr_size,controls),operands))
            self.budget.retain(4096+512*len(operands))
            offset+=ins.size
        if set(value["fields"])-used_fields:
            self.issue(value,"Original field was not consumed by code or reviewed storage")
        for tag,operands in records:
            raw_args=[];canonical_args=[]
            for arg in operands:
                self.budget.step()
                if arg[0]=="operand":
                    shape,payload = arg[1:]
                else:
                    shape,payload = (),arg
                if payload[0]=="field":
                    left,right = self.symbol(payload[1],False),self.symbol(payload[1],True)
                elif payload[0]=="call":
                    _,at,ref,rejected = payload
                    value["own_calls"] = True
                    place = (code[at][0],0,b"") if at in code else None
                    if place is None:
                        # The middle of an instruction is the same place if its bytes are the same and the link fills in none.
                        for back in range(1,min(15,at+1)):
                            if at-back in code:
                                row,encoded,linked = code[at-back]
                                if back<len(encoded) and not linked:
                                    place = (row,back,encoded)
                                break
                    left,right = [("own-call",place,ref and self.symbol(ref,form),rejected) for form in (False,True)]
                elif payload[0]=="branch":
                    at = payload[1]
                    if at not in boundaries or any(a<=at<a+n for k,a,n in ranges):
                        self.issue(value,"Branch destination is not an executable record boundary")
                    left = right = ("branch-row",boundaries.get(at))
                else:
                    left = right = payload
                raw_args.append((shape,left));canonical_args.append((shape,right))
            value["raw"].append((tag,raw_args));value["canonical"].append((tag,canonical_args))

    def data_tokens(self,value):
        raw = value["bytes"];at = 0;end = len(raw)
        while at<end:
            self.budget.step()
            ref = value["fields"].get(at)
            if ref is not None:
                value["raw"].append(self.symbol(ref,False));value["canonical"].append(self.symbol(ref,True));at+=4
            else:
                value["raw"].append(("byte",raw[at]));value["canonical"].append(("byte",raw[at]));at+=1
            self.budget.retain(256)
        if at!=value["size"]:
            self.issue(value,"Incomplete positional data backing")

    def require_equivalent(self):
        need(all(r["complete"] and r["extent_confirmed"] and r["equal"] for r in self.results),
             "selected role comparison is incomplete or differs")

    def summary(self):
        return dict(group=self.data.group_id,digest=self.selection.digest,comparisons=self.results,
                    complete=bool(self.results) and all(r["complete"] and r["extent_confirmed"] for r in self.results),
                    equal=bool(self.results) and all(r["equal"] for r in self.results),
                    role_comparisons_checked=True,policy_checked=False,native_schema_checked=False,
                    alias_placement_checked=False,package_output_checked=False)


def stored_role_comparisons(lifecycle,**limits):
    check_stored_policy_receipt(lifecycle)
    record = next(r for r in lifecycle.records.reviews.values() if r["group"]==lifecycle.data.group_id)
    pairs = [(p["home"],p["member"]) for p in lifecycle.records.pairs.values() if p["review"]==record["id"]]
    return RoleComparisons(PolicyDependencies(lifecycle,record["policy"],pairs),**limits)
