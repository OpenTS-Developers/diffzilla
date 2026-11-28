"""Independent alias placement for a reviewed replicated-definition group.

Saved native IDs, original geometry and PE bytes determine each projection.
Placement alone does not admit policy, omit definitions or verify package output.
"""
from verify_replicated_data import Budget, need, num, real_bytes
from verify_replicated_payload import PayloadReplay, Intervals
from verify_replicated_policy import check_stored_policy_receipt
from verify_replicated_records import text


class AliasPlacements:
    def __init__(self,data,policy,choices,payload=None,budget=None,aliases=4096):
        self.data,self.policy = data,policy
        self.budget = budget or Budget(visits=8000000,retained_bytes=128*1024*1024)
        need(self.budget.work_left<=8000000 and self.budget.bytes_left<=128*1024*1024,
             "lowered alias placement budgets")
        need(type(aliases) is int and 0<=aliases<=4096,"lowered alias placement limit")
        need(type(choices) in (list,tuple) and len(choices)<=aliases,"alias choice count")
        need(policy in ("single","per-unit"),"exact alias policy")
        self.choices=[]
        for choice in choices:
            self.budget.step()
            need(type(choice) in (list,tuple) and len(choice)==3,"alias/copy/linkage choice triple")
            for value in choice:
                text(value);self.budget.step(len(value));self.budget.retain(256+4*len(value.encode("utf-8")))
            self.choices.append(tuple(choice))
        self.budget.step(len(choices)*max(1,len(choices).bit_length()))
        self.choices.sort()
        self.placements=[]
        if policy=="per-unit":
            need(not self.choices,"per-unit policy retains native aliases without home placement")
            return
        need(len(self.choices)==len(data.aliases),"every overlapping alias needs explicit placement")
        self.copies={c["id"]:c for c in data.copies}
        self.aliases={s["id"]:(s,touched) for s,touched in data.aliases}
        self.budget.step(len(self.copies)+len(self.aliases))
        self.budget.retain(512*(len(self.copies)+len(self.aliases)))
        home=self.copies.get(data.group["home"])
        need(home is not None and home["size"] is not None and home["size"]>0,"confirmed home extent")
        self.payload=payload or PayloadReplay(data)
        symbolic=[]
        for field in data.fields:
            self.budget.step()
            if self.payload.fields[field["row"]["id"]]["symbolic"]:
                at=num(field["row"]["source"]);symbolic.append((at,at+4,field["row"]["id"]))
        self.symbolic=Intervals(symbolic,self.budget)
        seen,names=set(),{}
        for identity,copy_id,linkage in self.choices:
            self.budget.step()
            need(identity not in seen,"duplicate alias placement");seen.add(identity)
            need(identity in self.aliases,"exact alias is absent from original overlap")
            symbol,touched=self.aliases[identity]
            need(touched==[copy_id] and copy_id in self.copies,"alias copy is absent or physically ambiguous")
            copy=self.copies[copy_id]
            need(copy["size"] is not None and copy["size"]>0,"confirmed alias copy extent")
            need(symbol["kind"]=="data" and symbol["rva"] and symbol["size"] and num(symbol["size"])>0 and
                 symbol["contribution"]==copy["owner"]["id"] and not symbol.get("absolute_value"),
                 "alias requires established original data extent and exact owner")
            start,size=num(symbol["rva"]),num(symbol["size"])
            delta=start-copy["start"]
            need(0<=delta<=copy["size"] and size<=copy["size"]-delta and delta<=home["size"] and
                 size<=home["size"]-delta,"alias crosses copy or home extent")
            projected=home["start"]+delta
            need(0<=projected<=0xffffffff and size<=1<<32 and projected+size<=1<<32,"projected alias domain")
            need(not linkage.startswith("??_C@"),"pooled-string alias requires content proof")
            if linkage.startswith("__real@"):
                literal=real_bytes(linkage)
                need(literal is not None and len(literal)==size and home["owner"]["kind"]!="bss" and
                     copy["owner"]["kind"]!="bss","compiler value alias storage extent")
                for at in (start,projected):
                    self.budget.step(size)
                    position=self.payload.geometry.file_offset(at,size)
                    need(position is not None and data.image.data[position:position+size]==literal,
                         "compiler value alias disagrees with original bytes")
                    need(not any(self.symbolic.touching(at,at+size)),
                         "compiler value alias overlaps symbolic storage")
            if linkage==data.group["linkage"]:
                need(projected==home["start"] and size==home["size"],"group linkage requires complete home extent")
            elif linkage in names:
                previous=self.placements[names[linkage]]
                need(previous["home_start"]==projected and previous["size"]==size,
                     "coalesced alias name requires equal home offset and extent")
                here,there=copy_id==home["id"],previous["copy"]==home["id"]
                if here and not there or here==there and identity<previous["alias"]:
                    names[linkage]=len(self.placements)
            else:
                names[linkage]=len(self.placements)
            self.budget.retain(2048+4*sum(len(v.encode("utf-8")) for v in
                                        (identity,copy_id,linkage,symbol["name"],home["symbol"]["id"])))
            self.placements.append(dict(alias=identity,copy=copy_id,linkage=linkage,
                home_symbol=home["symbol"]["id"],original_name=symbol["name"],
                original_start=start,home_start=projected,size=size,binding=symbol["binding"],
                representative=identity))
        for row in self.placements:
            self.budget.step()
            row["representative"]=(home["symbol"]["id"] if row["linkage"]==data.group["linkage"]
                                   else self.placements[names[row["linkage"]]]["alias"])

    def facts(self):
        binding={"local":0,"external":1}
        return [[p["alias"],p["copy"],p["linkage"],p["home_symbol"],p["original_name"],p["original_start"],
                 p["home_start"],p["size"],binding[p["binding"]],p["representative"]] for p in self.placements]

    def summary(self):
        return dict(group=self.data.group_id,policy=self.policy,placements=self.placements,
                    alias_placement_checked=True,policy_checked=False,weak_contexts_checked=False,
                    native_schema_checked=False,package_output_checked=False)


def stored_alias_placements(lifecycle,**limits):
    check_stored_policy_receipt(lifecycle)
    records=lifecycle.records
    review=next(r for r in records.reviews.values() if r["group"]==lifecycle.data.group_id)
    choices=[(r["alias"],r["copy"],r["linkage"]) for r in records.aliases.values() if r["review"]==review["id"]]
    return AliasPlacements(lifecycle.data,review["policy"],choices,payload=lifecycle.payload,**limits)
