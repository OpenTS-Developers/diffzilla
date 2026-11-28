"""Independent conditional weak-data contexts for replicated definitions.

This preserves conditional resolver contracts. It neither resolves a linker nor
authorizes package output or claims complete runtime behavior.
"""
from verify_replicated_data import Budget, need, num, real_bytes
from verify_replicated_policy import PolicyDependencies, check_stored_policy_receipt
from verify_replicated_roles import RoleComparisons, stored_role_comparisons
from verify_replicated_aliases import stored_alias_placements
import verify_export as common
from verify_weak_externals import Contracts, compiler_contracts
from verify_fold_export import proof_digest
from fold_x86 import check_body

CONTEXT={"canonical":0,"member":1,"emission":2}
UNIT={"module":0,"unit":1}
KIND={"data":0,"function":1}
BINDING={"local":0,"external":1}


class WeakDataContexts:
    MAXIMUM=dict(contexts=65536,sources=4096,source_groups=64,source_dependencies=100000)

    def __init__(self,lifecycle,selection,aliases,roles=None,budget=None,**limits):
        self.life,self.data,self.model=lifecycle,lifecycle.data,lifecycle.model
        self.selection,self.aliases=selection,aliases
        need(selection.lifecycle is lifecycle and aliases.data is self.data and aliases.policy==selection.policy,
             "same captured weak/policy/alias inputs")
        self.roles=roles or RoleComparisons(selection)
        need(self.roles.selection is selection,"same selected role comparisons")
        self.budget=budget or Budget(visits=8000000,retained_bytes=128*1024*1024)
        need(self.budget.work_left<=8000000 and self.budget.bytes_left<=128*1024*1024,"lowered weak context budgets")
        need(set(limits)<=set(self.MAXIMUM),"closed weak context limits")
        self.limits={**self.MAXIMUM,**limits}
        need(all(type(v) is int and 0<=v<=self.MAXIMUM[k] for k,v in self.limits.items()),"lowered weak context limits")
        self.t=self.model.tables
        self.declarations,self.references,self.sources,self.contexts,self.intents=[],[],[],[],[]
        self.verified_sources={}
        if selection.policy!="single" or "weak-externals" not in self.model.manifest.get("required_features",{}):
            return
        try:
            image = self.data.image
            self.weak=(compiler_contracts(common,self.model.manifest,self.t,image)
                       if getattr(image,'post_link_verified',False) else Contracts(common,self.model.manifest,self.t))
        except AssertionError as error:
            raise ValueError(str(error)) from error
        self.budget.step(self.weak.visits);self.budget.retain(self.weak.charged)
        self.home=next(c for c in self.data.copies if c["id"]==self.data.group["home"])
        self.copy_symbols={}
        self.placed={p["alias"]:p for p in aliases.placements}
        self.original_aliases={s["id"]:(s,c) for s,c in self.data.aliases}
        for c in self.data.copies:
            self.budget.step();self.budget.retain(256)
            self.copy_symbols.setdefault(c["symbol"]["id"],[]).append(c)
        self.fields={f["row"]["id"]:f for f in self.data.fields}
        self.budget.step(len(self.data.fields));self.budget.retain(256*len(self.fields))
        self.role_routes={}
        role_facts={r["id"]:r for r in self.life.roles}
        for result in self.roles.results:
            self.budget.step()
            h,m=role_facts[result["home"]],role_facts[result["member"]]
            if m["original"]["entity_kind"]=="reference":
                continue
            def entity(fact):
                r=fact["original"]
                return (3,self.t["fold-emissions"][r["entity"]]["member"]) if r["entity_kind"]=="emission" else (0,r["entity"])
            key=entity(m)
            eligible=self.life.nodes[m["node"]]["candidate"] and result["complete"] and result["extent_confirmed"] and result["equal"]
            need(key not in self.role_routes or entity(self.role_routes[key][0])==entity(h),"unambiguous role route")
            self.role_routes[key]=(h,m,eligible);self.budget.retain(512)
        scopes={}
        for d in self.weak.declarations.values():
            self.budget.step()
            if d["fallback_kind"]!="symbol" or d["fallback_id"] not in self.placed and d["fallback_id"] not in self.copy_symbols:
                continue
            need(d["kind"]=="data","shared-data fallback retains its data kind")
            name=self.placed[d["fallback_id"]]["linkage"] if d["fallback_id"] in self.placed else self.data.group["linkage"]
            need(d["fallback_name"]==name,"weak fallback linkage remains unchanged by data placement")
            if d["fallback_id"] in self.copy_symbols:
                need(len(self.copy_symbols[d["fallback_id"]])==1,"unique native weak data copy")
            scopes.setdefault((d["unit_kind"],d["unit"]),[]).append(d)
            self.budget.retain(512)
        for scope,declarations in sorted(scopes.items(),key=lambda row:(UNIT[row[0][0]],row[0][1])):
            self.scope(scope,sorted(declarations,key=lambda d:d["id"]))

    def charge_text(self,*values):
        self.budget.step(sum(len(v) for v in values)+1)
        self.budget.retain(512+4*sum(len(v.encode("utf-8")) for v in values))

    def native_target(self,target,kind=None,addend=0):
        if kind==3:
            m=self.t["fold-members"][target];g=self.t["fold-groups"][m["group"]]
            return [3,target,"","","","",m["name"],num(g["start"]),False,addend,0,1,BINDING[m["binding"]]]
        if target.startswith("anchor:"):
            c=self.t["contribs"][target[7:]]
            return [1,target,"","","","","__diffzilla_anchor_"+target[7:],num(c["rva"]),False,addend,0,0,1]
        s=self.t["symbols"][target];fixed=bool(s.get("absolute_value"))
        return [2 if fixed else 0,target,"","","","",s["name"],
                num(s["absolute_value"] if fixed else s["rva"]),fixed,addend,0,KIND[s["kind"]],BINDING[s["binding"]]]

    def project(self,before,weak=False):
        self.budget.step()
        after=list(before);target=before[1]
        copy=None;alias=False
        if before[0]==0 and target in self.copy_symbols:
            values=self.copy_symbols[target]
            need(len(values)==1,"exact weak copy projection")
            copy=values[0]
        elif before[0]==0 and target in self.original_aliases:
            alias=True
            need(target in self.placed,"explicit alias placement for a weak context")
            placement=self.placed[target]
            copy=next(c for c in self.data.copies if c["id"]==placement["copy"])
        elif before[0]==1:
            candidates=[c for c in self.data.copies if target=="anchor:"+c["owner"]["id"]]
            self.budget.step(len(self.data.copies))
            need(not candidates,"owner anchor requires a separate scoped copy choice")
        if copy is not None:
            need(self.life.payload.payload_equivalent and self.life.payload.copies[copy["id"]]["valid"] and
                 self.life.payload.copies[self.home["id"]]["valid"],"equivalent original payloads for weak routing")
            delta=before[7]-copy["start"]
            name=self.data.group["linkage"]
            if name.startswith("__real@"):
                literal=real_bytes(name);original=real_bytes(self.home["symbol"]["name"])
                need(literal is not None and original==literal and len(literal)==self.home["size"],
                     "group compiler value domain")
            if alias and before[6].startswith("__real@"):
                value=real_bytes(before[6]);original=real_bytes(copy["symbol"]["name"])
                need(value is not None and original==value and num(self.t["symbols"][target]["size"])==len(value),
                     "alias compiler value domain")
            after=[4,self.data.group_id,self.data.group_id,self.home["id"],copy["id"],"",name,
                   self.home["start"],False,before[9]+delta,0,0,1]
            if weak and alias:
                need(0<=delta<copy["size"],"weak fallback is a confirmed interior alias definition")
                after[0]=5;after[1]=target;after[6]=before[6]
                after[7]=self.home["start"]+delta;after[9]=before[9];after[10]=delta
            need(-(1<<31)<=after[9]<(1<<31),"routed signed i386 addend")
        elif (before[0],target) in self.role_routes:
            h,m,eligible=self.role_routes[(before[0],target)]
            if eligible and before[9]==0:
                r=h["original"]
                kind=3 if r["entity_kind"]=="emission" else 0
                identity=self.t["fold-emissions"][r["entity"]]["member"] if kind==3 else r["entity"]
                after=self.native_target(identity,kind=kind)
                after[0]=6;after[2]=self.data.group_id;after[4]=r["copy"];after[5]=r["id"]
        self.charge_text(*(str(v) for v in after if type(v) is str))
        return after

    def source_proof(self,member):
        group=self.t["fold-groups"][member["group"]]
        need(member["declaration"]=="verified","source declaration requires verified review")
        if group["id"] in self.verified_sources:
            return group
        need(len(self.verified_sources)<self.limits["source_groups"],"weak source group limit")
        start,size=num(group["start"]),num(group["size"]);end=start+size
        body=self.t["symbols"][group["body"]];owner=self.t["contribs"][group["contribution"]]
        need(0<size<=65536 and num(body["rva"])==start and body["size"] and num(body["size"])==size and
             body["kind"]=="function" and owner["kind"]=="code" and num(owner["rva"])<=start and
             end<=num(owner["rva"])+num(owner["size"]),"established full copied-body geometry")
        self.budget.step(sum(len(v) for v in self.t.values()))
        # The legacy proof helper retains framed declarations and dependency
        # tuples. Charge its input records before calling it, including a
        # conservative UTF-8/framing allowance; repeated targets are extra.
        text_units=sum(sum(len(str(v)) for v in row.values()) for family in self.t.values() for row in family.values())
        self.budget.step(text_units)
        self.budget.retain(16*text_units+256*sum(len(v) for v in self.t.values()))
        self.budget.retain(4*size+16384)
        need(all(c==owner["id"] for c in self.life.owner_index.touching(num(owner["rva"]),num(owner["rva"])+num(owner["size"]))),
             "nonoverlapping copied-body allocation")
        for s in self.t["symbols"].values():
            if s["id"]==body["id"] or not s["rva"]:
                continue
            at=num(s["rva"])
            need(not(at<end and (at>=start or s["size"] and num(s["size"])>start-at)),
                 "no intersecting copied-source symbol")
        evidence=self.t["evidence"][group["evidence"]]
        need(evidence["kind"] in ("fold-extent","fold-correspondence") and evidence["detail"],"explicit source correspondence")
        for m in self.t["fold-members"].values():
            if m["group"]==group["id"] and m["declaration"]!="provisional":
                proof=self.t["evidence"][m["evidence"]]
                need(proof["kind"]=="fold-correspondence" and proof["detail"] and num(m["size"])==size and
                     m["name_evidence"]!="unknown","independent source member declaration")
        relevant=0;accepted=set()
        for r in self.t["relocs"].values():
            source=num(r["source"])
            # proof_digest excludes fixed coordinates from image-address joins.
            address=None
            if r["target"]:
                s=self.t["contribs"].get(r["target"][7:]) if r["target"].startswith("anchor:") else self.t["symbols"].get(r["target"])
                address=num(s["rva"]) if s is not None and s.get("rva") else None
            destination=address+num(r["addend"]) if address is not None else None
            if start<=source<end or address is not None and start<=address<end or destination is not None and start<=destination<end:
                relevant+=1
                if r["target"] and not r["target"].startswith("anchor:"):
                    target=self.t["symbols"][r["target"]]
                    units=sum(len(str(v)) for v in target.values())
                    if target["type"]:
                        units+=sum(len(str(v)) for v in self.t["types"][target["type"]].values())
                    self.budget.step(units);self.budget.retain(256+16*units)
            if source<end and start<source+4 and r["state"]!="rejected":
                need(r["state"]=="accepted" and start<=source and source+4<=end and r["contribution"]==owner["id"],
                     "accepted complete owned copied-source field")
                need(source not in accepted,"unambiguous copied-source fields");accepted.add(source)
                need(self.life.original(r)[0],"copied-source canonical field agrees with bytes")
        need(relevant<=self.limits["source_dependencies"],"weak source dependency limit")
        self.budget.retain(4096+1024*relevant);self.budget.step(relevant*max(1,relevant.bit_length())+size)
        need(group["verification_digest"]==proof_digest(common,self.model.manifest,self.t,group["id"]),
             "fresh independent copied-source dependency digest")
        check_body(self.life.image,start,size,list(self.t["relocs"].values()),
                   {num(s["rva"]) for s in self.t["symbols"].values() if s["kind"]=="function" and s["rva"]},
                   {s["id"] for s in self.t["symbols"].values() if s.get("absolute_value")})
        self.verified_sources[group["id"]]=True
        return group

    def scope(self,scope,declarations):
        kind,unit=scope;wanted={d["id"] for d in declarations}
        self.budget.step(len(self.weak.projections)*2+len(self.t["comparison-units"])+
                         len(self.t["fold-emissions"])*2+len(declarations))
        self.budget.retain(256*(len(self.weak.projections)+len(self.t["comparison-units"])+
                               len(self.t["fold-emissions"])+len(declarations)))
        relevant={p["reference"] for p in self.weak.projections.values() if p["declaration"] in wanted}
        self.budget.step(len(self.weak.projections))
        for ref in relevant:
            need(ref not in self.fields or not self.fields[ref]["sources"],
                 "conditional fields inside copied data require symbolic payload review")
        sources={("canonical","")}
        for p in self.weak.projections.values():
            if p["declaration"] in wanted:
                sources.add((p["context"],p["source"]))
        module=self.t["comparison-units"][unit]["module"] if kind=="unit" else unit
        units=[u for u in self.t["comparison-units"].values() if u["module"]==module]
        owns_layout=kind=="module" or len(units)<=1 or self.t["comparison-units"][unit]["object_path"]==self.model.modules[module]["object_path"]
        cuts={self.t["fold-members"][e["member"]]["group"] for e in self.t["fold-emissions"].values() if e["enabled"]=="true"}
        cuts=[self.t["fold-groups"][g] for g in cuts if self.t["contribs"][self.t["fold-groups"][g]["contribution"]]["module"]==module]
        projected={}
        for d in declarations:
            before=self.native_target(d["fallback_id"])
            after=self.project(before,weak=True)
            need(after[0] in (4,5) and after[6]==d["fallback_name"] and after[9]==0 and after[11:]==[0,1],
                 "exact redirected external data fallback")
            projected[d["id"]]=after
            self.declarations.append([self.data.group_id,d["id"],unit,UNIT[kind],d["module"],d["name"],0,
                d["fallback_id"],d["fallback_name"],d["fallback_rva"],0,d["search"],d["provenance"],
                *after[:5],after[6],after[7],after[8],after[9],after[10],after[11],after[12]])
            self.charge_text(d["id"],unit,d["name"],d["provenance"])
        retained={};captured=set()
        for context,source in sorted(sources,key=lambda s:(CONTEXT[s[0]],s[1])):
            need(len(self.sources)<self.limits["sources"],"weak source scope limit")
            group=None;emission=None
            if context!="canonical":
                need(kind=="unit","copied weak sources require explicit units")
                if context=="emission":
                    emission=self.t["fold-emissions"][source]
                    need(emission["unit"]==unit,"exact occurrence scope")
                    member=self.t["fold-members"][emission["member"]]
                else:
                    member=self.t["fold-members"][source]
                    need(any(e["unit"]==unit and e["member"]==source for e in self.t["fold-emissions"].values()),
                         "member occurrence in exact unit")
                group=self.source_proof(member)
            self.sources.append([self.data.group_id,unit,source,UNIT[kind],CONTEXT[context],
                                 num(group["size"]) if group else 0,group is not None])
            self.charge_text(unit,source)
            contexts=[]
            def pending(value):
                need(len(contexts)<self.limits["contexts"],"weak pending-context limit")
                self.budget.step();self.budget.retain(256)
                contexts.append(value)
            for identity in sorted(relevant):
                self.budget.step()
                r=self.t["relocs"][identity];at=num(r["source"])
                if group is not None:
                    if r["contribution"]!=group["contribution"] or not(at<num(group["start"])+num(group["size"]) and num(group["start"])<at+4):
                        continue
                else:
                    if self.t["contribs"][r["contribution"]]["module"]!=module or not owns_layout or any(
                            at<num(g["start"])+num(g["size"]) and num(g["start"])<at+4 for g in cuts):
                        continue
                pending((identity,context,source,emission))
                if context=="member":
                    for e in self.t["fold-emissions"].values():
                        self.budget.step()
                        if e["unit"]==unit and e["member"]==source:
                            pending((identity,"emission",e["id"],e))
            self.budget.step(len(contexts)*max(1,len(contexts).bit_length()))
            contexts.sort(key=lambda c:(c[0],CONTEXT[c[1]],c[2]))
            for identity,ctx,sid,e in contexts:
                result=self.effect(scope,identity,ctx,sid,e,projected)
                key=(identity,ctx,sid)
                if key in retained:
                    old=self.contexts[retained[key]]
                    need(old==result[0] and self.intents[retained[key]]==result[1],"consistent repeated context inheritance")
                    continue
                need(len(self.contexts)<self.limits["contexts"],"weak effective-context limit")
                retained[key]=len(self.contexts);self.contexts.append(result[0]);self.intents.append(result[1])
                self.budget.retain(8192)
                if result[2] in wanted:
                    self.references.append(result[3]);captured.add(result[4])
        for p in self.weak.projections.values():
            self.budget.step()
            if p["declaration"] in wanted:
                need(p["id"] in captured,"stored weak projection has supported original source backing")

    def effect(self,scope,identity,context,source,emission,projected):
        kind,unit=scope;r=self.t["relocs"][identity]
        candidates=[(context,source)]
        if emission is not None:
            candidates=[("emission",emission["id"]),("member",emission["member"])]
        decision=next((self.weak.scopes[(kind,unit,identity,c,s)] for c,s in candidates
                       if (kind,unit,identity,c,s) in self.weak.scopes),None)
        choice=None
        for c,s in candidates:
            choice=next((v for v in self.t["fold-choices"].values() if
                         (v["unit"],v["reference"],v["context"],v["source"])==(unit,identity,c,s)),None)
            if choice is not None:
                break
        self.budget.step((len(self.t["fold-choices"])+1)*len(candidates))
        weak=decision is not None and decision.get("expression")!="ordinary"
        d=self.weak.declarations[decision["declaration"]] if weak else None
        intended=self.data.target(r)
        need(r["state"]=="accepted" and intended is not None and self.life.original(r)[0],
             "consistent original scoped field backing and canonical intent")
        target=self.t["contribs"][r["target"][7:]] if r["target"].startswith("anchor:") else self.t["symbols"][r["target"]]
        fixed=bool(target.get("absolute_value"))
        anchor=num(target["absolute_value"] if fixed else target["rva"])
        intent=[0,r["target"],choice["id"] if choice else "","","","","","",anchor,fixed,
                intended[0],num(r["addend"]),0,0]
        if weak:
            need(not fixed and d["fallback_rva"]+decision["addend"]==intended[0],"preserved weak original destination")
            need(not choice or d["fallback_kind"]=="member" and d["fallback_id"]==choice["target_member"],
                 "weak fallback and logical choice agree")
            intent=[2,"weak:"+d["id"],choice["id"] if choice else "",decision["id"],d["id"],d["fallback_id"],
                    d["name"],d["fallback_name"],d["fallback_rva"],False,intended[0],decision["addend"],
                    0 if d["fallback_kind"]=="symbol" else 1,d["search"]]
            before=self.native_target(d["fallback_id"],kind=3 if d["fallback_kind"]=="member" else None,addend=decision["addend"])
            after=list(projected[d["id"]]) if d["id"] in projected else self.project(before,weak=True)
            after[9]=intent[11]
        elif choice:
            need(not fixed,"fixed target cannot acquire logical choice")
            member=self.t["fold-members"][choice["target_member"]];g=self.t["fold-groups"][member["group"]]
            intent=[1,member["id"],choice["id"],"","","",member["name"],"",num(g["start"]),False,
                    intended[0],intended[0]-num(g["start"]),0,0]
            before=self.native_target(member["id"],kind=3,addend=intent[11]);after=self.project(before)
        else:
            before=self.native_target(r["target"],addend=num(r["addend"]));after=self.project(before)
        active=emission is None or emission["enabled"]=="true";future=context=="member"
        ordinary=decision["id"] if decision is not None and not weak else ""
        chosen_context=CONTEXT[decision["context"]] if decision is not None else 0
        chosen_source=decision["source"] if decision is not None else ""
        row=[unit,source,UNIT[kind],CONTEXT[context],identity,decision["id"] if weak else "",
             d["id"] if weak else "",ordinary,decision["addend"] if weak else 0,d["search"] if weak else 0,
             chosen_context,chosen_source,active,future,*after]
        original=[r["contribution"],num(r["source"]),0 if r["kind"]=="dir32" else 1,r["target"],num(r["addend"]),0,r["provenance"]]
        facts=[intent,list(intent),"","",*original]
        reference=[self.data.group_id,identity,d["id"] if weak else "",decision["id"] if weak else "",UNIT[kind],unit,
                   num(r["source"]),intent[10],num(r["addend"]),intent[11],CONTEXT[context],source,active,future]
        self.charge_text(unit,source,identity,*(v for v in intent if type(v) is str))
        return row,facts,d["id"] if weak else "",reference,decision["id"] if weak else ""

    def facts(self):
        return {"declarations":self.declarations,"references":self.references,"sources":self.sources,
                "contexts":self.contexts,"context-intents":self.intents}

    def summary(self):
        return dict(group=self.data.group_id,**self.facts(),weak_contexts_checked=True,
                    policy_checked=False,native_schema_checked=False,package_output_checked=False,
                    runtime_complete=False,routing_receipt_checked=False)


def stored_weak_contexts(lifecycle,**limits):
    check_stored_policy_receipt(lifecycle)
    roles=stored_role_comparisons(lifecycle)
    aliases=stored_alias_placements(lifecycle)
    return WeakDataContexts(lifecycle,roles.selection,aliases,roles=roles,**limits)
