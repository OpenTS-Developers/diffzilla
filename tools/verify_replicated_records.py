"""Independent replica declaration graph, provenance and exact role geometry.

This is a structural prerequisite for lifecycle replay. It does not prove code,
lifecycle closure, reviewed policy freshness or emitted-object correctness.
"""
import re
from verify_replicated_data import Budget, need, num, object_record

PREFIXES = ("replicated-definition-v", "replicated-copy-v", "replicated-role-v",
            "replicated-policy-review-v", "replicated-policy-pair-v", "replicated-policy-alias-v")
FUNCTION = {"initializer", "initializer-helper", "destructor", "destructor-helper"}
ROOTS = {"initializer", "destructor"}
INITIALIZATION = {"initializer", "initializer-helper", "initializer-storage", "initializer-slot"}
ROLES = FUNCTION | {"initializer-storage", "destructor-storage", "initializer-slot"}
FEATURES = {"replicated-definitions": {1}, "weak-externals": {1}, "post-link-patches": {1},
            "absolute-references": {1}, "grouped-section-names": {1}, "generated-symbol-roles": {1}, "library-modules": {1}, "toolchain": {1, 2}, "ordinary-data-view": {1},
            "function-owned-switch-storage": {2}, "function-owned-comparison-storage": {1}, "comparison-storage-calls": {1},
            "reference-source-classification": {1}}


def text(value, empty=False):
    need(type(value) is str and (empty or bool(value)) and len(value.encode("utf-8")) <= 4096 and
         not any(ord(c)<32 or ord(c)==127 for c in value), "bounded control-free replica text")
    return value


def unsigned(value, maximum=(1<<64)-1):
    result = num(value)
    need(0 <= result <= maximum, "unsigned native coordinate/count")
    return result


def optional_number(value, maximum=(1<<64)-1):
    return None if value is None or value == "" else unsigned(value, maximum)


def marker(value, empty=False):
    need(type(value) is str and (empty and value == "" or re.fullmatch("[0-9a-f]{64}",value)),
         "native SHA-256 syntax")
    return value


class ReplicaRecords:
    def __init__(self, model, budget=None):
        self.model, self.tables = model, model.tables
        self.budget = budget or Budget(visits=4000000,retained_bytes=128*1024*1024)
        self.groups, self.copies, self.roles = {}, {}, {}
        self.reviews, self.pairs, self.aliases = {}, {}, {}
        self.identities_and_provenance()
        features = model.manifest.get("required_features",{})
        need(type(features) is dict and all(k in FEATURES and type(v) is int and v in FEATURES[k]
                                           for k,v in features.items()), "closed native required features")
        need(not features or model.manifest["schema_version"] == 3, "required features need schema3")
        self.version = features.get("replicated-definitions",0)
        self.explicit_modules = {u["module"] for u in self.tables["comparison-units"].values()}
        for row in self.tables["evidence"].values():
            self.budget.step()
            if not row["kind"].startswith(PREFIXES):
                continue
            need(self.version and model.manifest["schema_version"] == 3,"replica records require exact feature/schema")
            need(row["entity"] and row["source"] and row["record"],"replica entity/provenance columns")
            self.budget.retain(2048+sum(len(v.encode("utf-8")) for v in row.values())*2)
            kind, identity = row["kind"], row["id"]
            provenance = row["source"]+":"+row["record"]
            if kind == "replicated-definition-v1":
                need(len(self.groups)<4096,"group count bound")
                d = self.record(row,("linkage","home","policy","verification_digest"),empty={"verification_digest"})
                need(d["policy"] in ("single","per-unit"),"replica policy")
                marker(d["verification_digest"],True)
                self.groups[identity] = dict(d,id=identity,home_symbol=row["entity"],provenance=provenance)
            elif kind == "replicated-copy-v1":
                need(len(self.copies)<65536,"copy count bound")
                d = self.record(row,("group","unit_kind","unit"))
                self.copies[identity] = dict(d,id=identity,symbol=row["entity"],provenance=provenance)
            elif kind == "replicated-role-v1":
                need(len(self.roles)<65536,"role count bound")
                d = self.record(row,("copy","role","entity_kind","unit_kind","unit","parent"),empty={"parent"})
                need(d["role"] in ROLES and d["entity_kind"] in ("symbol","emission","reference"),"role/entity kind")
                need((d["role"]=="initializer-slot") == (d["entity_kind"]=="reference"),"slot reference entity")
                need(d["role"] in FUNCTION or d["entity_kind"]=="symbol" or d["role"]=="initializer-slot",
                     "related storage requires a data symbol")
                need((d["role"] in ROOTS) == (d["parent"]==""),"root/helper parent form")
                self.roles[identity] = dict(d,id=identity,entity=row["entity"],provenance=provenance)
            elif kind == "replicated-policy-review-v1":
                need(len(self.reviews)<4096,"saved policy feature/count")
                fields=("home","policy","linkage","image_sha256","data_digest","lifecycle_digest","comparison_digest",
                        "address_identity","initialization","destruction","runtime_scope","nonhome_initializers",
                        "nonhome_destructors","nonhome_slots","suppress_all_initializers")
                booleans={"address_identity","initialization","destruction","runtime_scope","suppress_all_initializers"}
                counts={"nonhome_initializers","nonhome_destructors","nonhome_slots"}
                d = object_record(row,("version",)+fields,{**dict.fromkeys(booleans,bool),**dict.fromkeys(counts,int)})
                for k,v in d.items():
                    if type(v) is str:text(v)
                need(d["policy"] in ("single","per-unit"),"saved policy kind")
                for key in counts:need(0<=d[key]<=65536,"saved consequence count")
                for key in ("image_sha256","data_digest","lifecycle_digest","comparison_digest"):marker(d[key])
                self.reviews[identity] = dict(d,id=identity,group=row["entity"],provenance=provenance)
            elif kind == "replicated-policy-pair-v1":
                need(len(self.pairs)<65536,"saved pair feature/count")
                d = self.record(row,("home","member","copy"))
                need(d["home"]!=d["member"],"self role correspondence")
                self.pairs[identity] = dict(d,id=identity,review=row["entity"],provenance=provenance)
            elif kind == "replicated-policy-alias-v1":
                need(len(self.aliases)<65536,"saved alias feature/count")
                d = self.record(row,("alias","copy","linkage"))
                self.aliases[identity] = dict(d,id=identity,review=row["entity"],provenance=provenance)
            else:
                need(False,"unknown reserved replica record version")
        self.native_relations()
        self.resolve()


    def native_relations(self):
        """Base identity relations needed to interpret replica declarations.

        This does not replace typed-storage grammars, byte proofs or policy
        freshness checks; the full-native-schema indicator remains false.
        """
        t=self.tables
        absolute=self.model.manifest.get("required_features",{}).get("absolute-references")==1
        for owner in t["contribs"].values():
            self.budget.step()
            self.get("modules",owner["module"]);self.get("sections",owner["section"])
            need(unsigned(owner["rva"],0xffffffff)+unsigned(owner["size"],0xffffffff)<=1<<32,"owner coordinate domain")
        for symbol in t["symbols"].values():
            self.budget.step()
            need(symbol["name"],"native symbol linkage")
            if symbol["contribution"]:self.get("contribs",symbol["contribution"])
            if symbol["type"]:self.get("types",symbol["type"])
            if symbol.get("absolute_value"):
                need(absolute and not symbol["rva"] and not symbol["contribution"] and not symbol["size"] and
                     symbol["binding"]=="external" and symbol["kind"]=="data","native absolute symbol form")
        for ref in t["relocs"].values():
            self.budget.step()
            if ref["contribution"]:self.get("contribs",ref["contribution"])
            target=None
            if ref["target"]:
                family,identity=("contribs",ref["target"][7:]) if ref["target"].startswith("anchor:") else ("symbols",ref["target"])
                if identity in self.tables[family]:target=self.get(family,identity)
            need(ref["state"]!="accepted" or ref["contribution"],"relocation owner")
            if ref.get("observed_absolute_value"):
                need(absolute and not ref["observed_target"] and ref["kind"]=="dir32" and
                     not ref["target"].startswith("anchor:"),"absolute observation domain")
            if target is not None and not ref["target"].startswith("anchor:"):
                if target.get("absolute_value"):
                    value=unsigned(target["absolute_value"],0xffffffff)+num(ref["addend"])
                    need(ref["kind"]=="dir32" and not ref["observed_target"] and 0<=value<=0xffffffff,
                         "absolute canonical expression")
                else:
                    need(not ref.get("observed_absolute_value"),"image target cannot have fixed observation")
        for unit in t["comparison-units"].values():
            self.budget.step();self.get("modules",unit["module"])
        fold_families=("fold-groups","fold-members","comparison-units","fold-emissions","fold-choices")
        need(self.model.manifest["schema_version"]>=2 or not any(t[f] for f in fold_families),"fold schema version")
        def proof(identity,required):
            need((not required or identity) and (not identity or identity in t["evidence"]),"fold correspondence evidence")
        bodies,spans=set(),[]
        for group in t["fold-groups"].values():
            self.budget.step()
            body=self.get("symbols",group["body"]);owner=self.get("contribs",group["contribution"])
            start,size=unsigned(group["start"],0xffffffff),unsigned(group["size"])
            need(body["rva"] and body["kind"]=="function" and body["contribution"]==owner["id"] and
                 unsigned(body["rva"],0xffffffff)==start and owner["kind"]=="code","fold physical body identity")
            need(body["id"] not in bodies,"one fold group per physical body");bodies.add(body["id"])
            need(unsigned(owner["rva"])<=start and start+size<=unsigned(owner["rva"])+unsigned(owner["size"]),
                 "fold span inside physical allocation")
            marker(group["verification_digest"],True);proof(group["evidence"],True)
            if size:spans.append((start,start+size))
        self.budget.step(len(spans)*max(1,len(spans).bit_length()))
        spans.sort()
        need(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"nonoverlapping fold groups")
        declarations=set()
        for member in t["fold-members"].values():
            self.budget.step();self.get("fold-groups",member["group"])
            need(member["name"] and member["declaration_key"],"fold declaration key/linkage")
            need(bool(member["scope"])==(member["binding"]=="local"),"local TU/external declaration scope")
            key=(member["scope"],member["declaration_key"])
            need(key not in declarations,"unique logical declaration");declarations.add(key)
            proof(member["evidence"],member["declaration"]!="provisional")
        occurrences,names=set(),set()
        for emission in t["fold-emissions"].values():
            self.budget.step()
            member=self.get("fold-members",emission["member"]);unit=self.get("comparison-units",emission["unit"])
            key=(emission["unit"],emission["member"])
            need(key not in occurrences,"one member occurrence per unit");occurrences.add(key)
            need(not emission["source_view"] or emission["source_view"]==unit["source_view"],"emission source view")
            need(member["binding"]!="local" or member["scope"]==unit["translation_unit"],"member TU occurrence")
            if emission["enabled"]=="true":
                key=(emission["unit"],member["name"])
                need(key not in names,"unambiguous enabled unit linkage");names.add(key)
        scopes=set()
        for choice in t["fold-choices"].values():
            self.budget.step()
            ref=self.get("relocs",choice["reference"]);self.get("comparison-units",choice["unit"])
            member=self.get("fold-members",choice["target_member"]);group=self.get("fold-groups",member["group"])
            target=self.get("contribs",ref["target"][7:]) if ref["target"].startswith("anchor:") else self.get("symbols",ref["target"])
            need(target["rva"],"fold choice original image anchor")
            anchor=unsigned(target["rva"],0xffffffff);destination=anchor+num(ref["addend"])
            start,size=unsigned(group["start"]),unsigned(group["size"])
            need(start<=anchor<start+size or start<=destination<start+size,"logical target describes original anchor/destination")
            need(ref["state"]=="accepted","logical choice needs accepted canonical decision")
            if choice["context"]=="canonical":
                need(not choice["source"],"canonical fold source context")
            else:
                if choice["context"]=="member":
                    source=self.get("fold-members",choice["source"])
                else:
                    emission=self.get("fold-emissions",choice["source"])
                    need(emission["unit"]==choice["unit"],"source emission unit")
                    source=self.get("fold-members",emission["member"])
                source_group=self.get("fold-groups",source["group"])
                at,length=unsigned(source_group["start"]),unsigned(source_group["size"])
                need(at<=unsigned(ref["source"]) and unsigned(ref["source"])+4<=at+length,"fold source field containment")
            key=tuple(choice[k] for k in ("reference","unit","context","source"))
            need(key not in scopes,"unique fold decision scope");scopes.add(key)
            proof(choice["evidence"],True)

    def record(self,row,keys,empty=frozenset()):
        result = object_record(row,("version",)+tuple(keys))
        for key in keys:text(result[key],key in empty)
        return result

    def get(self,family,identity):
        self.budget.step()
        need(identity in self.tables[family],"missing exact native "+family+" dependency")
        return self.tables[family][identity]

    def provenance(self,source,record):
        self.budget.step()
        need(source in self.tables["sources"],"missing native provenance source")
        need(1<=unsigned(record)<=unsigned(self.tables["sources"][source]["records"]),"native source record bounds")

    def identities_and_provenance(self):
        # Gather every native identity before checking evidence forward references.
        ids = set()
        def add(identity):
            self.budget.step();self.budget.retain(256)
            need(type(identity) is str and identity and not identity.startswith("anchor:") and
                 not any(c in identity for c in "\r\n\0"),"valid/reserved stable ID")
            need(identity not in ids,"globally unique native stable ID")
            ids.add(identity)
        add(self.model.manifest["id"]);add(self.model.manifest["image"]["id"])
        for family,rows in self.tables.items():
            for identity in rows:add(identity)
        self.ids = ids
        for row in self.tables["sources"].values():
            self.budget.step()
            marker(row["sha256"]);unsigned(row["records"])
        for family in ("evidence","aliases","ranges"):
            for row in self.tables[family].values():
                self.budget.step()
                self.provenance(row["source"],row["record"])
                if family=="evidence":
                    need(not row["entity"] or row["entity"] in ids,"native evidence entity")
                elif family=="aliases":
                    need(not row["symbol"] or row["symbol"] in self.tables["symbols"],"native observed alias symbol")
                else:
                    self.get("modules",row["module"])
                    if row["section"]:self.get("sections",row["section"])
        for rows in self.tables.values():
            for row in rows.values():
                self.budget.step()
                value=row.get("provenance","")
                if not value:continue
                source,separator,record=value.rpartition(":")
                need(separator and re.fullmatch("[0-9]+",record),"native provenance spelling")
                self.provenance(source,record)
        for row in self.model.diagnostics:
            self.budget.step()
            need(row["severity"] in ("warning","error"),"diagnostic severity")
            need(not row["entity"] or row["entity"] in ids,"diagnostic entity")
            need(not row["module"] or row["module"] in self.tables["modules"],"diagnostic module")

    def module(self,kind,identity):
        need(kind in ("module","unit"),"replica unit kind")
        if kind=="unit":
            unit=self.get("comparison-units",identity)
            return self.get("modules",unit["module"])["id"]
        need(identity not in self.explicit_modules,"module has explicit comparison units")
        return self.get("modules",identity)["id"]

    def geometry(self,symbol,function):
        self.budget.step()
        need(symbol["rva"] and not symbol.get("absolute_value") and symbol["contribution"],
             "stored original definition coordinates")
        need(symbol["kind"]==("function" if function else "data"),"replica symbol kind")
        owner=self.get("contribs",symbol["contribution"])
        start=unsigned(symbol["rva"],0xffffffff)
        lower,size=unsigned(owner["rva"],0xffffffff),unsigned(owner["size"],0xffffffff)
        extent=optional_number(symbol["size"])
        need(size>0 and lower+size<=1<<32 and lower<=start<lower+size and
             (extent is None or 0<extent<=lower+size-start),"replica definition owner/extent")
        need(not function or owner["kind"]=="code","function role code allocation")
        return owner,start,extent

    def resolve(self):
        counts,scopes,claimed={},set(),{}
        for row in self.copies.values():
            self.budget.step()
            need(row["group"] in self.groups,"copy group")
            symbol=self.get("symbols",row["symbol"])
            owner,start,size=self.geometry(symbol,False)
            module=self.module(row["unit_kind"],row["unit"])
            need(owner["module"]==module,"copy module ownership")
            key=(row["group"],row["unit_kind"],row["unit"])
            need(key not in scopes,"one replica copy per exact group/unit");scopes.add(key)
            # A symbol is a copy in one group only (Model D, D7(e)).
            need(claimed.setdefault(row["symbol"],row["group"])==row["group"],"a copy already in another group")
            counts[row["group"]]=counts.get(row["group"],0)+1
            row.update(module=module,owner=owner["id"],name=symbol["name"],rva=start,size=size,
                       storage=owner["kind"],binding=symbol["binding"])
        for row in self.groups.values():
            self.budget.step()
            need(row["home"] in self.copies,"exact home copy")
            home=self.copies[row["home"]]
            need(home["group"]==row["id"] and home["symbol"]==row["home_symbol"] and counts[row["id"]]>=2,
                 "home/group/entity agreement and at least two unit copies")
        associations=set()
        for row in self.roles.values():
            self.budget.step()
            need(row["copy"] in self.copies,"role copy")
            module=self.module(row["unit_kind"],row["unit"])
            key=tuple(row[k] for k in ("copy","role","entity_kind","entity","unit_kind","unit","parent"))
            need(key not in associations,"duplicate role association");associations.add(key)
            row.update(module=module,enabled=True)
            if row["entity_kind"]=="symbol":
                symbol=self.get("symbols",row["entity"])
                owner,start,size=self.geometry(symbol,row["role"] in FUNCTION)
                need(owner["module"]==module,"role definition module ownership")
                row.update(owner=owner["id"],name=symbol["name"],rva=start,size=size)
            elif row["entity_kind"]=="emission":
                emission=self.get("fold-emissions",row["entity"])
                need(row["unit_kind"]=="unit" and emission["unit"]==row["unit"],"exact role emission scope")
                member=self.get("fold-members",emission["member"])
                group=self.get("fold-groups",member["group"])
                owner=self.get("contribs",group["contribution"])
                start,size=unsigned(group["start"],0xffffffff),unsigned(group["size"])
                lower,length=unsigned(owner["rva"],0xffffffff),unsigned(owner["size"],0xffffffff)
                need(length>0 and lower+length<=1<<32 and size>0 and start+size<=1<<32 and
                     owner["kind"]=="code" and unsigned(member["size"])==size and
                     lower<=start and start+size<=lower+length,"role emission function geometry")
                need(emission["enabled"] in ("true","false"),"emission enabled boolean")
                row.update(owner=owner["id"],name=member["name"],rva=start,size=size,enabled=emission["enabled"]=="true")
            else:
                ref=self.get("relocs",row["entity"])
                owner=self.get("contribs",ref["contribution"])
                lower,length=unsigned(owner["rva"],0xffffffff),unsigned(owner["size"],0xffffffff)
                start=unsigned(ref["source"],0xffffffff)
                need(length>0 and lower+length<=1<<32 and ref["state"]=="accepted" and ref["kind"]=="dir32" and
                     not ref.get("observed_absolute_value") and owner["module"]==module and owner["kind"]!="bss" and
                     lower<=start and start+4<=lower+length,"initializer slot state/owner/geometry")
                row.update(owner=owner["id"],name=ref["id"],rva=start,size=4)
        for row in self.roles.values():
            self.budget.step()
            if not row["parent"]:continue
            need(row["parent"] in self.roles,"exact parent role")
            parent=self.roles[row["parent"]]
            need(parent["copy"]==row["copy"] and parent["role"] in FUNCTION and
                 (parent["role"] in INITIALIZATION)==(row["role"] in INITIALIZATION),"same-copy lifecycle parent")
            need(row["role"]!="initializer-slot" or parent["role"]=="initializer","slot initializer root")
        colors={}
        for row in self.roles.values():
            trail=[];identity=row["id"]
            while identity and not colors.get(identity,0):
                self.budget.step();self.budget.retain(128)
                colors[identity]=1;trail.append(identity)
                identity=self.roles[identity]["parent"]
            need(not identity or colors[identity]!=1,"acyclic lifecycle parent chains")
            for identity in trail:colors[identity]=2
        for row in self.roles.values():
            self.budget.step()
            if row["role"]!="initializer-slot":continue
            ref=self.get("relocs",row["entity"])
            target=ref["target"]
            if target.startswith("anchor:"):
                native=self.get("contribs",target[7:])
            else:
                native=self.get("symbols",target)
                need(not native.get("absolute_value"),"initializer slot image domain")
            need(native["rva"],"initializer slot original target")
            destination=unsigned(native["rva"],0xffffffff)+num(ref["addend"])
            feature=self.model.manifest.get("required_features",{}).get("post-link-patches")
            pending=self.model.manifest["schema_version"]==3 and type(feature) is int and feature==1
            need(0<=destination<=0xffffffff and destination==self.roles[row["parent"]]["rva"] and
                 (pending or not ref["observed_target"] or unsigned(ref["observed_target"],0xffffffff)==destination),
                 "initializer slot/declared parent destination")
        reviewed=set()
        for row in self.reviews.values():
            self.budget.step()
            need(row["group"] in self.groups and row["group"] not in reviewed,"one policy review per exact group")
            reviewed.add(row["group"])
        members,homes=set(),set()
        for row in self.pairs.values():
            self.budget.step()
            need(row["review"] in self.reviews,"pair review")
            member=(row["review"],row["member"]);home=(row["review"],row["copy"],row["home"])
            need(member not in members and home not in homes,"unique saved correspondences")
            members.add(member);homes.add(home)
        placed=set()
        for row in self.aliases.values():
            self.budget.step()
            key=(row["review"],row["alias"])
            need(row["review"] in self.reviews and key not in placed,"unique saved alias placement/review")
            placed.add(key)
        # Historical correspondence/alias endpoint IDs remain exact but may be
        # stale. Fresh policy proof must resolve them; reload never name-falls-back.

    def summary(self):
        return dict(groups=list(self.groups.values()),copies=list(self.copies.values()),roles=list(self.roles.values()),
                    reviews=list(self.reviews.values()),pairs=list(self.pairs.values()),aliases=list(self.aliases.values()),
                    replica_records_checked=True,native_schema_checked=False,lifecycle_checked=False,policy_checked=False)
