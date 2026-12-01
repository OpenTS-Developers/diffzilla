"""Independent policy dependency receipts for replicated definitions.

This reconstructs explicit correspondences, declared consequences and the choice
source hash. It does not compare role code, authorize adoption or verify output.
"""
import hashlib
import json

from verify_replicated_data import Budget, frame, need, real_bytes
from verify_replicated_lifecycle import check_stored_lifecycle


class PolicyDependencies:
    MAXIMUM = dict(pairs=256, aliases=4096)

    def __init__(self, lifecycle, policy, role_pairs, budget=None, **limits):
        self.lifecycle, self.data = lifecycle, lifecycle.data
        self.records = lifecycle.records
        self.budget = budget or Budget(visits=8000000, retained_bytes=128*1024*1024)
        need(self.budget.work_left<=8000000 and self.budget.bytes_left<=128*1024*1024,
             "lowered policy budgets")
        need(set(limits)<=set(self.MAXIMUM), "closed policy dependency limits")
        self.limits = {**self.MAXIMUM, **limits}
        need(all(type(v) is int and 0<=v<=self.MAXIMUM[k] for k,v in self.limits.items()),
             "lowered policy dependency limits")
        need(policy in ("single","per-unit"), "exact requested policy")
        need(type(role_pairs) in (list,tuple) and len(role_pairs)<=self.limits["pairs"], "policy pair bound")
        self.policy, self.pairs = policy, []
        self.roles = {r["id"]:r["original"] for r in lifecycle.roles}
        self.budget.retain(256*len(self.roles))
        self.budget.step(len(self.roles))
        self.home = self.data.group["home"]
        self.identities, self.counterparts = {}, {}
        symbols = self.data.model.tables["symbols"]
        home = symbols[self.records.groups[self.data.group_id]["home_symbol"]]
        for copy in self.data.copies:
            self.budget.step()
            self.literal_domain(home["name"], copy["symbol"]["name"])
            self.identity(copy["symbol"]["id"], home["id"])
        homes = set()
        for pair in role_pairs:
            self.budget.step()
            need(type(pair) in (list,tuple) and len(pair)==2 and all(type(v) is str for v in pair),
                 "exact home/member role pair")
            h,m = pair
            need(h in self.roles and m in self.roles, "role ID is not in this group")
            left,right = self.roles[h],self.roles[m]
            need(left["copy"]==self.home and right["copy"]!=self.home,
                 "pair requires a home role and nonhome role")
            need(left["role"]==right["role"] and left["entity_kind"]==right["entity_kind"],
                 "role kinds or entity domains differ")
            need(m not in self.counterparts and (right["copy"],h) not in homes,
                 "duplicate member or home-in-copy correspondence")
            self.counterparts[m] = h
            homes.add((right["copy"],h))
            self.budget.retain(512+4*sum(len(v.encode("utf-8")) for v in pair))
            self.pairs.append((h,m))
            if left["entity_kind"]=="symbol":
                self.literal_domain(symbols[left["entity"]]["name"],symbols[right["entity"]]["name"])
                self.identity(left["entity"],left["entity"])
                self.identity(right["entity"],left["entity"])
        for h,m in self.pairs:
            self.budget.step()
            left,right = self.roles[h],self.roles[m]
            need(bool(left["parent"])==bool(right["parent"]), "paired parent topology differs")
            if left["parent"]:
                need(self.counterparts.get(right["parent"])==left["parent"],
                     "parent correspondence is missing or differs")
        self.unpaired = []
        self.counts = dict(nonhome_initializers=0,nonhome_destructors=0,nonhome_slots=0)
        names = {"initializer":"nonhome_initializers", "destructor":"nonhome_destructors",
                 "initializer-slot":"nonhome_slots"}
        for identity,role in self.roles.items():
            self.budget.step()
            if role["copy"]==self.home:
                continue
            if identity not in self.counterparts:
                self.budget.retain(128+4*len(identity.encode("utf-8")))
                self.unpaired.append(identity)
            if policy=="single" and role["enabled"] and role["role"] in names:
                self.counts[names[role["role"]]] += 1
        self.suppresses_all = policy=="single" and bool(self.counts["nonhome_initializers"]) and not lifecycle.home_init
        # Generation 1 chains the first formula of the data and lifecycle digests, generation 2 the second.
        def digest(header,data,life):
            facts = []
            def fact(*cells):
                self.budget.step(len(cells))
                value = b"".join(frame(c) for c in cells)
                self.budget.retain(256+4*len(value));facts.append(value)
            fact(header,data,life,self.data.model.manifest.get("toolchain",{}).get("compiler",""),policy)
            for h,m in self.pairs:
                fact("pair",h,m)
            self.budget.step(len(facts)*max(1,len(facts).bit_length()))
            return hashlib.sha256(b"".join(frame(f) for f in sorted(facts))).hexdigest()
        self.digest_v1 = digest("replicated-policy-comparison-v1",self.data.digest_v1,lifecycle.digest_v1)
        self.digest = digest("replicated-policy-comparison-v2",self.data.digest,lifecycle.digest)

    def identity(self, identity, canonical):
        self.budget.step();self.budget.retain(256)
        need(identity not in self.identities or self.identities[identity]==canonical,
             "contradictory physical role correspondences")
        self.identities[identity] = canonical

    def literal_domain(self, left, right):
        self.budget.step(len(left)+len(right))
        a,b = left.startswith("__real@"),right.startswith("__real@")
        need(not a and not b or a and b and real_bytes(left) is not None and real_bytes(left)==real_bytes(right),
             "value-named correspondence requires the same recognized value")

    def summary(self):
        return dict(group=self.data.group_id,policy=self.policy,digest=self.digest,
                    pairs=[list(p) for p in self.pairs],unpaired=list(self.unpaired),
                    paired=not self.unpaired,identity=self.policy=="single",
                    all_initializers=self.suppresses_all,**self.counts,
                    policy_dependencies_checked=True,role_comparisons_checked=False,
                    policy_checked=False,native_schema_checked=False,package_output_checked=False)


def check_stored_policy_receipt(lifecycle, budget=None, **limits):
    """Check saved dependencies/consequences/provenance, not code equivalence."""
    detail = check_stored_lifecycle(lifecycle)
    data,records = lifecycle.data,lifecycle.records
    reviews = [r for r in records.reviews.values() if r["group"]==data.group_id]
    need(len(reviews)==1,"one exact saved policy review")
    review = reviews[0]
    pairs = [p for p in records.pairs.values() if p["review"]==review["id"]]
    selection = PolicyDependencies(lifecycle,detail["policy"],[(p["home"],p["member"]) for p in pairs],budget,**limits)
    expected = selection.digest if data.stored_generation==2 else selection.digest_v1
    need(expected==detail["comparison_digest"],"stale stored policy comparison dependencies")
    for key,value in selection.counts.items():
        need(detail[key]==value,"stale declared policy consequence: "+key)
    need(detail["suppress_all_initializers"]==selection.suppresses_all,
         "stale declared initializer suppression")
    evidence = data.model.tables["evidence"]
    original = evidence[review["id"]]
    source_id = original["source"]
    need(original["record"]=="1","review must use source record one")
    choices = []
    for pair in pairs:
        selection.budget.step()
        need(pair["copy"]==selection.roles[pair["member"]]["copy"],"saved pair copy disagrees")
        row = evidence[pair["id"]]
        need(row["source"]==source_id and row["record"]=="1","pair choice source disagrees")
        choices.append([pair["home"],pair["member"],pair["copy"]])
    selection.budget.step(len(records.pairs)+len(records.aliases))
    aliases = [a for a in records.aliases.values() if a["review"]==review["id"]]
    need(len(aliases)<=selection.limits["aliases"],"policy alias receipt bound")
    alias_choices = []
    for alias in aliases:
        selection.budget.step()
        row = evidence[alias["id"]]
        need(row["source"]==source_id and row["record"]=="1","alias choice source disagrees")
        # A receipt retains exact alias IDs. Placement proof remains separate.
        need(alias["alias"] in data.model.tables["symbols"] and alias["copy"] in records.copies and
             records.copies[alias["copy"]]["group"]==data.group_id,"stale alias choice identity")
        alias_choices.append([alias["alias"],alias["copy"],alias["linkage"]])
        selection.budget.retain(512+4*sum(len(v.encode("utf-8")) for v in alias_choices[-1]))
    selection.budget.step(len(choices)*max(1,len(choices).bit_length())+
                          len(alias_choices)*max(1,len(alias_choices).bit_length()))
    choice = dict(detail,group=data.group_id,pairs=sorted(choices))
    if alias_choices:
        choice["aliases"] = sorted(alias_choices)
    serialized = json.dumps(choice,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")
    selection.budget.retain(4*len(serialized))
    source = data.model.tables["sources"].get(source_id)
    need(source is not None and source["records"]=="1" and
         source["sha256"]==hashlib.sha256(serialized).hexdigest(),"stale policy choice source hash")
    report = selection.summary()
    report.update(policy_receipt_checked=True,review=review["id"],source=source_id,
                  choice_sha256=source["sha256"],alias_receipts=len(aliases),alias_placement_checked=False,
                  acknowledgements={k:detail[k] for k in
                                    ("address_identity","initialization","destruction","runtime_scope")})
    return report
