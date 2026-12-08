"""Independent selected-policy admission for replicated definitions.

One retained input set supplies the saved receipt, selected role comparisons,
alias placements and conditional weak contexts. Admission is recomputed from
those original facts; no native success flag is trusted. This establishes the
merge preconditions only, not native schema, package output or runtime scope.
"""
from verify_replicated_data import Budget, need, num
from verify_replicated_payload import Intervals
from verify_replicated_policy import check_stored_policy_receipt
from verify_replicated_roles import stored_role_comparisons
from verify_replicated_aliases import stored_alias_placements
from verify_replicated_weak_data import WeakDataContexts
import verify_export as common
from verify_weak_externals import Contracts

ACKNOWLEDGEMENTS = ("address_identity", "initialization", "destruction", "runtime_scope")


class PolicyAdmission:
    """Mirror of the native merge admission over independently replayed facts."""

    MAXIMUM = dict(fields=100000)

    def __init__(self, weak, acknowledgements, budget=None, **limits):
        self.weak, self.roles = weak, weak.roles
        self.selection, self.aliases = weak.selection, weak.aliases
        self.life, self.data = weak.life, weak.data
        self.t = self.data.model.tables
        need(self.selection.lifecycle is self.life and self.roles.selection is self.selection and
             self.aliases.data is self.data and self.aliases.policy == self.selection.policy,
             "same captured admission inputs")
        self.budget = budget or Budget(visits=8000000, retained_bytes=128*1024*1024)
        need(self.budget.work_left <= 8000000 and self.budget.bytes_left <= 128*1024*1024,
             "lowered admission budgets")
        need(set(limits) <= set(self.MAXIMUM), "closed admission limits")
        self.limits = {**self.MAXIMUM, **limits}
        need(all(type(v) is int and 0 <= v <= self.MAXIMUM[k] for k, v in self.limits.items()),
             "lowered admission limits")
        need(type(acknowledgements) is dict and set(acknowledgements) == set(ACKNOWLEDGEMENTS) and
             all(type(v) is bool for v in acknowledgements.values()), "exact acknowledgement flags")
        self.acknowledgements = dict(acknowledgements)
        self.policy = self.selection.policy
        self.consumers, self.problems = {}, []
        self.classify()
        if self.policy == "per-unit":
            # Per-unit keeps native copies; there is no merge admission.
            self.admitted = True
            return
        self.check()
        self.admitted = not self.problems

    def problem(self, message):
        self.budget.step()
        if message not in self.problems:
            self.budget.retain(256 + 4 * len(message.encode("utf-8")))
            self.problems.append(message)

    def contextual(self):
        manifest = self.data.model.manifest
        if "weak-externals" not in manifest.get("required_features", {}):
            return set()
        contracts = getattr(self.weak, "weak", None)
        if contracts is None:
            try:
                contracts = Contracts(common, manifest, self.t)
            except AssertionError as error:
                raise ValueError(str(error)) from error
            self.budget.step(contracts.visits); self.budget.retain(contracts.charged)
        result = {p["reference"] for p in contracts.projections.values()}
        result |= {p["reference"] for p in contracts.ordinary.values()}
        self.budget.step(len(result)); self.budget.retain(128 * len(result))
        return result

    def classify(self):
        """Independent consumer kinds for every field relevant to the group."""
        need(len(self.data.fields) <= self.limits["fields"], "admission field limit")
        contextual = self.contextual()
        folds = Intervals([(num(g["start"]), num(g["start"]) + num(g["size"]), g["id"])
                           for g in self.t["fold-groups"].values() if num(g["size"])], self.budget)
        unit_modules = {u["module"] for u in self.t["comparison-units"].values()}
        self.budget.step(len(self.t["comparison-units"]))
        copies = {c["symbol"]["id"]: c for c in self.data.copies}
        payload = self.life.payload
        for field in self.data.fields:
            self.budget.step(1 + len(field["targets"]))
            r = field["row"]
            if r["state"] == "rejected":
                kind = "numeric"
            elif r["state"] == "unresolved":
                kind = "unresolved"
            else:
                kind = "direct"
                copy = copies.get(r["target"])
                if copy is not None:
                    addend = num(r["addend"])
                    if copy["size"] is None or addend < 0 or addend >= copy["size"]:
                        kind = "alias"
                    elif addend:
                        kind = "interior"
                    if copy["id"] in field["sources"]:
                        kind = "self"
                elif field["targets"]:
                    kind = "alias"
                at = num(r["source"])
                owner = self.t["contribs"].get(r["contribution"])
                if (r["id"] in contextual or any(folds.touching(at, at + 4)) or
                        field["targets"] and owner is not None and owner["module"] in unit_modules):
                    kind = "contextual"
            self.consumers[r["id"]] = dict(kind=kind, consistent=payload.fields[r["id"]]["consistent"],
                                           target=r["target"])
            self.budget.retain(512)

    def check(self):
        ack, counts = self.acknowledgements, self.selection.counts
        if not (ack["address_identity"] and ack["runtime_scope"]):
            self.problem("acknowledge changed data identity and incomplete runtime scope")
        if counts["nonhome_initializers"] and not ack["initialization"]:
            self.problem("acknowledge suppressed initialization")
        if counts["nonhome_destructors"] and not ack["destruction"]:
            self.problem("acknowledge suppressed destruction")
        payload = self.life.payload
        if not (payload.payload_equivalent and payload.original_fields_consistent):
            self.problem("original payload/geometry or field decisions disagree")
        routed = {row[1] for row in self.weak.references}
        copy_symbols = {c["symbol"]["id"] for c in self.data.copies}
        placed = {p["alias"] for p in self.aliases.placements}
        for identity, field in sorted(self.consumers.items()):
            self.budget.step()
            if not field["consistent"]:
                self.problem("relevant original field needs repair")
            if field["kind"] == "numeric":
                continue
            if field["kind"] == "unresolved" or field["kind"] == "contextual" and identity not in routed:
                self.problem("reference needs contextual routing review")
            # Owner anchors and coincident addresses are not a routing identity.
            if field["kind"] == "alias" and field["target"] not in copy_symbols and field["target"] not in placed:
                self.problem("anchor or alias needs a route supported by the review")
        life = self.life
        for edge in life.edges:
            self.budget.step()
            if not edge["strong"] or edge["original"] is not None and edge["original"]["state"]=="accepted":continue
            retained=not edge["source_nodes"] or any(not life.nodes[n]["candidate"] for n in edge["source_nodes"])
            if retained and any(copy!=self.data.group["home"] for copy in edge["target_copies"]):
                self.problem("decoded compiler data use needs an explicit reference or retained definition")
        audit=life.original_runtime
        if audit is not None:
            if not (audit["scope_checked"] and audit["omissions_compatible"]):
                self.problem("original runtime uses require retained definitions or additional scope review")
            if audit["unrouted_data_uses"]:
                self.problem("original nonhome data uses require routing evidence")
        if life.roles and not (life.relationships_observed and life.closed and
                (audit is None or audit["scope_checked"] and audit["omissions_compatible"])):
            self.problem("known lifecycle dependencies require retained definitions or relationship review")
        for result in self.roles.results:
            self.budget.step()
            if not (result["complete"] and result["extent_confirmed"] and result["equal"]):
                self.problem("selected role comparison is incomplete or differs")
        home = self.data.group["home"]
        home_kinds = {r["original"]["role"] for r in life.roles if r["original"]["copy"] == home}
        roles = {r["id"]: r for r in life.roles}
        self.budget.step(len(life.roles) + len(self.selection.unpaired))
        for identity in self.selection.unpaired:
            need(identity in roles, "unpaired role disappeared")
            if roles[identity]["original"]["role"] in home_kinds:
                self.problem("select an explicit counterpart for each corresponding home role")
        # Absent declared home initialization does not prove runtime absence.

    def require_admitted(self):
        need(self.admitted, "replicated policy admission refused: " + "; ".join(self.problems))

    def summary(self):
        kinds = {}
        for field in self.consumers.values():
            kinds[field["kind"]] = kinds.get(field["kind"], 0) + 1
        return dict(group=self.data.group_id, policy=self.policy, admitted=self.admitted,
                    problems=list(self.problems), acknowledgements=dict(self.acknowledgements),
                    consumers=kinds, weak_references=len(self.weak.references),
                    alias_placements=len(self.aliases.placements),
                    policy_admission_checked=True, policy_checked=False, native_schema_checked=False,
                    package_output_checked=False, runtime_complete=False, routing_receipt_checked=False)


def proposed_policy_admission(lifecycle, policy, pairs, choices, acknowledgements, budget=None, **limits):
    """Admission of an explicit request, as native preparation would review it.

    The saved receipt is deliberately not consulted: explicit pairs, alias
    choices and acknowledgements are reviewed against original facts only.
    """
    from verify_replicated_policy import PolicyDependencies
    from verify_replicated_roles import RoleComparisons
    from verify_replicated_aliases import AliasPlacements
    selection = PolicyDependencies(lifecycle, policy, pairs)
    roles = RoleComparisons(selection)
    aliases = AliasPlacements(lifecycle.data, policy, choices, payload=lifecycle.payload)
    weak = WeakDataContexts(lifecycle, selection, aliases, roles=roles)
    return PolicyAdmission(weak, acknowledgements, budget=budget, **limits)


def stored_policy_admission(lifecycle, budget=None, **limits):
    """Admission of the saved review using its saved acknowledgements."""
    receipt = check_stored_policy_receipt(lifecycle)
    roles = stored_role_comparisons(lifecycle)
    aliases = stored_alias_placements(lifecycle)
    weak = WeakDataContexts(lifecycle, roles.selection, aliases, roles=roles)
    return PolicyAdmission(weak, receipt["acknowledgements"], budget=budget, **limits)
