"""Closed tool schemas for the native service's fixed method catalog."""

from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, validators


REQUEST_BYTES = 1024 * 1024
RESPONSE_BYTES = 4 * 1024 * 1024
TEXT_BYTES = 4096
MAX_EXACT_INTEGER = (1 << 53) - 1


def obj(properties=None, required=(), **keywords):
    return {"type": "object", "properties": properties or {}, "required": list(required),
            "additionalProperties": False, **keywords}


def enum(*values):
    return {"type": "string", "enum": list(values)}


def nullable(schema):
    return {"oneOf": [schema, {"type": "null"}]}


TEXT = {"type": "string", "maxLength": TEXT_BYTES, "pattern": "^[^\\u0000\\r\\n\\ufeff]*$(?![\\s\\S])"}
NONEMPTY_TEXT = {**TEXT, "minLength": 1}
ID = {**NONEMPTY_TEXT, "description": "An ID or opaque handle, matched exactly. Not a display name."}
DIGEST = {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Lowercase SHA-256 digest returned by the service."}
PATH = {**ID, "pattern": r"^(?:[A-Za-z]:[\\/]|/|\\\\).+",
        "description": "Absolute path within a configured root. The service checks parent paths and links."}
QUANTITY_STRING = {"type": "string", "maxLength": TEXT_BYTES,
                   "pattern": "^(?:0[xX][0-9a-fA-F]+|[0-9]+)$", "format": "uint64"}
QUANTITY = {"oneOf": [
    {"type": "integer", "minimum": 0, "maximum": MAX_EXACT_INTEGER}, QUANTITY_STRING],
    "description": "Unsigned quantity. Use a decimal/hex string above 2^53-1; results use hex strings."}
ALIGNMENT = {"oneOf": [{"type": "integer", "minimum": 0, "maximum": (1 << 32) - 1},
                        {**QUANTITY_STRING, "format": "uint32"}]}
ADDEND = {"oneOf": [
    {"type": "integer", "minimum": -(1 << 31), "maximum": (1 << 31) - 1},
    {"type": "string", "pattern": "^-?(?:0[xX][0-9a-fA-F]+|[0-9]+)$", "format": "int32"}],
    "description": "A signed 32-bit byte offset from a symbol."}
SPACE = enum("va", "rva")
SPACE["description"] = "VA is the default. Select RVA for addresses relative to the original image."
ADDRESS = {"oneOf": [*QUANTITY["oneOf"], obj({"address": QUANTITY, "address_space": SPACE}, ("address",))],
           "description": "Use an address in the selected space, or give both address and address_space."}
STORAGE = enum("code", "rodata", "data", "bss")
SYMBOL_KIND = enum("function", "data")
BINDING = enum("local", "external")
RELOCATION = enum("dir32", "rel32")
STATE = enum("accepted", "unresolved", "rejected")
DECISION = enum("accepted", "rejected")
BOOL = {"type": "boolean"}
TRUE = {"const": True, "type": "boolean"}
PAGE = obj({"offset": QUANTITY, "limit": {"oneOf": [
    {"type": "integer", "minimum": 1, "maximum": 256},
    {**QUANTITY_STRING, "format": "page-limit"}]}})
LISTING_LIMIT = PAGE["properties"]["limit"]
IMAGE_SIZE = {"oneOf": [{"type": "integer", "minimum": 1, "maximum": 65536},
                         {**QUANTITY_STRING, "format": "image-size"}]}
CONTEXT = {"oneOf": [obj({"view": ID}, ("view",)),
                       obj({"draft": ID, "generation": QUANTITY}, ("draft", "generation"))],
           "description": "Use a pinned view or a draft with the generation returned for it."}
RANGE = obj({"known": BOOL, "begin": QUANTITY, "end": QUANTITY})
FUNCTION_LIMIT_CEILINGS = {
    "bytes": 65536, "instructions": 16384, "blocks": 16384, "edges": 32768,
    "queue": 8192, "table_entries": 4096, "tables": 64, "results": 65536, "proof_steps": 262144,
}
FUNCTION_LIMITS = obj({key: {"oneOf": [
    {"type": "integer", "minimum": 1, "maximum": ceiling},
    {**QUANTITY_STRING, "format": "function-limit-" + key}]} for key, ceiling in FUNCTION_LIMIT_CEILINGS.items()})
FUNCTION_COLLECTIONS = ("executable", "alignment", "tables", "table_destinations", "edges", "exits",
                        "detached", "reused", "frontier", "diagnostics")
FUNCTION_REVIEW = obj({"name": NONEMPTY_TEXT, "module": ID, "section": ID, "binding": BINDING,
                       "end": QUANTITY, "size": nullable(QUANTITY), "review_uncertainty": BOOL,
                       "detached_roots": {"type": "array", "items": QUANTITY, "maxItems": 8, "uniqueItems": True},
                       "address_space": SPACE}, ("name", "module", "section", "binding"))


SYMBOL_FIELDS = {"name": TEXT, "display_name": TEXT, "contribution": TEXT,
                 "address": nullable(QUANTITY), "binding": BINDING, "kind": SYMBOL_KIND, "lead": QUANTITY,
                 "size": {**nullable(QUANTITY), "description": "Bytes. The address plus the size may not end past the symbol's allocation, unless grow is true; null clears the size."}, "type": TEXT, "absolute_value": nullable(QUANTITY),
                 "module": {**TEXT, "description": "Absolute symbols only: the ID of the module whose object defines the symbol. An empty string clears it."},
                 "catalog": TEXT, "provenance": TEXT}
SYMBOL_UPDATE_FIELDS = {"grow": {**TRUE, "description": "Without grow, a size that ends past the symbol's allocation is refused. Grow the symbol's allocation over free bytes so that the new size fits. A claim that lies wholly in the new bytes, with no owner, no replica group and no candidate owner other than the symbol's module, is removed. Needs size, and no address, contribution or lead in the same operation."}}
CONTRIBUTION_FIELDS = {"module": ID, "section": ID, "address": QUANTITY, "size": QUANTITY,
                       "kind": STORAGE, "alignment": nullable(ALIGNMENT), "comdat": BOOL, "provenance": TEXT,
                       "common": {**BOOL, "description": "Whether the linker allocated this BSS range from COMMON symbols. Every symbol in it needs a size, and an export then writes COMMON symbols and no section."}}
SECTION_FIELDS = {"name": TEXT, "start": QUANTITY, "end": QUANTITY}
MODULE_FIELDS = {"name": TEXT, "object_path": TEXT}
TYPE_FIELDS = {"kind": enum("opaque"), "name": TEXT, "size": nullable(QUANTITY),
               "alignment": nullable(ALIGNMENT), "bundle": TEXT}
REFERENCE_FIELDS = {"contribution": TEXT, "source": QUANTITY, "kind": RELOCATION, "target": TEXT,
                    "addend": ADDEND, "observed_absolute_value": nullable(QUANTITY), "observed_target": nullable(QUANTITY), "state": DECISION, "provenance": TEXT,
                    "alias": {**nullable(TEXT), "description": "The ID of a library alias record (weak-external-v1 in a module without allocations) whose default is the target, when the source uses that other name. An empty string or null clears it. A new target without alias clears it too."}}


def record_operations(kind, fields, add_required=(), derives=False, deliberate=False, update_fields=None):
    common = {"op": {"const": kind}, "id": TEXT if derives else ID, "address_space": SPACE}
    if deliberate:
        common["deliberate"] = BOOL
    update = obj({**common, **fields, **(update_fields or {}), "id": ID}, ("op", "id"))
    add = obj({**common, **fields, "add": TRUE}, ("op", "add", *(() if derives else ("id",)), *add_required))
    remove = obj({**common, "id": ID, "remove": TRUE}, ("op", "id", "remove"))
    return [update, add, remove]


FOLD_GROUP_FIELDS = {"body": ID, "contribution": ID, "start": QUANTITY, "size": QUANTITY, "evidence": ID, "provenance": TEXT}
FOLD_MEMBER_FIELDS = {"group": ID, "declaration_key": ID, "name": ID, "scope": TEXT, "binding": BINDING, "size": QUANTITY,
                      "name_evidence": enum("documented","inferred","compiler_generated","unknown"),
                      "declaration": enum("provisional","reviewed"), "evidence": TEXT, "provenance": TEXT}
UNIT_FIELDS = {"module": ID, "name": ID, "object_path": ID, "translation_unit": TEXT, "source_view": TEXT, "provenance": TEXT}
EMISSION_FIELDS = {"member": ID, "unit": ID, "source_view": TEXT, "enabled": BOOL, "required": BOOL, "provenance": TEXT}
FOLD_CHOICE_FIELDS = {"reference": ID, "unit": ID, "context": enum("canonical","member","emission"),
                      "source": TEXT, "target_member": ID, "evidence": ID, "provenance": TEXT}
FOLD_QUERY = obj({**{key: TEXT for key in ("id","group","member","unit","reference","text")}, "status":enum("verified","unverified","stale","provisional","reviewed","enabled","disabled","required","optional","canonical","member","emission")})
FOLD_FAMILIES = ("fold-group","fold-member","comparison-unit","fold-emission","fold-choice")

GRADE_AXIS = enum("identity", "extent")
GRADE_VALUE = enum("attested", "inferred")
GRADE_COMMON = {"op": {"const": "grade"}, "subject_kind": enum("claim", "symbol"),
                "subject": ID, "axis": GRADE_AXIS, "address_space": SPACE}
CLAIM_FIELDS = {"section": ID, "start": QUANTITY, "end": QUANTITY, "owner": TEXT, "candidate_owner": TEXT,
                "content": enum("nonzero-initialized", "zero-bss"), "reason": NONEMPTY_TEXT,
                "replica_group": TEXT, "replica_slot": TEXT}
CLAIM_GROUP_FIELDS = {"label": NONEMPTY_TEXT, "expected_copies": QUANTITY, "former_group": TEXT}
OP_VARIANTS = [
    *record_operations("claim", CLAIM_FIELDS, ("section", "start", "end", "content", "reason")),
    *record_operations("claim-group", CLAIM_GROUP_FIELDS, ("label", "expected_copies")),
    obj({**GRADE_COMMON, "set": TRUE, "grade": GRADE_VALUE, "basis": NONEMPTY_TEXT,
         "asserted_owner": TEXT, "asserted_name": TEXT, "start": QUANTITY, "end": QUANTITY,
         "witness_kind": TEXT, "witness_key": TEXT}, ("op", "subject_kind", "subject", "axis", "grade", "basis")),
    obj({**GRADE_COMMON, "clear": TRUE}, ("op", "subject_kind", "subject", "axis", "clear")),
    obj({"op": {"const": "split-claim"}, "id": ID, "address_space": SPACE,
         "ranges": {"type": "array", "minItems": 1, "maxItems": 4096,
                    "items": obj({"start": QUANTITY, "end": QUANTITY, "symbol": ID}, ("start", "end", "symbol"))},
         "residual_ids": {"type": "array", "maxItems": 4097, "items": ID}}, ("op", "id", "ranges")),

    *record_operations("fold-group",FOLD_GROUP_FIELDS,("body","contribution","start","size","evidence","provenance"),derives=True),
    *record_operations("fold-member",FOLD_MEMBER_FIELDS,("group","declaration_key","name","binding","size","name_evidence","declaration","provenance"),derives=True),
    *record_operations("comparison-unit",UNIT_FIELDS,("module","name","object_path","provenance"),derives=True),
    *record_operations("fold-emission",EMISSION_FIELDS,("member","unit","provenance"),derives=True),
    *record_operations("fold-choice",FOLD_CHOICE_FIELDS,("reference","unit","context","target_member","evidence","provenance"),derives=True),
    obj({"op":{"const":"fold-verify"},"id":ID,"expected_digest":ID,"address_space":SPACE},("op","id","expected_digest")),

    *record_operations("symbol", SYMBOL_FIELDS, ("name", "binding", "kind"), derives=True, update_fields=SYMBOL_UPDATE_FIELDS),
    *record_operations("contribution", CONTRIBUTION_FIELDS, ("module", "section", "address", "size", "kind"),
                       derives=True, deliberate=True),
    *record_operations("section", SECTION_FIELDS, ("name", "start", "end")),
    *record_operations("module", MODULE_FIELDS, ("name", "object_path")),
    *record_operations("type", TYPE_FIELDS),
    *record_operations("relocation", REFERENCE_FIELDS, ("contribution", "source", "kind", "target", "addend", "state")),
    obj({"op": {"const": "rebind"}, "id": ID, "to": ID, "address_space": SPACE}, ("op", "id", "to")),
    obj({"op": {"const": "split"}, "id": ID, "at": QUANTITY, "tail": TEXT, "section": TEXT,
         "deliberate": BOOL, "address_space": SPACE}, ("op", "id", "at")),
    obj({"op": {"const": "split-section"}, "id": ID, "at": QUANTITY, "tail": TEXT, "name": TEXT,
         "deliberate": BOOL, "address_space": SPACE}, ("op", "id", "at")),
    obj({"op": {"const": "merge"}, "id": ID, "with": ID, "address_space": SPACE}, ("op", "id", "with")),
    obj({"op": {"const": "resize"}, "id": ID, "start": QUANTITY, "end": QUANTITY,
         "deliberate": BOOL, "address_space": SPACE}, ("op", "id"), anyOf=[{"required": ["start"]}, {"required": ["end"]}]),
    obj({"op": {"const": "diagnostic"}, "remove": TRUE, "code": ID, "entity": TEXT,
         "address_space": SPACE}, ("op", "remove", "code", "entity")),
]
DECIDE_COMMON = {"op": {"const": "decide"}, "state": DECISION, "address_space": SPACE}
OP_VARIANTS.append({"oneOf": [
    obj({**DECIDE_COMMON, "module": {"const": ""}, "contribution": {"const": ""}, "target": {"const": ""},
         "id": {"oneOf": [ID, {"type": "array", "items": ID, "minItems": 1, "maxItems": 4096}]}},
        ("op", "state", "id")),
    obj({**DECIDE_COMMON, "unbound_only": TRUE, "module": TEXT, "contribution": TEXT, "target": TEXT, "kind": RELOCATION,
         "start": QUANTITY, "end": QUANTITY}, ("op", "state", "unbound_only"),
        dependentRequired={"start": ["end"], "end": ["start"]})]})
METADATA_COLUMNS = {
    "sources": ("label", "sha256", "records"),
    "aliases": ("symbol", "name", "source", "record"),
    "evidence": ("kind", "entity", "source", "record", "detail"),
    "ranges": ("module", "section", "start", "end", "locked", "source", "record"),
}
for family, columns in METADATA_COLUMNS.items():
    common = {"op": {"const": "metadata"}, "family": {"const": family}, "id": ID, "address_space": SPACE}
    cells = obj({column: TEXT for column in columns})
    OP_VARIANTS.extend([
        obj({**common, "fields": cells}, ("op", "family", "id")),
        obj({**common, "fields": cells, "add": TRUE}, ("op", "family", "id", "add")),
        obj({**common, "remove": TRUE, "fields": obj()}, ("op", "family", "id", "remove"))])
OPERATION = {"oneOf": OP_VARIANTS,
             "description": "One typed operation. Omitting a field leaves its value unchanged. Null clears only optional numeric or address fields. Metadata cells use project CSV syntax, including RVA ranges."}
OPERATIONS = {"type": "array", "items": OPERATION, "minItems": 1, "maxItems": 1024}
DEFINITION = obj({"kind": SYMBOL_KIND, "binding": BINDING, "start": QUANTITY, "end": QUANTITY,
                  "module": ID, "section": ID, "name": NONEMPTY_TEXT, "storage": STORAGE, "size": nullable(QUANTITY),
                  "deliberate": BOOL, "address_space": SPACE},
                 ("kind", "binding", "start", "end", "module", "section", "name", "storage"))


IDENTITY_RELATIONS = ("target-identity", "target-contribution", "source-owner")
RELATION_COMMON = {"state": STATE, "source_module": TEXT}
RELATION = {"oneOf": [
    obj({**RELATION_COMMON, "mode": enum(*IDENTITY_RELATIONS), "id": ID}, ("mode", "id")),
    obj({**RELATION_COMMON, "mode": {"const": "target-address"}, "begin": QUANTITY}, ("mode", "begin")),
    obj({**RELATION_COMMON, "mode": enum("target-range", "source-fields-touching"), "begin": QUANTITY,
         "end": QUANTITY}, ("mode", "begin", "end"))]}
ADDRESS_QUERY = {"address": RANGE, "address_space": SPACE}
NAME_QUERY = {"id": TEXT, "name": TEXT, "order": enum("id", "name", "address"), **ADDRESS_QUERY}
QUERY_SCHEMAS = {
    "module": obj(NAME_QUERY), "section": obj(NAME_QUERY),
    "contribution": obj({"id": TEXT, "module": TEXT, "section": TEXT, "kind": STORAGE,
                          "order": enum("id", "address"), **ADDRESS_QUERY}),
    "symbol": obj({**NAME_QUERY, "module": TEXT, "section": TEXT, "contribution": TEXT,
                   "type": TEXT, "kind": SYMBOL_KIND, "binding": BINDING, "unassigned": BOOL,
                   "grade": GRADE_VALUE, "axis": GRADE_AXIS}, dependentRequired={"axis": ["grade"]}),
    "claim": obj({"id": TEXT, "section": TEXT, "owner": TEXT, "candidate_owner": TEXT,
                  "grade": GRADE_VALUE, "axis": GRADE_AXIS}, dependentRequired={"axis": ["grade"]}),
    "type": obj({"id": TEXT, "name": TEXT, "bundle": TEXT, "order": enum("id", "name")}),
    "ref": obj({"id": TEXT, "module": TEXT, "section": TEXT, "contribution": TEXT, "target": TEXT,
                "name": TEXT, "state": STATE, "kind": RELOCATION, "relation": RELATION, **ADDRESS_QUERY}),
    "diagnostic": obj({"entity": TEXT, "module": TEXT, "code": TEXT, "message": TEXT, "severity": enum("warning", "error")}),
    "gap": obj({"section": TEXT, "conflict": BOOL}),
}
for family in FOLD_FAMILIES:
    QUERY_SCHEMAS[family] = FOLD_QUERY
METADATA_QUERIES = []
for family in METADATA_COLUMNS:
    fields = {"family": {"const": family}, "id": TEXT, "name": TEXT}
    if family != "sources":
        fields["source"] = TEXT
    if family in ("aliases", "evidence"):
        fields["entity"] = TEXT
    if family == "ranges":
        fields.update({"module": TEXT, "section": TEXT, **ADDRESS_QUERY})
    METADATA_QUERIES.append(obj(fields, ("family",)))
QUERY_SCHEMAS["metadata"] = {"oneOf": METADATA_QUERIES}
CATALOG = obj({"ctx": CONTEXT, "catalog": enum(*QUERY_SCHEMAS),
               "query": {"anyOf": list(QUERY_SCHEMAS.values())}, "page": PAGE},
              ("ctx", "catalog"), oneOf=[
                  {"properties": {"catalog": {"const": catalog}, "query": schema},
                   **({"required": ["query"]} if catalog == "metadata" else {})}
                  for catalog, schema in QUERY_SCHEMAS.items()])


@dataclass(frozen=True)
class ToolSpec:
    method: str
    description: str
    schema: dict[str, Any]
    mutating: bool = False

    @property
    def name(self):
        return "diffzilla_" + self.method.replace(".", "_")

    @property
    def input_schema(self):
        """Expose a plain object root; conditional validation keeps the full authoritative schema."""
        return {key: value for key, value in self.schema.items() if key != "oneOf"}


def tool(method, description, properties=None, required=(), mutating=False, **keywords):
    return ToolSpec(method, description, obj(properties, required, **keywords), mutating)


DRAFT = {"draft": ID, "generation": QUANTITY}
REPLACE_LINES = {"type": "array", "items": QUANTITY, "uniqueItems": True,
                 "description": "One-based CSV line numbers explicitly selected for replacement. Omit to leave all existing names unchanged."}
PROJECT_OP = {"project": ID, "operation_id": ID}
SCAN_SCOPE = {"oneOf": [
    obj({"module_id": ID}, ("module_id",)),
    obj({"contribution_id": ID}, ("contribution_id",)),
    obj({"start": QUANTITY, "end": QUANTITY, "address_space": SPACE}, ("start", "end"))]}
EXPORT_OPTIONS = obj({"mode":enum("physical","unfolded"),
                      "comparison_units":{"type":"array","items":ID,"maxItems":256,"uniqueItems":True},
                      "emissions":{"type":"array","items":ID,"maxItems":256,"uniqueItems":True},
                      "object_bytes":QUANTITY,"staging_bytes":QUANTITY})
JOB_START = obj({"kind": enum("scan", "check", "export", "repack", "diff", "export-resources"), "snapshot": ID,
                 "scope": SCAN_SCOPE, "module_id": ID, "full": {"type": "boolean"}, "unit_id": ID, "symbol_id": ID, "row_limit": QUANTITY, "output": PATH, "rebuilt": PATH, "options":EXPORT_OPTIONS},
                ("kind", "snapshot"), oneOf=[
    obj({"kind": {"const": "scan"}, "snapshot": ID, "scope": SCAN_SCOPE}, ("kind", "snapshot", "scope")),
    obj({"kind": {"const": "check"}, "snapshot": ID, "module_id": ID, "full": {"type": "boolean"}}, ("kind", "snapshot")),
    obj({"kind": {"const": "export"}, "snapshot": ID, "output": PATH, "module_id": ID, "rebuilt": PATH, "options":EXPORT_OPTIONS},
        ("kind", "snapshot", "output")),
    obj({"kind": {"const": "repack"}, "snapshot": ID, "output": PATH}, ("kind", "snapshot", "output")),
    obj({"kind": {"const": "export-resources"}, "snapshot": ID, "output": PATH}, ("kind", "snapshot", "output")),
    obj({"kind": {"const": "diff"}, "snapshot": ID, "unit_id": ID, "symbol_id": ID, "rebuilt": PATH, "row_limit": QUANTITY,
         "data_mode": {"enum": ["hex", "words", "strings", "typed"]},
         "string_encoding": {"enum": ["ascii", "windows-1252", "shift-jis", "utf-16le"]},
         "word_size": {"enum": [1, 2, 4]}, "fixes": {"type": "boolean"}},
        ("kind", "snapshot"))])
SWITCH_REPROOF_ROOT = obj({"owner_id": ID, "evidence_id": ID, "detail": NONEMPTY_TEXT},
                          ("owner_id", "evidence_id", "detail"))
SPECS = [
    tool("inspect.switch_storage_reproof_preview", "Recheck selected existing strict-v2, comparison-v1, ordinary-data-view-v1 or reference-source-classification-v1 verification records on the current image and inputs without editing metadata. Apply the returned verification record updates with their prerequisites in one draft.apply group at the returned generation. A refusal returns no partial verification record.",
         {"ctx": CONTEXT, "roots": {"type": "array", "items": SWITCH_REPROOF_ROOT, "minItems": 1, "maxItems": 64},
          "prerequisite_operations": {"type": "array", "items": OPERATION, "maxItems": 1023}}, ("ctx", "roots")),
    tool("inspect.data_view_preview", "Preview an ordinary-data-view-v1 relation for the current comparison inputs without changing metadata or relocation decisions.",
         {"ctx": CONTEXT, "owner_id": ID, "detail": NONEMPTY_TEXT}, ("ctx", "owner_id", "detail")),
    tool("inspect.symbol_leads_preview", "Preview vftable locator leads, and jump table leads in a Watcom project, on the attached original image. Review rows and apply their operations through draft.apply at the pinned generation.", {"ctx": CONTEXT}, ("ctx",)),
    tool("inspect.switch_storage_preview", "Preview image-backed strict v2 switch ownership or comparison-storage-v1 physical ownership for the current comparison inputs. Reviewed prerequisites affect only a private copy. Submit the returned detail through Source and Evidence operations in draft.apply. The preview does not change relocation decisions or history.",
         {"ctx": CONTEXT, "owner_id": ID, "detail": NONEMPTY_TEXT,
          "prerequisite_operations": {"type": "array", "items": OPERATION, "maxItems": 1023}},
         ("ctx", "owner_id", "detail")),
    tool("inspect.fold","Read a typed fold record, its allocation in the mapping and its current dependency checks.",
         {"ctx":CONTEXT,"family":enum(*FOLD_FAMILIES),"id":ID},("ctx","family","id")),
    tool("fold.verify_preview","Preview image-backed full-body correspondence without editing; adopt through a guarded fold-verify operation.",
         {"ctx":CONTEXT,"id":ID,"page":PAGE},("ctx","id")),

    tool("service.capabilities", "Read the service's method catalog and byte and page limits."),
    tool("service.activity", "List the project.open, project.attach and draft.commit requests running now, oldest first: method, project handle or path, operation_id for a commit, seconds since start, phase, and completed and total counts. It takes no project lock, so it answers while those requests run or wait. Use it to see what a slow request is doing."),
    tool("project.open", "Open an existing mapping project under an allowed root. The attached image must match the image recorded in the project. An operation journal file that does not load is listed in journal_problems with its file, operation ID and reason; the project then accepts no changes. Opening the project again reads those files again.",
         {"path": PATH, "image": PATH}, ("path",), True),
    tool("project.create", "Create a project from a PE image. This does not overwrite a project or execute the image.",
         {"path": PATH, "image": PATH, "name": TEXT, "seed_imports": BOOL}, ("path", "image"), True),
    tool("project.attach", "Attach an executable verified by hash, base and size to a loaded project. Operation journal files that did not load are read again, and journal_problems lists those that still do not load.",
         {"project": ID, "image": PATH}, ("project", "image"), True),
    *[tool(method, description, {"project": ID}, ("project",), True) for method, description in (
        ("project.pin", "Pin the current shared project state as an immutable snapshot."),
        ("project.refresh", "Refresh from the project files. Existing pinned views are unchanged."),
        ("project.close", "Close this project handle. Other clients can still use their handles and drafts."))],
    tool("snapshot.close", "Release this immutable snapshot handle.", {"snapshot": ID}, ("snapshot",), True),
    tool("view.open", "Open a read/listing view over a pinned snapshot.", {"snapshot": ID}, ("snapshot",), True),
    tool("view.close", "Close this view and invalidate its listing continuations.", {"view": ID}, ("view",), True),
    tool("draft.begin", "Begin an independent editable draft from a pinned snapshot.", {"snapshot": ID}, ("snapshot",), True),
    tool("draft.info", "Read a draft's current generation, history and dirty state.", {"draft": ID}, ("draft",)),
    tool("draft.apply", "Apply exactly one typed operation batch, atomic function or data definition, or imports seed group per call. For an operation batch, cleared_aliases lists the relocations that lost their library alias.",
         {**DRAFT, "operations": OPERATIONS, "definition": DEFINITION, "seed": enum("imports"), "symbol_lead_plan": {"type": "object"}, "description": NONEMPTY_TEXT},
         ("draft", "generation", "description"), True, oneOf=[
             {"required": [key], "not": {"anyOf": [{"required": [other]} for other in ("operations", "definition", "seed", "symbol_lead_plan") if other != key]}}
             for key in ("operations", "definition", "seed", "symbol_lead_plan")]),
    tool("draft.promote_function", "Promote stored function discovery results with the reviewed identity, size, uncertainty and detached roots as one draft group. This stores code relocations. Possible pointers in data are not stored. Review, check, preview and commit separately. After a lost reply, read draft.info before sending another request. Do not retry automatically.",
         {**DRAFT, "proposal": ID, "description": NONEMPTY_TEXT, "review": FUNCTION_REVIEW},
         ("draft", "generation", "proposal", "description", "review"), True),
    tool("draft.preview", "Preview changes to project files and records without publishing. Use compact:true for bulk drafts to receive file sizes, hashes, record counts and a digest within transport limits. When relocations lose their library alias, cleared_aliases lists them, or cleared_alias_count gives their number with compact:true.", {**DRAFT, "description": NONEMPTY_TEXT, "compact": BOOL}, ("draft", "generation", "description")),
    tool("draft.check", "Check the draft's diagnostics, optionally for one module ID.",
         {**DRAFT, "module_id": TEXT}, ("draft", "generation")),
    *[tool(method, description, DRAFT, ("draft", "generation"), True) for method, description in (
        ("draft.undo", "Undo one whole draft history group; use its returned generation."),
        ("draft.redo", "Redo one whole draft history group; use its returned generation."),
        ("draft.discard", "Discard this draft without publishing its changes."),
        ("draft.rebase", "Reapply compatible edits to the current project state. If there is a conflict, the draft is unchanged."))],
    tool("draft.commit", "Publish a checked draft with a unique operation ID; after a lost reply query operation.status before retrying.",
         {**DRAFT, **PROJECT_OP, "description": NONEMPTY_TEXT}, ("project", "draft", "generation", "operation_id", "description"), True),
    tool("operation.status", "Read the stored publication outcome for an operation ID. Use page to retrieve changed IDs. Bulk outcomes use counts and a sorted-ID digest.", {**PROJECT_OP, "page": PAGE}, ("project", "operation_id")),
    tool("operation.reconcile", "Resolve an uncertain publication from the recorded outcome and store the result. This does not repeat the write. Operation journal files that did not load are read again first.",
         PROJECT_OP, ("project", "operation_id"), True),
    tool("operation.abandon_unknown", "Record a terminal tombstone for an unknown operation without replaying it. With journal_file instead of operation_id, move one operation journal file that journal_problems lists, and that still does not load, to .local/diffzilla/service/operations/unreadable/. The file is never deleted. Give the file as journal_problems lists it, its name alone, or the operation ID it is saved under. It is refused while an interrupted save is pending.",
         {**PROJECT_OP, "journal_file": NONEMPTY_TEXT}, ("project",), True, oneOf=[
             {"required": ["operation_id"], "not": {"required": ["journal_file"]}},
             {"required": ["journal_file"], "not": {"required": ["operation_id"]}}]),
    tool("history.list", "Page through committed receipts for this project. Use compact:true to omit large changed-ID arrays.", {"project": ID, "page": PAGE, "compact": BOOL}, ("project",)),
    tool("history.get", "Read the changes for one receipt by ID. Use compact:true for file sizes, hashes, record counts and a digest.", {"project": ID, "receipt_id": ID, "compact": BOOL}, ("project", "receipt_id")),
    tool("history.reverse", "Prepare a reversal draft only if the current project state matches the state after the receipt. Preview and commit as usual.",
         {"project": ID, "receipt_id": ID, "description": NONEMPTY_TEXT}, ("project", "receipt_id", "description"), True),
    ToolSpec("job.start", "Queue analysis within the job limits, or write artifacts to a new destination from a saved snapshot. Scanning does not edit the mapping. You cannot supply executable arguments.", JOB_START, True),
    tool("job.status", "Read job state, pinned digest, progress and publication outcome; cancellation is not rollback.", {"job": ID}, ("job",)),
    tool("job.list", "Page through stored project job outcomes, including jobs interrupted by a host restart. Do not automatically repeat a start request whose reply was lost.",
         {"project": ID, "page": PAGE}, ("project",)),
    tool("job.results", "Page completed owned job results, at most 256 rows; retrieve status separately.", {"job": ID, "page": PAGE}, ("job",)),
    tool("job.cancel", "Ask the job to stop. If publication has begun, the service reports the outcome.", {"job": ID}, ("job",), True),
    tool("job.close", "Release a finished job and its local result journal without deleting published artifacts.", {"job": ID}, ("job",), True),
    tool("job.apply_scan", "Apply completed scan proposals as one draft group. Begin a clean draft from the scan's snapshot and supply its current generation. All pinned inputs must match.",
         {"job": ID, **DRAFT, "description": NONEMPTY_TEXT}, ("job", "draft", "generation", "description"), True),
    ToolSpec("catalog.query", "Page through one catalog of typed records. Filters are exact scopes, exact saved names and optional address ranges only.", CATALOG),
    *[tool(method, description, {"ctx": CONTEXT, "id": ID}, ("ctx", "id")) for method, description in (
        ("inspect.reference", "Read the relocation's binding, anchor, addend, saved observations and verified original image fields."),
        ("inspect.symbol", "Read a symbol's owner, type, relocation counts, evidence grades and claim origins."),
        ("inspect.claim", "Read an unidentified claim, its attribution and its evidence grades."),
        ("inspect.contribution", "Read the backing, boundaries, relocations, symbols and overlaps for an allocation."))],
    tool("reference.preview", "Preview changing a relocation target without changing the destination address. Select the new target by ID.",
         {"ctx": CONTEXT, "reference_id": ID, "target_id": ID}, ("ctx", "reference_id", "target_id")),
    tool("image.read", "Read a range of verified image bytes and its backing within the request limits. Only the attached image is accessible.",
         {"ctx": CONTEXT, "address": ADDRESS, "address_space": SPACE, "size": IMAGE_SIZE}, ("ctx", "address")),
    tool("listing.page", "Read up to 256 listing rows starting at the address. Each continuation ID works once in the same context.",
         {"ctx": CONTEXT, "address": ADDRESS, "address_space": SPACE, "limit": LISTING_LIMIT}, ("ctx", "address")),
    tool("listing.resume", "Consume a listing continuation in its original context/generation.",
         {"ctx": CONTEXT, "cursor": ID, "limit": LISTING_LIMIT}, ("ctx", "cursor"), True),
    tool("listing.previous", "Read the previous listing address.",
         {"ctx": CONTEXT, "address": ADDRESS, "address_space": SPACE}, ("ctx", "address")),
    tool("function.discover", "Store function discovery results from a pinned view or the given draft generation within the discovery limits, without claiming storage or editing metadata. Limits may only lower the defaults. After a lost reply, use function.list. Do not retry automatically.",
         {"ctx": CONTEXT, "address": ADDRESS, "address_space": SPACE, "limits": FUNCTION_LIMITS}, ("ctx", "address"), True),
    tool("function.list", "Page through temporary function proposals shared by project aliases. Use this to recover a lost handle without repeating discovery.",
         {"project": ID, "page": PAGE}, ("project",)),
    tool("function.results", "Page through the stored function discovery results by collection, up to 256 direct rows. Table destinations use separate indexed rows. Review all relevant pages before promotion.",
         {"proposal": ID, "collection": enum(*FUNCTION_COLLECTIONS), "page": PAGE}, ("proposal", "collection")),
    tool("function.close", "Release a temporary proposal and its discovery results. Closing the source handle leaves results readable until the proposal is closed or the host restarts. This call leaves mapping metadata, artifacts and draft history unchanged.",
         {"proposal": ID}, ("proposal",), True),
    tool("module.plan_from_objects", "Preview Create module from an allowed objects folder. An empty objects list selects all objects. Review rows give the match before and after, the tick, and a code with its reason; the code is empty when there is no reason, and left-alone rows use the same codes. Rows with a lower match start unticked. A pointer in data that does not agree with the original is listed and left as a number. For data the object's module already owns, rows list the relocations your object proves. Changes no mapping records.",
         {**DRAFT, "objects_folder": PATH, "objects": {"type":"array","items":{**NONEMPTY_TEXT,"description":"Object key, relative object path, or absolute object path from this comparison."},"uniqueItems":True}, "page": PAGE}, ("draft","generation","objects_folder")),
    tool("draft.create_modules", "Apply Create module for the reviewed draft generation and digest. Supply ticked with the symbol IDs and relocation row IDs to include, or omit it to use the preview's ticks. Only selectable rows can be included. Undo reverses the edit. Check and commit separately. After a lost reply, read draft.info.",
         {**DRAFT, "digest": DIGEST, "description": NONEMPTY_TEXT,
          "ticked": {"type": "array", "items": ID, "uniqueItems": True}}, ("draft","generation","digest","description"), True),
    tool("draft.move_symbol_owner", "Move the original symbol to the module for the object that defines it, using the current module.plan_from_objects digest. This requires a complete, unique non-COMDAT pair and a safe allocation range. Set preview to check warnings. A safe move includes the whole replicated group and lists affected masks and reviewed pairs. It uses the plan's digest and does not read the objects again. Undo reverses the move. Check and commit separately. After a lost reply, read draft.info. Do not retry automatically.",
         {**DRAFT, "digest": DIGEST, "object": NONEMPTY_TEXT, "symbol": ID, "description": NONEMPTY_TEXT, "preview": BOOL}, ("draft","generation","digest","object","symbol","description"), True),
    tool("diff.name_proposals", "Preview names that comparisons with your objects confirm for addresses in the original. Returns paged rows and the digest for draft.apply_names without editing the mapping. A row gives the name, whether it is a static (binding), the size of a variable if an object states it, and second_name_of for another name of an address that has one. Set locate to also look for your functions that have no pair by their code. A name without proof is unticked, with the reason. Conflicting names are unticked. Choose one.",
         {**DRAFT, "objects_folder": PATH, "page": PAGE, "locate": BOOL}, ("draft", "generation", "objects_folder")),
    tool("draft.apply_names", "Apply only the ticked zero-based row indices from diff.name_proposals to the mapping, including relocations. Run the comparison again before applying if an object changed or moved. Undo reverses the edit. Check and commit separately. After a lost reply, read draft.info. Do not retry automatically.",
         {**DRAFT, "digest": DIGEST, "ticked": {"type": "array", "items": QUANTITY}, "description": NONEMPTY_TEXT}, ("draft", "generation", "digest", "ticked", "description"), True),
    tool("names.plan", "Preview an import-root CSV of address,name[,size][,kind] for the draft generation, with optional binding and second_name_of columns in its header, or the names in a copy of the original executable under an import root, if Watcom's linker left debug information in it. Addresses are hex virtual addresses. The preview does not edit the draft. Paged rows (skipped by default, changes or all) show line numbers, names, eligibility and refusal reasons. names_truncated marks abbreviated names. Existing names stay unchanged unless selected. Pass one-based CSV line numbers in replace_lines; review the exact old and proposed names in selected_replacements before applying the returned digest. If the exact review does not fit, select fewer lines or review an oversized row in the mapper.",
         {**DRAFT, "path": PATH, "rows": enum("skipped", "changes", "all"), "page": PAGE, "replace_lines": REPLACE_LINES}, ("draft", "generation", "path")),
    tool("draft.apply_names_list", "Apply only while names.plan for the same file, generation and replace_lines returns expected_digest. Adds names and missing data sizes and can point relocations to them. Replaces only the explicitly reviewed existing names, without changing their IDs, ownership or relocations. CSV ticks do not approve replacements. It skips the rows that names.plan skips. Undo reverses the whole edit. Run convert-relocations first when the project requires it. If the preview needs_confirmation, check that the list is for this executable and set confirm_uncalled_functions only with the user's approval. Check and commit separately. After a lost reply, read draft.info. Do not retry automatically.",
         {**DRAFT, "path": PATH, "expected_digest": DIGEST, "description": NONEMPTY_TEXT, "confirm_uncalled_functions": BOOL, "replace_lines": REPLACE_LINES},
         ("draft", "generation", "path", "expected_digest", "description"), True),
    tool("listing.sweep", "Decode instructions in order within the sweep limits. This creates no decode seed or function proposal.",
         {"ctx": CONTEXT, "address": ADDRESS, "address_space": SPACE, "stop_at_transfer": BOOL}, ("ctx", "address")),
    tool("listing.decode", "Replace this view's decode seeds; cannot modify a draft or claim allocations.",
         {"ctx": obj({"view": ID}, ("view",)), "addresses": {"type": "array", "items": ADDRESS, "maxItems": 256},
          "address_space": SPACE}, ("ctx", "addresses"), True),
]
TOOLS = {spec.name: spec for spec in SPECS}
METHODS = frozenset(spec.method for spec in SPECS)
MUTATING = frozenset(spec.method for spec in SPECS if spec.mutating)


FORMATS = FormatChecker()


@FORMATS.checks("uint64")
def uint64(value):
    if not isinstance(value, str):
        return True
    try:
        return 0 <= int(value, 16 if value.lower().startswith("0x") else 10) <= (1 << 64) - 1
    except ValueError:
        return False


@FORMATS.checks("uint32")
def uint32(value):
    if not isinstance(value, str):
        return True
    return uint64(value) and int(value, 16 if value.lower().startswith("0x") else 10) <= (1 << 32) - 1


@FORMATS.checks("image-size")
def image_size(value):
    if not isinstance(value, str):
        return True
    return uint64(value) and 1 <= int(value, 16 if value.lower().startswith("0x") else 10) <= 65536


@FORMATS.checks("int32")
def int32(value):
    if not isinstance(value, str):
        return True
    try:
        digits = value[1:] if value.startswith("-") else value
        number = int(digits, 16 if digits.lower().startswith("0x") else 10)
        return -(1 << 31) <= (-number if value.startswith("-") else number) <= (1 << 31) - 1
    except ValueError:
        return False


@FORMATS.checks("page-limit")
def page_limit(value):
    if not isinstance(value, str):
        return True
    return uint64(value) and 1 <= int(value, 16 if value.lower().startswith("0x") else 10) <= 256


def _function_limit_format(ceiling):
    def valid(value):
        if not isinstance(value, str):
            return True
        return uint64(value) and 1 <= int(value, 16 if value.lower().startswith("0x") else 10) <= ceiling
    return valid


for _key, _ceiling in FUNCTION_LIMIT_CEILINGS.items():
    FORMATS.checks("function-limit-" + _key)(_function_limit_format(_ceiling))
StrictValidator = validators.extend(Draft202012Validator, type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
    "integer", lambda checker, value: isinstance(value, int) and not isinstance(value, bool)))
VALIDATORS = {name: StrictValidator(spec.schema, format_checker=FORMATS) for name, spec in TOOLS.items()}


def validate_arguments(name, arguments):
    if name not in TOOLS:
        raise ValueError("Unknown tool. Use diffzilla_names_plan and diffzilla_draft_apply_names_list for a names list")
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be an object")
    stack = [(arguments, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > 64:
            raise ValueError("Arguments exceed nesting depth 64")
        if isinstance(value, str):
            if any(character in value for character in ("\0", "\r", "\n", chr(0xfeff))):
                raise ValueError("Text field contains NUL, a line break or BOM")
            if len(value.encode("utf-8", errors="strict")) > TEXT_BYTES:
                raise ValueError("Text field exceeds 4096 UTF-8 bytes")
        elif isinstance(value, dict):
            stack.extend((item, depth + 1) for pair in value.items() for item in pair)
        elif isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)
    error = next(VALIDATORS[name].iter_errors(arguments), None)
    if error:
        location = "/".join(str(part) for part in error.absolute_path)
        raise ValueError(f"Invalid arguments at {location or 'root'}: {error.message[:512]}")
    if name == "diffzilla_inspect_switch_storage_reproof_preview":
        if len(arguments["roots"]) + len(arguments.get("prerequisite_operations", ())) > 1024:
            raise ValueError("Switch reproof prerequisites plus roots must not exceed 1024 operations")
