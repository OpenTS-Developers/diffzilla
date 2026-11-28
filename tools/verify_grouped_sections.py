"""Independent reviewed grouped COFF section names (feature grouped-section-names = 1).

A grouped-section-v1 evidence record names one contribution's COFF section,
for example .CRT$XCU in the logical .CRT section. This module rereads the
native records and applies the documented rules without native code.
"""
import json

FEATURE = "grouped-section-names"
KIND_PREFIX = "grouped-section-v"


def _need(condition, message):
    if not condition:
        raise ValueError("Grouped section: " + message)


def _detail(text, record):
    _need(len(text) <= 4096, record + " detail exceeds 4096 bytes")

    def pairs(items):
        keys = [k for k, _ in items]
        _need(len(keys) == len(set(keys)), record + " duplicate detail key")
        return dict(items)
    value = json.loads(text, object_pairs_hook=pairs)
    _need(isinstance(value, dict) and set(value) == {"version", "name"}, record + " detail has missing or unknown fields")
    _need(type(value["version"]) is int and value["version"] == 1, record + " unsupported detail version")
    _need(isinstance(value["name"], str), record + " name must be a string")
    return value["name"]


def base(name):
    return name.split("$", 1)[0]


def grouped_names(manifest, evidence, contributions, sections):
    """Return {contribution ID: grouped name}; refuse any invalid record or feature."""
    features = manifest.get("required_features", {})
    enabled = FEATURE in features
    if enabled:
        _need(manifest.get("schema_version") == 3 and type(features[FEATURE]) is int and features[FEATURE] == 1,
              "feature requires schema 3 and version 1")
    names = {}
    for record, row in evidence.items():
        if not row["kind"].startswith(KIND_PREFIX):
            continue
        _need(enabled, record + " requires grouped-section-names = 1")
        _need(row["kind"] == KIND_PREFIX + "1", record + " unsupported evidence version")
        _need(row["source"] and row["record"], record + " needs provenance")
        _need(row["entity"] in contributions, record + " entity must be a contribution")
        name = _detail(row["detail"], record)
        _need(0 < len(name) <= 64 and not name.startswith("/") and all(32 < ord(c) < 127 for c in name),
              record + " name must be 1-64 printable ASCII characters without spaces or a leading '/'")
        dollar = name.find("$")
        _need(dollar > 0 and dollar + 1 < len(name), record + " name needs a nonempty base and '$' suffix")
        logical = sections[contributions[row["entity"]]["section"]]["name"]
        _need(base(name) == base(logical), record + " grouped base differs from the logical section base")
        _need(name != logical, record + " grouped name repeats the logical section name")
        _need(row["entity"] not in names, record + " contribution already has a grouped section name")
        names[row["entity"]] = name
    return names


def check_marker(manifest, package):
    """The package says grouped names are reviewed exactly when the project's records use the feature."""
    if FEATURE in manifest.get("required_features", {}):
        _need(package.get("grouped_section_names") is True, "package must declare grouped_section_names = true")
    else:
        _need("grouped_section_names" not in package, "ordinary package declares reviewed grouped section names")
