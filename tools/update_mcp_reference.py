"""Regenerate the documented tool roster and closed input schemas from the adapter."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp"))
from diffzilla_mcp import schemas


def generate(text):
    definitions = {}
    seen = set()
    for name, value in sorted(vars(schemas).items()):
        if not name.isupper() or not isinstance(value, dict) or not ("type" in value or "oneOf" in value):
            continue
        encoded = json.dumps(value, sort_keys=True)
        if encoded not in seen:
            seen.add(encoded)
            definitions[name] = value

    def references(value, owner=None):
        if isinstance(value, dict):
            for name, definition in definitions.items():
                if name != owner and value == definition:
                    return {"$ref": "#/$defs/" + name}
            return {key: references(child, owner) for key, child in value.items()}
        if isinstance(value, list):
            return [references(child, owner) for child in value]
        return value

    dump = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    catalog = '{\n  "$schema":"https://json-schema.org/draft/2020-12/schema",\n  "$defs":{\n'
    catalog += ",\n".join("    " + dump(name) + ":" + dump(references(value, name)) for name, value in definitions.items())
    catalog += '\n  },\n  "properties":{\n'
    catalog += ",\n".join("    " + dump(spec.name) + ":" + dump(references(spec.schema)) for spec in schemas.SPECS)
    catalog += "\n  }\n}\n"

    table = "| Tool | Role | Required | Optional | Contract |\n|---|---|---|---|---|\n"
    fields = lambda keys: ", ".join("`" + key + "`" for key in keys) or "None"
    for spec in schemas.SPECS:
        required = spec.schema.get("required", [])
        optional = [key for key in spec.schema.get("properties", {}) if key not in required]
        description = spec.description.replace("|", "\\|")
        table += f"| `{spec.name}` | {'Stateful' if spec.mutating else 'Read-only'} | {fields(required)} | {fields(optional)} | {description} |\n"
    start = text.index("| Tool | Role |")
    end = text.index("## Complete input schemas", start)
    text = text[:start] + table + "\n" + text[end:]
    start = text.index("```json", text.index("## Complete input schemas")) + len("```json\n")
    end = text.index("```", start)
    text = text[:start] + catalog + text[end:]
    return re.sub(r"\b\d+ (methods|fixed tools)\b", lambda match: f"{len(schemas.SPECS)} {match[1]}", text)


if __name__ == "__main__":
    path = ROOT / "docs/reference/mcp.md"
    original = path.read_text(encoding="utf-8")
    generated = generate(original)
    if "--check" in sys.argv:
        if generated != original:
            raise SystemExit("MCP reference is stale; run tools/update_mcp_reference.py")
    else:
        path.write_text(generated, encoding="utf-8", newline="\n")
    print(f"Verified {len(schemas.SPECS)} documented MCP schemas")
