"""What a project's manifest says it is, the files it lists, and the features its records use.

project.toml names its format and revision and lists every other file of the project, so a missing
file is refused by name. It stores no feature table and no schema number: the tool derives both from
the records each time it loads a project, and so does this module.
Standard library only, so the verifiers can import it without the tool.
"""
import csv
import io
import json
import pathlib
import re
import tomllib

FORMAT = "diffzilla-project"
REVISION = 2
RELOCATION_TARGETS_KEY = "relocation_targets_version"
RELOCATION_TARGETS_VERSION = 1
COMPARISON_CALLS_KEY = "comparison_storage_calls_version"
COMPARISON_CALLS_LEGACY_LIMIT = 64
# Declared when a relocation records a library alias, in the alias column of its partition.
REFERENCE_ALIAS_KEY = "reference_alias_version"
# Declared when the linker allocated a contribution from COMMON symbols, in the common column of its partition.
COMMON_ALLOCATION_KEY = "common_allocation_version"
# Declared when the project's compiler is one that builds before version 2 of the toolchain feature do not know.
TOOLCHAIN_KEY = "toolchain_version"
IGNORED = (".git", "out", ".local")
FOLD_FAMILIES = ("fold-groups", "fold-members", "comparison-units", "fold-emissions", "fold-choices")
REPLICATED_REVIEW = ("replicated-policy-review-v", "replicated-policy-pair-v", "replicated-policy-alias-v")
REPLICATED = ("replicated-definition-v", "replicated-copy-v", "replicated-role-v") + REPLICATED_REVIEW


def supports_relocation_targets_version(manifest):
    version = manifest.get(RELOCATION_TARGETS_KEY, RELOCATION_TARGETS_VERSION)
    return type(version) is int and version == RELOCATION_TARGETS_VERSION


def toolchain_version(compiler):
    """The version of the toolchain feature that a compiler needs. With 2, project.toml has TOOLCHAIN_KEY."""
    if compiler in ("watcom10.5", "watcom10.6"):  # verify_switch_storage_v2.py has these two as well
        return 2
    if str(compiler).lower().startswith("watcom"):
        raise ValueError(f"Unknown Watcom compiler {compiler}")
    return 1


def agrees_with_toolchain_version(manifest):
    version = toolchain_version(manifest.get("toolchain", {}).get("compiler"))
    return type(manifest.get(TOOLCHAIN_KEY, 1)) is int and manifest.get(TOOLCHAIN_KEY, 1) == version \
        and (TOOLCHAIN_KEY in manifest) == (version > 1)


def read_manifest(project):
    """The parsed project.toml, refused unless it is this revision."""
    manifest = tomllib.loads((pathlib.Path(project) / "project.toml").read_text(encoding="utf-8"))
    if manifest.get("format") != FORMAT or manifest.get("revision") != REVISION:
        raise ValueError(f"{project}: not a {FORMAT} revision {REVISION} manifest")
    if not supports_relocation_targets_version(manifest):
        raise ValueError(f"{project}: unsupported relocation_targets_version")
    if manifest.get(COMPARISON_CALLS_KEY, 1) != 1 or type(manifest.get(COMPARISON_CALLS_KEY, 1)) is not int:
        raise ValueError(f"{project}: unsupported {COMPARISON_CALLS_KEY}")
    if manifest.get(REFERENCE_ALIAS_KEY, 1) != 1 or type(manifest.get(REFERENCE_ALIAS_KEY, 1)) is not int:
        raise ValueError(f"{project}: unsupported {REFERENCE_ALIAS_KEY}")
    if (REFERENCE_ALIAS_KEY in manifest) != any(row.get("alias") for row in family_rows(project, "relocs")):
        raise ValueError(f"{project}: {REFERENCE_ALIAS_KEY} disagrees with the relocations")
    if manifest.get(COMMON_ALLOCATION_KEY, 1) != 1 or type(manifest.get(COMMON_ALLOCATION_KEY, 1)) is not int:
        raise ValueError(f"{project}: unsupported {COMMON_ALLOCATION_KEY}")
    if (COMMON_ALLOCATION_KEY in manifest) != any(row.get("common") == "true" for row in family_rows(project, "contribs")):
        raise ValueError(f"{project}: {COMMON_ALLOCATION_KEY} disagrees with the contributions")
    if not agrees_with_toolchain_version(manifest):
        raise ValueError(f"{project}: {TOOLCHAIN_KEY} disagrees with the compiler")
    return manifest


def project_files(project):
    """The mapping files project.toml lists: every .toml and .csv file but project.toml and the comparison
    settings (diff.toml and diff/), as sorted relative paths."""
    root = pathlib.Path(project)
    return sorted(path.relative_to(root).as_posix() for path in root.rglob("*")
                  if path.is_file() and path.suffix in (".toml", ".csv") and path.relative_to(root).parts[0] not in IGNORED
                  and path.relative_to(root).as_posix() not in ("project.toml", "diff.toml")
                  and path.relative_to(root).parts[0] != "diff")


def files_toml(paths):
    """The files key as the tool writes it: one path per line, in path order."""
    return "files = [\n" + "".join(f"    {json.dumps(path)},\n" for path in sorted(paths)) + "]\n"


def with_files(text, paths):
    """Manifest text with its files key set to paths: replaced where it is, else added after the revision line."""
    listed = files_toml(paths)
    if re.search(r"(?m)^files = \[", text):
        return re.sub(r"(?ms)^files = \[(?:[^\n]*\]\n|\n.*?^\]\n)", lambda _: listed, text, count=1)
    revision = re.search(r"(?m)^revision = \d+\n", text)
    if not revision:
        raise ValueError("project.toml has no revision line")
    return text[:revision.end()] + listed + text[revision.end():]


def relist(project):
    """Set project.toml's files list to the files the folder holds, for fixtures that add or remove files by hand."""
    manifest = pathlib.Path(project) / "project.toml"
    text = manifest.read_bytes().decode("utf-8")
    manifest.write_bytes(with_files(text, project_files(project)).encode("utf-8"))


def family_files(project, family):
    """A family's CSV files, whether stored as one file or sharded in a folder, in path order."""
    root = pathlib.Path(project)
    files = [root / f"{family}.csv"] if (root / f"{family}.csv").is_file() else []
    folder = root / family
    if folder.is_dir():
        files.extend(sorted(path for path in folder.rglob("*.csv") if path.is_file()))
    return files


def family_rows(project, family):
    """Every row of a family as dictionaries keyed by its header."""
    for path in family_files(project, family):
        yield from csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"), newline=""))


def features_from(kinds, absolute, toolchain):
    """The features implied by evidence kinds, by any absolute value, and by a named toolchain."""
    features = {}

    def raise_to(name, version):
        features[name] = max(features.get(name, 0), version)

    if toolchain:
        raise_to("toolchain", toolchain_version(toolchain))
    if absolute:
        raise_to("absolute-references", 1)
    for kind in kinds:
        if kind.startswith("function-owned-switch-storage-v"):
            raise_to("function-owned-switch-storage", 2)
        elif kind.startswith("function-owned-comparison-storage-v"):
            raise_to("function-owned-comparison-storage", 1)
        elif kind.startswith("reference-source-classification-v"):
            raise_to("reference-source-classification", 1)
        elif kind.startswith("ordinary-data-view-v"):
            raise_to("ordinary-data-view", 1)
        elif kind.startswith(REPLICATED):
            raise_to("replicated-definitions", 1)
        elif kind.startswith(("post-link-patch-v", "post-link-preimage-v")):
            raise_to("post-link-patches", 1)
        elif kind.startswith("grouped-section-v"):
            raise_to("grouped-section-names", 1)
        elif kind.startswith("generated-role-v"):
            raise_to("generated-symbol-roles", 1)
        elif kind.startswith("library-module-v"):
            raise_to("library-modules", 1)
        elif kind.startswith(("weak-external-v", "weak-reference-v")):
            raise_to("weak-externals", 1)
    return dict(sorted(features.items()))  # in name order, as the tool's map and old manifests list them


def schema_from(features, folds):
    """The schema that holds a project's records: 3 with any feature, 2 with fold records, else 1."""
    return 3 if features else 2 if folds else 1


def derived_features(project, manifest=None):
    """The features a project's records use, as the tool derives them."""
    manifest = read_manifest(project) if manifest is None else manifest
    absolute = any(row.get("absolute_value") for row in family_rows(project, "symbols")) or any(
        row.get("observed_absolute_value") for row in family_rows(project, "relocs"))
    evidence = list(family_rows(project, "evidence"))
    features = features_from((row["kind"] for row in evidence), absolute, manifest.get("toolchain", {}).get("compiler"))
    if any(comparison_needs_calls_feature(row) for row in evidence):
        features = dict(sorted({**features, "comparison-storage-calls": 1}.items()))
    return features


def comparison_needs_calls_feature(row):
    """Whether a comparison storage record lists more indirect calls than builds before the feature allowed."""
    if not row["kind"].startswith("function-owned-comparison-storage-v"):
        return False
    try:
        calls = json.loads(row["detail"]).get("uncertainties", {}).get("indirect_calls", [])
    except (ValueError, AttributeError):
        return False
    return isinstance(calls, list) and len(calls) > COMPARISON_CALLS_LEGACY_LIMIT


def derived_schema(project, features):
    """The schema that holds a project's records."""
    return schema_from(features, any(any(True for _ in family_rows(project, family)) for family in FOLD_FAMILIES))


def derived_manifest(project):
    """project.toml as read, with the schema_version and required_features the tool derives, for verifiers
    written against the stored forms."""
    manifest = read_manifest(project)
    features = derived_features(project, manifest)
    return {**manifest, "schema_version": derived_schema(project, features), "required_features": features}
