"""Independent fold framing control for retained-read adaptation."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import verify_fold_export as fold
import verify_export as verifier
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-fold-read-") as directory:
        project = Path(directory) / "project"
        result = subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(project)],
            check=True, capture_output=True, text=True, encoding="utf-8", timeout=60)
        manifest = project_format.derived_manifest(project)
        tables = {name: verifier.unique(verifier.rows_at(project, name, True), "id", name)
            for name in ("fold-groups", "fold-members", "comparison-units", "fold-emissions", "fold-choices",
                         "symbols", "contribs", "relocs", "evidence")}
        tables["sources"] = verifier.unique(verifier.fixed_rows(project / "sources.csv"), "id", "sources")
        tables["types"] = {}
        for path in (project / "types").glob("*.toml"):
            for identity, value in tomllib.loads(path.read_text(encoding="utf-8")).get("types", {}).items():
                tables["types"][identity] = {**value, "bundle": path.relative_to(project).as_posix()}
        expected = fold.proof_digest(verifier, manifest, tables, "group")
        assert result.stdout.strip() == expected, (result.stdout, expected)
        tables["fold-members"]["member"]["name"] = "_IndependentMutation"
        assert fold.proof_digest(verifier, manifest, tables, "group") != expected
    print("fold_read_provenance: passed")


if __name__ == "__main__":
    main()
