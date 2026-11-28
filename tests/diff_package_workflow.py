"""Check package-reader fixtures against the independent native verifier."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-package-proof-") as directory:
        root = Path(directory) / "case"
        subprocess.run([str(args.driver.resolve()), "--work-dir", str(root)], check=True, timeout=90)
        cases = [("routing-project", "routing-package", "routing.exe", "unit-a"),
                 ("routing-project", "routing-package", "routing.exe", "unit-b"),
                 ("partial/partial-project", "partial/partial-package", "partial/original.exe", "unit"),
                 ("bss-project", "bss-package", "bss.exe", "unit"),
                 ("storage-project", "storage-package", "storage.exe", "module"),
                 ("comparison-storage-project", "comparison-storage-package", "comparison-storage.exe", "module")]
        for name in ("data-views", "bss-views"):
            for unit in ("owner-module", "caller-module"):
                cases.append((f"{name}-project", f"{name}-package", f"{name}.exe", unit))
        for unit in ("owner-module", "caller-module"):
            cases.append(("rejected-views-project", "rejected-views-package", "rejected-views.exe", unit))
        for project, package, image, unit in cases:
            result = subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify_export.py"),
                "--project", str(root / project), "--export", str(root / package), "--image", str(root / image),
                "--module", unit], capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert result.returncode == 0, (package, unit, result.stdout, result.stderr)
    print("diff_package_workflow: passed")


if __name__ == "__main__":
    main()
