"""Check tracked text for invalid UTF-8 and known encoding-corruption markers.

Read only. Binary extensions are skipped; NUL bytes in known text formats are
errors. Unicode fixtures and valid non-English text remain valid.
"""
from pathlib import Path
import subprocess
import sys

TEXT_SUFFIXES = {
    ".md", ".txt", ".cpp", ".hpp", ".c", ".h", ".py", ".toml", ".csv",
    ".json", ".yaml", ".yml", ".svg", ".xml", ".html", ".css", ".js",
    ".ts", ".cmake", ".ps1", ".bat", ".qrc", ".ui",
}
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".exe",
    ".dll", ".obj", ".lib", ".pdb", ".zip", ".7z", ".gz", ".bin",
    ".woff", ".woff2", ".ttf", ".otf",
}
# Escapes keep the checker itself free of the actual corruption sequences.
MARKERS = (
    "\u0420\u00a0", "\u0432\u0402", "\u0412\u00b7",
    "\u00c2\u00b7", "\u00c3\u2014", "\u00e2\u20ac",
)


def check_content(data):
    """Return a diagnostic for corrupt text, or None."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        return f"invalid UTF-8 at byte {error.start}"
    if "\0" in text:
        return "NUL byte in a text file"
    for marker in MARKERS:
        position = text.find(marker)
        if position != -1:
            line = text.count("\n", 0, position) + 1
            return f"line {line}: encoding-corruption marker {ascii(marker)}"
    return None


def main():
    root = Path(__file__).resolve().parent.parent
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        # A source copy without Git has no list of tracked files to check.
        print("Skipped: no Git checkout to list tracked files from.")
        return 77
    failures = []
    checked = 0
    for name in result.stdout.decode("utf-8").split("\0"):
        if not name:
            continue
        path = root / name
        suffix = path.suffix.lower()
        if suffix in BINARY_SUFFIXES:
            continue
        data = path.read_bytes()
        if b"\0" in data and suffix not in TEXT_SUFFIXES:
            continue
        checked += 1
        problem = check_content(data)
        if problem:
            failures.append((name, problem))
    for name, problem in failures:
        print(f"{ascii(name)}: {problem}", file=sys.stderr)
    if failures:
        return 1
    print(f"UTF-8 and corruption-marker checks passed for {checked} tracked text files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
