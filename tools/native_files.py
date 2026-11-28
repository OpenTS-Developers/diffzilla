"""Fenced paths, bounded input reads and new native project directories; Python 3.11 standard library only."""
import collections
import csv
import ctypes
import hashlib
import io
import json
import math
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path, PurePosixPath

HEADERS = {
    "sections": "id,name,start,end",
    "contribs": "id,module,section,rva,size,kind,alignment,comdat,provenance",
    "symbols": "id,name,display_name,contribution,rva,binding,kind,size,type,catalog,provenance",
    "relocs": "id,contribution,source,kind,target,addend,observed_target,state,provenance",
    "diagnostics": "severity,code,entity,module,message",
    "sources": "id,label,sha256,records",
    "aliases": "id,symbol,name,source,record",
    "evidence": "id,kind,entity,source,record,detail",
    "ranges": "id,module,section,start,end,locked,source,record",
}
MAX_FILE, MAX_LINE, MAX_ROWS = 512 * 1024, 64 * 1024, 4096
DENSE_INTERVAL = 256 * 1024

# These are input budgets, separate from the native metadata shard budgets above.
INPUT_LIMITS = {"file_bytes": 1024 * 1024 * 1024, "total_bytes": 4 * 1024 * 1024 * 1024,
                "files": 64, "depth": 64, "records": 100_000_000}


class Limits:
    def __init__(self, **overrides):
        if overrides.keys() - INPUT_LIMITS.keys():
            raise ValueError("Unknown input limit")
        for name, maximum in INPUT_LIMITS.items():
            value = overrides.get(name, maximum)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
                raise ValueError(f"{name} must be between 1 and {maximum}")
            setattr(self, name, value)


def check_portable_components(parts, message):
    reserved = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    uppercase = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    for part in parts:
        stem = part.split(".", 1)[0].translate(uppercase)
        device = (len(stem) == 4 and stem[:3] in ("COM", "LPT") and "0" <= stem[3] <= "9")
        if (part in ("", ".", "..") or part.endswith((" ", "."))
                or any(ord(char) < 0x20 or char in ':<>"|?*' for char in part)
                or stem in reserved or device):
            raise ValueError(message)


def fenced_path(path, *, missing=False):
    """Inspect lexical ancestry before resolving; Windows junctions count as links."""
    path = Path(path).absolute()
    if ".." in path.parts:
        raise ValueError(f"Parent traversal is not allowed: {path}")
    check_portable_components(path.parts[1:], f"Unsafe filesystem path: {path}")
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            if missing:
                continue
            raise ValueError(f"Missing input path: {component}") from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError(f"Link/reparse path is not allowed: {component}")
        if component != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"Path ancestor is not a directory: {component}")
    return path


def absent_path(path):
    path = fenced_path(path, missing=True)
    if os.path.lexists(path):
        raise FileExistsError(f"Destination already exists: {path}")
    return path


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


class InputReader:
    def __init__(self, limits=None):
        self.limits = limits or Limits()
        self.cache, self.total_bytes, self.records = {}, 0, 0

    def read(self, path):
        path = fenced_path(path)
        if path in self.cache:
            return self.cache[path]
        if len(self.cache) >= self.limits.files:
            raise ValueError("Input file count exceeds budget")
        allowance = min(self.limits.file_bytes, self.limits.total_bytes - self.total_bytes)
        original = path.lstat()
        if not stat.S_ISREG(original.st_mode):
            raise ValueError(f"Input is not a regular file: {path}")
        if original.st_size > allowance:
            raise ValueError(f"Input byte budget exceeded: {path.name}")
        # Bound the read itself, not just an allocation after read_bytes().
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (original.st_dev, original.st_ino):
                raise ValueError(f"Input identity changed: {path}")
            if info.st_size > allowance:
                raise ValueError(f"Input byte budget exceeded: {path.name}")
            data = stream.read(allowance + 1)
            if len(data) > allowance:
                raise ValueError(f"Input byte budget exceeded: {path.name}")
        fenced_path(path)
        self.cache[path] = data
        self.total_bytes += len(data)
        return data

    def count(self, count=1):
        self.records += count
        if self.records > self.limits.records:
            raise ValueError("Input record budget exceeded")

    def json(self, raw):
        text = raw.decode("utf-8-sig")
        # Check depth before the recursive stdlib parser sees hostile nesting.
        depth, quoted, escaped, primitive = 0, False, False, False
        for char in text:
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                self.count()
                quoted, primitive = True, False
            elif char in "[{":
                self.count()
                primitive = False
                depth += 1
                if depth > self.limits.depth:
                    raise ValueError("JSON nesting depth exceeds budget")
            elif char in "]}":
                primitive = False
                depth -= 1
            elif char in ",:" or char.isspace():
                primitive = False
            elif not primitive:
                self.count()
                primitive = True
        def invalid_constant(value):
            raise ValueError(f"Non-finite JSON number: {value}")
        def finite_float(value):
            parsed = float(value)
            if not math.isfinite(parsed):
                invalid_constant(value)
            return parsed
        return json.loads(text, object_pairs_hook=no_duplicate_keys, parse_constant=invalid_constant,
                          parse_float=finite_float)

    def csv(self, raw):
        rows = []
        for row in csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline="")):
            self.count()
            rows.append(row)
        return rows


def number(value):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f"Expected integer, got {value!r}")
    return int(value, 0) if isinstance(value, str) else value


def object_path(name):
    if not isinstance(name, str) or not name:
        raise ValueError(f"Unsafe module path: {name!r}")
    normalized = name.replace("\\", "/") + ".obj"
    check_portable_components(normalized.split("/"), f"Unsafe module path: {name!r}")
    return str(PurePosixPath(normalized))


def csv_bytes(header, rows):
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for row in ([header] if header else []) + list(rows):
        values = [str(value) for value in row]
        if any(any(char in value for char in "\r\n\0") for value in values):
            raise ValueError("Metadata cells must not contain NUL or line breaks")
        writer.writerow(values)
    data = output.getvalue().encode("utf-8")
    if any(len(line) > MAX_LINE for line in data.splitlines(keepends=True)):
        raise ValueError("Metadata line exceeds 64 KiB")
    return data


def fits(data, rows):
    return len(data) <= MAX_FILE and len(rows) <= MAX_ROWS


def auxiliary_files(table, rows):
    result, keyed = {}, []
    header = HEADERS[table].split(",")
    for row in rows:
        key = csv_bytes([], [row]) if table == "diagnostics" else str(row[0]).encode("utf-8")
        keyed.append((int.from_bytes(hashlib.sha256(key).digest()[:4], "big"), row))
    def partition(start, end, items):
        items.sort(key=lambda item: csv_bytes([], [item[1]]) if table == "diagnostics" else item[1][0])
        records = [item[1] for item in items]
        data = csv_bytes(header, records)
        if fits(data, records):
            result[f"{table}/idrange-{start:08x}-{end:08x}.csv"] = data
            return
        if end - start <= 1:
            raise ValueError(f"Unsplittable {table} ID hash interval")
        middle = (start + end) // 2
        for lower, upper in ((start, middle), (middle, end)):
            subset = [item for item in items if lower <= item[0] < upper]
            if subset:
                partition(lower, upper, subset)
    if keyed:
        partition(0, 1 << 32, keyed)
    return result


def dense_files(table, rows, address_column):
    groups, unlocated = collections.defaultdict(list), []
    for row in rows:
        if row[address_column] == "":
            unlocated.append(row)
        else:
            groups[number(row[address_column]) & ~(DENSE_INTERVAL - 1)].append(row)
    result = auxiliary_files(table, unlocated)
    header = HEADERS[table].split(",")
    def partition(start, end, items):
        items.sort(key=lambda row: (number(row[address_column]), row[0]))
        data = csv_bytes(header, items)
        if fits(data, items):
            result[f"{table}/{start:08x}-{end:08x}.csv"] = data
            return
        if end - start <= 1:
            raise ValueError(f"Unsplittable {table} records at {start:#x}")
        middle = (start + end) // 2
        for lower, upper in ((start, middle), (middle, end)):
            subset = [row for row in items if lower <= number(row[address_column]) < upper]
            if subset:
                partition(lower, upper, subset)
    for start, items in sorted(groups.items()):
        partition(start, start + DENSE_INTERVAL, items)
    return result


def new_directory(out):
    out = absent_path(out)
    if not out.parent.is_dir():
        raise ValueError("Output parent directory must already exist")
    return out


def fenced_tree(root):
    fenced_path(root)
    pending = [root]
    while pending:
        directory = pending.pop()
        for child in directory.iterdir():
            fenced_path(child)
            if child.is_dir():
                pending.append(child)
            elif not stat.S_ISREG(child.lstat().st_mode):
                raise ValueError("Staging contains a non-regular file")


def cleanup_stage(temporary):
    # Never recursively delete a stage redirected by a link or junction.
    fenced_path(temporary, missing=True)
    if not os.path.lexists(temporary):
        return
    fenced_tree(temporary)
    shutil.rmtree(temporary)


def linux_publish_noreplace(temporary, out):
    # No unsafe rename() fallback: POSIX rename can replace a competing empty dir.
    libc = ctypes.CDLL(None, use_errno=True)
    operation = getattr(libc, "renameat2", None)
    if operation is None:
        raise ValueError("Atomic no-replace publication requires Linux renameat2")
    operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    operation.restype = ctypes.c_int
    if operation(-100, os.fsencode(temporary), -100, os.fsencode(out), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), os.fspath(out))


def publish_new_directory(temporary, out):
    if os.name == "nt":
        os.rename(temporary, out)  # Windows rename refuses an existing directory.
    elif sys.platform.startswith("linux"):
        linux_publish_noreplace(temporary, out)
    else:
        raise ValueError("Atomic no-replace publication is supported only on Windows and Linux with renameat2")


def write_new_project(files, out, *, preflight=None):
    out = new_directory(out)
    for name in files:
        parts = name.split("/")
        if not name or PurePosixPath(name).is_absolute() or any(part in ("", ".", "..") for part in parts) or "\\" in name or ":" in name:
            raise ValueError("Unsafe generated metadata path")
    temporary = Path(tempfile.mkdtemp(prefix=f".{out.name}.stage-", dir=out.parent))
    try:
        for name, data in sorted(files.items()):
            fenced_path(temporary)
            path = fenced_path(temporary / name, missing=True)
            path.parent.mkdir(parents=True, exist_ok=True)
            fenced_path(path.parent)
            with path.open("xb") as stream:
                stream.write(data)
        if preflight:
            preflight()
        absent_path(out)
        fenced_tree(temporary)
        publish_new_directory(temporary, out)
    finally:
        cleanup_stage(temporary)
