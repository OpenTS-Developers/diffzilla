"""Measure legacy compiler output sharing with synthetic inputs on Windows.

Choose compiler and support directories explicitly. Each run requires a new
output directory. Generated COFF, browse and listing files are data, never
programs to execute. Raw logs stay in the output; portable facts contain no
installation paths. These observations are not process or build authorization.
"""
import argparse
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
from pathlib import Path
import re
import subprocess
from probe_diff_toolchain import environment

SOURCE = Path(__file__).resolve().parents[1] / "tests/fixtures/type-output-handles/unit.cpp"
FILES = ("types.obj", "types.pdb", "types.pch", "browse.sbr", "listing.asm")
PLACEHOLDER = b"placeholder-do-not-execute\n"
READATTR, DELETE, READ, WRITE = 0x80, 0x10000, 0x80000000, 0x40000000
MODES = (
    ("none", None, 0),
    ("attributes-deny-delete", READATTR, 3),
    ("attributes-deny-write", READATTR, 1),
    ("attributes-all-share", READATTR, 7),
    ("delete-all-share", READATTR | DELETE, 7),
    ("read-all-share", READ, 7),
    ("read-deny-delete", READ, 3),
    ("read-deny-write", READ, 1),
    ("two-read-handles", READ, 3),
)

class Files:
    def __init__(self):
        self.k = C.WinDLL("kernel32", use_last_error=True)
        self.k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
        self.k.CreateFileW.restype = W.HANDLE
        self.k.CloseHandle.argtypes = [W.HANDLE]
        self.k.CloseHandle.restype = W.BOOL
        self.k.ReadFile.argtypes = [W.HANDLE, C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.c_void_p]
        self.k.ReadFile.restype = W.BOOL
        self.k.ReOpenFile.argtypes = [W.HANDLE, W.DWORD, W.DWORD, W.DWORD]
        self.k.ReOpenFile.restype = W.HANDLE
        self.k.SetFileInformationByHandle.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]
        self.k.SetFileInformationByHandle.restype = W.BOOL
        self.invalid = C.c_void_p(-1).value

    def open(self, path, access, share, directory=False, required=True):
        flags = 0x200000 | (0x2000000 if directory else 0)
        handle = self.k.CreateFileW(str(path), access, share, None, 3, flags, None)
        if handle == self.invalid and required:
            raise OSError(C.get_last_error(), "Cannot open probe file", str(path))
        return handle

    def close(self, handle):
        self.k.CloseHandle(handle)

    def allowed(self, path, access, directory=False):
        handle = self.open(path, access, 7, directory, required=False)
        if handle == self.invalid:
            return False
        self.close(handle)
        return True

    def prefix(self, path):
        handle = self.open(path, READ, 7)
        try:
            buffer, got = C.create_string_buffer(2), W.DWORD()
            if not self.k.ReadFile(handle, buffer, 2, C.byref(got), None):
                raise OSError(C.get_last_error(), "Cannot inspect probe object")
            return buffer.raw[:got.value]
        finally:
            self.close(handle)

    def cleanup(self, reference):
        # Reopen the retained object, not its possibly replaced pathname.
        handle = self.k.ReOpenFile(reference, DELETE | READATTR, 1, 0x200000)
        if handle == self.invalid:
            return dict(reopened=False, marked_delete=False)
        try:
            disposition = W.BOOL(True)
            return dict(reopened=True, marked_delete=bool(self.k.SetFileInformationByHandle(
                handle, 4, C.byref(disposition), C.sizeof(disposition))))
        finally:
            self.close(handle)

def observe(compiler, bins, profile, out):
    if not compiler.is_absolute() or not compiler.is_file():
        raise ValueError("Choose an absolute ordinary compiler executable")
    compiler = compiler.resolve(strict=True)
    out.mkdir()
    out = out.resolve()
    api = Files()
    env = environment([compiler.parent, *bins])
    version = subprocess.run([str(compiler), "/?"], cwd=out, env=env, stdin=subprocess.DEVNULL,
                             capture_output=True, timeout=60)
    (out / "help-stdout.bin").write_bytes(version.stdout)
    (out / "help-stderr.bin").write_bytes(version.stderr)
    match = re.search(r"Version\s+([0-9.]+)", (version.stdout + version.stderr).decode("cp1251"))
    if version.returncode or not match:
        raise ValueError("Compiler version is unavailable")
    trials = {}
    for name, access, share in MODES:
        directory = out / name
        directory.mkdir()
        (directory / "unit.cpp").write_bytes(SOURCE.read_bytes())
        files = [directory / n for n in FILES]
        for path in files:
            path.write_bytes(PLACEHOLDER)
        identities = [p.stat().st_ino for p in files]
        guards, references, parents = [], [], []
        try:
            if access is not None:
                for path in files:
                    if name == "two-read-handles":
                        references.append(api.open(path, READATTR, 7))
                    guards.append(api.open(path, access, share))
            if name == "two-read-handles":
                parents.append(api.open(directory, READ, 1, directory=True))
            args = ["/nologo", "/c", "/Z7", "/Od", "/FRbrowse.sbr", "/FAs", "/Falisting.asm",
                    "/Fotypes.obj", "/Fdtypes.pdb", "/Fptypes.pch", "unit.cpp"]
            result = subprocess.run([str(compiler), *args], cwd=directory, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            (directory / "stdout.bin").write_bytes(result.stdout)
            (directory / "stderr.bin").write_bytes(result.stderr)
            trial = dict(exit=result.returncode,
                         identities_preserved=[p.stat().st_ino == i for p, i in zip(files, identities)],
                         placeholder_untouched=[p.stat().st_size == len(PLACEHOLDER) for p in files],
                         delete_access_allowed_during_pin=api.allowed(files[0], DELETE),
                         write_access_allowed_during_pin=api.allowed(files[0], WRITE),
                         object_is_i386=api.prefix(files[0]) == b"\x4c\x01",
                         cleanup_reopen=None)
            if references:
                for handle in guards:
                    api.close(handle)
                guards.clear()
                trial["cleanup_reopen"] = [api.cleanup(ref) for ref in references]
            trials[name] = trial
        finally:
            for handle in guards + references + parents:
                api.close(handle)
        if references:
            trial["cleanup_removed_originals"] = all(not p.exists() for p in files)
    directory = out / "directory-probe"
    directory.mkdir()
    directory_trials = {}
    for name, access, share in (("attributes", READATTR, 1), ("read", READ, 1),
                                ("read-write-shared", READ, 3)):
        pending, ready = directory / (name + ".pending"), directory / (name + ".ready")
        pending.write_bytes(PLACEHOLDER)
        handle = api.open(directory, access, share, directory=True)
        try:
            try:
                pending.replace(ready)
                renamed = True
            except PermissionError:
                renamed = False
            directory_trials[name] = dict(delete_access_allowed_during_pin=api.allowed(directory, DELETE, True),
                                         child_rename_allowed_during_pin=renamed)
        finally:
            api.close(handle)
    return dict(schema=1, profile=profile, compiler_version=match.group(1),
                compiler_sha256=hashlib.sha256(compiler.read_bytes()).hexdigest(),
                deriver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                source_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
                files=list(FILES), trials=trials, directory_trials=directory_trials,
                complete_output_isolation_established=False)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--bin-dir", action="append", default=[], type=Path)
    parser.add_argument("--profile", choices=("msvc5", "msvc6"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--facts", type=Path, required=True)
    args = parser.parse_args()
    result = observe(args.compiler, args.bin_dir, args.profile, args.out)
    args.facts.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")

if __name__ == "__main__":
    main()
