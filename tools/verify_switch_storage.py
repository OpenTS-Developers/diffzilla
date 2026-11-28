"""Independent proof of reviewed function-owned switch storage.

No exporter is called. Strict v2 and comparison storage are proved by the
v2 verifier; this module keeps the entry point the other verifiers import.
"""
import importlib.util
from pathlib import Path


def v2_verifier():
    spec = importlib.util.spec_from_file_location('verify_switch_storage_v2', Path(__file__).with_name('verify_switch_storage_v2.py'))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def reviewed_switch_storage(v, manifest, tables, sections, image, module):
    return v2_verifier().reviewed_switch_storage_v2(v, manifest, tables, sections, image, module)
