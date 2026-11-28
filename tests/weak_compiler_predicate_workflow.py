"""Cross-check weak compiler fields and exact version admission independently."""
import argparse
import json
import copy
from pathlib import Path
import subprocess
import tempfile
import tomllib

from data_view_compiler_workflow import post_link, v, load
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)

weak = load('verify_weak_externals')
COLUMNS = ('id', 'kind', 'entity', 'source', 'record', 'detail')
# Expectations are fixed independently of the native driver's reported result.
CASES = {prefix + suffix: outcome for prefix in ('weak-', 'ordinary-')
         for suffix, outcome in {'equal': (True, True), 'changed': (True, True),
             'stale-observation': (False, True), 'unknown': (False, True),
             'wrong-value': (False, True), 'unknown-header': (True, True)}.items()}
CASES.update({'absolute-changed': (True, True), 'absolute-stale': (False, True),
              'relative-changed': (True, True), 'relative-stale': (False, True)})
CASES.update({'bad-' + name: (False, False)
              for name in ('scope', 'name-cycle', 'search', 'duplicate', 'version', 'addend')})


def readiness(operation):
    try:
        operation()
    except (AssertionError, ValueError) as error:
        return False, str(error)
    return True, ''


def read_native(native):
    manifest = project_format.derived_manifest(native)
    tables = {family: v.unique(v.rows_at(native, family, True), 'id', family) for family in
              ('symbols', 'contribs', 'relocs', 'evidence', 'fold-groups', 'fold-members', 'fold-emissions', 'comparison-units')}
    tables['sources'] = v.unique(v.fixed_rows(native / 'sources.csv'), 'id', 'sources')
    tables['modules'] = {}
    for path in (native / 'modules').glob('*.toml'):
        row = tomllib.loads(path.read_text(encoding='utf-8'))
        tables['modules'][row['id']] = row
    return manifest, tables


def replay(root):
    native = root / 'native'
    proposal = json.loads((root / 'proposal.json').read_text(encoding='utf-8'))
    expected_private, expected_public = CASES[root.name]
    assert (proposal['expected_ready'], proposal['expected_public']) == CASES[root.name]
    assert (proposal['native_ready'], proposal['native_public']) == CASES[root.name]
    manifest, tables = read_native(native)
    raw = v.Pe(post_link.read_source(root / 'original.exe'))
    package = dict(post_link_patch_set_sha256=proposal['post_link_patch_set_sha256'])
    # Capture the actual admitted base. Install proposed weak rows afterwards;
    # this fixture construction never claims they were admitted by Save.
    image = post_link.compiler_image(v, manifest, package, tables, raw)
    full = dict(tables)
    full['evidence'] = dict(tables['evidence'])
    for cells in proposal['weak_rows']:
        row = dict(zip(COLUMNS, cells, strict=True))
        assert row['id'] not in full['evidence']
        full['evidence'][row['id']] = row
    # The saved base holds no weak rows, so its derived features lack weak-externals; the
    # proposal's rows imply it, exactly as the tool derives features for the full model.
    features = project_format.features_from(
        (row['kind'] for row in full['evidence'].values()),
        'absolute-references' in manifest['required_features'], manifest.get('toolchain', {}).get('compiler'))
    manifest = dict(manifest, required_features=features,
                    schema_version=project_format.schema_from(features, manifest['schema_version'] >= 2))
    public, problem = readiness(lambda: weak.Contracts(v, manifest, full))
    assert public == expected_public, (root.name, 'public', problem)
    if expected_public:
        metadata = weak.Contracts(v, manifest, full)
        assert metadata.byte_basis == 'compiler-pending'
        assert not metadata.original_image_sha256 and not metadata.compiler_patch_set_sha256
        accepted, problem = readiness(lambda: metadata.unit('module', 'module', 'physical'))
        assert not accepted and 'compiler-pending' in problem, problem
        saved_manifest, saved_tables = read_native(root / 'pending')
        saved = weak.Contracts(v, saved_manifest, saved_tables)
        assert saved.byte_basis == 'compiler-pending' and not saved.compiler_patch_set_sha256
        assert saved_tables['relocs'] == tables['relocs'], 'Pending save/history changed original observations or intent'
        if root.name == 'weak-changed':
            assert saved_tables['symbols']['function']['name'] == '_switchRenamed', 'Missing history/save edit'
        saved_ready, problem = readiness(lambda: weak.compiler_contracts(v, saved_manifest, saved_tables, image))
        assert saved_ready == expected_private, (root.name, 'saved compiler facts', problem)
    if proposal['changed']:
        admitted, problem = readiness(lambda: post_link.compiler_image(v, manifest, package, full, raw))
        assert admitted, (root.name, problem)
        # A source capture alone grants no weak field authority; readiness below
        # must still independently reject wrong/unknown words and stale observations.
    if root.name == 'weak-changed':
        for kind in ('weak-reference-v99', 'replicated-definition-v1'):
            unsupported = copy.deepcopy(full)
            row = dict(next(iter(unsupported['evidence'].values())), id='reserved-control', kind=kind)
            unsupported['evidence'][row['id']] = row
            admitted, problem = readiness(lambda: post_link.compiler_image(v, manifest, package, unsupported, raw))
            assert not admitted and 'post-link-proof-basis' in problem, (kind, problem)
    ready, problem = readiness(lambda: weak.compiler_contracts(v, manifest, full, image))
    assert ready == expected_private, (root.name, 'compiler', problem)
    if ready:
        checked = weak.compiler_contracts(v, manifest, full, image)
        assert checked.byte_basis == 'compiler-checked'
        assert checked.original_image_sha256 == manifest['image']['sha256']
        assert checked.compiler_patch_set_sha256 == proposal['post_link_patch_set_sha256']
    if root.name == 'weak-equal':
        accepted, problem = readiness(lambda: weak.compiler_contracts(v, manifest, full, raw))
        assert not accepted and 'verified compiler' in problem, problem
        capture = image.post_link_patch_set_sha256
        try:
            image.post_link_patch_set_sha256 = None
            accepted, problem = readiness(lambda: weak.compiler_contracts(v, manifest, full, image))
            assert not accepted and 'capture identity' in problem, problem
        finally:
            image.post_link_patch_set_sha256 = capture
        wrong = copy.deepcopy(manifest); wrong['image']['sha256'] = '0' * 64
        accepted, problem = readiness(lambda: weak.compiler_contracts(v, wrong, full, image))
        assert not accepted and 'image identity' in problem, problem
        wrong = copy.deepcopy(manifest); wrong['image']['image_size'] += 1
        accepted, problem = readiness(lambda: weak.compiler_contracts(v, wrong, full, image))
        assert not accepted and 'image identity' in problem, problem
    print(root.name + ': native/independent proposal readiness and publication gate checked', flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='diffzilla-weak-proposals-') as directory:
        root = Path(directory) / 'cases'
        result = subprocess.run([str(args.driver.resolve(strict=True)), '--emit', str(root)],
                                capture_output=True, text=True, encoding='utf-8', errors='strict', timeout=90)
        assert result.returncode == 0, (result.stdout, result.stderr)
        cases = sorted(path for path in root.iterdir() if path.is_dir())
        assert {case.name for case in cases} == set(CASES), {case.name for case in cases} ^ set(CASES)
        for case in cases:
            replay(case)


if __name__ == '__main__':
    main()
