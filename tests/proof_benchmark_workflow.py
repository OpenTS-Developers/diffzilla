"""Guarded private proof benchmark, publication and independent export checks."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import verify_export as verifier
from preview_existing_proof_refresh import inventory


def invoke(command, success=True):
    result = subprocess.run([str(x) for x in command], capture_output=True, text=True, timeout=120)
    if (result.returncode == 0) != success:
        raise AssertionError(result.stdout + result.stderr)
    return result


def run(args, root):
    fixture = root / 'fixture'
    invoke([args.driver, '--reproof-export', fixture])
    project, image = fixture / 'project', fixture / 'image.exe'
    before = inventory(project)
    digest = verifier.project_digest(project)
    roots = []
    for path in (project / 'evidence').glob('*.csv'):
        for row in csv.DictReader(path.open(encoding='utf-8', newline='')):
            if row['kind'] != 'function-owned-switch-storage-v2':
                continue
            detail = json.loads(row['detail'])
            detail['dependency_digest'] = ''
            roots.append(dict(owner_id=row['entity'], evidence_id=row['id'], detail=json.dumps(detail)))
    assert len(roots) == 2
    request = dict(expected_input_digest=digest, roots=roots, groups=2,
                   prerequisite_operations=[dict(op='symbol', id=x['owner_id'], name='benchmark_' + x['owner_id']) for x in roots])
    path = root / 'request.json'
    path.write_text(json.dumps(request), encoding='utf-8')
    command = [sys.executable, '-B', ROOT / 'tools/run_proof_benchmark.py', '--benchmark', args.benchmark,
               '--benchmark-sha256', hashlib.sha256(args.benchmark.read_bytes()).hexdigest(),
               '--project', project, '--image', image, '--image-sha256', hashlib.sha256(image.read_bytes()).hexdigest(),
               '--request', path, '--digest', digest]
    dry, published = root / 'dry', root / 'published'
    invoke([*command, '--output', dry])
    assert inventory(dry / 'native') == before == inventory(project)
    invoke([*command, '--output', published, '--commit'])
    receipt = json.loads((published / 'receipt.json').read_text())
    assert receipt['source_unchanged'] and receipt['commit_requested'] and receipt['exit_code'] == 0
    events = [json.loads(line) for line in (published / 'phases.jsonl').read_text().splitlines()]
    committed = next(x['result'] for x in events if x['event'] == 'commit_result')
    status = next(x['result'] for x in events if x['event'] == 'operation_status')
    assert committed['committed'] and status == committed
    assert verifier.project_digest(published / 'native') == committed['after_digest']
    assert any(x.get('phase') == 'reproof.switch.released' for x in events)
    exported = root / 'export'
    invoke([args.cli, 'export', published / 'native', '--module', 'module', '--image', image, '--out', exported])
    verifier.verify(published / 'native', exported, image, 'module')
    invoke([*command, '--output', published, '--commit'], success=False)
    # The runner and native harness both fence the digest. A stale request with
    # a matching CLI guard still cannot reach draft construction/publication.
    request['expected_input_digest'] = '0' * 64
    path.write_text(json.dumps(request), encoding='utf-8')
    stale = root / 'stale'
    bad = [*command]
    bad[bad.index('--digest') + 1] = '0' * 64
    invoke([*bad, '--output', stale, '--commit'], success=False)
    assert inventory(stale / 'native') == before == inventory(project)
    assert 'Benchmark input digest differs' in (stale / 'stderr.txt').read_text()
    print('Proof benchmark private copy, two groups, exact publication/status, stale guard and independent export passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('benchmark', 'driver', 'cli'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='diffzilla-proof-benchmark-') as directory:
        run(args, Path(directory))
