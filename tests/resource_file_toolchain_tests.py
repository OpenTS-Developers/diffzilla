"""Independently decode synthetic recorded RES bytes. Never execute resource payloads."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from resource_toolchain_probe_tests import expected_payloads

ROOT = Path(__file__).resolve().parents[1]
PROFILES = (('msvc5', 'vc5'), ('msvc6', 'vc6'), ('msvc2022', 'current'))
FACTS = ROOT / 'tests/fixtures/diff-toolchain/resource-files.json'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    assert data[:32] == struct.pack('<IIHHHHIHHII', 0, 32, 65535, 0, 65535, 0, 0, 0, 0, 0, 0)
    rows, cursor = [], 32
    def identifier(at, end):
        first, = struct.unpack_from('<H', data, at)
        at += 2
        if first == 65535:
            value, = struct.unpack_from('<H', data, at)
            return b'I' + struct.pack('<I', value), at + 2
        units = bytearray()
        while first:
            units.extend(struct.pack('<H', first))
            assert at + 2 <= end
            first, = struct.unpack_from('<H', data, at)
            at += 2
        return b'N' + struct.pack('<I', len(units) // 2) + units, at
    while cursor < len(data):
        size, header = struct.unpack_from('<II', data, cursor)
        assert header >= 28 and not header % 4 and cursor + header + size <= len(data)
        kind, at = identifier(cursor + 8, cursor + header)
        name, at = identifier(at, cursor + header)
        fixed = (at + 3) & ~3
        assert fixed + 16 <= cursor + header
        assert not any(data[at:fixed])
        version, flags, language, resource_version, characteristics = struct.unpack_from('<IHHII', data, fixed)
        begin, end = cursor + header, cursor + header + size
        key = kind + name + b'I' + struct.pack('<I', language)
        rows.append([len(rows), cursor, header, begin, size, key.hex(), sha(data[begin:end]),
                     version, flags, language, resource_version, characteristics, cursor + header - fixed - 16])
        cursor = (end + 3) & ~3
        assert not any(data[end:cursor])
    assert cursor == len(data)
    return rows


def record(root, output):
    facts = dict(schema_version=1, profiles=[])
    for profile, directory in PROFILES:
        source = ROOT / 'tests/fixtures/diff-toolchain' / (profile + '-resources.json')
        observations = json.loads(source.read_bytes())
        value = dict(profile=profile, observations_sha256=sha(source.read_bytes()), cases=[])
        for case in observations['cases']:
            data = (root / ('resource-probe-' + directory + '-final') / case['label'] / 'probe.res').read_bytes()
            assert sha(data) == case['res_sha256']
            value['cases'].append(dict(label=case['label'], source_sha256=case['source_sha256'],
                                       res_sha256=case['res_sha256'], bytes_hex=data.hex()))
        facts['profiles'].append(value)
    output.write_bytes((json.dumps(facts, indent=2) + '\n').encode('utf-8'))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--record-root', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--driver', type=Path)
    args = parser.parse_args()
    if args.record_root:
        assert args.output
        record(args.record_root, args.output)
        return
    assert args.driver
    facts = json.loads(FACTS.read_bytes())
    assert facts['schema_version'] == 1 and [p['profile'] for p in facts['profiles']] == [p for p, _ in PROFILES]
    count = 0
    with tempfile.TemporaryDirectory(prefix='diffzilla-res-oracle-') as temporary:
        root = Path(temporary)
        for profile in facts['profiles']:
            source = ROOT / 'tests/fixtures/diff-toolchain' / (profile['profile'] + '-resources.json')
            observations = json.loads(source.read_bytes())
            assert profile['observations_sha256'] == sha(source.read_bytes())
            assert [c['label'] for c in profile['cases']] == ['forward', 'reverse']
            for case, observed in zip(profile['cases'], observations['cases']):
                data = bytes.fromhex(case['bytes_hex'])
                assert len(data) <= 4096 and sha(data) == case['res_sha256'] == observed['res_sha256']
                assert case['source_sha256'] == observed['source_sha256']
                rows = decode(data)
                assert [row[5] for row in rows] == observed['res_order']
                assert {row[5]:row[6] for row in rows} == expected_payloads()
                assert all(row[4] == 4 and row[7:] == [0, 0x30, 1033, 0, 0, 0] for row in rows)
                resource, expected = root / 'probe.res', root / 'expected.tsv'
                resource.write_bytes(data)
                header = 'diffzilla.resource-file.probe.v1\t' + sha(data) + '\t' + str(len(rows))
                expected.write_bytes((header + '\n' + '\n'.join('\t'.join(map(str, row)) for row in rows) + '\n').encode('utf-8'))
                result = subprocess.run([str(args.driver), str(resource), str(expected)], capture_output=True,
                                        text=True, encoding='utf-8', timeout=30)
                assert result.returncode == 0, (result.stdout, result.stderr)
                count += 1
    print(f'Resource file compiler oracle: {count} recorded RES inputs / three toolchains checked')


if __name__ == '__main__':
    main()
