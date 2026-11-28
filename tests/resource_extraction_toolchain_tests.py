"""Independent PE-to-RES oracle using pinned synthetic RC record contents."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from resource_file_toolchain_tests import FACTS, PROFILES
from resource_output_toolchain_tests import records_from_compiler, reference


def make_image(records):
    tree = {}
    for n, record in enumerate(records):
        tree.setdefault(record[0], {}).setdefault(record[1], {})['I' + str(record[2])] = n
    metadata = bytearray()
    leaves, routes, lookup = {}, {}, []

    def padding():
        metadata.extend(bytes((-len(metadata)) % 4))

    def order(name):
        return (0, tuple(struct.unpack('<' + 'H' * (len(name[1:]) // 4), bytes.fromhex(name[1:])))) if name[0] == 'N' else (1, int(name[1:]))

    def directory(node, prefix, level):
        padding()
        offset = len(metadata)
        entries = sorted(node, key=order)
        metadata.extend(bytes(16 + 8 * len(entries)))
        struct.pack_into('<IIHHHH', metadata, offset, 0x100 + level, 1234 + level, 1, 2,
                         sum(k[0] == 'N' for k in entries), sum(k[0] == 'I' for k in entries))
        for index, name in enumerate(entries):
            at = offset + 16 + 8 * index
            if name[0] == 'N':
                raw = bytes.fromhex(name[1:])
                name_value = 0x80000000 | len(metadata)
                metadata.extend(struct.pack('<H', len(raw) // 2) + raw)
            else:
                name_value = int(name[1:])
            route = (*prefix, at)
            if level != 2:
                target = 0x80000000 | directory(node[name], route, level + 1)
            else:
                padding()
                target = len(metadata)
                metadata.extend(bytes(16))
                n = node[name]
                leaves[n], routes[n] = target, route
                lookup.append(n)
            struct.pack_into('<II', metadata, at, name_value, target)
        return offset

    assert directory(tree, (), 0) == 0
    locations = {}
    for n, record in enumerate(records):
        padding()
        rva, size, page, reserved = 0x1000 + len(metadata), len(record[7]), 65001 + n, 0xabc000 + n
        struct.pack_into('<IIII', metadata, leaves[n], rva, size, page, reserved)
        locations[n] = (rva, size, page, reserved)
        metadata.extend(record[7])
    raw_size = (len(metadata) + 511) & ~511
    image = bytearray(512 + raw_size)
    image[:2] = b'MZ'
    struct.pack_into('<I', image, 0x3c, 0x80)
    image[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', image, 0x84, 0x14c, 1, 0, 0, 0, 224, 0x102)
    optional = 0x98
    struct.pack_into('<H', image, optional, 0x10b)
    struct.pack_into('<III', image, optional + 28, 0x400000, 0x1000, 0x200)
    struct.pack_into('<II', image, optional + 56, (0x1000 + raw_size + 4095) & ~4095, 0x200)
    struct.pack_into('<I', image, optional + 92, 16)
    struct.pack_into('<II', image, optional + 96 + 16, 0x1000, len(metadata))
    section = optional + 224
    image[section:section + 8] = b'.rsrc\0\0\0'
    struct.pack_into('<IIII', image, section + 8, len(metadata), 0x1000, raw_size, 0x200)
    struct.pack_into('<I', image, section + 36, 0x40000040)
    image[512:512 + len(metadata)] = metadata
    return bytes(image), lookup, locations, routes


def framed(name):
    if name[0] == 'I':
        return b'I' + struct.pack('<I', int(name[1:]))
    raw = bytes.fromhex(name[1:])
    return b'N' + struct.pack('<I', len(raw) // 2) + raw


def check(driver, image, output, records, selected, locations, routes, lookup, basis):
    result = subprocess.run([str(driver), str(image), basis, '0', '0', '0', '48', str(output)],
                            capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert output.read_bytes() == reference([records[n] for n in selected])
    lines = result.stdout.splitlines()
    assert lines[0].split('\t') == ['diffzilla.resource-extraction.probe.v1', hashlib.sha256(image.read_bytes()).hexdigest(), str(len(records)), '0']
    assert len(lines) == len(records) + 1
    for index, n in enumerate(selected):
        fields = lines[index + 1].split('\t')
        assert list(map(int, fields[:7])) == [index, lookup.index(n), *locations[n], 0]
        key = framed(records[n][0]) + framed(records[n][1]) + framed('I' + str(records[n][2]))
        assert fields[7] == key.hex() and fields[8] == hashlib.sha256(records[n][7]).hexdigest()
        assert list(map(int, fields[9:])) == list(routes[n])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--replay-root', type=Path)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    driver = args.driver.resolve()
    count = 0
    facts = json.loads(FACTS.read_bytes())
    if args.replay_root:
        assert args.replay_root.is_absolute() and args.out and args.out.is_absolute()
        args.out.mkdir()
        receipt = dict(schema='diffzilla.resource-extraction.compiler-replay', schema_version=1,
                       collector_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                       extractor_sha256=hashlib.sha256(driver.read_bytes()).hexdigest(),
                       recorded_inputs_sha256=hashlib.sha256(FACTS.read_bytes()).hexdigest(), cases=[])
        for profile, folder in PROFILES:
            recorded = next(p for p in facts['profiles'] if p['profile'] == profile)
            source = args.replay_root / ('resource-output-link-' + folder + '-sealed')
            original = json.loads((source / 'observations.json').read_bytes())
            assert original['profile'] == profile
            for case, expected in zip(recorded['cases'], original['cases'], strict=True):
                assert case['label'] == expected['label']
                raw = bytes.fromhex(case['bytes_hex'])
                assert hashlib.sha256(raw).hexdigest() == case['res_sha256'] == expected['input_sha256']
                image = source / case['label'] / 'probe.dll'
                assert hashlib.sha256(image.read_bytes()).hexdigest() == expected['image_sha256']
                output = args.out / (profile + '-' + case['label'] + '.res')
                result = subprocess.run([str(driver), str(image), 'rva', '0', '0', '0', '48', str(output)],
                                        capture_output=True, text=True, encoding='utf-8', timeout=30)
                assert result.returncode == 0 and output.read_bytes() == raw, (result.stdout, result.stderr)
                lines = result.stdout.splitlines()
                assert lines[0].split('\t') == ['diffzilla.resource-extraction.probe.v1', expected['image_sha256'], '3', '0']
                by_key = {r['key']: r for r in expected['resources']['rows']}
                seen = set()
                for line in lines[1:]:
                    fields = line.split('\t')
                    key = fields[7]
                    row = by_key[key]
                    assert key not in seen and list(map(int, fields[2:7])) == [row[k] for k in ('rva', 'size', 'codepage', 'reserved')] + [0]
                    assert fields[8] == row['sha256']
                    seen.add(key)
                assert seen == set(by_key)
                receipt['cases'].append(dict(profile=profile, label=case['label'], source_sha256=expected['image_sha256'],
                                             res_sha256=hashlib.sha256(output.read_bytes()).hexdigest(),
                                             source_receipt_sha256=hashlib.sha256((source / 'observations.json').read_bytes()).hexdigest(),
                                             native_source_rows=lines))
                count += 1
        assert count == 6
        (args.out / 'observations.json').write_bytes((json.dumps(receipt, indent=2) + '\n').encode('utf-8'))
        print('Resource extraction compiler replay: six actual PE inputs reproduced original RC resource bytes')
        return
    with tempfile.TemporaryDirectory(prefix='diffzilla-resource-extraction-') as temporary:
        root = Path(temporary)
        for profile in facts['profiles']:
            for case in profile['cases']:
                raw = bytes.fromhex(case['bytes_hex'])
                assert hashlib.sha256(raw).hexdigest() == case['res_sha256']
                records = records_from_compiler(raw)
                image_bytes, lookup, locations, routes = make_image(records)
                image = root / (str(count) + '.exe')
                image.write_bytes(image_bytes)
                check(driver, image, root / (str(count) + '-rva.res'), records, list(range(len(records))),
                      locations, routes, lookup, 'rva')
                check(driver, image, root / (str(count) + '-tree.res'), records, lookup,
                      locations, routes, lookup, 'tree')
                count += 1
    assert count == 6
    print('Resource extraction oracle: twelve order/metadata controls over six independent PE inputs passed')


if __name__ == '__main__':
    main()
