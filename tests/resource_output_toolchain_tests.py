"""Independent RES writer oracle; synthetic compiler outputs remain data only."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import tempfile
from resource_file_toolchain_tests import decode, FACTS, ROOT


def name_from_key(key, at):
    tag = chr(key[at])
    value, = struct.unpack_from('<I', key, at + 1)
    at += 5
    if tag == 'I':
        return 'I' + str(value), at
    assert tag == 'N'
    return 'N' + key[at:at + 2 * value].hex(), at + 2 * value


def records_from_compiler(data):
    records = []
    for row in decode(data):
        key = bytes.fromhex(row[5])
        kind, at = name_from_key(key, 0)
        name, at = name_from_key(key, at)
        language, at = name_from_key(key, at)
        assert at == len(key) and language == 'I' + str(row[9])
        start, size = row[3], row[4]
        extension = data[row[1] + row[2] - row[12]:row[1] + row[2]]
        records.append((kind, name, row[9], row[8], row[7], row[10], row[11], data[start:start + size], extension))
    return records


def encode_name(value):
    if value.startswith('I'):
        return struct.pack('<HH', 65535, int(value[1:]))
    assert value.startswith('N')
    return bytes.fromhex(value[1:]) + b'\0\0'


def reference(records):
    result = bytearray(struct.pack('<IIHHHHIHHII', 0, 32, 65535, 0, 65535, 0, 0, 0, 0, 0, 0))
    for kind, name, language, flags, data_version, version, characteristics, payload, extension in records:
        identifiers = encode_name(kind) + encode_name(name)
        identifiers += bytes((-len(identifiers)) % 4)
        header_size = 8 + len(identifiers) + 16 + len(extension)
        result.extend(struct.pack('<II', len(payload), header_size))
        result.extend(identifiers)
        result.extend(struct.pack('<IHHII', data_version, flags, language, version, characteristics))
        result.extend(extension)
        result.extend(payload)
        result.extend(bytes((-len(result)) % 4))
    return bytes(result)


def run(driver, root, index, records, expected):
    specification, output = root / 'specification.txt', root / (str(index) + '.res')
    lines = ['diffzilla.res-output.probe.v1 ' + str(len(records))]
    for record in records:
        lines.append(' '.join([*map(str, record[:7]), record[7].hex() or '-', record[8].hex() or '-']))
    specification.write_bytes(('\n'.join(lines) + '\n').encode('ascii'))
    result = subprocess.run([str(driver), str(specification), str(output)], capture_output=True,
                            text=True, encoding='utf-8', timeout=30)
    assert result.returncode == 0, (result.stdout, result.stderr)
    actual = output.read_bytes()
    assert actual == expected, (index, actual.hex(), expected.hex())
    assert len(decode(actual)) == len(records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', type=Path, required=True)
    args = parser.parse_args()
    driver = args.driver.resolve()
    facts = json.loads(FACTS.read_bytes())
    compiler_count = 0
    with tempfile.TemporaryDirectory(prefix='diffzilla-res-output-') as temporary:
        root = Path(temporary)
        for profile in facts['profiles']:
            source = ROOT / 'tests/fixtures/diff-toolchain' / (profile['profile'] + '-resources.json')
            assert hashlib.sha256(source.read_bytes()).hexdigest() == profile['observations_sha256']
            observations = json.loads(source.read_bytes())
            for case, observed in zip(profile['cases'], observations['cases'], strict=True):
                data = bytes.fromhex(case['bytes_hex'])
                assert hashlib.sha256(data).hexdigest() == case['res_sha256'] == observed['res_sha256']
                records = records_from_compiler(data)
                assert reference(records) == data
                run(driver, root, compiler_count, records, data)
                compiler_count += 1
        randomizer = random.Random(0x524553)
        names = ['I0', 'I10', 'I65535'] + [
            'N' + s.encode('utf-16le', errors='surrogatepass').hex()
            for s in ('', 'MixedCase', '\u03a9', '\ud800A', '\udc00', 'A\uffff')]
        for case in range(40):
            records = []
            for n in range(case % 9):
                records.append((randomizer.choice(names), randomizer.choice(names), randomizer.randrange(65536),
                                randomizer.randrange(65536), *[randomizer.randrange(2**32) for _ in range(3)],
                                randomizer.randbytes((case + n) % 37), randomizer.randbytes(4 * (n % 3))))
            if records and case % 3 == 0:
                records.append(records[0])
            run(driver, root, compiler_count + case, records, reference(records))
    assert compiler_count == 6
    print('Resource output oracle: six RC captures / three toolchains, 40 authored cases passed')


if __name__ == '__main__':
    main()
