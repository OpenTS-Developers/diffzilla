"""Validate portable synthetic RC/LINK observations without historical tools."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import struct
ROOT=Path(__file__).resolve().parents[1]
FILES=('msvc5-resources.json','msvc6-resources.json','msvc2022-resources.json')
def digest(data):return hashlib.sha256(data).hexdigest()
def derive(path):
    raw=path.read_bytes();value=json.loads(raw)
    return dict(schema_version=1,profile=value['profile'],collector_sha256=value['collector_sha256'],observations_sha256=digest(raw),deriver_sha256=digest(Path(__file__).read_bytes()),tools=value['tools'],native_checker_sha256=value['native_checker_sha256'],environment_helper_sha256=value['environment_helper_sha256'],cases=value['cases'],comparison=value['comparison'])
def expected_payloads():
    def ordinal(value):return b'I'+struct.pack('<I',value)
    name='ALPHA'.encode('utf-16-le')
    names=(ordinal(302),ordinal(101),b'N'+struct.pack('<I',5)+name)
    words=((0x3020,0x3021),(0x1010,0x1011),(0x4141,0x4142))
    return {(ordinal(10)+name+ordinal(1033)).hex():digest(struct.pack('<HH',*payload)) for name,payload in zip(names,words)}
def validate(value):
    assert value['schema_version']==1 and value['profile'] in ('msvc5','msvc6','msvc2022')
    for name in ('collector_sha256','observations_sha256','deriver_sha256','native_checker_sha256','environment_helper_sha256'):assert re.fullmatch('[0-9a-f]{64}',value[name])
    for tool in value['tools'].values():assert re.fullmatch('[0-9a-f]{64}',tool['sha256']) and tool['banner']
    left,right=value['cases'];assert [left['label'],right['label']]==['forward','reverse']
    assert left['source_order']==list(reversed(right['source_order']))
    for case in value['cases']:
        for name in ('source_sha256','image_sha256','res_sha256'):assert re.fullmatch('[0-9a-f]{64}',case[name])
        observed=case['resources'];assert observed['directories']==5 and observed['data_entries']==3
        assert len(observed['rows'])==3 and len(set(row['key'] for row in observed['rows']))==3
        assert case['res_order']==[r['key'] for r in sorted(observed['rows'],key=lambda r:r['rva'])]
        for row in observed['rows']:assert row['size']==4 and row['codepage']==0 and row['reserved']==0
        assert {row['key']:row['sha256'] for row in observed['rows']}==expected_payloads()
    assert left['resources']['events']==right['resources']['events']
    assert left['res_order']==list(reversed(right['res_order']))
    assert {r['key']:r['sha256'] for r in left['resources']['rows']}=={r['key']:r['sha256'] for r in right['resources']['rows']}
    assert value['comparison']==dict(resource_set='true',tree_order='true',content='true',start_order='false',layout='false')
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--record',type=Path);parser.add_argument('--out',type=Path);args=parser.parse_args()
    if args.record:
        value=derive(args.record);validate(value);assert args.out;args.out.write_bytes(json.dumps(value,indent=2).encode('utf-8')+b'\n');return
    for file in FILES:
        value=json.loads((ROOT/'tests/fixtures/diff-toolchain'/file).read_bytes());validate(value)
        for change in ('start_order','tree_order','content'):
            wrong=copy.deepcopy(value);wrong['comparison'][change]='unknown'
            try:validate(wrong)
            except AssertionError:pass
            else:raise AssertionError('Corrupt resource observation was accepted')
    print('Resource compiler facts: three toolchains / six resource-only images checked')
if __name__=='__main__':main()
