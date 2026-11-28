"""Independently check provided RES observations in linked CLI reports. Never execute images."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import sys
from diff_imports_cli_workflow import layout
from resource_file_toolchain_tests import decode
from support.synthetic_fixture import image_bytes

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT / "tools"))
from probe_resource_toolchain import pe_resources


def sha(data):return hashlib.sha256(data).hexdigest()


def image_fixture():
    data=bytearray(image_bytes());optional,raw=layout(data);root=raw(0x3000)
    data[root:root+0x200]=bytes(0x200)
    struct.pack_into('<II',data,optional+96+16,0x3000,0x200)
    def directory(at,named,ids):struct.pack_into('<IIHHHH',data,root+at,0,1234,1,2,named,ids)
    def edge(at,name,target):struct.pack_into('<II',data,root+at,name,target)
    directory(0,0,1);edge(16,10,0x80000020)
    directory(0x20,1,2);edge(0x30,0x80000140,0x800000a0);edge(0x38,101,0x80000060);edge(0x40,302,0x80000080)
    for at,target in ((0x60,0xc0),(0x80,0xd0),(0xa0,0xe0)):
        directory(at,0,1);edge(at+16,1033,target)
    struct.pack_into('<H',data,root+0x140,5);data[root+0x142:root+0x14c]='ALPHA'.encode('utf-16-le')
    for offset,rva,payload in ((0xc0,0x3190,b'\x10\x10\x11\x10'),(0xd0,0x3180,b'\x20\x30\x21\x30'),(0xe0,0x31a0,b'\x41\x41\x42\x41')):
        struct.pack_into('<4I',data,root+offset,rva,4,1252,7)
        data[raw(rva):raw(rva)+4]=payload
    return bytes(data)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--cli',required=True,type=Path);args=parser.parse_args()
    recorded=json.loads((ROOT/'tests/fixtures/diff-toolchain/resource-files.json').read_bytes())
    resource=bytes.fromhex(recorded['profiles'][1]['cases'][0]['bytes_hex'])
    pe=image_fixture();expected=decode(resource)
    image_rows={row["key"]:row for row in pe_resources(pe)["rows"]}
    with tempfile.TemporaryDirectory(prefix='diffzilla-resource-input-cli-') as temporary:
        root=Path(temporary);(root/'input').mkdir();res=root/'input/actual.res';manifest=root/'resources.json'
        original,linked=root/'original.exe',root/'linked.exe';original.write_bytes(pe);linked.write_bytes(pe)
        command=[str(args.cli),'diff','-','--mode','linked','--image',str(original),'--rebuilt-exe',str(linked),'--format','json']
        plain=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',timeout=30)
        assert plain.returncode==0,(plain.stdout,plain.stderr)
        baseline=json.loads(plain.stdout);assert baseline['resource_inputs'] is None and not baseline['capabilities']['resource_inputs']
        def run(data=resource,inputs=None,*extra):
            res.write_bytes(data)
            entries=inputs if inputs is not None else [dict(id='actual',path='input/actual.res',sha256=sha(data))]
            document=dict(schema='diffzilla.resource-inputs',schema_version=1,image_sha256=sha(pe),inputs=entries)
            raw=json.dumps(document,ensure_ascii=False).encode('utf-8');manifest.write_bytes(raw)
            process=subprocess.run(command+['--resource-inputs',str(manifest),*extra],capture_output=True,text=True,encoding='utf-8',timeout=30)
            assert process.returncode==0,(process.stdout,process.stderr)
            report=json.loads(process.stdout);evidence=report['resource_inputs'];assert report['capabilities']['resource_inputs']
            assert evidence['schema_version']==1 and evidence['scope']=='provided-res-files'
            assert not evidence['link_selection_established'] and not evidence['masked'] and not evidence['affects_scores']
            assert evidence['capture']['manifest_sha256']==sha(raw) and evidence['capture']['image_sha256']==sha(pe)
            assert report['results']==baseline['results'] and original.read_bytes()==pe and linked.read_bytes()==pe
            return evidence
        same=run();capture=same['capture'];comp=same['comparison']
        assert comp['declared_key_multiset_equal'] and comp['payload_content_equal'] and comp['record_order_compatible']
        assert comp['matched_keys']==3 and comp['equal_payloads']==3 and comp['order_comparisons']==2
        assert capture['image_pinned'] and capture['files'][0]['sha256']==sha(resource)
        native=capture['files'][0]['records']
        assert len(native)==len(expected)==3
        for got,want in zip(native,expected):
            assert [got[k] for k in ('index','offset','header_size','payload_offset','size','key_hex','payload_sha256','data_version','memory_flags','language','version','characteristics','header_extension_size')]==want
        for row in comp['rows']:
            location=row['input'];assert location['input']==0
            assert native[location['record']]['key_hex']==row['key_hex']
            actual_image=image_rows[row['key_hex']]
            assert row['declared_image_rva']==actual_image['rva'] and row['declared_image_size']==actual_image['size']
            assert row['image_payload_state']=='complete' and location['id']=='actual' and location['file_sha256']==sha(resource)
            assert location['offset']==expected[location['record']][1] and location['payload_offset']==expected[location['record']][3]

        changed=bytearray(resource);changed[64]^=1
        different=run(changed)['comparison'];assert different['payload_content_equal'] is False and different['equal_payloads']==2 and different['different_payloads']==1
        assert different['declared_key_multiset_equal'] and different['record_order_compatible']
        metadata=bytearray(resource);struct.pack_into('<I',metadata,48,0x12345678)
        observed=run(metadata);assert observed['comparison']['payload_content_equal'] and observed['capture']['files'][0]['records'][0]['data_version']==0x12345678
        reordered=resource[:32]+resource[68:104]+resource[32:68]+resource[104:]
        order=run(reordered)['comparison'];assert order['payload_content_equal'] and order['declared_key_multiset_equal'] and order['record_order_compatible'] is False
        repeated=run(resource,[dict(id='a',path='input/actual.res'),dict(id='b',path='input/actual.res')])
        assert repeated['capture']['input_count']==2 and repeated['capture']['record_count']==6
        assert repeated['comparison']['declared_key_multiset_equal'] is False and repeated['comparison']['payload_content_equal'] is None
        assert repeated['comparison']['ambiguous_keys']==3 and repeated['comparison']['unknown_payloads']==3
        absent=run(resource,[])['comparison'];assert absent['image_only_keys']==3 and absent['payload_content_equal'] is False
        bounded=run(resource,None,'--row-limit','0')
        assert bounded['capture']['record_count']==3 and not bounded['capture']['files'] and not bounded['capture']['presentation']['rows_complete']
        assert bounded['comparison']['equal_payloads']==3 and not bounded['comparison']['rows']
        run();text_command=command.copy();text_command[text_command.index('json')]='text'
        output=subprocess.run(text_command+['--resource-inputs',str(manifest)],capture_output=True,text=True,encoding='utf-8',timeout=30)
        assert output.returncode==0 and 'Resource inputs: supplied RES observations' in output.stdout
        document=json.loads(manifest.read_bytes());document['inputs'][0]['sha256']='f'*64
        manifest.write_bytes(json.dumps(document).encode('utf-8'))
        refused=subprocess.run(command+['--resource-inputs',str(manifest)],capture_output=True,text=True,encoding='utf-8',timeout=30)
        assert refused.returncode==1 and not refused.stdout and 'hash mismatch' in refused.stderr
        document['inputs'][0]['sha256']=sha(resource);document['image_sha256']='f'*64
        manifest.write_bytes(json.dumps(document).encode('utf-8'))
        refused=subprocess.run(command+['--resource-inputs',str(manifest)],capture_output=True,text=True,encoding='utf-8',timeout=30)
        assert refused.returncode==1 and 'image hash mismatch' in refused.stderr
        wrong_mode=subprocess.run([str(args.cli),'diff','-','--mode','image','--resource-inputs',str(manifest)],capture_output=True,text=True,encoding='utf-8',timeout=30)
        assert wrong_mode.returncode==2 and 'need --mode linked' in wrong_mode.stderr
    print('Resource input CLI oracle: 12 controls passed; raw verdicts unchanged')


if __name__=='__main__':main()
