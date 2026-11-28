"""Private SDK protocol test for the existing versioned ownership preview route."""
import argparse
import asyncio
import json
from pathlib import Path
import subprocess
import tempfile

from mcp_workflow import Host,http_client,call,require
from native_workflow import read_rows


async def exercise(args,root):
    subprocess.run([str(args.native_test),'--fixture',str(root/'case')],check=True)
    native,image=root/'case/native',root/'case/original.exe'
    row=read_rows(next((native/'evidence').glob('*.csv')))[0]
    detail=json.loads(row['detail']);detail['dependency_digest']=''
    host=await Host(args.backend,root).start()
    try:
        async with http_client(host.url,'2026-07-28') as client:
            caps=await call(client,'service.capabilities')
            versions=dict(package_revision=caps['package_revision'],
                          function_comparison_storage_version=caps['supported_required_features']['function-owned-comparison-storage'])
            require(versions==dict(package_revision=2,function_comparison_storage_version=1),
                    'Native/SDK comparison feature advertisement: '+json.dumps(versions,sort_keys=True))
            tools=await client.list_tools(cache_mode='bypass')
            preview=next(t for t in tools.tools if t.name=='diffzilla_inspect_switch_storage_preview')
            require('comparison-storage-v1' in preview.description,'Existing tool advertises its explicit versioned contract')
            project=(await call(client,'project.open',dict(path=str(native),image=str(image))))['project']
            snapshot=(await call(client,'project.pin',dict(project=project)))['snapshot']
            draft=await call(client,'draft.begin',dict(snapshot=snapshot));ctx=dict(draft=draft['draft'],generation=draft['generation'])
            ready=await call(client,'inspect.switch_storage_preview',dict(ctx=ctx,owner_id='function',detail=json.dumps(detail)))
            require(ready['ready'] and json.loads(ready['detail'])['contract']=='function-owned-comparison-storage-v1','SDK canonical physical preview')
            refused=json.loads(json.dumps(detail));refused['uncertainties']['indirect_calls']=[]
            failed=await call(client,'inspect.switch_storage_preview',dict(ctx=ctx,owner_id='function',detail=json.dumps(refused)))
            require(not failed['ready'] and failed['refusals'],'Unlisted runtime site refuses through SDK')
            info=await call(client,'draft.info',dict(draft=draft['draft']));require(info['generation']==draft['generation'],'Preview did not mutate generation')
            operations=[dict(op='metadata',family='sources',id='review-source',add=True,
                             fields=dict(label='Private SDK review',sha256='a'*64,records='1')),
                        dict(op='metadata',family='evidence',id='proof',fields=dict(detail=ready['detail'],source='review-source'))]
            changed=await call(client,'draft.apply',dict(**ctx,operations=operations,description='Private comparison SDK adoption'))
            require(changed['draft']['generation']!=draft['generation'],'SDK atomic ownership adoption')
            reply=await client.call_tool('diffzilla_draft_apply',dict(**ctx,operations=operations,description='Private stale SDK replay'))
            require(reply.is_error and not reply.structured_content['ok'],'SDK stale-generation guard')
    finally:await host.close()
    print('Isolated MCP SDK comparison preview/adoption/refusal/generation/shutdown controls passed')


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--backend',type=Path,required=True);parser.add_argument('--native-test',type=Path,required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='diffzilla-comparison-sdk-') as temp:
        asyncio.run(exercise(args,Path(temp)))
