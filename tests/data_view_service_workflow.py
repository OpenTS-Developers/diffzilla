"""Private ordinary Data view read-only preview and atomic draft lifecycle tests; never commits."""
import csv,json,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from service_rpc_workflow import Client

def rows(root,family):
 return [r for p in sorted((root/family).glob('*.csv')) for r in csv.DictReader(p.open(encoding='utf-8'))]
def main():
 service,root=map(pathlib.Path,sys.argv[1:]);project=root/'initialized'/'native';image=root/'initialized'/'original.exe'
 proof=next(r for r in rows(project,'evidence') if r['kind']=='ordinary-data-view-v1')
 detail=json.loads(proof['detail']);detail['dependency_digest']=''
 with Client(service,root) as client:
  capabilities=client.call('service.capabilities')
  assert capabilities['package_format']=='diffzilla-package' and capabilities['package_revision']==2
  assert capabilities['supported_required_features']['ordinary-data-view']==1
  assert 'inspect.data_view_preview' in capabilities['methods']
  opened=client.call('project.open',{'path':str(project),'image':str(image)})
  snap=opened['snapshot']['snapshot'];view=client.call('view.open',{'snapshot':snap})['view']
  draft=client.call('draft.begin',{'snapshot':snap});ctx={k:draft[k] for k in ('draft','generation')}
  before=client.call('draft.info',{'draft':ctx['draft']})
  preview=client.call('inspect.data_view_preview',{'ctx':ctx,'owner_id':'owner','detail':json.dumps(detail)})
  assert preview['ready'] and preview['dependency_digest']==json.loads(proof['detail'])['dependency_digest']
  assert before==client.call('draft.info',{'draft':ctx['draft']})
  assert client.call('inspect.data_view_preview',{'ctx':{'view':view},'owner_id':'owner','detail':json.dumps(detail)})['ready']
  bad=json.loads(json.dumps(detail));bad['views'][0]['byte_offset']='99999999'
  assert not client.call('inspect.data_view_preview',{'ctx':ctx,'owner_id':'owner','detail':json.dumps(bad)})['ready']
  assert before==client.call('draft.info',{'draft':ctx['draft']})
  reply=client.receive(client.send('inspect.data_view_preview',{'ctx':{**ctx,'generation':'0xffff'},'owner_id':'owner','detail':json.dumps(detail)}))
  assert 'error' in reply
  removed=client.call('draft.apply',{**ctx,'description':'Private fixture remove relation','operations':[{'op':'metadata','remove':True,'family':'evidence','id':proof['id']}]})
  # Operation replies embed the exact authoritative updated generation.
  info=client.call('draft.info',{'draft':ctx['draft']});ctx['generation']=info['generation']
  fields={k:proof[k] for k in ('kind','entity','source','record','detail')}
  added=client.call('draft.apply',{**ctx,'description':'Private fixture adopt reviewed relation','operations':[{'op':'metadata','add':True,'family':'evidence','id':proof['id'],'fields':fields}]})
  info=client.call('draft.info',{'draft':ctx['draft']});ctx['generation']=info['generation']
  checked=client.call('draft.check',ctx)
  assert not any(r.get('severity')=='error' for r in checked.get('diagnostics',[])),checked
  undone=client.call('draft.undo',ctx);info=client.call('draft.info',{'draft':ctx['draft']});ctx['generation']=info['generation']
  redone=client.call('draft.redo',ctx);info=client.call('draft.info',{'draft':ctx['draft']});ctx['generation']=info['generation']
  assert client.call('inspect.data_view_preview',{'ctx':ctx,'owner_id':'owner','detail':json.dumps(detail)})['ready']
  client.call('draft.discard',ctx)
 print(json.dumps({'status':'passed','preview_view_and_draft':True,'invalid_preview_no_history_change':True,'generation_guard':True,
   'remove_readopt_undo_redo_check':True,'canonical_commit_performed':False,'capabilities':capabilities['ordinary_data_views']}))
if __name__=='__main__':main()
