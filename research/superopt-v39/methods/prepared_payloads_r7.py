"""Hash-bound family payload inventory and fail-closed selection reference."""
from common import *
O=R/'native-validation-r7/prepared-payloads'
def profile(family,caps):
 if family==3:return 'strict386'
 if family==4 and {'BSWAP','XADD','CMPXCHG','INVLPG'}<=set(caps):return 'native486'
 if family>=5 and {'BSWAP','XADD','CMPXCHG','INVLPG','CMPXCHG8B'}<=set(caps):return 'original5plus'
 raise ValueError('Unverified CPU capability contract; no payload selected')
def select(entry,family,caps):
 key=profile(family,caps);r=entry['payloads'][key];assert sha(r['path'])==r['sha256'],'Payload identity mismatch';return r
def main():
 O.mkdir(exist_ok=True);source=json.loads((R/'native-restoration-r6/reserved-span.json').read_text())['rows'];partial=json.loads((R/'native-restoration-r6/rpcss-partial.json').read_text());rows=[]
 for r in source:
  e=r.get('experimental') or (partial['experimental'] if r['module']=='rpcss.dll' else None)
  if not e:continue
  paths={'strict386':r['source'],'native486':e['output'],'original5plus':r['native_source']};payloads={k:dict(path=v,sha256=sha(v),file_bytes=Path(v).stat().st_size) for k,v in paths.items()}
  assert payloads['strict386']['sha256']==r['source_sha256'] and payloads['native486']['sha256']==e['output_sha256'] and payloads['original5plus']['sha256']==r['native_sha256']
  rows.append(dict(module=r['module'],restored_sites=e['restored_sites'],payloads=payloads,resident_pointer_selection_cycles_r6_example=39,complete_integration_cycles=None,verified_call_frequency=None,measured_break_even=None,stages_required=['Boot-time family/capability validation','File IO and optional decompression','Exact payload identity verification','PE validation, allocation and relocation','Imports/TLS/entrypoint in the actual component context','Permissions/COW and executable publication','Lifecycle identity and unloading','Instruction/cache synchronization under target CPU contract']))
 assert len(rows)==165 and sum(r['restored_sites'] for r in rows)==1108
 first=rows[0];caps={'BSWAP','XADD','CMPXCHG','INVLPG'}
 assert select(first,3,set())==first['payloads']['strict386'];assert select(first,4,caps)==first['payloads']['native486'];assert select(first,5,caps|{'CMPXCHG8B'})==first['payloads']['original5plus']
 rejected=[]
 for family,features in [(0,set()),(4,set()),(5,caps)]:
  try:profile(family,features)
  except ValueError:rejected.append(family)
 assert rejected==[0,4,5]
 bad=json.loads(json.dumps(first));bad['payloads']['native486']['sha256']='0'*64
 try:select(bad,4,caps);raise RuntimeError('Expected identity rejection')
 except AssertionError:pass
 save(O/'manifest.json',dict(rows=rows,selection_reference_tests_passed=True,source_references_unchanged=True,real_loader_integration=False,complete_cost_measured=False,scope='Per-family payload selection contracts and exact identities; not a new kernel loader or evidence of end-to-end integration cost.',unknown_family_rejected=True,missing_capability_rejected=True,identity_mismatch_rejected=True));print('PAYLOAD CONTRACTS',len(rows),'REGRESSIONS PASS',flush=True)
if __name__=='__main__':main()
