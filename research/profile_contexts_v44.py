"""CPU-qualified dynamic observations without inventing generation coverage."""
from v44_common import *
from verify_runtime_v17 import PresentCapture
from collections import Counter

def main():
    results=[]
    for f in sorted((OUT/'windows').glob('*-B[23]/windows-result.json')):
        folder=f.parent;r=read(f);spec=read(folder/'profile-targets44.json');modules=r.get('all_process_modules',[]);contexts=Counter();calls=[]
        for group in r['targets43_live']['tables']:
            for row in group['rows']:
                item=spec[row['id']]
                if item['kind']!='consumer-call' or not row['hits']:continue
                bound=[];unknown=[]
                for cr3,hits in row['contexts']:
                    found={(m['module'],m['base'])for m in modules if m['CR3']==cr3 and m['base']<=row['pc']<m['base']+m['SizeOfImage']}
                    if found=={(item['module'],item['preferred_base'])}:bound.append(dict(CR3=cr3,hits=hits))
                    else:unknown.append(dict(CR3=cr3,hits=hits,observed_mappings=sorted(found)))
                calls.append(dict(module=item['module'],rva=item['rva'],callee=item['callee'],image_sha256=item['image_sha256'],raw_byte_attested_hits=row['hits'],snapshot_mapping_bound=bound,unknown_contexts=unknown,context_overflow=row['context_overflow'],birth_qualified=False,whole_interval_certified_frequency=None))
        for g in r['profiler43_live']['groups']:
            for row in g['rows']:
                contexts[(row['PE'],row['VM'],row['cpl'],row['identity_status'])]+=row['UD']
        cap=PresentCapture.__new__(PresentCapture);cap.data=(folder/'reports/run/guest-ram.bin').read_bytes();cap.base=int(r['kernel_base'],16);xchg=[]
        for item in read(OUT/'XCHG-exact-encoding-candidates.json')['rows']:
            candidates=[m for m in r.get('loaded_kernel_modules',[])if m['module']==item['module']]
            for m in candidates:
                at=item['rva'];live_bytes=None;unknown=None
                try:live_bytes=cap.read(m['base']+at,3).hex()
                except (ValueError,AssertionError,struct.error)as e:unknown=str(e)
                hits=sum(x['hits']for g in r['targets43_live']['tables']for x in g['rows']if spec[x['id']].get('canonical_rva')==at and spec[x['id']]['module']==item['module'])
                xchg.append(dict(module=item['module'],rva=at,effective_bytes=live_bytes,unknown=unknown,probe_hits=hits,actual_context_cost_measured=False,all_references_and_code_reads_closed=False))
        results.append(dict(folder=folder.name,caller_probes=calls,privilege_events=[dict(PE=a,VM=b,CPL=c,identity_status=d,UD=n)for (a,b,c,d),n in contexts.items()],XCHG=xchg,coherent_snapshot=True,inspector_faults_are_not_Windows_faults=True))
    emit('dynamic-contexts.json',dict(rows=results,consumer_calls_catalogued=2310,caller_probe_generations_not_recorded=True,qualified_whole_interval_caller_frequencies=0,CPU_modes_explicit=True,exclusive_UD_cycles_measured=False,existing_routes_not_counted_as_new_optimizations=True))

if __name__=='__main__':main()
