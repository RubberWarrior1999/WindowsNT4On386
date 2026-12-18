"""Rank byte-attested observations while retaining their lifetime limitations."""
from v47_common import *
from collections import Counter

def main():
    catalog=read(REF/'consumer-catalog.json');bykey={(r['module'],r['rva']):r for r in catalog['rows']}
    results=[]
    for folder in [REF/'windows/am386-dx40-performance-v44-B10',V45/'stability']:
        raw=folder/'reports/longrun/result.json' if folder.name=='stability' else Path(read(REF/'normal-session-r4-boot-2.json')['path'])
        data=read(raw);spec=read(folder/'profile-targets44.json');modules=data.get('all_process_modules',[]);calls=[]
        for group in data['targets43_live']['tables']:
            for row in group['rows']:
                target=spec[row['id']]
                if target['kind']!='consumer-call' or not row['hits']:continue
                c=bykey.get((target['module'],target['rva']));assert c is not None
                source=REF/'consumer-images'/c['module']
                assert sha(source)==c['image_sha256']
                p=pe(source.read_bytes());assert p.get_data(c['rva'],6).hex()==c['bytes']
                bound=[];unknown=[]
                for cr3,hits in row['contexts']:
                    found={(m['module'],m['base']) for m in modules if m['CR3']==cr3 and m['base']<=row['pc']<m['base']+m['SizeOfImage']}
                    item=dict(CR3=cr3,hits=hits,mappings=sorted(found))
                    (bound if found=={(c['module'],c['image_base'])} else unknown).append(item)
                calls.append(dict(module=c['module'],rva=c['rva'],callee=c['callee'],image_sha256=c['image_sha256'],
                    byte_attested_hits=row['hits'],snapshot_bound_hits=sum(x['hits']for x in bound),unknown_contexts=unknown,
                    context_overflow=row['context_overflow'],register_death=c['register_death'],flag_death=c['flag_death'],
                    whole_interval_generation_qualified=False,certified_dynamic_frequency=None,
                    operand_owner_lifetime_and_values_observed=False,eligible_for_specialization=False))
        calls.sort(key=lambda x:x['byte_attested_hits'],reverse=True)
        results.append(dict(raw=str(raw),raw_sha256=sha(raw),calls=calls))
    emit('consumer-priorities.json',dict(cohorts=results,
        priority_metric='byte-attested hits used for investigation only, not certified call frequencies',
        new_consumer_integrations=0,reason='old probe table lacks image lifetime generations and operand ownership/value records'))
    for cohort in results:
        print(Path(cohort['raw']).parent.parent.name,[(x['module'],hex(x['rva']),x['callee'],x['byte_attested_hits'],x['snapshot_bound_hits'])for x in cohort['calls'][:15]],flush=True)

if __name__=='__main__':main()
