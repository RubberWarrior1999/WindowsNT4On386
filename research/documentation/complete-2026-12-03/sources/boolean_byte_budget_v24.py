"""Non-overlapping byte budgets, split at memory/fault boundaries.

Function ownership is a hint from call/export roots, never a license to pool
discontiguous holes. No code is packed or moved by this audit.
"""
from boolean_v24 import *
import bisect
DEST=ROOT/'boolean-v24'

def schedule(rows):
    rows=sorted(rows,key=lambda r:(r['end_rva'],r['rva'],r['new_bytes']));ends=[r['end_rva'] for r in rows];dp=[(0,[])]
    for n,r in enumerate(rows):
        previous=bisect.bisect_right(ends,r['rva'],0,n);score,selection=dp[previous];option=(score+r['bytes_saved'],selection+[r])
        dp.append(option if option[0]>dp[-1][0] else dp[-1])
    return dp[-1][1]

def main():
    reference=ROOT/'reports/optim-v24-base386-run1/result.json';profiles=json.loads(reference.read_text()).get('execution_profiles',[]) if reference.exists() else []
    weights={x['name']:{b['rva']:b['count'] for b in x.get('buckets',[])} for x in profiles if x['create_status']=='0x0' and x['start_status']=='0x0' and x['stop_status']=='0x0'}
    output=[];summary=[]
    for source in sorted((OUT/'source').glob('*')):
        key=source.name;paths=[DEST/(key+'.json'),DEST/'advanced'/(key+'.json')];allrows=[];seen=set()
        for path in paths:
            if not path.exists():continue
            for r in json.loads(path.read_text())['candidates']:
                ident=(r['rva'],r['end_rva'],r['new_bytes'])
                if r['status']=='value_and_flags_qualified' and ident not in seen:seen.add(ident);allrows.append(r)
        if not allrows:continue
        p,d,protected,reach=decode_lite(source.read_bytes());leaders=set(protected);functions={p.OPTIONAL_HEADER.AddressOfEntryPoint}
        if hasattr(p,'DIRECTORY_ENTRY_EXPORT'):functions.update(x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if not x.forwarder)
        for pc,(size,m,o) in d.ins.items():
            if m.startswith(('j','loop','ret')) or m=='call':leaders.add(pc+size)
            if m=='call':
                try:functions.add(int(o,16))
                except ValueError:pass
        functions=sorted(functions);region=block=0;previous=None;locations={};regionends={}
        for pc,(size,m,o) in sorted(d.ins.items()):
            if previous!=pc or pc in leaders:block=region=pc
            locations[pc]=(block,region);regionends[region]=pc+size;previous=pc+size
            if m not in OPS or '[' in o:region=pc+size
        groups=collections.defaultdict(list);hot=[]
        for r in allrows:
            block,region=locations[r['rva']];name=key.removeprefix('up-');samples=sum(count for bucket,count in ({} if key in ['win32k.sys','ntkrnlmp.exe'] else weights.get(name,{})).items() if bucket<r['end_rva'] and bucket+16>r['rva'])
            q=dict(r);q['profile_bucket_samples']=samples;q['profile_is_exact_instruction_count']=False
            if samples:hot.append(q)
            groups[(block,region)].append(q)
        modules=[]
        for (block,region),rows in sorted(groups.items()):
            selected=schedule(rows);hint=functions[max(0,bisect.bisect_right(functions,region)-1)]
            item=dict(module=key,basic_block_rva=block,fault_safe_region_rva=region,region_end_rva=regionends[region],function_root_hint=hint,candidates=len(rows),nonoverlapping_selected=selected,potential_bytes_recovered=sum(x['bytes_saved'] for x in selected),actually_reclaimed_bytes=0,actually_reused_bytes=0,relocated_instructions=0,cross_fault_boundary_pooling=False)
            output.append(item);modules.append(item)
        summary.append(dict(module=key,qualified_unique_windows=len(allrows),fault_regions_with_candidates=len(modules),nonoverlap_potential_bytes=sum(x['potential_bytes_recovered'] for x in modules),positive_16byte_profile_buckets_candidates=len(hot),hot_candidates=sorted(hot,key=lambda x:-x['profile_bucket_samples'])[:12],actually_reclaimed_bytes=0,release_status='code identity, computed entries, exact layout and exception proof outstanding'))
    result=dict(modules=summary,regions=output,arithmetic_same_size_bytes_freed=0,exact_length_encoding_padding_bytes_freed=0,Boolean_installed=0,function_budgets_are_discontiguous_upper_bounds=True,allocation_priority=['BSWAP','XADD','CMPXCHG','CMPXCHG8B only after first three','INVLPG only after first three'],no_cross_fault_or_lifetime_reuse=True,profile_reference=str(reference),profile_bucket_width=16,limits='Potential bytes count a maximum non-overlapping selection per fault-safe basic-block region. They are NOT free holes or a distributable patch. Bytes cannot be pooled across unchanged fault PCs or unresolved/shared entries. Embedded executable-section data remains a code-identity release blocker even if rooted by the static decoder.')
    (DEST/'byte-budgets.json').write_text(json.dumps(result,indent=2)+'\n');print({x['module']:(x['nonoverlap_potential_bytes'],x['positive_16byte_profile_buckets_candidates']) for x in summary},flush=True)

if __name__=='__main__':main()
