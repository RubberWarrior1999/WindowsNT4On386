"""Rebind current PE activation tables, including changed historical WIN32K coordinates."""
from paths import *
from audit_current_initializers_v58 import parse_table
from scan import sections
import itertools
class View:
    """Read-only mapping for two *predicted* kernel stages. Never overlay missing RAM."""
    def __init__(self,buf):
        self.buf=buf
    def read(self,a,n):
        assert B<=a<=a+n<=B+len(self.buf)
        return self.buf[a-B:a-B+n]

def stages(nt,late,snapshots):
    d=read(HIST[MODULES[0]])
    slots={r['items'][0]:r for r in d['windows'] if r['items']}
    items={r['rva']:r for r in d['items']}
    code=nt.get_memory_mapped_image()
    sim=bytearray(code)
    for r in late:
        a=r['target_RVA']; z=r['size']
        if a!=0xf2e48:assert sim[a:a+z].hex()==r['reference']
        sim[a:a+z]=bytes.fromhex(r['replacement'])
    after=bytes(sim)
    cohorts={(r['module'],r['original_instruction_RVA']):r for r in read(PROFILE)['rows'] if r['original_instruction_RVA'] is not None}
    rows=[]
    for op in d['operations']:
        a=op['rva'];w=slots[a];p=cohorts.get((MODULES[0],a))
        paths=[trace(View(buf),MODULES[0],B,d,items[a],op,w,p) for buf in (code,after)]
        original,post=paths
        assert all(x['status']=='bounded fallback' for x in paths)
        assert original['guard']
        assert post['guard']==(op['operation']=='invlpg')
        resident_links=[]
        for label,cap,bases in snapshots:
            actual=trace(cap,MODULES[0],B,d,items[a],op,w,p)
            if actual['status']=='bounded fallback':
                assert actual['prefix_and_body_sha256']==post['prefix_and_body_sha256']
                resident_links.append(label)
        rows.append(dict(site=a,op=op['operation'],guard_disk=original['guard'],guard_predicted_late=post['guard'],
            site_section=next(s for z,u,s in sections(nt) if z<=a<u),
            sha256_disk_path=original['prefix_and_body_sha256'],sha256_predicted_late_path=post['prefix_and_body_sha256'],
            complete_resident_matches=resident_links,phase0_entries=p['entries_by_phase'].get('0',0) if p else 0))
    assert len(rows)==148
    return rows

def read_rows(img,tab,base,snapshots,late):
    counts=Counter();rows=[];intervals=[]
    for r in tab:
        at=r['target_RVA'];n=r['size']
        assert not any(q<at+n and at<q+z for q,z in intervals)
        intervals.append((at,n))
        raw=img.get_data(at,n).hex()
        if late:
            if at==0xf2e48:assert raw=='e903900000' and r['replacement']=='5f5e5b89ec'
            else:assert raw==r['reference']
        else:assert raw==r['replacement']
        ram={}
        for label,cap,bases in snapshots:
            try:val=cap.read(base+at,n).hex()
            except ValueError:val=None
            ram[label]=val
            if val is not None:
                if not late and at==0xf2e48:assert val=='5f5e5b89ec'
                else:assert val==r['replacement'],(hex(at),val,r)
        mode='/'.join('absent' if not val else 'expected' if val==r['replacement'] else 'self-restored' for val in ram.values())
        counts[mode]+=1
        rows.append(dict(**r,disk=raw,RAM=ram))
    return dict(count=len(tab),status_counts=dict(counts),targets=rows)

def lock_table(img,h,active,early,snapshots):
    b=img.OPTIONAL_HEADER.ImageBase; ld=img.OPTIONAL_HEADER.DATA_DIRECTORY[10]
    pointer=ld.VirtualAddress+32
    rva=img.DIRECTORY_ENTRY_LOAD_CONFIG.struct.LockPrefixTable-b
    assert pointer==0x11c620 and rva==0x1282d4 and ld.Size>=36 and b==0xa0000000
    entries=[r['new_rva'] for r in h['lock_prefix_table']]
    assert len(entries)==6 and struct.unpack('<7I',img.get_data(rva,28))==tuple([b+x for x in entries]+[0])
    fields=[pointer]+[rva+4*i for i in range(6)]
    relocations=[(e.rva,e.type) for group in img.DIRECTORY_ENTRY_BASERELOC for e in group.entries if e.type]
    assert all((p,3) in relocations for p in fields)
    for _,cap,bases in snapshots:
        assert cap.val(b+pointer)==b+rva and cap.read(b+rva,28)==img.get_data(rva,28)
    cohort={r['original_instruction_RVA']:r for r in read(PROFILE)['rows'] if r['module']=='win32k.sys'}
    rows=[]
    for ref in h['lock_prefix_table']:
        site=ref['original_rva']+1;slot=ref['new_rva']
        w=next(w for w in h['windows'] if site in w['items'])
        op=next(o for o in h['operations'] if o['rva']==site)
        assert op['operation']=='cmpxchg'
        start=w['start'];stub=op['stub_rva']
        assert img.get_data(slot,1)==b'\x90'
        paths=[]
        for _,cap,bases in snapshots:
            assert cap.read(b+slot,6)==img.get_data(slot,6)
            assert cap.read(b+start,5)==img.get_data(start,5)
            _,n,m,o=op_at(cap,b,start); assert m=='jmp' and n==5
            target=int(o,0)
            if slot!=site-1:
                assert slot==target and start==site-1 and stub==slot+1
                _,n,m,o=op_at(cap,b,slot+1);assert n==5 and m=='jmp'
                dest=int(o,0)
            else:dest=target
            assert cap.read(b+dest,5)==bytes.fromhex('9cfa6089e5')
            if site in cohort:assert dest==cohort[site]['current_prefix_RVA']
            paths.append([start,target,slot+1,dest] if target==slot else [slot,start,dest])
        assert len(set(tuple(path) for path in paths))==1
        prev=next(r for r in early if r['kind']=='SOURCE_DISPATCH_BYPASS' and r['rva']==site)
        current=[r for r in active if start<=r['target_RVA']<start+5]
        assert len(current)==int(site-1==slot)
        assert not [e for e,t in relocations if e<start+5 and start<e+4]
        rows.append(dict(site=site,slot=slot,window_start=start,slot_moved=site-1!=slot,selector_prefix=dest,
            current_path=paths[0],old_source_patch_RVA=prev['rva'],actual_source_record=current,
            observed_helper_entries_v57=cohort[site]['observed_helper_entries'] if site in cohort else 0))
    return dict(load_config_RVA=ld.VirtualAddress,pointer_RVA=pointer,table_RVA=rva,highlow_verified=fields,
        exact_table_disk_and_both_RAM=True,rows=rows,no_overlap_source_E9_with_PE_relocations=True,
        no_MP_or_other_loader_guarantee=True,no_new_dispatch_change_or_candidate_test=True)

def main():
    snapshots=[(name,*snapshot(path,sh))for name,path,sh in [('v58',META,FILE_HASH),('v57',DRIVER,read(PROFILE)['RAM_sha256'])]]
    hashes=[DEST/'activation.py',DEST/'paths.py',DEST/'paths.json',ROOT/'audit_current_initializers_v58.py',ACTIVATION,PROFILE]
    results=[];paths=[]
    for name in MODULES:
        f=ROOT/'performance-v44/sources'/name;hist=ROOT/f'boolean-v25/full/{name}.json'
        hashes.extend([f,hist,HIST[name]])
        h=read(HIST[name]);old=read(hist);p=pe(f.read_bytes())
        assert sha(f)==next(r['sha256'] for r in read(PROVIDERS)['providers']if r['module']==name)
        base=next(r['loaded_base'] for r in read(PROVIDERS)['providers'] if r['module']==name)
        assert all(bases[name]==base for _,cap,bases in snapshots)
        assert p.OPTIONAL_HEADER.AddressOfEntryPoint==old['original_entry_rva']!=old['entry_rva']
        if p.OPTIONAL_HEADER.ImageBase!=base:p.relocate_image(base)
        table=parse_table(p,old['table_rva'])['rows']
        assert all(cap.read(base+old['state_rva'],12)==b'\0'*12 for _,cap,_ in snapshots)
        prev={r['rva']for r in old['early_rows']};actual={r['target_RVA']for r in table}
        it=dict(module=name,base=base,PE_entry=p.OPTIONAL_HEADER.AddressOfEntryPoint,
            historical_early_entry=old['entry_rva'],early_state_RVA=old['state_rva'],both_early_state12_zero=True,
            current_only_RVAs=sorted(actual-prev),historical_only_RVAs=sorted(prev-actual),
            historical_early_records=len(prev),early=read_rows(p,table,base,snapshots,False))
        print(name,'old',len(prev),'actual',len(table),'old only',len(prev-actual),'current only',len(actual-prev),it['early']['status_counts'],flush=True)
        if name=='win32k.sys':it['lock_table']=lock_table(p,h,table,old['early_rows'],snapshots)
        if name=='ntoskrnl.exe':
            late=old['late'];t=parse_table(p,late['table_rva'])['rows'];init=read(ACTIVATION)
            assert table==init['early_table']['rows'] and t==init['late_table']['rows']
            assert all(cap.val(base+late['state_rva'])==1 and cap.val(base+late['state_rva']+8)==len(t)for _,cap,_ in snapshots)
            it['late']=read_rows(p,t,base,snapshots,True)
            print(name,'late',it['late']['status_counts'],flush=True)
            paths=stages(p,t,snapshots)
            print('stages',Counter((r['op'],len(r['complete_resident_matches']))for r in paths),flush=True)
        results.append(it)
    output('activation.json',dict(hashes={str(f.relative_to(ROOT)):sha(f) for f in hashes},
        scope='First RAM is v58 and second v57. Historical v25 addresses are hints. Tables parsed from the currently installed disk file. All calculations offline. No inference of actual activation epoch or identity of absent RAM.',
        providers=results,predicted_NTOS_paths=paths))
if __name__=='__main__':main()

