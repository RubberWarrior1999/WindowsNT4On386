"""Per-RVA counts, exact loaded-module binding, and explicit cold-site states."""
from superopt_v34 import *
from cache_cas_v35 import OUT,atomic_json
import profile_superopt_v34 as profile

def analyze(tag='r1'):
    assert tag in ['r1','r2','r3','r4','r5']
    cfg=OUT/('workload-targets'+('' if tag=='r1' else '-'+tag)+'.txt');label='v35-NTFS-display-386-run'+tag[1:]
    file=OUT/'workload-runtime/reports'/label/'result.json';d=json.loads(file.read_text());assert d['invisible'] and d['private_desktop_never_activated'] and d['bugcheck'][0]=='0x0'
    s=d['expanded_workload'];assert s['marker']=='0x34e0d00d' and s['extra_files']==32 and s['directory_entries']==32 and s['extra_bytes']==430080 and s['extra_hash']==1585756160 and s['screen_rounds']==32 and s['display_reset_status']=='0x0'
    sources=profile.counts(cfg);rows=json.loads(cfg.with_suffix('.json').read_text());totals=collections.defaultdict(lambda:dict(hits=0,attempts=0,mismatch=0,unreadable=0))
    for source in sources:
        for ident,pc,filt,attempts,hits,mismatch,unreadable,contexts,overflow in source['last_complete']['targets']:
            assert pc==rows[ident]['pc'] and attempts==hits+mismatch+unreadable and hits==sum(n for _,n in contexts)+overflow
            for k,v in [('hits',hits),('attempts',attempts),('mismatch',mismatch),('unreadable',unreadable)]:totals[ident][k]+=v
    maps={r['module']:r['base'] for r in d['loaded_kernel_modules']};users={r['module']:r['base'] for r in d['loaded_user_modules']};output=[]
    for n,r in enumerate(rows):
        actual=(maps if r['kernel_global'] else users).get(r['module'].removeprefix('up-'));t=totals[n]
        if r['module']=='ntvdm.exe':actual=next((m['base'] for m in d.get('NTVDM_mapping_observations',[]) if m['base']==r['base']),None)
        matched=actual==r['base']
        status='absent' if actual is None else 'mapping-mismatch' if not matched else 'verified-frequency' if t['hits'] else 'loaded-watched-site-unobserved'
        if r['module']=='ntvdm.exe' and actual is None:status='runtime-byte-matches-without-live-process-binding' if t['hits'] else 'live-process-mapping-not-observed'
        elif matched and not t['hits'] and (t['mismatch'] or t['unreadable']):status='runtime-byte-check-not-verified'
        output.append(dict(r,**t,actual_loaded_base=actual,frequency_eligible=matched and r['preferred_window_matches'],status=status))
    atomic_json(OUT/('frequency-profile-'+tag+'.json'),dict(passed=True,CPU='am386-dx40',targets=output,workload=s,NTVDM_suite=d.get('NTVDM_suite'),sources=sources,source_report=str(file),
        only_complete_published_prefix=True,CR3_not_process_identity=True,physical_walk_not_TLB_fetch_proof=True,Windows_other_CPU_frequencies_not_invented=True))
    for module in ['ntfs.sys','ntoskrnl.exe','up-win32k.sys','gdi32.dll','vga.dll','vga.sys','videoprt.sys']:
        a=[r for r in output if r['module']==module and r['frequency_eligible']];print(module,'positive watched sites',sum(r['hits']>0 for r in a),'entry hits',sum(r['hits'] for r in a if r['kind']=='function-entry'))
    print('DOS result',s['DOS_status'],flush=True)
if __name__=='__main__':analyze(sys.argv[1] if len(sys.argv)>1 else 'r1')
