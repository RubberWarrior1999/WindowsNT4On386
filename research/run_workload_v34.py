"""Expanded workload with guarded secondary NTFS and source-byte RVA counters."""
from superopt_v34 import *
import profile_superopt_v34 as profile
import unicode_guest_v25 as guest
from verify_runtime_v17 import PresentCapture
import os,struct
RUNTIME=DEST/'workload-runtime';VM=RUNTIME/'vm'

def summary(data):
    r=guest.summary(data)
    if not r.get('kernel_present'):return r
    c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(r['kernel_base'],16);meta=json.loads((ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json').read_text());head=c.base+meta['module_list_rva'];node=c.val(head);seen=set();modules=[]
    while node!=head and node not in seen:
        seen.add(node);length=int.from_bytes(c.read(node+0x2c,2),'little');name=c.read(c.val(node+0x30),length).decode('utf-16-le').lower();modules.append(dict(module=name,base=c.val(node+0x18)));node=c.val(node)
    r['loaded_kernel_modules']=modules
    for process in r.get('processes',[]):
        if process['name'].lower()!='winlogon.exe':continue
        ep=int(process['eprocess'],16);cr3=c.val(ep+0x18)
        try:
            head=c.val(c.val(ep+0x18c)+0xc,cr3)+0xc;node=c.val(head,cr3);seen=set()
            while node!=head and node not in seen:
                seen.add(node);length=int.from_bytes(c.read(node+0x2c,2,cr3),'little');name=c.read(c.val(node+0x30,cr3),length,cr3).decode('utf-16-le').lower();base=c.val(node+0x18,cr3)
                r.setdefault('loaded_user_modules',[]).append(dict(module=name,base=base,CR3=cr3))
                if name=='nt4perf.dll':
                    offset=json.loads(Path(os.environ.get('NT4_ACTIVE_WORKLOAD_META',str(DEST/'workload-lab/workload.json'))).read_text())['state_rva'];values=list(struct.unpack('<32I',c.read(base+offset,128,cr3)))
                    r['expanded_workload']=dict(base=base,CR3=cr3,marker=hex(values[0]),stage=values[1],winerror=values[2],failure_stage=values[3],drive=chr(values[4]) if values[4] else None,
                        format_callbacks=values[6],last_format_callback=values[7],format_done=values[8],format_success=values[9],NTFS_ready=values[10],files_verified=values[11],bytes_written_and_reread=values[12],readback_hash=values[13],graphics_scroll_rounds=values[14],polytext_rounds=values[15],pulse=values[16],geometry=values[20:24])
                node=c.val(node,cr3)
        except (ValueError,struct.error) as e:r['expanded_workload_capture_pending']=str(e)
    return r

def make_config():
    rows=json.loads((DEST/'NT4-profile-targets.json').read_text());p=pefile.PE(str(ROOT/'maxperf-v30/revision2/profile386/full/ntfs.sys'));digest=core.sha((ROOT/'maxperf-v30/revision2/profile386/full/ntfs.sys').read_bytes())
    sites=[0xfba,0x1bcf,p.OPTIONAL_HEADER.AddressOfEntryPoint];relocs=[e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3]
    for base in range(0x80200000,0x80400000,4096):
        for rva in sites:
            data=bytearray(p.get_data(rva,8));delta=(base-p.OPTIONAL_HEADER.ImageBase)&0xffffffff
            for field in relocs:
                if rva<=field and field+4<=rva+len(data):
                    off=field-rva;struct.pack_into('<I',data,off,(struct.unpack_from('<I',data,off)[0]+delta)&0xffffffff)
            rows.append(dict(module='ntfs.sys',rva=rva,pc=base+rva,cr3=0,kind='guarded-NTFS-base-candidate',expected=data.hex(),expected_size=len(data),source_sha256=digest,preferred_window_matches=True,kernel_global=True,base=base,
                candidate_base_only=True,not_a_verified_module_until_post_boot_binding=True))
    cfg=profile.config(DEST/'expanded-profile-targets.txt',rows);return cfg

def exact_config(tag='r2'):
    previous=RUNTIME/'reports'/('v34-expanded-386-run2' if tag=='r3' else 'v34-expanded-386-run1');report=json.loads((previous/'result.json').read_text());maps={r['module']:r['base'] for r in report['loaded_kernel_modules']};rows=[];images={};seen=set()
    for old in json.loads((DEST/'NT4-profile-targets.json').read_text()):
        module=old['module'];base=maps.get(module.removeprefix('up-'),old['base'])
        if module not in images:
            p=pefile.PE(str(ROOT/'maxperf-v30/revision2/profile386/full'/module));images[module]=(p,profile.rebased(p,base))
        p,image=images[module];row=dict(old,base=base,pc=base+old['rva'],expected=image[old['rva']:old['rva']+old['expected_size']].hex())
        if row['pc'] not in seen:rows.append(row);seen.add(row['pc'])
    module='ntfs.sys';base=maps[module];file=ROOT/'maxperf-v30/revision2/profile386/full'/module;p=pefile.PE(str(file));image=profile.rebased(p,base);digest=core.sha(file.read_bytes())
    for old in json.loads((DEST/'inventory.json').read_text())['sites']:
        if old['module']!=module:continue
        for rva,size,kind in [(old['location'],min(len(bytes.fromhex(old['old'])),64),'window-entry'),(old['target_rva'],8,'multiply-site')]:
            pc=base+rva
            if pc in seen:continue
            seen.add(pc);rows.append(dict(module=module,rva=rva,pc=pc,cr3=0,kind=kind,expected=image[rva:rva+size].hex(),expected_size=size,source_sha256=digest,
                preferred_window_matches=p.get_data(old['location'],len(bytes.fromhex(old['old']))).hex()==old['old'],kernel_global=True,base=base))
    # Count the active 386 helper entries using their observed initialized bytes.
    # Such counters are profiling evidence, never proof that a static candidate
    # with different bytes may be patched into this initialized image.
    c=PresentCapture.__new__(PresentCapture);c.data=(previous/'guest-ram.bin').read_bytes();c.base=int(report['kernel_base'],16)
    for row in rows:
        if not row['kernel_global'] or not row['kind'].startswith('helper-'):continue
        try:
            observed=c.read(row['pc'],row['expected_size']);row['previous_initialized_runtime_bytes']=observed.hex();row['expected']=observed.hex();row['expected_from_previous_same_CPU_capture']=True
        except ValueError:pass
    return profile.config(DEST/('expanded-profile-targets-'+tag+'.txt'),rows)

def main():
    tag='r3' if 'r3' in sys.argv else 'r2' if 'r2' in sys.argv else 'r1';second=tag!='r1';label={'r1':'v34-expanded-386-run1','r2':'v34-expanded-386-run2','r3':'v34-expanded-386-run3'}[tag]
    if second:
        from prepare_workload_v34 import put_guest
        variant='r4' if tag=='r3' else 'r3';put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/NT4PERF.DLL',(DEST/('workload-lab/'+variant+'/NT4PERF.DLL')).read_bytes())
        os.environ['NT4_ACTIVE_WORKLOAD_META']=str(DEST/('workload-lab/'+variant+'/workload.json'))
    cfg=exact_config(tag) if second else make_config();profile.RUNTIME=RUNTIME;launch=profile.setup(VM);os.environ['NT4_PROFILE_V32_CFG']=str(cfg);sys.argv=[sys.argv[0],label,'900']
    launch(vm_dir=VM,summary_fn=summary,first_capture_seconds=60,post_logon_seconds=900,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0d00d','0x34e0bad0'],cpu_label='am386-dx40-secondary-NTFS-graphics')
    report=RUNTIME/'reports'/label/'result.json';captured=json.loads(report.read_text());sources=profile.counts(cfg);rows=json.loads(cfg.with_suffix('.json').read_text());maps={r['module']:r['base'] for r in captured.get('loaded_kernel_modules',[])};totals=collections.defaultdict(lambda:dict(hits=0,attempts=0,mismatch=0,unreadable=0,contexts=collections.Counter()))
    usermaps={r['module']:r['base'] for r in captured.get('loaded_user_modules',[])}
    for source in sources:
        for ident,pc,filt,attempts,hits,mismatch,unreadable,contexts,overflow in source['last_complete']['targets']:
            assert pc==rows[ident]['pc'] and hits==sum(n for _,n in contexts)+overflow and attempts==hits+mismatch+unreadable
            q=totals[ident];q['hits']+=hits;q['attempts']+=attempts;q['mismatch']+=mismatch;q['unreadable']+=unreadable;q['contexts'].update(dict(contexts))
    output=[]
    for n,row in enumerate(rows):
        t=totals[n];t['contexts']=[dict(cr3=k,hits=v) for k,v in sorted(t['contexts'].items())];name=row['module'].removeprefix('up-');actual=(maps if row['kernel_global'] else usermaps).get(name);matched=actual==row['base']
        if row.get('candidate_base_only') and not matched:continue
        output.append(dict(row,**t,actual_loaded_base=actual,post_boot_kernel_mapping_matches=matched,frequency_eligible=matched and row['preferred_window_matches'],
            status='absent' if row['kernel_global'] and actual is None else 'mapping-not-bound' if row['kernel_global'] and not matched else 'verified-frequency' if t['hits'] else 'loaded-no-observed-executions'))
    state=captured.get('expanded_workload',{});passed=captured['bugcheck'][0]=='0x0' and state.get('marker')=='0x34e0d00d' and state.get('files_verified')==32 and state.get('graphics_scroll_rounds')==64
    (DEST/('expanded-frequency-profile-'+tag+'.json' if second else 'expanded-frequency-profile.json')).write_text(json.dumps(dict(passed=passed,CPU='am386-dx40',source=sources,targets=output,guest_result=str(report),workload=state,
        original_media_unchanged=True,physical_walk_not_TLB_fetch_proof=True,CR3_is_not_process_lifetime=True,only_complete_published_prefix=True,NTFS_base_candidates_filtered_by_actual_module=True),indent=2)+'\n')
    print('Expanded workload completed',passed,state,flush=True)
if __name__=='__main__':main()
