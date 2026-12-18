"""Separate experimental profiles. Never modifies a released or active image."""
from build_optimization_v24 import *
import maxperf_gate_v30 as fastgate
from boolean_v24 import prove
DEST=ROOT/'maxperf-v30'
if '--revision2' in sys.argv:DEST=DEST/'revision2'

def aggressive_rows():
    ad=json.loads((ROOT/'boolean-v25/admission.json').read_text());rows=[]
    for r in ad['candidates']:
        old,new=bytes.fromhex(r['original']),bytes.fromhex(r['original_aggressive_rewrite']);proof=prove(old,new)
        assert proof and set(proof['flags_requiring_kill'])<={'AF'}
        rows.append(dict(module=r['module'],rva=r['rva'],end_rva=r['end_rva'],bytes=8,original=old.hex(),replacement=new.hex(),kind='MAXPERF_REGISTER_MASK_FUSION',proof=proof,accepted_debug_difference='3 old instructions become 2; internal TF/BP contexts differ, final full state preserved',source_sha256=r['source_sha256']))
    assert len(rows)==86
    return rows

def main():
    DEST.mkdir(exist_ok=True);br=aggressive_rows();(DEST/'boolean-rows.json').write_text(json.dumps(br,indent=2)+'\n')
    ar=json.loads((ROOT/'optimization-v24/arithmetic-sites.json').read_text());overlay=json.loads((OUT/'second-pass/overlay.json').read_text());padding=json.loads((OUT/'encodings/padding-audit.json').read_text());extra=overlay['patch_records']+[r for s in padding['sites'] if s['status']=='approved_static' for r in s['patch_records']];keys=[x['module'] for x in json.loads((ROOT/'boolean-v25/full/manifest.json').read_text())['modules']]
    for profile in ['386','486']:
        folder=DEST/('profile'+profile)/'full';assert not folder.exists(),'Preserve prior experiment; select a new revision';folder.mkdir(parents=True);fastgate.PROFILE=profile;metas=[]
        for key in keys:
            original=(OUT/'source'/key).read_bytes();p=pefile.PE(data=original);aa=[r for r in ar if r['module']==key] if profile=='386' else [];bb=[r for r in br if r['module']==key];ee=[r for r in extra if r['module']==key] if profile=='386' else [];used=set()
            for r in aa+bb+ee:
                addresses=set(range(r['rva'],r['end_rva']));assert not used&addresses,(key,r['rva']);used|=addresses;assert p.get_data(r['rva'],r['bytes'])==bytes.fromhex(r['original'])
            source=original;early=aa+bb;lm=None
            if ee and key in ['ntoskrnl.exe','ntkrnlmp.exe']:source,hook,lm=late.build(key,ee);early=early+[hook]
            else:early+=ee
            extra_admission=''
            if ee and key not in ['ntoskrnl.exe','ntkrnlmp.exe']:
                hh=json.loads((ROOT/'kernel-386-v20'/((('win32k.sys' if key=='up-win32k.sys' else key))+'.static.json')).read_text())['helpers']
                if 'via_win32k' in hh:
                    h=hh['via_win32k'];extra_admission=f"mov eax,[ebx+{h['anchor_iat_rva']}];sub eax,{h['anchor_export_rva']};call dword ptr [eax+{hh['I386StaticCpuCompatible']}];test eax,eax;jz native;"
                else:extra_admission=f"call dword ptr [ebx+{hh['I386StaticCpuCompatible']}];test eax,eax;jz native;"
            data,m=fastgate.build(key,early,source_override=source,extra_admission=extra_admission)
            m.update(cohort='maxperf-v30-profile'+profile,profile=profile,original_v22_sha256=core.sha(original),early_rows=early,late=lm,arithmetic_sites=len(aa),boolean_sites=len(bb),extra_patch_records=len(ee),all_target_sites_original_on_disk=True,installed_into_active_VM=False,initialization_mutex=True,user_restore_failure='terminate current process; never publish ready with failed restoration',kernel_WP_guard=profile=='486' and key not in fastgate.USER and bool(early),experimental=True,cpu_selection='Explicit '+profile+' profile; family checked once at initialization, flags/registers restored; known CPUID higher families retain original target bytes')
            q=pefile.PE(data=data)
            for r in aa+bb+ee:assert q.get_data(r['rva'],r['bytes'])==bytes.fromhex(r['original'])
            (folder/key).write_bytes(data);(folder/(key+'.json')).write_text(json.dumps(m,indent=2)+'\n');metas.append(m);print(profile,key,len(bb),'fusions',flush=True)
        (folder/'manifest.json').write_text(json.dumps(dict(cohort='maxperf-v30-profile'+profile,modules=[{k:m.get(k) for k in ['module','profile','sites','arithmetic_sites','boolean_sites','extra_patch_records','output_sha256','source_sha256','kernel_WP_guard']} for m in metas],fusions=86,active_ISO_modified=False,experimental=True,promotion=False,CPU_policy='Explicit profile386 or profile486. Known CPUID families outside the selected family stay original; legacy AC-writable/no-CPUID case is an opt-in 486-compatible assumption and is not certification of unidentified later clones.'),indent=2)+'\n')
if __name__=='__main__':main()
