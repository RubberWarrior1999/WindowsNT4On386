"""New reviewable cohorts; never overwrite v22 or withdrawn arithmetic v23-A.

Arithmetic is exact-size and exception-filtered. Kernel helper edits are deferred
until the real memory preflight is initialized. Native 486+ retains old bytes.
"""
from arithmetic_lite_v23 import *
import gate_arithmetic_v23 as gate
import late_kernel_v23 as late
from test_arithmetic_v23 import semantic,negative_tests
DEST=ROOT/'optimization-v24'

def arithmetic():
    old=json.loads((OUT/'safe-sites.json').read_text());rows=[r for r in old if r['kind']=='SHL1_ADD']
    proof=json.loads((OUT/'exhaustive/priority-proofs.json').read_text())
    for r in proof['candidates']:
        if r['status']!='approved_static':continue
        q=r['selected'];raw=bytes.fromhex(r['bytes']);new=bytes.fromhex(q['bytes']);assert len(raw)==len(new)<=8
        rows.append(dict(module=r['module'],rva=r['rva'],end_rva=r['rva']+len(raw),bytes=len(raw),original=raw.hex(),replacement=new.hex(),kind='IMUL_SYNTHESIS',old_asm=r['asm'],new_asm=q['asm'],old_cycles_386=r['old_cycles_386'],new_cycles_386=q['core_cycles'],flags_proof=r['flags_proof']))
    for key in sorted({r['module'] for r in rows}):
        source=(OUT/'source'/key).read_bytes();p,d,protected,reach=decode_lite(source)
        rs=[r for r in rows if r['module']==key]
        for r in rs:
            assert p.get_data(r['rva'],r['bytes'])==bytes.fromhex(r['original'])
            bits=['AF'] if r['kind']=='SHL1_ADD' else FLAGS
            fp=flags_dead(d,r['end_rva'],bits,[] if r['kind']=='SHL1_ADD' else ['CF','OF'])
            assert fp['safe'],(key,hex(r['rva']),fp)
            r['flags_proof']=fp
            assert not any(r['rva']<v<r['end_rva'] for v in protected)
    assert len(rows)==230,len(rows)
    return rows

def main():
    DEST.mkdir(exist_ok=True);rows=arithmetic()
    if '--reuse-arithmetic-tests' in sys.argv and (DEST/'arithmetic-sites.json').exists() and json.loads((DEST/'arithmetic-sites.json').read_text())==rows:
        tests=json.loads((DEST/'arithmetic-tests.json').read_text());assert tests['passed'];tests['negative_cases']=negative_tests()
    else:tests=dict(arithmetic_cases=semantic(rows),negative_cases=negative_tests(),passed=True)
    (DEST/'arithmetic-sites.json').write_text(json.dumps(rows,indent=2)+'\n');(DEST/'arithmetic-tests.json').write_text(json.dumps(tests,indent=2)+'\n')
    overlay=json.loads((OUT/'second-pass/overlay.json').read_text());padding=json.loads((OUT/'encodings/padding-audit.json').read_text())
    extra=overlay['patch_records']+[r for s in padding['sites'] if s['status']=='approved_static' for r in s['patch_records']]
    modules=sorted({r['key'] for r in json.loads((OUT/'sources.json').read_text())['modules']}|{r['module'] for r in extra})
    for cohort in ['arithmetic','full']:
        folder=DEST/cohort;folder.mkdir(exist_ok=True);metas=[]
        for key in modules:
            ar=[r for r in rows if r['module']==key];er=[r for r in extra if r['module']==key] if cohort=='full' else []
            original=(OUT/'source'/key).read_bytes();p=pefile.PE(data=original)
            allrs=ar+er;at={}
            for r in allrs:
                for n,b in enumerate(bytes.fromhex(r['replacement'])):
                    address=r['rva']+n;assert address not in at,(cohort,key,hex(address));at[address]=b
                assert p.get_data(r['rva'],r['bytes'])==bytes.fromhex(r['original'])
            source=original;early=ar;lm=None
            if er and key in ['ntoskrnl.exe','ntkrnlmp.exe']:
                source,hook,lm=late.build(key,er);early=ar+[hook]
            else:early=allrs
            admission=''
            if er and key not in ['ntoskrnl.exe','ntkrnlmp.exe']:
                metadata=ROOT/'kernel-386-v20'/((('win32k.sys' if key=='up-win32k.sys' else key))+'.static.json')
                mm=json.loads(metadata.read_text());hh=mm['helpers']
                if 'via_win32k' in hh:
                    h=hh['via_win32k'];admission=f"mov eax,[ebx+{h['anchor_iat_rva']}];sub eax,{h['anchor_export_rva']};call dword ptr [eax+{hh['I386StaticCpuCompatible']}];test eax,eax;jz native;"
                else:admission=f"call dword ptr [ebx+{hh['I386StaticCpuCompatible']}];test eax,eax;jz native;"
            data,m=gate.build(key,early,source_override=source,extra_admission=admission)
            m.update(cohort=cohort,original_v22_sha256=core.sha(original),early_rows=early,late=lm,arithmetic_sites=len(ar),extra_patch_records=len(er),all_target_sites_original_on_disk=True,installed_into_active_VM=False)
            q=pefile.PE(data=data)
            for r in allrs:assert q.get_data(r['rva'],r['bytes'])==bytes.fromhex(r['original'])
            (folder/key).write_bytes(data);(folder/(key+'.json')).write_text(json.dumps(m,indent=2)+'\n');metas.append({k:m[k] for k in ['module','sites','arithmetic_sites','extra_patch_records','original_v22_sha256','output_sha256']})
            print(cohort,key,len(data),len(early),'early',len(er),'extra',flush=True)
        (folder/'manifest.json').write_text(json.dumps(dict(cohort=cohort,modules=metas,experimental=True,runtime_boot_validated=False),indent=2)+'\n')
    print(tests,flush=True)

if __name__=='__main__':main()
