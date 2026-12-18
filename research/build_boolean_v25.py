"""Integrate admitted boundary-preserving candidates into the retained full cohort."""
from build_optimization_v24 import *
DEST=ROOT/'boolean-v25'

def main():
    DEST.mkdir(exist_ok=True);ad=json.loads((DEST/'admission.json').read_text());assert json.loads((DEST/'context-tests.json').read_text())['passed'];assert json.loads((DEST/'exception-lab/tests.json').read_text())['passed']
    bench=json.loads((DEST/'bench-boundaries/results.json').read_text());assert bench['passed'] and next(r for r in bench['results'] if r['cpu']=='am386-dx40')['emulated_cycles_saved_per_operation']>0
    arithmetic_rows=json.loads((ROOT/'optimization-v24/arithmetic-sites.json').read_text());overlay=json.loads((OUT/'second-pass/overlay.json').read_text());padding=json.loads((OUT/'encodings/padding-audit.json').read_text());extra=overlay['patch_records']+[r for s in padding['sites'] if s['status']=='approved_static' for r in s['patch_records']]
    boolean=[]
    for r in ad['candidates']:
        a=r['rva']+2;boolean.append(dict(module=r['module'],rva=a,end_rva=a+2,bytes=2,original='668b',replacement='0fb7',kind='BOOLEAN_CONTEXT_PRESERVING_MOVZX',context_rva=r['rva'],original_context=r['original'],replacement_context=r['replacement']))
    folder=DEST/'full';assert not folder.exists(),'Keep previous build intact; choose a new revision directory';folder.mkdir();metas=[]
    for key in sorted({m['module'] for m in json.loads((ROOT/'optimization-v24/full/manifest.json').read_text())['modules']}):
        ar=[r for r in arithmetic_rows if r['module']==key];br=[r for r in boolean if r['module']==key];er=[r for r in extra if r['module']==key];original=(OUT/'source'/key).read_bytes();p=pefile.PE(data=original);allrows=ar+br+er;used=set()
        for row in allrows:
            addresses=set(range(row['rva'],row['end_rva']));assert not used&addresses;used|=addresses;assert p.get_data(row['rva'],row['bytes'])==bytes.fromhex(row['original'])
        source=original;early=ar+br;lm=None
        if er and key in ['ntoskrnl.exe','ntkrnlmp.exe']:source,hook,lm=late.build(key,er);early=early+[hook]
        else:early=allrows
        admission=''
        if er and key not in ['ntoskrnl.exe','ntkrnlmp.exe']:
            path=ROOT/'kernel-386-v20'/((('win32k.sys' if key=='up-win32k.sys' else key))+'.static.json');hh=json.loads(path.read_text())['helpers']
            if 'via_win32k' in hh:
                h=hh['via_win32k'];admission=f"mov eax,[ebx+{h['anchor_iat_rva']}];sub eax,{h['anchor_export_rva']};call dword ptr [eax+{hh['I386StaticCpuCompatible']}];test eax,eax;jz native;"
            else:admission=f"call dword ptr [ebx+{hh['I386StaticCpuCompatible']}];test eax,eax;jz native;"
        data,m=gate.build(key,early,source_override=source,extra_admission=admission);m.update(cohort='boolean-v25-full',original_v22_sha256=core.sha(original),early_rows=early,late=lm,arithmetic_sites=len(ar),boolean_sites=len(br),extra_patch_records=len(er),all_target_sites_original_on_disk=True,installed_into_active_VM=False)
        q=pefile.PE(data=data)
        for row in allrows:assert q.get_data(row['rva'],row['bytes'])==bytes.fromhex(row['original'])
        (folder/key).write_bytes(data);(folder/(key+'.json')).write_text(json.dumps(m,indent=2)+'\n');metas.append({k:m[k] for k in ['module','sites','arithmetic_sites','boolean_sites','extra_patch_records','original_v22_sha256','output_sha256']});print(key,len(br),'Boolean sites integrated',flush=True)
    (DEST/'patch-rows.json').write_text(json.dumps(boolean,indent=2)+'\n');(folder/'manifest.json').write_text(json.dumps(dict(cohort='boolean-v25-full',modules=metas,boolean_sites=len(boolean),aggressive_two_instruction_forms_applied=0,experimental=True,active_VM_modified=False),indent=2)+'\n')

if __name__=='__main__':main()
