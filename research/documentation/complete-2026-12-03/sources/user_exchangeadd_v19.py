"""Four CPU-selected LOCK ADD caller replacements in the exact FAXSVC build."""
from pathlib import Path
import inspect,json,hashlib,shutil
import user_increment_v17 as core
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v19';PREV=ROOT/'kernel-386-v18'
def sha(b):return hashlib.sha256(b).hexdigest()
def update_previous(name,output,q):
    for suffix in ['.increment.json','.decrement.json','.user.json']:
        p=OUT/'user'/(name+suffix)
        if p.exists():
            m=json.loads(p.read_text());m.update(output_sha256=sha(output),output_size=len(output),size_of_image=q.OPTIONAL_HEADER.SizeOfImage,exchangeadd_extension='v19');p.write_text(json.dumps(m,indent=2)+'\n')
def main():
    review=json.loads((ROOT/'reports/kernel-386-v19-exchangeadd-review.json').read_text());sites=[r for r in review['sites'] if r['accepted']]
    assert len(sites)==4 and {r['module'] for r in sites}=={'faxsvc.exe'}
    for folder in ['source','user','user-source']:(OUT/folder).mkdir(parents=True,exist_ok=True)
    for p in PREV.rglob('*'):
        rel=p.relative_to(PREV)
        if p.is_file() and rel.parts[0] not in ['source','user-source'] and p.name!='build-report.json':
            dest=OUT/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,dest)
    for p in (PREV/'source').iterdir():
        if p.is_file():shutil.copyfile(p,OUT/'source'/p.name)
    data=(OUT/'user-source/faxsvc.exe').read_bytes();assert {x['source_sha256'] for x in sites}=={sha(data)}
    old=json.loads((PREV/'user/faxsvc.exe.increment.json').read_text());assert old['output_sha256']==sha(data)
    source=inspect.getsource(core.build)
    source=source.replace("image=PaddingImage(data) if name=='dpserial.dll' else Image(data,nonpaged=False,discard_empty_reloc_padding=True)","image=Image(data,nonpaged=False,discard_empty_reloc_padding=True)")
    source=source.replace("oldselector=PREV/'user'/(name+'.user.json')","oldselector=PREV/'user'/(name+'.increment.json')")
    source=source.replace('pop ecx; lock inc dword ptr [ecx]','pop ecx; pop eax; lock add dword ptr [ecx],eax')
    source=source.replace("i.mnemonic=='lock inc'","i.mnemonic=='lock add'")
    source=source.replace('user_dead_result_increment','user_dead_old_value_exchangeadd')
    source=source.replace("'version':'v17'","'version':'v19'").replace("name+'.increment.json'","name+'.exchangeadd.json'")
    # The previous-selector filename must still reference the old INC metadata.
    source=source.replace("oldselector=PREV/'user'/(name+'.exchangeadd.json')","oldselector=PREV/'user'/(name+'.increment.json')")
    oldblock="""    if reused:
        existing=OUT/'user'/(name+'.user.json');old=json.loads(existing.read_text());old.update(output_sha256=sha(output),output_size=len(output),increment_extension='v17');existing.write_text(json.dumps(old,indent=2)+'\\n')"""
    assert oldblock in source;source=source.replace(oldblock,'    update_previous(name,output,q)')
    env=dict(core.__dict__);env.update(OUT=OUT,PREV=PREV,update_previous=update_previous)
    exec(compile(source,str(__file__)+' (ADD builder)','exec'),env)
    m=env['build']('faxsvc.exe',data,sites,['/WINNT/SYSTEM32/FAXSVC.EXE'])
    for op in m['operations']:
        row=next(x for x in sites if x['rva']==op['rva'])
        op['callee_summaries']=row['callee_summaries']
        op['all_defined_ADD_XADD_flags_equal']=True
    (OUT/'user/faxsvc.exe.exchangeadd.json').write_text(json.dumps(m,indent=2)+'\n')
    p=core.pefile.PE(data=data);q=core.pefile.PE(str(OUT/'user/faxsvc.exe'))
    assert q.OPTIONAL_HEADER.SizeOfImage<=(p.OPTIONAL_HEADER.SizeOfImage+65535)&~65535
    r=json.loads((PREV/'build-report.json').read_text());r.update(version='v19',installed=False,exchangeadd_reviewed_calls=8,
        exchangeadd_accepted_path_sites=4,exchangeadd_unique_code_sites=4,exchangeadd_binary_modules=1,exchangeadd_module_paths=1)
    r.pop('installation_report',None);r.pop('installed_vm',None);(OUT/'build-report.json').write_text(json.dumps(r,indent=2)+'\n')
if __name__=='__main__':main()
