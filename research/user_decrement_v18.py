"""Extend reviewed v17 images with CPU-selected dead-result LOCK DEC callers."""
from pathlib import Path
import sys,json,hashlib,shutil,collections,inspect
import user_increment_v17 as core
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v18';PREV=ROOT/'kernel-386-v17'
pefile=core.pefile;Image=core.Image
def sha(b):return hashlib.sha256(b).hexdigest()
def selector_for(name):
    for suffix in ['.increment.json','.user.json']:
        path=PREV/'user'/(name+suffix)
        if path.exists():return path
    return PREV/'user'/(name+'.no-selector.json')
def prefix_end(p):
    c=getattr(p,'DIRECTORY_ENTRY_LOAD_CONFIG',None);table=getattr(c.struct,'LockPrefixTable',0) if c else 0
    if not table:return 0,0
    at=table-p.OPTIONAL_HEADER.ImageBase
    for n in range(100000):
        if not int.from_bytes(p.get_data(at+n*4,4),'little'):return at+(n+1)*4,n+1
    raise AssertionError('Unterminated prefix table')

class TailImage(Image):
    def __init__(self,data,start):
        super().__init__(data,nonpaged=False,discard_empty_reloc_padding=True)
        self.cave_start=start;self.cave_cursor=start;self.cave_end=self.last.VirtualAddress;self.use_cave=True
        assert start<self.cave_end and not any(self.data[start:self.cave_end])
        for f in self.original_relocs:
            assert not start<=f<self.cave_end
            v=int.from_bytes(self.pe.get_data(f,4),'little')-self.base
            assert not start<=v<self.cave_end
        for index,d in enumerate(self.pe.OPTIONAL_HEADER.DATA_DIRECTORY):
            if index!=4 and d.VirtualAddress:assert not(start<d.VirtualAddress+d.Size and self.cave_end>d.VirtualAddress)
        for s in getattr(self.pe,'DIRECTORY_ENTRY_EXPORT',[]).symbols if hasattr(self.pe,'DIRECTORY_ENTRY_EXPORT') else []:assert not start<=s.address<self.cave_end
    def alloc(self,content,alignment=4):
        if not self.use_cave:return super().alloc(content,alignment)
        at=(self.cave_cursor+alignment-1)//alignment*alignment
        assert at+len(content)<=self.cave_end,'Verified tail exhausted'
        assert not any(self.data[at:at+len(content)])
        self.data[at:at+len(content)]=content;self.cave_cursor=at+len(content);return at

def choose_image(name,data,count):
    p=pefile.PE(data=data);oldpath=selector_for(name);old=json.loads(oldpath.read_text()) if oldpath.exists() else None
    table_end,table_items=prefix_end(p)
    if old and oldpath.name.endswith('.increment.json'):
        assert sha(data)==old['output_sha256']
        if old.get('verified_padding'):start=old['verified_padding']['used_end']
        else:
            anchor=PREV/'user-source'/name;raw=anchor.read_bytes();assert sha(raw)==old['source_sha256']
            start=pefile.PE(data=raw).sections[-1].VirtualAddress
        start=max(start,old['cache_rva']+1,old['initializer_rva']+old['initializer_size'],table_end,
                  *(x['stub_rva']+x['stub_size'] for x in old['operations']))
    else:
        keep=p.sections[-2];start=keep.VirtualAddress+max(keep.Misc_VirtualSize,keep.SizeOfRawData)
    start=(start+15)&~15;end=p.sections[-1].VirtualAddress
    needed=count*48+(0 if old else 208)+table_items*4+32
    if end-start>=needed:
        try:return TailImage(data,start)
        except AssertionError:pass
    return Image(data,nonpaged=False,discard_empty_reloc_padding=True)

def update_prior_sidecars(name,output,q):
    for suffix in ['.increment.json','.user.json','.atomic.json']:
        path=OUT/'user'/(name+suffix)
        if not path.exists():continue
        m=json.loads(path.read_text());m.update(output_sha256=sha(output),output_size=len(output),size_of_image=q.OPTIONAL_HEADER.SizeOfImage,decrement_extension='v18')
        path.write_text(json.dumps(m,indent=2)+'\n')

def make_builder():
    source=inspect.getsource(core.build)
    source=source.replace("image=PaddingImage(data) if name=='dpserial.dll' else Image(data,nonpaged=False,discard_empty_reloc_padding=True)","image=choose_image(name,data,len(sites))")
    source=source.replace("oldselector=PREV/'user'/(name+'.user.json')","oldselector=selector_for(name)")
    source=source.replace('lock inc','lock dec').replace('user_dead_result_increment','user_dead_result_decrement')
    source=source.replace("'version':'v17'","'version':'v18'").replace("name+'.increment.json'","name+'.decrement.json'")
    old="""    if reused:
        existing=OUT/'user'/(name+'.user.json');old=json.loads(existing.read_text());old.update(output_sha256=sha(output),output_size=len(output),increment_extension='v17');existing.write_text(json.dumps(old,indent=2)+'\\n')"""
    assert old in source
    source=source.replace(old,'    update_prior_sidecars(name,output,q)')
    env=dict(core.__dict__);env.update(OUT=OUT,PREV=PREV,PaddingImage=TailImage,choose_image=choose_image,selector_for=selector_for,update_prior_sidecars=update_prior_sidecars)
    exec(compile(source,str(__file__)+' (validated builder adaptation)','exec'),env)
    return env['build']

def main():
    review=json.loads((ROOT/'reports/kernel-386-v18-decrement-review.json').read_text());OUT.mkdir(exist_ok=True)
    for folder in ['source','user','user-source']:(OUT/folder).mkdir(exist_ok=True)
    for p in PREV.rglob('*'):
        rel=p.relative_to(PREV)
        if p.is_file() and rel.parts[0] not in ['source','user-source'] and p.name!='build-report.json':
            dest=OUT/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,dest)
    for p in (PREV/'source').iterdir():
        if p.is_file():shutil.copyfile(p,OUT/'source'/p.name)
    build=make_builder();groups=collections.defaultdict(list);metas=[]
    for r in review['sites']:
        if r['accepted']:groups[r['module']].append(r)
    for name,rows in sorted(groups.items()):
        assert len({x['source_sha256'] for x in rows})==1
        data=(OUT/'user-source'/name).read_bytes();assert sha(data)==rows[0]['source_sha256']
        unique={x['rva']:x for x in rows};m=build(name,data,list(unique.values()),sorted({x['guest_path'] for x in rows}))
        old=p=pefile.PE(data=data);q=pefile.PE(str(OUT/'user'/name))
        assert q.OPTIONAL_HEADER.SizeOfImage<=(old.OPTIONAL_HEADER.SizeOfImage+65535)&~65535,(name,'Exceeds original 64K allocation')
        metas.append(m)
    r=json.loads((PREV/'build-report.json').read_text());r.update(version='v18',installed=False,
        decrement_inventoried_calls=review['inventoried_call_sites'],decrement_accepted_path_sites=review['accepted_path_sites'],
        decrement_unique_code_sites=sum(len(m['operations']) for m in metas),decrement_binary_modules=len(metas),
        decrement_module_paths=sum(len(m['guest_paths']) for m in metas))
    r.pop('installation_report',None);r.pop('installed_vm',None)
    (OUT/'build-report.json').write_text(json.dumps(r,indent=2)+'\n')
if __name__=='__main__':main()
