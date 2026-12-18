"""Build only reviewed six-byte user Increment CALL detours, preserving 486+."""
from pathlib import Path
import sys,json,hashlib,shutil,struct,collections
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from static_386_pe import Image
from user_bswap_v14 import add_cache_fixups
from kernel_386_v14 import assemble,relative
OUT=ROOT/'kernel-386-v17';PREV=ROOT/'kernel-386-v16'
def sha(b):return hashlib.sha256(b).hexdigest()
class PaddingImage(Image):
    """Use verified empty alignment padding without growing a reserved slot."""
    def __init__(self,data):
        original=pefile.PE(data=data);sec=original.sections[-2]
        assert sec.Name.rstrip(b'\0')==b'.rsrc'
        super().__init__(data,nonpaged=False,discard_empty_reloc_padding=True)
        self.cave_start=(sec.VirtualAddress+max(sec.Misc_VirtualSize,sec.SizeOfRawData)+15)&~15
        self.cave_cursor=self.cave_start;self.cave_end=self.last.VirtualAddress;self.use_cave=True
        assert self.cave_end-self.cave_start>=512
        assert not any(self.data[self.cave_start:self.cave_end])
        for fix in self.original_relocs:
            assert not self.cave_start<=fix<self.cave_end
            value=int.from_bytes(self.pe.get_data(fix,4),'little')-self.base
            assert not self.cave_start<=value<self.cave_end
        for directory in self.pe.OPTIONAL_HEADER.DATA_DIRECTORY:
            if directory.VirtualAddress:assert not(self.cave_start<directory.VirtualAddress+directory.Size and self.cave_end>directory.VirtualAddress)
    def alloc(self,content,alignment=4):
        if not self.use_cave:return super().alloc(content,alignment)
        at=(self.cave_cursor+alignment-1)//alignment*alignment
        assert at+len(content)<=self.cave_end,'Verified padding exhausted'
        assert not any(self.data[at:at+len(content)])
        self.data[at:at+len(content)]=content;self.cave_cursor=at+len(content);return at

def build(name,data,sites,paths):
    image=PaddingImage(data) if name=='dpserial.dll' else Image(data,nonpaged=False,discard_empty_reloc_padding=True);p=image.pe
    oldselector=PREV/'user'/(name+'.user.json')
    if oldselector.exists():
        old=json.loads(oldselector.read_text());cache=old['cache_rva'];init=old['initializer_rva'];init_size=0;reused=True
    else:
        reused=False;cache=image.alloc(b'\0',4);init=image.reserve(0,16)
        detector='detect_386:'+(ROOT/'kernel-386-v13/ntoskrnl.exe.cpu-guards.asm').read_text().split('detect_386:',1)[1]
        asm=f'''pushad; call detect_386; test eax,eax; jz init_native;
            mov byte ptr [{image.base+cache}],1; jmp init_done;
            init_native: mov byte ptr [{image.base+cache}],2;
            init_done: popad; ret; {detector}'''
        code=assemble(asm,init);init_size=len(code);assert image.alloc(code,1)==init;add_cache_fixups(image,code,init,image.base+cache)
    ops=[];allowed=set()
    for row in sorted(sites,key=lambda x:x['rva']):
        a=row['rva'];original=p.get_data(a,6);assert original.hex()==row['original_bytes'] and original[:2]==b'\xff\x15'
        assert row['accepted'] and row['replaced_relocations']==[a+2]
        at=image.reserve(0,16)
        asm=f'''pushfd;
            select: cmp byte ptr [{image.base+cache}],1; je compatible; ja native;
            call {init}; jmp select;
            compatible: popfd; pop ecx; lock inc dword ptr [ecx]; jmp {a+6};
            native: popfd; .byte {','.join(str(v) for v in original)}; jmp {a+6};'''
        code=assemble(asm,at);assert image.alloc(code,1)==at
        ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,at))
        native=next(i.address for i in ins if i.mnemonic=='call' and i.bytes[:2]==b'\xff\x15')
        comp=next(i.address for i in ins if i.mnemonic=='lock inc')
        assert image.data[native:native+6]==original
        image.relocs.remove(a+2);image.relocs.add(native+2);add_cache_fixups(image,code,at,image.base+cache)
        image.data[a:a+6]=relative(0xe9,a,at)+b'\x90';allowed.update(range(a,a+6))
        ops.append({'rva':a,'end_rva':a+6,'original_bytes':original.hex(),'patch_size':6,
            'stub_rva':at,'stub_size':len(code),'native_rva':native,'compat_atomic_rva':comp,'iat_rva':row['iat_rva'],
            'asm':asm,'optimization':'user_dead_result_increment','reachability':row['reachability'],
            'eax_liveness_proof':row['eax_liveness_proof'],'cf_liveness_proof':row['cf_liveness_proof']})
    prefixes=image.lock_prefixes({})
    if isinstance(image,PaddingImage):
        allowed.update(range(image.cave_start,image.cave_cursor));image.use_cave=False
    output=image.finish();q=pefile.PE(data=output)
    def imports(t):return [(dep.dll.lower(),s.name,s.ordinal,s.address-t.OPTIONAL_HEADER.ImageBase) for dep in getattr(t,'DIRECTORY_ENTRY_IMPORT',[]) for s in dep.imports]
    def exports(t):return [(s.name,s.ordinal,s.address,s.forwarder) for s in t.DIRECTORY_ENTRY_EXPORT.symbols] if hasattr(t,'DIRECTORY_ENTRY_EXPORT') else []
    source=pefile.PE(data=data)
    assert imports(source)==imports(q) and exports(source)==exports(q)
    assert source.OPTIONAL_HEADER.AddressOfEntryPoint==q.OPTIONAL_HEADER.AddressOfEntryPoint
    lc=getattr(p,'DIRECTORY_ENTRY_LOAD_CONFIG',None)
    if lc and lc.struct.LockPrefixTable:
        f=lc.struct.get_field_absolute_offset('LockPrefixTable');allowed.update(range(f,f+4))
    for before,after in zip(getattr(p,'DIRECTORY_ENTRY_DEBUG',[]),getattr(q,'DIRECTORY_ENTRY_DEBUG',[])):
        n=before.struct.SizeOfData
        assert image.original[before.struct.PointerToRawData:before.struct.PointerToRawData+n]==output[after.struct.PointerToRawData:after.struct.PointerToRawData+n]
        for field in ['AddressOfRawData','PointerToRawData']:
            a=p.get_rva_from_offset(before.struct.get_field_absolute_offset(field));allowed.update(range(a,a+4))
    for sec in p.sections[:-1]:
        before=sec.get_data();after=q.get_data(sec.VirtualAddress,len(before));assert len(before)==len(after)
        assert all(a==b or sec.VirtualAddress+i in allowed for i,(a,b) in enumerate(zip(before,after))),(name,'Unexpected section change')
    m={'name':name,'guest_path':paths[0],'guest_paths':paths,'version':'v17','mode':'user','source_sha256':sha(data),
        'output_sha256':sha(output),'source_size':len(data),'output_size':len(output),'base':image.base,
        'size_of_image':q.OPTIONAL_HEADER.SizeOfImage,'cache_rva':cache,'initializer_rva':init,'initializer_size':init_size,
        'reused_v16_selector':reused,'operations':ops,'lock_prefix_table':prefixes,
        'imports_exports_entrypoint_debug_preserved':True,'all_other_section_bytes_preserved':True,
        'native_486_plus_original_IAT_call':True,'privileged_instructions_used':False}
    if isinstance(image,PaddingImage):m['verified_padding']={'start':image.cave_start,'used_end':image.cave_cursor,'limit':image.cave_end,'original_bytes_all_zero':True,'no_original_directory_or_relocation_pointers':True}
    (OUT/'user'/name).write_bytes(output);(OUT/'user'/(name+'.increment.json')).write_text(json.dumps(m,indent=2)+'\n')
    if reused:
        existing=OUT/'user'/(name+'.user.json');old=json.loads(existing.read_text());old.update(output_sha256=sha(output),output_size=len(output),increment_extension='v17');existing.write_text(json.dumps(old,indent=2)+'\n')
    print(name,len(ops),'unique calls,',len(paths),'paths',len(data),'->',len(output),flush=True)
    return m

def main():
    review=json.loads((ROOT/'reports/kernel-386-v17-increment-review.json').read_text())
    OUT.mkdir(exist_ok=True)
    for folder in ['source','user','user-source']:(OUT/folder).mkdir(exist_ok=True)
    only=next((s.split('=',1)[1] for s in sys.argv[1:] if s.startswith('--only=')),None)
    assert only is None or only in ['msvbvm50.dll','dpserial.dll']
    for p in [] if only else PREV.rglob('*'):
        if p.is_file() and p.relative_to(PREV).parts[0] not in ['source','user-source'] and p.name!='build-report.json':
            dst=OUT/p.relative_to(PREV);dst.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(p,dst)
    for p in (PREV/'source').iterdir():
        if p.is_file():shutil.copyfile(p,OUT/'source'/p.name)
    groups=collections.defaultdict(list)
    for row in review['sites']:
        if row['accepted']:groups[row['module']].append(row)
    modules=[]
    for name,rows in sorted(groups.items()):
        if only and name!=only:continue
        assert len({r['source_sha256'] for r in rows})==1
        data=(OUT/'user-source'/name).read_bytes();assert sha(data)==rows[0]['source_sha256']
        unique={r['rva']:r for r in rows};paths=sorted({r['guest_path'] for r in rows})
        modules.append(build(name,data,list(unique.values()),paths))
    modules=[json.loads(p.read_text()) for p in sorted((OUT/'user').glob('*.increment.json'))]
    report=json.loads((PREV/'build-report.json').read_text());report.update(version='v17',installed=False,
        increment_candidate_path_sites=198,increment_accepted_path_sites=review['accepted_path_sites'],
        increment_unique_code_sites=sum(len(m['operations']) for m in modules),increment_binary_modules=len(modules),
        increment_module_paths=sum(len(m['guest_paths']) for m in modules),
        native_kernel_driver_payloads_identical_to_v16=True)
    report.pop('installation_report',None);report.pop('installed_vm',None)
    (OUT/'build-report.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
