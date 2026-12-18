"""v16: six user atomics selected by cached hardware CPU family."""
from pathlib import Path
import sys,json,struct,hashlib,shutil
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from static_386_pe import Image
from user_bswap_v14 import add_cache_fixups
from kernel_386_v14 import assemble,relative
from audit_atomic_folds import decode
from inspect_installed_boot import FAT16
OUT=ROOT/'kernel-386-v16'
CSR=[0x22ee,0x2302,0x248b,0x2568,0x2835]
def sha(b):return hashlib.sha256(b).hexdigest()

def review_entries(p,d,protected,start,end):
    # Direct branch targets from inside the moved block are allowed. Exported
    # pointers and relocated code pointers must never enter its interior.
    for a,i in d.items():
        if i.mnemonic.startswith('j') or i.mnemonic=='call':
            from capstone.x86_const import X86_OP_IMM
            if i.operands and i.operands[0].type==X86_OP_IMM:
                t=i.operands[0].imm&0xffffffff
                assert not(start<t<end and not start<=a<end),(hex(a),hex(t))
    for s in getattr(p,'DIRECTORY_ENTRY_EXPORT',[]).symbols if hasattr(p,'DIRECTORY_ENTRY_EXPORT') else []:
        assert not start<s.address<end
    prefix_slots={}
    config=getattr(p,'DIRECTORY_ENTRY_LOAD_CONFIG',None)
    table=getattr(config.struct,'LockPrefixTable',0) if config else 0
    if table:
        slot=table-p.OPTIONAL_HEADER.ImageBase
        while True:
            value=int.from_bytes(p.get_data(slot,4),'little')
            if not value:break
            prefix_slots[slot]=value-p.OPTIONAL_HEADER.ImageBase;slot+=4
    for b in p.DIRECTORY_ENTRY_BASERELOC:
        for f in b.entries:
            if f.type==3:
                t=int.from_bytes(p.get_data(f.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
                assert not start<t<end or prefix_slots.get(f.rva)==t,('interior code pointer',hex(f.rva),hex(t))
    assert not any(start<=e.rva<end for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type)

def build(name,data):
    image=Image(data,nonpaged=False,discard_empty_reloc_padding=True);p=image.pe;d,protected,_=decode(p)
    cache=image.alloc(b'\0',4);cacheva=image.base+cache;init=image.reserve(0,16)
    detector='detect_386:'+(ROOT/'kernel-386-v13/ntoskrnl.exe.cpu-guards.asm').read_text().split('detect_386:',1)[1]
    initasm=f'''pushad; call detect_386; test eax,eax; jz init_native;
        mov byte ptr [{cacheva}],1; jmp init_done;
        init_native: mov byte ptr [{cacheva}],2;
        init_done: popad; ret;
        {detector}'''
    b=assemble(initasm,init);assert image.alloc(b,1)==init
    init_size=len(b)
    add_cache_fixups(image,b,init,cacheva)
    sites=CSR if name=='csrsrv.dll' else [0x5138];operations=[];mapping={}
    for site in sites:
        size=5 if name=='csrsrv.dll' else 19
        patchsize=5 if name=='csrsrv.dll' else 8
        original=p.get_data(site,size)
        assert original.hex()==('f00fc10140' if name=='csrsrv.dll' else '8b4c24048b5424088b01900fb11175fac20800')
        review_entries(p,d,protected,site,site+size)
        at=image.reserve(0,16)
        compat='lock inc dword ptr [ecx];' if name=='csrsrv.dll' else 'mov ecx,[esp+4]; mov edx,[esp+8]; mov eax,edx; xchg dword ptr [ecx],eax; cmp eax,eax; ret 8;'
        # PUSHFD encloses all selector/cache work, including the cold detector.
        # No privileged instruction and no kernel/exception helper is called.
        asm=f'''pushfd;
        select: cmp byte ptr [{cacheva}],1; je compatible; ja native;
        call {init}; jmp select;
        compatible: popfd; {compat}
        {'jmp '+hex(site+size)+';' if name=='csrsrv.dll' else ''}
        native: popfd; .byte {','.join(str(v) for v in original)};
        {'jmp '+hex(site+size)+';' if name=='csrsrv.dll' else ''}'''
        code=assemble(asm,at);assert image.alloc(code,1)==at
        add_cache_fixups(image,code,at,cacheva)
        ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,at))
        if name=='csrsrv.dll':
            native=next(i.address for i in ins if i.mnemonic=='lock xadd')
            comp=next(i.address for i in ins if i.mnemonic=='lock inc')
        else:
            # The exact original 19-byte export starts after the second POPFD.
            native=next(i.address for i in ins if i.mnemonic=='cmpxchg')-11
            comp=next(i.address for i in ins if i.mnemonic=='xchg' and '[' in i.op_str)
        assert bytes(image.data[native:native+size])==original
        image.data[site:site+patchsize]=relative(0xe9,site,at)+b'\x90'*(patchsize-5)
        if name=='csrsrv.dll':mapping[site]=native
        else:mapping[0x5142]=native+10
        operations.append({'rva':site,'original_instruction_rva':site if name=='csrsrv.dll' else 0x5143,
            'original_bytes':original.hex(),'original_size':size,'patch_size':patchsize,
            'end_rva':site+size,'stub_rva':at,'stub_size':len(code),'native_rva':native,
            'compat_atomic_rva':comp,'optimization':'user_lock_inc' if name=='csrsrv.dll' else 'user_xchg_exchange',
            'asm':asm})
    prefix=image.lock_prefixes(mapping);output=image.finish();q=pefile.PE(data=output)
    def imports(pe):return [(dep.dll.lower(),s.name,s.ordinal,s.address-pe.OPTIONAL_HEADER.ImageBase) for dep in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) for s in dep.imports]
    def exports(pe):return [(s.name,s.ordinal,s.address,s.forwarder) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols]
    assert imports(pefile.PE(data=data))==imports(q) and exports(pefile.PE(data=data))==exports(q)
    if name=='kernel32.dll':assert image.base+q.OPTIONAL_HEADER.SizeOfImage<=0x77f60000,'Overlaps reserved NTDLL base'
    # Every pre-existing RVA retains its bytes apart from the six admitted
    # detours and the load-config LockPrefixTable pointer (if present).
    allowed=set()
    for op in operations:allowed.update(range(op['rva'],op['rva']+op['patch_size']))
    lc=getattr(p,'DIRECTORY_ENTRY_LOAD_CONFIG',None)
    if lc and lc.struct.LockPrefixTable:allowed.update(range(lc.struct.get_field_absolute_offset('LockPrefixTable'),lc.struct.get_field_absolute_offset('LockPrefixTable')+4))
    for before,after in zip(getattr(p,'DIRECTORY_ENTRY_DEBUG',[]),getattr(q,'DIRECTORY_ENTRY_DEBUG',[])):
        assert before.struct.SizeOfData==after.struct.SizeOfData
        n=before.struct.SizeOfData
        assert image.original[before.struct.PointerToRawData:before.struct.PointerToRawData+n]==output[after.struct.PointerToRawData:after.struct.PointerToRawData+n]
        for field in ['AddressOfRawData','PointerToRawData']:
            at=p.get_rva_from_offset(before.struct.get_field_absolute_offset(field))
            allowed.update(range(at,at+4))
    for sec in p.sections[:-1]:
        for n,(a,b) in enumerate(zip(sec.get_data(),q.get_data(sec.VirtualAddress,sec.SizeOfRawData))):
            assert a==b or sec.VirtualAddress+n in allowed,(name,hex(sec.VirtualAddress+n))
    m={'name':name,'guest_path':'/WINNT/SYSTEM32/'+name.upper(),'mode':'user','version':'v16',
        'source_sha256':sha(data),'output_sha256':sha(output),'source_size':len(data),'output_size':len(output),
        'base':image.base,'cache_rva':cache,'initializer_rva':init,'initializer_size':init_size,
        'operations':operations,'lock_prefix_table':prefix,'normalized_user_layout':image.normalized_user_layout,
        'imports_exports_unchanged':True,'all_other_section_bytes_unchanged':True,
        'selector':'Hardware ID/AC detection, CPUID only if supported; cached 1=386, 2=native. No CLI/STI or kernel calls.'}
    (OUT/'user'/name).write_bytes(output);(OUT/'user'/(name+'.atomic.json')).write_text(json.dumps(m,indent=2)+'\n')
    (OUT/'user'/(name+'.initializer.asm')).write_text(initasm+'\n')
    print(name,len(operations),'sites',len(data),'->',len(output),m['output_sha256'],flush=True)
    return m

def main():
    OUT.mkdir(exist_ok=True)
    for folder in ['source','user','user-source']:(OUT/folder).mkdir(exist_ok=True)
    for p in (ROOT/'kernel-386-v15').iterdir():
        if p.is_file() and p.name!='build-report.json':shutil.copyfile(p,OUT/p.name)
    for p in (ROOT/'kernel-386-v15/source').iterdir():
        if p.is_file():shutil.copyfile(p,OUT/'source'/p.name)
    for p in (ROOT/'kernel-386-v15/user').iterdir():
        if p.is_file():shutil.copyfile(p,OUT/'user'/p.name)
    fs=FAT16(ROOT/'vm/original-386/disk-386-v15.img');modules=[]
    study=json.loads((ROOT/'reports/atomic-folds-study/sites.json').read_text())
    for name in ['csrsrv.dll','kernel32.dll']:
        data=fs.content('/WINNT/SYSTEM32/'+name.upper())
        expected={x['source_sha256'] for x in study if x['module']==name};assert expected=={sha(data)}
        (OUT/'user-source'/name).write_bytes(data);modules.append(build(name,data))
    fs.close()
    report=json.loads((ROOT/'kernel-386-v15/build-report.json').read_text())
    report.update(version='v16',installed=False,user_atomic_sites=6,user_atomic_modules=[{'name':m['name'],'sites':len(m['operations']),'sha256':m['output_sha256']} for m in modules],
        native_kernel_driver_payloads_identical_to_v15=True)
    report.pop('installation_report',None);report.pop('installed_vm',None)
    (OUT/'build-report.json').write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__':main()
