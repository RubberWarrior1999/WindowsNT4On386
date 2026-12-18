"""v15: CPU-selected XCHG loops and guarded AFD increment, with v14 paging."""
from pathlib import Path
import json,shutil,struct,sys
import kernel_386_v14 as core
from static_386_pe import Image
from static_386_helpers import CPU_EXPORT,MEM_EXPORT
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
ROOT=Path(__file__).resolve().parent;BASE=ROOT/'kernel-386-v14';OUT=ROOT/'kernel-386-v15'
ORIGINAL_OPERATION=core.operation
STUDY=ROOT/'reports/cmpxchg-direct-study/sites.json'

def exchange_operation(image,item,rva,helper,kernel):
    code,details=ORIGINAL_OPERATION(image,item,rva,helper,kernel)
    if item.get('optimization')!='xchg_exchange_loop':return code,details
    assert item['op']=='cmpxchg' and item['asm']=='cmpxchg dword ptr [ecx], edx'
    assert not any(item['rva']<=r<item['rva']+item['size'] for r in image.original_relocs)
    old='''mov eax,[ebp+28]; cmp eax,[edi]; pushfd; pop ecx; jne failed;
            mov edx,[ebp+20]; mov [edi],edx; jmp arithmetic;
            failed: mov eax,[edi]; mov [ebp+28],eax; arithmetic:'''
    new='''mov eax,[ebp+20]; xchg dword ptr [edi],eax;
            mov [ebp+28],eax; cmp eax,eax; pushfd; pop ecx;'''
    asm=details['asm'];assert asm.count(old)==1
    asm=asm.replace(old,new);code=core.assemble(asm,rva)
    decoded=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,rva))
    native=[i for i in decoded if i.mnemonic=='cmpxchg'];assert len(native)==1
    exchanges=[i for i in decoded if i.mnemonic=='xchg' and '[' in i.op_str];assert len(exchanges)==1
    details.update(asm=asm,stub_size=len(code),native_rva=native[0].address,
                   optimization='xchg_exchange_loop',compat_xchg_rva=exchanges[0].address,
                   equivalence_scope='Whole CMPXCHG/JNE retry loop; paging preflight and original 486 instruction retained.')
    return code,details

def afd_function(image,rva,helper):
    original=image.pe.get_data(0x2c0,6);assert original==bytes.fromhex('558bec83ec0c')
    asm=f'''pushfd; pushad; call cpu_pc; cpu_pc: pop ebx; sub ebx,cpu_pc;
    {core.cpu_call(helper,False)}; test eax,eax; jz native;
    popad; popfd; jmp compatible;
    native: popad; popfd;
    .byte {','.join(str(x) for x in original)};
    jmp 0x2c6;
    compatible:
    push ebp; mov ebp,esp; sub esp,0xc; push esi; push edi;
    mov esi,[ebp+8]; add esi,4;
    initial_read: mov edi,[esi]; test edi,edi; jz initial_zero;
    lea edx,[edi+1]; mov eax,edi; mov ecx,esi;
    pushfd; cli; pushad; mov ebp,esp;
    call mem_pc; mem_pc: pop ebx; sub ebx,mem_pc;
    mov edi,[ebp+4]; lea eax,[ebx+0x2e9];
    push 4; push eax; push ebp; push edi; {core.memory_call(helper,False)};
    after_prepare:
    mov esi,[ebp+4]; mov edi,[esi]; mov [ebp],edi;
    test edi,edi; jz became_zero;
    lock inc dword ptr [esi];
    mov [ebp+28],edi; lea eax,[edi+1]; mov [ebp+20],eax;
    jmp committed;
    became_zero: mov dword ptr [ebp+28],0;
    committed: popad; popfd; test edi,edi; jmp finish;
    initial_zero:
    finish: pop edi; pop esi; mov esp,ebp; setg al; pop ebp; ret 4;'''
    code=core.assemble(asm,rva);md=Cs(CS_ARCH_X86,CS_MODE_32)
    decoded=list(md.disasm(code,rva))
    inc=next(i.address for i in decoded if i.mnemonic=='lock inc')
    # The second POPAD/POPFD pair is the native branch, followed by the exact
    # six-byte prologue. The first pair belongs to the compatible dispatch.
    pairs=[i.address for i in decoded if i.mnemonic=='popal']
    assert len(pairs)==3
    native_prologue=pairs[1]+2
    assert code[native_prologue-rva:native_prologue-rva+6]==original
    initial_reads=[i.address for i in decoded if i.mnemonic=='mov' and i.op_str=='edi, dword ptr [esi]']
    assert len(initial_reads)==2
    return code,{'rva':0x2e9,'operation':'cmpxchg','optimization':'afd_guarded_increment',
                 'function_entry_rva':0x2c0,'function_end_rva':0x2fe,
                 'stub_rva':rva,'stub_size':len(code),'native_rva':0x2e9,
                 'native_prologue_rva':native_prologue,'compat_initial_read_rva':initial_reads[0],
                 'compat_reread_rva':initial_reads[1],'compat_lock_inc_rva':inc,'asm':asm,
                 'initial_zero_skips_preparation':True,'counter_reread_after_prepare':True,
                 'original_if_restored':True,'paging_preparation_retained':True}

def add_afd_increment(metadata,original_plan):
    source=(OUT/'source/afd.sys').read_bytes();p=pefile.PE(data=source);start,end=0x2c0,0x2fe
    assert p.get_data(start,end-start).hex()=='558bec83ec0c56578b750883c6048b3e85ff741f8d4701897df48945fc8975f88b45f48b4df88b55fcf00fb1113bc775dd85ff5f5e8be50f9fc05dc20400'
    assert all(not(start<target<end and not start<=origin<end) for origin,target in original_plan['direct_edges'])
    assert not any(start<e.address<end for e in getattr(p,'DIRECTORY_ENTRY_EXPORT',[]).symbols) if hasattr(p,'DIRECTORY_ENTRY_EXPORT') else True
    for block in p.DIRECTORY_ENTRY_BASERELOC:
        for fix in block.entries:
            if fix.type==3:assert not start<int.from_bytes(p.get_data(fix.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase<end
    image=Image((OUT/'afd.sys').read_bytes());rva=image.reserve(0,16)
    code,details=afd_function(image,rva,metadata['helpers']);assert image.alloc(code,1)==rva
    image.data[start:start+6]=core.relative(0xe9,start,rva)+b'\x90'
    assert not any(start<=f<start+6 for f in image.original_relocs)
    output=image.finish();q=pefile.PE(data=output)
    assert q.get_data(0x2c6,end-0x2c6)==p.get_data(0x2c6,end-0x2c6),'Native 486 AFD body changed'
    item=next(x for x in original_plan['items'] if x['rva']==0x2e9)
    metadata['items']=sorted(metadata['items']+[item],key=lambda x:x['rva'])
    metadata['operations'].append(details)
    window={'start':start,'end':start+6,'original':p.get_data(start,6).hex(),
            'instructions':[{'rva':i.address,'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str}
                            for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(start,6),start)],
            'items':[0x2e9],'special_function':'afd_guarded_increment','trampoline_rva':rva,
            'trampoline_size':len(code),'copied':[]}
    metadata['windows']=sorted(metadata['windows']+[window],key=lambda x:x['start'])
    metadata.update(output_sha256=core.sha(output),output_size=len(output),
                    new_relocations=sum(e.type==3 for b in q.DIRECTORY_ENTRY_BASERELOC for e in b.entries))
    (OUT/'afd.sys').write_bytes(output)
    (OUT/'afd.sys.static.json').write_text(json.dumps(metadata,indent=2)+'\n')
    (OUT/'afd.sys.guarded-increment.asm').write_text(asm_header(rva)+details['asm']+'\n')
    return metadata

def asm_header(rva):return f'; v15 guarded increment full-function dispatch RVA {rva:X}\n'

def main():
    OUT.mkdir(exist_ok=True);(OUT/'source').mkdir(exist_ok=True)
    plan=json.loads((BASE/'static-plan.json').read_text());study=json.loads(STUDY.read_text())
    exchanges={(x['module'],x['rva']):x for x in study if x['category']=='unconditional_exchange_loop'}
    assert len(exchanges)==99
    for module in plan['modules']:
        name=module['name'];data=(BASE/'source'/name).read_bytes();assert core.sha(data)==module['sha256']
        (OUT/'source'/name).write_bytes(data)
        for item in module['items']:
            if (name,item['rva']) in exchanges:
                proof=exchanges[(name,item['rva'])];assert proof['source_sha256']==core.sha(data)
                w=next(w for w in module['windows'] if w['start']<=item['rva']<w['end'])
                assert w['start']==item['rva'] and w['end']==item['rva']+5
                assert bytes.fromhex(w['original'])==bytes.fromhex(proof['original_loop_bytes'])
                item['optimization']='xchg_exchange_loop'
    originals=json.loads(json.dumps(plan));results=[];core.OUT=OUT;core.operation=exchange_operation
    try:
        for module in sorted(plan['modules'],key=lambda x:(0 if x['name'] in ['ntoskrnl.exe','ntkrnlmp.exe'] else 2 if x['name']=='vga.dll' else 1,x['name'])):
            if not module['items']:continue
            original=json.loads(json.dumps(module))
            if module['name']=='afd.sys':
                module['items']=[x for x in module['items'] if x['rva']!=0x2e9]
                old=[w for w in module['windows'] if 0x2e9 in w['items']];assert len(old)==1 and old[0]['items']==[0x2e9]
                module['windows']=[w for w in module['windows'] if w not in old]
            m=core.build(module,module['name'] in ['ntoskrnl.exe','ntkrnlmp.exe'])
            if module['name']=='afd.sys':m=add_afd_increment(m,original)
            m['version']='v15';(OUT/(m['name']+'.static.json')).write_text(json.dumps(m,indent=2)+'\n');results.append(m)
    finally:core.OUT=BASE;core.operation=ORIGINAL_OPERATION
    assert sum(x.get('optimization')=='xchg_exchange_loop' for m in results for x in m['operations'])==99
    assert sum(x.get('optimization')=='afd_guarded_increment' for m in results for x in m['operations'])==1
    assert sum(len(m['items']) for m in results)==457
    for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
        p=OUT/(name+'.manifest.json');m=json.loads(p.read_text());m.update(version='v15',xchg_exchange_loops=sum(x.get('optimization')=='xchg_exchange_loop' for x in next(v for v in results if v['name']==name)['operations']))
        p.write_text(json.dumps(m,indent=2)+'\n')
    (OUT/'user').mkdir(exist_ok=True)
    for p in (BASE/'user').glob('*'):
        if p.is_file():shutil.copyfile(p,OUT/'user'/p.name)
    (OUT/'static-plan.json').write_text(json.dumps(originals,indent=2)+'\n')
    report={'version':'v15','total_static_sites':457,'direct_lock_add_sites':142,'xchg_exchange_loops':99,
            'guarded_afd_increment_functions':1,'native_486_preserved':True,'paging_preparation_retained':True,
            'kernel_mode_ud_compatibility_enabled':False,'user_mode_ud_compatibility_retained':True,'installed':False,
            'modules':[{'name':m['name'],'sha256':m['output_sha256'],'sites':len(m['items']),
                        'xchg_loops':sum(x.get('optimization')=='xchg_exchange_loop' for x in m['operations'])} for m in results]}
    (OUT/'build-report.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':main()
