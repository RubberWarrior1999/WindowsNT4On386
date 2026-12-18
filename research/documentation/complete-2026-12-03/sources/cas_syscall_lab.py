"""Isolated research prototype: private QSI CAS, not an installed release.

INT 2E uses the existing dispatcher/argument copy. Only a reserved class on
one genuine 386/user trap frame reaches the helper. CF is a private status
channel, consumed by KERNEL32 before native CMP flags are reconstructed.
"""
from pathlib import Path
import sys,json,hashlib,struct,shutil,os
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
from static_386_pe import Image
from user_decrement_v18 import TailImage,prefix_end
from kernel_386_v14 import assemble,relative
BASE=ROOT/'kernel-386-v19';VARIANT=os.environ.get('NT4_CAS_LAB_OUTPUT','cas-syscall-lab')
assert VARIANT in ['cas-syscall-lab','cas-syscall-lab-quiet']
OUT=ROOT/VARIANT;QUIET=VARIANT.endswith('-quiet');MAGIC=0x386ca500;LOG=0x386ca600
def sha(b):return hashlib.sha256(b).hexdigest()
def kernel():
    data=(BASE/'ntoskrnl.exe').read_bytes();image=Image(data);p=image.pe
    ex={x.name.decode():x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
    meta=json.loads((BASE/'ntoskrnl.exe.manifest.json').read_text());cpu=ex['I386StaticCpuCompatible'];mm=meta['cow_native_mm_rva']
    assert p.get_data(0x588bc,6)==bytes.fromhex('64a100000000')
    stats=image.alloc(bytes(192),16);handler=image.reserve(0,16)
    asm=f'''push ebp; mov ebp,esp; pushfd; push ebx; push esi; push edi; sub esp,16;
    call pc; pc: pop ebx; sub ebx,pc;
    mov esi,[ebp+12]; mov edi,[ebp]; cli;
    inc dword ptr [ebx+{stats+4}];
    cmp byte ptr fs:[0x24],0; jne bad;
    cmp esi,0x10000; jb bad; mov eax,esi; add eax,3; jc bad;
    cmp eax,[ebx+{ex['MmUserProbeAddress']}]; jae bad;
    mov [ebp-20],eax; mov dword ptr [ebp-24],0;
    retry: mov ecx,esi;
    page: mov eax,ecx; shr eax,22; mov edx,[eax*4+0xc0300000];
    test edx,1; jz resolve; test edx,0x80; jnz bad;
    test edx,4; jz bad;
    mov eax,ecx; shr eax,10; and eax,0x3ffffc; mov eax,[eax+0xc0000000];
    test eax,1; jz resolve; test eax,4; jz bad;
    mov [ebp-28],eax; and eax,0xfffff000; cmp eax,0x2000000; jae bad;
    cmp eax,0xa0000; jb rights; cmp eax,0x100000; jb bad;
    rights: test edx,2; jz resolve; test dword ptr [ebp-28],2; jz resolve;
    mov eax,ecx; xor eax,[ebp-20]; and eax,0xfffff000; jz commit;
    mov ecx,[ebp-20]; jmp page;
    resolve: inc dword ptr [ebp-24]; cmp dword ptr [ebp-24],6; ja bad;
    inc dword ptr [ebx+{stats+8}];
    push 0; push 0; push ecx; push 1; sti; call {mm}; cli;
    test eax,eax; js failed; jmp retry;
    commit: mov eax,[esi]; cmp [ebp+20],eax; jne unchanged;
    mov edx,[ebp+16]; mov [esi],edx; jmp success;
    unchanged: mov [esi],eax;
    success: and dword ptr [edi+0x70],0xfffffffe; jmp done;
    bad: mov eax,0xc0000005;
    failed: inc dword ptr [ebx+{stats+12}]; or dword ptr [edi+0x70],1;
    done: add esp,16; pop edi; pop esi; pop ebx; popfd; pop ebp; ret 16;'''
    if QUIET:asm=asm.replace(f'inc dword ptr [ebx+{stats+4}];','')
    code=assemble(asm,handler);assert image.alloc(code,1)==handler
    logger=image.reserve(0,16)
    logasm=f'''push ebp; mov ebp,esp; push ebx;
    call lp; lp: pop ebx; sub ebx,lp;
    mov ecx,[ebp+8]; sub ecx,{LOG}; shl ecx,4;
    mov eax,[ebp+12]; mov [ebx+ecx+{stats+32}],eax;
    mov eax,[ebp+16]; mov [ebx+ecx+{stats+36}],eax;
    mov eax,[ebx+{stats}]; mov [ebx+ecx+{stats+40}],eax;
    mov eax,[ebx+{stats+4}]; mov [ebx+ecx+{stats+44}],eax;
    xor eax,eax; pop ebx; pop ebp; ret 16;'''
    logcode=assemble(logasm,logger);assert image.alloc(logcode,1)==logger
    gate=image.reserve(0,16)
    gateasm=f'''pushfd; pushad; mov eax,[esp+40]; cmp eax,{MAGIC}; je validate;
    sub eax,{LOG}; cmp eax,7; ja native;
    validate: mov ecx,fs:[0x124]; cmp byte ptr [ecx+0x137],1; jne native;
    mov edx,[ecx+0x128]; cmp edx,[esp+8]; jne native;
    cmp word ptr [edx+0x6c],0x1b; jne native;
    test dword ptr [edx+0x70],0x20000; jnz native;
    cmp dword ptr [esp+40],{MAGIC}; jne logging;
    call gp; gp: pop ebx; sub ebx,gp;
    cmp byte ptr [ebx+{ex['KeNumberProcessors']}],1; jne native;
    call {cpu}; test eax,eax; jz native;
    popad; popfd; jmp {handler};
    logging: popad; popfd; jmp {logger};
    native: popad; popfd; .byte 0x64,0xa1,0,0,0,0; jmp 0x588c2;'''
    if QUIET:
        gateasm=gateasm.replace(f'call {cpu}; test eax,eax; jz native;',f'''cmp byte ptr [ebx+{stats+16}],1; je admitted;
        ja native; call {cpu}; test eax,eax; jz rejected;
        mov byte ptr [ebx+{stats+16}],1; jmp admitted;
        rejected: mov byte ptr [ebx+{stats+16}],2; jmp native;
        admitted:''')
    gatecode=assemble(gateasm,gate);assert image.alloc(gatecode,1)==gate
    image.data[0x588bc:0x588c2]=relative(0xe9,0x588bc,gate)+b'\x90'
    # Count only the old KERNEL32 CAS #UD, preserving the existing gate.
    hook=meta['config']['hook'];old=image.pe.get_data(hook,6);assert old[0]==0xe9
    oldtarget=hook+5+struct.unpack('<i',old[1:5])[0];count=image.reserve(0,16)
    countasm=f'''pushfd; push eax;
    cmp word ptr [ebp+0x6c],0x1b; jne end;
    cmp dword ptr [ebp+0x68],0x77f05159; jne end;
    call up; up: pop eax; sub eax,up; inc dword ptr [eax+{stats}];
    end: pop eax; popfd; jmp {oldtarget};'''
    c=assemble(countasm,count);assert image.alloc(c,1)==count
    if not QUIET:image.data[hook:hook+6]=relative(0xe9,hook,count)+b'\x90'
    output=image.finish();(OUT/'ntoskrnl.exe').write_bytes(output)
    q=pefile.PE(data=output)
    return {'stats_rva':stats,'handler_rva':handler,'handler_size':len(code),'handler_asm':asm,
        'gate_rva':gate,'gate_size':len(gatecode),'gate_asm':gateasm,'logger_rva':logger,
        'logger_size':len(logcode),'logger_asm':logasm,'ud_counter_rva':count,'ud_counter_asm':countasm,
        'cpu_helper_rva':cpu,'memory_manager_rva':mm,'qsi_entry_rva':0x588bc,'qsi_native_rva':0x588c2,
        'source_sha256':sha(data),'output_sha256':sha(output),'output_size':len(output),
        'original_ud_hook_rva':hook,'original_ud_target_rva':oldtarget,
        'relocation_rva':q.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,'cpu_admission_cached':QUIET,
        'timed_ud_and_fast_counters_disabled':QUIET}

def user():
    data=(BASE/'user/kernel32.dll').read_bytes();p=pefile.PE(data=data)
    old=json.loads((BASE/'user/kernel32.dll.atomic.json').read_text())
    end,_=prefix_end(p);start=max(end,old['cache_rva']+1,old['initializer_rva']+old['initializer_size'],*(x['stub_rva']+x['stub_size'] for x in old['operations']))
    start=(start+15)&~15;image=TailImage(data,start);cache=p.OPTIONAL_HEADER.ImageBase+old['cache_rva']
    native=image.reserve(0,16);first=p.get_data(0x514c,8);assert first.hex()=='8b4c24048b542408'
    nativecode=first+relative(0xe9,native+8,0x5154);assert image.alloc(nativecode,1)==native
    entry=image.reserve(0,16)
    slots={s.name:s.address for d in p.DIRECTORY_ENTRY_IMPORT for s in d.imports if s.name}
    asm=f'''pushfd;
    select: cmp byte ptr [{cache}],1; je compatible; ja native;
    call {old['initializer_rva']}; jmp select;
    native: popfd; jmp {native};
    compatible: popfd; push ebp; mov ebp,esp;
    again: push dword ptr [ebp+16]; push dword ptr [ebp+12]; push dword ptr [ebp+8]; push {MAGIC};
    stc; call dword ptr [{slots[b'NtQuerySystemInformation']}]; jc failure;
    mov ecx,[ebp+8]; mov edx,[ebp+12]; cmp [ebp+16],eax;
    mov esp,ebp; pop ebp; ret 12;
    failure: push eax; call dword ptr [{slots[b'RtlRaiseStatus']}]; int3;'''
    code=assemble(asm,entry);assert image.alloc(code,1)==entry
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    for i in md.disasm(code,entry):
        if any(o.type==X86_OP_MEM and not o.mem.base and not o.mem.index and (o.mem.disp&0xffffffff) in [cache,slots[b'NtQuerySystemInformation'],slots[b'RtlRaiseStatus']] for o in i.operands):image.relocs.add(i.address+i.disp_offset)
    image.data[0x514c:0x5154]=relative(0xe9,0x514c,entry)+b'\x90'*3
    image.use_cave=False;output=image.finish();q=pefile.PE(data=output)
    assert q.OPTIONAL_HEADER.SizeOfImage==0x60000
    assert q.get_data(0x5154,11)==p.get_data(0x5154,11),'Original CMPXCHG address/bytes must remain for the #UD baseline'
    (OUT/'user/kernel32.dll').write_bytes(output)
    return {'entry_rva':entry,'entry_size':len(code),'entry_asm':asm,'native_gateway_rva':native,
        'cache_rva':old['cache_rva'],'initializer_rva':old['initializer_rva'],
        'qsi_iat_rva':slots[b'NtQuerySystemInformation']-p.OPTIONAL_HEADER.ImageBase,
        'raise_iat_rva':slots[b'RtlRaiseStatus']-p.OPTIONAL_HEADER.ImageBase,
        'source_sha256':sha(data),'output_sha256':sha(output),'output_size':len(output),
        'old_cmpxchg_rva':0x5159,'error_contract':'RtlRaiseStatus(error); exact native AV context/parameters are not claimed by this research prototype.'}

def main():
    OUT.mkdir(exist_ok=True);(OUT/'user').mkdir(exist_ok=True)
    for p in BASE.iterdir():
        if p.is_file() and p.name!='build-report.json':shutil.copyfile(p,OUT/p.name)
    for p in (BASE/'user').iterdir():
        if p.is_file():shutil.copyfile(p,OUT/'user'/p.name)
    k=kernel();u=user()
    for name,metadata in [('ntoskrnl.exe',k),('kernel32.dll',u)]:
        folder=OUT if name=='ntoskrnl.exe' else OUT/'user'
        for suffix in ['.static.json','.manifest.json','.atomic.json']:
            path=folder/(name+suffix)
            if path.exists():
                m=json.loads(path.read_text());m.update(output_sha256=metadata['output_sha256'],output_size=metadata['output_size'],cas_syscall_research=True)
                if suffix=='.manifest.json':m['relocation_rva']=k['relocation_rva']
                path.write_text(json.dumps(m,indent=2)+'\n')
    report={'prototype_only':True,'active_v19_unchanged':True,'private_class':hex(MAGIC),'logging_class_base':hex(LOG),
        'kernel':k,'user':u,'kernel32_native_486_body_unchanged':True,'no_SSDT_IDT_changes':True,
        'domain':'One real 386, 32 MiB ordinary user RAM, no NMI/DMA writers; PASSIVE syscall context. Read-only/absent operands use native MmAccessFault and revalidation under CLI.'}
    (OUT/'cas-study.json').write_text(json.dumps(report,indent=2)+'\n');print('Research kernel/user prototype built; v19 remains active',k['output_sha256'],u['output_sha256'])
if __name__=='__main__':main()
