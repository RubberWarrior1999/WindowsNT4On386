"""Identical resident-memory CAS workload against actual v19 and v20 releases."""
from kernel_cas_v20 import ROOT,BASE,OUT,Image,assemble,sha,pefile,struct,json
from inspect_installed_boot import FAT16
import sys,shutil
BENCH=ROOT/'cas-measure-v19-v20';N=30000;REPS=8;WARM=4096

def build():
    BENCH.mkdir(exist_ok=True)
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');src=fs.content('/WINNT/SYSTEM32/WINLOGON.EXE');nt=pefile.PE(data=fs.content('/WINNT/SYSTEM32/NTDLL.DLL'));fs.close()
    ex={s.name:s.address for s in nt.DIRECTORY_ENTRY_EXPORT.symbols if s.name};ids={}
    for name in [b'NtQueryPerformanceCounter',b'NtLockVirtualMemory']:
        b=nt.get_data(ex[name],5);assert b[0]==0xb8;ids[name.decode()]=int.from_bytes(b[1:],'little')
    im=Image(src,nonpaged=False);p=im.pe;original=p.OPTIONAL_HEADER.AddressOfEntryPoint;state=im.alloc(bytes(4096),4096);entry=im.reserve(0,16)
    asm=f'''pushfd; pushad; call anchor; anchor: pop esi; sub esi,anchor;
    lea edi,[esi+{state}]; mov dword ptr [edi],0x20be0001;
    mov dword ptr [edi+0x14],{N}; mov dword ptr [edi+0x18],{REPS};
    mov [edi+0x20],edi; mov dword ptr [edi+0x24],4096;
    push 1; lea eax,[edi+0x24]; push eax; lea eax,[edi+0x20]; push eax; push -1; call lockvm;
    mov [edi+0xc],eax; test eax,eax; js failed;
    lea eax,[edi+0x90]; push eax; lea eax,[edi+0x80]; push eax; call qpc;
    test eax,eax; js failed;
    xor ebp,ebp; mov ebx,{WARM}; call workload;
    mov ebp,2; mov ebx,{WARM}; call workload;
    test eax,eax; jne failed; cmp dword ptr [edi+0x40],0; jne failed;
    mov dword ptr [edi+8],0;
    block: mov eax,[edi+8]; mov ebp,eax; shr ebp,1; xor ebp,eax; and ebp,1; shl ebp,1;
    push 0; lea eax,[edi+0x80]; push eax; call qpc;
    mov ebx,{N}; call workload; mov [edi+0x70],eax;
    push 0; lea eax,[edi+0x88]; push eax; call qpc;
    mov eax,[edi+8]; shl eax,5; lea edx,[edi+eax+0x100];
    mov eax,[edi+8]; mov [edx],eax; mov eax,ebp; shr eax,1; mov [edx+4],eax;
    mov dword ptr [edx+8],{N};
    mov eax,[edi+0x88]; mov ecx,[edi+0x8c]; sub eax,[edi+0x80]; sbb ecx,[edi+0x84];
    mov [edx+12],eax; mov [edx+16],ecx;
    mov eax,[edi+0x70]; mov [edx+20],eax; test eax,eax; jne failed;
    mov eax,[edi+0x40]; mov [edx+24],eax; mov [edx+28],ebp;
    test ebp,ebp; jnz check_failure; cmp eax,1; jne failed; jmp block_ok;
    check_failure: test eax,eax; jne failed;
    block_ok: inc dword ptr [edi+8]; cmp dword ptr [edi+8],{2*REPS}; jb block;
    mov dword ptr [edi],0x20bed00d; jmp finish;
    failed: mov [edi+4],eax; or dword ptr [edi+0x10],1; mov dword ptr [edi],0x20bebad0;
    finish: popad; popfd; jmp {original};
    workload: mov dword ptr [edi+0x40],0; push ebp; push 1; lea eax,[edi+0x40]; push eax;
    mov eax,0x77f0514c; call eax; dec ebx; jnz workload; ret;
    qpc: mov eax,{ids['NtQueryPerformanceCounter']}; lea edx,[esp+4]; int 0x2e; ret 8;
    lockvm: mov eax,{ids['NtLockVirtualMemory']}; lea edx,[esp+4]; int 0x2e; ret 16;'''
    code=assemble(asm,entry);assert im.alloc(code,1)==entry
    struct.pack_into('<I',im.data,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),entry)
    b=im.finish();(BENCH/'winlogon.exe').write_bytes(b)
    m=dict(source_sha256=sha(src),output_sha256=sha(b),entry_rva=entry,original_entry_rva=original,state_rva=state,
           iterations_per_block=N,repetitions_per_case=REPS,warmup_per_case=WARM,blocks=REPS*2,syscall_ids=ids,asm=asm,
           workload='Aligned resident DWORD, expected 0/new 1 on success, expected 2/new 1 on mismatch, reset to 0 before each call.',
           timed_loop_includes='Reset + pushes + call + decrement/branch; all identical between actual releases. Checks/logging outside each timed block.',
           order='Case = (block XOR (block >> 1)) & 1; alternating success/failure and failure/success pairs.',
           diagnostic_kernel_instrumentation=False,same_guest_benchmark_binary_for_both_versions=True)
    (BENCH/'benchmark.json').write_text(json.dumps(m,indent=2)+'\n');print('Identical benchmark built',len(b),m['output_sha256'])

def prepare(version):
    assert version in ['19','20'];folder=BENCH/('v'+version);folder.mkdir(exist_ok=True);(folder/'user').mkdir(exist_ok=True)
    payload=ROOT/('kernel-386-v'+version);m={}
    for name,rel,key in [('ntoskrnl.exe','ntoskrnl.exe','kernel'),('kernel32.dll','user/kernel32.dll','user')]:
        source=(BASE/rel).read_bytes();b=(payload/rel).read_bytes();(folder/rel).write_bytes(b);m[key]=dict(source_sha256=sha(source),output_sha256=sha(b))
    (folder/'cas-study.json').write_text(json.dumps(m,indent=2)+'\n');shutil.copyfile(BENCH/'winlogon.exe',folder/'user/winlogon.exe');shutil.copyfile(BENCH/'benchmark.json',folder/'benchmark.json')
    import prepare_cas_lab as prep
    prep.OUT=folder;sys.argv=[sys.argv[0],'cas-measure'+version+'-386'];prep.main(baseline_config='86box-v19.cfg')

if __name__=='__main__':
    if len(sys.argv)==1:build()
    else:prepare(sys.argv[1])
