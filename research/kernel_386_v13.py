"""v12 plus independent CPU-family admission at both compatibility entries.

Build from the retained v12 payloads, without the deleted original extraction.
Never issue CPUID unless EFLAGS.ID is writable. Early 486 without CPUID uses
EFLAGS.AC and goes to the native kernel paths. The entire v12 payload survives.
"""
from pathlib import Path
import hashlib,json,struct,sys
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=ROOT/'kernel-386-v13'
EXPECTED={'ntoskrnl.exe':'68bc421fe4aa1e3cc72eb5a6bda51b811da507b56189f523e0b8a71cec1af357',
          'ntkrnlmp.exe':'769ffa30a978a30e226ffbccb7372dc48a77123609d2fb24ee164334bbf7aef1'}
def align(n,a=64):return (n+a-1)//a*a

def build(name):
    src=ROOT/'kernel-386-v12'/name;data=src.read_bytes()
    assert hashlib.sha256(data).hexdigest()==EXPECTED[name]
    m=json.loads((src.parent/(name+'.manifest.json')).read_text())
    assert m['output_sha256']==EXPECTED[name]
    p=pefile.PE(data=data);last=p.sections[-1];keep=p.sections[-2]
    assert p.OPTIONAL_HEADER.ImageBase==0x80100000
    assert last.Name.rstrip(b'\0')==b'.reloc' and keep.Name.rstrip(b'\0')==b'.386fix'
    rva=last.VirtualAddress;assert rva==last.PointerToRawData
    # Each entry saves/restores the complete live flags/GPR state. The native
    # #UD path replays the overwritten TEST/JZ; the PF path tail-jumps to the
    # original stdcall manager, with its caller's original four arguments.
    ud=f'''pushfd; pushad;
    cmp byte ptr fs:[0x138],3; jne ud_native;
    call detect_386; test eax,eax; jz ud_native;
    popad; popfd; jmp {m['vga_dispatch_rva']};
    ud_native: popad; popfd;
    test byte ptr [ebp+0x6c],1; jz {m['config']['fallback']};
    jmp {m['config']['fallthrough']};'''
    cow=f'''pushfd; pushad;
    cmp byte ptr fs:[0x138],3; jne cow_native;
    call detect_386; test eax,eax; jz cow_native;
    popad; popfd; jmp {m['cow_wrapper_rva']};
    cow_native: popad; popfd; jmp {m['cow_native_mm_rva']};'''
    detector='''detect_386:
    pushfd; pop esi;
    mov ecx,esi; xor ecx,0x200000; push ecx; popfd;
    pushfd; pop ecx; push esi; popfd;
    xor ecx,esi; test ecx,0x200000; jz no_cpuid;
    xor eax,eax; cpuid; cmp eax,1; jb deny;
    mov eax,1; cpuid;
    mov ecx,eax; shr eax,8; and eax,15;
    cmp eax,15; jne compare_family;
    shr ecx,20; and ecx,255; add eax,ecx;
    compare_family: cmp eax,3; jne deny;
    mov eax,1; ret;
    no_cpuid:
    mov ecx,esi; xor ecx,0x40000; push ecx; popfd;
    pushfd; pop ecx; push esi; popfd;
    xor ecx,esi; test ecx,0x40000; jnz deny;
    mov eax,1; ret;
    deny: xor eax,eax; ret;'''
    # Assemble a single block so both entries share one detector. Labels for
    # entry RVAs are recovered from explicit non-emitted marker instructions.
    asm=ud+'\ncow_entry:\n'+cow+'\n'+detector
    ks=Ks(KS_ARCH_X86,KS_MODE_32)
    code=bytes(ks.asm(asm,addr=rva)[0])
    decoded=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,rva))
    assert sum(i.size for i in decoded)==len(code)
    # Three PUSHFD/PUSHAD pairs? Only the two outer PUSHADs mark entries;
    # the detector intentionally does not PUSHAD.
    entries=[i.address-1 for i in decoded if i.mnemonic=='pushal']
    assert len(entries)==2 and entries[0]==rva
    cow_rva=entries[1]
    calls=[i for i in decoded if i.mnemonic=='call']
    assert len(calls)==2 and calls[0].op_str==calls[1].op_str
    detect_rva=int(calls[0].op_str,16)
    assert sum(i.mnemonic=='cpuid' for i in decoded)==2
    assert not any(i.mnemonic in ['xadd','cmpxchg','cmpxchg8b','bswap','invlpg'] for i in decoded)
    size=align(len(code));newreloc=rva+size
    reloc=data[rva:rva+last.SizeOfRawData]
    out=bytearray(data[:rva])+code+bytes(size-len(code))+reloc
    for f in ['Misc_VirtualSize','SizeOfRawData']:
        struct.pack_into('<I',out,keep.get_field_absolute_offset(f),newreloc-keep.VirtualAddress)
    for f in ['VirtualAddress','PointerToRawData']:
        struct.pack_into('<I',out,last.get_field_absolute_offset(f),newreloc)
    struct.pack_into('<I',out,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_field_absolute_offset('VirtualAddress'),newreloc)
    struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),p.OPTIONAL_HEADER.SizeOfCode+size)
    struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(newreloc+last.Misc_VirtualSize))
    hook=m['config']['hook'];off=p.get_offset_from_rva(hook)
    assert out[off:off+6]==b'\xe9'+struct.pack('<i',m['vga_dispatch_rva']-hook-5)+b'\x90'
    out[off:off+6]=b'\xe9'+struct.pack('<i',rva-hook-5)+b'\x90'
    pf=m['cow_pf_call_rva'];off=p.get_offset_from_rva(pf)
    assert out[off:off+5]==b'\xe8'+struct.pack('<i',m['cow_wrapper_rva']-pf-5)
    out[off:off+5]=b'\xe8'+struct.pack('<i',cow_rva-pf-5)
    struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),0)
    final=pefile.PE(data=out);struct.pack_into('<I',out,final.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),final.generate_checksum())
    final=pefile.PE(data=out);assert final.verify_checksum()
    # No v12 shim, VGA dispatcher, COW helper, or old relocation byte changes.
    for start,n in [(m['shim_rva'],m['shim_size']),(m['vga_dispatch_rva'],m['vga_dispatch_size'])]:
        assert out[start:start+n]==data[start:start+n]
    assert out[newreloc:newreloc+len(reloc)]==reloc
    oldrel=p.OPTIONAL_HEADER.DATA_DIRECTORY[5];newrel=final.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    assert data[oldrel.VirtualAddress:oldrel.VirtualAddress+oldrel.Size]==out[newrel.VirtualAddress:newrel.VirtualAddress+newrel.Size]
    m.update(output_sha256=hashlib.sha256(out).hexdigest(),previous_kernel_sha256=EXPECTED[name],relocation_rva=newreloc,
             cpu_guard_ud_rva=rva,cpu_guard_cow_rva=cow_rva,cpu_detector_rva=detect_rva,
             cpu_guard_size=len(code),cpu_guard_allocated_size=size,
             previous_v12_code_preserved=True,
             cpu_family_policy='Only NT family 3 plus independently detected family 3 admits compatibility. CPUID is gated by EFLAGS.ID, checks leaf 0/1 and extended family. Without CPUID, mutable AC rejects 486+. Unknown CPUID family/leaf is native. Native #UD and native MmAccessFault bypass all NT compatibility handlers.',
             scope=m['scope']+' v13: independent family detection gates both compatibility entries; 486+ bypasses instruction emulation and eager COW.')
    OUT.mkdir(exist_ok=True)
    for filename,content in [(name,bytes(out)),(name+'.cpu-guards.bin',code)]:
        (OUT/filename).write_bytes(content)
    (OUT/(name+'.cpu-guards.asm')).write_text(asm+'\n',encoding='utf-8')
    (OUT/(name+'.manifest.json')).write_text(json.dumps(m,indent=2)+'\n',encoding='utf-8')
    print(name,'guards',len(code),'bytes;',m['output_sha256'],flush=True)
    return m

if __name__=='__main__':
    for name in EXPECTED:build(name)
