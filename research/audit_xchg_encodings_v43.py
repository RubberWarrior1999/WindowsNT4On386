from v43_common import *
from inspect_installed_boot import FAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    fs=FAT16(ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img');rows=[];md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True
    names={'ntoskrnl.exe','ntdll.dll','kernel32.dll','csrsrv.dll','win32k.sys','ntfs.sys','afd.sys','msvcrt.dll','gdi32.dll','user32.dll','vga.dll','vga.sys','videoprt.sys'};images=[]
    try:
      for path in fs.files:
        name=path.rsplit('/',1)[-1].lower()
        if name not in names:continue
        raw=fs.content(path);p=fast_pe(raw);images.append(dict(module=name,sha256=hashlib.sha256(raw).hexdigest()))
        fixes=[e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3]
        for sec in p.sections:
            if not sec.Characteristics&0x20000000 or b'\xf0\x87' not in sec.get_data():continue
            for at,size,op,args in md.disasm_lite(sec.get_data(),sec.VirtualAddress):
                b=p.get_data(at,size)
                if len(b)!=3 or b[:2]!=b'\xf0\x87' or b[2]>>6 or b[2]&7 in [4,5]:continue
                new=bytes([0x87,b[2]|0x40,0]);rows.append(dict(module=name,rva=at,old=b.hex(),new=new.hex(),asm=op+' '+args,
                 opcode_fixup_overlap=any(f<at+size and at<f+4 for f in fixes),same_size=True,extra_NOP=False,
                 effect='implicit memory-XCHG lock plus explicit zero displacement; same base and DS',
                 code_reachability='UNRESOLVED',loaded_prefix_state='UNRESOLVED',frequency='UNKNOWN',exception_and_observer_closure=False,approved=False))
    finally:fs.close()
    emit('XCHG-exact-encoding-candidates.json',dict(images=images,rows=rows,space_certified=0,reference_cycles_not_used=True))
    print('Exact-size XCHG prefix candidates',len(rows),flush=True)

if __name__=='__main__':main()
