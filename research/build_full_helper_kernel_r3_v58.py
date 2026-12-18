"""Build full529B helpers as owned driver components, with typed rebinding."""
from v58_common import *
from build_guest_v58 import build,BIN
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import subprocess,re

def main():
    budget(16_000_000);dest=OUT/'full-helper-kernel-probe-r3';assert not dest.exists()
    sources=[ROOT/'performance-v56/context-LEA/resident-helper-original.bin',PARENT/'context-enter20/candidate-helper.bin',PARENT/'context-zero23/candidate-helper.bin']
    bodies=[p.read_bytes()for p in sources];assert list(map(len,bodies))==[529]*3
    for b in bodies:
        assert b[13:25]==bytes.fromhex('e8000000005b81eb522c0f00')
        assert b[416:421]==bytes.fromhex('e8259df3ff')and b[514:519]==bytes.fromhex('e8e50cf5ff')
        assert b[520:]==bytes.fromhex('5f5e5b89ec5dc21000')
    dest.mkdir();header='static const BYTE FullPayload58[3][529] __attribute__((section(".text$unit"),aligned(16)))={'+','.join('{'+','.join(map(str,b))+'}'for b in bodies)+'};\n'
    put(dest/'full_helper_units_v58.h',header.encode());put(dest/'full_helper_kernel_v58.c',(ROOT/'full_helper_kernel_v58.c').read_bytes())
    env=dict(os.environ,PATH=str(BIN)+';'+os.environ.get('PATH',''))
    def run(args,name):
        r=subprocess.run([str(a)for a in args],env=env,capture_output=True);put(dest/name,r.stdout+r.stderr)
        assert r.returncode==0,(name,r.stderr.decode(errors='replace')[-3000:]);return r.stdout.decode(errors='replace')
    flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-mpreferred-stack-boundary=2','-mincoming-stack-boundary=2']
    obj=dest/'driver.obj';run([BIN/'gcc.exe']+flags+['-c',dest/'full_helper_kernel_v58.c','-o',obj],'compile.txt')
    undefined=[s.split()[-1]for s in run([BIN/'nm.exe','-u',obj],'undefined.txt').splitlines()];assert all(s.startswith('__imp__')for s in undefined),undefined
    imports=sorted(s[7:]for s in undefined);image=pe((REF/'sources/ntoskrnl.exe').read_bytes());exports={e.name.decode():e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert all(s.split('@')[0]in exports for s in imports),imports
    assert exports['I386StaticPrepareWrite']==0xf2c40 and exports['ExRaiseStatus']==0x43b2c
    put(dest/'ntoskrnl.def',('LIBRARY ntoskrnl.exe\nEXPORTS\n'+'\n'.join(imports)+'\n').encode())
    run([BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',dest/'ntoskrnl.def','-l',dest/'ntoskrnl.a','-D','ntoskrnl.exe'],'imports.txt')
    driver=dest/'V58FH.SYS'
    run([BIN/'gcc.exe']+flags+['-nostdlib','-Wl,--entry,_DriverEntry@8','-Wl,--subsystem,native','-Wl,--image-base,0x10000','-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4','-Wl,--enable-reloc-section',obj,dest/'ntoskrnl.a','-o',driver],'link.txt')
    raw=driver.read_bytes();linked=pe(raw);patched=bytearray(raw);struct.pack_into('<I',patched,linked.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),linked.generate_checksum())
    put(dest/'linked-before-checksum.sys',raw);driver.write_bytes(patched);linked=pe(bytes(patched));assert linked.verify_checksum()and linked.OPTIONAL_HEADER.Subsystem==1
    symbols={}
    for line in run([BIN/'nm.exe','--defined-only',driver],'symbols.txt').splitlines():
        c=line.split()
        if len(c)==3 and re.fullmatch('[0-9a-fA-F]+',c[0]):symbols[c[2]]=int(c[0],16)-linked.OPTIONAL_HEADER.ImageBase
    assert linked.get_data(symbols['_FullPayload58'],1587)==b''.join(bodies)
    # Retain assembly and mechanically inspect shared callback activation stores.
    dis=run([BIN/'objdump.exe','-d',driver],'disassembly.txt')
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    entry=symbols['_DriverEntry@8'];ops=list(md.disasm(linked.get_data(entry,4096),linked.OPTIONAL_HEADER.ImageBase+entry));active=linked.OPTIONAL_HEADER.ImageBase+symbols['_Active58']
    stores=[dict(PC=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ops if i.mnemonic=='mov'and len(i.operands)==2 and i.operands[0].type==3 and i.operands[0].mem.disp==active and i.operands[1].type==2]
    assert any(i['asm'].endswith(', 1')for i in stores)and any(i['asm'].endswith(', 0')for i in stores),stores
    loader=(ROOT/'kernel_prefix_loader_async_v58.c').read_text().replace('L58[68]!=6','L58[68]!=48')
    loader=loader.replace('V58PrefixProbeR2M1','V58FullHelperR2')
    macros=['#define PROBE_MODE58 0','#define LOADER_JOURNAL58 '+json.dumps('C:'+chr(92)+'V58FHL.BIN'),'#define KERNEL_JOURNAL58 '+json.dumps('C:'+chr(92)+'V58FHK.BIN'),'#define SERVICE_NAME58 "V58FullHelperR3"','#define DRIVER_BASENAME58 "V58FH.SYS"']
    put(dest/'loader.c',('\n'.join(macros)+'\n'+loader).encode());lab=dest/'lab';built=build(dest/'loader.c',lab)
    emit('full-helper-kernel-probe-r3/guest-files.json',[dict(guest='/WINNT/SYSTEM32/V58FH.SYS',source=str(driver.resolve()),sha256=sha(driver))])
    emit('full-helper-kernel-probe-r3/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),driver_source_sha256=sha(ROOT/'full_helper_kernel_v58.c'),driver=str(driver.relative_to(ROOT)),driver_sha256=sha(driver),loader_lab=str(lab.relative_to(OUT)),loader_sha256=built['exe_sha256'],guest_files='full-helper-kernel-probe-r3/guest-files.json',journal='V58FHL.BIN',journal_bytes=65792,
        expected_cases=48,expected_case_ids=list(range(12,60)),reused12_normal_controls_sha256=sha(OUT/'full-helper-kernel386-r1/completed12-normal-case-audit.json'),versions=['original','ENTER20','zero23'],seeds=[0,0xffffffff],kinds=['kernel resident','user demandzero','user touched RW','user crosspage demandzero','user RO IF1','length0','below64K','wrap32','user RO IF0','length5'],expected_exception_kinds=list(range(4,10)),
        units=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p),bytes=529)for p in sources],typed_rebindings=[dict(offset=21,bytes=4,meaning='SUB EBX,copyAnchor-kernelBase'),dict(offset=417,bytes=4,meaning='rel32 original MmAccessFault RVA2CB0A'),dict(offset=515,bytes=4,meaning='rel32 original ExRaiseStatus RVA43B2C')],
        actual_original_kernel_MM_and_raise_implementations=True,source_is_real_PUSHFD_CLI_PUSHAD_frame=True,own_nonpaged_pool_code_copies_freed_before_failed_driver_initialization_returns=True,own_virtual_allocations_freed_each_case=True,private_ordinary_kernel_SEH_restored=True,callback_activation_machine_stores=stores,
        functional_gates=['48remaining cases plus12 reused' ,'Expected exception code only on6error kinds','Source36bytes and restored8GPR/FLAGS','All128 context bytes','Target unchanged before actual atomic update','SEH restored and allocations freed','Kernel image unchanged'],
        scope='Native RtlUnwind catches noncontinuable ExRaiseStatus without clearing flags;12completed normal controls reused,48remaining cases. Complete529B helpers in owned component copies, typed addresses rebound to real NT4 kernel. Own standard allocations and error recovery. No optimized kernel image, no system timing, no universal KD/NMI certificate.',no_IDT_PTE_MSR_or_shared_kernel_code_changes=True,no_admission=True))
    print('Full helper actual NT4 component prepared60cases, typed3fields rebound, own pool/VM lifetime, no kernel image change')

if __name__=='__main__':main()
