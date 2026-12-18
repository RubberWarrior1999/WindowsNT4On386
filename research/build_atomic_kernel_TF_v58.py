"""Build full529B helpers as owned driver components, with typed rebinding."""
from v58_common import *
from build_guest_v58 import build,BIN
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import subprocess,re

def main():
    budget(16_000_000);dest=OUT/'atomic-kernel-TF-probe-r1';assert not dest.exists()
    sources=[OUT/'atomic-EA-fold/original-selected-XADD87.bin',OUT/'atomic-EA-fold/candidate-selected-XADD87.bin',OUT/'atomic-FLAG-merge/EA-plus-flags-compact-selected83.bin']
    bodies=[p.read_bytes()for p in sources];assert list(map(len,bodies))==[87,87,83]
    for x in bodies:
        assert x[5:11]==bytes.fromhex('e8000000005b')and x[11:13]==bytes.fromhex('81eb')and x[38]==0xe8 and x[-5]==0xe9
    dest.mkdir();header='static const DWORD UnitBytes58[3]={87,87,83};\nstatic const BYTE AtomicPayload58[3][160] __attribute__((section(".text$unit"),aligned(16)))={'+','.join('{'+','.join(map(str,x))+'}'for x in bodies)+'};\n'
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    unit_legal=[[i.address for i in md.disasm(x,0)]for x in bodies]
    helper=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes();helper_legal=[i.address for i in md.disasm(helper,0)]
    header+='static const DWORD UnitLegalCount58[3]={'+','.join(str(len(x))for x in unit_legal)+'};\n'
    header+='static const DWORD UnitLegal58[3][64]={'+','.join('{'+','.join(map(str,x))+'}'for x in unit_legal)+'};\n'
    header+='static const DWORD HelperLegalCount58='+str(len(helper_legal))+';\nstatic const DWORD HelperLegal58['+str(len(helper_legal))+']={'+','.join(map(str,helper_legal))+'};\n'
    put(dest/'atomic_kernel_units_v58.h',header.encode());put(dest/'atomic_kernel_TF_v58.c',(ROOT/'atomic_kernel_TF_v58.c').read_bytes())
    env=dict(os.environ,PATH=str(BIN)+';'+os.environ.get('PATH',''))
    def run(args,name):
        r=subprocess.run([str(a)for a in args],env=env,capture_output=True);put(dest/name,r.stdout+r.stderr)
        assert r.returncode==0,(name,r.stderr.decode(errors='replace')[-3000:]);return r.stdout.decode(errors='replace')
    flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-mpreferred-stack-boundary=2','-mincoming-stack-boundary=2']
    obj=dest/'driver.obj';run([BIN/'gcc.exe']+flags+['-c',dest/'atomic_kernel_TF_v58.c','-o',obj],'compile.txt')
    undefined=[s.split()[-1]for s in run([BIN/'nm.exe','-u',obj],'undefined.txt').splitlines()];assert all(s.startswith('__imp__')for s in undefined),undefined
    imports=sorted(s[7:]for s in undefined);image=pe((REF/'sources/ntoskrnl.exe').read_bytes());exports={e.name.decode():e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert all(s.split('@')[0]in exports for s in imports),imports
    assert exports['I386StaticPrepareWrite']==0xf2c40 and exports['ExRaiseStatus']==0x43b2c
    put(dest/'ntoskrnl.def',('LIBRARY ntoskrnl.exe\nEXPORTS\n'+'\n'.join(imports)+'\n').encode())
    run([BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',dest/'ntoskrnl.def','-l',dest/'ntoskrnl.a','-D','ntoskrnl.exe'],'imports.txt')
    driver=dest/'V58XT.SYS'
    run([BIN/'gcc.exe']+flags+['-nostdlib','-Wl,--entry,_DriverEntry@8','-Wl,--subsystem,native','-Wl,--image-base,0x10000','-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4','-Wl,--enable-reloc-section',obj,dest/'ntoskrnl.a','-o',driver],'link.txt')
    raw=driver.read_bytes();linked=pe(raw);patched=bytearray(raw);struct.pack_into('<I',patched,linked.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),linked.generate_checksum())
    put(dest/'linked-before-checksum.sys',raw);driver.write_bytes(patched);linked=pe(bytes(patched));assert linked.verify_checksum()and linked.OPTIONAL_HEADER.Subsystem==1
    symbols={}
    for line in run([BIN/'nm.exe','--defined-only',driver],'symbols.txt').splitlines():
        c=line.split()
        if len(c)==3 and re.fullmatch('[0-9a-fA-F]+',c[0]):symbols[c[2]]=int(c[0],16)-linked.OPTIONAL_HEADER.ImageBase
    assert linked.get_data(symbols['_AtomicPayload58'],480)==b''.join(x+bytes(160-len(x))for x in bodies)
    # Retain assembly and mechanically inspect shared callback activation stores.
    dis=run([BIN/'objdump.exe','-d',driver],'disassembly.txt')
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    entry=symbols['_DriverEntry@8'];ops=list(md.disasm(linked.get_data(entry,4096),linked.OPTIONAL_HEADER.ImageBase+entry));active=linked.OPTIONAL_HEADER.ImageBase+symbols['_Active58']
    stores=[dict(PC=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ops if i.mnemonic=='mov'and len(i.operands)==2 and i.operands[0].type==3 and i.operands[0].mem.disp==active and i.operands[1].type==2]
    assert any(i['asm'].endswith(', 1')for i in stores)and any(i['asm'].endswith(', 0')for i in stores),stores
    loader=(ROOT/'kernel_prefix_loader_async_v58.c').read_text().replace('L58[68]!=6','L58[68]!=6')
    lo=loader.index(' SC_HANDLE previous58=');hi=loader.index(' DWORD chars58=',lo);loader=loader[:lo]+loader[hi:]
    macros=['#define PROBE_MODE58 0','#define LOADER_JOURNAL58 '+json.dumps('C:'+chr(92)+'V58XTL.BIN'),'#define KERNEL_JOURNAL58 '+json.dumps('C:'+chr(92)+'V58XTK.BIN'),'#define SERVICE_NAME58 "V58AtomicTFR1"','#define DRIVER_BASENAME58 "V58XT.SYS"']
    put(dest/'loader.c',('\n'.join(macros)+'\n'+loader).encode());lab=dest/'lab';built=build(dest/'loader.c',lab)
    emit('atomic-kernel-TF-probe-r1/guest-files.json',[dict(guest='/WINNT/SYSTEM32/V58XT.SYS',source=str(driver.resolve()),sha256=sha(driver))])
    emit('atomic-kernel-TF-probe-r1/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),driver_source_sha256=sha(ROOT/'atomic_kernel_TF_v58.c'),driver=str(driver.relative_to(ROOT)),driver_sha256=sha(driver),loader_lab=str(lab.relative_to(OUT)),loader_sha256=built['exe_sha256'],guest_files='atomic-kernel-TF-probe-r1/guest-files.json',journal='V58XTL.BIN',journal_bytes=65792,
        expected_cases=6,arithmetic_indices=[2,3],trace_record_words=12,trace_start_DWORD=1024,trace_cap=1260,code_receipt_start_DWORD=900,versions=['original87','EA87','EA_FLAGS83'],kinds=['kernel resident','user touchedRW','user crosspageRW','userRO_IF1','userRO_IF0'],initial_values=[0,1,0x7fffffff,0xffffffff],addends=[1,0xffffffff,1,1],incoming_arithmetic_FLAGS=[0,0x8d5,0x45,0x890],
        units=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p),bytes=len(x))for p,x in zip(sources,bodies)],typed_rebinding_offsets=[13,39,'len-4'],private_RET_offset=128,unit_stride=160,
        actual_canonical_helper_original529=True,original_MM_and_ExRaiseStatus_and_RtlUnwind=True,expected_noncontinuable_exceptions=0,live_context_capture_PC=0x801f2cbd,TF_stop_at_own_caller=True,source_TF_set_and_only_own_stop_clears_it=True,callback_activation_machine_stores=stores,
        no_new_PIT_measurement_or_accepted_campaign_replay=True,no_IDT_PTE_MSR_or_shared_kernel_code_changes=True,scope='Whole selected XADD original/EA/EA_FLAGS single-step in actual NT4, real helper and own kernel RAM; snapshot128B at live helperF2CBD, no post-return dead-context identity requirement. Native handler re-armsTF and clears it only at own stop. Six new TF cases, no normal60 replay.',no_admission=True))
    print('Complete selected XADD NT4 components prepared60newcases; actual helper, native unwind, no timing replay')

if __name__=='__main__':main()
