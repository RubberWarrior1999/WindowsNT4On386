"""Build owned demand-start NT4 test drivers; no system candidate integration."""
from v58_common import *
from build_guest_v58 import build,BIN
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import subprocess,re


def main():
    budget(16_000_000);assert resumption_verified()
    dest=OUT/'kernel-prefix-probe-async-r1';assert not dest.exists()
    bodies=[(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes(),
        (PARENT/'context-enter20/candidate-helper.bin').read_bytes(),(PARENT/'context-zero23/candidate-helper.bin').read_bytes()]
    units=[b[:125]+bytes.fromhex('5f5e5b89ec5dc21000')for b in bodies]
    md=Cs(CS_ARCH_X86,CS_MODE_32);traces=[];legal=[]
    for version,unit in enumerate(units):
        ops=list(md.disasm(unit,0));assert sum(i.size for i in ops)==134
        legal.append([i.address for i in ops]);trace=[0]
        for i in ops:
            if i.mnemonic=='ret':trace.append(0xffffffff)
            elif i.mnemonic=='rep stosd':trace.extend([i.address]*([32,15,21][version]-1)+[i.address+i.size])
            else:trace.append(i.address+i.size)
        traces.append(trace)
    assert list(map(len,traces))==[77,66,69]
    driver_source=(ROOT/'kernel_prefix_probe_async_v58.c').read_bytes();loader_source=(ROOT/'kernel_prefix_loader_async_v58.c').read_bytes()
    env=dict(os.environ,PATH=str(BIN)+';'+os.environ.get('PATH',''))
    records=[]
    for mode in [1,2]:
        folder=dest/('mode'+str(mode));folder.mkdir(parents=True)
        active=[u[:125]+b'\xcc'+u[125:]if mode==2 else u for u in units]
        header='#define PROBE_MODE58 '+str(mode)+'\n'
        header+='static const BYTE Payload58[3]['+str(len(active[0]))+'] __attribute__((section(".text$unit"),aligned(16)))={'+','.join('{'+','.join(str(v)for v in u)+'}'for u in active)+'};\n'
        header+='static const DWORD LegalCount58[3]={'+','.join(str(len(t))for t in legal)+'};\n'
        header+='static const DWORD LegalPC58[3][96]={'+','.join('{'+','.join(str(v)for v in t)+'}'for t in legal)+'};\n'
        put(folder/'kernel_prefix_units_v58.h',header.encode());put(folder/'kernel_prefix_probe_async_v58.c',driver_source)
        def run(args,name):
            result=subprocess.run([str(a)for a in args],env=env,capture_output=True)
            put(folder/name,result.stdout+result.stderr);assert result.returncode==0,(name,result.stderr.decode(errors='replace')[-3000:])
            return result.stdout.decode(errors='replace')
        flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector',
            '-fno-asynchronous-unwind-tables','-fno-unwind-tables','-mpreferred-stack-boundary=2','-mincoming-stack-boundary=2']
        obj=folder/'driver.obj';run([BIN/'gcc.exe']+flags+['-c',folder/'kernel_prefix_probe_async_v58.c','-o',obj],'compile.txt')
        undefined=[s.split()[-1]for s in run([BIN/'nm.exe','-u',obj],'undefined.txt').splitlines()]
        assert all(s.startswith('__imp__')for s in undefined),undefined
        imports=sorted(s[7:]for s in undefined)
        kernel=pe((REF/'sources/ntoskrnl.exe').read_bytes());exports={s.name.decode()for s in kernel.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
        assert all(s.split('@')[0]in exports for s in imports)
        definition=folder/'ntoskrnl.def';put(definition,('LIBRARY ntoskrnl.exe\nEXPORTS\n'+'\n'.join(imports)+'\n').encode())
        lib=folder/'ntoskrnl.a';run([BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',definition,'-l',lib,'-D','ntoskrnl.exe'],'imports.txt')
        driver=folder/('V58KA'+str(mode)+'.SYS')
        run([BIN/'gcc.exe']+flags+['-nostdlib','-Wl,--entry,_DriverEntry@8','-Wl,--subsystem,native','-Wl,--image-base,0x10000',
            '-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4',
            '-Wl,--enable-reloc-section',obj,lib,'-o',driver],'link.txt')
        raw=driver.read_bytes();image=pe(raw);assert image.OPTIONAL_HEADER.Subsystem==1
        assert image.OPTIONAL_HEADER.MajorOperatingSystemVersion==4 and image.FILE_HEADER.Machine==0x14c
        assert len(image.DIRECTORY_ENTRY_BASERELOC)>0
        checksum=image.generate_checksum();patched=bytearray(raw);at=image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',patched,at,checksum)
        put(folder/'linked-before-checksum.sys',raw);driver.write_bytes(bytes(patched));image=pe(driver.read_bytes());assert image.verify_checksum()
        symbols={}
        for line in run([BIN/'nm.exe','--defined-only',driver],'symbols.txt').splitlines():
            columns=line.split()
            if len(columns)==3 and re.fullmatch('[0-9a-fA-F]+',columns[0]):symbols[columns[2]]=int(columns[0],16)-image.OPTIONAL_HEADER.ImageBase
        entry=symbols['_DriverEntry@8'];payload=symbols['_Payload58'];assert entry==image.OPTIONAL_HEADER.AddressOfEntryPoint
        section=next(s for s in image.sections if s.VirtualAddress<=payload<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData))
        assert section.Characteristics&0x20000000 and not section.Characteristics&0x80000000
        assert image.get_data(payload,len(active[0])*3)==b''.join(active)
        actual_imports=[(d.dll.decode(),[i.name.decode()for i in d.imports])for d in image.DIRECTORY_ENTRY_IMPORT]
        assert actual_imports==[('ntoskrnl.exe',[s.split('@')[0]for s in imports])]
        # A dedicated user-mode launcher creates only its uniquely named demand service,
        # captures the driver-written file, and deletes its own service afterwards.
        macros=['#define PROBE_MODE58 '+str(mode),
            '#define LOADER_JOURNAL58 '+json.dumps('C:'+chr(92)+'V58AL'+str(mode)+'.BIN'),
            '#define KERNEL_JOURNAL58 '+json.dumps('C:'+chr(92)+'V58KA'+str(mode)+'.BIN'),
            '#define SERVICE_NAME58 '+json.dumps('V58PrefixAsyncR1M'+str(mode)),
            '#define DRIVER_BASENAME58 '+json.dumps(driver.name)]
        loader=ROOT/('kernel_prefix_loader_async_mode'+str(mode)+'_v58.c');put(loader,('\n'.join(macros)+'\n').encode()+loader_source)
        built=build(loader,folder/'lab')
        files=[dict(guest='/WINNT/SYSTEM32/'+driver.name,source=str(driver.resolve()),sha256=sha(driver))]
        emit(str((folder/'guest-files.json').relative_to(OUT)),files)
        records.append(dict(mode=mode,driver=str(driver.relative_to(ROOT)),driver_sha256=sha(driver),entry_RVA=entry,payload_RVA=payload,
            unit_bytes=len(active[0]),unit_sha256=[hashlib.sha256(u).hexdigest()for u in active],imports=actual_imports,
            native_subsystem=True,compiler_i386=True,relocations_present=True,checksum_verified=True,payload_RX_not_writable=True,
            loader_lab=str((folder/'lab').relative_to(OUT)),loader_sha256=built['exe_sha256'],
            guest_files=str((folder/'guest-files.json').relative_to(OUT)),journal='V58AL'+str(mode)+'.BIN',journal_bytes=65792,
            expected_cases=6,expected_seeds=[0,0xffffffff],versions=['original','ENTER20','zero23'],
            prerequisites=[]if mode==0 else['Mode0 actual NT4 normal-control bank passed and closed WORK delta verified'],
            kernel_driver_returns_failed_initialization_deliberately=True,no_loaded_persistent_driver_or_service_expected=True))
    emit('kernel-prefix-probe-async-r1/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),records=records,
        driver_source_sha256=sha(ROOT/'kernel_prefix_probe_async_v58.c'),loader_source_sha256=sha(ROOT/'kernel_prefix_loader_async_v58.c'),
        case_layout='Kernel journal DWORD64+case*128; user journal64DWORD header followed by complete65536B kernel journal; events2048+16*n.',
        expected_TF_body_PC_traces=traces,TF_optional_CALL_border=True,TF_expected_ready_offset=125,
        native_breakpoint_entry_4038F_40392_supplies_PCminus1=True,
        context_layout_binding_sha256=sha(PARENT/'context-zero23/NT4-user-context-binding.json'),
        actual_dispatch_local_CFG_sha256=sha(OUT/'exceptions/actual-exception-dispatch-local-CFG.json'),
        independent_actual_CPL0_evidence_not_CPL3_certificate_transfer=True,
        scope='Private134B prefixes plus own epilogue in a demand-loaded test driver, ordinary owned kernel stack, original NT4 exception dispatch and own ordinary SEH record. BP mode inserts INT3 at125. No full MM helper or optimized kernel image.',
        no_IDT_MSR_PTE_or_shared_kernel_patch=True,no_exploitation_or_external_target=True,
        no_native_coordinator_started=True,no_admission_or_integration=True,
        ordinary_driver_entry_file_IO_and_own_service_only=True,
        stop_for_review_on_failure_without_accepted_case_replay=True))
    print('Private CPL0 NT4 prefix drivers/launchers prepared:TF6,BP6;normal6reference reused; normal qualification gates exceptional modes; no VM launched',flush=True)


if __name__=='__main__':main()
