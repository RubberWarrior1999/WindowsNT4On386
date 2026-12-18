"""Bind the hidden-startup hypothesis to the actual accepted parent bytes."""
from v57_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    src=ROOT/'superopt-v43/workload-lab-r5/workload43.c';dll=ROOT/'superopt-v43/workload-lab-r5/NT4PERF.DLL';p=pe(dll.read_bytes())
    assert 'si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;'in src.read_text()
    assert 'si.lpDesktop="winsta0\\\\default"'in src.read_text()
    base=p.OPTIONAL_HEADER.ImageBase;assert base==0x68000000
    start=0x2432;end=0x24b8;raw=p.get_data(start,end-start)
    assert p.get_data(0x2446,10)==bytes.fromhex('c785fcfbffff01000000')
    assert p.get_data(0x2450,9)==bytes.fromhex('66c78500fcffff0000')
    assert p.get_data(0x24b6,2)==bytes.fromhex('ffd0')
    bindings=[]
    for folder in[ROOT/'performance-v56/sync-desktop386-r2/reports/run',ROOT/'performance-v56/CAS-window386-r1/reports/run']:
        meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256'];c=Resident.__new__(Resident);c.data=ram.read_bytes()
        row=next(r for r in meta['all_process_modules']if r['process'].lower()=='winlogon.exe'and r['module']=='nt4perf.dll')
        assert row['base']==base and c.read(base+start,len(raw),row['CR3'])==raw
        bindings.append(dict(folder=str(folder.relative_to(ROOT)),RAM_sha256=sha(ram),CR3=row['CR3'],base=base,compiled_parent_window_RAM_equal=True))
    lab=ROOT/'performance-v56/paint-diagnostic-lab-r3/U43LAB.EXE';lp=pe(lab.read_bytes());imports={d.dll.decode():[i.name.decode()for i in d.imports if i.name]for d in lp.DIRECTORY_ENTRY_IMPORT}
    assert 'ShowWindow'in imports['user32.dll']and 'BeginPaint'in imports['user32.dll']
    assert not any('@'in name for names in imports.values()for name in names)
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    emit('paint/startup-launch-binding.json',dict(parent_source_path=str(src.relative_to(ROOT)),parent_source_sha256=sha(src),parent_DLL_sha256=sha(dll),
        accepted_parent_capture_bindings=bindings,instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(raw,start)],
        startup_structure_base='EBP-430h',dwFlags_store_RVA=0x2446,dwFlags=1,wShowWindow_store_RVA=0x2450,wShowWindow=0,
        actual_parent_uses_hidden_startup_on_guest_winsta0_default=True,
        source_and_bytes_support_hypothesis_not_empirical_root_cause_yet=True,
        r3_PE_imports_are_unadorned_names=True,r3_exe_sha256=sha(lab),imports=imports,
        compiler_link_symbol_stdcall_suffixes_not_actual_PE_import_names=True,
        no_VM_or_accepted_campaign_replay=True,
        docs_guidance_not_an_automatic_NT4_certificate=['https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-showwindow','https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-startupinfoa']))
    print('Actual parent hidden-startup stores bound in2 accepted captures; r3imports correctly unadorned. Startup visibility remains a hypothesis pending r3/control',flush=True)


if __name__=='__main__':main()
