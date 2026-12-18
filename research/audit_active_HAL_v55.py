"""Original UP HAL/kernel spin and IRQL routes: lineage and resident code, not an MP certificate."""
from v55_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    source=ROOT/'reports/installed-boot/disk.img-hal.dll';assert sha(source)=='c896c0faa42bf03dbb4db1db61c5407346b6a12d5e7552184e4b8360c9ec4af6'
    image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    folder=OUT/'system-route-profile386-r2/reports/run';ram=folder/'guest-ram.bin';assert sha(ram)==read(folder/'result.json')['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();md=Cs(CS_ARCH_X86,CS_MODE_32);rows=[]
    frequencies=read(OUT/'system-route-profile386-r1-partial-analysis.json')['frequencies']
    for name in['KfRaiseIrql','KfLowerIrql','KeRaiseIrqlToDpcLevel','KeRaiseIrqlToSynchLevel','KeGetCurrentIrql','KfAcquireSpinLock','KfReleaseSpinLock']:
        symbol=next(e for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name and e.name.decode()==name)
        n=16 if name in['KeGetCurrentIrql','KeRaiseIrqlToDpcLevel','KeRaiseIrqlToSynchLevel'] else 32
        raw=image.get_data(symbol.address,n);resident=cap.read(base+symbol.address,n);assert raw==resident
        rows.append(dict(name=name,RVA=symbol.address,resident_disk_equal=True,bytes_hex=raw.hex(),
            first_window=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(raw,symbol.address)],
            prior_interval_attested_entries=sum(r['attempts']for r in frequencies if name in r['labels']and r['module']=='hal.dll'),
            window_not_whole_function_contract=True))
    kernel=pe((REF/'sources/ntoskrnl.exe').read_bytes());stock=pe((OUT/'original-sources/ntoskrnl.exe').read_bytes());spin=[]
    for name in['KiAcquireSpinLock','KiReleaseSpinLock']:
        e=next(e for e in kernel.DIRECTORY_ENTRY_EXPORT.symbols if e.name and e.name.decode()==name)
        a=kernel.get_data(e.address,1);assert a==stock.get_data(e.address,1)==cap.read(0x80100000+e.address,1)==b'\xc3'
        spin.append(dict(name=name,RVA=e.address,original_UP_RET_unchanged=True,
            prior_interval_attested_entries=sum(r['attempts']for r in frequencies if name in r['labels']and r['module']=='ntoskrnl.exe'),
            MP_noop_not_inferred=True))
    emit('HAL-UP-selected-synchronization-audit.json',dict(HAL_source_sha256=sha(source),kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),
        source_RAM_sha256=sha(ram),HAL_export_windows=rows,kernel_UP_spin_entries=spin,
        original_UP_selection_not_new_optimization=True,
        IRQ_IRQL_and_spin_protocols_not_interchangeable=True,
        HAL_port_IO_and_interrupt_order_preserved=True,
        cannot_remove_IO_or_copy_UP_noop_into_MP_on_frequency_alone=True,
        entry_counts_not_whole_function_cost=True,
        all_caller_ownership_IRQL_fault_debug_and_MP_contracts_not_closed=True,
        no_new_patch_admitted_or_integrated=True))
    print('Original UP HAL windows resident-equal;',[(r['name'],r['prior_interval_attested_entries'])for r in rows],flush=True)
    print('Kernel original UP spin entries are RET:',[(r['name'],r['prior_interval_attested_entries'])for r in spin],flush=True)

if __name__=='__main__':main()
