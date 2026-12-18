"""NT4-specific MDL allocation/cleanup boundaries, source bytes and exact size policy."""
from v55_common import *
from symbolic_native_v55 import State,execute,store,bv,load
from prove_native_contracts_v55 import common,query
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import z3

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());stock=pe((OUT/'original-sources/ntoskrnl.exe').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    folder=OUT/'branch-route-profile386-r1/reports/run';ram=folder/'guest-ram.bin';assert sha(ram)==read(folder/'result.json')['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();records=[]
    specs=[('IoAllocateMdl',0x1169a,0x117ec),('IoFreeMdl',0x12242,0x122a4),('MmCreateMdl',0x1fd80,0x1fdf4),
        ('MmProbeAndLockPages',0x1f378,0x1f73d)]
    imports={e.address:e.name.decode()if e.name else str(e.ordinal)for lib in image.DIRECTORY_ENTRY_IMPORT for e in lib.imports}
    for name,lo,hi in specs:
        disk=image.get_data(lo,hi-lo);resident=cap.read(0x80100000+lo,hi-lo)
        differences=[dict(RVA=lo+i,disk=disk[i],resident=resident[i])for i in range(len(disk))if disk[i]!=resident[i]]
        ops=list(md.disasm(resident,lo));calls=[]
        for i in ops:
            if i.mnemonic!='call':continue
            calls.append(dict(RVA=i.address,bytes=i.bytes.hex(),operand=i.op_str,
                imported_name=imports.get(i.operands[0].mem.disp&0xffffffff)if i.operands[0].type==3 else None,
                transitive_contract_not_closed=True))
        records.append(dict(name=name,RVA=lo,bytes=hi-lo,original_NT4_body_equal=disk==stock.get_data(lo,hi-lo),
            resident_disk_equal=not differences,resident_differences=differences,
            instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ops],calls=calls,
            exception_edges_not_exhaustively_recovered=name=='MmProbeAndLockPages'))
    free=next(r for r in records if r['name']=='IoFreeMdl')
    assert not any(c['operand']=='0x1f7d6'for c in free['calls'])
    assert any(c['operand']=='0x1fac4'for c in free['calls'])and any(c['operand']=='0xa662'for c in free['calls'])
    probe=next(r for r in records if r['name']=='MmProbeAndLockPages')
    assert any(c['RVA']==0x1f71e and c['operand']=='0x1f7d6'for c in probe['calls'])
    # Exact inline IoAllocateMdl bound; no layout or certificate imported from another Windows.
    length=z3.BitVec('NT4_IoAllocateMdl_Length',32);offset=z3.BitVec('NT4_IoAllocateMdl_offset',32)
    off64=z3.ZeroExt(32,offset);len64=z3.ZeroExt(32,length);pages=z3.LShR(off64+len64+4095,12);size=pages*4+28
    pre=z3.And(z3.ULE(offset,bv(4095)),z3.ULE(length,bv(0x7fffffff)))
    shape=z3.Or(z3.ULE(pages,z3.BitVecVal(23,64)),z3.ULE(size,z3.BitVecVal(65535,64)))
    maximum=16376
    policy=query('NT4-IoAllocateMdl-exact-page-bound',pre,shape!=(z3.ULE(off64+len64,z3.BitVecVal(maximum*4096,64))))
    assert policy['accepted'];emit('MDL/IoAllocateMdl-exact-page-bound.json',policy)
    overflow=query('NT4-MDL-SizeWORD-overflow-negative',z3.And(pre,z3.UGT(size,z3.BitVecVal(65535,64))),
        z3.ZeroExt(48,z3.Extract(15,0,size))!=size)
    assert overflow['status']=='COUNTEREXAMPLE';emit('MDL/SizeWORD-overflow-negative.json',overflow)
    # Close the previously excluded zero-Length endpoint separately, without rerunning positive-length proofs.
    s=State('MDLZero');sp=s.r['esp'];va=z3.BitVec('MDLZero_VA',32)
    s.memory=store(store(s.memory,sp+bv(4),va,4),sp+bv(8),bv(0),4)
    paths,_=execute(image,0x1fd52,s);assert len(paths)==1
    expected=z3.If((va&bv(4095))==0,bv(0x40001c),bv(0x400020))
    zero=query('NT4-MmSizeOfMdl-zero-length-endpoint',common(s),paths[0].r['eax']!=expected)
    assert zero['accepted'];emit('MDL/MmSizeOfMdl-zero-length-endpoint.json',zero)
    wrong=query('NT4-MmSizeOfMdl-zero-naive-ceil-negative',common(s),
        paths[0].r['eax']!=z3.If((va&bv(4095))==0,bv(28),bv(32)))
    assert wrong['status']=='COUNTEREXAMPLE';emit('MDL/zero-naive-ceil-negative.json',wrong)
    low=query('NT4-MDL-zero-Length-SizeWORD-only',common(s),
        z3.Extract(15,0,paths[0].r['eax'])!=z3.If((va&bv(4095))==0,bv(28,16),bv(32,16)))
    assert low['accepted'];emit('MDL/zero-Length-SizeWORD-only.json',low)
    frequency=read(OUT/'branch-route-profile386-r1-predicate-analysis.json')['all_PC_phase_CPL_rows']
    counts={name:sum(r['attempts']for r in frequency if name in r['labels'])for name in[
        'IoAllocateMdl','IoFreeMdl','MmSizeOfMdl','MmCreateMdl','MmProbeAndLockPages','MmUnlockPages','MmMapLockedPages','MmUnmapLockedPages']}
    emit('MDL/active-allocation-lifetime-contracts.json',dict(kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),source_RAM_sha256=sha(ram),
        function_bindings=records,actual_interval_entry_counts=counts,
        NT4_private_layout=dict(header_bytes=28,PFN_bytes=4,Size_store_bits=16,
            fixed_lookaside_allocation_bytes=120,fixed_lookaside_max_pages=23),
        IoAllocateMdl_size_policy=policy,maximum_described_pages=maximum,
        aligned_maximum_Length_bytes=maximum*4096,unaligned_maximum_Length='16376*4096-(VA&4095)',
        allocations_may_still_fail_inside_valid_size_policy=True,
        IoAllocateMdl_lifetime='Small descriptors use original native SList lookaside; fallback allocator and optional IRP linkage retain their own ownership/serialization requirements',
        IoFreeMdl_lifetime='Conditional unmap then lookaside return or ExFreePool; no direct MmUnlockPages call; one descriptor only, not a proved chain walk',
        MmCreateMdl_lifetime='Caller-supplied nonnull storage is initialized directly; null storage calls pool type2. Allocation-failure behavior must be composed with that allocator, not inferred from a newer SDK.',
        stack_MDL_warning_is_a_concrete_contract='Caller-owned stack storage cannot be passed to a freeing path that returns it to a lookaside or ExFreePool; no stack-MDL replacement was created',
        partial_probe_cleanup_block=dict(RVA=0x1f71b,unlock_call=0x1f71e,raise_status_call=0x1f726,
            direct_cleanup_path_exists=True,all_SEH_partial_progress_paths_not_closed=True),
        balanced_global_counts_do_not_prove_per_object_generations_or_PFN_release=True,
        zero_Length_return_contract=zero,zero_Length_naive_algebra_negative=wrong,zero_Length_low_SizeWORD_relation=low,
        positive_Length_contract_reused_not_replayed=True,
        modern_primary_comparison_sources=['https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatemdl',
            'https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreemdl'],
        later_OS_limits_or_structures_not_transferred=True,
        no_MDL_validation_or_cleanup_removed=True,no_new_candidate_admitted_or_integrated=True))
    print('Actual MDL routes:',counts,flush=True)
    print('NT4 allocation size policy proved:<=16376 pages; native SList lookaside23pages; IoFree does not directly unlock; zero-Length DWORD/WORD distinction preserved',flush=True)

if __name__=='__main__':main()
