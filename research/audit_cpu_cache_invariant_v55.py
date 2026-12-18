"""Bind existing cache producers/readers and one observed resident epoch; not a global write-closure certificate."""
from v55_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    kernel=REF/'sources/ntoskrnl.exe';image=pe(kernel.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    meta=read(ROOT/'kernel-386-v20/cas.json')['kernel'];cache=meta['stats_rva']+16
    assert cache==0xf9c90 and image.get_data(cache,1)==b'\0'
    md=Cs(CS_ARCH_X86,CS_MODE_32);gate=list(md.disasm(image.get_data(meta['gate_rva'],meta['gate_size']),meta['gate_rva']))
    writes=[i for i in gate if i.mnemonic=='mov'and i.op_str.startswith('byte ptr [ebx + 0xf9c90],')]
    assert len(writes)==2 and {i.op_str.rsplit(', ',1)[1]for i in writes}=={'1','2'}
    helper=next(i for i in gate if i.mnemonic=='call'and i.op_str=='0xf2c00')
    assert helper.address<min(i.address for i in writes)
    references=[];pattern=struct.pack('<I',cache);raw=kernel.read_bytes();position=0
    while True:
        at=raw.find(pattern,position)
        if at<0:break
        position=at+1
        try:rva=image.get_rva_from_offset(at)
        except Exception:rva=None
        references.append(dict(file_offset=at,RVA=rva,role='Literal occurrence only; not complete pointer/write closure'))
    snapshot=ROOT/'performance-v54/api-second-site386-r1/reports/run';ram=snapshot/'guest-ram.bin'
    assert sha(ram)==read(snapshot/'result.json')['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();va=base+cache;physical=cap.physical(va)
    observed=cap.read(va,1)[0];assert observed==1
    cr3=0x30000;pde=struct.unpack_from('<I',cap.data,cr3+(va>>22)*4)[0]
    pte=struct.unpack_from('<I',cap.data,(pde&~4095)+((va>>12)&1023)*4)[0]
    section=next(s for s in image.sections if s.VirtualAddress<=cache<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData))
    historic=read(OUT/'historical-active-user-frequency.json')
    original_analysis=read(ROOT/historic['source_analysis'])
    matching=[r for r in original_analysis['results']if r['case']=='am386-dx40-performance-v43-B6'][0]
    assert matching['profile']['images']['ntoskrnl.exe']['sha256']==sha(kernel)
    emit('cpu-cache/producer-resident-invariant-audit.json',dict(kernel_sha256=sha(kernel),cache_RVA=cache,
        disk_initial_value=0,observed_value=observed,source_RAM_sha256=sha(ram),
        section=dict(name=section.Name.decode().rstrip('\0'),characteristics=hex(section.Characteristics),
            marked_not_paged=bool(section.Characteristics&0x08000000),discardable=bool(section.Characteristics&0x02000000)),
        observed_mapping=dict(VA=va,CR3=cr3,PDE=hex(pde),PTE=hex(pte),physical=physical,
            hardware_present=True,supervisor=not bool(pte&4),ordinary_RAM_not_VGA=not(0xa0000<=physical<0x100000)),
        actual_gate_instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in gate],
        producer_validation='Current-process user trap ownership/mode, protected NT frame, KeNumberProcessors exactly1; call full CPU-compatible helper; zero result publishes2, nonzero publishes1',
        positive_cache_only_design='Only byte1 may bypass repeated physical feature test; cache0/2/other use unchanged detector. Existing caller family/count guards remain.',
        module_literal_occurrences=references,
        direct_producer_and_readers_from_build_metadata_bound=True,
        no_global_pointer_alias_or_all_writer_closure_from_literal_search=True,
        valid_epoch_invariant_obligation='Byte1 originates only from admitted producer; actual CPU feature behavior fixed for the epoch; cache does not alias caller writable memory, remains resident and is not reused/unloaded',
        new_read_may_add_fault_or_debug_watchpoint_observation=True,
        historical_qualified_cohort_same_complete_kernel_SHA256=True,
        actual_detector_dynamic_call_count_still_pending=True,
        candidate_not_admitted_or_integrated=True))
    print('Existing positive cache bound: disk0 -> resident1; nonpaged section, supervisor present PTE; direct producer proved, global alias/debug closure open',flush=True)

if __name__=='__main__':main()
