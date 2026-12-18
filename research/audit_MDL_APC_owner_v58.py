"""Independent NT4 byte binding of current APC process versus thread owner."""
from v58_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    path=REF/'sources/ntoskrnl.exe';stock_path=ROOT/'performance-v55/original-sources/ntoskrnl.exe';image=pe(path.read_bytes());stock=pe(stock_path.read_bytes())
    folder=PARENT/'context-domain-profile386-r1/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();base=int(meta['kernel_base'],16);md=Cs(CS_ARCH_X86,CS_MODE_32)
    specs=[('IoGetCurrentProcess',0x122e2,10,'Current APC-state process at currentKTHREAD+44'),('PsGetCurrentProcessId',0x37fea,13,'Thread ClientId process at currentETHREAD+1e0'),
        ('PsGetCurrentThreadId',0x37ff8,13,'Thread ClientId thread at currentETHREAD+1e4'),('IoThreadToProcess',0x12cac,13,'Thread process pointer at suppliedETHREAD+22c'),
        ('KiAttachProcess local prefix',0x1602c,44,'Actual attach implementation writes target process ESI into current thread EDI+44 at16050')]
    rows=[]
    for name,rva,length,meaning in specs:
        raw=image.get_data(rva,length);original=stock.get_data(rva,length);resident=cap.read(base+rva,length)
        assert raw==original==resident
        if not name.startswith('Ki'):assert next(e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name and e.name.decode()==name)==rva
        rows.append(dict(name=name,RVA=rva,bytes=raw.hex(),meaning=meaning,stock_disk_resident_equal=True,
            instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(raw,rva)]))
    val=lambda a:struct.unpack('<I',cap.read(a,4))[0]
    snapshot={};k=val(0xffdff124);snapshot['current_kthread']=k
    for label,address in [('APC_process',k+0x44),('owner_process',k+0x22c),('CID_process',k+0x1e0),('CID_thread',k+0x1e4)]:
        try:snapshot[label]=val(address)
        except(ValueError,struct.error)as ex:snapshot[label]=dict(unreadable=str(ex))
    for key in ['APC_process','owner_process']:
        ptr=snapshot.get(key)
        if isinstance(ptr,int)and ptr>=0x80000000:
            try:snapshot[key+'_PID']=val(ptr+0x94)
            except(ValueError,struct.error)as ex:snapshot[key+'_PID']=dict(unreadable=str(ex))
    emit('MDL-identity/APC-versus-owner-native-binding.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),kernel_sha256=sha(path),stock_sha256=sha(stock_path),
        closed_RAM_sha256=sha(ram),bindings=rows,closed_capture_current_thread_example=snapshot,
        snapshot_not_historical_per_event_explanation=True,
        hypothesis='p44 requires APC-state process PID to equal thread ClientId creator PID. A valid attached-thread state can fail that equality. Classify first failure before proposing a separately qualified owner-process identity.',
        original_p44_unchanged_and_no_unqualified_events_promoted=True,
        proposed_owner_pointer_offset_0x22c_derived_from_this_NT4_IoThreadToProcess=True,
        no_guess_from_neighboring_IoGetDeviceToVerify_offset_0x218=True,
        existing_birth_type_CID_TEB_lifetime_guards_not_removed=True,
        future_probe_must_keep_APC_execution_context_separate_from_owner_identity=True,
        new_qualification_and_new_cohort_required_before_generation_correlation=True,
        current_WDK_semantics_background_only_not_NT4_layout_certificate='https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcurrentprocess',
        no_Windows2000_XP_offset_structure_binary_or_certificate_transfer=True))
    print('NT4 getters and attach-write bound stock/disk/RAM:APC+44,CID+1e0/+1e4,owner+22c; historical cause remains hypothesis',flush=True)

if __name__=='__main__':main()
