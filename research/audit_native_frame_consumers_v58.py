"""Bound actual exported RTL consumers; never infer that all KD paths are closed."""
from v58_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM

def main():
    path=REF/'sources/ntoskrnl.exe';stock_path=ROOT/'performance-v55/original-sources/ntoskrnl.exe'
    image=pe(path.read_bytes());stock=pe(stock_path.read_bytes());folder=PARENT/'context-domain-profile386-r1/reports/run'
    meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();base=int(meta['kernel_base'],16);assert base==image.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;records=[]
    for name in ['RtlCaptureStackBackTrace','RtlGetCallersAddress','RtlUnwind']:
        start=next(e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name and e.name.decode()==name)
        old_start=next(e.address for e in stock.DIRECTORY_ENTRY_EXPORT.symbols if e.name and e.name.decode()==name);assert old_start==start
        todo=[start];seen={};calls=[];outside=[]
        while todo:
            pc=todo.pop()
            if pc in seen:continue
            if not start<=pc<start+4096:outside.append(pc);continue
            assert len(seen)<1024
            ins=next(md.disasm(image.get_data(pc,15),pc,count=1));code=bytes(ins.bytes);resident=cap.read(base+pc,len(code));old=stock.get_data(pc,len(code))
            seen[pc]=dict(RVA=pc,bytes=code.hex(),asm=ins.mnemonic+' '+ins.op_str,stock_identical=old==code,resident_identical=resident==code)
            if ins.group(CS_GRP_RET):continue
            if ins.group(CS_GRP_CALL):calls.append(dict(RVA=pc,target=ins.op_str));todo.append(pc+ins.size);continue
            if ins.group(CS_GRP_JUMP):
                if ins.operands[0].type==X86_OP_IMM:todo.append(ins.operands[0].imm)
                else:outside.append(dict(indirect_at=pc,target=ins.op_str))
                if ins.mnemonic!='jmp':todo.append(pc+ins.size)
                continue
            todo.append(pc+ins.size)
        record=dict(name=name,entry_RVA=start,instructions=[seen[k]for k in sorted(seen)],calls_not_transitively_analyzed=calls,out_of_window_or_indirect_targets=outside,
            all_reachable_bytes_stock_identical=all(x['stock_identical']for x in seen.values()),all_reachable_bytes_resident_identical=all(x['resident_identical']for x in seen.values()))
        if name=='RtlCaptureStackBackTrace':
            assert [x['asm']for x in record['instructions']]==['xor eax, eax','ret 0x10']
            record['selected_export_behavior']='Returns0 immediately; bytes after RET are not traversed by this export entry.'
            record['does_not_decode_helper_prologue_or_walk_EBP_from_this_entry']=True
        elif name=='RtlGetCallersAddress':
            record['selected_export_behavior']='Writes zero to each nonNULL output pointer and RET8; no frame/prologue walk in reachable export body.'
            record['does_not_decode_helper_prologue_or_walk_EBP_from_this_entry']=True
            assert not calls and not outside
        else:record['scope']='Reachable RtlUnwind local CFG only; native SEH dispatch/capture/continue/raise callees remain separate obligations.'
        records.append(record)
    assert all(r['all_reachable_bytes_stock_identical']and r['all_reachable_bytes_resident_identical']for r in records)
    emit('context-enter20/native-RTL-frame-consumer-binding.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),kernel_sha256=sha(path),stock_kernel_sha256=sha(stock_path),
        closed_RAM_sha256=sha(ram),kernel_base=base,records=records,
        original_NT4_export_behavior_not_existing_adaptation=True,
        availability_of_neighboring_unreached_code_not_effective_export_selection=True,
        no_exclusion_of_private_entrypoints_external_DBG_KD_or_other_walkers=True,
        no_assumption_debugger_disabled_implies_all_consumers_absent=True,
        no_new_CPU_OS_or_accepted_query_replay=True,no_admission=True))
    print('Original/resident RTL export consumers bound:',[(r['name'],len(r['instructions']))for r in records],flush=True)

if __name__=='__main__':main()
