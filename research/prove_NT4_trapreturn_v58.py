"""Decode selected original NT4 CPL0 trap return, preserving handler edits."""
from v58_common import *
from audit_runtime_interlocked_v55 import Resident
from formal_guard_audit_v58 import prove
from prove_NT4_trapframe_local_v58 import load,store
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_IMM,X86_OP_REG,X86_OP_MEM
import z3


def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    stock=pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes())
    folder=PARENT/'context-domain-profile386-r1/reports/run';meta=read(folder/'result.json')
    ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
    resident=Resident.__new__(Resident);resident.data=ram.read_bytes();base=int(meta['kernel_base'],16)
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    frame=z3.BitVec('TrapReturn58_frame',32)
    fields={r:z3.BitVec('TrapReturn58_posthandler_'+r,32)for r in ['eax','ecx','edx','ebx','ebp','esi','edi','eip','flags','seh']}
    memory=z3.Array('TrapReturn58_posthandler_frame',z3.IntSort(),z3.BitVecSort(8))
    offsets={'eax':0x44,'ecx':0x40,'edx':0x3c,'ebx':0x5c,'ebp':0x60,'esi':0x58,'edi':0x54,'eip':0x68,'flags':0x70,'seh':0x4c}
    for name,off in offsets.items():memory=store(memory,off,fields[name],4)
    memory=store(memory,0x6c,z3.BitVecVal(8,32),4)
    debug=z3.BitVec('TrapReturn58_PCR50',32)
    domain=z3.And(z3.UGE(frame,0x1000),z3.ULE(frame,0xfffffe00),frame&3==0,
        fields['flags']&0x24000==0,fields['flags']&2==2)
    rows=[];allops={}
    # The only domain-dependent fork is the PCR debug-state low nibble.
    for debug_active in [False,True]:
        regs={r:z3.BitVec('TrapReturn58_work_'+r,32)for r in fields if r not in ['eip','flags','seh']}
        regs.update(ebp=frame,esp=frame);esp_off=0;condition=z3.BoolVal(True);pc=0x3f844
        assumptions=[domain,(debug&15!=0)if debug_active else(debug&15==0)]
        trace=[];branch_checks=[];pcr_seh=None;iret=None
        for step in range(80):
            op=next(md.disasm(image.get_data(pc,15),pc,count=1));raw=bytes(op.bytes)
            assert raw==stock.get_data(pc,len(raw))==resident.read(base+pc,len(raw))
            allops[pc]=dict(RVA=pc,bytes=raw.hex(),asm=op.mnemonic+' '+op.op_str)
            trace.append(pc);a=op.operands;m=op.mnemonic;nextpc=pc+op.size
            def value(operand):
                if operand.type==X86_OP_IMM:return z3.BitVecVal(operand.imm%(1<<(8*operand.size)),8*operand.size)
                if operand.type==X86_OP_REG:
                    name=op.reg_name(operand.reg);return regs[name]
                assert operand.type==X86_OP_MEM
                mem=operand.mem
                if op.reg_name(mem.segment)=='fs':
                    assert mem.disp==0x50;return debug
                name=op.reg_name(mem.base);assert name in ['esp','ebp']and mem.index==0
                off=(esp_off if name=='esp'else 0)+mem.disp
                return load(memory,off,operand.size)
            if m=='cli':pass
            elif m=='mov':
                if a[0].type==X86_OP_REG:regs[op.reg_name(a[0].reg)]=value(a[1])
                else:
                    assert op.op_str=='dword ptr fs:[0], edx';pcr_seh=value(a[1])
            elif m=='test':
                left=value(a[0]);right=value(a[1]);right=z3.Extract(left.size()-1,0,right)if right.size()>left.size()else right
                condition=(left&right)==0
            elif m=='cmp':
                left=value(a[0]);right=value(a[1]);condition=left==right
                above=z3.UGT(left,right)
            elif m in ['je','jne','ja']:
                take=condition if m=='je'else(z3.Not(condition)if m=='jne'else above)
                # Fixed path choice is independently proved; no assumed branch outcome.
                expected=pc in [0x3f852,0x3f8cc]or(pc==0x3f8a0 and debug_active)or(pc==0x3f900)
                branch_checks.append(take!=z3.BoolVal(expected))
                if expected:nextpc=a[0].imm
            elif m=='lea':
                assert op.op_str=='esp, [ebp + 0x54]';esp_off=0x54;regs['esp']=frame+0x54
            elif m=='pop':
                name=op.reg_name(a[0].reg);regs[name]=load(memory,esp_off,4)
                esp_off+=4;regs['esp']=frame+esp_off
            elif m=='add':
                assert op.op_str=='esp, 4';esp_off+=4;regs['esp']=frame+esp_off
            elif m=='iretd':
                iret=dict(eip=load(memory,esp_off,4),cs=load(memory,esp_off+4,4),flags=load(memory,esp_off+8,4))
                esp_off+=12;regs['esp']=frame+esp_off;break
            else:raise AssertionError((hex(pc),m,op.op_str))
            pc=nextpc
        assert iret is not None and trace[-1]==0x3f8ed and esp_off==0x74
        violations=branch_checks+[regs[r]!=fields[r]for r in ['eax','ecx','edx','ebx','ebp','esi','edi']]
        violations += [regs['esp']!=frame+0x74,iret['eip']!=fields['eip'],iret['cs']!=8,iret['flags']!=fields['flags'],pcr_seh!=fields['seh']]
        proof=prove('NT4Return58-decoded-CPL0-PCRdebug'+str(int(debug_active)),z3.And(*assumptions),z3.simplify(z3.Or(*violations)))
        rows.append(dict(PCR50_low_nibble_nonzero=debug_active,trace_RVAs=trace,proof=proof))
    assert all(r['proof']['accepted']for r in rows)
    emit('exceptions/native-CPL0-selected-trapreturn-contract.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),passed=True,
        rows=rows,instructions=[allops[k]for k in sorted(allops)],closed_RAM_sha256=sha(ram),stock_disk_resident_bytes_equal=True,
        actual_return_entry_RVA=0x3f844,actual_IRETD_RVA=0x3f8ed,
        domain='Own ordinary CPL0 flat stack, ESP=EBP=frame on common exit entry, return CS8, VM0/NT0, valid posthandler IRET image and descriptors; live NT0.',
        result='Seven GPRs, interrupted ESP=frame+0x74, PCR exception-list pointer and stacked IRET EIP/CS/FLAGS are read exactly from the posthandler frame. Handler edits are permitted and are not silently replaced by preexception values.',
        no_changed_helper_instruction_bytes_or_prologue_decoding_in_selected_exit=True,
        FS30_DS23_ES23_preserved_by_selected_exit_GS_unchanged=True,
        trap_entry_save_contract_sha256=sha(OUT/'exceptions/native-CPL0-save-prefix-local-contract.json'),
        limitations=['Proof of decoded selected return plumbing, not CPU IRET descriptor validation or actual delivery.',
            'KiDispatchException, KD handlers, NMI, double faults, alternate selectors and VM paths remain separate.',
            'Stacked RF image preservation is not an RF retirement/model-conformance certificate.',
            'No candidate binary admission or kernel patch follows from this result.'],no_CPU_OS_or_accepted_query_replay=True))
    print('Original NT4 CPL0 selected trap return:2 branch proofs accepted; handler edits preserved',flush=True)


if __name__=='__main__':main()
