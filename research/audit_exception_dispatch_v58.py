"""Actual local NT4 exception dispatcher CFG, with all unexpanded calls explicit."""
from v58_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM


def main():
    path=REF/'sources/ntoskrnl.exe';oldpath=ROOT/'performance-v55/original-sources/ntoskrnl.exe'
    image=pe(path.read_bytes());old=pe(oldpath.read_bytes());folder=PARENT/'context-domain-profile386-r1/reports/run'
    meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
    resident=Resident.__new__(Resident);resident.data=ram.read_bytes();base=int(meta['kernel_base'],16)
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    names={e.address:e.name.decode()for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    dispatch=next(md.disasm(image.get_data(0x3fdec,5),0x3fdec));assert dispatch.mnemonic=='call'and dispatch.operands[0].imm==0x19520
    todo=[0x19520];seen={};calls=[];outside=[]
    while todo:
        pc=todo.pop()
        if pc in seen:continue
        if not 0x19520<=pc<0x1a520:outside.append(dict(target=pc,reason='outside explicit local CFG window'));continue
        assert len(seen)<1200
        ins=next(md.disasm(image.get_data(pc,15),pc,count=1));raw=bytes(ins.bytes)
        memories=[]
        for operand in ins.operands:
            if operand.type==X86_OP_MEM:
                m=operand.mem;memories.append(dict(base=ins.reg_name(m.base),index=ins.reg_name(m.index),scale=m.scale,displacement=m.disp,bytes=operand.size,access=operand.access))
        seen[pc]=dict(RVA=pc,bytes=raw.hex(),asm=ins.mnemonic+' '+ins.op_str,memories=memories,
            stock_identical=raw==old.get_data(pc,len(raw)),resident_identical=raw==resident.read(base+pc,len(raw)))
        if ins.group(CS_GRP_RET):continue
        if ins.group(CS_GRP_CALL):
            target=ins.operands[0].imm if ins.operands[0].type==X86_OP_IMM else None
            calls.append(dict(RVA=pc,target_RVA=target,target_asm=ins.op_str,export_name=names.get(target),transitively_analyzed=False))
            todo.append(pc+ins.size);continue
        if ins.group(CS_GRP_JUMP):
            if ins.operands[0].type==X86_OP_IMM:todo.append(ins.operands[0].imm)
            else:outside.append(dict(indirect_at=pc,target=ins.op_str))
            if ins.mnemonic!='jmp':todo.append(pc+ins.size)
            continue
        if ins.mnemonic in ['hlt','iretd']:outside.append(dict(terminal_at=pc,instruction=ins.mnemonic));continue
        todo.append(pc+ins.size)
    assert all(r['stock_identical']and r['resident_identical']for r in seen.values())
    emit('exceptions/actual-exception-dispatch-local-CFG.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        actual_dispatch_call_RVA=0x3fdec,actual_dispatch_entry_RVA=0x19520,
        instructions=[seen[k]for k in sorted(seen)],calls_not_expanded=sorted(calls,key=lambda r:r['RVA']),outside=outside,
        stock_disk_resident_all_reachable_bytes_equal=True,kernel_sha256=sha(path),stock_sha256=sha(oldpath),RAM_sha256=sha(ram),
        no_closed_consumer_claim_based_only_on_local_CFG=True,no_kernel_patch_or_CPU_OS_query_replay=True))
    print('Actual exception dispatch local CFG',len(seen),'instructions;',len(calls),'unexpanded calls;',len(outside),'outside targets')
    for r in sorted(calls,key=lambda r:r['RVA']):print(hex(r['RVA']),hex(r['target_RVA'])if r['target_RVA']is not None else r['target_asm'],r['export_name'])


if __name__=='__main__':main()
