"""Bounded call/branch closure rooted in this NT4's exported wait routines."""
from v51_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86 import X86_OP_MEM,X86_OP_REG,X86_OP_IMM
from collections import deque

def main():
    path=REF/'sources/ntoskrnl.exe';image=pe(path.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    exports={e.name.decode():e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    root_names=['KeWaitForSingleObject','KeWaitForMultipleObjects','ZwYieldExecution']
    roots={n:exports[n]for n in root_names if n in exports}
    queue=deque((rva,0)for rva in roots.values());visited={};calls=[];unknown=[];publication=[];stack=[]
    exec_ranges=[(s.VirtualAddress,s.VirtualAddress+min(s.Misc_VirtualSize,s.SizeOfRawData))for s in image.sections if s.Characteristics&0x20000000]
    while queue and len(visited)<20000:
        pc,depth=queue.popleft()
        if pc in visited:continue
        if not any(a<=pc<b for a,b in exec_ranges):unknown.append(dict(rva=pc,reason='outside file-backed executable ranges'));continue
        ops=list(md.disasm(image.get_data(pc,15),pc,count=1))
        if not ops:unknown.append(dict(rva=pc,reason='decode failure'));continue
        op=ops[0];record=dict(rva=pc,depth=depth,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str);visited[pc]=record
        if op.mnemonic=='mov'and len(op.operands)==2:
            dst,src=op.operands
            if dst.type==X86_OP_MEM:
                mem=dst.mem;segment=op.reg_name(mem.segment)if mem.segment else None
                if (segment=='fs'and mem.disp==0x124)or(not mem.base and not mem.index and mem.disp&0xffffffff==0xffdff124):publication.append(record)
            if dst.type==X86_OP_REG and op.reg_name(dst.reg)=='esp'and src.type==X86_OP_MEM:stack.append(record)
        if op.group(CS_GRP_RET):continue
        if op.group(CS_GRP_JUMP)or op.group(CS_GRP_CALL):
            immediate=bool(op.operands and op.operands[0].type==X86_OP_IMM)
            if immediate:
                target=op.operands[0].imm
                # PE image RVAs are used as the disassembly origin, so relative
                # call/jump operands are already RVAs, not preferred VAs.
                if op.group(CS_GRP_CALL):
                    calls.append(dict(source=pc,target=target,depth=depth))
                    if depth<3:queue.append((target,depth+1))
                    else:unknown.append(dict(rva=pc,target=target,reason='bounded call depth'))
                else:queue.append((target,depth))
            else:unknown.append(dict(rva=pc,reason='computed call or jump',asm=record['asm']))
            if op.group(CS_GRP_JUMP)and op.mnemonic=='jmp':continue
        if op.mnemonic not in ['int3','ud2','hlt']:queue.append((pc+op.size,depth))
    result=dict(source_sha256=sha(path),roots=roots,max_call_depth=3,max_instructions=20000,
        instructions_examined=len(visited),queued_at_bound=len(queue),publication_candidates=publication,
        memory_ESP_load_candidates=stack,unknown_routes=unknown,calls=calls,
        instruction_map=[visited[k]for k in sorted(visited)],
        current_thread_absolute_address_from_NT4_export=0xffdff124,
        FS_relative_matches_are_candidates_requiring_descriptor_binding=True,
        all_scheduler_paths_closed=False,exclusive_execution_identity=False,
        thread_state_or_CR3_not_used_as_identity=True,corrected_timing_intervals=[],
        changed_kernel_or_observer=False)
    emit('NT4-scheduler-wait-CFG.json',result)
    print('NT4 wait CFG',len(visited),'instructions; publication candidates',publication,'stack handoff candidates',stack,'unknown routes',len(unknown),flush=True)

if __name__=='__main__':main()
