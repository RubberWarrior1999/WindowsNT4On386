"""Exact-export CFG evidence and concurrency counterexamples for remaining CAS."""
from v43_common import *
from inspect_installed_boot import FAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_IMM
from collections import deque
import z3 as z

def cfg(p,entry,end,target):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;todo=deque([entry]);seen={};parent={entry:None};unresolved=[]
    while todo and len(seen)<512:
        at=todo.popleft()
        if at in seen:continue
        if not entry<=at<end:unresolved.append(dict(source=at,reason='outside bounded root'));continue
        ins=list(md.disasm(p.get_data(at,15),at,count=1))
        if not ins:unresolved.append(dict(source=at,reason='decode failed'));continue
        i=ins[0];seen[at]=dict(rva=at,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str);nexts=[]
        if i.mnemonic.startswith('ret') or i.mnemonic in ['iretd','int3']:continue
        if i.mnemonic.startswith('j'):
            if i.operands[0].type==X86_OP_IMM:nexts.append(i.operands[0].imm)
            else:unresolved.append(dict(source=at,reason='indirect branch'))
            if i.mnemonic!='jmp':nexts.append(at+i.size)
        else:nexts.append(at+i.size)
        for n in nexts:
            if n not in parent:parent[n]=at
            if n not in seen:todo.append(n)
    path=[]
    if target in seen:
        node=target
        while node is not None:path.append(node);node=parent[node]
        path.reverse()
    return dict(root=entry,end_bound=end,target=target,direct_CFG_reaches_target=target in seen,path=path,instructions=list(seen.values()),unresolved=unresolved,
                feasible_input_path_proved=False,indirect_and_external_references_closed=False,call_exception_paths_closed=False)

def main():
    source=OUT/'windows/am386-dx40-performance-v43-B6';fs=FAT16(source/'vm/disk-cas-lab.img')
    try:raw=fs.content('/WINNT/SYSTEM32/NTDLL.DLL')
    finally:fs.close()
    p=fast_pe(raw);exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};assert exports['RtlEnterCriticalSection']==0x7600 and exports['RtlTryEnterCriticalSection']==0x7708
    a=read(OUT/'Windows-analysis.json');runs=[r for r in a['results'] if r.get('CPU')=='am386-dx40' and r['status']=='QUALIFIED_NEW_EXPERIMENT'];rows=[]
    for at,root,end,name in [(0x768d,0x7600,0x76d0,'RtlEnterCriticalSection'),(0x7716,0x7708,0x7754,'RtlTryEnterCriticalSection'),(0xcdc4,0xccf8,0xcddc,'private helper at CCF8 (name unresolved)')]:
        c=cfg(p,root,end,at);assert c['direct_CFG_reaches_target'];observed=[]
        for run in runs:
            matches=[x for x in run['profile']['rows'] if x['module']=='ntdll.dll' and x['rva']==at and not x['benchmark_diagnostic']]
            observed.append(dict(case=run['case'],UD=sum(x['UD']for x in matches),attempts=sum(x['attempts']for x in matches)))
        rows.append(dict(rva=at,function=name,export_root=(root in exports.values()),cfg=c,observed=observed,replacement_approved=False,
             expected=0 if at==0xcdc4 else 0xffffffff,desired='new event handle' if at==0xcdc4 else 0,
             reason='conditional first-writer publication; losing newly created handle is closed via exact NtClose stub' if at==0xcdc4 else 'claim only free LockCount=-1; failed CAS must preserve lock/waiter count',
             already_native_fast_path='RtlEnterCriticalSection uses LOCK INC at 7611; not a new v43 substitution' if at==0x768d else None))
    m=z.BitVec('contended_LockCount',32);s=z.Solver();cas=z.If(m==z.BitVecVal(0xffffffff,32),z.BitVecVal(0,32),m);s.add(m!=0xffffffff,cas!=0);assert s.check()==z.sat
    put(OUT/'smt/CAS-lockcount-unconditional-XCHG.smt2',s.to_smt2().encode());count_example=str(s.model())
    h1,h2=z.BitVecs('winner_handle loser_handle',32);s=z.Solver();s.add(h1!=0,h2!=0,h1!=h2)
    after_first=h1;cas_second=z.If(after_first==0,h2,after_first);xchg_second=h2;s.add(cas_second!=xchg_second);assert s.check()==z.sat
    put(OUT/'smt/CAS-first-publisher-XCHG.smt2',s.to_smt2().encode());handle_example=str(s.model())
    assert exports['NtClose']==0x7854 and exports['NtCreateEvent']==0x78b4
    emit('CAS-function-consumers.json',dict(image_sha256=hashlib.sha256(raw).hexdigest(),rows=rows,
         counterexamples=[dict(case='LockCount preserved on failed claim',query='sat',model=count_example,invalid_replacement='unconditional XCHG zero'),dict(case='concurrent first publisher and losing handle close',query='sat',model=handle_example,invalid_replacement='XCHG overwrites winner with loser handle, then NtClose closes that stored loser handle')],
         diagnostic_XADD_paths=[dict(rva=0xcd56,following_call=0x29408,role='failed event creation -> RtlRaiseStatus export' if exports.get('RtlRaiseStatus')==0x29408 else 'failed creation -> raising helper',retain_observable_exception_context=True),dict(rva=0xcd80,following_call=0x29408,role='failed delay -> raising helper',retain_observable_exception_context=True)],
         no_memory_exception_or_reference_certificate=True))
    checks=[]
    for file in ['CAS-lockcount-unconditional-XCHG.smt2','CAS-first-publisher-XCHG.smt2']:
        s=z.Solver();s.from_file(str(OUT/'smt'/file));answer=str(s.check());assert answer=='sat';checks.append(dict(file=file,result=answer,expected='sat'))
    emit('CAS-supplement-regressions.json',dict(passed=True,queries=checks,CFG_roots=3,candidate_instruction_boundaries_from_direct_CFG=True,all_paths_or_exception_closure=False))
    print('Three CAS function contexts; two concurrent/state counterexamples retained',flush=True)

if __name__=='__main__':main()
