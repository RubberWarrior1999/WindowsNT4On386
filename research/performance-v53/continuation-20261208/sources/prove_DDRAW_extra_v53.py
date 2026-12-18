"""New 1B14A candidate: prove the eight-byte arithmetic composition, not just EAX."""
from v53_common import *
import z3
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from functools import reduce

def addflags(a,b):
    result=a+b
    return [z3.ULT(result,a),
        z3.Not(reduce(z3.Xor,[z3.Extract(i,i,result)==1 for i in range(8)])),
        z3.Extract(4,4,a^b^result)==1,result==0,
        z3.Extract(31,31,result)==1,
        z3.Extract(31,31,~(a^b)&(a^result))==1]

def main():
    source=REF/'consumer-images/ddraw.dll';image=pe(source.read_bytes())
    old=bytes.fromhex('6bc0030fafcb03c8');new=bytes.fromhex('8d04400fafcb03c8')
    assert image.get_data(0x1b14a,8)==old
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    assert [o.size for o in md.disasm(old,0x1b14a)]==[3,3,2]
    assert [o.size for o in md.disasm(new,0x1b14a)]==[3,3,2]
    regs=[z3.BitVec('entry_'+n,32) for n in ['EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI']]
    a,c,_,b=regs[:4]
    orig=regs[:];alt=regs[:]
    orig[0]=a*3;alt[0]=a+(a<<1)
    common=c*b
    orig[1]=common+orig[0];alt[1]=common+alt[0]
    oflags=addflags(common,orig[0]);nflags=addflags(common,alt[0])
    solver=z3.Solver();solver.add(z3.Or(*[x!=y for x,y in zip(orig+oflags,alt+nflags)]))
    query=OUT/'SMT/DDRAW-extra-1B14A/full-GPR-and-flags.smt2'
    put(query,solver.to_smt2().encode());answer=str(solver.check());assert answer=='unsat'
    feasible=z3.Solver();assert str(feasible.check())=='sat'
    overlaps=[e.rva for block in image.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type and 0x1b14a<=e.rva<0x1b152]
    assert not overlaps
    composition=read(PREV/'DDRAW-function-contract-r1.json')
    refs=[]
    for row in composition['instructions']:
        for target in row['successors']:
            if 0x1b14a<target<0x1b152 and row['rva'] not in [0x1b14a,0x1b14d,0x1b150]:refs.append(dict(source=row['rva'],target=target))
    assert not refs
    emit('DDRAW-extra-1B14A-proof.json',dict(proved=True,scope='Arithmetic window and preserved function CFG only',
        source_sha256=sha(source),RVA=0x1b14a,old=old.hex(),new=new.hex(),
        changed_bytes=3,length_unchanged=True,instruction_boundaries=[3,6,8],
        mathematical_precondition='true',domain_feasible=True,result=answer,
        all_256_GPR_bits=True,all_six_defined_endpoint_flags=True,
        query_sha256=sha(query),query_path=str(query),
        memory_or_stack_accesses_in_window=0,
        intermediate_IMUL_undefined_flags_not_assumed_equal=True,
        second_IMUL_uses_identical_operands=True,final_ADD_defines_all_six_arithmetic_flags=True,
        unexpected_incoming_edges_in_preserved_function_CFG=refs,overlapping_relocations=overlaps,
        RF_and_arbitrary_debugger_context_edits_not_certified=True,
        global_code_consumers_and_system_admission_not_proved=True,
        inherited_1B17C_proof_not_rerun=True))
    print('New 1B14A eight-byte composition: UNSAT for any GPR or final-flag mismatch',flush=True)

if __name__=='__main__':main()
