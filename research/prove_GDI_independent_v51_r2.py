"""Small independent x86-32 model for the exact PolyTextOutW register window.

No imported synthesis semantics. All eight GPR and six arithmetic flags are
observable at the common successor. No memory operand is admitted except LEA's
address expression, which performs no access. This is not a module certificate.
"""
from v51_common import *
import z3, capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

REGS = 'eax ecx edx ebx esp ebp esi edi'.split()
FLAGS = 'CF PF AF ZF SF OF'.split()
OLD = bytes.fromhex('8bc76bc0288bd603c63bf0')
NEW = bytes.fromhex('8d04bf8bd68d44c6003bf0')

def bv(n): return z3.BitVecVal(n & 0xffffffff, 32)
def common_flags(a,b,r,subtract):
    low = [z3.Extract(i,i,r)==1 for i in range(8)]
    parity = low[0]
    for bit in low[1:]: parity=z3.Xor(parity,bit)
    return dict(CF=z3.ULT(a,b) if subtract else z3.ULT(r,a),
        PF=z3.Not(parity),AF=(a^b^r)&16!=0,ZF=r==0,
        SF=z3.Extract(31,31,r)==1,
        OF=((a^b)&(a^r)&0x80000000!=0) if subtract else
           (~(a^b)&(a^r)&0x80000000!=0))

def execute(code, initial, initial_flags, label):
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    state=dict(initial);flags=dict(initial_flags);decoded=[];offset=0
    for op in md.disasm(code,0x16d32):
        assert op.address==0x16d32+offset;offset+=op.size
        args=op.operands
        def value(arg):
            if arg.type==X86_OP_REG:
                name=op.reg_name(arg.reg);assert name in REGS and arg.size==4
                return state[name]
            assert arg.type==X86_OP_IMM
            return bv(arg.imm)
        def destination():
            assert args[0].type==X86_OP_REG and args[0].size==4
            name=op.reg_name(args[0].reg);assert name in REGS;return name
        if op.mnemonic=='mov':
            assert len(args)==2;state[destination()]=value(args[1])
        elif op.mnemonic=='lea':
            assert len(args)==2 and args[1].type==X86_OP_MEM
            mem=args[1].mem;assert not mem.segment
            address=bv(mem.disp)
            if mem.base: address=address+state[op.reg_name(mem.base)]
            if mem.index: address=address+state[op.reg_name(mem.index)]*mem.scale
            state[destination()]=address
        elif op.mnemonic=='imul':
            assert len(args)==3
            product=z3.SignExt(32,value(args[1]))*z3.SignExt(32,value(args[2]))
            result=z3.Extract(31,0,product);state[destination()]=result
            overflow=product!=z3.SignExt(32,result)
            flags=dict(CF=overflow,OF=overflow,**{name:z3.Bool(label+'_'+name+'_undefined') for name in ['PF','AF','ZF','SF']})
        elif op.mnemonic in ['add','cmp']:
            assert len(args)==2;a=value(args[0]);b=value(args[1])
            subtract=op.mnemonic=='cmp';r=a-b if subtract else a+b
            flags=common_flags(a,b,r,subtract)
            if not subtract:state[destination()]=r
        else:raise AssertionError((op.address,op.mnemonic,op.op_str))
        decoded.append(dict(rva=op.address,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str))
    assert offset==len(code)
    return state,flags,decoded

def main():
    source=REF/'consumer-images/gdi32.dll';image=pe(source.read_bytes())
    assert image.get_data(0x16d32,11)==OLD
    initial={name:z3.BitVec('initial_'+name,32) for name in REGS}
    initial_flags={name:z3.Bool('initial_'+name) for name in FLAGS}
    domain=z3.Solver();domain.add(z3.BoolVal(True));put(OUT/'SMT/GDI-independent-v51-r2/domain.smt2',domain.to_smt2().encode());domain_status=str(domain.check());assert domain_status=='sat'
    old,of,od=execute(OLD,initial,initial_flags,'old')
    new,nf,nd=execute(NEW,initial,initial_flags,'new')
    difference=z3.Or(*[old[k]!=new[k]for k in REGS],*[of[k]!=nf[k]for k in FLAGS])
    solver=z3.Solver();solver.add(difference);put(OUT/'SMT/GDI-independent-v51-r2/equivalence.smt2',solver.to_smt2().encode());status=str(solver.check());assert status=='unsat'
    mutant=bytearray(NEW);assert mutant[2]==0xbf;mutant[2]=0x7f
    mutated,mf,md=execute(bytes(mutant),initial,initial_flags,'mutant')
    negative=z3.Solver();negative.add(z3.Or(*[old[k]!=mutated[k]for k in REGS],*[of[k]!=mf[k]for k in FLAGS]))
    put(OUT/'SMT/GDI-independent-v51-r2/altered-scale.smt2',negative.to_smt2().encode());negative_status=str(negative.check());assert negative_status=='sat'
    witness={k:negative.model().eval(v,model_completion=True).as_long()for k,v in initial.items()}
    flag_mutant=bytearray(NEW);assert flag_mutant[-1]==0xf0;flag_mutant[-1]=0xc6
    fm,ff,fd=execute(bytes(flag_mutant),initial,initial_flags,'flag_mutant')
    flag_control=z3.Solver();flag_control.add(z3.Or(*[of[k]!=ff[k]for k in FLAGS]))
    put(OUT/'SMT/GDI-independent-v51-r2/reversed-compare.smt2',flag_control.to_smt2().encode())
    flag_status=str(flag_control.check());assert flag_status=='sat'
    assert all(z3.is_true(z3.simplify(old[k]==fm[k]))for k in REGS)
    inputs=dict(source_sha256=sha(source),model_sha256=sha(Path(__file__)),
        old=OLD.hex(),new=NEW.hex(),mutant=bytes(mutant).hex(),
        z3=z3.get_version_string(),capstone=capstone.__version__,domain='true',
        initial_GPR_bits=256,initial_flags=FLAGS,observed_GPR=REGS,observed_flags=FLAGS)
    key=hashlib.sha256(json.dumps(inputs,sort_keys=True).encode()).hexdigest()
    result=dict(inputs=inputs,transaction_key=key,domain_result=domain_status,
        equivalence_result=status,negative_control_result=negative_status,negative_witness=witness,flag_only_negative_control=flag_status,flag_only_control_preserves_GPR=True,
        original_instructions=od,replacement_instructions=nd,negative_instructions=md,
        all_32bit_inputs=True,undefined_IMUL_flags_killed_by_final_CMP=True,
        data_memory_accesses=0,stack_accesses=0,nonarithmetic_flags_unmodified=True,
        whole_module_observers_proved=False,system_admission=False,
        cache_committed_only_after_all_four_checks=True)
    emit('proof-cache/'+key+'.json',result)
    emit('GDI-independent-register-proof-r2.json',dict(passed=True,cache_key=key,
        cache_sha256=sha(OUT/'proof-cache'/ (key+'.json')),**result))
    print('Independent GDI: domain SAT, full GPR/flags equivalence UNSAT, altered-scale control SAT; committed',key,flush=True)

if __name__=='__main__':main()
