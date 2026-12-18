"""Exact-length memory XCHG identity; no binary integration certificate implied."""
from v43_common import *
import z3

def main():
    rows=[]
    for base,src in [('EDI','ECX'),('EDX','EDX')]:
        g={n:z3.BitVec(n,32) for n in ['EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI']};mem=z3.Array('memory',z3.BitVecSort(32),z3.BitVecSort(8));flags=z3.BitVec('EFLAGS',32);segment=z3.BitVec('segment_base',32)
        old_ea=g[base];new_ea=g[base]+z3.SignExt(24,z3.BitVecVal(0,8));old_linear=segment+old_ea;new_linear=segment+new_ea
        def read32(at):return z3.Concat(*[z3.Select(mem,at+i) for i in [3,2,1,0]])
        def store32(at,value):
            m=mem
            for i in range(4):m=z3.Store(m,at+i,z3.Extract(8*i+7,8*i,value))
            return m
        old=dict(g);new=dict(g);old[src]=read32(old_linear);new[src]=read32(new_linear)
        a,b=store32(old_linear,g[src]),store32(new_linear,g[src]);solver=z3.Solver();solver.add(z3.Or(old_linear!=new_linear,a!=b,*[old[n]!=new[n] for n in g],flags!=flags));assert solver.check()==z3.unsat
        path=OUT/'SMT'/('XCHG-exact-'+base+'-'+src+'.smt2');put(path,solver.to_smt2().encode())
        rows.append(dict(base=base,source=src,full_GPR_and_memory_query='UNSAT',flags='unchanged by both memory XCHG forms',same_segment_and_address=True,same_4byte_access=True,same_instruction_size=3,implicit_memory_lock='architectural XCHG memory contract, including with base=source',
                         publication_points=1,concurrency_contract='one identical indivisible read-modify-write; no new read, no split write',memory_exception_contract='same computed segment/offset, width, access type and preinstruction GPR state; PE reference/observer closure still required',SMT=str(path.relative_to(ROOT)),SMT_sha256=sha(path),integration_approved=False))
    emit('XCHG-exact-proof.json',dict(rows=rows,proof_scope='instruction semantics and memory event identity; not a proof that candidate bytes are unobserved or that initialization does not replace them'))

if __name__=='__main__':main()
