from v43_common import *
import z3 as z,collections
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_REG,X86_OP_MEM
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from inspect_installed_boot import FAT16
from static_386_liveness import proof as dead
from audit_atomic_folds import flags_dead,constant_before

def flag_values(a,b,sub=False):
    r=a-b if sub else a+b;bits=[z.Extract(i,i,r)==1 for i in range(8)];parity=bits[0]
    for x in bits[1:]:parity=z.Xor(parity,x)
    return dict(CF=z.ULT(a,b) if sub else z.ULT(r,a),ZF=r==0,SF=z.Extract(31,31,r)==1,PF=z.Not(parity),AF=z.Extract(4,4,a^b^r)==1,
        OF=z.Extract(31,31,(a^b)&(a^r) if sub else ~(a^b)&(a^r))==1)

def main():
    fs=FAT16(ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img');rows=[];cache={};md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;lite=Cs(CS_ARCH_X86,CS_MODE_32);lite.skipdata=True
    sites=read(OUT/'static-sites-r3.json')['rows']
    try:
      for item in sites:
        if item['status']!='xadd_output_or_adjusted_flags_live' or item['evidence']!='NO_OPCODE_FIXUP_NOT_A_REACHABILITY_PROOF':continue
        path=item['guest_path']
        if path not in cache:
            p=fast_pe(fs.content(path));bounds={};protected={p.OPTIONAL_HEADER.AddressOfEntryPoint}
            for sec in p.sections:
                if not sec.Characteristics&0x20000000:continue
                raw=sec.get_data()
                for a,size,op,args in lite.disasm_lite(raw,sec.VirtualAddress):
                    if op=='.byte':continue
                    bounds[a]=(raw,a-sec.VirtualAddress,size)
                    if op.startswith('j') or op=='call':
                        try:protected.add(int(args,0))
                        except ValueError:pass
            for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]):protected.add(e.address)
            for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
                for e in b.entries:
                    if e.type==3:protected.add(int.from_bytes(p.get_data(e.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase)
            class Lazy:
                def __init__(self,b):self.b=b;self.c={}
                def __contains__(self,k):return k in self.b
                def __getitem__(self,k):
                    if k not in self.c:
                        raw,o,n=self.b[k];self.c[k]=next(md.disasm(raw[o:o+n],k,count=1))
                    return self.c[k]
                def get(self,k,default=None):return self[k] if k in self.b else default
            cache[path]=(p,Lazy(bounds),sorted(bounds),protected)
        p,d,addresses,protected=cache[path];at=item['rva'];i=d[at];following=d.get(at+i.size);row=dict(module=item['module'],rva=at,original=item['bytes'],approved=False)
        if not following or following.mnemonic not in ['inc','dec'] or i.operands[1].type!=X86_OP_REG or following.operands[0].type!=X86_OP_REG or i.operands[1].reg!=following.operands[0].reg or i.operands[1].size!=4:
            rows.append(dict(row,status='OUTPUT_NEEDS_GENERAL_ATOMIC_RETURN_OR_INTERPROCEDURAL_CONTRACT'));continue
        reg=i.reg_name(i.operands[1].reg);constant=constant_before(d,addresses,addresses.index(at),reg);wanted=1 if following.mnemonic=='inc' else 0xffffffff
        if constant!=wanted or i.operands[0].type!=X86_OP_MEM or i.op_str.rsplit(', ',1)[0]!='dword ptr [ecx]':
            rows.append(dict(row,status='PRECONDITION_OR_EA_UNRESOLVED'));continue
        end=following.address+following.size;live=dead(d,end,reg);cf=flags_dead(d,end,['CF']);interior=sorted(n for n in protected if at<n<end)
        raw=p.get_data(at,end-at);replacement=bytes.fromhex('f083410001') if wanted==1 else bytes.fromhex('f0ff4c2100')
        m=z.BitVec('old_memory',32);carry=z.Bool('entry_CF');oldflags=flag_values(m,z.BitVecVal(wanted,32));post=flag_values(m,z.BitVecVal(1,32),sub=wanted!=1);post['CF']=oldflags['CF']
        newflags=flag_values(m,z.BitVecVal(1,32),sub=wanted!=1)
        if wanted!=1:newflags['CF']=carry
        compared=[k for k in post if k!='CF' or wanted==1 or not cf['safe']]
        solver=z.Solver();solver.add(z.Or(*[post[k]!=newflags[k] for k in compared]));answer=solver.check()
        put(OUT/f'smt/{item["module"]}-{at:x}-xadd-consumer.smt2',solver.to_smt2().encode())
        value_candidate=live['safe'] and not interior and answer==z.unsat
        rows.append(dict(row,status='PROJECTED_VALUE_FLAG_CANDIDATE' if value_candidate else 'BLOCKED_LIVE_OUTPUT_FLAG_OR_ENTRY',
           window_old=raw.hex(),window_new=replacement.hex(),same_size=len(raw)==len(replacement),new_asm=[(x.mnemonic+' '+x.op_str) for x in md.disasm(replacement,at)],
           source_constant=constant,dead_register_proof=live,CF_dead_proof=cf,interior_entries=interior,SMT=str(answer),flags_compared=compared,
           exception_contract='UNRESOLVED; volatile registers at later faults and handlers need composition',code_reachability='UNRESOLVED',bytes_reusable_certified=0))
    finally:fs.close()
    # Independent new family: register XADD via permutation, including partial widths.
    families=[];ks=Ks(KS_ARCH_X86,KS_MODE_32)
    for width,left,right in [(32,'eax','ecx'),(32,'ecx','eax'),(16,'ax','cx'),(8,'al','ah'),(8,'al','cl')]:
        a,b=z.BitVecs('dst src',width);old=[a+b,a];new=[b+a,a];s=z.Solver();s.add(z.Or(*[x!=y for x,y in zip(old,new)]));assert s.check()==z.unsat
        original=bytes(ks.asm(f'xadd {left},{right}')[0]);alt=bytes(ks.asm(f'xchg {left},{right};add {left},{right}')[0])
        families.append(dict(width=width,original=original.hex(),alternative=alt.hex(),bytes_before=len(original),bytes_after=len(alt),
            value_SMT='unsat',flags='ADD is commutative for defined arithmetic flags; full alias embedding requires backend proof',partial_registers_preserved='specified, not a full binary interpreter certificate',real_new_sites=0,approved=False))
    emit('SSA-consumer-candidates.json',dict(rows=rows,families=families,baseline_backend_preserved=True,integrated=0))
    emit('space-ledger.json',dict(rows=[dict(module=r['module'],rva=r['rva'],potential=max(0,len(bytes.fromhex(r.get('window_old','')))-len(bytes.fromhex(r.get('window_new','')))),certified=0,allocated=0,reused=0) for r in rows],priority=['XADD','CMPXCHG','BSWAP'],all_certified_bytes=0))
    print('SSA consumer audit',collections.Counter(r['status'] for r in rows),flush=True)

if __name__=='__main__':main()
