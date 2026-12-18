"""CAS32 specification versus decoded WIN32K detour, frame, commit and first JNE.
Requires disjoint ordinary RAM, successful original PrepareWrite ABI and a
stable non-interfering destination after its normal return. No VM or PE writes.
"""
from bindings import *
import symbolic_physical_alias_general_v58 as e
from capstone.x86_const import X86_OP_IMM,X86_OP_REG
import z3
bv=e.bv
MASK=0x8d5
Z=z3.BitVec
TWO=z3.BitVecVal(2,32)
def sc(f):return z3.simplify(f)
def bit(f,b):return z3.Extract(b,b,f)==1
def arithmetic(a,b):
    # Deliberately independent of the engine's parity XOR and OF/AF identities.
    d=a-b;wide=z3.SignExt(1,a)-z3.SignExt(1,b)
    population=sum(z3.ZeroExt(3,z3.Extract(i,i,d))for i in range(8))
    terms={0:z3.ULT(a,b),2:(population&1)==0,
           4:z3.ULT(z3.Extract(3,0,a),z3.Extract(3,0,b)),
           6:a==b,7:d<0,11:wide!=z3.SignExt(1,d)}
    return sum(z3.If(p,bv(1<<b),bv(0))for b,p in terms.items())
class Model:
    def __init__(self,site):
        self.site=site
        self.q=e.State('CAS_'+hex(site['site']))
        self.frame=self.q.r['esp']-36
        self.target=self.q.r['ecx']+site['disp']
        self.mem0=Z('value_at_return_from_prepare',32)
        self.IAT=bv(BASE+0x127c14)
        self.hflags=Z('post_helper_eflags',32)
        self.q.memory={'target':self.mem0,'IAT':bv(KBASE+0xf2c40)}
    def slot(self,a,n):
        assert n==4
        for b,name in ((self.target,'target'),(self.IAT,'IAT')):
            if z3.is_true(sc(a==b)):return name
        off=sc(a-self.frame)
        assert z3.is_bv_value(off),str(a)
        k=off.as_signed_long()
        assert -20<=k<=32 and not k%4,k
        return k
    def load(self,m,a,n):return m[self.slot(a,n)]
    def store(self,m,a,v,n):
        key=self.slot(a,n);assert key!='IAT'
        return {**m,key:v}
    def run(self,which,success):
        site=self.site;ops={pc:i for start,raw in site[which].items() for pc,i in decode(raw,start).items()}
        s=self.q.fork();s.pc=site['entry'];r=self.q.r;F=self.frame
        path=[];obligations=[];branch=[];boundary=None;helper_called=False
        while s.pc not in {site['match'],site['mismatch']}:
            i=ops[s.pc];m=i.mnemonic;aa=i.operands;n=i.address+i.size
            assert i.address not in path and not (which=='after' and site['skipped'][0]<=s.pc<site['skipped'][1])
            path.append(i.address)
            if m=='mov':s.write(aa[0],s.read(aa[1],MD),MD)
            elif m=='nop':pass
            elif m=='lea':s.write(aa[0],s.address(aa[1],MD),MD)
            elif m=='pushfd':s.push(s.flags&bv(~0x30000))
            elif m=='popfd':
                s.flags=s.pop()
                boundary=dict(reg=dict(s.r),flags=s.flags)
            elif m=='cli':s.flags=s.flags&bv(~0x200)
            elif m=='pushal':
                sp=s.r['esp']
                for reg in e.REGS:s.push(sp if reg=='esp' else s.r[reg])
            elif m=='popal':
                for reg in reversed(e.REGS):
                    if reg=='esp':s.r['esp']+=bv(4)
                    else:s.r[reg]=s.pop()
            elif m=='push':s.push(s.read(aa[0],MD))
            elif m=='pop':s.write(aa[0],s.pop(),MD)
            elif m=='call':
                if aa[0].type==X86_OP_IMM:
                    assert aa[0].imm==n
                    s.push(bv(BASE+n))
                else:
                    assert n==site['post'] and not helper_called
                    to=s.read(aa[0],MD)
                    s.push(bv(BASE+n))
                    obligations += [to==bv(KBASE+0xf2c40),s.r['esp']==F-20,s.r['ebp']==F,
                           s.r['edi']==self.target,s.memory[-20]==bv(BASE+site['post']),
                           s.memory[-16]==self.target,s.memory[-12]==F,s.memory[-8]==bv(BASE+site['site']),
                           s.memory[-4]==4,s.memory[32]==self.q.flags,~bit(s.flags,9)]
                    # Opaque successful helper: clobber all volatile outputs,
                    # use arbitrary post-return target and private scratch.
                    for key in ('eax','ecx','edx'):s.r[key]=Z('volatile_'+key,32)
                    s.r['esp']+=bv(20);s.flags=self.hflags
                    for off in range(-20,0,4):s.memory[off]=Z('private_'+str(-off),32)
                    helper_called=True
            elif m in ('add','sub','cmp'):
                x=s.arithmetic(s.read(aa[0],MD),s.read(aa[1],MD),m)
                if m!='cmp':s.write(aa[0],x,MD)
            elif m in ('xor','and','or'):
                x=s.read(aa[0],MD);y=s.read(aa[1],MD)
                v={'xor':x^y,'and':x&y,'or':x|y}[m]
                s.write(aa[0],v,MD)
                # Treat ALL arithmetic flags as arbitrary through private merge,
                # even defined ones. The final POPFD must replace them.
                s.flags=(s.flags&bv(~MASK))|(Z(which+'_'+str(s.pc),32)&MASK)
            elif m=='jmp':n=aa[0].imm
            elif m=='jne':
                branch.append(s.pc)
                obligations.append(s.bit('ZF')==success)
                if not success:n=aa[0].imm
            else:raise AssertionError((hex(s.pc),m))
            if helper_called and boundary is None:obligations.append(~bit(s.flags,9))
            s.pc=n
        assert helper_called and boundary and len(branch)==2
        assert s.pc==(site['match'] if success else site['mismatch'])
        assert site['native'] not in path
        value=self.mem0
        output={**r,'eax':value}
        obligations.extend(boundary['reg'][k]==v for k,v in output.items())
        if site['disp']:output['ebx']=value  # caller's separate MOV after CAS
        obligations.extend(s.r[k]==v for k,v in output.items())
        flags=(self.q.flags&bv(~MASK))|arithmetic(r['eax'],value)
        obligations.extend([boundary['flags']==flags,s.flags==flags,s.memory[32]==flags,
                     s.memory['target']==(r[site['src']] if success else value)])
        accesses=[];trace=[]
        for event in s.events:
            slot=self.slot(event['address'],event['width'])
            kind=event['kind']
            trace.append((slot,kind))
            if slot=='target':
                accesses.append((event['pc'],kind))
                obligations.append(event['value']==(value if kind=='read' else r[site['src']]))
        assert [a[1]for a in accesses]==['read','write' if success else 'read']
        assert all(site['post']<=a[0]<site['merge'] for a in accesses)
        return s,obligations,path,accesses,trace
    def prove(self,success):
        q=self.q
        pre=z3.And(e.valid_flags(q),self.hflags&bv(~0xcd7)==0,self.hflags&2==2,
            z3.UGE(self.frame,0x80010000),z3.ULE(self.frame,0xfffe0000),self.frame&3==0,
            z3.UGE(self.target,0x10000),z3.ULE(self.target,0xfffefffc),
            e.disjoint(self.frame-200,236,self.target,4),e.disjoint(self.IAT,4,self.target,4),
            e.disjoint(self.frame-200,236,self.IAT,4),
            (q.r['eax']==self.mem0)==success)
        refs=e.load,e.store
        try:
            e.load=self.load;e.store=self.store
            a,pa,x,ta,ea=self.run('before',success)
            b,pb,y,tb,eb=self.run('after',success)
        finally:e.load,e.store=refs
        assert ta==tb and set(a.memory)==set(b.memory)
        # Ordered trace difference exactly one private write at the merge.
        deleted=[k for k in range(len(ea)) if ea[k]==(32,'write') and ea[:k]+ea[k+1:]==eb]
        assert len(deleted)==1
        eq=pa+pb+[a.memory[k]==b.memory[k]for k in a.memory]
        def query(f,answer,label):
            solver=z3.Solver();solver.set(timeout=10000);solver.add(pre,f)
            result=solver.check()
            if result!=answer:
                name='unexpected-%x-%d-%s'%(self.site['site'],success,label)
                (HERE/(name+'.smt2')).write_text(solver.to_smt2(),encoding='utf8')
                raise AssertionError((name,result,solver.model() if result==z3.sat else solver.reason_unknown()))
            return str(result)
        feasible=[query((q.flags&0x200)==f,z3.sat,'if'+str(f))for f in (0,512)]
        bad=query(z3.Not(z3.And(*eq)),z3.unsat,'contract')
        # Negative control: omit ZF from replacement mask. Some inputs must fail.
        neg=query(bit(q.flags,6)!=bit(b.flags,6),z3.sat,'unmerged-ZF')
        return dict(site=hex(self.site['site']),success=success,IF0_IF1_feasible=feasible,
                    violation=bad,unmerged_ZF_differs=neg,claims=len(eq),
                    CAS_target_accesses=[(hex(a),k,4)for a,k in ta],
                    consumer_exit=hex(a.pc),before_path=list(map(hex,x)),after_path=list(map(hex,y)),
                    removed_one_private_saved_flags_write=True)
if __name__=='__main__':
    sites,data=bind()
    assert data==read(HERE/'bindings.json')
    rows=[]
    for site in sites:
        for success in (True,False):
            r=Model(site).prove(success)
            print(r['site'],success,r['violation'],r['CAS_target_accesses'],flush=True)
            rows.append(r)
    save('proofs.json',dict(engine_sha256=sha(Path(e.__file__)),z3=z3.get_version_string(),
        binding_sha256=sha(HERE/'bindings.json'),solver_results=rows,
        assumptions='flat CPL0 SS/DS, standard 386 FLAGS mask 0xed7 set bit 1, disjoint stable ordinary RAM plus owned stack, code and IAT not data targets, exact original successful helper ABI incl IF0, no interference during commit, no faults or exceptional transfers in this model',
        no_physical_alias_or_failure_recovery_certificate=True,no_candidate_installed=True))
