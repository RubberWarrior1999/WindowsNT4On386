"""Small fail-closed decoder for selected NT4 native leaf contracts, not kernel admission."""
from v57_common import *
import z3
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_FS
from copy import copy
from functools import reduce

REGS=['eax','ecx','edx','ebx','esp','ebp','esi','edi']
BITS={'CF':0,'PF':2,'AF':4,'ZF':6,'SF':7,'OF':11}
ALIASES={'al':('eax',0,8),'ah':('eax',8,8),'ax':('eax',0,16),
    'cl':('ecx',0,8),'ch':('ecx',8,8),'cx':('ecx',0,16),
    'dl':('edx',0,8),'dh':('edx',8,8),'dx':('edx',0,16),
    'bl':('ebx',0,8),'bh':('ebx',8,8),'bx':('ebx',0,16),
    'si':('esi',0,16),'di':('edi',0,16),'bp':('ebp',0,16),'sp':('esp',0,16)}

def bv(n,w=32):return z3.BitVecVal(n%(1<<w),w)
def fit(n,w):
    if isinstance(n,int):return bv(n,w)
    if n.size()>w:return z3.Extract(w-1,0,n)
    if n.size()<w:return z3.ZeroExt(w-n.size(),n)
    return n
PHYSICAL_PAGE=z3.Function('PFN57_PhysicalPage',z3.BitVecSort(20),z3.BitVecSort(20))
FEASIBILITY_TAG='unset'
FEASIBILITY_INDEX=0

def physical(a):
    a=fit(a,32)
    return z3.Concat(PHYSICAL_PAGE(z3.Extract(31,12,a)),z3.Extract(11,0,a))

def load(m,a,n):
    parts=[z3.Select(m,physical(a+bv(i)))for i in reversed(range(n))]
    return z3.Concat(*parts)if n>1 else parts[0]

def store(m,a,v,n):
    v=fit(v,n*8)
    for i in range(n):m=z3.Store(m,physical(a+bv(i)),z3.Extract(i*8+7,i*8,v))
    return m

def parity(v):return z3.Not(reduce(lambda a,b:z3.Xor(a,b),[z3.Extract(i,i,v)==1 for i in range(8)]))

class State:
    def __init__(self,label):
        self.r={r:z3.BitVec(label+'_'+r,32) for r in REGS}
        self.flags=z3.BitVec(label+'_flags',32);self.memory=z3.Array(label+'_memory',z3.BitVecSort(32),z3.BitVecSort(8))
        self.condition=z3.BoolVal(True);self.events=[];self.pc=0;self.return_pc=None;self.serial=0;self.steps=0
    def fork(self):
        new=copy(self);new.r=dict(self.r);new.events=list(self.events);return new
    def bit(self,name):return z3.Extract(BITS[name],BITS[name],self.flags)==1
    def set_flags(self,values):
        mask=sum(1<<BITS[k] for k in values)
        result=self.flags&bv(~mask)
        for name,val in values.items():result=result|z3.If(val,bv(1<<BITS[name]),bv(0))
        self.flags=z3.simplify(result)
    def undef(self,name):self.serial+=1;return z3.Bool('undefined_'+name+'_'+str(self.pc)+'_'+str(self.serial))
    def getreg(self,name):
        if name in self.r:return self.r[name]
        root,shift,width=ALIASES[name];return z3.Extract(shift+width-1,shift,self.r[root])
    def setreg(self,name,value):
        if name in self.r:self.r[name]=fit(value,32);return
        root,shift,width=ALIASES[name];mask=((1<<width)-1)<<shift
        self.r[root]=(self.r[root]&bv(~mask))|(z3.ZeroExt(32-width,fit(value,width))<<shift)
    def address(self,op,md):
        mem=op.mem;assert not mem.segment or mem.segment==X86_REG_FS
        result=bv(mem.disp)+(self.fs_base if mem.segment==X86_REG_FS else bv(0))
        if mem.base:result=result+fit(self.getreg(md.reg_name(mem.base)),32)
        if mem.index:result=result+fit(self.getreg(md.reg_name(mem.index)),32)*bv(mem.scale)
        return z3.simplify(result)
    def read(self,op,md):
        if op.type==X86_OP_IMM:return bv(op.imm,op.size*8)
        if op.type==X86_OP_REG:return self.getreg(md.reg_name(op.reg))
        assert op.type==X86_OP_MEM
        a=self.address(op,md);value=load(self.memory,a,op.size)
        self.events.append(dict(pc=self.pc,kind='read',address=a,width=op.size,value=value));return value
    def write(self,op,val,md):
        if op.type==X86_OP_REG:self.setreg(md.reg_name(op.reg),val);return
        assert op.type==X86_OP_MEM
        a=self.address(op,md);self.events.append(dict(pc=self.pc,kind='write',address=a,width=op.size,value=fit(val,op.size*8)))
        self.memory=store(self.memory,a,val,op.size)
    def push(self,value):
        self.r['esp']=self.r['esp']-bv(4);self.events.append(dict(pc=self.pc,kind='write',address=self.r['esp'],width=4,value=fit(value,32)))
        self.memory=store(self.memory,self.r['esp'],value,4)
    def pop(self):
        a=self.r['esp'];value=load(self.memory,a,4);self.events.append(dict(pc=self.pc,kind='read',address=a,width=4,value=value))
        self.r['esp']=a+bv(4);return value
    def arithmetic(self,a,b,kind):
        w=a.size();b=fit(b,w);carry=z3.If(self.bit('CF'),bv(1,w),bv(0,w)) if kind=='adc' else bv(0,w)
        subtract=kind in ['sub','cmp','dec'];result=a-b if subtract else a+b+carry
        cf=z3.ULT(a,b) if subtract else z3.Extract(w,w,z3.ZeroExt(1,a)+z3.ZeroExt(1,b)+z3.ZeroExt(1,carry))==1
        sign=bv(1<<(w-1),w)
        of=(((a^b)&(a^result)&sign)!=0) if subtract else (((~(a^b))&(a^result)&sign)!=0)
        values=dict(CF=cf,PF=parity(fit(result,32)),AF=((a^b^result)&bv(16,w))!=0,
            ZF=result==0,SF=z3.Extract(w-1,w-1,result)==1,OF=of)
        if kind in ['inc','dec']:values.pop('CF')
        self.set_flags(values);return z3.simplify(result)

def execute(image,start,initial,max_steps=180):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;pending=[initial.fork()];pending[0].pc=start;finished=[];decoded={}
    while pending:
        s=pending.pop()
        if s.pc in[0xf9f60,0x588c2]:
            s.fallback_frontier=s.pc;finished.append(s);continue
        if z3.is_false(z3.simplify(s.condition)):continue
        feasible=z3.Solver();feasible.set(timeout=10000);feasible.add(s.condition)
        answer=feasible.check()
        if answer==z3.unknown:
            tag=FEASIBILITY_TAG+'-'+hex(s.pc)+'-'+str(s.steps)
            path=OUT/'physical-alias-window'/('feasibility-UNKNOWN-'+tag+'.smt2')
            put(path,feasible.to_smt2().encode())
            emit('physical-alias-window/feasibility-UNKNOWN-'+tag+'.json',dict(path=str(path),sha256=sha(path),status='UNKNOWN',reason=feasible.reason_unknown()))
            raise RuntimeError(('UNKNOWN path feasibility preserved',tag))
        if answer==z3.unsat:continue
        assert s.steps<max_steps,('loop/limit',hex(s.pc));s.steps+=1
        op=next(md.disasm(image.get_data(s.pc,15),s.pc,count=1));decoded[s.pc]=op
        mnemonic=op.mnemonic.removeprefix('lock ');args=op.operands;nxt=s.pc+op.size
        if mnemonic=='mov':s.write(args[0],s.read(args[1],md),md)
        elif mnemonic=='lea':s.write(args[0],s.address(args[1],md),md)
        elif mnemonic=='push':s.push(s.read(args[0],md))
        elif mnemonic=='pop':s.write(args[0],s.pop(),md)
        elif mnemonic=='pushal':
            saved_esp=s.r['esp']
            for name in ['eax','ecx','edx','ebx',None,'ebp','esi','edi']:s.push(saved_esp if name is None else s.r[name])
        elif mnemonic=='popal':
            for name in ['edi','esi','ebp',None,'ebx','edx','ecx','eax']:
                if name is None:s.r['esp']=s.r['esp']+bv(4)
                else:s.r[name]=s.pop()
        elif mnemonic=='xchg':
            left=s.read(args[0],md);right=s.read(args[1],md);s.write(args[0],right,md);s.write(args[1],left,md)
        elif mnemonic=='cld':s.flags=s.flags&bv(~0x400)
        elif mnemonic=='rep stosd':
            count=z3.simplify(s.r['ecx']);assert z3.is_bv_value(count) and count.as_long()==32
            assert z3.is_false(z3.simplify((s.flags&bv(0x400))!=0))
            for _ in range(32):
                s.events.append(dict(pc=s.pc,kind='write',address=s.r['edi'],width=4))
                s.memory=store(s.memory,s.r['edi'],s.r['eax'],4);s.r['edi']=s.r['edi']+bv(4)
            s.r['ecx']=bv(0)
        elif mnemonic=='pushfd':s.push(s.flags&bv(~0x30000))
        elif mnemonic=='popfd':s.flags=s.pop()
        elif mnemonic=='cli':s.flags=s.flags&bv(~0x200)
        elif mnemonic=='lahf':
            value=bv(2,8)
            for name in ['CF','PF','AF','ZF','SF']:value=value|z3.If(s.bit(name),bv(1<<BITS[name],8),bv(0,8))
            s.setreg('ah',value)
        elif mnemonic in ['add','adc','sub','cmp']:
            value=s.arithmetic(s.read(args[0],md),s.read(args[1],md),mnemonic)
            if mnemonic!='cmp':s.write(args[0],value,md)
        elif mnemonic in ['inc','dec']:
            a=s.read(args[0],md);s.write(args[0],s.arithmetic(a,bv(1,a.size()),mnemonic),md)
        elif mnemonic in ['and','or','xor','test']:
            a=s.read(args[0],md);b=fit(s.read(args[1],md),a.size())
            value={'and':lambda:a&b,'or':lambda:a|b,'xor':lambda:a^b,'test':lambda:a&b}[mnemonic]()
            s.set_flags(dict(CF=z3.BoolVal(False),OF=z3.BoolVal(False),AF=s.undef('AF'),
                ZF=value==0,SF=z3.Extract(a.size()-1,a.size()-1,value)==1,PF=parity(fit(value,32))))
            if mnemonic!='test':s.write(args[0],value,md)
        elif mnemonic in ['shr','shl']:
            a=s.read(args[0],md);assert args[1].type==X86_OP_IMM
            count=args[1].imm&31;assert 0<count<a.size()
            value=z3.LShR(a,count) if mnemonic=='shr' else a<<count
            cf=z3.Extract(count-1,count-1,a)==1 if mnemonic=='shr' else z3.Extract(a.size()-count,a.size()-count,a)==1
            of=(z3.Extract(a.size()-1,a.size()-1,a)==1 if mnemonic=='shr' else z3.Xor(z3.Extract(a.size()-1,a.size()-1,value)==1,cf)) if count==1 else s.undef('OF')
            s.set_flags(dict(CF=cf,OF=of,AF=s.undef('AF'),ZF=value==0,SF=z3.Extract(a.size()-1,a.size()-1,value)==1,PF=parity(fit(value,32))))
            s.write(args[0],value,md)
        elif mnemonic in ['je','jne','jz','jnz']:
            taken=s.bit('ZF') if mnemonic in ['je','jz'] else z3.Not(s.bit('ZF'))
            other=s.fork();other.condition=z3.And(other.condition,z3.Not(taken));other.pc=nxt;pending.append(other)
            s.condition=z3.And(s.condition,taken);nxt=args[0].imm
        elif mnemonic in ['jb','jae','ja','js']:
            taken={'jb':lambda:s.bit('CF'),'jae':lambda:z3.Not(s.bit('CF')),
                'ja':lambda:z3.And(z3.Not(s.bit('CF')),z3.Not(s.bit('ZF'))),'js':lambda:s.bit('SF')}[mnemonic]()
            other=s.fork();other.condition=z3.And(other.condition,z3.Not(taken));other.pc=nxt;pending.append(other)
            s.condition=z3.And(s.condition,taken);nxt=args[0].imm
        elif mnemonic=='jge':
            taken=s.bit('SF')==s.bit('OF')
            other=s.fork();other.condition=z3.And(other.condition,z3.Not(taken));other.pc=nxt;pending.append(other)
            s.condition=z3.And(s.condition,taken);nxt=args[0].imm
        elif mnemonic=='call':
            if args[0].type==X86_OP_IMM and args[0].imm==nxt:
                s.push(bv(image.actual_base+nxt));nxt=args[0].imm
            else:
                s.external_call_boundary=s.pc;s.external_call_target=args[0].imm;finished.append(s);continue
        elif mnemonic=='jmp':assert args[0].type==X86_OP_IMM;nxt=args[0].imm
        elif mnemonic=='ret':
            s.return_pc=s.pop();s.r['esp']=s.r['esp']+bv(args[0].imm if args else 0)
            finished.append(s);continue
        elif mnemonic=='nop':pass
        else:raise NotImplementedError((hex(s.pc),mnemonic,op.op_str))
        s.pc=nxt;pending.append(s)
    return finished,decoded

def valid_flags(s):return z3.And((s.flags&bv(~0xed7))==0,(s.flags&bv(2))==2)

def disjoint(a,n,b,m):return z3.Or(z3.ULE(a+bv(n),b),z3.ULE(b+bv(m),a))
