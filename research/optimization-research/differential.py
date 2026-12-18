"""Bounded instruction-level differential on private bytes. PrepareWrite is a success contract cut, never replaced on disk."""
from astra import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ,UC_MEM_WRITE
import unicorn.x86_const as u
import random,collections
M=0xffffffff;F=0x8d5
R=[getattr(u,'UC_X86_REG_'+s)for s in 'EAX ECX EDX EBX ESP EBP ESI EDI EFLAGS EIP'.split()]
pc=0x801356d0;stub=0x801f7300;helper=0x801f2c40;sp=0x30000800;dst=0x20000800
def p(v):return struct.pack('<I',v&M)
def flags(x,y,sub):
    v=(x-y if sub else x+y)&M
    of=((x^y) if sub else ~(x^y))&(x^v)&0x80000000
    cf=x<y if sub else x+y>M
    return int(cf)+4*((v&255).bit_count()%2==0)+((x^y^v)&16)+64*(v==0)+((v>>24)&128)+2048*bool(of)
class Machine:
    def __init__(self,a,t,src,body,win):
        z=Uc(UC_ARCH_X86,UC_MODE_32);self.z=z;self.win=win
        self.a=a;self.t=t;self.ret=t+(71 if win else 72);self.site=a+1 if win else a+4
        self.out=a+(5 if win else 7)
        for page in set(q&~4095 for q in [a,t,helper,sp,dst,0xa0127c14]):z.mem_map(page,4096)
        z.mem_write(a,src);z.mem_write(t,body);z.mem_write(helper,b'\xc2\x10\x00')
        z.mem_write(0xa0127c14,p(helper))
        def record(z,kind,at,size,val,opaque):
            if at==dst:
                self.events.append((kind,size,val&M if kind==UC_MEM_WRITE else None,z.reg_read(R[-2])&512))
            if at==sp-4 and kind==UC_MEM_WRITE:self.writes+=1
        z.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,record)
    def trial(self,initial,word):
        self.events=[];self.writes=0;z=self.z;reg=lambda:[z.reg_read(k)for k in R]
        z.mem_write(sp-128,b'\x69'*192);z.mem_write(sp+12,p(dst));z.mem_write(dst,p(word))
        for k,v in zip(R,initial):z.reg_write(k,v)
        z.ctl_remove_cache(helper,helper+4)
        try:z.emu_start(self.a,helper,count=40)
        except Exception:print(hex(self.a),initial,reg(),word,flush=True);raise
        assert z.reg_read(R[-1])==helper and not self.events
        args=struct.unpack('<5I',z.mem_read(sp-56,20))
        assert args==(self.ret,dst,sp-36,self.site,4) and not z.reg_read(R[-2])&512
        incoming=(reg(),bytes(z.mem_read(sp-56,56)))
        z.emu_start(helper,self.out,count=40)
        expected=initial.copy();x=initial[0]
        expected[0]=word
        if not self.win:expected[1]=dst
        expected[-1]=(initial[-1]&~F)|flags(x,word,self.win)
        expected+=[self.out];assert expected==reg(),(expected,reg())
        store=(x+word)&M if not self.win else initial[3] if x==word else word
        assert z.mem_read(dst,4)==p(store) and z.mem_read(sp,64)==b'\x69'*12+p(dst)+b'\x69'*48
        second=(UC_MEM_READ,4,None,0) if self.win and x!=word else (UC_MEM_WRITE,4,store,0)
        assert self.events==[(UC_MEM_READ,4,None,0),second]
        return incoming,(reg(),self.events,bytes(z.mem_read(sp,64))),self.writes
def main():
    guard('differential',100)
    q=read(D/'pit/am386-dx40/plan.json');w=read(D/'winpit/am386-dx40/plan.json')
    ns={op['name']:op for op in q['opts']}
    x={}
    for n in ['NT_active','NT_fused_model','NT_gap5']:
        op=ns[n];x[n]=Machine(pc,stub,bytes.fromhex(op['source']),bytes.fromhex(op['trampoline']),False)
    g={'nt':x};res=[]
    for r in read(S/'branch-input.json')['db']:
        a=int(r['site'],16);t=int(r['via'],16);key=hex(a-0xa0000000+1)
        group={}
        for op in w['opts']:
            if op['site']==key and not op['mismatch']:group[op['mode']]=Machine(a,t,bytes.fromhex(op['src'])[17:22],bytes.fromhex(op['body']),True)
        assert len(group)==4;g[key]=group
    for key,group in g.items():
        guard('group '+key,35)
        seed=random.Random(40386);edges=[0,1,15,16,255,256,0x7fffffff,0x80000000,M-1,M]
        rr=lambda:seed.randrange(M+1)
        splits=collections.Counter();writes={};incoming=collections.Counter();n=0
        for i in range(384):
            word=edges[i//10] if i<100 else rr()
            x=edges[i%10] if i<100 else rr()
            if key!='nt' and i%2==0:x=word
            for iff in (0,512):
                init=[x,dst-4 if key!='nt' else rr(),rr(),rr(),sp,rr(),rr(),rr(),2|iff|(rr()&(F|1024))]
                using=[m.trial(init,word)for m in group.values()]
                for name,(inc,out,nw) in zip(group,using):
                    incoming[name]+=int(inc==using[0][0])
                    assert out==using[0][1]
                    writes.setdefault(name,nw);assert writes[name]==nw
                splits['XADD' if key=='nt' else 'match'if x==word else 'mismatch']+=1
                n+=1
        assert all(v==n for k,v in incoming.items() if k!='NT_gap5')
        res.append(dict(group=key,inputs=n,variants=list(group),execution_count=n*len(group),same_helper_entry=incoming,splits=splits,frame_flags_writes=writes))
        print(res[-1])
    emit('differential.json',dict(time=utcnow(),results=res,checks='GPR, six flags and preserved IF/DF, target ordered accesses with IF cleared, exact args, caller stack. Ordinary flat completed RMW. WIN begins at diversion with arbitrary compare/desired operands, ends before first consumer.',limits='Success-only abstract RET 16 at PrepareWrite. NT_gap5 can change private state at call. No fault, IRQ injection, scheduling or MP proof.'))
if __name__=='__main__':main()

