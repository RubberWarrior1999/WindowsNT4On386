"""Differential XADD using steady helper plus explicit spill-alias counterexamples."""
from lab import *
import unicorn as uc
from unicorn import x86_const as U
import random,collections
Q=0x91001800
H=Q-56
B=0x80100000
A=B+0xf731d
K=B+0xf2c40
RET=B+0x356d7
W=0xffffffff
regs=['eax','ecx','edx','ebx','esp','ebp','esi','edi','eflags']
rr={n:getattr(U,'UC_X86_REG_'+n.upper()) for n in regs}
def p(x):return struct.pack('<I',x&W)
def oracle(x,y,f):
    v=(x+y)&W
    return (f&~0x8d5)|int(x+y>W)|((1-(v&255).bit_count()%2)<<2)|((v^x^y)&16)|(int(v==0)<<6)|((v>>24)&128)|((~(x^y)&(x^v)&0x80000000)>>20)
class Run:
    def __init__(self,n):
        self.n=n
        u=self.u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
        u.mem_map(B,0x100000);u.mem_map(0x91000000,0x4000);u.mem_map(0xc0000000,0x400000)
        u.mem_map(0x480000,8192)
        helper=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
        assert hashlib.sha256(helper).hexdigest()==read(OUT/'layout.json')['steady_helper_sha256']
        u.mem_write(K,helper)
        u.mem_write(B+0x50c10,p(0x7fff0000))
        raw=(OUT/f'xadd-gap{n}.bin' if n else PARENT/'atomic-EA-fold/original-selected-XADD87.bin').read_bytes()
        self.back=A+43-(14 if n==19 else 0)
        u.mem_write(A,raw);u.mem_write(RET,b'\x90')
        u.hook_add(uc.UC_HOOK_CODE,self.code)
        u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.mem)
    def word(self,a):return struct.unpack('<I',self.u.mem_read(a,4))[0]
    def mem(self,u,kind,addr,size,value,data):
        if self.exit and addr==self.t:
            assert not u.reg_read(rr['eflags'])&512
            self.log.append((kind,size,self.word(addr) if kind==uc.UC_MEM_READ else value&W))
    def code(self,u,a,size,data):
        if a==K:
            assert struct.unpack('<5I',u.mem_read(H,20))==(self.back,self.t,Q-36,B+0x356d4,4)
            assert not u.reg_read(rr['eflags'])&512
        if a==B+0xf2cbd:
            self.ctx=bytes(u.mem_read(H-148,128))
            assert self.word(H-148+0x68)==B+0x356d4
            assert self.word(H-148+0x70)==self.inp['eflags']
        if a==self.back:
            self.exit=True
            assert not u.reg_read(rr['eflags'])&512
        if a in (B+0xf2de0,B+0xf2e42,B+0xf2e34):
            self.stop=hex(a-B);self.flags=u.reg_read(rr['eflags']);u.emu_stop()
    def run(self,t,value,inp,mode):
        u=self.u
        self.t=t;self.log=[];self.exit=False;self.ctx=None;self.stop=None;self.inp=inp
        u.mem_write(H-224,b'\x55'*320)
        u.mem_write(t,p(value))
        for pg,adr in enumerate(dict.fromkeys([t>>12,(t+3)>>12])):
            priv=3 if t>=0x80000000 else 7
            u.mem_write(0xc0300000+(adr>>10)*4,p(0x200000|priv))
            pte=(0x700000+4096*pg)|priv
            if mode=='ro':pte &= ~2
            if mode=='missing':pte=0
            u.mem_write(0xc0000000+adr*4,p(pte))
        for k,x in inp.items():u.reg_write(rr[k],x)
        u.emu_start(A,RET,count=900)
        assert self.ctx and len(self.ctx)==128
        if self.stop:
            assert not self.log and not self.exit
            return dict(stop=self.stop,IF=bool(self.flags&512),ctx=self.ctx)
        assert u.reg_read(U.UC_X86_REG_EIP)==RET and self.exit
        assert [(k,w)for k,w,z in self.log]==[(uc.UC_MEM_READ,4),(uc.UC_MEM_WRITE,4)],self.log
        state={k:u.reg_read(rr[k])for k in regs}
        old=self.log[0][2]
        assert state==dict(inp,eax=old,eflags=oracle(old,inp['eax'],inp['eflags'])),(state,inp,old)
        assert self.word(t)==self.log[1][2]==(old+inp['eax'])&W
        return dict(out=state,mem=self.word(t),trace=self.log,ctx=self.ctx,stack=bytes(u.mem_read(H-224,320)))
def profile():
    f=ROOT/'performance-v57/context-domain-profile386-r1/entry-contexts.json'
    assert sha(f)==read(f.parent.with_name(f.parent.name+'-analysis.json'))['context_probe_sha256']
    obj=read(f)
    assert obj['overflow']==obj['byte_mismatch']==0
    rows=[]
    for b in obj['buckets']:
        if b['return_PC']!=B+0xf7348:continue
        ex=b['first_example'];h=ex[1];t=ex[5]
        assert b['properties']==65535 and ex[7]==B+0x356d4 and ex[8]==4
        offsets=lambda a:{(a+i)&4095 for i in range(4)}
        assert not (offsets(t)&(offsets(h)|offsets(h-168)))
        rows.append(dict(phase=b['phase'],hits=b['hits'],first_SP=hex(h),first_target=hex(t),both_spills_excluded_even_with_4KiB_synonyms_for_this_example=True))
    assert sum(x['hits']for x in rows)==42414
    return dict(source_sha256=sha(f),examples=rows,unrecorded_individual_addresses=42414-len(rows))
def main():
    require_work_window('xadd-actual-helper-differential',100)
    recorded=profile()
    cases=[Run(n) for n in [0,5,19]]
    rng=random.Random(123019)
    totals=collections.Counter();neg=[]
    for mode,t in [('rw',0x480758),('rw',0x480ffe),('rw',0x91002880),('ro',0x480004),('missing',0x480004),('alias',H),('alias',H-168)]:
        for j in range(4 if mode=='alias' else 64):
            x=[0,0x7fffffff,0xffffffff,0x80000000][j] if j<4 else rng.getrandbits(32)
            inp={n:rng.getrandbits(32) for n in regs}
            inp.update(esp=Q,eax=1 if j<4 else rng.getrandbits(32),ecx=t,eflags=2|((j%4)<<9)|(rng.getrandbits(32)&0x8d5))
            a,b,c=[o.run(t,x,inp,mode)for o in cases]
            assert a==b
            assert a['ctx']==c['ctx']
            if mode in ('ro','missing'):
                assert a==c and a['IF']==bool(j%2)
                assert a['stop']==('0xf2e42' if j%2==0 else '0xf2de0' if mode=='ro' else '0xf2e34')
                totals[a['stop']]+=1
            elif mode=='alias':
                assert a['out']['eax']!=c['out']['eax']
                neg.append(dict(T_minus_H=t-H,input_EBX=hex(inp['ebx']),old_EAX=hex(a['out']['eax']),gap5_EAX=hex(b['out']['eax']),gap19_EAX=hex(c['out']['eax']),old_target=hex(a['mem']),gap19_target=hex(c['mem'])))
            else:
                sa=a.pop('stack');sc=c.pop('stack')
                assert a==c
                delta={i-224 for i,(x,y)in enumerate(zip(sa,sc)) if x!=y}
                assert delta<=set(range(-168,-164))|set(range(4)),delta
                totals['rw-'+hex(t)]+=1
    emit('alias-check.json',dict(source=sha(Path(__file__)),time_UTC=utcnow(),engine=uc.__version__,profile=recorded,counts=totals,counterexamples=neg,triple_comparisons=sum(totals.values())+len(neg),gap5_equals_original_including_stack=True,gap19_requires_private_disjoint_spills=True,limits='Flat Unicorn, synthetic page-table words. Stop before MM, probe and raise. No hardware fault injection. Alias negatives deliberately outside ordinary owned stack. Examples do not cover a bucket.'))
    print(totals,len(neg),neg[0],neg[-1],flush=True)
if __name__=='__main__':main()
