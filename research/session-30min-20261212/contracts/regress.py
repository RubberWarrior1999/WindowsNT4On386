"""Independent guest-free regression, not an NT4, timing or silicon test.
Unicorn executes the real site bytes; the original PrepareWrite boundary is
modeled explicitly as a normal RET 10h. Faults are injected *after* it.
"""
from bindings import *
import random,unicorn
from unicorn import (Uc, UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_PROT_ALL,
                     UC_PROT_READ,UC_PROT_NONE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,
                     UC_HOOK_MEM_INVALID,UC_MEM_READ,UC_MEM_WRITE,UC_MEM_READ_PROT,UC_MEM_WRITE_PROT)
from unicorn import x86_const as U
Q=0x92001800
T=0x91000800
HELPER=KBASE+0xf2c40
SLOT=BASE+0x127c14
FLAGS=0x8d5
REGS='eax ecx edx ebx esp ebp esi edi'.split()
R={k:getattr(U,'UC_X86_REG_'+k.upper())for k in REGS+['eflags','eip']}
def pack(x):return struct.pack('<I',x&0xffffffff)
def word(x):return struct.unpack('<I',x)[0]
def oracle(a,b,initial):
    d=(a-b)&0xffffffff
    sa,sb=struct.unpack('<ii',pack(a)+pack(b))
    overflow=not -(1<<31)<=sa-sb<(1<<31)
    return (initial&~FLAGS)|(a<b)|(((d&255).bit_count()%2==0)<<2)|(((a&15)<(b&15))<<4)|((d==0)<<6)|((d>>31)<<7)|(overflow<<11)
class Machine:
    def __init__(self,site,version):
        self.site=site;self.version=version
        u=self.u=Uc(UC_ARCH_X86,UC_MODE_32)
        u.mem_map(BASE,0x130000)
        u.mem_map(HELPER&~4095,4096)
        u.mem_map(Q&~4095,4096)
        u.mem_map(T&~4095,8192)
        for start,raw in site[version].items():u.mem_write(BASE+start,raw)
        u.mem_write(HELPER,bytes.fromhex('c21000')) # explicit ABI model
        u.mem_write(SLOT,pack(HELPER))
        u.hook_add(UC_HOOK_CODE,self.code)
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.mem)
        u.hook_add(UC_HOOK_MEM_INVALID,self.fault)
    def snapshot(self):
        return {k:self.u.reg_read(v) for k,v in R.items()}
    def code(self,u,pc,size,data):
        s=self.site
        if pc in {BASE+s['match'],BASE+s['mismatch']}:
            self.stop=pc-BASE
            u.emu_stop()
            return
        if pc==HELPER:
            current=self.snapshot()
            assert not current['eflags']&512 and current['esp']==Q-56
            assert struct.unpack('<5I',u.mem_read(Q-56,20))==(BASE+s['post'],self.dest,Q-36,BASE+s['site'],4)
            # Return with arbitrary caller-clobbered outputs. A memory update
            # here stands for another writer before the critical operation.
            for k,v in zip(('eax','ecx','edx'),(0xfeeefeee,0x77777777,0xdeadbeef)):u.reg_write(R[k],v)
            u.reg_write(R['eflags'],0x846)
            self.helper+=1
            if self.mode=='pre':u.mem_write(self.dest,pack(self.other))
            return
        rva=pc-BASE
        assert rva!=s['native']
        if self.version=='after':assert not s['skipped'][0]<=rva<s['skipped'][1]
        if rva==s['merge']+(18 if self.version=='before' else 14):
            self.boundary=self.snapshot()
            if self.mode=='post':
                assert self.boundary['eflags']&512
                u.mem_write(self.dest,pack(self.other))
        if rva==s['post']+5 and self.mode=='during':
            # Just AFTER CMP and BEFORE PUSHFD. External writer is outside
            # the UP non-interference contract. It ignores local IF.
            self.interfered=True
            u.mem_write(self.dest,pack(self.other))
    def mem(self,u,kind,addr,size,val,data):
        if addr==self.dest:
            assert size==4 and not u.reg_read(R['eflags'])&512
            self.events.append((u.reg_read(R['eip'])-BASE,'r' if kind==UC_MEM_READ else 'w',size))
        if addr==Q-4 and kind==UC_MEM_WRITE:self.writes+=1
    def fault(self,u,kind,addr,size,val,data):
        self.faults.append(dict(kind=kind,address=addr,size=size,regs=self.snapshot()))
        return False
    def execute(self,acc,old,src,initial,mode='normal',other=0,dest=T):
        s=self.site;u=self.u;self.mode=mode;self.other=other;self.dest=dest
        self.events=[];self.writes=0;self.interfered=False;self.stop=None
        self.helper=0;self.faults=[];self.boundary=None
        u.mem_write(Q-128,b'\xcc'*128)
        u.mem_write(dest,pack(old))
        if mode=='read-fault':u.mem_protect(T&~4095,4096,UC_PROT_NONE)
        if mode=='write-fault':u.mem_protect(T&~4095,4096,UC_PROT_READ)
        start=dict(eax=acc,ecx=dest-s['disp'],edx=0xac1227,ebx=0x12345678,
                   esp=Q,ebp=0x89abcdef,esi=0x480471,edi=0x82000000)
        start[s['src']]=src
        for k,v in start.items():u.reg_write(R[k],v)
        u.reg_write(R['eflags'],initial)
        try:u.emu_start(BASE+s['entry'],0,count=90)
        except UcError:
            assert mode in ('read-fault','write-fault') and len(self.faults)==1
            f=self.faults[0]
            assert f['kind']==(UC_MEM_READ_PROT if mode=='read-fault' else UC_MEM_WRITE_PROT)
            assert f['address']==dest and f['size']==4 and not f['regs']['eflags']&512
            assert f['regs']['eip']==BASE+s['post']+(3 if mode=='read-fault' else 12)
            u.mem_protect(T&~4095,4096,UC_PROT_ALL)
            u.emu_start(f['regs']['eip'],0,count=60)
        assert len(self.faults)==int(mode.endswith('-fault'))
        observed=other if mode=='pre' else old
        ok=observed==acc
        result=src if ok else observed
        if mode=='post' or (mode=='during' and not ok):result=other
        returned=other if mode=='during' and not ok else observed
        expected={**start,'eax':returned,'eflags':oracle(acc,observed,initial)}
        assert self.interfered==(mode=='during')
        assert self.stop==(s['match'] if ok else s['mismatch']) and self.helper==1
        assert self.boundary is not None
        for k,v in expected.items():assert self.boundary[k]==v,(k,v,self.boundary[k],mode)
        if s['disp']:expected['ebx']=returned
        end=self.snapshot()
        for k,v in expected.items():assert end[k]==v,(k,v,end[k],mode)
        assert word(u.mem_read(self.dest,4))==result
        assert self.writes==(3 if self.version=='before' else 2)
        if not self.faults and self.dest==T:
            assert [a[1]for a in self.events]==['r','w' if ok else 'r']
        return dict(exit=self.stop,registers=end,target=result,stack_sha256=hashlib.sha256(u.mem_read(Q-56,56)).hexdigest(),
                    target_trace=self.events,faults=self.faults)
def main():
    sites,data=bind()
    assert data==read(HERE/'bindings.json')
    rng=random.Random(0x38620261212)
    counters={};races=[];faults=[];rows=[]
    for s in sites:
        a=Machine(s,'before');b=Machine(s,'after')
        def check(*args,**kwargs):
            mode=kwargs.get('mode','normal')
            aa=a.execute(*args,**kwargs);bb=b.execute(*args,**kwargs)
            assert aa==bb
            counters[mode]=counters.get(mode,0)+1
            if mode.endswith('-fault'):
                f=aa['faults'][0]
                faults.append(dict(site=hex(s['site']),mode=mode,PC=hex(f['regs']['eip']-BASE),
                                   target=hex(f['address']),IF=(f['regs']['eflags']>>9)&1,resumed=True))
            if mode=='during':
                races.append(dict(site=hex(s['site']),initial_accumulator=args[0],initial_memory=args[1],
                                   update=args[2],external_store=kwargs['other'],returned_EAX=aa['registers']['eax'],
                                   returned_ZF=(aa['registers']['eflags']>>6)&1,final_memory=aa['target']))
        edges=(0,1,0xf,0x10,0x7fffffff,0x80000000,0xffffffff,0xabcdef01)
        for x in edges:
            for y in edges:
                for iff in (0,512):
                    check(x,y,rng.getrandbits(32),2|iff|(rng.getrandbits(12)&0xcd5))
        for n in range(64):
            x=rng.getrandbits(32);y=x if n%2 else rng.getrandbits(32)
            check(x,y,rng.getrandbits(32),2|(rng.getrandbits(12)&0xed5),mode='cross',dest=(T&~4095)+4093+n%3)
        for iff in (0,512):
            for x,y in [(3,3),(3,4)]:
                check(x,y,9,2|iff,mode='read-fault')
                if x==y:check(x,y,9,2|iff,mode='write-fault')
        for x,y in [(3,3),(3,4)]:
            check(x,y,9,514,mode='pre',other=7)
            check(x,y,9,514,mode='post',other=7)
            check(x,y,9,514,mode='during',other=7 if x==y else 3)
        rows.append(dict(site=hex(s['site']),pairs=204))
        print(hex(s['site']),counters,flush=True)
    assert sum(counters.values())==1020
    save('regression.json',dict(unicorn=unicorn.__version__,bindings_sha256=sha(HERE/'bindings.json'),
          pairs=sum(counters.values()),cases=counters,sites=rows,faults=faults,interference=races,
          scoped='Local execution of original and candidate WIN32K detour with a modeled normal helper RET 10h. Real PC fault interception and restart in Unicorn. Neither hardware delivery nor NT4 SEH tested. No timing.'))
if __name__=='__main__':main()
