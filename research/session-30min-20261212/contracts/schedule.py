"""Differential IF-frontier interposition experiment. One external STORE
with no other side effects; never deliver a real hardware interrupt."""
from helper_matrix import *
MM=KBASE+0x2cb0a
PT=0xc0000000+((T>>12)<<2)
PD=0xc0300000+((T>>22)<<2)
def serial(acc,old,new,initial,interposer,order):
    if order=='before':old=interposer
    final=new if old==acc else old
    if order=='after':final=interposer
    return old,oracle(acc,old,initial),final
class Traced(Integrated):
    def __init__(self,s,v,h):
        super().__init__(s,v,h)
        self.u.mem_map(MM&~4095,4096)
        self.u.mem_write(MM,bytes.fromhex('c21000')) # modeled callee, not original MM
    def code(self,u,pc,size,data):
        s=self.site
        if pc in {BASE+s['match'],BASE+s['mismatch']}:
            self.stop=pc-BASE
            u.emu_stop();return
        if pc==BASE+s['native']:raise AssertionError('native CMPXCHG')
        if self.version=='after':assert not s['skipped'][0]<=pc-BASE<s['skipped'][1]
        if_bit=(u.reg_read(R['eflags'])>>9)&1
        self.events.append((pc,if_bit))
        if self.inject_index==len(self.events)-1:
            self.injected=True
            u.mem_write(T,pack(self.writer))
        if pc==MM:
            self.mm_hits+=1
            assert if_bit and self.mm_ret in (0,1)
            sp=u.reg_read(R['esp'])
            assert struct.unpack('<5I',u.mem_read(sp,20))==(KBASE+0xf2de5,1,T,0,CTX)
            u.mem_write(PT,pack(0x01400003)) # normal permission resolution
            u.reg_write(R['eax'],0)
            u.reg_write(R['eflags'],2|(self.mm_ret<<9))
        if pc==BASE+s['post']:
            assert not if_bit and u.reg_read(R['edi'])==T
            self.has_returned=True
    def mem(self,u,kind,addr,size,val,data):
        if addr==T:
            assert self.has_returned and size==4
            assert not u.reg_read(R['eflags'])&512
            self.commit.append((len(self.events)-1,'r' if kind==UC_MEM_READ else 'w'))
    def trial(self,iff,mm_ret,eq,inject=None):
        u=self.u;s=self.site
        self.events=[];self.commit=[];self.mm_hits=0;self.mm_ret=mm_ret
        self.inject_index=inject;self.injected=False;self.stop=None;self.has_returned=False
        self.faults=[]
        u.mem_write(Q-512,b'\xa5'*512)
        old=0x100003;acc=old if eq else 0x100004;src=0x8899aabb
        self.writer=0xdead if eq else acc
        initial=0x93|iff
        u.mem_write(T,pack(old));u.mem_write(PD,pack(0x01300003))
        u.mem_write(PT,pack(0x01400003 if mm_ret is None else 0x01400001))
        start=dict(eax=acc,ecx=T-s['disp'],edx=0x22222222,ebx=0x33333333,
                   esi=0x44444444,edi=0x55555555,ebp=0x66666666,esp=Q,eflags=initial)
        start[s['src']]=src
        for k,v in start.items():u.reg_write(R[k],v)
        u.emu_start(BASE+s['entry'],0,count=430)
        assert self.stop and self.injected==(inject is not None)
        assert self.mm_hits==int(mm_ret is not None) and not self.faults
        assert len(self.commit)==2
        state=self.snapshot()
        answer=(state['eax'],state['eflags'],word(u.mem_read(T,4)))
        ordered={k:serial(acc,old,src,initial,self.writer,k)for k in ['before','after','none']}
        assert self.stop==(s['match'] if state['eflags']&64 else s['mismatch'])
        for k,v in start.items():
            if k not in ['eax','eflags']:assert state[k]==(state['eax'] if k=='ebx' and s['disp'] else v)
        if inject is None:
            assert answer==ordered['none']
        else:
            if inject<=self.commit[0][0]:assert answer==ordered['before']
            elif inject>self.commit[1][0]:assert answer==ordered['after']
            else:assert answer not in (ordered['before'],ordered['after'])
        return answer,self.stop,bytes(u.mem_read(Q-512,512))
def main():
    sites,data=bind()
    assert data==read(HERE/'bindings.json')
    helper=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
    rows=[];counts=Counter()
    for s in sites:
        a=Traced(s,'before',helper);b=Traced(s,'after',helper)
        for iff,mm in [(0,None),(512,None),(512,0),(512,1)]:
            for eq in (False,True):
                assert a.trial(iff,mm,eq)==b.trial(iff,mm,eq)
                counts['baseline_pair']+=1
                aa=a.events;bb=b.events
                assert [i for p,i in aa]==[i for p,i in bb]
                assert a.commit==b.commit
                l=a.commit[0][0];r=a.commit[1][0]
                assert l<r and all(not flag for pc,flag in aa[l:r+1])
                eligible=[ix for ix,(_,flag)in enumerate(aa) if flag]
                forbidden=list(range(l+1,r+1))
                counts['if1_before']+=sum(i<=l for i in eligible)
                counts['if1_after']+=sum(i>r for i in eligible)
                counts['forced_if0_during']+=len(forbidden)
                rows.append(dict(site=hex(s['site']),entry_IF=iff>>9,MM_return_IF=mm,
                    equality=eq,observed_boundaries=len(aa),commit_indices=[l,r],
                    IF1_original=[hex(aa[i][0])for i in eligible],
                    IF1_candidate=[hex(bb[i][0])for i in eligible],
                    forced_nonserializable_PC=[hex(aa[i][0])for i in forbidden]))
                for ix in eligible+forbidden:
                    assert a.trial(iff,mm,eq,ix)==b.trial(iff,mm,eq,ix)
                    assert a.events[ix]==aa[ix] and b.events[ix]==bb[ix]
        print(hex(s['site']),counts,flush=True)
    save('schedule.json',dict(bindings_sha256=sha(HERE/'bindings.json'),counts=dict(counts),
        ordinary_serializable_one_writer_pairs=counts['if1_before']+counts['if1_after'],
        forced_IF0_nonserializable_pairs=counts['forced_if0_during'],
        note='IF1 is an overapproximation of legal maskable arrivals. A host hook updates only the data word. No real exception delivery, NT dispatcher, DMA, MP or real MM implementation. No exploitation or image modification.',
        scope='Five selected sites, original 529-byte helper, ordinary fast IF0/IF1 and simulated successful MM resolution with IF0/IF1 at callee return. One full-word update at each observed IF1 boundary, or as negative control inside RMW with IF0.',rows=rows))
if __name__=='__main__':main()
