"""First five shipped WIN32K detours through ORIGINAL resident PrepareWrite.
Flat Unicorn memory and synthetic PDE/PTE words. Stop before any external
service or missing-page touch. No emulation of NT's exception handling.
"""
from regress import *
from collections import Counter
CASES=['rw','split-rw','split-ro','pte-ro','pde-ro','missing-pte',
       'missing-pde','large-page','wrong-priv','out-of-ram','video-hole']
UADDR=0x51000800
RVA_MM=0xf2de0
RVA_RAISE=0xf2e42
RVA_PROBE=0xf2e34
CTX=Q-204
def expected(case,iff):
    if case in ('rw','split-rw'):return 'normal'
    if iff and case in ('split-ro','pte-ro','pde-ro'):return 'MM-before-call'
    if iff and case.startswith('missing-'):return 'before-byte-probe'
    return 'raise-before-call'
class Integrated(Machine):
    def __init__(self,site,version,helper):
        super().__init__(site,version)
        u=self.u
        u.mem_write(HELPER,helper)
        assert bytes(u.mem_read(HELPER,529))==helper
        u.mem_map(0xc0000000,0x400000)
        u.mem_map(UADDR&~4095,8192)
        u.mem_map(KBASE+0x50000,4096)
        u.mem_write(KBASE+0x50c10,pack(0x7fff0000))
    def mem(self,u,kind,addr,size,val,data):
        if addr in self.page_cells and kind==UC_MEM_READ:
            assert size==4 and not u.reg_read(R['eflags'])&512
            self.page_trace.append(addr)
        if self.dest<=addr<self.dest+4:
            assert self.helper==1 and self.returned
            assert not u.reg_read(R['eflags'])&512
            self.target_ops.append('read' if kind==UC_MEM_READ else 'write')
    def code(self,u,pc,size,data):
        s=self.site
        if pc==HELPER:
            self.helper+=1
            assert not self.snapshot()['eflags']&512
            assert struct.unpack('<5I',u.mem_read(Q-56,20))==(BASE+s['post'],self.dest,Q-36,BASE+s['site'],4)
        if pc==KBASE+0xf2cbd:
            expected_regs={0x44:'eax',0x40:'ecx',0x3c:'edx',0x5c:'ebx',0x60:'ebp',0x58:'esi',0x54:'edi',0x70:'eflags',0x74:'esp'}
            actual={k:word(u.mem_read(CTX+off,4))for off,k in expected_regs.items()}
            assert actual==self.start and word(u.mem_read(CTX+0x68,4))==BASE+s['site']
            self.ctx=bytes(u.mem_read(CTX,128))
        if pc in {KBASE+RVA_MM,KBASE+RVA_RAISE,KBASE+RVA_PROBE}:
            self.stop={RVA_MM:'MM-before-call',RVA_RAISE:'raise-before-call',RVA_PROBE:'before-byte-probe'}[pc-KBASE]
            state=self.snapshot()
            assert bool(state['eflags']&512)==(pc!=KBASE+RVA_RAISE)
            if pc==KBASE+RVA_RAISE:assert word(u.mem_read(state['esp'],4))==0xc0000005
            if pc==KBASE+RVA_MM:
                assert struct.unpack('<4I',u.mem_read(state['esp'],16))==(1,self.checked_address,0,CTX)
            if pc==KBASE+RVA_PROBE:assert state['edi']==self.checked_address
            u.emu_stop()
            return
        if pc==BASE+s['post']:
            self.returned=True
            r=self.snapshot()
            assert r['esp']==Q-36==r['ebp'] and r['edi']==self.dest and not r['eflags']&512
        if pc==BASE+s['native']:raise AssertionError('native branch reached')
        if self.version=='after':assert not s['skipped'][0]<=pc-BASE<s['skipped'][1]
        if pc in (BASE+s['match'],BASE+s['mismatch']):
            assert pc==BASE+s['match' if self.equal else 'mismatch']
            self.stop='normal'
            u.emu_stop()
    def case(self,user,case,iff,equal):
        u=self.u;s=self.site
        page=(UADDR if user else T)&~4095
        split=case.startswith('split-')
        self.dest=page+(4094 if split else 2048)
        self.checked_address=self.dest+(3 if split else 0)
        self.page_cells=set();self.page_trace=[];self.target_ops=[]
        self.equal=equal
        for i in range(2):
            p=page+i*4096
            pd=0xc0300000+((p>>22)<<2);pt=0xc0000000+((p>>12)<<2)
            self.page_cells.update([pd,pt])
            perm=(7 if user else 3)
            de=0x01300000|perm;te=(0x01400000+i*4096)|perm
            if case=='pte-ro' or (case=='split-ro' and i==1):te&=~2
            if case=='pde-ro':de&=~2
            if case=='missing-pte':te&=~1
            if case=='missing-pde':de&=~1
            if case=='large-page':de|=128
            if case=='wrong-priv':te^=4
            if case=='out-of-ram':te=0x02000000|perm
            if case=='video-hole':te=0xa0000|perm
            u.mem_write(pd,pack(de));u.mem_write(pt,pack(te))
        self.helper=0;self.returned=False;self.stop=None;self.ctx=None;self.faults=[]
        old=0x80000000;acc=old if equal else 0x7fffffff;src=0x55aa55aa
        self.start=dict(eax=acc,ecx=self.dest-s['disp'],edx=11,ebx=22,esi=33,edi=44,
                        esp=Q,ebp=0x123123,eflags=0xcd7|iff)
        self.start[s['src']]=src
        u.mem_write(Q-512,b'\xaf'*512)
        u.mem_write(self.dest,pack(old))
        for k,v in self.start.items():u.reg_write(R[k],v)
        u.emu_start(BASE+s['entry'],0,count=420)
        state=self.snapshot()
        assert self.stop==expected(case,iff),(case,user,iff,self.stop,hex(state['eip']))
        assert self.helper==1 and self.ctx and not self.faults
        if self.stop=='normal':
            assert self.returned
            assert self.target_ops==['read','write' if equal else 'read']
            want={**self.start,'eax':old,'eflags':oracle(acc,old,self.start['eflags'])}
            if s['disp']:want['ebx']=old
            for k,v in want.items():assert state[k]==v,(k,state[k],v)
            assert word(u.mem_read(self.dest,4))==(src if equal else old)
            assert len(self.page_trace)==(4 if split else 2)
        else:
            assert not self.returned and self.target_ops==[]
            assert word(u.mem_read(self.dest,4))==old
        return self.stop,self.page_trace,self.target_ops,self.ctx,state,bytes(u.mem_read(Q-512,512))
def main():
    sites,data=bind()
    assert data==read(HERE/'bindings.json')
    cap=Resident.__new__(Resident)
    cap.data=(PARENT/'context-domain-profile386-r1/reports/run/guest-ram.bin').read_bytes()
    assert word(cap.read(KBASE+0x50c10,4))==0x7fff0000
    helper=cap.read(HELPER,529)
    assert helper==(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
    counters=Counter();by_case=Counter()
    for s in sites:
        a=Integrated(s,'before',helper);b=Integrated(s,'after',helper)
        for user in [0,1]:
            for case in CASES:
                for iff in [0,512]:
                    for equal in [True,False]:
                        arg=(user,case,iff,equal)
                        first=a.case(*arg)
                        assert first==b.case(*arg)
                        counters[first[0]]+=1
                        by_case[f'{case}/IF{int(bool(iff))}/{first[0]}']+=1
        print(hex(s['site']),counters,flush=True)
    assert sum(counters.values())==440
    save('helper-matrix.json',dict(profile_RAM_sha256=sha(PARENT/'context-domain-profile386-r1/reports/run/guest-ram.bin'),
         helper_RVA='0xf2c40',helper_SHA256=hashlib.sha256(helper).hexdigest(),bindings_sha256=sha(HERE/'bindings.json'),
         pairs=sum(counters.values()),boundaries=dict(counters),cases=dict(by_case),
         matrix='5 sites x 2 address classes x 11 mappings x 2 IF x 2 compare outcomes',
         checked='Context 128 B while live, PC, all registers, FLAGS, 512 B stack, target and ordered PTE/PDE access. No CAS access on external frontiers.',
         limits='Unicorn mixed NT4 bytes with synthetic RAM and page table words. No MM, SEH, real MMU, CPU interrupt dispatch, boot or native timing.'))
if __name__=='__main__':main()
