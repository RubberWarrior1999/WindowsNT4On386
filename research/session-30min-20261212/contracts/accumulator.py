"""A fifth byte: move saved flags to EAX, keep failure's second load via
EDX, exploit the shorter accumulator AND. This is a private offline variant.
No executable output, integration or native validation is implied."""
from prove import Model
from schedule import *
from capstone import CS_GRP_JUMP
from collections import Counter
import z3

def candidate(s,image):
    s=dict(s)
    pc=s['post'];base=s['prefix'];off=pc-base;merge=s['merge'];native=s['native']
    src=s['before'][base];raw=src[off:]
    assert merge==pc+21
    assert raw[:9]==bytes.fromhex('8b451c3b079c597507')
    assert raw[9:16]==bytes.fromhex('8b55'+('10' if s['disp'] else '14')+'8917eb05')
    assert raw[16:21]==bytes.fromhex('8b0789451c')
    assert raw[21:37]==OLD and raw[37:40]==bytes.fromhex('619deb')
    replacement=bytearray(raw)
    replacement[6]=0x58 # POP EAX holds all arithmetic FLAGS until final XOR
    replacement[16:21]=bytes.fromhex('8b1789551c') # MOV EDX,[EDI] / MOV [EBP+1c],EDX
    replacement[21:37]=bytes.fromhex('33452025d5080000314520619deb')+bytes([raw[40]+5,0x90])
    # Unreached NOP preserves instruction boundaries at the start of gap5.
    assert len(replacement)==len(raw) and replacement[37:]==raw[37:]
    alt=dict(s['before']);alt[base]=src[:off]+replacement
    ins={pc:i for start,part in alt.items()for pc,i in decode(part,start).items()}
    assert ins[pc+6].mnemonic=='pop' and ins[pc+6].op_str=='eax'
    assert ins[pc+16].op_str=='edx, dword ptr [edi]'
    assert ins[pc+18].op_str=='dword ptr [ebp + 0x1c], edx'
    assert ins[merge+3].mnemonic=='and' and ins[merge+3].op_str=='eax, 0x8d5' and ins[merge+3].size==5
    assert ins[merge+13].operands[0].imm==native+ins[native].size
    assert all(i.operands[0].imm in set(ins)|{s['match'],s['mismatch']}
               for i in ins.values()if i.group(CS_GRP_JUMP))
    assert not any(r.type and r.rva<merge+16 and pc+6<r.rva+4
                   for block in image.DIRECTORY_ENTRY_BASERELOC for r in block.entries)
    assert not any(pc+6<=int(t,16)<merge+16 for t in read(HERE/'bindings.json')['lock_targets_RVA'])
    s.update(after=alt,skipped=[merge+15,merge+20])
    record=dict(site=hex(s['site']),post=hex(pc),before=raw[:41].hex(),after=bytes(replacement[:41]).hex(),
                actual_changed_RVAs=[hex(pc+i)for i,(x,y) in enumerate(zip(raw,replacement))if x!=y],
                disassembly=[hex(i.address)+' '+i.mnemonic+' '+i.op_str for i in ins.values()if pc<=i.address<merge+15],
                gap_half_open=list(map(hex,s['skipped'])),native_entry=hex(native-2),observed_entries=s['entries'])
    return s,record

class Resumable:
    def __init__(self,uc,owner):self.uc=uc;self.owner=owner
    def __getattr__(self,key):return getattr(self.uc,key)
    def emu_start(self,*args,**kwargs):
        u=self.uc;x=self.owner
        try:u.emu_start(*args,**kwargs)
        except UcError:
            assert x.protected and len(x.injected_faults)==1
            f=x.injected_faults[0]
            assert f['kind']==(UC_MEM_WRITE_PROT if x.equal else UC_MEM_READ_PROT)
            assert f['regs']['eip']==x.pc and f['address']==T and f['size']==4
            assert f['regs']['eflags']&512==0
            assert word(u.mem_read(T,4))==0x100003
            x.resumed=True;x.protected=False
            u.mem_protect(T&~4095,4096,UC_PROT_ALL)
            u.emu_start(x.pc,0,count=80)
        assert x.resumed
class FaultRetry(Traced):
    def __init__(self,s,v,h):
        super().__init__(s,v,h)
        self.u=Resumable(self.u,self)
    def code(self,u,pc,size,data):
        if pc==self.pc and not self.resumed:
            self.protected=True
            u.mem_protect(T&~4095,4096,UC_PROT_READ if self.equal else UC_PROT_NONE)
        super().code(u,pc,size,data)
    def mem(self,u,kind,addr,size,val,data):
        if not self.protected:super().mem(u,kind,addr,size,val,data)
    def fault(self,u,kind,addr,size,val,data):
        self.saved=dict(kind=kind,address=addr,size=size,regs=self.snapshot())
        if self.protected:self.injected_faults.append(self.saved)
        else:self.faults.append(self.saved)
        return False
    def retry(self,iff,mm,equal):
        self.equal=equal;self.pc=BASE+self.site['post']+(12 if equal else 16)
        self.resumed=False;self.protected=False;self.saved=None;self.injected_faults=[]
        return self.trial(iff,mm,equal)
def main():
    sites,data=bind()
    assert data==read(HERE/'bindings.json')
    image=pe((REF/'sources/win32k.sys').read_bytes())
    h=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
    notes=[];proofs=[];retried=[];counts=Counter()
    for original in sites:
        s,record=candidate(original,image);notes.append(record)
        for equal in (False,True):proofs.append(Model(s).prove(equal))
        a=Traced(s,'before',h);b=Traced(s,'after',h)
        ra=FaultRetry(s,'before',h);rb=FaultRetry(s,'after',h)
        for iff,mm in [(0,None),(512,None),(512,0),(512,1)]:
            for eq in (False,True):
                assert a.trial(iff,mm,eq)==b.trial(iff,mm,eq)
                counts['normal_pair']+=1
                aa=a.events;bb=b.events
                assert [f for _,f in aa]==[f for _,f in bb]
                assert a.commit==b.commit
                l=a.commit[0][0];r=a.commit[1][0]
                assert l<r and all(not flag for _,flag in aa[l:r+1])
                for ix,(pc,flag) in enumerate(aa):
                    if flag:
                        assert a.trial(iff,mm,eq,ix)==b.trial(iff,mm,eq,ix)
                        counts['one_IF1_update']+=1
                assert ra.retry(iff,mm,eq)==rb.retry(iff,mm,eq)
                fa,fb=ra.saved,rb.saved
                assert all(fa[k]==fb[k]for k in ('kind','address','size'))
                diff=[k for k,v in fa['regs'].items() if v!=fb['regs'][k]]
                assert set(diff)<=set(['eax','ecx'])
                assert fa['regs']['ecx']==fb['regs']['eax']
                counts['retry_write' if eq else 'retry_second_read']+=1
                retried.append(dict(site=hex(s['site']),IF=iff>>9,MM_return_IF=mm,PC=hex(ra.pc-BASE),
                    access='write' if eq else 'second_read',different_intermediate_registers=diff,
                    original_ECX_equals_candidate_EAX=True,final_state_same=True))
        print(hex(s['site']),counts,flush=True)
    assert len(proofs)==10 and sum(counts.values())==358
    save('accumulator.json',dict(bindings_sha256=sha(HERE/'bindings.json'),z3=z3.get_version_string(),
        unicorn=unicorn.__version__,sites=notes,new_formula_proofs=proofs,
        counts=dict(counts),resumed= retried,
        potential_skipped_bytes=25,incremental_over_ECX_candidate=5,PE_reclaimed=0,
        limitations='Tested terminal state, normal consumer and modeled restart. Intermediate EAX/ECX differ at a fault. No certification of real NT4 exception/debug consumers, NMI, physical alias, MM or deployment. No cycles inferred.'))
if __name__=='__main__':main()
