from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
from itertools import product
import random

def classify(ptr,limit,pde,pte):
    if ptr<0x80000000 and ptr>=limit:return 1
    if not pde&1:return 2
    if pde&0x80:return 1
    if not pte&1:return 2
    pfn=pte&0xfffff000
    if pfn>=0x2000000 or 0xa0000<=pfn<0x100000:return 1
    if ptr<0x80000000:
        if not pde&4 or not pte&4:return 1
    elif pte&4:return 1
    if not pde&2 or not pte&2:return 3
    return 0

def main():
    contract=read(OUT/'PrepareWrite-guard/policy-contract.json');assert contract['coverage']['accepted']
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    b=next(r for r in read(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json')['full_selected_body_bindings']if r['name']=='PrepareWrite')
    start=0xf2cff;size=0xf2dbb-start
    assert p.get_data(start,size)==bytes.fromhex(b['resident_bytes'])[start-b['RVA']:start-b['RVA']+size]
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    stack=0x90000000;frame=stack+0x800;u.mem_map(stack,4096);u.mem_map(0xc0000000,0x400000)
    stops={base+0xf2def:0,base+0xf2e3c:1,base+0xf2e1b:2,base+0xf2dbb:3};events=[];reached=[]
    def code(uc,address,size,user):
        if address in stops:reached.append(stops[address]);uc.emu_stop()
    def memory(uc,access,address,size,value,user):events.append((access,address,size))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names};rng=random.Random(0x56a11a0)
    pdes=[0,1,3,5,7,0x81,0x83,0x87];ptes=[0,1,3,5,7];pfns=[0,0x9f000,0xa0000,0xff000,0x100000,0x1fff000,0x2000000,0xfffff000]
    tests=list(product(pdes,ptes,pfns,[False,True]));tests=[(pd,pt,pf,k,False)for pd,pt,pf,k in tests]+[(pd,pt,0,False,True)for pd,pt in product(pdes,ptes)]
    counts={0:0,1:0,2:0,3:0};rows=[]
    def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    for n,(pde,flags,pfn,kernel,badlimit)in enumerate(tests):
        ptr=0x80401234 if kernel else 0x00401234;pte=pfn|flags|(0x200 if n%2 else 0);limit=ptr if badlimit else 0x7fff0000
        pdea=0xc0300000+(ptr>>22)*4;ptea=0xc0000000+((ptr>>10)&0x3ffffc)
        u.mem_write(stack,b'\xa5'*4096);write(frame-0x9c,ptr);write(pdea,pde);write(ptea,pte);write(base+0x50c10,limit);before=bytes(u.mem_read(stack,4096))
        state={k:rng.getrandbits(32)for k in names};state.update(ebp=frame,ebx=base,esp=stack+0x900);live=2|(rng.getrandbits(12)&0x8d5)
        for k,reg in regs.items():u.reg_write(reg,state[k])
        u.reg_write(U.UC_X86_REG_EFLAGS,live);events.clear();reached.clear();u.emu_start(base+start,base+0xf2e4e,count=100)
        expected=classify(ptr,limit,pde,pte);assert reached==[expected],(n,reached,expected)
        assert u.reg_read(regs['edi'])==ptr and all(u.reg_read(regs[k])==state[k]for k in ['ebp','ebx','esi','esp'])
        assert not any(access==UC_MEM_WRITE for access,address,size in events),'Guard classification must not write data'
        assert bytes(u.mem_read(stack,4096))==before
        assert bytes(u.mem_read(pdea,4))==struct.pack('<I',pde)and bytes(u.mem_read(ptea,4))==struct.pack('<I',pte)
        pd_reads=sum(a==pdea for access,a,size in events);pt_reads=sum(a==ptea for access,a,size in events)
        assert pd_reads==(0 if badlimit else 1)
        assert pt_reads==(0 if badlimit or not pde&1 or pde&0x80 else 1)
        if expected in [0,3]:
            assert u.reg_read(regs['eax'])==pfn and u.reg_read(regs['ecx'])==pte and u.reg_read(regs['edx'])==pde
            wanted=(live&~0x8d5)|(0x44 if expected==3 else 0);assert(u.reg_read(U.UC_X86_REG_EFLAGS)^wanted)&0xffffffef==0
        counts[expected]+=1;rows.append(dict(case=n,PDE=pde,PTE=pte,kernel=kernel,user_limit_reject=badlimit,outcome=expected,PDE_reads=pd_reads,PTE_reads=pt_reads))
    emit('PrepareWrite-guard/independent-byte-oracle.json',dict(cases=len(tests),seed=0x56a11a0,counts=counts,rows=rows,
        contract_sha256=sha(OUT/'PrepareWrite-guard/policy-contract.json'),source_resident_guard_prefix_equal=True,
        actual_branch_frontiers_metadata_read_order_no_writes_and_defined_fast_readonly_states_checked=True,
        paging_off_readable_metadata_fixture_not_hardware_translation_or_native_COW_certificate=True,
        no_guard_removed_or_new_candidate_admitted=True))
    print('PrepareWrite guard:',len(tests),'new byte cases passed; all4frontiers, metadata read order and no writes; counts',counts,flush=True)

if __name__=='__main__':main()
