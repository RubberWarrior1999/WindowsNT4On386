"""CAS reference execution and concrete counterexamples to unsafe 386 folds."""
from pathlib import Path
import json,struct
from test_ring3_atomic_family import machine,enter,assemble,CODE,ADDR,STACK,EDGES
from unicorn import UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *
from inspect_installed_boot import FAT16
import pefile
ROOT=Path(__file__).resolve().parent;END=CODE+0x800
def put(u,a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
def run(raw,old,expected,desired,change_at=None,changed=0):
    u=machine(raw);put(u,ADDR,old);put(u,STACK,END);put(u,STACK+4,ADDR);put(u,STACK+8,desired);put(u,STACK+12,expected)
    if change_at is not None:
        def hook(cpu,pc,n,data):
            if pc==change_at:put(cpu,ADDR,changed)
        u.hook_add(UC_HOOK_CODE,hook)
    u.emu_start(enter(u,0x202),END,count=80)
    assert u.reg_read(UC_X86_REG_CS)&3==3 and u.reg_read(UC_X86_REG_ESP)==STACK+16
    return {'old_return':u.reg_read(UC_X86_REG_EAX),'memory':int.from_bytes(u.mem_read(ADDR,4),'little')}
def main():
    fs=FAT16(ROOT/'vm/original-386/disk-386-v18.img');p=pefile.PE(data=fs.content('/WINNT/SYSTEM32/KERNEL32.DLL'));raw=p.get_data(0x514c,19);fs.close()
    assert raw.hex()=='8b4c24048b5424088b44240c900fb111c20c00';cases=0
    for old in EDGES:
        for expected in EDGES:
            for desired in EDGES:
                r=run(raw,old,expected,desired)
                assert r=={'old_return':old,'memory':desired if old==expected else old};cases+=1
    wrong_exchange=assemble('mov ecx,[esp+4]; mov eax,[esp+8]; xchg dword ptr [ecx],eax; ret 12')
    counter=[]
    for kind,old,expected,desired in [('nonnull_pointer',0x22220000,0,0x33330000),('cached_count',5,0xffffffff,3),('owned_resource',0x22220000,0,0x33330000)]:
        good=run(raw,old,expected,desired);bad=run(wrong_exchange,old,expected,desired);assert good['memory']!=bad['memory']
        counter.append({'kind':kind,'native':good,'unconditional_XCHG':bad})
    split=assemble('mov ecx,[esp+4]; mov edx,[esp+8]; mov eax,[ecx]; cmp eax,[esp+12]; jne done; mov [ecx],edx; done: ret 12')
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    store=next(i.address for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(split,CODE) if i.mnemonic=='mov' and i.op_str=='dword ptr [ecx], edx')
    good=run(raw,0,0,0x33330000,CODE+13,0x22220000);bad=run(split,0,0,0x33330000,store,0x22220000)
    assert good['memory']==0x22220000 and bad['memory']==0x33330000
    counter.append({'kind':'preemption_between_CMP_and_MOV','native':good,'split_compare_store':bad})
    # Model the two full-loop protocols, including their dependent state.
    guarded_native=0x80000000;unguarded_inc=(guarded_native+1)&0xffffffff
    assert guarded_native!=unguarded_inc
    counter.append({'kind':'WS2HELP_negative_sentinel_after_read','native_retry_preserves':hex(guarded_native),'blind_LOCK_INC_writes':hex(unguarded_inc)})
    counter.append({'kind':'RPCRT4_node_publication','CAS_retry_links':'node -> H2 -> H1','stale_next_XCHG_links':'node -> H1 (H2 lost)'})
    traps=[]
    for instruction in ['cli','sti']:
        u=machine(assemble(instruction));seen=[]
        def trap(cpu,vector,data):seen.append(vector);cpu.emu_stop()
        u.hook_add(UC_HOOK_INTR,trap);u.emu_start(enter(u,0x202),CODE+1,count=10);assert seen==[13]
        traps.append({'instruction':instruction,'cpl':3,'iopl':0,'exception_vector':13})
    result={'native_CAS_cases':cases,'counterexamples':counter,'ring3_privilege_tests':traps,'installed_CAS_changes':0,
        'passed':True,'limits':'512 cases execute native CAS at CPL3 in Unicorn. Four unsafe primitive/split-store examples execute machine code; two protocol examples are state models. These are rejection/equivalence checks, not an installed CAS replacement.'}
    (ROOT/'reports/kernel-386-v19-compareexchange-tests.json').write_text(json.dumps(result,indent=2)+'\n')
    print(cases,'CAS cases; 6 unsafe-fold examples; CLI/STI #GP verified; CAS implementation retained')
if __name__=='__main__':main()
