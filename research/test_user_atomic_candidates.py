"""CPL3 tests of actual CSRSRV increment and KERNEL32 exchange candidates."""
from pathlib import Path
import sys,json,struct,random
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT))
from test_ring3_atomic_family import machine,enter,assemble,CODE,ADDR,STACK,REGS,EDGES
from inspect_installed_boot import FAT16
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *
OUT=ROOT/'reports/atomic-folds-study';END=CODE+0x800
def put(u,a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
def state(u):return {**{n:u.reg_read(r) for n,r in REGS.items()},'flags':u.reg_read(UC_X86_REG_EFLAGS)}
def main():
    rows=json.loads((OUT/'sites.json').read_text());candidates=[x for x in rows if x['mode']=='user' and x['status']=='xadd_dead_output_candidate'];assert len(candidates)==5 and all(x['module']=='csrsrv.dll' for x in candidates)
    fs=FAT16(ROOT/'vm/original-386/disk-386-v13.img');csr=fs.content('/WINNT/SYSTEM32/CSRSRV.DLL');kernel=fs.content('/WINNT/SYSTEM32/KERNEL32.DLL');fs.close()
    import pefile
    cp=pefile.PE(data=csr);kp=pefile.PE(data=kernel);results=[];rng=random.Random(386);inputs=EDGES+[rng.getrandbits(32) for _ in range(256)]
    for x in candidates:
        assert x['source_constant']==1 and x['flag_proofs']['INC']['safe'] and x['liveness']['safe']
        raw=cp.get_data(x['rva'],5);assert raw==bytes.fromhex('f00fc10140');code=assemble('lock inc dword ptr [ecx]')
        ref=machine(raw);u=machine(code);count=0
        for seed,old in enumerate(inputs):
            for carry in [0,1]:
                vals={n:rng.getrandbits(32) for n in REGS};vals.update(eax=1,ecx=ADDR,esp=STACK);flags=2|0x200|((seed*0x357)&0xcd4)|carry
                for cpu,body in [(ref,raw),(u,code)]:
                    for n,r in REGS.items():cpu.reg_write(r,vals[n])
                    put(cpu,ADDR,old);cpu.emu_start(enter(cpu,flags),CODE+len(body),count=20)
                    assert cpu.reg_read(UC_X86_REG_CS)&3==3 and not cpu.reg_read(UC_X86_REG_EFLAGS)&0x3000
                a=state(ref);b=state(u);a.pop('eax');b.pop('eax');a['flags']&=~1;b['flags']&=~1
                assert a==b and bytes(ref.mem_read(ADDR,4))==bytes(u.mem_read(ADDR,4))==struct.pack('<I',(old+1)&0xffffffff)
                count+=1
        results.append({'module':'csrsrv.dll','rva':x['rva_hex'],'replacement':'LOCK INC','cases':count,
                        'cpl':3,'iopl':0,'eax_and_cf_dead_by_all_path_proof':True,'other_registers_and_flags_preserved':True,'passed':True})
    raw=kp.get_data(0x5138,19);assert raw.hex()=='8b4c24048b5424088b01900fb11175fac20800'
    source='mov ecx,[esp+4]; mov edx,[esp+8]; mov eax,edx; xchg dword ptr [ecx],eax; cmp eax,eax; ret 8;'
    code=assemble(source);ref=machine(raw);u=machine(code);count=0;events={'change':None,'ref':False,'new':False}
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    xchg_at=next(i.address for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,CODE) if i.mnemonic=='xchg')
    def reference(cpu,pc,size,data):
        if pc==CODE+11 and events['change'] is not None and not events['ref']:put(cpu,ADDR,events['change']);events['ref']=True
    def candidate(cpu,pc,size,data):
        if pc==xchg_at and events['change'] is not None and not events['new']:put(cpu,ADDR,events['change']);events['new']=True
    ref.hook_add(UC_HOOK_CODE,reference);u.hook_add(UC_HOOK_CODE,candidate)
    for seed,old in enumerate(inputs):
        for change in [None,0,0xffffffff]:
            for carry in [0,1]:
                vals={n:rng.getrandbits(32) for n in REGS};vals['esp']=STACK;flags=2|0x200|((seed*0x357)&0xcd4)|carry
                events.update(change=change,ref=False,new=False)
                for cpu in [ref,u]:
                    for n,r in REGS.items():cpu.reg_write(r,vals[n])
                    put(cpu,ADDR,old);put(cpu,STACK,END);put(cpu,STACK+4,ADDR);put(cpu,STACK+8,0x12345678)
                    cpu.emu_start(enter(cpu,flags),END,count=60);assert cpu.reg_read(UC_X86_REG_CS)&3==3
                assert state(ref)==state(u) and bytes(ref.mem_read(ADDR,4))==bytes(u.mem_read(ADDR,4))==bytes.fromhex('78563412')
                assert u.reg_read(UC_X86_REG_EAX)==(old if change is None else change)
                count+=1
    results.append({'module':'kernel32.dll','export':'InterlockedExchange','entry_rva':'0x5138','cmpxchg_rva':'0x5143',
                    'replacement':'MOV/XCHG/CMP','original_bytes':raw.hex(),'candidate_bytes':code.hex(),'assembly':source,
                    'cases':count,'cpl':3,'iopl':0,'preemption_interleavings_modeled':True,'all_registers_flags_stack_and_memory_match':True,'passed':True})
    report={'sites':results,'cases':sum(x['cases'] for x in results),'installed':False,
            'limits':'Prototype execution in Unicorn CPL3, not installed DLLs or full Windows paging. 486 selector and PE/control-flow validation are required before integration.','passed':True}
    (OUT/'user-candidate-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':main()
