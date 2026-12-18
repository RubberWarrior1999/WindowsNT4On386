"""Test data-flow rejection cases and complete discarded-result suffixes."""
from pathlib import Path
import sys,json,struct,random
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_INVALID,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *
from static_386_liveness import optimize
from test_static_386_v14 import Fixture,REGS,STACK,OUT,put,rebased
from test_cpu_family_v13 import PROFILES
def synthetic():
    cases=[
      ('full-definition','lock xadd [ecx],eax; mov eax,edx; ret',True),
      ('old-value-live','lock xadd [ecx],eax; test eax,eax; mov eax,edx; ret',False),
      ('partial-read','lock xadd [ecx],eax; test ah,ah; xor eax,eax; ret',False),
      ('partial-write','lock xadd [ecx],eax; mov al,0; ret',False),
      ('call-boundary','lock xadd [ecx],eax; call 0x2000; xor eax,eax; ret',False),
      ('both-branches-kill','lock xadd [ecx],eax; jz other; mov eax,edx; ret; other: xor eax,eax; ret',True),
      ('one-branch-live','lock xadd [ecx],eax; jz other; mov eax,edx; ret; other: test eax,eax; ret',False),
      ('dead-inc-and-flags','lock xadd [ecx],eax; inc eax; mov eax,edx; cmp ebx,ecx; ret',True),
      ('inc-flags-live','lock xadd [ecx],eax; inc eax; jz done; mov eax,edx; done: cmp ebx,ecx; ret',False),
      ('inc-result-live','lock xadd [ecx],eax; inc eax; mov edx,eax; cmp ebx,ecx; mov eax,0; ret',False),
      ('dead-dec-and-flags','lock xadd [ecx],eax; dec eax; xor eax,eax; ret',True),
      ('unknown-loop','lock xadd [ecx],eax; again: jmp again',False),
    ]
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    for label,asm,expected in cases:
        b=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=0x1000)[0]);decoded={i.address:i for i in md.disasm(b,0x1000)}
        first=decoded[0x1000]
        item={'rva':0x1000,'size':first.size,'bytes':first.bytes.hex(),'op':'xadd','source_register':'eax','memory':{},'asm':first.mnemonic+' '+first.op_str}
        assert (optimize(item,decoded) is not None)==expected,label
    return len(cases)

def suffix_cases(meta):
    f=Fixture(meta['name'],PROFILES[2],1);old=Uc(UC_ARCH_X86,UC_MODE_32);oldpages=set()
    def oldmap(at,n):
        for pg in range(at&~4095,(at+n+4095)&~4095,4096):
            if pg not in oldpages:old.mem_map(pg,4096);oldpages.add(pg)
    oldmap(f.base,len(f.oldimage));old.mem_write(f.base,f.oldimage);oldmap(STACK-0x10000,0x20000)
    def newmissing(u,access,at,size,value,data):f.map(at,size);return True
    def oldmissing(u,access,at,size,value,data):oldmap(at,size);return True
    f.u.hook_add(UC_HOOK_MEM_INVALID,newmissing);old.hook_add(UC_HOOK_MEM_INVALID,oldmissing)
    writes_new=set();writes_old=set()
    def trace(target):
        def hook(u,access,at,size,value,data):
            if not STACK-0x10000<=at<STACK+0x10000:target.update(range(at,at+size))
        return hook
    f.u.hook_add(UC_HOOK_MEM_WRITE,trace(writes_new));old.hook_add(UC_HOOK_MEM_WRITE,trace(writes_old))
    allowed=set();hits=[]
    original_exec=[(s.VirtualAddress,s.VirtualAddress+s.Misc_VirtualSize) for s in f.original.sections
                   if s.Characteristics&0x20000000 and s.Name.rstrip(b'\0')!=b'.386fix']
    def stop(u,pc,size,data):
        offset=pc-f.base
        if any(a<=offset<b for a,b in original_exec) and offset not in allowed:u.emu_stop()
    f.u.hook_add(UC_HOOK_CODE,stop);old.hook_add(UC_HOOK_CODE,stop)
    results=0
    byitem={x['rva']:x for x in meta['items']}
    for direct in meta['direct_optimizations']:
        item=byitem[direct['rva']]
        # Compare one optimization plus its dead INC/DEC removals in isolation.
        # A later independently optimized XADD can itself leave a dead register
        # different at this proof's earlier frontier; that is not an observable
        # difference, but would make a whole-register comparison misleading.
        f.u.mem_write(f.base,f.oldimage)
        f.u.mem_write(f.base+direct['rva'],bytes.fromhex(direct['new_bytes']))
        for removed in direct['removed_dead_instructions']:
            f.u.mem_write(f.base+removed['rva'],bytes.fromhex(removed['new_bytes']))
        allowed.clear();allowed.update(direct['proof']['visited_rvas']);allowed.add(direct['rva'])
        if direct['flags_proof']:allowed.update(direct['flags_proof']['visited_rvas'])
        allowed.update(x['rva'] for x in direct['removed_dead_instructions'])
        allowed.update(range(direct['rva'],direct['rva']+len(bytes.fromhex(direct['old_bytes']))))
        for seed in range(4):
            rng=random.Random(seed);values={n:0x81003040+index*0x2000 for index,n in enumerate(REGS)};values['esp']=STACK
            values[item['source_register']]=[1,0xffffffff,0x80000000,0x7fffffff][seed]
            mem=item['memory'];disp=mem['displacement']&0xffffffff
            if any(item['rva']+n in f.original_relocs for n in range(item['size'])):disp=(disp+f.base-f.original.OPTIONAL_HEADER.ImageBase)&0xffffffff
            base,index=mem['base'],mem['index'];scale=mem['scale']
            if base and base!='esp' and base!=index:values[base]=(0x81003040-disp-(values[index]*scale if index else 0))&0xffffffff
            addr=(disp+(values[base] if base else 0)+(values[index]*scale if index else 0))&0xffffffff
            f.map(addr,4);oldmap(addr,4);value=[0,0xffffffff,0x7fffffff,0x80000000][seed]
            put(f.u,addr,value);put(old,addr,value);writes_new.clear();writes_old.clear()
            for cpu in [f.u,old]:
                for n,reg in REGS.items():cpu.reg_write(reg,values[n])
                cpu.reg_write(UC_X86_REG_EFLAGS,2|((seed*0x357)&0xed5))
            f.u.mem_write(0x138,b'\x04');f.u.mem_write(f.kbase+f.ex['KeNumberProcessors'],b'\x01')
            put(f.u,f.kbase+f.ex['MmUserProbeAddress'],0x7fff0000)
            start=f.base+item['rva'];f.stop_at=0
            old.emu_start(start,0,count=3000);f.u.emu_start(start,0,count=6000)
            a=old.reg_read(UC_X86_REG_EIP);b=f.u.reg_read(UC_X86_REG_EIP)
            assert a==b and a-f.base not in allowed,(meta['name'],hex(item['rva']),hex(a),hex(b))
            for n,reg in REGS.items():assert old.reg_read(reg)==f.u.reg_read(reg),(meta['name'],hex(item['rva']),seed,n)
            assert old.reg_read(UC_X86_REG_EFLAGS)==f.u.reg_read(UC_X86_REG_EFLAGS),(meta['name'],hex(item['rva']),'suffix flags')
            for address in writes_new|writes_old:
                f.map(address,1);oldmap(address,1)
                assert bytes(old.mem_read(address,1))==bytes(f.u.mem_read(address,1)),(meta['name'],hex(item['rva']),'side effect',hex(address))
            results+=1
    return results

def main():
    synthetic_cases=synthetic();results=[]
    for p in sorted(OUT.glob('*.static.json')):
        m=json.loads(p.read_text())
        if not m['direct_optimizations']:continue
        count=suffix_cases(m);row={'module':m['name'],'sites':len(m['direct_optimizations']),'complete_suffix_cases':count,'passed':True}
        results.append(row);print(row,flush=True)
    report={'synthetic_liveness_cases':synthetic_cases,'modules':results,'total_suffix_cases':sum(x['complete_suffix_cases'] for x in results),
            'each_optimization_suffix_tested_in_isolation':True,'passed':True}
    (ROOT/'reports/kernel-386-v14-lock-add-tests.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
