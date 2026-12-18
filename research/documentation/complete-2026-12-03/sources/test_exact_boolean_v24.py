"""Exact final bytes: full GPR and every flag claimed equal by the SMT proof."""
from boolean_v24 import *
from test_boolean_v24 import REGS,Uc,UC_ARCH_X86,UC_MODE_32,UC_X86_REG_EFLAGS,random

def main():
    data=json.loads((ROOT/'boolean-v24/exact-size-candidates.json').read_text());rows=data['candidates'];rng=random.Random(24486);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,0x2000);count=0;verified=[]
    bits={'CF':0,'PF':2,'AF':4,'ZF':6,'SF':7,'OF':11};cache={}
    for r in rows:
        key=r['module']
        if key not in cache:
            source=(OUT/'source'/key).read_bytes();p,d,protected,_=decode_lite(source)
            roots=[p.OPTIONAL_HEADER.AddressOfEntryPoint]+[s.address for s in getattr(p,'DIRECTORY_ENTRY_EXPORT',type('Empty',(),{'symbols':[]})()).symbols if not s.forwarder];todo=roots[:];direct=set()
            while todo:
                pc=todo.pop()
                if pc in direct or pc not in d:continue
                direct.add(pc);todo.extend(nexts(d[pc]))
            cache[key]=(p,d,protected,direct)
        p,d,protected,direct=cache[key];old=bytes.fromhex(r['original']);new=bytes.fromhex(r['replacement']);assert len(old)==len(new) and p.get_data(r['rva'],len(old))==old
        pr=prove(old,new);assert pr;kill=pr['flags_requiring_kill'];fp=flags_dead(d,r['end_rva'],kill) if kill else dict(safe=True);assert fp['safe']
        assert not any(r['rva']<v<r['end_rva'] for v in protected)
        mask=0xffffffff
        for f in kill:mask&=~(1<<bits[f])
        for seed in range(64):
            values={n:rng.getrandbits(32) for n in GPRS};values['esp']=0x20000;flags=2|sum(((seed>>j)&1)<<b for j,b in enumerate(bits.values()));results=[]
            for pc,code in [(0x10000,old),(0x11000,new)]:
                u.mem_write(pc,code);u.ctl_remove_cache(pc,pc+len(code))
                for n,v in values.items():u.reg_write(REGS[n],v)
                u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(pc,pc+len(code))
                results.append(([u.reg_read(REGS[n]) for n in GPRS],u.reg_read(UC_X86_REG_EFLAGS)))
            assert results[0][0]==results[1][0] and not (results[0][1]^results[1][1])&mask,(key,hex(r['rva']),seed);count+=1
        verified.append(dict(module=key,rva=r['rva'],direct_entry_export_CFG_rooted=r['rva'] in direct,flags_requiring_kill=kill,flags_rechecked=True,installed=False))
    result=dict(passed=True,candidates=len(rows),independent_cases=count,all_GPR_bits=True,all_claimed_equal_flags=True,rechecked_fault_aware_liveness=True,code_identity_evidence=verified,installed=0,computed_entries_resolved=False)
    (ROOT/'boolean-v24/exact-size-tests.json').write_text(json.dumps(result,indent=2)+'\n');print({k:v for k,v in result.items() if k!='code_identity_evidence'},flush=True)

if __name__=='__main__':main()
