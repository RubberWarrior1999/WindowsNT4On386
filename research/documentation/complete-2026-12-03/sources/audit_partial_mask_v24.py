"""Full-width copy plus mask can absorb a prior zeroing and partial copy.

Expand equivalent immediates across a sequence, rather than padding each
instruction independently. This pass produces review candidates, not installs.
"""
from boolean_v24 import *
from equivalent_encoding_v23 import alu_variants

def exact_sequence(raw,size):
    states={0:b''}
    for i in decode(raw):
        choices=[bytes(i.bytes)]+[bytes.fromhex(v['bytes']) for v in alu_variants(bytes(i.bytes))];following={}
        for length,body in states.items():
            for code in choices:
                n=length+len(code)
                if n<=size:following.setdefault(n,body+code)
        states=following
    return states.get(size)

def main():
    folder=ROOT/'boolean-v24';evidence=json.loads((folder/'priority-code-evidence.json').read_text());rows=[];seen=set();reject=collections.Counter();tests=0
    from test_exact_boolean_v24 import Uc,UC_ARCH_X86,UC_MODE_32,REGS,UC_X86_REG_EFLAGS,random
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,0x2000);rng=random.Random(240409)
    for module in evidence['modules']:
        key=module['module'];p,d,protected,_=decode_lite((OUT/'source'/key).read_bytes())
        for candidate in module['rows']:
            if not candidate['direct_entry_export_CFG_rooted']:continue
            begin,end=candidate['rva'],candidate['end_rva'];old=p.get_data(begin,end-begin);ins=decode(old)
            if len(ins)<3:continue
            a,b,c=ins[:3]
            if a.mnemonic!='xor' or a.operands[0].type!=X86_OP_REG or a.op_str.split(', ')[0]!=a.op_str.split(', ')[-1] or a.operands[0].size!=4:continue
            dest=a.reg_name(a.operands[0].reg)
            if b.mnemonic!='mov' or b.operands[0].type!=X86_OP_REG or b.operands[1].type!=X86_OP_REG or b.operands[0].size!=2 or FAMILIES[b.reg_name(b.operands[0].reg)][0]!=dest:continue
            if c.mnemonic!='and' or c.operands[0].type!=X86_OP_REG or c.reg_name(c.operands[0].reg)!=dest or c.operands[1].type!=X86_OP_IMM or not 0<=c.operands[1].imm<=65535:continue
            source=FAMILIES[b.reg_name(b.operands[1].reg)][0];short=asm(f'mov {dest},{source};'+ ';'.join(text(i) for i in ins[2:]));new=exact_sequence(short,len(old))
            if new is None:reject['no exact encoding without redundant prefixes']+=1;continue
            ident=(key,begin,end,new)
            if ident in seen:continue
            seen.add(ident);pr=prove(old,new);assert pr
            fp=flags_dead(d,end,pr['flags_requiring_kill']) if pr['flags_requiring_kill'] else dict(safe=True);assert fp['safe'] and not any(begin<v<end for v in protected)
            mask=0xffffffff
            for flag,bit in {'CF':0,'PF':2,'AF':4,'ZF':6,'SF':7,'OF':11}.items():
                if flag in pr['flags_requiring_kill']:mask&=~(1<<bit)
            for seed in range(64):
                values={n:rng.getrandbits(32) for n in GPRS};values['esp']=0x20000;flags=2|((seed*0x357)&0xed5);results=[]
                for at,code in [(0x10000,old),(0x11000,new)]:
                    u.mem_write(at,code);u.ctl_remove_cache(at,at+len(code))
                    for n,v in values.items():u.reg_write(REGS[n],v)
                    u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(at,at+len(code));results.append(([u.reg_read(REGS[n]) for n in GPRS],u.reg_read(UC_X86_REG_EFLAGS)))
                assert results[0][0]==results[1][0] and not (results[0][1]^results[1][1])&mask;tests+=1
            rows.append(dict(module=key,rva=begin,end_rva=end,original=old.hex(),replacement=new.hex(),original_asm=[text(i) for i in ins],new_asm=[text(i) for i in decode(new)],proof=pr,flags_proof=fp,old_core_cycles_386=cycles386(ins),new_core_cycles_386=cycles386(decode(new)),direct_entry_export_CFG_rooted=True,executed_NOPs_added=0,redundant_prefixes_added=0,installed=False,release_obligations=['unresolved computed/shared entries and exception consumers','actual final-encoding timing on all CPU profiles','retain native processor policy at initialization']))
    report=dict(candidates=rows,independent_cases=tests,rejected=dict(reject),installed=0,bytes_freed=0,scope='Targeted nonliteral partial-register mask folding, positive direct CFG evidence, exact total length across multiple instructions; distinct from the earlier 52 one-instruction exact forms.')
    (folder/'partial-mask-exact-candidates.json').write_text(json.dumps(report,indent=2)+'\n');print('Partial-mask exact candidates',len(rows),'machine cases',tests,dict(reject),flush=True)

if __name__=='__main__':main()
