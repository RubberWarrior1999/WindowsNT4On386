"""Independent endpoint regression, relocation symbols and diagnostic faults."""
from superopt_v33 import *
from safety_superopt_v33 import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import x86_const as ux
import random
REG={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in GPRS};BITS=dict(CF=0,PF=2,AF=4,ZF=6,SF=7,OF=11)

def run(raw,initial,flags,mode=32,inject=None):
    u=Uc(UC_ARCH_X86,UC_MODE_32 if mode==32 else UC_MODE_16);u.mem_map(0x1000,0x4000);u.mem_write(0x1000,raw);touch=[]
    for reg,v in initial.items():u.reg_write(REG[reg],v)
    u.reg_write(ux.UC_X86_REG_EFLAGS,flags)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lambda *a:touch.append(a[2]))
    if inject is not None:
        def hook(uc,pc,size,data):
            if pc==0x1000+inject:uc.reg_write(ux.UC_X86_REG_EDX,uc.reg_read(ux.UC_X86_REG_EDX)^1)
        u.hook_add(UC_HOOK_CODE,hook)
    u.emu_start(0x1000,0x1000+len(raw),count=128)
    assert not touch
    mask=0xffffffff
    for f in pure(raw,mode)['undefined']:mask&=~(1<<BITS[f])
    return [u.reg_read(REG[r]) for r in GPRS],u.reg_read(ux.UC_X86_REG_EFLAGS)&mask

def main():
    fixtures=[];checks=[]
    def check(old,new,expected=True,mode=32):
        a,b=assemble(old,mode),assemble(new,mode);p=proof(a,b,mode);assert p['proved']==expected,(old,new,p)
        r=dict(old=a.hex(),new=b.hex(),default_mode=mode,expected=expected,proof=p);checks.append(r)
        if expected:fixtures.append(dict(old=a.hex(),default_mode=mode,alternatives=[dict(new=b.hex(),proof=p)]))
        return r
    for mode in [16,32]:
        for d,src in [('eax','ebx'),('ax','bx'),('esi','edx'),('si','dx')]:
            for k in [0,1,-1,2,40,-128,32767,-32768]:check(f'mov {d},{src};imul {d},{d},{k}',f'imul {d},{src},{k}',mode=mode)
    check('mov eax,ebx;lea esi,[esi+4];xor edx,edx;imul eax,eax,7','lea esi,[esi+4];xor edx,edx;imul eax,ebx,7')
    check('mov eax,ebx;add ebx,1;imul eax,eax,7','add ebx,1;imul eax,ebx,7',False)
    check('mov ax,bx;imul eax,eax,7','imul eax,ebx,7',False)
    check('shr eax,2;shl eax,2','and al,252',False)
    for mode in [16,32]:
        for reg,width in [('eax',32),('ax',16)]:
            for n in range(1,width):
                for a,b,mask in [('shr','shl',((1<<width)-1)^((1<<n)-1)),('shl','shr',(1<<(width-n))-1)]:
                    check(f'{a} {reg},{n};{b} {reg},{n};cmp {reg},123',f'and {reg},{mask};cmp {reg},123',mode=mode)
    for old,new in [('shr eax,2;shl eax,2;cmp edi,eax','and al,252;cmp edi,eax'),('shr eax,12;shl eax,12;cmp edi,eax','and ax,61440;cmp edi,eax'),('shl ax,3;shr ax,3;cmp edi,eax','and ah,31;cmp edi,eax')]:check(old,new)
    check('shl eax,2;shr eax,2;cmp edi,eax','and al,252;cmp edi,eax',False)
    check('shr eax,2;shl eax,3;cmp eax,1','and eax,-4;cmp eax,1',False)
    rows=fixtures+json.loads((DEST/'hot-candidates.json').read_text())+json.loads((DEST/'transfer-candidates.json').read_text());pairs={}
    for r in rows:
        for a in r['alternatives']:pairs[r['old'],a['new'],r.get('default_mode',32)]=a['proof']
    rng=random.Random(0x3340);contexts=0;counterexamples=[]
    for (old,new,mode),p in pairs.items():
        for n in range(16):
            vals={r:rng.getrandbits(32) for r in GPRS};vals['ebx']=[0,1,2,0x7fffffff,0x80000000,0xffffffff,0xffff,0x10000][n%8] if n<8 else vals['ebx'];flags=2|(rng.getrandbits(12)&0xcd5)
            assert run(bytes.fromhex(old),vals,flags,mode)==run(bytes.fromhex(new),vals,flags,mode),(old,new,vals);contexts+=1
    for r in checks:
        if r['expected'] or r['proof']['status']!='sat':continue
        p=r['proof'];flags=2|sum(1<<BITS[f] for f,v in p['input_flags'].items() if v)
        assert run(bytes.fromhex(r['old']),p['counterexample'],flags,r['default_mode'])!=run(bytes.fromhex(r['new']),p['counterexample'],flags,r['default_mode']);counterexamples.append(r)
    # Symbolic loader values and unknown fixup fields cannot become constants.
    old=assemble('mov eax,0x10000000;imul eax,eax,40;add eax,1',32);new=assemble('mov eax,0x80000000;add eax,1',32)
    assert proof(old,new)['proved'];symbol=z.BitVec('loader_value',32)
    assert not relocated_proof(old,new,{(0,1):symbol},{})['proved']
    i=instructions(assemble('mov ecx,129',32))[0];facts={r:0 for r in GPRS};facts['ecx']=129
    assert invalidate_known_facts(i,facts,{i.address+2})['ecx'] is None
    assert invalidate_known_facts(i,facts,set())['ecx']==129
    # Ordinary ISA equality must not remove the observation of a faulty MUL.
    product=0x417a000*0x81;low=product&0xffffffff;high=product>>32
    old=assemble(f'mov eax,0x417a000;mov ecx,0x81;mul ecx;cmp edx,{high}',32)
    new=assemble(f'mov eax,{low};mov ecx,0x81;mov edx,{high};cmp edx,{high}',32)
    assert proof(old,new)['proved'];values={r:0 for r in GPRS};values['esp']=0x4000
    mul=next(i for i in instructions(old) if i.mnemonic=='mul');assert run(old,values,2)==run(new,values,2)
    assert run(old,values,2,inject=mul.address+mul.size)!=run(new,values,2)
    regions=diagnostic_regions(type('FakePE',(),{})(),{i.address:i for i in instructions(old)})
    assert diagnostic_gate(0,len(old),regions,reviewed=True)['rejected_known_diagnostic']
    assert not diagnostic_gate(0,4,[],reviewed=False)['eligible']
    result=dict(passed=True,symbolic_regressions=len(checks),encoding_pairs=len(pairs),independent_contexts=contexts,
        independent_engine='Unicorn',SMT_counterexamples_replayed=counterexamples,all_full_GPR_and_defined_flags_checked=True,
        partial_registers_in_both_code_modes=True,relocated_constant_fold_rejected=True,fixup_covered_definition_invalidated=True,
        faulty_multiplier_observation_preserved_by_guard=True,unknown_diagnostic_purpose_requires_review=True,OS_integrations=0)
    (DEST/'tests.json').write_text(json.dumps(result,indent=2)+'\n');print('v33 regressions PASS',len(checks),len(pairs),contexts,flush=True)
if __name__=='__main__':main()
