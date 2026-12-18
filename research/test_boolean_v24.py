"""SMT identities plus independent Unicorn checks of full/partial semantics."""
from boolean_v24 import *
from test_static_386_v14 import REGS
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn.x86_const import UC_X86_REG_EFLAGS
import random

def main():
    cases=[('not eax;not eax',''),('and eax,255;and eax,15','and eax,15'),('or ax,1;or ax,3','or ax,3'),('xor ah,0x55;xor ah,0x33','xor ah,0x66'),('not eax;and eax,255;not eax','or eax,0xffffff00'),('bswap eax;and eax,255;bswap eax','and eax,0xff000000'),('xor eax,edx;xor eax,edx',''),('or eax,0xffffffff','mov eax,0xffffffff'),('mov edx,eax;and eax,edx','mov edx,eax'),('xor eax,edx;not eax','not eax;xor eax,edx'),('btc eax,4;btc eax,4','bt eax,4;cmc'),('bts ax,15;bts ax,15','bts ax,15;stc'),('btr eax,8;bts eax,8','bts eax,8;clc')]
    rejected=[('not al','not eax'),('and eax,0xffff','and ax,0xffff'),('bswap eax;or eax,255;bswap eax','or eax,255'),('xor eax,edx;xor edx,eax',''),('bts eax,4;bts eax,4','bt eax,4')]
    for old,new in cases:assert prove(asm(old),asm(new)),(old,new)
    factor='mov edx,eax;and edx,ebx;and eax,ecx;or eax,edx;mov edx,ebx'
    assert any('factorization' in x['identity'] for x in advanced_proposals(decode(asm(factor))))
    assert any('zero extension' in x['identity'] for x in advanced_proposals(decode(asm('mov eax,edx;and eax,255'))))
    assert any('partial-register constant' in x['identity'] for x in advanced_proposals(decode(asm('and eax,0xffffff00;or eax,7'))))
    for old,new in rejected:assert prove(asm(old),asm(new)) is None,(old,new)
    # Numeric register/defined-flag comparison is independent of the SMT model.
    inst=['not eax','not ah','not ax','and eax,0x8055aa33','or ah,0x80','xor ax,0xffff','cmp eax,edx','cmp al,0x80','test ax,dx','bswap edx','bts eax,edx','btr ax,15','btc eax,31','movzx eax,ah','movsx edx,ax','xchg al,ah','stc;cmc','lea eax,[eax+0]','lea edi,[ebp+esi*8+0x12345678]']
    count=0;bits={'CF':0,'PF':2,'AF':4,'ZF':6,'SF':7,'OF':11};rng=random.Random(24003)
    for body in inst:
        raw=asm(body);regs,flags,undef=model(raw);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,4096);u.mem_write(0x10000,raw)
        for seed in range(64):
            values={r:rng.getrandbits(32) for r in GPRS};values['esp']=0x20000
            initial=2|sum(((seed>>n)&1)<<bit for n,bit in enumerate(bits.values()))
            substitutions=[(z.BitVec(r,32),BV(v,32)) for r,v in values.items()]+[(z.Bool(f),z.BoolVal(bool(initial&(1<<bit)))) for f,bit in bits.items()]
            for r,v in values.items():u.reg_write(REGS[r],v)
            u.reg_write(UC_X86_REG_EFLAGS,initial);u.emu_start(0x10000,0x10000+len(raw),count=10)
            for r,expr in regs.items():assert u.reg_read(REGS[r])==z.simplify(z.substitute(expr,*substitutions)).as_long(),(body,r,seed)
            actual=u.reg_read(UC_X86_REG_EFLAGS)
            for f,expr in flags.items():
                if f not in undef:assert bool(actual&(1<<bits[f]))==z.is_true(z.simplify(z.substitute(expr,*substitutions))),(body,f,seed)
            count+=1
    folder=ROOT/'boolean-v24';folder.mkdir(exist_ok=True);result=dict(passed=True,proved_identities=len(cases),rejected_inequivalent_pairs=len(rejected),independent_machine_model_cases=count,all_GPR_bits=True,all_defined_arithmetic_flags=True,solver=z.get_version_string(),BSWAP_386_legality_not_assumed=True)
    (folder/'tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)

if __name__=='__main__':main()
