"""Execute generated instructions at 16/32 bits; preserve every live register."""
from imul_synthesis_v23 import *
from test_arithmetic_v23 import REGS
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
import unicorn.x86_const as ux
REG_NAMES=['eax','ebx','ecx','edx','esi','edi','ebp','esp']


def check(n,dest,source,width,alt,u):
    b=bytes.fromhex(alt['bytes']);u.mem_write(0x100000,b);u.ctl_remove_cache(0x100000,0x100000+len(b));count=0
    di=REG_NAMES.index(FULL.get(dest,dest));si=REG_NAMES.index(FULL.get(source,source));scratch=alt.get('scratch')
    for value in [0,1,7,0x80,0x8000,0x7fffffff,0x80000000,0xffffffff]:
        regs=[0x12345678^(j*0x1010101) for j in range(8)];regs[-1]=0x71001800
        if si!=7:regs[si]=value
        mask=(1<<width)-1;answer=(regs[di]&~mask)|(((regs[si]&mask)*n)&mask)
        for r,v in zip(REGS,regs):u.reg_write(r,v)
        flags=0xe97;u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(0x100000,0x100000+len(b),count=50)
        expected=list(regs);expected[di]=answer
        for j,r in enumerate(REGS):
            if REG_NAMES[j]!=scratch:assert u.reg_read(r)==expected[j],(n,dest,source,alt,REG_NAMES[j],hex(u.reg_read(r)),hex(expected[j]))
        assert not (u.reg_read(ux.UC_X86_REG_EFLAGS)^flags)&~0x8d5
        count+=1
    return count


def main():
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x100000,0x10000);u.mem_map(0x71000000,0x2000)
    catalog=json.loads((EX/'requested-constant-catalog.json').read_text());count=0;sequences=0
    for c in catalog:
        n=c['multiplier']
        for width,dst,src in [(32,'eax','eax'),(32,'eax','ecx'),(32,'edi','ebp'),(32,'eax','esp'),(16,'ax','ax'),(16,'di','bx')]:
            for alt in alternatives(n,dst,src,width,scratch='edx'):
                count+=check(n,dst,src,width,alt,u);sequences+=1
    report=dict(passed=True,generated_sequences=sequences,machine_code_cases=count,operand_widths=[16,32],
                includes_esp_base=True,all_live_registers_preserved=True,other_flags_preserved=True,
                note='Only arithmetic flags may differ; each actual patch still requires its independent all-path EFLAGS proof. Scratch is marked unavailable until dead-output proof. Constant catalogue includes out-of-range signed 16-bit values as modular arithmetic tests, not real 16-bit immediate encodings.')
    (EX/'synthesis-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)


if __name__=='__main__':main()
