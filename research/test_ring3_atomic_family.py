"""Execute every requested 386 atomic primitive at CPL3/IOPL0 without CLI."""
from pathlib import Path
import sys,json,struct,random
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_INTR
from unicorn.x86_const import *
from test_static_386_v14 import REGS
CODE=0x50000000;BOOT=0x61000000;GDT=BOOT+4096;DATA=0x71000000;ADDR=DATA+256;STACK=0x72010000
MASK=0x8d5;EDGES=[0,1,0x7fff,0x8000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
def descriptor(access):return struct.pack('<HHBBBB',0xffff,0,0,access,0xcf,0)
def assemble(asm):return bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=CODE)[0])
def machine(code):
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    for a,n in [(CODE,4096),(BOOT,8192),(DATA,4096),(STACK-0x10000,0x20000)]:u.mem_map(a,n)
    u.mem_write(CODE,code);u.mem_write(BOOT,b'\xcf');u.mem_write(GDT,bytes(8)+descriptor(0x9a)+descriptor(0x92)+descriptor(0xfa)+descriptor(0xf2))
    u.reg_write(UC_X86_REG_GDTR,(0,GDT,39,0));return u
def enter(u,flags):
    if u.reg_read(UC_X86_REG_CS)&3:
        u.reg_write(UC_X86_REG_EFLAGS,flags);return CODE
    u.reg_write(UC_X86_REG_CS,8);u.reg_write(UC_X86_REG_SS,16)
    for r in [UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_FS,UC_X86_REG_GS]:u.reg_write(r,0x23)
    u.reg_write(UC_X86_REG_ESP,STACK-0x8000)
    u.mem_write(STACK-0x8000,struct.pack('<IIIII',CODE,0x1b,flags,STACK,0x23));return BOOT
def result_flags(v):return (0x80 if v&0x80000000 else 0)|(0x40 if v==0 else 0)|(4 if (v&255).bit_count()%2==0 else 0)
def addflags(a,b,v):return result_flags(v)|(1 if a+b>0xffffffff else 0)|(0x10 if (a^b^v)&16 else 0)|(0x800 if (~(a^b)&(a^v))&0x80000000 else 0)
def subflags(a,b,v):return result_flags(v)|(1 if a<b else 0)|(0x10 if (a^b^v)&16 else 0)|(0x800 if ((a^b)&(a^v))&0x80000000 else 0)
def main():
    out=ROOT/'reports/atomic-folds-study';out.mkdir(exist_ok=True)
    asm={k:'lock '+k.lower()+' dword ptr [edi]'+(', 7' if k in ['ADD','SUB'] else ', 0x80008000' if k in ['AND','OR','XOR'] else ', 15' if k in ['BTS','BTR','BTC'] else '') for k in ['INC','DEC','ADD','SUB','AND','OR','XOR','NOT','NEG','BTS','BTR','BTC']}
    asm['XCHG']='xchg dword ptr [edi],eax';rows=[];rng=random.Random(386);inputs=EDGES+[rng.getrandbits(32) for _ in range(256)]
    for op,source in asm.items():
        code=assemble(source);u=machine(code);count=0;flag_mismatches=[]
        for seed,old in enumerate(inputs):
            for carry in [0,1]:
                flags=2|0x200|((seed*0x357)&0xcd4)|carry;values={n:rng.getrandbits(32) for n in REGS};values.update(esp=STACK,edi=ADDR,eax=0x12345678)
                for n,r in REGS.items():u.reg_write(r,values[n])
                u.mem_write(ADDR,struct.pack('<I',old));start=enter(u,flags);u.emu_start(start,CODE+len(code),count=20)
                assert u.reg_read(UC_X86_REG_CS)&3==3 and not u.reg_read(UC_X86_REG_EFLAGS)&0x3000
                new={'INC':lambda:old+1,'DEC':lambda:old-1,'ADD':lambda:old+7,'SUB':lambda:old-7,'AND':lambda:old&0x80008000,'OR':lambda:old|0x80008000,'XOR':lambda:old^0x80008000,
                     'NOT':lambda:~old,'NEG':lambda:-old,'BTS':lambda:old|(1<<15),'BTR':lambda:old&~(1<<15),'BTC':lambda:old^(1<<15),'XCHG':lambda:values['eax']}[op]()&0xffffffff
                assert int.from_bytes(u.mem_read(ADDR,4),'little')==new,(op,hex(old))
                actual=u.reg_read(UC_X86_REG_EFLAGS);assert actual&~MASK==flags&~MASK
                if op in ['NOT','XCHG']:assert actual==flags
                elif op in ['BTS','BTR','BTC']:assert actual&1==((old>>15)&1) and actual&0x40==flags&0x40
                elif op in ['AND','OR','XOR']:assert actual&(MASK&~16)==result_flags(new)
                else:
                    expected=addflags(old,1 if op=='INC' else 7,new) if op in ['INC','ADD'] else subflags(0 if op=='NEG' else old,old if op=='NEG' else 1 if op=='DEC' else 7,new)
                    if op in ['INC','DEC']:expected=(expected&~1)|carry
                    if actual&MASK!=expected:
                        assert op=='NEG',(op,hex(old),hex(actual),hex(expected))
                        flag_mismatches.append({'old':hex(old),'actual':hex(actual&MASK),'expected':hex(expected)})
                for n,r in REGS.items():assert u.reg_read(r)==(old if op=='XCHG' and n=='eax' else values[n]),(op,n)
                count+=1
        row={'operation':op,'assembly':source,'bytes':code.hex(),'cases':count,'cpl':3,'iopl':0,
             'memory_and_registers_verified':True,'defined_flags_verified':not flag_mismatches,
             'flag_mismatch_count':len(flag_mismatches),'flag_mismatch_examples':flag_mismatches[:4],'passed':not flag_mismatches};rows.append(row);print(row,flush=True)
    exceptions=[]
    for source in ['cli','sti']:
        code=assemble(source);u=machine(code);seen=[]
        def trap(cpu,vector,data):seen.append(vector);cpu.emu_stop()
        u.hook_add(UC_HOOK_INTR,trap);u.emu_start(enter(u,0x202),CODE+len(code),count=10)
        assert seen==[13] and u.reg_read(UC_X86_REG_EFLAGS)&0x200
        exceptions.append({'instruction':source,'exception_vector':13,'cpl':3,'iopl':0})
    offsets=[]
    for op in ['BTS','BTR','BTC']:
        code=assemble('lock '+op.lower()+' dword ptr [edi],ecx');u=machine(code);u.reg_write(UC_X86_REG_EDI,ADDR);u.reg_write(UC_X86_REG_ECX,47)
        initial=0xffffffff if op=='BTR' else 0;u.mem_write(ADDR,struct.pack('<II',initial,initial));u.emu_start(enter(u,0x202),CODE+len(code),count=10)
        first,second=struct.unpack('<II',u.mem_read(ADDR,8));assert first==initial and second!=initial
        offsets.append({'operation':op,'register_index':47,'first_dword':hex(first),'second_dword':hex(second),'not_equivalent_to_masked_index_15_in_first_dword':True})
    report={'operations':rows,'atomic_cases':sum(x['cases'] for x in rows),'privileged_negative_tests':exceptions,'bit_index_counterexamples':offsets,
            'installed':False,'limits':'Unicorn CPL3 execution; LOCK NEG flag divergence is recorded, not suppressed. No multiprocessor timing, real Windows page fault, or physical 386 benchmark.', 'passed':all(x['passed'] for x in rows)}
    (out/'ring3-family-tests.json').write_text(json.dumps(report,indent=2)+'\n');print('TOTAL',report['atomic_cases'],'CPL3 cases; flagged divergences retained; CLI/STI #GP and bit-offset cases passed',flush=True)
if __name__=='__main__':main()
