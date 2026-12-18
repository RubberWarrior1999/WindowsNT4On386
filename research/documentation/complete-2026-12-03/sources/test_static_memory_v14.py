"""Exercise direct-call memory preparation, native COW ABI and error paths."""
from pathlib import Path
import sys,json,struct,random
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.x86_const import *
from test_static_386_v14 import rebased
OUT=ROOT/'kernel-386-v14';BASE=0x80500000;STACK=0x72010000;CTX=0x72011000;END=0x61000000
CASES=['kernel_write','user_write','kernel_cow','user_cow','plain_readonly','native_failure',
       'positive_status','success_without_writable','absent_pte','absent_pde','cross_two_cow',
       'cross_second_cow','low','probe_gap','large_page','mmio','above_ram','supervisor_user',
       'kernel_user_mapping','overflow','zero_width','bad_width','cow_if0','absent_if0']
CACHE={}
def trial(name,case,seed):
    if name not in CACHE:
        p=pefile.PE(str(OUT/name));ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
        old=json.loads((ROOT/'kernel-386-v13'/(name+'.manifest.json')).read_text())
        helper=ex['I386StaticPrepareWrite'];md=Cs(CS_ARCH_X86,CS_MODE_32)
        probe=next(i.address for i in md.disasm(p.get_data(helper,0x400),helper) if i.mnemonic=='mov' and i.op_str=='al, byte ptr [edi]')
        CACHE[name]=(rebased(p,BASE),ex,old,helper,probe)
    payload,ex,m,helper,probe=CACHE[name]
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapped=set()
    def mapping(at,n):
        for pg in range(at&~4095,(at+n+4095)&~4095,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
    def put(at,x):u.mem_write(at,struct.pack('<I',x&0xffffffff))
    def get(at):return int.from_bytes(u.mem_read(at,4),'little')
    mapping(BASE,len(payload));u.mem_write(BASE,payload);mapping(STACK-0x2000,0x5000);mapping(END,4096)
    user=case in ['user_write','user_cow','supervisor_user','probe_gap']
    addr=0x21003040 if user else 0x81003040
    if case.startswith('cross_'):addr=0x81003fff
    if case=='low':addr=0x10
    if case=='probe_gap':addr=0x7fff0000
    if case=='overflow':addr=0xffffffff
    width=0 if case=='zero_width' else 5 if case=='bad_width' else 4
    put(BASE+ex['MmUserProbeAddress'],0x7fff0000)
    pages=sorted({addr&~4095,(addr+3)&0xfffff000}) if addr<0xfffffffc else [addr&~4095]
    table=[]
    for index,pg in enumerate(pages):
        mapping(pg,4096);pd=0xc0300000+(pg>>22)*4;pt=0xc0000000+((pg>>10)&0x3ffffc)
        mapping(pd,4);mapping(pt,4);put(pd,0x1100007)
        flags=7 if user else 3
        if case in ['kernel_cow','user_cow','native_failure','positive_status','success_without_writable','cross_two_cow','cow_if0'] or case=='cross_second_cow' and index==1:flags=(flags&~2)|0x200
        if case=='plain_readonly':flags&=~2
        if case in ['absent_pte','absent_if0']:flags&=~1
        if case=='absent_pde':put(pd,0)
        if case=='large_page':put(pd,0x1100087)
        if case=='supervisor_user':flags&=~4
        if case=='kernel_user_mapping':flags|=4
        physical=0xa0000 if case=='mmio' else 0x2000000 if case=='above_ram' else 0x1100000+index*4096
        put(pt,physical|flags);table.append((pg,pd,pt,flags))
    if addr<0xfffffffc:u.mem_write(addr,b'\x12\x34\x56\x78')
    rng=random.Random(seed);context=bytearray(rng.getrandbits(8) for _ in range(36))
    struct.pack_into('<I',context,12,STACK+0x1000-4)
    original_flags=2 if case in ['cow_if0','absent_if0'] else 0x202
    if case in ['kernel_write','user_write']:original_flags=0x202 if seed%2 else 2
    struct.pack_into('<I',context,32,original_flags)
    u.mem_write(CTX,bytes(context));origin=0x90007654
    for off,val in [(0,END),(4,addr),(8,CTX),(12,origin),(16,width)]:put(STACK+off,val)
    u.reg_write(UC_X86_REG_ESP,STACK);u.reg_write(UC_X86_REG_EBP,0x11223344);u.reg_write(UC_X86_REG_EFLAGS,2)
    preserved={r:rng.getrandbits(32) for r in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI]}
    for reg,val in preserved.items():u.reg_write(reg,val)
    calls=[];faults=[];raised=[];reads=[]
    bad=case in ['plain_readonly','native_failure','success_without_writable','low','probe_gap','large_page','mmio','above_ram','supervisor_user','kernel_user_mapping','overflow','zero_width','bad_width','cow_if0','absent_if0']
    def code(cpu,pc,size,data):
        if pc==END:cpu.emu_stop();return
        if pc==BASE+probe:
            assert cpu.reg_read(UC_X86_REG_EFLAGS)&0x200,'Page-in attempted with IF cleared'
            operand=cpu.reg_read(UC_X86_REG_EDI);faults.append(operand)
            # Model an ordinary read page fault bringing the absent page in.
            pg,pd,pt,flags=next(row for row in table if row[0]==operand&~4095)
            put(pd,0x1100007);put(pt,0x1100003)
        if pc==BASE+ex['ExRaiseStatus']:
            esp=cpu.reg_read(UC_X86_REG_ESP);raised.append(get(esp+4));cpu.emu_stop();return
        if pc!=BASE+m['cow_native_mm_rva']:return
        esp=cpu.reg_read(UC_X86_REG_ESP);args=[get(esp+4+i*4) for i in range(4)];calls.append(args)
        assert args[0]==1 and args[2]==0 and args[1] in [addr,(addr+3)&0xffffffff]
        frame=args[3];assert get(frame+0x68)==origin and get(frame+0x6c)==8 and get(frame+0x70)==int.from_bytes(context[32:36],'little')
        for source,dest in [(28,0x44),(24,0x40),(20,0x3c),(16,0x5c),(8,0x60),(4,0x58),(0,0x54)]:assert get(frame+dest)==int.from_bytes(context[source:source+4],'little')
        status=0xc0000005 if case=='plain_readonly' else 0xc0000017 if case=='native_failure' else 0x100 if case=='positive_status' else 0
        if not status&0x80000000 and case!='success_without_writable':
            address=args[1];pt=0xc0000000+((address>>10)&0x3ffffc);put(pt,0x1800007 if address<0x80000000 else 0x1800003)
        cpu.reg_write(UC_X86_REG_EAX,status);cpu.reg_write(UC_X86_REG_ECX,0x12345678);cpu.reg_write(UC_X86_REG_EDX,0xabcdef01)
        cpu.reg_write(UC_X86_REG_ESP,esp+20);cpu.reg_write(UC_X86_REG_EIP,get(esp))
    def read(cpu,access,address,size,value,data):
        if any(pg<=address<pg+4096 for pg in pages):reads.append(address)
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ,read)
    u.emu_start(BASE+helper,END+1,count=2500)
    assert bool(raised)==bad,(name,case,raised,calls)
    assert bytes(u.mem_read(CTX,36))==bytes(context),'Saved CPU context changed by memory preparation'
    if addr<0xfffffffc:assert bytes(u.mem_read(addr,4))==b'\x12\x34\x56\x78','Operand changed before atomic commit'
    if case in ['mmio','above_ram','large_page','low','probe_gap','overflow','zero_width','bad_width','cow_if0','absent_if0']:assert not reads and not calls,(case,reads,calls)
    if case=='success_without_writable':assert len(calls)==3
    if case=='cross_two_cow':assert len(calls)==2
    if case in ['kernel_cow','user_cow','positive_status','cross_second_cow']:assert len(calls)==1
    if case in ['absent_pte','absent_pde']:assert len(faults)==1 and not calls
    if not bad:
        assert u.reg_read(UC_X86_REG_EIP)==END and u.reg_read(UC_X86_REG_ESP)==STACK+20
        assert u.reg_read(UC_X86_REG_EBP)==0x11223344 and not u.reg_read(UC_X86_REG_EFLAGS)&0x200
        for reg,value in preserved.items():assert u.reg_read(reg)==value

def main():
    results=[]
    for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
        count=0
        for case in CASES:
            for seed in range(4):trial(name,case,seed);count+=1
        row={'kernel':name,'cases':count,'normal_paging_explicitly_modeled':True,'native_cow_abi_and_cross_page_operands_verified':True,
             'no_mmio_reads_before_rejection':True,'passed':True}
        results.append(row);print(row,flush=True)
    (ROOT/'reports/kernel-386-v14-static-memory-tests.json').write_text(json.dumps(results,indent=2)+'\n')
if __name__=='__main__':main()
