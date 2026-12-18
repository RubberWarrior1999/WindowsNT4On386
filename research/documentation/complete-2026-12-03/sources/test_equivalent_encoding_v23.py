"""Real encodings with distinct segment bases, partial registers and RO retry."""
from equivalent_encoding_v23 import *
from test_arithmetic_v23 import REGS
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,UcError
import unicorn.x86_const as ux
REG_NAMES=['eax','ebx','ecx','edx','esi','edi','ebp','esp']
ROOTREG={x:(x,0xffffffff) for x in REG_NAMES}
for root in REG_NAMES:
    word=root[1:] if root.startswith('e') else root;ROOTREG[word]=(root,0xffff)
for root in ['eax','ebx','ecx','edx']:
    ROOTREG[root[1]+'l']=(root,0xff);ROOTREG[root[1]+'h']=(root,0xff00)
SEGBASE={'ds':0,'es':0,'ss':0x1000000,'fs':0x2000000,'gs':0x3000000,'cs':0}


def descriptor(base,access):
    limit=0xfffff
    return struct.pack('<Q',(limit&0xffff)|((base&0xffff)<<16)|(((base>>16)&255)<<32)|(access<<40)|(((limit>>16)&15)<<48)|(0xc<<52)|(((base>>24)&255)<<56))


def cpu():
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x100000,0x10000);u.mem_map(0x700000,4096)
    gdt=bytes(8)+descriptor(0,0x9a)+descriptor(0,0x92)+descriptor(0x1000000,0x92)+descriptor(0x2000000,0x92)+descriptor(0x3000000,0x92)
    u.mem_write(0x700000,gdt);u.reg_write(ux.UC_X86_REG_GDTR,(0,0x700000,len(gdt)-1,0));u.reg_write(ux.UC_X86_REG_CR0,1)
    for reg,value in [(ux.UC_X86_REG_CS,8),(ux.UC_X86_REG_DS,16),(ux.UC_X86_REG_ES,16),(ux.UC_X86_REG_SS,24),(ux.UC_X86_REG_FS,32),(ux.UC_X86_REG_GS,40)]:u.reg_write(reg,value)
    return u


def trial(oldbytes,newbytes,xadd=False):
    old=instruction(oldbytes);new=instruction(newbytes);u,v=cpu(),cpu();key=ea_key(old);count=0
    source=old.operands[-1] if xadd else None
    ignored={}
    if source and source.type==X86_OP_REG:
        name=old.reg_name(source.reg);root,mask=ROOTREG[name];ignored[root]=mask
        if old.operands[0].type==X86_OP_REG and old.operands[0].reg==source.reg:ignored={}
    mapped=set()
    for seed in range(6):
        regs=dict(zip(REG_NAMES,[0x11223344,0x2000,0x10,0x87654321,0x3000+seed*0x100,0x4000,0x5000,0x6000]))
        if seed==1:regs['eax']=0xffffffff
        if seed==2:regs['eax']=0x80000000
        if seed==3:regs['eax']=0x7fffffff
        addr=None;width=0;before=bytes()
        if key:
            address_size,width,segment,terms,disp=key;offset=disp
            for name,scale in terms:
                root,mask=ROOTREG[name];offset+=(regs[root]&mask)*scale
            addr=(SEGBASE[segment]+(offset&((1<<(address_size*8))-1)))&0xffffffff
            before=([0,1,0xffffffff,0x7fffffff,0x80000000,0x12345678][seed]&((1<<(width*8))-1)).to_bytes(width,'little')
            for page in range(addr&~4095,(addr+width+4095)&~4095,4096):
                if page not in mapped:
                    u.mem_map(page,4096);v.mem_map(page,4096);mapped.add(page)
        for mode in ['resident','readonly_retry'] if key and old.mnemonic!='lea' else ['resident']:
            snapshots=[]
            for emulator,code in [(u,oldbytes),(v,newbytes)]:
                emulator.mem_write(0x100000,code);emulator.ctl_remove_cache(0x100000,0x100000+len(code))
                for name,r in zip(REG_NAMES,REGS):emulator.reg_write(r,regs[name])
                flags=[0x202,0x293,0xa47,0xe97,0x697,2][seed];emulator.reg_write(ux.UC_X86_REG_EFLAGS,flags)
                if addr is not None:emulator.mem_write(addr,before)
                if mode=='readonly_retry':
                    for page in range(addr&~4095,(addr+width+4095)&~4095,4096):emulator.mem_protect(page,4096,UC_PROT_READ)
                    try:emulator.emu_start(0x100000,0x100000+len(code),count=1)
                    except UcError:pass
                    else:raise AssertionError('Expected a precise memory permission fault')
                    assert emulator.reg_read(ux.UC_X86_REG_EIP)==0x100000
                    assert [emulator.reg_read(r) for r in REGS]==[regs[n] for n in REG_NAMES]
                    assert emulator.reg_read(ux.UC_X86_REG_EFLAGS)==flags
                    assert bytes(emulator.mem_read(addr,width))==before
                    for page in range(addr&~4095,(addr+width+4095)&~4095,4096):emulator.mem_protect(page,4096,UC_PROT_READ|UC_PROT_WRITE)
                emulator.emu_start(0x100000,0x100000+len(code),count=20)
                assert emulator.reg_read(ux.UC_X86_REG_EIP)==0x100000+len(code)
                snapshots.append(([emulator.reg_read(r) for r in REGS],emulator.reg_read(ux.UC_X86_REG_EFLAGS),bytes(emulator.mem_read(addr,width)) if addr is not None else None))
            for j,name in enumerate(REG_NAMES):assert not (snapshots[0][0][j]^snapshots[1][0][j])&~ignored.get(name,0),(oldbytes.hex(),newbytes.hex(),name)
            assert snapshots[0][1:]==snapshots[1][1:],(oldbytes.hex(),newbytes.hex(),snapshots)
            count+=1
    return count


def main():
    xadds=['f00fc106','f00fc14500','f00fc10424','f00fc1448b00','f00fc10500403000','f0640fc106','f0670fc14200','f0660fc106','f066670fc14200','f00fc026','0fc1d0','0fc1c0','660fc1d0','0fc0e4']
    alus=['8d440801','01d8','03c3','0501000000','0401','83c0ff','81c000000001','f00106','f0ff06','f0ff0e','f0f716','f0f71e','f08706','93','87d8','6625ffff','f067014200','f064016600','318500000000','094500']
    cases=variants=0
    for raw in xadds:
        original=bytes.fromhex(raw)
        for option in xadd_to_add(original,True):
            if option['size']!=len(original):continue
            cases+=trial(original,bytes.fromhex(option['bytes']),True);variants+=1
    for raw in alus:
        original=bytes.fromhex(raw)
        for option in alu_variants(original,True):
            cases+=trial(original,bytes.fromhex(option['bytes']));variants+=1
    result=dict(passed=True,encoding_variants=variants,machine_code_cases=cases,distinct_segment_bases=SEGBASE,
                address_sizes=[16,32],operand_sizes=[8,16,32],partial_registers=True,precise_readonly_fault_and_retry=True,
                limits='Unicorn verifies native instruction semantics and precise permission-fault retry; real NT4 user COW and Am386 timing need the guest tests. Atomicity follows preserved LOCK/implicit-XCHG ISA semantics, not an SMP stress claim.')
    folder=OUT/'encodings';folder.mkdir(exist_ok=True);(folder/'encoding-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)


if __name__=='__main__':main()
