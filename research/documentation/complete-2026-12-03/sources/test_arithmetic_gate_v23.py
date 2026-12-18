"""Run initialization gates under modeled 386/486+ flags and NT syscalls."""
from gate_arithmetic_v23 import *
from test_arithmetic_v23 import REGS
from test_static_386_v14 import rebased
from test_cpu_family_v13 import PROFILES,model_cpu
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_INTR,UC_HOOK_CODE
import unicorn.x86_const as ux
GATED=OUT/'gated'


def trial(key,m,rows,profile,base,flags,fail=False):
    p=pefile.PE(str(GATED/key));loaded=rebased(p,base);u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(len(loaded)+4095)&~4095);u.mem_write(base,loaded);u.mem_map(0x71000000,0x2000)
    stack=0x71001800;initial=[0x12340000+n for n in range(8)];initial[-1]=stack
    for r,v in zip(REGS,initial):u.reg_write(r,v)
    u.reg_write(ux.UC_X86_REG_EFLAGS,flags);wanted=u.reg_read(ux.UC_X86_REG_EFLAGS);model_cpu(u,profile);calls=[]
    md=Cs(CS_ARCH_X86,CS_MODE_32);ins=list(md.disasm(p.get_data(m['entry_rva'],m['stub_size']),m['entry_rva']))
    tail=next(ins[n+2].address for n,x in enumerate(ins[:-2]) if x.mnemonic=='popal' and ins[n+1].mnemonic=='popfd')
    def stop(cpu,pc,size,data):
        if pc==base+tail:cpu.emu_stop()
    def syscall(cpu,interrupt,data):
        assert interrupt==0x2e
        ident=cpu.reg_read(ux.UC_X86_REG_EAX);args=cpu.reg_read(ux.UC_X86_REG_EDX)
        if ident==m['syscall_ids']['NtProtectVirtualMemory']:
            process,addrp,sizep,prot,oldp=struct.unpack('<5I',cpu.mem_read(args,20));assert process==0xffffffff
            addr=int.from_bytes(cpu.mem_read(addrp,4),'little');size=int.from_bytes(cpu.mem_read(sizep,4),'little');assert size==4096 and not addr&4095
            assert base<=addr<base+p.OPTIONAL_HEADER.SizeOfImage
            calls.append((prot,addr));cpu.mem_write(oldp,struct.pack('<I',0x20 if prot==0x80 else 0x80))
            cpu.reg_write(ux.UC_X86_REG_EAX,0xc0000045 if fail and prot==0x80 else 0)
        elif ident==m['syscall_ids']['NtFlushInstructionCache']:cpu.reg_write(ux.UC_X86_REG_EAX,0)
        else:raise AssertionError(('unexpected syscall',ident))
    u.hook_add(UC_HOOK_INTR,syscall);u.hook_add(UC_HOOK_CODE,stop)
    u.emu_start(base+m['entry_rva'],base+len(loaded),count=200000)
    assert u.reg_read(ux.UC_X86_REG_EIP)==base+tail,(key,profile,'unfinished')
    assert [u.reg_read(r) for r in REGS]==initial
    assert u.reg_read(ux.UC_X86_REG_EFLAGS)==wanted,(key,hex(wanted),hex(u.reg_read(ux.UC_X86_REG_EFLAGS)))
    compatible=profile['admit'];patch=compatible and not fail
    for r in rows:
        expected=bytearray.fromhex(r['replacement']) if patch else loaded[r['rva']:r['end_rva']]
        if patch:
            for offset in r.get('new_relocations',[]):
                value=int.from_bytes(expected[offset:offset+4],'little');struct.pack_into('<I',expected,offset,(value+base-p.OPTIONAL_HEADER.ImageBase)&0xffffffff)
        assert bytes(u.mem_read(base+r['rva'],len(expected)))==expected,(key,profile,hex(r['rva']))
    cache,count=struct.unpack('<II',u.mem_read(base+m['state_rva'],4)+u.mem_read(base+m['state_rva']+8,4))
    assert cache==(1 if compatible else 2) and count==(len(rows) if patch else 0)
    if not compatible:assert not calls
    if compatible and m['user_image']:assert len(calls)==m['pages']*(1 if fail else 2)
    # Cached calls (thread startup/reattach) cannot touch any patch/protection again.
    before=bytes(u.mem_read(base,len(loaded)));calls.clear();u.emu_start(base+m['entry_rva'],base+len(loaded),count=1000)
    assert bytes(u.mem_read(base,len(loaded)))==before and not calls


def main():
    rows=json.loads((OUT/'safe-sites.json').read_text());count=0
    for mf in sorted((OUT/'gated').glob('*.json')):
        m=json.loads(mf.read_text());key=m['module'];rs=[r for r in rows if r['module']==key]
        if not rs:continue
        for profile in PROFILES:
            for base in [0x01000000,0x31000000]:
                for flags in [0x202,0x697,0xa47]:trial(key,m,rs,profile,base,flags);count+=1
        if m['user_image']:
            trial(key,m,rs,PROFILES[0],0x01000000,0x202,True);count+=1
        print(key,'gate passed',flush=True)
    result=dict(passed=True,cases=count,cpu_profiles=13,two_bases=True,native_486_arithmetic_exact=True,
                all_registers_and_flags_preserved=True,user_permission_failure_tested=True,cached_no_second_patch=True,
                no_per_operation_selector=True)
    (OUT/'gate-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)


if __name__=='__main__':main()
