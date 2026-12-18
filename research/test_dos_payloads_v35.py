"""Validate DOS instrumentation itself before attributing failures to NTVDM."""
from superopt_v34 import *
from cache_cas_v35 import OUT,atomic_json
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_INTR,UC_HOOK_INSN
from unicorn import x86_const as ux

def main():
    rows=[]
    for name,expected in [('N35TEXT',[1,2]),('N35GFX',[1,2,3,4])]:
        raw=(OUT/'workload-lab'/(name+'.COM')).read_bytes();u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,0x100000);u.mem_write(0x10100,raw)
        for r in [ux.UC_X86_REG_CS,ux.UC_X86_REG_DS,ux.UC_X86_REG_ES,ux.UC_X86_REG_SS]:u.reg_write(r,0x1000)
        u.reg_write(ux.UC_X86_REG_SP,0xfffe);u.reg_write(ux.UC_X86_REG_EFLAGS,2);stages=[];ports=[];video=[];exited=[]
        def memory_string(at):
            s=bytearray()
            while (v:=u.mem_read(at+len(s),1)[0]):s.append(v)
            return s.decode()
        def interrupt(uc,number,data):
            ax=uc.reg_read(ux.UC_X86_REG_AX);ah=ax>>8;at=uc.reg_read(ux.UC_X86_REG_DS)*16+uc.reg_read(ux.UC_X86_REG_DX)
            if number==0x10:video.append(ax);return
            assert number==0x21,(number,hex(ax))
            if ah==0x3c:
                assert memory_string(at)==name+'.LOG';uc.reg_write(ux.UC_X86_REG_AX,3);uc.reg_write(ux.UC_X86_REG_EFLAGS,uc.reg_read(ux.UC_X86_REG_EFLAGS)&~1)
            elif ah==0x40:assert uc.reg_read(ux.UC_X86_REG_CX)==1;stages.append(uc.mem_read(at,1)[0]);uc.reg_write(ux.UC_X86_REG_AX,1)
            elif ah==0x4c:exited.append(ax&255);uc.emu_stop()
            else:assert ah in [9,0x3e],hex(ax)
        u.hook_add(UC_HOOK_INTR,interrupt);u.hook_add(UC_HOOK_INSN,lambda uc,port,size,value,data:ports.append([port,size,value]),None,1,0,ux.UC_X86_INS_OUT)
        u.emu_start(0x10100,0x10100+len(raw),count=100000);assert stages==expected and exited==[0],(name,stages,exited)
        if name=='N35GFX':assert len(ports)==97 and bytes(u.mem_read(0xa0000,32000))==b'\x03'*32000
        rows.append(dict(program=name,sha256=core.sha(raw),stages=stages,exit=exited,port_writes=len(ports),BIOS_calls=video))
    atomic_json(OUT/'DOS-payload-tests.json',dict(passed=True,rows=rows,DOS_interrupts_stubbed=True,not_an_NTVDM_or_hardware_test=True));print('DOS stage/log/code payload tests PASS',flush=True)
if __name__=='__main__':main()
