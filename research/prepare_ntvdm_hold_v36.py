"""Keep the DOS text workload alive for live process-image attestation."""
from superopt_v36 import *
from inspect_installed_boot import FAT16
import profile_user_v36 as profile,prepare_workload_v34 as prep

def main():
    assert profile.TAG=='-r3' and (OUT/'profile-prepared-r3.json').exists()
    assert not (profile.RUNTIME/'reports'/profile.REPORT).exists(),'Never edit a running or previously booted test copy'
    filename=b'N35TEXT.LOG\0';message=b'NT4 v36 live NTVDM text and DOS time workload$'
    body='push cs;pop ds;cld;mov byte ptr [stage+256],1;call checkpoint;mov dx,message+256;mov ah,9;int 0x21;'
    body+='mov byte ptr [remaining+256],8;mov ah,0x2c;int 0x21;mov [second+256],dh;hold:mov ah,0x2c;int 0x21;cmp dh,[second+256];je hold;mov [second+256],dh;dec byte ptr [remaining+256];jnz hold;'
    body+='mov ah,15;int 0x10;mov byte ptr [stage+256],2;call checkpoint;mov ax,0x4c00;int 0x21;'
    body+='checkpoint:push ax;push bx;push cx;push dx;mov dx,logname+256;xor cx,cx;mov ax,0x3c00;int 0x21;jc logdone;mov bx,ax;mov dx,stage+256;mov cx,1;mov ah,0x40;int 0x21;mov ah,0x3e;int 0x21;logdone:pop dx;pop cx;pop bx;pop ax;ret;stage:.byte 0;second:.byte 0;remaining:.byte 0;logname:.byte '+','.join(map(str,filename))+';message:.byte '+','.join(map(str,message))
    raw=assemble(body,16);(OUT/'N36TEXT.COM').write_bytes(raw)
    import unicorn as u
    from unicorn.x86_const import UC_X86_REG_CS,UC_X86_REG_IP,UC_X86_REG_DS,UC_X86_REG_SS,UC_X86_REG_SP,UC_X86_REG_AX,UC_X86_REG_DX,UC_X86_REG_EFLAGS
    engine=u.Uc(u.UC_ARCH_X86,u.UC_MODE_16);engine.mem_map(0,1<<20);engine.mem_write(0x10100,raw)
    for reg,val in [(UC_X86_REG_CS,0x1000),(UC_X86_REG_IP,0x100),(UC_X86_REG_DS,0x1000),(UC_X86_REG_SS,0x2000),(UC_X86_REG_SP,0xfffe)]:engine.reg_write(reg,val)
    stages=[];seconds=[];exited=[]
    def interrupt(emu,number,data):
        ax=emu.reg_read(UC_X86_REG_AX);ah=ax>>8
        if number==0x10:emu.reg_write(UC_X86_REG_AX,3);return
        assert number==0x21
        if ah==0x3c:emu.reg_write(UC_X86_REG_AX,5);emu.reg_write(UC_X86_REG_EFLAGS,emu.reg_read(UC_X86_REG_EFLAGS)&~1)
        elif ah==0x40:stages.append(emu.mem_read(emu.reg_read(UC_X86_REG_DS)*16+emu.reg_read(UC_X86_REG_DX),1)[0]);emu.reg_write(UC_X86_REG_AX,1)
        elif ah==0x2c:seconds.append(len(seconds)%60);emu.reg_write(UC_X86_REG_DX,seconds[-1]<<8)
        elif ah==0x4c:exited.append(ax&255);emu.emu_stop()
        else:assert ah in [9,0x3e]
    engine.hook_add(u.UC_HOOK_INTR,interrupt);engine.emu_start(0x10100,0x10100+len(raw),count=100000);assert stages==[1,2] and exited==[0] and len(seconds)==9
    fs=FAT16(profile.VM/'disk-cas-lab.img');old=fs.content('/WINNT/SYSTEM32/N35TEXT.COM');fs.close();original=STORE.publish(old)
    prep.VM=profile.VM;prep.put_guest(profile.VM/'disk-cas-lab.img','/WINNT/SYSTEM32/N35TEXT.COM',raw)
    artifact=dict(source=body,bytes=raw.hex(),sha256=core.sha(raw),previous_payload=original,control_test=dict(passed=True,stages=stages,synthetic_time_calls=len(seconds),not_a_Windows_test=True),purpose='Eight guest second transitions of DOS time polling, allowing live NTVDM mapping capture; this deliberate workload can raise its function counts')
    atomic_json(OUT/'ntvdm-hold.json',artifact);ready=OUT/'profile-prepared-r3.json';meta=json.loads(ready.read_text());meta['additional_DOS_payload']=dict(sha256=core.sha(raw),guest='/WINNT/SYSTEM32/N35TEXT.COM');atomic_json(ready,meta)
    print('Offline NTVDM hold payload installed and unit-tested',flush=True)
if __name__=='__main__':main()
