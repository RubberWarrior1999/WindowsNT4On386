"""Validate the compiled snapshot harness with deliberately changed callee GPRs."""
from v56_common import *
from build_guest_v56 import BIN
from kernel_386_v14 import assemble
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_INVALID,UcError
from unicorn import x86_const as U
import subprocess

def main():
    exe=OUT/'sync-desktop-lab-r2/U43LAB.EXE';p=pe(exe.read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    text=subprocess.check_output([str(BIN/'nm.exe'),'-n',str(exe)]).decode();symbols={}
    for line in text.splitlines():
        fields=line.split()
        if len(fields)==3:
            try:symbols[fields[2]]=int(fields[0],16)
            except ValueError:pass
    need=['_Fn','_Kind','_SavedSp','_Out','_Counter','_Desired','_Comparand','_raw56'];assert all(k in symbols for k in need)
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    stack=0x70000000;leaf=0x62000000;stop=0x63000000
    for at,n in[(stack,0x10000),(leaf,0x1000),(stop,0x1000)]:u.mem_map(at,n)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names}
    leafregs=dict(eax=0x11110001,ecx=0x22220002,edx=0x33330003,ebx=0x44440004,ebp=0x55550005,esi=0x66660006,edi=0x77770007)
    rows=[]
    for kind in range(5):
        count=3 if kind==3 else 2 if kind in[2,4]else 1
        code=';'.join('mov '+k+','+str(v)for k,v in leafregs.items())+f';push 0xa93;popfd;ret {count*4};'
        u.mem_write(leaf,assemble(code,leaf));u.mem_write(stack,b'\xa5'*0x10000);sp=stack+0x8000;u.mem_write(sp,struct.pack('<I',stop))
        for name,val in[('_Fn',leaf),('_Kind',kind),('_Desired',0x12345678),('_Comparand',0x87654321),('_Counter',7)]:u.mem_write(symbols[name],struct.pack('<I',val))
        initial={k:0x10001000+n*0x101 for n,k in enumerate(names)};initial['esp']=sp
        for k,r in regs.items():u.reg_write(r,initial[k])
        u.reg_write(U.UC_X86_REG_EFLAGS,0x202);trace=[];invalid=[]
        def ch(uc,address,size,user):trace.append(dict(PC=address,ESP=uc.reg_read(U.UC_X86_REG_ESP),bytes=bytes(uc.mem_read(address,size)).hex()))
        def ih(uc,access,address,size,value,user):invalid.append(dict(access=access,address=address,size=size));return False
        h1=u.hook_add(UC_HOOK_CODE,ch);h2=u.hook_add(UC_HOOK_MEM_INVALID,ih)
        try:u.emu_start(symbols['_raw56'],stop,count=200)
        except UcError as error:
            emit('sync-profile/raw-capture-first-diagnosis.json',dict(kind=kind,error=str(error),trace=trace,invalid=invalid,symbols={k:symbols[k]for k in need},
                saved_sp=struct.unpack('<I',bytes(u.mem_read(symbols['_SavedSp'],4)))[0],
                captured=list(struct.unpack('<9I',bytes(u.mem_read(symbols['_Out'],36)))),first_qualifier_sha256=sha(ROOT/'qualify_raw_capture_v56.py')))
            print('Capture fixture diagnostic:',kind,invalid,'last instructions',trace[-8:]);return
        finally:u.hook_del(h1);u.hook_del(h2)
        assert u.reg_read(U.UC_X86_REG_EIP)==stop
        raw=list(struct.unpack('<9I',bytes(u.mem_read(symbols['_Out'],36))));saved=struct.unpack('<I',bytes(u.mem_read(symbols['_SavedSp'],4)))[0]
        expected=[leafregs['edi'],leafregs['esi'],leafregs['ebp'],saved-4,leafregs['ebx'],leafregs['edx'],leafregs['ecx'],leafregs['eax'],0xa93]
        assert raw==expected,(kind,raw,expected)
        assert all(u.reg_read(regs[k])==initial[k]for k in['ebx','ebp','esi','edi'])and u.reg_read(regs['esp'])==sp+4
        rows.append(dict(kind=kind,callee_argument_bytes=count*4,captured=raw,expected=expected,normalized_return_ESP=raw[3]+4,saved_preargument_ESP=saved))
    emit('sync-profile/raw-capture-diagnostic-qualified.json',dict(exe_sha256=sha(exe),symbols={k:symbols[k]for k in need},rows=rows,
        snapshot_captures_actual_changed_callee_values_not_harness_seeds=True,caller_nonvolatile_registers_restored=True,
        normalization='PUSHAD saved ESP is ESP after preceding PUSHFD; add4 yields actual API-return ESP',
        EFLAGS_image='PUSHFD-visible; RF andVM not observed',
        private_leaf_only_not_a_test_of_NT4_API_or_assistant=True,no_original_binary_changed=True))
    print('Compiled raw-capture harness passed5 argument-count cases; intentionally clobbered callee GPRs captured; caller restored; ESP offset qualified')

if __name__=='__main__':main()
