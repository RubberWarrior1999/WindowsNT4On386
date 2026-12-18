"""Initializer admission, uniprocessor guard and deferred kernel activation."""
from build_optimization_v24 import *
import test_arithmetic_gate_v23 as gates
from test_static_386_v14 import rebased
from test_cpu_family_v13 import PROFILES,model_cpu
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
import unicorn.x86_const as ux
from test_arithmetic_v23 import REGS

def gate_trial(key,m,profile):
    p=pefile.PE(str(DEST/'full'/key));base=0x01000000;data=rebased(p,base);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(len(data)+4095)&~4095);u.mem_write(base,data)
    u.mem_map(0x71000000,0x3000);stack=0x71001800;initial=[0x12340000+n for n in range(8)];initial[-1]=stack
    for reg,value in zip(REGS,initial):u.reg_write(reg,value)
    flags=0x697;u.reg_write(ux.UC_X86_REG_EFLAGS,flags);model_cpu(u,profile)
    # Model the already-bound, existing kernel admission import. The emitted
    # guard is the same call used by the module's original operation selectors.
    if m['extra_patch_records'] and key not in ['ntoskrnl.exe','ntkrnlmp.exe']:
        meta=ROOT/'kernel-386-v20'/((('win32k.sys' if key=='up-win32k.sys' else key))+'.static.json');h=json.loads(meta.read_text())['helpers']
        u.mem_map(0x72000000,0x200000);u.mem_write(0x72000000,core.assemble(f"mov eax,{int(profile['admit'])};ret;",0x72000000))
        if 'via_win32k' in h:
            w=h['via_win32k'];winbase=0x72001000;u.mem_write(base+w['anchor_iat_rva'],struct.pack('<I',winbase+w['anchor_export_rva']));u.mem_write(winbase+h['I386StaticCpuCompatible'],struct.pack('<I',0x72000000))
        else:u.mem_write(base+h['I386StaticCpuCompatible'],struct.pack('<I',0x72000000))
    md=Cs(CS_ARCH_X86,CS_MODE_32);ins=list(md.disasm(p.get_data(m['entry_rva'],m['stub_size']),m['entry_rva']));tail=next(ins[n+2].address for n,x in enumerate(ins[:-2]) if x.mnemonic=='popal' and ins[n+1].mnemonic=='popfd')
    def hook(cpu,pc,size,context):
        if pc==base+tail:cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+m['entry_rva'],base+len(data),count=300000)
    assert u.reg_read(ux.UC_X86_REG_EIP)==base+tail
    assert [u.reg_read(r) for r in REGS]==initial and u.reg_read(ux.UC_X86_REG_EFLAGS)==flags
    for row in m['early_rows']:
        expected=bytearray.fromhex(row['replacement']) if profile['admit'] else data[row['rva']:row['end_rva']]
        if profile['admit']:
            for offset in row.get('new_relocations',[]):
                value=int.from_bytes(expected[offset:offset+4],'little');struct.pack_into('<I',expected,offset,(value+base-p.OPTIONAL_HEADER.ImageBase)&0xffffffff)
        assert bytes(u.mem_read(base+row['rva'],len(expected)))==expected,(key,profile['name'],hex(row['rva']))

def late_trial(key,m,mode,flags,base):
    p=pefile.PE(str(DEST/'full'/key));data=rebased(p,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapped=set()
    def maparea(at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
    maparea(base,(len(data)+4095)&~4095);u.mem_write(base,data);maparea(0,4096);u.mem_write(0x138,b'\x03');maparea(0x71000000,0x4000)
    exports={x.name.decode():x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name};u.mem_write(base+exports['KeNumberProcessors'],bytes([2 if mode=='smp' else 1]))
    lm=m['late'];pages=sorted({r['rva']&~4095 for r in lm['rows']});entry_state={}
    for n,page in enumerate(pages):
        addr=base+page;pde=0xc0300000+(addr>>22)*4;pte=0xc0000000+((addr>>10)&0x3ffffc);maparea(pde,4);maparea(pte,4)
        u.mem_write(pde,struct.pack('<I',0x1700003));value=0x1800003+n*4096
        if n==0 and mode=='missing':value=0
        if n==0 and mode=='user':value|=4
        if n==0 and mode=='mmio':value=0xa0003
        u.mem_write(pte,struct.pack('<I',value))
    hook=base+lm['hook_rva'];u.mem_write(hook,core.relative(0xe9,hook,base+lm['entry_rva']))
    original=[0x33330000+n for n in range(8)];frame=0x71002000;oldbp=original[6];sp=frame-0xac;return_address=0x71003000
    for reg,value in zip(REGS,original):u.reg_write(reg,value)
    # The original memory-helper prologue saved EDI,ESI,EBX at frame-0xac.
    u.mem_write(sp,struct.pack('<III',original[5],original[4],original[1]));u.mem_write(frame,struct.pack('<II',oldbp,return_address));u.reg_write(ux.UC_X86_REG_ESP,sp);u.reg_write(ux.UC_X86_REG_EBP,frame);u.reg_write(ux.UC_X86_REG_EFLAGS,flags)
    u.emu_start(hook,return_address,count=200000)
    expected=original[:];expected[-1]=frame+24
    assert [u.reg_read(r) for r in REGS]==expected,(key,mode)
    assert u.reg_read(ux.UC_X86_REG_EFLAGS)==flags
    admitted=mode=='resident';state,count=struct.unpack('<II',u.mem_read(base+lm['state_rva'],4)+u.mem_read(base+lm['state_rva']+8,4));assert state==int(admitted) and count==(lm['sites'] if admitted else 0)
    for row in lm['rows']:
        if row['kind']=='LATE_HOOK_RESTORE':expected_bytes=bytes.fromhex(row['replacement']) if admitted else core.relative(0xe9,hook,base+lm['entry_rva'])
        else:
            expected_bytes=bytes.fromhex(row['replacement']) if admitted else data[row['rva']:row['end_rva']]
            if admitted and row.get('new_relocations'):
                expected_bytes=bytearray(expected_bytes)
                for offset in row['new_relocations']:
                    value=int.from_bytes(expected_bytes[offset:offset+4],'little');struct.pack_into('<I',expected_bytes,offset,(value+base-p.OPTIONAL_HEADER.ImageBase)&0xffffffff)
        assert bytes(u.mem_read(base+row['rva'],row['bytes']))==expected_bytes,(key,mode,hex(row['rva']))

def main():
    count=latecount=0
    profiles=PROFILES+[dict(name='NexGen-style-fixed-AC-family5',id=True,ac=False,signature=0x500,maxleaf=1,admit=False),dict(name='fixed-AC-no-leaf1',id=True,ac=False,signature=0,maxleaf=0,admit=False)]
    for path in sorted((DEST/'full').glob('*.json')):
        m=json.loads(path.read_text())
        if not m.get('sites'):continue
        key=m['module']
        if m['user_image']:
            gates.GATED=DEST/'full'
            for profile in profiles:
                for base in [0x01000000,0x31000000]:
                    for flags in [0x202,0x697,0xa47]:gates.trial(key,m,m['early_rows'],profile,base,flags);count+=1
            gates.trial(key,m,m['early_rows'],profiles[0],0x01000000,0x202,True);count+=1
        else:
            for profile in profiles:gate_trial(key,m,profile);count+=1
        if m['late']:
            for mode in ['resident','missing','user','mmio','smp']:
                for flags in [0x202,0x697]:
                    for base in [0x01000000,0x31000000]:late_trial(key,m,mode,flags,base);latecount+=1
        print(key,'initializer and deferred path passed',flush=True)
    result=dict(passed=True,initializer_cases=count,deferred_cases=latecount,CPU_profiles=len(profiles),registers_flags_stack_ret16=True,deferred_missing_user_mmio_and_SMP_rejected=True,original_native_486_bytes=True,no_live_VM_changes=True)
    (DEST/'initializer-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)

if __name__=='__main__':main()
