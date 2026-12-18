from v56_common import *
from formal_guard_v56 import prove
from kernel_386_v14 import assemble
import z3
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import random

def main():
    f=z3.BitVec('SixFlags_entry',32);body=z3.BitVec('SixFlags_body',32);al=z3.If((f&0x800)!=0,z3.BitVecVal(1,8),z3.BitVecVal(0,8))
    r=al+z3.BitVecVal(0x7f,8);of=((~(al^0x7f))&(al^r)&0x80)!=0
    final=(body&z3.BitVecVal(~0x8d5&0xffffffff,32))|(f&0xd5)|z3.If(of,z3.BitVecVal(0x800,32),z3.BitVecVal(0,32))
    law=prove('Six-arithmetic-flags-LAHF-SETO-ADD-SAHF',z3.BoolVal(True),((final^f)&0x8d5)!=0);assert law['accepted']
    original=assemble('pushfd;add edx,1;popfd;mov eax,edx;ret;',0x14c00)
    alternative=assemble('lahf;seto al;add edx,1;add al,0x7f;sahf;mov eax,edx;ret;',0x14e00)
    put(OUT/'FLAGS-six/original.bin',original);put(OUT/'FLAGS-six/six-flags.bin',alternative)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs=[getattr(U,'UC_X86_REG_'+k.upper())for k in names];rng=random.Random(0x5651);stack_differences=0
    for n in range(512):
        init={k:rng.getrandbits(32)for k in names};init['esp']=0x30800;init['edx']=[0,0x7fffffff,0xffffffff][n%3]if n<128 else rng.getrandbits(32)
        flags=2|(rng.getrandbits(12)&0xed5);outputs=[]
        for at,raw in[(0x14c00,original),(0x14e00,alternative)]:
            u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,0x10000);u.mem_map(0x30000,4096);u.mem_map(0x40000,4096)
            u.mem_write(at,raw);u.mem_write(0x30000,b'\xa5'*4096);u.mem_write(init['esp'],struct.pack('<I',0x40000))
            for k,reg in zip(names,regs):u.reg_write(reg,init[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,flags);u.emu_start(at,0x40000,count=20);assert u.reg_read(U.UC_X86_REG_EIP)==0x40000
            outputs.append(dict(GPR=[u.reg_read(reg)for reg in regs],flags=u.reg_read(U.UC_X86_REG_EFLAGS),stack=bytes(u.mem_read(0x307f0,32))))
        a,b=outputs;assert a['GPR']==b['GPR']and a['flags']==b['flags'];stack_differences+=a['stack']!=b['stack']
    assert stack_differences>0
    emit('FLAGS-six/contract.json',dict(law=law,source_bytes=original.hex(),alternative_bytes=alternative.hex(),
        independent_states=512,all_GPR_and_all_normal_FLAGS_equal=True,stack_residual_differences=stack_differences,
        AH_and_AL_must_be_available_during_window_and_overwritten_before_return=True,
        OF_saved_by_SETO_AL_and_restored_by_ADD_AL_7f_before_SAHF=True,
        control_flags_must_not_need_restoring=True,does_not_replace_native_CLI_windows=True,
        extra_code_bytes=len(alternative)-len(original),not_admitted_stack_fault_debug_and_NMI_contracts=True,
        PIT_pending=True,no_system_admission=True))
    # Strengthen the earlier AH projection to arbitrary reserved-bit images.
    eax=z3.BitVec('LAHF_live_EAX',32);reserved=z3.BitVec('LAHF_reserved_image',8)
    ah=(z3.Extract(7,0,f)&0xd5)|(reserved&0x2a)
    after=(eax&0xffff00ff)|(z3.ZeroExt(24,ah)<<8)
    pre=((z3.LShR(eax,8)^f)&0xd5)!=0
    stable=prove('LAHF-live-AH-diff-independent-reserved-bits',pre,after==eax);assert stable['accepted']
    emit('FLAGS/LAHF-AH-projection-scope-r2.json',dict(relation=stable,prior_projection_sha256=sha(OUT/'FLAGS/LAHF-overwrites-live-AH.json'),
        correction='Earlier simplified expression was a five-defined-bit projection, not a certificate of the complete AH byte. This law quantifies arbitrary reserved-bit images.',
        independent_actual_LAHF_bytes_tested_in_component_oracles=True,prior_record_retained=True,no_system_admission=True))
    print('Six arithmetic FLAGS law and512 byte-oracle states passed; OF preserved; residual stack still differs; new material hypothesis, not native CLI replacement')

if __name__=='__main__':main()
