"""Predeclare each interrupted version's own state; no task-switch emulation shortcut."""
from v58_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U

def main():
    plan=read(OUT/'taskgate-prefix/predeclared.json');rows=[]
    for c in plan['cases']:
        unit=plan['units'][c['version']];at=unit['entry'];sp=c['entry_SP'];source=c['source'];seed=c['seed']
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,0x10000);u.mem_map(0x300000,4096);u.mem_write(at,bytes.fromhex(unit['unit']))
        u.mem_write(0x300000,b'\xa5'*4096);u.mem_write(sp,struct.pack('<5I',0x16000,0x400000,source,0x12345678,4));u.mem_write(source,struct.pack('<9I',*([seed]*8+[0x202])))
        initial=dict(eax=seed,ecx=0x11223344,edx=0x55667788,ebx=0x2468ace0,esp=sp,ebp=0x13579bdf,esi=0x31415926,edi=0x27182818)
        for r,v in initial.items():u.reg_write(getattr(U,'UC_X86_REG_'+r.upper()),v)
        u.reg_write(U.UC_X86_REG_EFLAGS,c['entry_flags']);u.emu_start(at,at+unit['cut'],count=160)
        assert u.reg_read(U.UC_X86_REG_EIP)==at+unit['cut']
        regs=[u.reg_read(getattr(U,'UC_X86_REG_'+r.upper()))for r in initial];flags=u.reg_read(U.UC_X86_REG_EFLAGS)
        context=list(struct.unpack('<32I',bytes(u.mem_read(source-168,128))))
        rows.append(dict(id=c['id'],interrupted_GPRs=regs,interrupted_FLAGS=flags,defined_FLAGS_mask=0x37fd7 if c['version']==2 else 0x37fd7&~0x10,
            transient_context=context,expected_saved_EIP=c['expected_saved_EIP']))
    emit('taskgate-prefix/frontier-oracle.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),plan_sha256=sha(OUT/'taskgate-prefix/predeclared.json'),rows=rows,
        model_scope='Byte execution up to the INT2 insertion point only, not an emulated task-gate return. The native386 task switch/consumer/resume still must be measured.',
        transient_diagnostic_differences_expected_not_used_as_automatic_failure=True,
        AF_after_XOR_undefined_only_in_original_and_zero23_frontiers=True,no_timing_or_NT4_HAL_certificate=True))
    print('24task-gate frontier predictions prepared; each version/IF/seed has its own GPR/FLAGS/context oracle',flush=True)

if __name__=='__main__':main()
