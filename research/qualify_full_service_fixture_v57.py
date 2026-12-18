"""Independent paged fixture smoke check; native 386/PIT gate remains mandatory."""
from v57_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UcError
from unicorn import x86_const as U

def main():
    plan=read(OUT/'full-service-PIT/qualification/predeclared.json');payload=(OUT/'full-service-PIT/qualification/payload.bin').read_bytes()
    assert hashlib.sha256(payload).hexdigest()==plan['payload_sha256']
    uc=Uc(UC_ARCH_X86,UC_MODE_32);uc.mem_map(0,32*1024*1024);uc.mem_write(0x10000,payload)
    uc.reg_write(U.UC_X86_REG_GDTR,(0,0x1e000,31,0));uc.reg_write(U.UC_X86_REG_CR0,0x11)
    for seg,selector in [('CS',8),('SS',16),('DS',16),('ES',16),('FS',16),('GS',16)]:uc.reg_write(getattr(U,'UC_X86_REG_'+seg),selector)
    uc.reg_write(U.UC_X86_REG_EDX,0x308);uc.reg_write(U.UC_X86_REG_EFLAGS,2)
    visits=[];halt=[]
    def code(machine,pc,size,user):
        if pc==0x801fa080:visits.append(pc)
        physical_pc=pc if pc<32*1024*1024 else pc-0x80000000+0x100000
        if bytes(machine.mem_read(physical_pc,size))==b'\xf4':halt.append(pc);machine.emu_stop()
    uc.hook_add(UC_HOOK_CODE,code)
    error=None
    try:uc.emu_start(0x10000,0xffffffff,count=200000)
    except UcError as ex:error=str(ex)
    marker,count=struct.unpack('<2I',uc.mem_read(0x80000,8));rows=[list(struct.unpack('<16I',uc.mem_read(0x81000+n*64,64)))for n in range(min(count,4))]
    checks=dict(no_engine_error=error is None,complete=marker==0x57f1d00d and count==4,full_service_calls=len(visits)==64,
        cases=len(rows)==4 and all(row[1:4]==[s['n'],s['case'],s['variant']]and row[4]==(s['seed']*s['n'])&0xffffffff and row[5]==0 and row[6]==s['seed']and row[7]==(0xa1b2c3d4 if s['case']==0 else s['seed'])and row[10]==0x202 for s,row in zip(plan['rows'],rows)))
    emit('full-service-PIT/qualification/independent-fixture-r2.json',dict(time_UTC=utcnow(),checks=checks,passed=all(checks.values()),engine_error=error,
        prior_attempt='independent-fixture.json',prior_failure_cause='Hook inspected virtual PC using physical-address mem_read API; hook now translates only known fixture code ranges. No accepted prior campaign replay.',
        marker=hex(marker),records=count,EIP=hex(uc.reg_read(U.UC_X86_REG_EIP)),CR0=hex(uc.reg_read(U.UC_X86_REG_CR0)),CR3=hex(uc.reg_read(U.UC_X86_REG_CR3)),
        actual_complete_service_visits=len(visits),halt=halt,rows=rows,plan_sha256=sha(OUT/'full-service-PIT/qualification/predeclared.json'),
        ordinary_software_engine_paging_smoke_only=True,no_PIT_timing_or_386_CPU_qualification_claim=True,native_386_qualification_still_required=True,
        no_old_campaign_replay=True))
    print('Independent whole-service fixture smoke:',checks,'error',error,'marker',hex(marker),'records',count,'EIP',hex(uc.reg_read(U.UC_X86_REG_EIP)),flush=True)

if __name__=='__main__':main()
