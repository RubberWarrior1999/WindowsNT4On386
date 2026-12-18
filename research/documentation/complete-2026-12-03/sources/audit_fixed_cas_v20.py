"""Generalize the fresh zero-CAS review to every fixed exchange constant."""
from kernel_cas_v20 import *
from inspect_installed_boot import FAT16
def main():
    folder=ROOT/'reports/cas-zero-v20';r=json.loads((folder/'zero-review.json').read_text());inv=json.loads((folder/'import-call-sites.json').read_text())
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img')
    for c in [x for x in inv['sites'] if x['api']=='InterlockedCompareExchange']:
        assert sha(fs.content(c['guest_path']))==c['source_sha256']
    fs.close()
    for s in r['sites']:
        s['fixed_exchange_constant']='0x0' if s['known_exchange_zero'] else None
        s['unconditional_fixed_constant_retry']=False
    from test_ring3_atomic_family import machine,enter,CODE,ADDR,STACK
    from test_static_386_v14 import REGS
    from unicorn.x86_const import UC_X86_REG_EFLAGS
    constants=[0,1,0xffffffff,0x80000000,0x12345678];oldvalues=[0,1,2,0x80000000,0xffffffff,0x11111111,0x22222222]
    n=0
    for constant in constants:
        ref=machine(assemble('retry: cmpxchg dword ptr [ecx],edx; jne retry;',CODE))
        alt=machine(assemble('mov eax,edx; xchg dword ptr [ecx],eax; cmp eax,eax;',CODE))
        rc=assemble('retry: cmpxchg dword ptr [ecx],edx; jne retry;',CODE);ac=assemble('mov eax,edx; xchg dword ptr [ecx],eax; cmp eax,eax;',CODE)
        for old in oldvalues:
            for expected in oldvalues:
                for cpu,code in [(ref,rc),(alt,ac)]:
                    for name,reg in REGS.items():cpu.reg_write(reg,dict(eax=expected,ecx=ADDR,edx=constant,esp=STACK).get(name,0x87654321))
                    cpu.mem_write(ADDR,struct.pack('<I',old));cpu.emu_start(enter(cpu,0x246),CODE+len(code),count=30)
                assert bytes(ref.mem_read(ADDR,4))==bytes(alt.mem_read(ADDR,4))==struct.pack('<I',constant)
                assert [ref.reg_read(v) for v in REGS.values()]==[alt.reg_read(v) for v in REGS.values()]
                assert ref.reg_read(UC_X86_REG_EFLAGS)==alt.reg_read(UC_X86_REG_EFLAGS);n+=1
    r.update(review_scope='Any fixed 32-bit exchange constant, including 0, 1, -1 and masks',new_safe_fixed_constant_loops=0,
        constant_loop_semantic_cases=n,constants_tested=[hex(x) for x in constants],
        conditional_clear_resolution='WS2HELP 0x2280 retains its expected-entry condition and uses the new KERNEL32 conditional kernel helper on 386.',
        limitation='Unconditional retry-loop prototype tested at CPL3 on resident writable RAM. No new call site is approved solely because Exchange is constant.')
    (folder/'fixed-constant-review.json').write_text(json.dumps(r,indent=2)+'\n');print('Fixed constants reviewed;',n,'CPL3 equivalence cases; 0 new safe call sites; conditional clear retained')
if __name__=='__main__':main()
