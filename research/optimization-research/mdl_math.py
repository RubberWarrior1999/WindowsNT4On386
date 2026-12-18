"""Reduce the second size calculation only, after successful allocation. No PFN/list changes."""
from astra import *
from capstone import Cs,CS_MODE_32,CS_ARCH_X86
import z3,random
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
import unicorn.x86_const as U
from audit_runtime_interlocked_v55 import Resident
def proofs():
    L,O,V=z3.BitVecs('Length Offset VA',32);out=[]
    t=L-1
    carries=z3.LShR((t&4095)+O,12)
    q=(carries&0xffff0000)|((carries+z3.LShR(t,12))&65535)
    folded=z3.LShR(t+O,12)&65535
    def ask(tag,pred,expect):
        solver=z3.Solver();solver.set(timeout=10000);solver.add(pred)
        put(D/'smt-mdl'/(tag+'.smt2'),solver.to_smt2().encode())
        ans=str(solver.check());out.append(dict(tag=tag,answer=ans,witness=str(solver.model()) if ans=='sat' else None))
        assert ans==expect
    valid=z3.ULE(O,4095)
    ask('zero-length-admitted',z3.And(L==0,O==0),'sat')
    ask('quarter-index-full',z3.And(valid,q!=folded),'unsat')
    ask('byte-size-all',z3.And(valid,4*q+32!=4*folded+32),'unsat')
    ask('without-zero-extension',z3.And(L==0,O==0,(4*q+32)!=(4*z3.LShR(t+O,12)+32)),'sat')
    ask('base-sub',z3.And(O==(V&4095),V-O!=(V&0xfffff000)),'unsat')
    ask('base-sub-invalid-offset',z3.And(valid,V-O!=(V&0xfffff000)),'sat')
    ask('arbitrary-stack-negative',z3.And(z3.Not(valid),q!=folded),'sat')
    return out
def main():
    guard('MDL size synthesis and header comparison',140)
    manifest=read(ROOT/'performance-v55/MDL/active-allocation-lifetime-contracts.json')
    disk=REF/'sources/ntoskrnl.exe';im=pe(disk.read_bytes());assert manifest['kernel_sha256']==sha(disk)
    f=PARENT/'MDL-owner386-r1/reports/run';m=read(f/'result.json')
    c=Resident.__new__(Resident);c.data=(f/'guest-ram.bin').read_bytes()
    assert hashlib.sha256(c.data).hexdigest()==m['ram_sha256']
    base=0x80100000;at=0x11777;cut=0x117a2;end=0x117bf
    raw=im.get_data(at,end-at);assert raw==c.read(base+at,len(raw))
    assert raw[:9].hex()=='33c08d53ff8bf28901'
    assert raw[9:43].hex()=='c1ea0c81e6ff0f00000375f881e700f0ffffc1ee0c6603f28b55f88d34b520000000'
    # Retain the first write of Next. The old [EBP-8] word is private and stable.
    # Restrict to a writable owned header, and no failed stores, prior to flag kill.
    core=bytes.fromhex('8b55f8 01d6 c1ee0c 0fb7f6')
    code=[raw]
    for mask in ('81e700f0ffff','29d7'):
        code.append(raw[:9]+core+bytes.fromhex(mask)+raw[36:43]+raw[43:])
    assert [len(raw)-len(x) for x in code]==[0,10,14]
    # Stronger version R14 requires Offset==VA mod 4096; R10 merely requires valid Offset.
    regs=[getattr(U,'UC_X86_REG_'+r) for r in 'EAX ECX EDX EBX ESP EBP ESI EDI EFLAGS'.split()]
    stack=0x12001800;header=0x11000400
    machines=[];md=Cs(CS_ARCH_X86,CS_MODE_32);metadata=[]
    for body in code:
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base+0x11000,4096);u.mem_map(stack&~4095,4096);u.mem_map(header&~4095,4096)
        u.mem_write(base+at,body)
        ins=list(md.disasm(body,at));assert sum(x.size for x in ins)==len(body)
        metadata.append(dict(bytes=body.hex(),instructions=len(ins),body_bytes=len(body),size_part=len(body)-(end-cut)-9,operations=[i.mnemonic+' '+i.op_str for i in ins]))
        events=[]
        def mem(u,k,a,n,v,buf):
            buf.append((k,a,n,int.from_bytes(u.mem_read(a,n),'little') if k==UC_MEM_READ else v&((1<<(8*n))-1)))
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem,events)
        machines.append((u,events,body))
    checks=proofs()
    observations=read(PARENT/'MDL-owner386-r1-analysis.json')['invocations']
    cases=[(r['VA'],r['length'])for r in observations]
    cases.extend((0x18800000+off,l)for off in [0,1,15,2047,4094,4095]for l in [0,1,2,4095,4096,4097,23*4096,16376*4096,0x7fffffff,0xffffffff])
    rng=random.Random(584)
    diffs=[0,0,0]
    for va,l in cases:
        seen=[]
        start=[rng.getrandbits(32),header,rng.getrandbits(32),l,stack-32,stack,rng.getrandbits(32),va,2|(rng.getrandbits(32)&0xed5)]
        local=struct.pack('<IHH',va&4095,rng.choice([0,0x4000]),rng.choice([0,8]))
        for idx,(u,ev,b) in enumerate(machines):
            ev.clear()
            for r,x in zip(regs,start):u.reg_write(r,x)
            u.mem_write(stack-8,local);u.mem_write(header,b'\xaa'*40)
            u.emu_start(base+at,base+at+len(b),count=50)
            assert u.reg_read(U.UC_X86_REG_EIP)==base+at+len(b)
            state=[u.reg_read(k)for k in regs]
            state[-1]&=~16 # AF undefined after OR DX / OR memory. All defined flags checked.
            values=(state,bytes(u.mem_read(header,40)),bytes(u.mem_read(stack-8,8)))
            reads=[x for x in ev if x[1]==stack-8];assert len(reads)==(2 if idx==0 else 1)
            other=[x for x in ev if x[1]!=stack-8]
            seen.append((values,other,reads[0]))
        assert seen[0]==seen[1]==seen[2]
    emit('mdl-math.json',dict(time=utcnow(),source=sha(Path(__file__)),module=sha(disk),ram=m['ram_sha256'],models=checks,variants=metadata,triples=len(cases),input_pairs_from_trace=len(observations),arithmetic_boundaries=60,ordinary_disjoint_stack_and_header=True,earliest_common_live_flags='117B7 OR DX,word ptr [EBP-2]; comparison after 117BB. AF undefined.',exception_window='Different arithmetic FLAGS before OR, different EIP for header writes, one omitted stable stack read. No guarantee for faulting or externally inspected intermediate. No unmap, release, pointer or PFN policy changed.',no_reusable_PE=True,extreme_lengths_only_test_arithmetic_not_allocation=True))
    print(len(cases),[x['size_part'] for x in metadata],checks)
if __name__=='__main__':main()
