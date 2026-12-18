"""Post-success DIV correlations; original division and #DE paths never removed."""
from superopt_v34 import *
from cache_cas_v35 import OUT,STORE,atomic_json
from test_superopt_v33 import run
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_INTR,UcError
from unicorn import x86_const as ux
from arithmetic_lite_v23 import decode_lite
import random

def fixture(signed_division=False,include_host_overflow=False):
    op='idiv' if signed_division else 'div';prefix=assemble('mov esi,eax;'+op+' ecx',32)
    oldpost=assemble('mov ebx,ecx;imul ebx,eax;add ebx,edx;cmp ebx,edi',32);newpost=assemble('mov ebx,esi;cmp ebx,edi',32)
    a,b=pure(oldpost),pure(newpost);relation=z.BitVec('esi',32)==z.BitVec('ecx',32)*z.BitVec('eax',32)+z.BitVec('edx',32)
    # Prove all register outputs under the architectural success relation.
    # The identical final CMP then deterministically produces all six flags
    # from those equal operands, independently of prior undefined DIV flags.
    assert oldpost[-2:]==newpost[-2:] and instructions(oldpost)[-1].mnemonic=='cmp'
    q=z.Solver();q.set(timeout=5000);q.add(relation,z.Or(*[z.simplify(a['regs'][r]!=b['regs'][r]) for r in GPRS]));assert q.check()==z.unsat
    artifact=STORE.publish(q.to_smt2().encode())
    def execute(raw,values):
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x1000,4096);u.mem_write(0x1000,raw);fault=[]
        for r,v in values.items():u.reg_write(getattr(ux,'UC_X86_REG_'+r.upper()),v)
        u.reg_write(ux.UC_X86_REG_EFLAGS,2)
        def interrupt(uc,number,data):fault.append(dict(vector=number,EIP=uc.reg_read(ux.UC_X86_REG_EIP),regs=[uc.reg_read(getattr(ux,'UC_X86_REG_'+r.upper())) for r in GPRS]));uc.emu_stop()
        u.hook_add(UC_HOOK_INTR,interrupt);u.emu_start(0x1000,0x1000+len(raw),count=32)
        return dict(regs=[u.reg_read(getattr(ux,'UC_X86_REG_'+r.upper())) for r in GPRS],flags=u.reg_read(ux.UC_X86_REG_EFLAGS),fault=fault)
    cases=[(0,0,0),(0,0xffffffff,1),(1,0,1),(0,1,2),(0,0xffffffff,7),(0xffffffff,0x80000000,0xffffffff),(0xffffffff,0xfffffff0,3),(0x80000000,0,0xffffffff)]
    if signed_division and not include_host_overflow:cases=cases[:-1]
    results=[]
    for high,low,divisor in cases:
        values={r:(0x13579bdf+j)&MASK for j,r in enumerate(GPRS)};values.update(eax=low,edx=high,ecx=divisor)
        x,y=execute(prefix+oldpost,values),execute(prefix+newpost,values);assert x==y,(op,values,x,y)
        results.append(dict(high=high,low=low,divisor=divisor,fault=x['fault']))
    return dict(op=op,old=(prefix+oldpost).hex(),new=(prefix+newpost).hex(),post_success_relation='saved_n_low = pre_divisor * quotient + remainder modulo2^32',SMT=artifact,cases=results,
        original_DIV_bytes_and_PC_identical=True,zero_and_overflow_DE_preserved=True,memory_accesses=0,production_reference_closure_not_certified=True)

def main():
    import subprocess,ctypes
    ctypes.windll.kernel32.SetErrorMode(3)
    probe=subprocess.run([sys.executable,str(Path(__file__)),'overflow-probe'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,creationflags=0x08000000)
    probe_result=dict(exit_code=probe.returncode,exit_hex=hex(probe.returncode&0xffffffff),stdout=probe.stdout.decode(errors='replace'),stderr=probe.stderr.decode(errors='replace'),scope='Unicorn host-process INT64_MIN/-1 probe; not NT4/86Box execution',passed=False,host_probe_completed=probe.returncode==0,architectural_pass=False,verdict='Host probe only; use IDIV-DE-regression.json for architectural acceptance')
    atomic_json(OUT/'division-engine-probe.json',probe_result)
    fixtures=[fixture(False),fixture(True)];rows=[];stats=[]
    for module in ['ntfs.sys','ntoskrnl.exe','up-win32k.sys','gdi32.dll']:
        path=ROOT/'maxperf-v30/revision2/profile386/full'/module;raw=path.read_bytes();p,d,protected,reach=decode_lite(raw);count=0
        for at,(_,mn,args) in d.ins.items():
            if mn not in ['div','idiv'] or at not in reach:continue
            count+=1;post=[];pc=at+d.ins[at][0]
            for _ in range(12):
                if pc not in d or pc in protected:break
                i=d[pc]
                try:pure(bytes(i.bytes))
                except (ValueError,z.Z3Exception):break
                post.append(dict(rva=pc,bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str));pc+=i.size
            if any('imul' in q['asm'] or 'lea' in q['asm'] for q in post):rows.append(dict(module=module,source_sha256=core.sha(raw),division_rva=at,operation=mn,operand=args,post=post,
                status='Discovery only: saved dividend/divisor SSA versions and every CFG entry not yet proved',division_preserved=True,approved=False))
        stats.append(dict(module=module,rooted_DIV_IDIV=count))
    atomic_json(OUT/'division-relations.json',dict(passed=True,fixtures=fixtures,local_discovery=rows,statistics=stats,division_removed=0,OS_integrations=0,independent_engine_extreme_overflow_probe=probe_result,
        success_relation_is_an_architectural_DIV_contract_not_a_guessed_entry_precondition=True))
    print('Regular DIV/IDIV fixtures passed; extreme host probe is not an architectural pass; discoveries',len(rows),flush=True)
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='overflow-probe':
        import ctypes
        ctypes.windll.kernel32.SetErrorMode(3);print('Isolated Unicorn signed INT64_MIN/-1 overflow probe',flush=True);fixture(True,True)
    else:main()
