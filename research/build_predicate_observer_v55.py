"""Rebuild one private CPU object; shared build inputs and guests are read-only."""
from v55_common import *
import build_rva_profiler_v32 as builder
import re,subprocess

def main():
    budget(30_000_000)
    original=ROOT/'performance-v50/observer-r1';dest=OUT/'aggregate-observer-r2'
    dest.mkdir(parents=True,exist_ok=True)
    for name in ['nt4_profile_v32.h','v49_observer.h','v50_debit.h','v50_observer.h']:
        put(dest/name,(original/name).read_bytes())
    put(dest/'v55_aggregate.h',(ROOT/'v55_aggregate_r2.h').read_bytes())
    source=(original/'386.c').read_text()
    old='#include "v50_observer.h"';assert source.count(old)==1
    source=source.replace(old,old+'\n#include "v55_aggregate.h"')
    old='v49_begin(nt4_p32_pc,nt4_p32_cr3,opcode);';assert source.count(old)==1
    source=source.replace(old,old+'v55_begin(nt4_p32_pc,nt4_p32_cr3);')
    old='v49_dispatch_done(v43_before_cycles-cycles,cpu_state.abrt);';assert source.count(old)==1
    source=source.replace(old,old+'v55_dispatch_done(v43_before_cycles-cycles,cpu_state.abrt);')
    old='cpu_bus_retire(ins_cycles, ins_tsc);v49_commit();';assert source.count(old)==1
    source=source.replace(old,old+'v55_commit();')
    put(dest/'386.c',source.encode())
    lines=(builder.BUILD/'build.ninja').read_text().splitlines();cache=(builder.BUILD/'CMakeCache.txt').read_text()
    cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip()
    cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip()
    env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    _,flags=builder.block(lines,'src/cpu/CMakeFiles/cpu.dir/386.c.obj');obj=dest/'386.c.obj'
    result=subprocess.run([cc]+builder.args(flags['DEFINES'])+builder.args(flags['FLAGS'])+builder.args(flags['INCLUDES'])+
        ['-I'+str(dest),'-c',str(dest/'386.c'),'-o',str(obj)],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'compile.log',result.stdout+result.stderr);assert result.returncode==0,result.stderr.decode(errors='replace')[-2000:]
    rsp=(original/'link.rsp').read_text();old=str(original/'386.c.obj').replace('\\','/');assert rsp.count(old)==1
    put(dest/'link.rsp',rsp.replace(old,str(obj).replace('\\','/')).encode())
    _,link=builder.block(lines,'src/86Box.exe')
    result=subprocess.run([cxx]+builder.args(link.get('FLAGS',''))+builder.args(link.get('LINK_FLAGS',''))+
        ['@'+str(dest/'link.rsp'),'-o',str(dest/'86Box.exe')],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'link.log',result.stdout+result.stderr);assert result.returncode==0,result.stderr.decode(errors='replace')[-2000:]
    emit('aggregate-observer-build-r2.json',dict(exe_sha256=sha(dest/'86Box.exe'),source_sha256=sha(dest/'386.c'),
        parent_exe_sha256=sha(original/'86Box.exe'),parent_source_sha256=sha(original/'386.c'),
        aggregate_header_sha256=sha(dest/'v55_aggregate.h'),guest_or_cycle_writes_introduced=False,
        independent_ROM_and_fixture_qualification_pending=True,
        counters='Byte-attested attempted and no-abort completion at fixed PCs; phase/CPL aggregates only',
        debit_scope='Interpreter opcode body at counted PCs, may include synchronous exception delivery; not whole-call exclusive time',
        scheduler_context_epoch_IRQ_DPC_attribution_not_certified=True,
        target_cap=256,bucket_cap=4096,no_per_hit_trace=True))
    print('Aggregate observer built; independent qualification still required',flush=True)

if __name__=='__main__':main()
