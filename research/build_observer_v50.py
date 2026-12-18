"""Build passive v50 debit partition and six-flag capture into a private EXE."""
from v50_common import *
import build_rva_profiler_v32 as builder
import re
import subprocess


def main():
    dest=OUT/'observer-r1';dest.mkdir(parents=True,exist_ok=True)
    for name in ['nt4_profile_v32.h','v49_observer.h']:
        raw=(PREV/'observer-r2'/name).read_bytes()
        if name=='v49_observer.h':
            text=raw.decode()
            text='static uint32_t v50_flags_before,v50_flags_after;\n'+text
            text=text.replace('v49_regs(v49_regs0);','v49_regs(v49_regs0);v50_flags_before=v50_read_flags();')
            text=text.replace('if(v49_event>=0)v49_regs(v49_regs1);','if(v49_event>=0){v49_regs(v49_regs1);v50_flags_after=v50_read_flags();}')
            text=text.replace('uint32_t lock=0,lp=0,lpt=0;', 'fprintf(v49_out,",\\\"flags_before\\\":%u,\\\"flags_after\\\":%u",v50_flags_before,v50_flags_after);uint32_t lock=0,lp=0,lpt=0;')
            raw=text.encode()
        put(dest/name,raw)
    for name in ['v50_debit.h','v50_observer.h']:
        put(dest/name,(ROOT/name).read_bytes())
    source=(PREV/'observer-r2/386.c').read_text()
    source=source.replace('#include "v49_observer.h"','static uint32_t v50_read_flags(void);\n#include "v49_observer.h"\n#include "v50_observer.h"')
    getter='''
static uint32_t v50_read_flags(void){
 uint32_t value=((uint32_t)cpu_state.eflags<<16)|(cpu_state.flags&~0x8d5U);
 return value|(CF_SET()?1:0)|(PF_SET()?4:0)|(AF_SET()?16:0)|(ZF_SET()?64:0)|(NF_SET()?128:0)|(VF_SET()?2048:0);
}
'''
    source=source.replace('#include "x86_flags.h"','#include "x86_flags.h"\n'+getter)
    source=source.replace('ins_tsc             = tsc;','ins_tsc             = tsc;v50_begin(cycles,tsc);')
    source=source.replace('int v43_before_cycles=cycles;','int v43_before_cycles=cycles;v50_dispatch(cycles);')
    source=source.replace('v49_dispatch_done(v43_before_cycles-cycles,cpu_state.abrt);','v50_body_end(cycles);v49_dispatch_done(v43_before_cycles-cycles,cpu_state.abrt);')
    source=source.replace('cpu_bus_retire(ins_cycles, ins_tsc);v49_commit();','cpu_bus_retire(ins_cycles, ins_tsc);v49_commit();v50_retire(cycles,tsc,v49_block,v49_active);')
    assert source.count('v50_begin(cycles,tsc);')==source.count('v50_retire(cycles,tsc,v49_block,v49_active);')==1
    put(dest/'386.c',source.encode())
    lines=(builder.BUILD/'build.ninja').read_text().splitlines();cache=(builder.BUILD/'CMakeCache.txt').read_text()
    cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip()
    cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip()
    env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    _,flags=builder.block(lines,'src/cpu/CMakeFiles/cpu.dir/386.c.obj');obj=dest/'386.c.obj'
    result=subprocess.run([cc]+builder.args(flags['DEFINES'])+builder.args(flags['FLAGS'])+builder.args(flags['INCLUDES'])+['-I'+str(dest),'-c',str(dest/'386.c'),'-o',str(obj)],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'compile.log',result.stdout+result.stderr)
    assert result.returncode==0,result.stderr.decode(errors='replace')[-3000:]
    rsp=(PREV/'observer-r2/link.rsp').read_text();old=str(PREV/'observer-r2/386.c.obj').replace('\\','/')
    assert rsp.count(old)==1
    put(dest/'link.rsp',rsp.replace(old,str(obj).replace('\\','/')).encode())
    _,link=builder.block(lines,'src/86Box.exe')
    result=subprocess.run([cxx]+builder.args(link.get('FLAGS',''))+builder.args(link.get('LINK_FLAGS',''))+['@'+str(dest/'link.rsp'),'-o',str(dest/'86Box.exe')],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'link.log',result.stdout+result.stderr)
    assert result.returncode==0,result.stderr.decode(errors='replace')[-2000:]
    flag_source=builder.SOURCE/'src/cpu/x86_flags.h'
    emit('observer-build.json',dict(exe_sha256=sha(dest/'86Box.exe'),source_sha256=sha(dest/'386.c'),
        inherited_observer_sha256=sha(PREV/'observer-r2/86Box.exe'),
        headers=[dict(path=str(dest/n),sha256=sha(dest/n))for n in ['nt4_profile_v32.h','v49_observer.h','v50_debit.h','v50_observer.h']],
        flags_getter_source=str(flag_source),flags_getter_source_sha256=sha(flag_source),
        guest_state_or_cycles_written=False,flags_rebuild_called_by_observer=False,
        independent_qualification_pending=True,IRQ_DPC_and_effective_scheduler_coverage=False,
        compiled_engine='accurate 386 interpreter only; not the 486 engine or JIT'))
    print('v50 passive observer built; qualification required before using measurements',flush=True)


if __name__=='__main__':main()
