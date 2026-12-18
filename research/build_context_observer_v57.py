"""One private CPU object and link; shared build tree is read-only."""
from v57_common import *
import build_rva_profiler_v32 as builder
import re,subprocess

def main():
    budget(80_000_000);original=ROOT/'performance-v55/aggregate-observer-r2';dest=OUT/'context-observer-r1';dest.mkdir(exist_ok=True)
    for name in ['nt4_profile_v32.h','v49_observer.h','v50_debit.h','v50_observer.h','v55_aggregate.h']:put(dest/name,(original/name).read_bytes())
    put(dest/'v57_context.h',(ROOT/'v57_context.h').read_bytes());source=(original/'386.c').read_text()
    anchor='#include "v55_aggregate.h"';assert source.count(anchor)==1;source=source.replace(anchor,anchor+'\n#include "v57_context.h"')
    anchor='v55_begin(nt4_p32_pc,nt4_p32_cr3);';assert source.count(anchor)==1;source=source.replace(anchor,anchor+'v57_context_begin(nt4_p32_pc,nt4_p32_cr3);')
    put(dest/'386.c',source.encode());lines=(builder.BUILD/'build.ninja').read_text().splitlines();cache=(builder.BUILD/'CMakeCache.txt').read_text()
    cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    _,flags=builder.block(lines,'src/cpu/CMakeFiles/cpu.dir/386.c.obj');obj=dest/'386.c.obj'
    result=subprocess.run([cc]+builder.args(flags['DEFINES'])+builder.args(flags['FLAGS'])+builder.args(flags['INCLUDES'])+['-I'+str(dest),'-c',str(dest/'386.c'),'-o',str(obj)],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'compile.log',result.stdout+result.stderr);assert result.returncode==0,result.stderr.decode(errors='replace')[-2500:]
    rsp=(original/'link.rsp').read_text();old=str(original/'386.c.obj').replace('\\','/');assert rsp.count(old)==1;rsp=rsp.replace(old,str(obj).replace('\\','/'));put(dest/'link.rsp',rsp.encode())
    _,link=builder.block(lines,'src/86Box.exe');result=subprocess.run([cxx]+builder.args(link.get('FLAGS',''))+builder.args(link.get('LINK_FLAGS',''))+['@'+str(dest/'link.rsp'),'-o',str(dest/'86Box.exe')],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'link.log',result.stdout+result.stderr);assert result.returncode==0,result.stderr.decode(errors='replace')[-2500:]
    emit('context-observer-build.json',dict(time_UTC=utcnow(),exe_sha256=sha(dest/'86Box.exe'),source_sha256=sha(dest/'386.c'),header_sha256=sha(dest/'v57_context.h'),
        parent_exe_sha256=sha(original/'86Box.exe'),parent_source_sha256=sha(original/'386.c'),
        shared_build_files_read_only=True,private_CPU_object_and_EXE_outputs_only=True,
        no_guest_memory_CPU_register_flags_cycle_counter_or_pagewalk_AD_write_introduced=True,
        current_segment_caches_are_observed_not_inferred_from_GDT=True,
        independent_nonflat_ROM_and_same_payload_twin_qualification_pending=True,
        default_PC=0x801f2c40,bucket_limit=2048,per_hit_trace=False,
        entry_counts_not_whole_call_times=True,no_CPU_or_kernel_candidate_admission=True))
    print('Private read-only context observer built; distinct-segment and twin neutrality qualification still pending',flush=True)

if __name__=='__main__':main()
