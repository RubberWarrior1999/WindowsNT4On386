"""Private diagnostic observer object/link; shared build remains read-only."""
from v58_common import *
import build_rva_profiler_v32 as builder
import re,subprocess

def main():
    assert read(OUT/'MDL-identity/host-qualification.json')['passed'];budget(90_000_000)
    old=ROOT/'performance-v55/aggregate-observer-r2';dest=OUT/'MDL-identity/observer-r1';assert not dest.exists();dest.mkdir(parents=True)
    for name in ['nt4_profile_v32.h','v50_debit.h','v50_observer.h','v55_aggregate.h','386.c']:
        put(dest/name,(old/name).read_bytes())
    header=(old/'v49_observer.h').read_text();anchor='v49_id=p44_identify(dir);break;';assert header.count(anchor)==1
    header='#include "v58_identity_diag.h"\n'+header.replace(anchor,'v49_id=p44_identify(dir);v58_identity_capture(dir,&v49_id);break;')
    anchor=' fprintf(v49_out,",\\"flags_before\\"';assert header.count(anchor)==1
    header=header.replace(anchor,' v58_identity_print(v49_out);\n'+anchor)
    put(dest/'v49_observer.h',header.encode());put(dest/'v58_identity_diag.h',(ROOT/'v58_identity_diag.h').read_bytes())
    lines=(builder.BUILD/'build.ninja').read_text().splitlines();cache=(builder.BUILD/'CMakeCache.txt').read_text()
    cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip()
    env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    _,flags=builder.block(lines,'src/cpu/CMakeFiles/cpu.dir/386.c.obj');obj=dest/'386.c.obj'
    r=subprocess.run([cc]+builder.args(flags['DEFINES'])+builder.args(flags['FLAGS'])+builder.args(flags['INCLUDES'])+['-I'+str(dest),'-c',str(dest/'386.c'),'-o',str(obj)],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'compile.log',r.stdout+r.stderr);assert r.returncode==0,r.stderr.decode(errors='replace')[-2400:]
    rsp=(old/'link.rsp').read_text();prior=str(old/'386.c.obj').replace('\\','/');assert rsp.count(prior)==1
    rsp=rsp.replace(prior,str(obj).replace('\\','/'));put(dest/'link.rsp',rsp.encode());_,link=builder.block(lines,'src/86Box.exe')
    r=subprocess.run([cxx]+builder.args(link.get('FLAGS',''))+builder.args(link.get('LINK_FLAGS',''))+['@'+str(dest/'link.rsp'),'-o',str(dest/'86Box.exe')],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'link.log',r.stdout+r.stderr);assert r.returncode==0,r.stderr.decode(errors='replace')[-2400:]
    emit('MDL-identity/observer-build.json',dict(time_UTC=utcnow(),exe_sha256=sha(dest/'86Box.exe'),parent_exe_sha256=sha(old/'86Box.exe'),
        source_386_identical_to_parent=sha(dest/'386.c')==sha(old/'386.c'),old_identity_predicate_identical_to_parent=sha(dest/'nt4_profile_v32.h')==sha(old/'nt4_profile_v32.h'),
        header_sha256=sha(dest/'v49_observer.h'),diagnostic_header_sha256=sha(dest/'v58_identity_diag.h'),
        host_qualification_sha256=sha(OUT/'MDL-identity/host-qualification.json'),shared_build_files_read_only=True,private_object_EXE_only=True,
        no_guest_memory_GPR_FLAGS_cycle_or_PTE_AD_write_introduced=True,additional_RO_reads_only_at_selected_trace_events=True,
        qualified_for_NT4_use=False,required_native_qualification=['Known synthetic NT4-shaped identity gates on386','New observer only, existing32call ROM neutrality versus sealed reference'],
        raw_candidates_do_not_change_original_identity_or_generation_acceptance=True,no_system_optimization_or_admission=True))
    print('Private identity failure-stage observer compiled; native qualification still required, no VM started',flush=True)

if __name__=='__main__':main()
