"""Prepare an unqualified future RO observer for precise remaining domain gaps."""
from v57_common import *
import build_rva_profiler_v32 as builder
import re,subprocess


def main():
    budget(80_000_000)
    old=OUT/'context-observer-r1';dest=OUT/'context-domain-observer-r1';dest.mkdir(exist_ok=True)
    header=(old/'v57_context.h').read_text()
    assert header.count('segments[21]')==2
    header=header.replace('segments[21]','segments[28]')
    header=header.replace('NT4-v57-entry-context-1','NT4-v57-domain-context-1')
    assert header.count('j<21;j++)fprintf')==1
    header=header.replace('j<21;j++)fprintf','j<28;j++)fprintf')
    header=header.replace('\\"segments\\"','\\"segments_and_TR\\"')
    anchor='V57_CACHE(0,ss);V57_CACHE(7,ds);V57_CACHE(14,es);'
    assert header.count(anchor)==1
    header=header.replace(anchor,anchor+'segments[21]=tr.seg;segments[22]=tr.base;segments[23]=tr.limit;segments[24]=tr.limit_low;segments[25]=tr.limit_high;segments[26]=tr.access;segments[27]=tr.ar_high;')
    anchor='if(cr0&0x80000000U)properties|=4096;'
    assert header.count(anchor)==1
    header=header.replace(anchor,anchor+'if(!(ESP&3))properties|=8192;if(ESP>=180U&&ESP<=0xffffffc8U)properties|=16384;if(argok&&ctxok&&context[3]==args[2]+32U)properties|=32768;')
    put(dest/'v57_context_domain.h',header.encode())
    source=(old/'386.c').read_text();anchor='#include "v57_context.h"';assert source.count(anchor)==1
    source=source.replace(anchor,'#include "v57_context_domain.h"');put(dest/'386.c',source.encode())
    for name in ['nt4_profile_v32.h','v49_observer.h','v50_debit.h','v50_observer.h','v55_aggregate.h']:put(dest/name,(old/name).read_bytes())
    lines=(builder.BUILD/'build.ninja').read_text().splitlines();cache=(builder.BUILD/'CMakeCache.txt').read_text()
    cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip()
    env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    _,flags=builder.block(lines,'src/cpu/CMakeFiles/cpu.dir/386.c.obj');obj=dest/'386.c.obj'
    result=subprocess.run([cc]+builder.args(flags['DEFINES'])+builder.args(flags['FLAGS'])+builder.args(flags['INCLUDES'])+['-I'+str(dest),'-c',str(dest/'386.c'),'-o',str(obj)],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'compile.log',result.stdout+result.stderr);assert result.returncode==0,result.stderr.decode(errors='replace')[-2000:]
    rsp=(old/'link.rsp').read_text();previous=str(old/'386.c.obj').replace('\\','/');assert rsp.count(previous)==1
    rsp=rsp.replace(previous,str(obj).replace('\\','/'));put(dest/'link.rsp',rsp.encode())
    _,link=builder.block(lines,'src/86Box.exe')
    result=subprocess.run([cxx]+builder.args(link.get('FLAGS',''))+builder.args(link.get('LINK_FLAGS',''))+['@'+str(dest/'link.rsp'),'-o',str(dest/'86Box.exe')],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'link.log',result.stdout+result.stderr);assert result.returncode==0,result.stderr.decode(errors='replace')[-2000:]
    emit('context-domain-observer-build.json',dict(time_UTC=utcnow(),exe_sha256=sha(dest/'86Box.exe'),
        source_sha256=sha(dest/'386.c'),header_sha256=sha(dest/'v57_context_domain.h'),parent_exe_sha256=sha(old/'86Box.exe'),
        qualified_for_any_guest_use=False,no_coordinator_or_guest_started=True,
        old_qualified_observer_and_sources_unchanged=True,shared_build_files_read_only=True,
        only_new_host_observations=['Actual cached TR selector/base/limits/access','Per-hit ESP DWORD alignment','Per-hit no-wrap live stack/source interval','Per-hit SavedESP=context+32 invariant'],
        existing_segment_checks_still_only_SS_DS_ES=True,new_format='NT4-v57-domain-context-1',
        new_segment_vector='21 SS/DS/ES fields plus7 cachedTR fields, distinct field name segments_and_TR',
        no_new_guest_read_address_added_and_no_guest_GPR_FLAGS_RAM_or_cycle_counter_write=True,
        caveat='No runtime neutrality, hidden-TR calibration or actual NT4 distribution established until qualification and a justified new observation cohort',
        required_next_qualification=['Owned LTR fixture with known cached TSS base and deliberately changed GDT descriptor after LTR, so cache is distinguished from current descriptor bytes',
            'Distinct SS/DS/ES fixture under new observer, compare sealed accepted architectural outcome',
            'Same accepted32-call ROM under new observer only, compare architectural rows/RAM and exact model cycles to sealed parent; do not replay384sample campaign'],
        future_NT4_use_requires_all_qualification_pass=True,no_new_NMI_delivery_certificate=True,
        current_201497_old_hits_not_retroactively_qualified_for_new_properties=True,
        no_system_candidate_admission=True))
    print('Future domain observer compiled privately; UNQUALIFIED, not executed. CachedTR/per-hit alignment/no-wrap/SavedESP would fill explicit observation gaps.',flush=True)


if __name__=='__main__':main()
