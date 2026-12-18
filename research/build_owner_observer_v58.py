"""Private separate owner schema plus unchanged legacy diagnostics."""
from v58_common import *
import build_rva_profiler_v32 as builder
import re,subprocess

def main():
    assert read(OUT/'MDL-owner/host-qualification.json')['passed']and read(OUT/'MDL-identity/host-qualification.json')['passed'];budget(100_000_000)
    old=ROOT/'performance-v55/aggregate-observer-r2';dest=OUT/'MDL-owner/observer-r1';assert not dest.exists();dest.mkdir(parents=True)
    for name in ['nt4_profile_v32.h','v50_debit.h','v50_observer.h','v55_aggregate.h','386.c']:put(dest/name,(old/name).read_bytes())
    header=(old/'v49_observer.h').read_text();anchor='v49_id=p44_identify(dir);break;';assert header.count(anchor)==1
    header='#include "v58_identity_diag.h"\n#include "v58_owner_identity.h"\n'+header.replace(anchor,'v49_id=p44_identify(dir);v58_identity_capture(dir,&v49_id);v58_owner_capture(dir,&v49_id);break;')
    anchor=' fprintf(v49_out,",\\"flags_before\\"';assert header.count(anchor)==1
    header=header.replace(anchor,' v58_identity_print(v49_out);v58_owner_print(v49_out);\n'+anchor)
    put(dest/'v49_observer.h',header.encode())
    for name in ['v58_identity_diag.h','v58_owner_identity.h']:put(dest/name,(ROOT/name).read_bytes())
    lines=(builder.BUILD/'build.ninja').read_text().splitlines();cache=(builder.BUILD/'CMakeCache.txt').read_text()
    cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip()
    env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    rsp=(old/'link.rsp').read_text();prior=str(old/'386.c.obj').replace('\\','/');assert rsp.count(prior)==1
    obj=dest/'386.c.obj';rsp=rsp.replace(prior,str(obj).replace('\\','/'));put(dest/'link.rsp',rsp.encode())
    inputs=set()
    for token in builder.args(rsp):
        if token.startswith('-'):continue
        p=Path(token);p=p if p.is_absolute()else builder.BUILD/p
        if p.is_file():inputs.add(p.resolve())
    inputs.update(p.resolve()for p in(builder.SOURCE/'src/cpu').glob('*')if p.is_file()and p.suffix in ['.h','.c'])
    inputs.update([Path(cc),Path(cxx),builder.BUILD/'build.ninja',builder.BUILD/'CMakeCache.txt'])
    def snapshot():return[dict(path=str(p),bytes=p.stat().st_size,sha256=sha(p))for p in sorted(inputs)]
    before=snapshot();emit('MDL-owner/build-inputs-before.json',dict(time_UTC=utcnow(),files=before,shared_inputs_read_only=True))
    _,flags=builder.block(lines,'src/cpu/CMakeFiles/cpu.dir/386.c.obj')
    r=subprocess.run([cc]+builder.args(flags['DEFINES'])+builder.args(flags['FLAGS'])+builder.args(flags['INCLUDES'])+['-I'+str(dest),'-c',str(dest/'386.c'),'-o',str(obj)],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'compile.log',r.stdout+r.stderr);assert r.returncode==0,r.stderr.decode(errors='replace')[-2400:]
    _,link=builder.block(lines,'src/86Box.exe')
    r=subprocess.run([cxx]+builder.args(link.get('FLAGS',''))+builder.args(link.get('LINK_FLAGS',''))+['@'+str(dest/'link.rsp'),'-o',str(dest/'86Box.exe')],cwd=builder.BUILD,env=env,capture_output=True)
    put(dest/'link.log',r.stdout+r.stderr);assert r.returncode==0,r.stderr.decode(errors='replace')[-2400:]
    after=snapshot();old_hash={r['path']:r['sha256']for r in before};changed=[r for r in after if r['sha256']!=old_hash[r['path']]]
    emit('MDL-owner/build-input-stability.json',dict(time_UTC=utcnow(),passed=not changed,before_manifest_sha256=sha(OUT/'MDL-owner/build-inputs-before.json'),changed=changed,
        inputs_checked=len(before),not_a_complete_hermetic_system_library_certificate=True))
    assert not changed,'Shared input changed during build; retain unqualified EXE and review, no automatic rebuild'
    emit('MDL-owner/observer-build.json',dict(time_UTC=utcnow(),exe_sha256=sha(dest/'86Box.exe'),parent_exe_sha256=sha(old/'86Box.exe'),
        source_386_identical_to_parent=sha(dest/'386.c')==sha(old/'386.c'),legacy_identity_predicate_identical_to_parent=sha(dest/'nt4_profile_v32.h')==sha(old/'nt4_profile_v32.h'),
        legacy_diagnostic_header_sha256=sha(dest/'v58_identity_diag.h'),owner_header_sha256=sha(dest/'v58_owner_identity.h'),header_sha256=sha(dest/'v49_observer.h'),
        host_owner_qualification_sha256=sha(OUT/'MDL-owner/host-qualification.json'),NT4_native_field_binding_sha256=sha(OUT/'MDL-identity/APC-versus-owner-native-binding.json'),
        shared_build_inputs_unchanged_before_after=True,source_tree=str(builder.SOURCE),build_tree=str(builder.BUILD),
        no_shared_file_mutated=True,no_guest_memory_GPR_FLAGS_cycle_or_PTE_AD_write_introduced=True,
        raw_legacy_identity_not_overwritten=True,new_schema='NT4-owner-58',APC_execution_context_kept_separate=True,
        qualified_for_NT4_use=False,required_native_qualification=['Known legacy and owner gate fixtures including valid APC attachment','New observer only32call neutrality twin versus sealed parent'],
        old26155unqualified_events_not_reclassified=True,no_candidate_admitted_or_system_optimization=True))
    print('Separate owner observer compiled privately; legacy unchanged,shared inputs stable; native qualification pending',flush=True)

if __name__=='__main__':main()
