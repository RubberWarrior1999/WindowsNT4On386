from v57_common import *
import ast,subprocess


def main():
    source=(ROOT/'context_observer_calibration_v57.py').read_text()
    source=source.replace('context-observer-calibration','context-domain-calibration').replace('context-observer-build.json','context-domain-observer-build.json').replace('context-observer-r1','context-domain-observer-r1')
    anchor='mov ax,24;mov ds,ax;mov ax,32;mov es,ax;mov ax,40;mov ss,ax;'
    assert source.count(anchor)==1
    setup='xor eax,eax;mov edi,0x72000;mov ecx,26;rep stosd;mov ax,48;ltr ax;mov word ptr [0x1e032],0x3000;mov word ptr [0x1e030],0x7f;'
    source=source.replace(anchor,setup+anchor)
    anchor='payload.extend(gdt)';assert source.count(anchor)==1
    source=source.replace(anchor,"gdt.extend(struct.pack('<HHBBBB',0x67,0x2000,7,0x89,0,0));payload.extend(gdt)")
    put(ROOT/'domain_observer_calibration_v57.py',source.encode())
    result=subprocess.run([sys.executable,'-B','domain_observer_calibration_v57.py','build'],cwd=ROOT,capture_output=True)
    put(OUT/'context-domain-calibration/build.txt',result.stdout+result.stderr);assert result.returncode==0,result.stderr.decode(errors='replace')
    source=(ROOT/'analyze_context_observer_calibration_v57.py').read_text().replace('context-observer-calibration','context-domain-calibration').replace('context-observer-build.json','context-domain-observer-build.json')
    source=source.replace("['segments']","['segments_and_TR']").replace('dict(segments=[0]*21','dict(segments_and_TR=[0]*28')
    source=source.replace("b['properties']==4031","b['properties']==4031+24576").replace("b['properties']==8183","b['properties']==8183+24576")
    anchor="detail=dict(properties=b['properties'],segments=b['segments_and_TR'],first_example=b['first_example'])"
    assert source.count(anchor)==1
    source=source.replace(anchor,"checks['cached_TR']=b['segments_and_TR'][21:24]==[48,0x72000,0x67]\n            data=(f/'reports/rom/guest-ram.bin').read_bytes();desc=data[0x1e030:0x1e038]\n            checks['GDT_differs_from_cache']=int.from_bytes(desc[:2],'little')==0x7f and int.from_bytes(desc[2:4],'little')==0x3000 and desc[4]==7\n            "+anchor)
    source=source.replace("checks['observer_hash']=", "checks['new_format']=probe['format']=='NT4-v57-domain-context-1';checks['observer_hash']=")
    put(ROOT/'analyze_domain_observer_calibration_v57.py',source.encode())
    source=(ROOT/'run_guest_context_v57.py').read_text().replace('context-observer-calibration','context-domain-calibration').replace('context-observer-build.json','context-domain-observer-build.json').replace('context-observer-r1','context-domain-observer-r1')
    put(ROOT/'run_guest_domain_context_v57.py',source.encode())
    source=(ROOT/'analyze_context_profile_v57.py').read_text().replace('context-observer-build.json','context-domain-observer-build.json').replace('context-profile-predeclared.json','context-domain-profile-predeclared.json').replace("b['segments']","b['segments_and_TR']").replace('required=0x17ff','required=0xffff').replace("segment_order=['SS','DS','ES']","segment_order=['SS','DS','ES','TR']")
    anchor="checks['probe_integrity']=probe['byte_mismatch']"
    assert source.count(anchor)==1
    source=source.replace(anchor,"checks['new_format']=probe['format']=='NT4-v57-domain-context-1'and probe['hits']>0;"+anchor)
    put(ROOT/'analyze_domain_context_profile_v57.py',source.encode())
    original=read(OUT/'context-profile-predeclared.json')
    emit('context-domain-profile-predeclared.json',dict(time_UTC=utcnow(),original_protocol_sha256=sha(OUT/'context-profile-predeclared.json'),
        original_guest_exe_and_functional_criteria_unchanged=True,
        new_observation_question='Actual cachedTR and per-hit alignment/no-wrap/SavedESP predicates absent from old profile; justified new reference cohort under independently qualified new observer',
        prior201497hits_not_retroactively_relabelled=True,latest_start_UTC='2026-12-11T00:37:50+00:00',
        observer_build_sha256=sha(OUT/'context-domain-observer-build.json'),
        nonflat_LTR_same_fixture_qualifies_distinct_segments_and_hiddenTR=True,
        LTR_selector=48,cached_TR_base=0x72000,cached_TR_limit=0x67,modified_GDT_base=0x73000,modified_GDT_limit=0x7f,
        new_domain_property_mask=65535,no_candidate_loaded_no_NMI_injection=True))
    for path in ['domain_observer_calibration_v57.py','analyze_domain_observer_calibration_v57.py','run_guest_domain_context_v57.py','analyze_domain_context_profile_v57.py']:ast.parse((ROOT/path).read_text())
    print('New domain calibration/profile sources prepared; LTR hidden cache differs from modified GDT; no guest yet',flush=True)


if __name__=='__main__':main()
