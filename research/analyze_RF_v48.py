from v48_common import *
import zipfile,io

def main():
    plan=read(OUT/'RF-extended-plan.json');rows=[]
    for build in ['official-v6','local-reference']:
        for r in read(OUT/f'RF-extended-{build}.json')['rows']:
            cases=[]
            assert len(r['records'])==17
            for i,(c,x)in enumerate(zip(plan['cases'],r['records'])):
                assert x[2]==1
                if i in [14,15]:assert x[5]==1 and x[12]==(6 if i==14 else 0)
                if i==16:assert x[8]==1 and x[9]==0x200000 and x[11]==0x13579bdf
                rf=bool(x[0]&0x10000)
                cases.append(dict(name=c['name'],completed_RF=rf,expected=c['expected_RF'],match=None if c['expected_RF']is None else rf==bool(c['expected_RF']),fault_RF=bool(x[3 if i in [14,15]else 6]&0x10000)if i>=14 else None))
            rows.append(dict(build=build,CPU=r['CPU_requested'],dynarec=r['dynarec'],reset_EDX=r['reset_EDX'],cases=cases,exe_sha256=r['exe_sha256']))
    official=[r for r in rows if r['build']=='official-v6']
    assert all(all(c['completed_RF'] for c in r['cases'][:8])for r in official)
    emit('RF-extended-analysis.json',dict(rows=rows,official_ordinary_completion_discrepancy_confirmed=True,case_count=17,runs=6,
        official_clock_certified=False,requested_486_modes_recorded_but_JIT_entry_not_attested=True,
        POPF_interpretation_scoped_to_original_386_instruction_page=True,not_a_complete_fix=True,not_a_NT4_or_performance_run=True))
    report='''# RF completion and fault-frame reproduction — 86Box 6.0

Prepared locally; not submitted. No Windows guest is required.

Official release: [v6.0](https://github.com/86Box/86Box/releases/tag/v6.0), Windows x64 b9001, pinned tag commit 4fef696a4eead1d55a28d6ac0e5bd2864e5454da. Archive and executable hashes are in official-provenance.json. The release binary lacks the model symbols used by our private clock observer: requested CPU settings and reset EDX signatures are evidence of configuration, not a certified effective clock. Both requested 486 engine modes ran; this ROM does not attest entry into compiled blocks.

The fixture constructs an IDT, loads RF through IRETD, executes each tested body and records the flags image delivered to INT3. In the official build RF remains set after NOP, MOV, ADD, LEA, XCHG, PUSH/POP, operand-prefixed NOP and segment-prefixed MOV in all three configurations. These are successful completions. REP NOP is exploratory and excluded from the normative claim.

The [original 80386 manual §12.3](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s12_03.htm) describes RF clearing on successful ordinary instructions and RF set in saved fault frames. The official fixture separately records RF=0 in #UD, #DE and #PF frames. Its #PF handler maps the missing page and retries the same MOV exactly once, producing 0x13579bdf. INT3 is a trap; its saved image must not be treated as an automatic fault-RF test.

IRETD loads RF=1 and RF=0 correctly in the recorded cases. For POPF, the [instruction page](https://www.scs.stanford.edu/05au-cs240c/lab/i386/POPF.htm) says RF is unaffected, whereas the chapter's broad description is less precise. We report the raw results separately: official POPFD/POPF16 preserve RF; local 486 clears it. This package does not use the POPF difference alone to establish a cross-generation defect.

The local reference differs from the release: local 386 retains RF after ordinary completion but saves RF=1 on faults; local 486 clears it after ordinary completion and saves RF=1 on faults. No diagnostic change was used for NT4 timing or stability.

Reproduction: RF-extended.asm and RF-extended-payload.bin contain the custom payload, loaded at linear 0x10000 by the custom machine firmware. The machine ROMs and configurations are included. Obtain the official executable from the recorded release and supply the VGA ROM required by the configuration using your normal 86Box ROM set (not included). Run each configuration to HLT at marker 0x4800f00d; read 17 records of 16 little-endian DWORDs at 0x81000, stride64. Record offsets: 0=INT3 EFLAGS; 1=INT3 EIP; 2=count; 3=fault EFLAGS; 4=fault EIP; 5=fault count; 6=PF EFLAGS; 7=PF EIP; 8=PF count; 9=CR2; 11=EAX; 12=fault vector. The host harness is included for reproduction within this project and its existing dependencies.

Out of scope: task switches, nested debug exceptions, real hardware, full debugger behavior and a general correction. The v47 NOP-only diagnostic is not a fix for these additional cases. The original v47 package remains unchanged.
'''
    put(OUT/'RF-DEVELOPER-REPORT.md',report.encode())
    files=[OUT/n for n in ['RF-DEVELOPER-REPORT.md','RF-extended-analysis.json','RF-extended-plan.json','RF-extended.asm','RF-extended-payload.bin','RF-extended-official-v6.json','RF-extended-local-reference.json','official-provenance.json']]+[ROOT/'rf_extended_v48.py',ROOT/'analyze_RF_v48.py']
    for vm in sorted(p for p in (OUT/'RF-extended-base').iterdir() if p.is_dir()):
        files.append(vm/'86box.cfg');files.extend((vm/'roms/machines').rglob('*.bin'))
    data=io.BytesIO()
    with zipfile.ZipFile(data,'w',zipfile.ZIP_DEFLATED)as z:
        for p in files:z.writestr(str(p.relative_to(ROOT)).replace('\\','/'),p.read_bytes())
    path=OUT/'NT4-v48-RF-reproducer.zip';put(path,data.getvalue())
    emit('RF-share-package.json',dict(path=str(path),sha256=sha(path),published=False,sent=False,Windows_images_included=False,VGA_ROM_included=False,v47_package_unchanged=True))
    print('RF analysis PASS: 102 records; developer package saved locally')
if __name__=='__main__':main()
