"""Seal bounded research evidence; media and production eligibility stay separate."""
from v44_common import *

def main():
    assert read(OUT/'preservation-final.json')['passed'] and read(OUT/'regression-results-r2.json')['passed']
    assert read(OUT/'normal-session-analysis.json')['normal_logon_probe_passed']
    assert all(r['selected']==0 for r in read(OUT/'integer-selection-r2.json')['rows'])
    assert (OUT/'INFORME-FINAL-ES.md').exists()and (OUT/'REGENERACION-ES.md').exists()
    assert sum(r['native_fault_cases_checked']for r in read(OUT/'bounded-fault-contracts.json')['rows'])==90
    files=[p for p in ROOT.glob('*v44*')if p.is_file()]
    excluded={'.img','.iso','.vhd','.vhdx','.vmdk','.qcow','.qcow2','.pyc'}
    files +=[p for p in OUT.rglob('*')if p.is_file()and p.suffix.lower()not in excluded and '__pycache__'not in p.parts and p.name!='EVIDENCE-SEAL.json'and not p.name.endswith('.publishing')]
    rows=[dict(path=str(p.relative_to(ROOT)),size=p.stat().st_size,sha256=sha(p))for p in sorted(set(files))]
    emit('EVIDENCE-SEAL.json',dict(artifacts=rows,production_eligible=False,new_global_binary_replacements=0,experimental_component_integrations=3,KERNEL32_export_replacements=0,RAS_kernel_implementation=False,Strict_and_active_ISO_unchanged=True,test_media_included=False,known_debug_and_old_386_exception_failures_retained=True,bounded_normal_logon_probe_passed=True,full_system_stability_or_clean_shutdown_certified=False))
    assert all(sha(ROOT/r['path'])==r['sha256']for r in rows)
    print('V44 evidence sealed and verified',len(rows),'artifacts;',sum(r['size']for r in rows),'bytes',flush=True)

if __name__=='__main__':main()
