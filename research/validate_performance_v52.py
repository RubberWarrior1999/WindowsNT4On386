"""Validate the evidence package while keeping admission distinct from integrity."""
from v52_common import *
import zipfile
def main():
    before=read(OUT/'preservation-before.json');after=read(OUT/'preservation-after.json')
    assert before==after and before['passed']and before['protected_paths']==19259
    assert not(OUT/'active-vm.lock').exists()
    assert not list(OUT.rglob('*.publishing'))and not list(OUT.rglob('*.dedup-link'))
    census=read(OUT/'GDI-indirect-classification-r1.json');assert sum(census['categories'].values())==845
    assert read(OUT/'GDI-IAT-export-resolution.json')['sites_resolved']==730
    refinement=read(OUT/'GDI-entry-refinement-r1.json')
    assert len(refinement['readonly_switches'])==8 and all(r['finite_targets_exclude_window']for r in refinement['readonly_switches'])
    alias=read(OUT/'GDI-alias-data-r2-analysis.json')
    assert alias['passed']and len(alias['rows'])==15 and alias['font_faces'][0]=='Lucida Sans Unicode'
    assert alias['fonts'][0]['old_vs_new_alias_different_pixels']==100
    assert all(r['new_execution_with_old_copied_data_equals_old_execution']for r in alias['fonts'])
    assert sha(OUT/'GDI-alias-data386-r2/V52PIX.BIN')==alias['pixel_file_sha256']
    negative=read(OUT/'GDI-alias-data-r1-classification.json');assert not negative['candidate_counterexample']and negative['fixture_error']
    assert negative['alias_calls_rejected_both_arms']==6 and negative['copied_controls_accepted']==9
    dd=read(OUT/'DDRAW-function-contract-r1.json');assert dd['reachable_instructions']==732 and dd['local_composition_closed']and not dd['system_admitted']
    probe=read(OUT/'DDRAW-interface486-analysis.json');assert probe['passed']and probe['IDirectDraw4_HRESULT']=='0x80004002'
    assert probe['actual_original_game_QueryInterface_HRESULT_not_directly_captured']
    assert read(OUT/'Street-provider-correspondence.json')['provider_identical_to_486_probe']
    checkpoints=[]
    for name in ['GDI-alias-data386-r1','GDI-alias-data386-r2','DDRAW-interface486-r1']:
        r=read(OUT/(name+'-compact-checkpoint.json'));path=ROOT/r['archive']
        assert r['passed']and r['full_stream_reconstruction_SHA256_verified']and sha(path)==r['archive_sha256']
        with zipfile.ZipFile(path)as z:assert z.testzip()is None
        checkpoints.append(dict(cohort=name,archive_sha256=sha(path),bytes=path.stat().st_size))
    for lab in ['GDI-alias-data-lab-r1','GDI-alias-data-lab-r2','DDRAW-interface-lab-r1']:
        build=read(OUT/lab/'build.json');assert sha(build['source'])==build['source_sha256']
        assert sha(OUT/lab/'U43LAB.EXE')==build['exe_sha256']==sha(OUT/lab/'U40LOAD.EXE')
        assert os.path.samefile(OUT/lab/'U43LAB.EXE',OUT/lab/'U40LOAD.EXE')
    for record in read(OUT/'lossless-compaction.json')['compression']:
        assert sha(ROOT/record['path'])==record['sha256']
    last=read(OUT/'final-lossless-compaction.json');assert sha(ROOT/last['capture'])==last['capture_sha256']
    matrix=read(OUT/'admission-matrix.json');assert not matrix['system']['new_optimization_admitted']and not matrix['system']['new_optimization_integrated']
    storage=read(OUT/'storage-closure-analysis.json');assert storage['combined_conservative_growth_bound']<10_000_000_000
    assert storage['minimum_observed_SSD_free']>35_000_000_000 and storage['working_RAW_disk_sets']==1
    report=(OUT/'INFORME-ES.md').read_text(encoding='utf-8');assert all(('## '+str(n)+'.')in report for n in range(1,11))
    result=dict(passed=True,scope='Evidence coherence, preserved inputs, measured output integrity and checkpoint CRC/SHA; not system optimization admission',
      inherited_protected_paths=19259,classified_GDI_indirect_sites=845,valid_alias_calls=15,
      valid_alias_changed_pixels=100,old_invalid_fixture_preserved=True,DDRAW_reachable_instructions=732,
      installed_provider_IDirectDraw4_HRESULT='0x80004002',actual_game_HRESULT_not_directly_observed=True,
      compact_checkpoints=checkpoints,hardlinked_lab_binary_pairs=3,
      new_optimization_admitted=False,new_system_integration=False,new_API_performance_claim=False,
      combined_growth_with_prior_v51_peak_below_10GB=True,all_ten_requested_report_answers_present=True)
    emit('validation.json',result);print('V52 evidence validation PASS; optimization admission remains BLOCKED',flush=True)
if __name__=='__main__':main()
