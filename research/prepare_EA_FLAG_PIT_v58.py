"""New combined EA+compact-FLAGS candidate; reference controls reused logically."""
from v58_common import *


def main():
    assert read(OUT/'atomic-FLAG-merge/normal-contract.json')['passed']
    assert read(OUT/'atomic-EA-fold/normal-compositional-contract.json')['passed']
    assert read(OUT/'atomic-FLAG-merge/compact83-semantic-transfer.json')['solver_queries_replayed']==0
    source=(ROOT/'atomic_EA_PIT_v58.py').read_text()
    source=source.replace("BANK='atomic-EA-PIT'","BANK='atomic-EA-FLAG-PIT'")
    old="bodies=[(OUT/'atomic-EA-fold'/n).read_bytes()for n in ['original-selected-XADD87.bin','candidate-selected-XADD87.bin']]"
    assert source.count(old)==1
    source=source.replace(old,"bodies=[(OUT/'atomic-EA-fold/original-selected-XADD87.bin').read_bytes(),(OUT/'atomic-FLAG-merge/EA-plus-flags-compact-selected83.bin').read_bytes()]")
    source=source.replace("assert [len(b)for b in bodies]==[87,87]","assert [len(b)for b in bodies]==[87,83]")
    old='for variant in range(2):rows.append';assert source.count(old)==1
    source=source.replace(old,'for variant in [1]:rows.append')
    old='cmp dword ptr [0x80064],0;je copy_body;mov ecx,87;';assert source.count(old)==1
    source=source.replace(old,'cmp dword ptr [0x80064],0;je copy_body;mov ecx,83;')
    source=source.replace('bootstrap_seed=5818','bootstrap_seed=5834')
    source=source.replace('18byte effective-address preparation,5instructions to3; helper/CALLPC/CPU selected suffix unchanged',
        '18byte EA fold plus compact12byte FLAGS selection;87to83byte selected386unit, helper and both CALL PCs unchanged;native CPU-head JZ requires future full-PE relink')
    source=source.replace('Complete selected87byte XADD fallback at its original virtualPC plus unchanged529byte PrepareWrite',
        'Complete original87byte versus combined83byte selected XADD fallback at original virtualPC plus unchanged529byte PrepareWrite')
    source=source.replace('Atomic-EA','EA-FLAG')
    first=source.index('"""');end=source.index('"""',first+3)+3
    source=source[:first]+'"""New combined EA plus compact FLAGS selected fallback,87to83bytes.\nFour new candidate-only functional rows; then384paired timing samples.\nNo actual PE code reordering or system admission from this component bank.\n"""'+source[end:]
    put(ROOT/'EA_FLAG_PIT_v58.py',source.encode())
    analyzer=(ROOT/'analyze_atomic_EA_PIT_v58.py').read_text().replace("where='atomic-EA-PIT/'","where='atomic-EA-FLAG-PIT/'")
    assert analyzer.count('assert len(values)==8')==1
    analyzer=analyzer.replace('assert len(values)==8','assert len(values)==4').replace('Atomic-EA','EA-FLAG')
    put(ROOT/'analyze_EA_FLAG_PIT_v58.py',analyzer.encode())
    emit('atomic-EA-FLAG-PIT/derivation.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        fixture_sha256=sha(ROOT/'EA_FLAG_PIT_v58.py'),analyzer_sha256=sha(ROOT/'analyze_EA_FLAG_PIT_v58.py'),
        source_fixture_sha256=sha(ROOT/'atomic_EA_PIT_v58.py'),source_analyzer_sha256=sha(ROOT/'analyze_atomic_EA_PIT_v58.py'),
        qualification_candidate_only_rows=4,paired_timing_rows=384,reference_controls='Reuse original variant0 controls from atomic-EA-PIT qualification if native qualification passes and exact body hash matches.',
        new_comparison='Original87 versus combined EA18+compactFLAGS12 selected unit83, not sum of separately measured savings.',
        original_and_both_proven_components_retained=True,compact_body_saving=4,actual_PE_reclaimed=0,
        CPU_dispatch_head_native_target_metadata_not_tested_by_selected_only_ROM=True,
        no_CPU_PIT_OS_or_SMT_query_replay=True,no_automatic_integration=True))
    print('New combined EA+FLAGS candidate bank prepared:4candidate-only controls then384paired original87/combined83 timings; no native run',flush=True)


if __name__=='__main__':main()
