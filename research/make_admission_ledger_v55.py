"""Versioned layer decisions; no promotion from a normal theorem to system admission."""
from v55_common import *

def evidence(names):
    return [dict(path=n,sha256=sha(OUT/n))for n in names]

def main():
    ledger=read(OUT/'active-frequency-ledger.json')['rows']
    def count(label):
        matches=[r for r in ledger if label in r['labels'].split(' | ')]
        assert len(matches)==1,(label,len(matches));return dict(attempts=matches[0]['attempts'],idle_attempts=matches[0]['idle_attempts'],target=matches[0]['target'])
    specs=[
      ('SListPop','SListPop-native-UP',['native-contracts/ExInterlockedPopEntrySList-UP-normal.json']),
      ('SListPush','SListPush-native-UP',['native-contracts/ExInterlockedPushEntrySList-UP-normal.json']),
      ('Compare64','Compare64-native-UP',['native-contracts/ExInterlockedCompareExchange64-UP-normal-r3-regions.json']),
      ('AddLargeInteger','ExInterlockedAddLargeInteger',['native-contracts/ExInterlockedAddLargeInteger-UP-normal.json']),
      ('Exfi386Increment','Exfi386InterlockedIncrementLong',['native-contracts/Exfi386InterlockedIncrementLong-normal.json']),
      ('Exfi386Decrement','Exfi386InterlockedDecrementLong',['native-contracts/Exfi386InterlockedDecrementLong-normal.json']),
      ('MmSizeOfMdl','MmSizeOfMdl',['MDL/MmSizeOfMdl-full-ULONG-domain.json']),
      ('MmCreateMdl-preallocated','MmCreateMdl',['MDL/MmCreateMdl-preallocated-contract-r2-VA.json','MDL/MmCreateMdl-preallocated-independent-oracle.json'])]
    families=[]
    for name,label,proofs in specs:
        dynamic=count(label)
        families.append(dict(name=name,normal_relation='CLOSED_IN_RECORDED_DOMAIN',evidence=evidence(proofs),
            source_and_resident_binding='native-complete-CFG-extents-r3.json'if name in[s[0]for s in specs[:6]]else'MDL/active-allocation-lifetime-contracts.json',
            dynamic=dynamic,zero_observed_not_global_unreachability=dynamic['attempts']==0,
            CPU_all_fault_edges_debug_and_ownership_not_implied=True,new_system_admission=False))
    variants=[
      dict(name='CPU positive cache wrapper',normal='CLOSED_BOUNDED_GENUINE_386_DOMAIN',
           measured='60.0007 cycles saved for state1; 33.9985 cycles penalty cold, component only',
           decision='NOT_ADMITTED_UNCONDITIONALLY',blocking=['New memory-read watchpoint0->1','All cache writer/alias/publication/lifetime closure','Concrete versioned debugger consumers and fault continuity','Integrated relocation and whole-call measurement'],
           evidence=evidence(['cpu-cache/component-equivalence.json','native-components/PIT-components386-r1-analysis.json','steady-idle-impact-bound.json'])),
      dict(name='Remove redundant AddLarge stack argument reload',normal='CLOSED_ALL_GPR_DEFINED_FLAGS_AND_RESIDUAL_MEMORY_IN_DOMAIN',
           measured='3.9981 cycles and3 bytes saved, component only',decision='NOT_ADMITTED_UNCONDITIONALLY',
           blocking=['Argument read watchpoint2->1','Fault/debug/intervention and necessary consumer continuity','Interior entry and integration obligations'],
           evidence=evidence(['native-components/AddLarge-reload-opportunity.json','native-components/PIT-components386-r1-analysis.json'])),
      dict(name='LEA for AddLarge stack reservation',normal='REJECTED_FLAGS_AND_STACK_COUNTEREXAMPLES',decision='DO_NOT_BUILD',
           evidence=evidence(['native-contracts/AddLarge-LEA-live-flags-rejection.json'])),
      dict(name='SListPush scratch-register memory copy',normal='GPR_FLAGS_AND_DATA_EQUAL_RESIDUAL_STACK_DIFFERS',decision='DO_NOT_BUILD_NO_BENEFIT',
           evidence=evidence(['native-contracts/SListPush-stack-copy-alternative-rejection.json'])),
      dict(name='Scalar trampoline restore/save prefix',decision='DO_NOT_BUILD_ALREADY_BYPASSED_IN_RESIDENT_SELECTION',
           evidence=evidence(['resident-scalar-Interlocked-selection.json'])),
      dict(name='Compare64 failure-first layout',decision='DO_NOT_BUILD_NO_OBSERVED_MISMATCH_AND_UNFAVORABLE_COST',
           evidence=evidence(['selected-route-steady386-r2-predicate-analysis.json'])),
      dict(name='Aligned PFN mask classification',decision='NO_BINARY_VARIANT_FULL_EQUIVALENCE_OPEN',
           blocking=['Classification equivalence does not preserve rejection flags','Distinct page-end mask is necessary'],
           evidence=evidence(['memory-range/aligned-PFN-opportunity-contract-r2.json']))]
    emit(sys.argv[1]if len(sys.argv)>1 else'admission-ledger.json',dict(created_UTC=utcnow(),normal_original_function_families=len(families),families=families,
        variants=variants,profile='Performance-R53 unchanged; Strict unchanged',
        versioned_debug_microdifferences_require_demonstrated_continuity_not_blanket_prohibition=True,
        aggregate_histories_not_universal_atomicity_certificate=True,new_system_candidates_admitted=0,
        new_system_candidates_integrated=0,new_ISOs_promoted=0,
        original_reference_already_contains_adaptations=True,reference_presence_does_not_close_all_open_contracts=True))
    print('Admission ledger:',len(families),'normal families;',len(variants),'focused decisions;0 new system admissions')

if __name__=='__main__':main()
