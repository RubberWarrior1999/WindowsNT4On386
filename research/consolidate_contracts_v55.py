"""Bound the next decisions using existing evidence; do not replay proofs."""
from v55_common import *

def main():
    rows=[]
    def add(name,status,closed,pending,counterexamples,next_test,benefit,files):
        evidence=[]
        for filename in files:
            path=ROOT/filename;assert path.exists(),filename
            evidence.append(dict(path=filename,sha256=sha(path)))
        rows.append(dict(candidate=name,status=status,closed=closed,pending=pending,
            counterexamples=counterexamples,next_decision_or_test=next_test,
            prospective_or_historical_benefit=benefit,evidence=evidence,
            admission_or_integration_inferred_from_normal_path=False))
    add('KERNEL32 Increment/Decrement/ExchangeAdd lean helpers','BOUNDED_COMPONENT_ONLY',
        ['V47 normal all-GPR/final-six-flag proofs and conditional CAS retry relations',
         'V48 owned allocation abort/repair/COW/demand-zero evidence retained'],
        ['Actual CAS bridge concurrency/linearization domain','Allocation/map epochs and all escaping aliases',
         'Arbitrary outer SEH, raw context/stack, TF/debugger observers','Failures before and after publication'],
        ['Raw helper SEH context differs; logical projection uses harness-known input',
         'Entry flags lost in general ExchangeAdd cannot be reconstructed from output',
         'Timing precision for 14/10-cycle v45-v47 delta remains insufficient'],
        'Close the bridge and specific memory/exception boundary before another replacement',
        'Historical ~140-cycle versus early reference and ~14/10-cycle lean delta are bounded component results',
        ['performance-v47/Interlocked-composition-contract-r2.json','performance-v48/recovery-analysis.json',
         'performance-v48/direct-timing-analysis.json'])
    add('Existing KERNEL32 CAS syscall bridge','ACTIVE_REFERENCE_WITH_OPEN_COMPOSITION',
        ['Exact v20 source/installed hash and private-class gate retained',
         'Permission, COW/fault resolution and failure status paths exist'],
        ['Exact post-init image binding','UP/ordinary-memory exclusions including NMI/DMA',
         'Precommit failure/publication and retry behavior','All context and lifetime dependencies'],
        ['A resident pointer snapshot is not a lifetime epoch certificate',
         'CLI does not by itself provide a generic multiprocessor bus-locked RMW'],
        'Decode active gate/worker and separate whole-call cost from dispatch, memory and external activity',
        'Avoiding #UD may matter, but no new exclusive saving is established',
        ['kernel-386-v20/cas.json','performance-v48/contracts/library.json'])
    add('SHELL32 AddRef seven-byte native replacement','UNCONDITIONAL_REPLACEMENT_REJECTED',
        ['Normal event and endpoint relation','Measured private component saving ~1260 model cycles',
         'Owned legitimate object lifecycle observations retained'],
        ['Exclude faults/protection changes over actual object generations or establish equivalent recovery',
         'Stack writes, return ownership, code consumers and debugger behavior'],
        ['Guard fixture exposes different EAX, ESP, read/write class',
         'Omitting post-increment reload is invalid under concurrency',
         'Removed argument-stack write has an observable counterexample'],
        'Revisit only a materially different ownership/exception strategy; no repeated unconditional trial',
        'Historical accepted private component saving, not installed Shell speed',
        ['performance-v51/AddRef-admission-decision.json','performance-v51/AddRef-controlled-timing.json',
         'performance-v50/SEH-DESIGNS-ES.md'])
    add('CSRSRV native ADD/DEC windows','PRIVATE_CLONE_ONLY',
        ['Normal arithmetic/liveness and exact-size encoding','Private clone fault scenarios retained'],
        ['Actual CSRSS object lifetimes','Raw failure/stack/debug contexts','Indirect/code consumers'],
        ['Nine old Am386 STATUS_INVALID_LOCK_SEQUENCE cases per historical run retained'],
        'Classify actual consumer contract; do not treat improved fixture output as equivalent system failure behavior',
        'Potential elimination of assisted XADD, no complete system certificate',
        ['performance-v44/INFORME-ES.md','performance-v50/native-RMW-triage.json'])
    add('HeapLock/HeapUnlock constant-success specialization','GLOBAL_REPLACEMENT_REJECTED',
        ['Historical native lock/unlock cases and static caller catalog'],
        ['Lock state, ownership, all dynamic callers and error behavior'],
        ['Returning success without synchronization is not an Interlocked/heap contract'],
        'Retain original synchronization; examine exact real call paths only if a new property can be closed',
        'No eligible unconditional saving', ['performance-v44/INFORME-ES.md'])
    add('GDI32 owner lock CAS','CAS_REFERENCE_RETAINED',
        ['Bounded owner protocol and generation observations'],
        ['All map/allocation epochs and contention histories','Necessary caller/observer consumers'],
        ['A prior zero load cannot justify a plain store; another owner may intervene'],
        'Keep CAS and release; no load/store shortcut',
        'No admitted synchronization reduction', ['performance-v49/consumer-static-contracts.json'])
    add('GDI32 PolyTextOutW arithmetic rewrite','REPRESENTATION_ALIAS_COUNTEREXAMPLE',
        ['Local all-GPR/final-flag relation and inherited normal/debug/owned-fault results'],
        ['Necessary generated/copied code consumers','Domain with same consumed logical text',
         'Callbacks, code-data alias and memory recovery'],
        ['Valid aligned lpstr reads modified bytes and changes 100 pixels'],
        'Secondary; no unconditional in-place adoption',
        'Historical local component result, no admitted general API speedup',
        ['performance-v52/admission-matrix.json'])
    for site in ['1b14a','1b17c']:
        d=read(ROOT/f'performance-v54/individual-admission-{site}-r2.json')
        add('DDRAW '+site.upper(),'SECONDARY_NOT_ADMITTED',d['closed'],d['pending'],
            ['Individual API trial failed predeclared precision; retained native protection error 87 and ignored LPSURFACE'],
            'Preserve; do not repeat campaigns or make DDRAW the primary task',
            'Historical combined ~36 cycles only for isolated raster component',
            [f'performance-v54/individual-admission-{site}-r2.json'])
    emit('consolidated-open-contracts.json',dict(version='NT4 R53 contracts / V55 research queue',
        candidates=rows,total=len(rows),no_historical_proof_or_timing_replayed=True,
        contract_layers=['mathematics','static CFG/relocation/consumers','actual CPU',
            'memory ownership/residency/epochs','atomicity/concurrency/order','fault/SEH/debug','integration/stability'],
        new_primary_obligations=['Exact native/assisted/post-init export routes',
            'Bridge precommit boundary and publication','Real OS frequencies and conservatively attributed cost',
            'Actual NT4 memory-manager/MDL applicability, no imported layout assumptions']))
    print('Consolidated',len(rows),'candidate families, with negatives and explicit next decisions',flush=True)

if __name__=='__main__':main()
