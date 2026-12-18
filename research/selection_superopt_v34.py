"""Keep the NT4 binary integer selector and measured non-dominated GDI routes."""
from superopt_v34 import *
from selection_superopt_v33 import solve33
from fractions import Fraction
import copy

def main():
    timing=json.loads((DEST/'gdi-timing.json').read_text());frequency=json.loads((DEST/'expanded-frequency-profile-r3.json').read_text())
    target=next(t for t in frequency['targets'] if t['module']=='gdi32.dll' and t['rva']==0x16d32 and t['kind']=='window-entry');assert target['frequency_eligible'] and target['hits']==64
    index=json.loads((DEST/'proof-index.json').read_text());proofs={(p['old'],p['new']):p['proof'] for p in index['pairs']}
    base=json.loads((ROOT/'superopt-v33/integer-problems.json').read_text());problems=[];results=[];fronts=[]
    for prior in base:
        cpu=prior['CPU'];problem=copy.deepcopy(prior)
        # Earlier exact workload frequencies are retained as earlier captures;
        # no counts are manufactured for the unprofiled four Windows CPUs.
        options=[]
        for code in sorted({r['new'] for r in timing['results']}):
            measured=[r for r in timing['results'] if r['CPU']==cpu and r['new']==code];assert len(measured)==5
            old=measured[0]['old'];p=proofs[old,code]
            row=dict(id='v34-gdi-'+code,module='gdi32.dll',CPU=cpu,function='PolyTextOutW@0x16d05',source_sha256=target['source_sha256'],start=0x16d32,end=0x16d32+len(bytes.fromhex(old)),choice_group='v34-gdi-polytext',old=old,new=code,
                functional_UNSAT=p['proved'],references_certified=False,exception_contract_certified=False,native_profile_preserved=True,layout_certified=False,loader_contract_certified=False,
                diagnostic_guard=dict(eligible=True,purpose='Inspected exported PolyTextOutW argument/end-pointer calculation'),certified_freed_bytes=0,potential_bytes_saved=len(bytes.fromhex(old))-len(bytes.fromhex(code)),
                profile=dict(kind='retired_instruction_counts' if cpu=='am386-dx40' else 'no_Windows_frequency_for_CPU',source_sha256=target['source_sha256'],runtime_bytes_verified=cpu=='am386-dx40',frequency=target['hits'] if cpu=='am386-dx40' else 0,
                    actual_counter_contract='successful non-aborting dispatch window entry with exact runtime bytes; not a physical retirement counter'),
                timing=dict(CPU=cpu,whole_sequence_measured=True,input_domain_verified=False,cycles_saved_lower_bound=str(min(Fraction(str(r['savings_low'])) for r in measured)),
                    scope='Observed PIT interval across five controlled operands. Not a universal or workload operand bound; Windows QPC results separate.'),
                benchmark_copy_placement_certified=True,production_layout_not_inferred_from_copy=True)
            options.append(row);problem['alternatives'].append(row)
        # Both compact9 and fused10 survive the size/cost trade-off for each CPU.
        assert {len(bytes.fromhex(r['new'])) for r in options}=={9,10}
        fronts.append(dict(CPU=cpu,retained=[dict(new=r['new'],bytes=len(bytes.fromhex(r['new'])),minimum_observed_PIT_savings=r['timing']['cycles_saved_lower_bound']) for r in options],costs_are_observed_not_universal=True))
        result=solve33(problem);assert result['optimal'] and not result['selected'] and not result['placements']
        problems.append(problem);results.append(dict(CPU=cpu,result=result))
    (DEST/'integer-problems.json').write_text(json.dumps(problems,indent=2)+'\n')
    (DEST/'integer-selection.json').write_text(json.dumps(dict(results=results,retained_frontiers=fronts,base_selector_unchanged=True,XADD_CMPXCHG_before_BSWAP=True,certified_slots=0,reclaimed_bytes=0,trampolines_removed=0,
        production_OS_bytes_changed=0,experimental_GDI_benchmark_growth=4096,earlier_ISO_and_native_routes_untouched=True),indent=2)+'\n')
    print('v34 binary selector: five CPU models; both GDI Pareto alternatives retained; no uncertified production placement',flush=True)
if __name__=='__main__':main()
