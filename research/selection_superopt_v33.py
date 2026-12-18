"""Extend the v32 0/1 model with diagnostic/loader guards and the hot frontier."""
from superopt_v33 import *
from select_binary_v32 import solve as base_solve,controlled_problem
from fractions import Fraction
import copy

def solve33(problem):
    p=copy.deepcopy(problem);extra={}
    for r in p.get('alternatives',[])+p.get('helpers',[]):
        reasons=[]
        if not r.get('diagnostic_guard',{}).get('eligible'):reasons.append('diagnostic purpose not reviewed or protected routine')
        if not r.get('loader_contract_certified'):reasons.append('loader/fixup-aware proof and relocation/layout application not certified')
        if reasons:
            extra[r['id']]=reasons;r['functional_UNSAT']=False
    result=base_solve(p)
    result['additional_guard_rejections']=extra;result['semantic_proof_not_revoked']=True
    result['base_model']='Unmodified select_binary_v32.solve; extra guards force held rows to zero in a private problem copy'
    return result

def tests():
    p=controlled_problem()
    for r in p['alternatives']+p['helpers']:r.update(diagnostic_guard=dict(eligible=True),loader_contract_certified=True)
    normal=solve33(p);assert set(normal['selected'])=={'b','helperX'} and normal['predicted_weighted_cycles']=='700'
    bad=copy.deepcopy(p);bad['alternatives'][1]['diagnostic_guard']['eligible']=False
    r=solve33(bad);assert 'b' not in r['selected'] and not r['placements']
    bad2=copy.deepcopy(p);bad2['alternatives'][1]['loader_contract_certified']=False
    r2=solve33(bad2);assert 'b' not in r2['selected'] and not r2['placements']
    assert p['alternatives'][1]['functional_UNSAT']
    (DEST/'selection-tests.json').write_text(json.dumps(dict(passed=True,controlled_only=True,base_oracle=normal,diagnostic_rejection=r,loader_rejection=r2,input_problem_not_mutated=True),indent=2)+'\n')

def main():
    tests();timing=json.loads((DEST/'timing.json').read_text());hot=json.loads((DEST/'hot-candidates.json').read_text())
    profile=json.loads((ROOT/'superopt-v32/frequency-profile.json').read_text());targets={(t['module'],t['rva']):t for t in profile['targets']}
    problems=copy.deepcopy(json.loads((ROOT/'superopt-v32/integer-problems.json').read_text()));results=[]
    for problem in problems:
        cpu=problem['CPU'];problem['alternatives']=[a for a in problem['alternatives'] if not (a['module']=='ntoskrnl.exe' and a['start'] in [0x9f31,0xa01f])]
        for r in problem['alternatives']+problem['helpers']:r.update(diagnostic_guard=dict(eligible=False),loader_contract_certified=False)
        for row in hot:
            at=row['location'];t=targets[row['module'],at];file=ROOT/'maxperf-v30/revision2'/('profile386' if cpu=='am386-dx40' else 'profile486')/'full'/row['module'];image=file.read_bytes();digest=core.sha(image);pe=pefile.PE(data=image)
            matches=pe.get_data(at,len(bytes.fromhex(row['old']))).hex()==row['old'];valid=cpu=='am386-dx40' and t['eligible_exact_kernel_profile'] and t['profiled_payload_sha256']==digest and matches
            for n,a in enumerate(row['alternatives']):
                measured=[q for q in timing['results'] if q['CPU']==cpu and q['rva']==at and q['new']==a['new']]
                delta=min((Fraction((min(q['old_ticks'])-max(q['new_ticks']))*q['cpu_hz'],1193182*2000) for q in measured),default=Fraction(0))
                cost=dict(CPU=cpu,whole_sequence_measured=len(measured)==3,input_domain_verified=False,cycles_saved_lower_bound=str(delta),
                    controlled_input_seeds=[q['seed'] for q in measured],method='Minimum observed whole-window PIT delta across three controlled seeds; not a universal bound or a real operand-value profile')
                problem['alternatives'].append(dict(id='v33-'+hex(at)+'-'+str(n),module=row['module'],CPU=cpu,function=hex(at),source_sha256=digest,
                    audited_original_source_sha256=row['source_sha256'],start=at,end=at+len(bytes.fromhex(row['old'])),choice_group=row['module']+'-'+str(at),old=row['old'],new=a['new'],
                    functional_UNSAT=a['proof']['proved'] and a['eligible_for_relocated_value'] and matches,references_certified=False,exception_contract_certified=False,
                    native_profile_preserved=True,layout_certified=False,certified_freed_bytes=0,potential_bytes_saved=a['bytes_saved'],
                    diagnostic_guard=row['diagnostic_guard'],loader_contract_certified=False,relocation_plan=a['loader_analysis'],
                    profile=dict(kind='retired_instruction_counts' if valid else 'unbound_or_other_CPU',source_sha256=digest,runtime_bytes_verified=bool(valid),frequency=t['frequency'] if valid else 0),timing=cost))
        result=solve33(problem);assert result['optimal'] and not result['selected'] and not result['placements'];results.append(dict(CPU=cpu,result=result))
    (DEST/'integer-problems.json').write_text(json.dumps(problems,indent=2)+'\n')
    (DEST/'integer-selection.json').write_text(json.dumps(dict(results=results,real_slots_certified=0,potential_two_bytes_each_not_yet_spendable=True,OS_bytes_changed=0,
        helpers_reintegrated=0,trampolines_removed=0,dynamic_profile_not_replaced_by_static_estimates=True,previous_CPU_routes_unchanged=True),indent=2)+'\n')
    print('v33 binary selection applied: five profiles, no unproved integration',flush=True)
if __name__=='__main__':main()
