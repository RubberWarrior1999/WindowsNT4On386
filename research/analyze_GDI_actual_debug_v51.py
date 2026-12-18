from v51_common import *
import prove_GDI_independent_v51 as model
import z3

def main():
    name=sys.argv[1];folder=OUT/name;path=folder/'V51DBG.BIN'
    words=struct.unpack('<16384I',path.read_bytes());assert words[0]==0x51dbda7a
    rows=[words[64+32*i:96+32*i]for i in range(words[1])];base=words[6]
    cases=[];problems=[]
    for case in range(4):
        for arm in range(2):
            group=[r for r in rows if r[1]==case and r[2]==arm]
            entry=[r for r in group if r[0]==1];steps=[r for r in group if r[0]==2];finish=[r for r in group if r[0]==3]
            item=dict(case=case,arm=arm,breakpoints=len(entry),steps=len(steps),finished=bool(finish))
            if len(entry)==1 and len(finish)==1:
                initial=dict(zip(model.REGS,[z3.BitVecVal(v,32)for v in entry[0][8:16]]))
                flags={key:z3.BoolVal(bool(entry[0][16]&(1<<bit)))for key,bit in zip(model.FLAGS,[0,2,4,6,7,11])}
                state,flag_state,_=model.execute(model.NEW if arm else model.OLD,initial,flags,'observed')
                expected_regs={k:z3.simplify(v).as_long()for k,v in state.items()}
                expected_flags=sum((1<<bit)if z3.is_true(z3.simplify(flag_state[key]))else 0 for key,bit in zip(model.FLAGS,[0,2,4,6,7,11]))
                expected_ends=[3,5,9,11]if arm else[2,5,7,9,11]
                PCs=[r[4]-base for r in steps]
                endpoint=steps[-1]if steps else None
                actual_regs=dict(zip(model.REGS,endpoint[8:16]))if endpoint else None
                item.update(entry_registers={k:v.as_long()for k,v in initial.items()},entry_flags=entry[0][16],
                    observed_offsets=PCs,expected_offsets=expected_ends,
                    expected_final_GPR=expected_regs,actual_final_GPR=actual_regs,
                    final_GPR_match=actual_regs==expected_regs,
                    expected_six_flags=expected_flags,actual_six_flags=(endpoint[16]&0x8d5)if endpoint else None,
                    arithmetic_flags_match=bool(endpoint and endpoint[16]&0x8d5==expected_flags),
                    returned=finish[0][3],last_error=finish[0][4],pixel_hash=finish[0][5],
                    guest_step_count=finish[0][6],guest_breakpoint_count=finish[0][7])
                item['passed']=PCs==expected_ends and item['final_GPR_match']and item['arithmetic_flags_match']and bool(item['returned'])
            else:item['passed']=False
            cases.append(item)
            if not item['passed']:problems.append(item)
    pixel_pairs=[]
    for case in range(4):
        pair=[r for r in cases if r['case']==case]
        matched=all('pixel_hash'in r for r in pair)and pair[0]['pixel_hash']==pair[1]['pixel_hash']and pair[0]['returned']==pair[1]['returned']and pair[0]['last_error']==pair[1]['last_error']
        pixel_pairs.append(dict(case=case,matched=matched))
    complete=words[3]==0x51dbd00d
    passed=complete and not words[2]and not problems and all(r['matched']for r in pixel_pairs)
    emit(name+'-actual-debug-analysis.json',dict(journal_sha256=sha(path),complete=complete,
        guest_errors=words[2],records=words[1],module_base=words[4],function=words[5],window=base,
        cases=cases,pixel_API_pairs=pixel_pairs,failures=problems,
        actual_private_DLL_function_debugger_passed=passed,
        TF_explicitly_rearmed_in_own_filter=True,kernel_SEH_or_debug_modified=False,
        model_sha256=sha(ROOT/'prove_GDI_independent_v51.py'),
        all_eight_GPR_and_six_arithmetic_flags_checked=True,
        raw_TF_RF_context_bits_not_equated_to_program_arithmetic_flags=True,
        component_debugging_not_full_code_consumer_closure=True,system_admission=False))
    print(json.dumps(dict(complete=complete,errors=words[2],cases=len(cases),failures=len(problems),steps=sum(r['steps']for r in cases),passed=passed)),flush=True)

if __name__=='__main__':main()
