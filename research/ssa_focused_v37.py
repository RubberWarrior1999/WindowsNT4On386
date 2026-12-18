"""Additional exact synthesis, partial-register counterexamples and call CFG."""
from superopt_v37 import *
from ssa_exact_v35 import stage
from division_relations_v35 import fixture

def main():
    cache=Lemmas35();rows=[];data=json.loads((OUT/'contexts.json').read_text())
    for row in sorted(data['rows'],key=lambda r:-r['frequency']):
        island=row['stages'][0]['islands'][0];old=bytes.fromhex(island['old']);levels=[];prior=[];seen={old.hex()}
        for level in range(3):
            result=stage(old,prior,level,cache)
            novel=[a for a in result['estimated_frontier'] if a['new'] not in seen and not filler_offsets(bytes.fromhex(a['new']))]
            seen.update(a['new'] for a in result['alternatives']);prior=result['alternatives']
            result.update(novel_nofiller_frontier=len(novel),weighted_marginal_yield=len(novel)*row['frequency']/max(result['seconds'],.001),production_approved=False)
            levels.append(result)
            if not novel:break
        rows.append(dict(rva=row['rva'],frequency=row['frequency'],old=old.hex(),stages=levels))
        print('Exact joint SSA',hex(row['rva']),len(levels),flush=True)
    # Explicit regression: high halves of ESI/EDI are not zeroed by MOV SI/DI.
    s=z.BitVec('esi',32);d=z.BitVec('edi',32);narrow=z.ZeroExt(16,z.Extract(15,0,s))*16+z.ZeroExt(16,z.Extract(15,0,d));wide=s*16+d
    q=z.Solver();q.add(narrow!=wide);assert q.check()==z.sat;counter={str(k):q.model()[k].as_long() for k in q.model()};ce=STORE.publish(q.to_smt2().encode())
    bounds=z.Solver();bounds.add(z.Or(z.UGT(narrow,0x10ffef),z.ULT(narrow,0)));assert bounds.check()==z.unsat
    bounded=STORE.publish(bounds.to_smt2().encode())
    # Compare a *different*, explicitly weaker defined-flag contract. It is
    # not a proof of equivalence under the unchanged historical contract.
    old=bytes.fromhex('2500020000c1e809');new=bytes.fromhex('c1e80983e001');a,b=pure35(old),pure35(new)
    keep=sorted(set(a['flags'])-set(a['undefined']));q=z.Solver();q.set(timeout=10000)
    q.add(z.Or(*[a['regs'][r]!=b['regs'][r] for r in GPRS],*[a['flags'][f]!=b['flags'][f] for f in keep]));verdict=str(q.check());assert verdict=='unsat'
    flagproof=STORE.publish(q.to_smt2().encode())
    # Reach the non-fallthrough path after the fast RET in the 64-bit helper.
    raw=(ROOT/'superopt-v36/loaded-payloads/ntvdm.exe').read_bytes();pe,decoded,protected,reach=decode_lite(raw);queue=[0x34ef];visited=set();body=[];open_edges=[]
    while queue and len(visited)<128:
        pc=queue.pop()
        if pc in visited:continue
        visited.add(pc)
        if pc not in decoded or pc not in reach:open_edges.append(pc);continue
        i=decoded[pc];body.append(dict(rva=pc,bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str))
        if i.mnemonic.startswith('ret'):continue
        if i.mnemonic.startswith(('j','loop')):
            if i.operands[0].type==2:queue.append(i.operands[0].imm)
            else:open_edges.append(pc)
            if i.mnemonic=='jmp':continue
        if i.mnemonic=='call':open_edges.append(pc)
        queue.append(pc+i.size)
    div=[x for x in body if x['asm'].startswith(('div ','idiv '))]
    atomic_json(OUT/'focused-SSA.json',dict(rows=rows,known_bits_1940=dict(expression='ECX=zext16(SI)*16+zext16(DI); EAX=zext16(DI)',range=[0,0x10ffef],range_proof=bounded,replacing_MOVZX_with_full_register_copy_rejected=True,counterexample=counter,SMT_counterexample=ce,all_other_GPRs_and_flags_remain_obligations=True),
        alternative_flag_contract_1896=dict(old=old.hex(),new=new.hex(),status=verdict,SMT=flagproof,old_undefined=sorted(a['undefined']),new_undefined=sorted(b['undefined']),compared_flags=keep,original_strict_contract='flag-contract rejection retained',production_approved=False,blockers=['OF definedness contract differs','all callers and live flags not closed','reference/data-read closure','timing not measured']),
        helper_CFG=dict(entry=0x34ef,body=sorted(body,key=lambda q:q['rva']),unresolved=open_edges+queue,DIV_IDIV_sites=div,double_width_MUL_not_rewritten=True),
        DIV_IDIV_method_regressions=[fixture(False),fixture(True)],DIV_IDIV_production_rewrites=0,extreme_Unicorn_host_case_not_run=True,strict_contracts_unchanged=True))
if __name__=='__main__':main()
