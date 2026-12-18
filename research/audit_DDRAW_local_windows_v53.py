"""Targeted follow-up: classify multiply-by-three windows in the same function."""
from v53_common import *
from prove_DDRAW_extra_v53 import addflags
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_REG,X86_OP_IMM
import z3

REGS=['eax','ecx','edx','ebx','esp','ebp','esi','edi']

def main():
    reference=REF/'consumer-images/ddraw.dll';image=pe(reference.read_bytes())
    inherited=read(PREV/'DDRAW-function-contract-r1.json')
    accepted=read(OUT/'DDRAW-extra-1B14A-proof.json')
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    cfg={r['rva']:r for r in inherited['instructions']};rows=[];queries={}
    for site in sorted(cfg):
        first=list(md.disasm(image.get_data(site,16),site))[0]
        if first.mnemonic!='imul' or len(first.operands)!=3:continue
        dst,src,imm=first.operands
        if dst.type!=X86_OP_REG or src.type!=X86_OP_REG or imm.type!=X86_OP_IMM or imm.imm!=3:continue
        name=first.reg_name(dst.reg)
        if name!=first.reg_name(src.reg) or name not in REGS or dst.size!=4:continue
        row=dict(RVA=site,register=name,current_dynamic_candidate=site in [0x1b14a,0x1b17c])
        reg=REGS.index(name)
        if reg in [4,5]:
            row.update(status='DEFERRED',reason='An equal-length self-scaled LEA is not available with this encoding.');rows.append(row);continue
        new=bytes([0x8d,(reg<<3)|4,0x40|(reg<<3)|reg])
        assert first.size==3
        prefix=[];at=site+3;reason=None
        for step in range(4):
            if at not in cfg:reason='No preserved CFG instruction at the next boundary';break
            op=list(md.disasm(bytes.fromhex(cfg[at]['bytes']),at))[0]
            if op.mnemonic not in ['imul','add']:
                reason='No complete arithmetic flag overwrite before '+op.mnemonic+' '+op.op_str;break
            if any(o.type not in [X86_OP_REG,X86_OP_IMM] for o in op.operands):
                reason='A data/stack memory access occurs before the complete flag frontier: '+op.mnemonic+' '+op.op_str;break
            if any(o.type==X86_OP_REG and (op.reg_name(o.reg) not in REGS or o.size!=4) for o in op.operands):
                reason='Unsupported register width';break
            if len(op.operands)!=2 or op.operands[0].type!=X86_OP_REG:
                reason='Unsupported arithmetic shape';break
            prefix.append(op);at+=op.size
            if op.mnemonic=='add':break
        if not prefix or prefix[-1].mnemonic!='add' or reason:
            row.update(status='DEFERRED',reason=reason or 'No final ADD in the bounded register-only prefix');rows.append(row);continue
        old=image.get_data(site,at-site);replacement=new+old[3:]
        overlapping=[e.rva for block in image.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type and site<=e.rva<site+3]
        assert not overlapping
        interior=[]
        for entry in cfg.values():
            interior.extend(dict(source=entry['rva'],target=target) for target in entry['successors'] if site<target<site+3)
        assert not interior
        if old.hex()==accepted['old'] and replacement.hex()==accepted['new']:
            proof=dict(result='unsat',reused_existing_proof=True,query_sha256=accepted['query_sha256'],query_path=accepted['query_path'])
        else:
            initial={r:z3.BitVec('entry_'+r.upper(),32) for r in REGS}
            original=initial.copy();alternative=initial.copy()
            original[name]=initial[name]*3;alternative[name]=initial[name]+(initial[name]<<1)
            final_flags=[]
            for state in [original,alternative]:
                for op in prefix:
                    target=op.reg_name(op.operands[0].reg);a=state[target];operand=op.operands[1]
                    b=state[op.reg_name(operand.reg)] if operand.type==X86_OP_REG else z3.BitVecVal(operand.imm&0xffffffff,32)
                    if op.mnemonic=='imul':state[target]=a*b
                    else:state[target]=a+b;flags=addflags(a,b)
                final_flags.append(flags)
            mismatches=[original[r]!=alternative[r] for r in REGS]+[a!=b for a,b in zip(*final_flags)]
            solver=z3.Solver();solver.add(z3.Or(*mismatches));query=solver.to_smt2().encode();digest=hashlib.sha256(query).hexdigest()
            path=OUT/'SMT/DDRAW-local-expansion'/ (digest+'.smt2');put(path,query)
            if digest not in queries:queries[digest]=str(solver.check())
            assert queries[digest]=='unsat'
            proof=dict(result=queries[digest],reused_existing_proof=False,reused_equivalent_query_within_audit=digest in [r.get('proof',{}).get('query_sha256') for r in rows],query_sha256=digest,query_path=str(path))
        row.update(status='LOCAL_ARITHMETIC_PROVED',old=old.hex(),new=replacement.hex(),
            bytes_changed=3,length_unchanged=True,frontier=at,
            instruction_boundaries=[o.address+o.size-site for o in [first]+prefix],
            no_data_or_stack_access_in_window=True,all_256_GPR_bits_and_six_final_flags=True,
            proof=proof,overlapping_relocations=overlapping,known_CFG_ingress_into_changed_instruction_interior=interior,
            new_system_admission=False,dynamic_testing_required_before_any_new_candidate_use=not row['current_dynamic_candidate'])
        rows.append(row)
    assert len(rows)==32
    proved=[r for r in rows if r['status']=='LOCAL_ARITHMETIC_PROVED']
    emit('DDRAW-local-expansion-audit.json',dict(source_sha256=sha(reference),
        scope='Only the preserved 0x1B00C function, not a new module-wide instruction inventory',
        sites_reviewed=len(rows),local_windows_proved=len(proved),deferred=len(rows)-len(proved),rows=rows,
        existing_1B14A_proof_reused_when_bytes_identical=True,
        current_dynamic_candidates=[0x1b14a,0x1b17c],new_candidate_images_written=False,
        global_code_consumer_exclusion_not_inferred=True,undefined_flags_not_assumed_equal=True,
        per_site_callers_debugging_exceptions_and_runtime_coverage_still_required=True,
        system_integration=False,system_admission_not_implied=True))
    print('Targeted function audit:',len(proved),'register-only local windows proved;',len(rows)-len(proved),'deferred; no new runtime patch installed',flush=True)

if __name__=='__main__':main()
