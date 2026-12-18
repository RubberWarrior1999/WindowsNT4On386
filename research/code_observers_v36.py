"""Code-as-data obligations: control-flow closure is not byte-observer closure."""
from superopt_v36 import *
from arithmetic_lite_v23 import decode_lite
import struct

def observation_gate(contract):
    required=['direct_entries_closed','indirect_entries_closed','code_reads_closed','code_copies_closed','generated_code_consumers_closed','relocations_and_fixups_closed','instruction_fetch_recovery_closed']
    return dict(eligible=all(contract.get(k) is True for k in required),missing=[k for k in required if contract.get(k) is not True])

def trace_observers(sequence,base=0):
    """Conservative straight-line pointer propagation; observations, not closure.

    A join or call clears constants. DF is unknown for REP, so both directions
    are covered. Unresolved sources are recorded, not interpreted as no reads.
    """
    values={};out=[];previous=None
    for i in sequence:
        if previous is not None and i.address!=previous:values={}
        previous=i.address+i.size;o=i.operands;mn=i.mnemonic
        if mn.startswith(('j','loop')) or mn in ['call','ret','retf']:values={};continue
        before=dict(values)
        for reg in i.regs_access()[1]:
            name=i.reg_name(reg)
            if name in FAMILIES:values.pop(FAMILIES[name][0],None)
        if mn.startswith(('rep movs','repne movs','movsb','movsw','movsd')):
            size=1 if mn.endswith('b') else 2 if mn.endswith('w') else 4;src=before.get('esi');n=before.get('ecx') if mn.startswith('rep') else 1
            out.append(dict(rva=i.address,kind='string-copy-source',start=None if src is None or n is None else (src-size*max(0,n-1)),end=None if src is None or n is None else src+size*n,count=n,DF='both directions conservatively',resolved=src is not None and n is not None))
        for n,operand in enumerate(o):
            if operand.type!=3 or mn=='lea':continue
            # Capstone read access is preferred; unknown access remains a
            # potential observation. Pure destination writes are not reads.
            if operand.access and not operand.access&1:continue
            m=operand.mem;bn=i.reg_name(m.base) if m.base else None;ix=i.reg_name(m.index) if m.index else None;seg=i.reg_name(m.segment) if m.segment else None
            resolved=(not bn or bn in before) and (not ix or ix in before) and seg not in ['fs','gs','es','ss']
            address=((before.get(bn,0)+before.get(ix,0)*m.scale+m.disp)&MASK) if resolved else None
            out.append(dict(rva=i.address,kind='explicit-memory-read',start=address,end=None if address is None else address+operand.size,segment=seg or 'default',resolved=resolved))
        if o and o[0].type==1 and o[0].size==4:
            dst=i.reg_name(o[0].reg)
            if mn=='mov' and len(o)==2:
                if o[1].type==2:values[dst]=o[1].imm&MASK
                elif o[1].type==1 and i.reg_name(o[1].reg) in before:values[dst]=before[i.reg_name(o[1].reg)]
            elif mn=='lea' and len(o)==2:
                m=o[1].mem;bn=i.reg_name(m.base) if m.base else None;ix=i.reg_name(m.index) if m.index else None
                if (not bn or bn in before) and (not ix or ix in before):values[dst]=(before.get(bn,0)+before.get(ix,0)*m.scale+m.disp)&MASK
            elif mn in ['add','sub'] and dst in before and len(o)==2 and o[1].type==2:values[dst]=(before[dst]+o[1].imm*(1 if mn=='add' else -1))&MASK
    return out

def regression():
    old=OLD;new=bytes.fromhex(VARIANTS['no_imul11']);proof=Lemmas35().prove(old,new);assert proof['proved']
    index=z.BitVec('observed_code_byte_offset',32);a=z.BitVecVal(0,8);b=z.BitVecVal(0,8)
    for n in reversed(range(len(old))):a=z.If(index==n,z.BitVecVal(old[n],8),a);b=z.If(index==n,z.BitVecVal(new[n],8),b)
    s=z.Solver();s.add(z.ULT(index,len(old)),a!=b);assert s.check()==z.sat;w=s.model().eval(index).as_long();artifact=STORE.publish(s.to_smt2().encode())
    raw=assemble('mov esi,0x401000;mov ecx,11;rep movsb',32);copies=trace_observers(instructions(raw));assert any(x['kind']=='string-copy-source' and x['start']<=0x401000<x['end'] for x in copies)
    raw2=assemble('mov esi,0x400ff0;add esi,16;mov eax,[esi+4]',32);obs=trace_observers(instructions(raw2));assert any(x['start']==0x401004 for x in obs)
    control=dict(direct_entries_closed=True,indirect_entries_closed=True);assert not observation_gate(control)['eligible']
    full={k:True for k in observation_gate({})['missing']};assert observation_gate(full)['eligible'];full['code_copies_closed']=None;assert not observation_gate(full)['eligible']
    atomic_json(OUT/'code-observer-regressions.json',dict(passed=True,instruction_endpoint_proved=proof['proved'],byte_read_and_copy_equivalence='SAT counterexample',witness_offset=w,old_byte=old[w],new_byte=new[w],SMT=artifact,copy_fixture=copies,indirect_pointer_fixture=obs,control_flow_only_not_sufficient=True,unknown_observation_closure_denies_integration=True,
        provenance='Windows 9x code-template discovery described by the user; no Windows 9x RVA or verified local artifact was supplied/imported'))

def audit():
    discoveries=json.loads((OUT/'ntvdm-discovery.json').read_text())['windows'];groups={'user32.dll':[(0x222fc,len(OLD))],'ntvdm.exe':[(r['rva'],len(bytes.fromhex(r['old']))) for r in discoveries]};results=[]
    for module,windows in groups.items():
        path=OUT/'loaded-payloads'/module
        if not path.exists():path=ROOT/'maxperf-v30/revision2/profile386/full'/module
        raw=path.read_bytes();pe,d,protected,reach=decode_lite(raw);base=pe.OPTIONAL_HEADER.ImageBase;seq=[d[a] for a in sorted(reach)];observations=trace_observers(seq)
        for at,length in windows:
            hits=[o for o in observations if o['resolved'] and o['start']<base+at+length and o['end']>base+at]
            pointers=[];relocs=[]
            for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
                for e in block.entries:
                    if e.type==3:
                        value=int.from_bytes(pe.get_data(e.rva,4),'little')
                        if base+at<=value<base+at+length:relocs.append(dict(field_rva=e.rva,target=value-base))
            for offset in range(0,len(raw)-3):
                value=struct.unpack_from('<I',raw,offset)[0]
                if base+at<=value<base+at+length:pointers.append(dict(file_offset=offset,target_rva=value-base,kind='literal address; data/code distinction unresolved'))
            results.append(dict(module=module,rva=at,length=length,source_sha256=core.sha(raw),observed_static_reads_or_copies=hits,relocated_pointers=relocs,literal_address_candidates=pointers,unresolved_memory_sources=sum(not o['resolved'] for o in observations),dynamic_code_reads_instrumented=False,dynamic_code_copies_instrumented=False,
                closure=observation_gate({}),decision='hold: absence of a bounded static hit does not close code-byte observation',scope='Rooted linear decoding with reset at direct transfers; no all-path/alias or concurrent-code-read completeness claim'))
    atomic_json(OUT/'code-byte-observers.json',dict(windows=results,template_bytes_not_reusable_without_consumer_proof=True,dynamic_generated_destinations_require_their_own_instruction_and_exception_contract=True))
    print('Code-observer gate applied to',len(results),'windows',flush=True)

if __name__=='__main__':regression();audit()
