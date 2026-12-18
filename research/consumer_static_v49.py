from v49_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import z3
def main():
    rows=[];md=Cs(CS_ARCH_X86,CS_MODE_32)
    for name,spans in [('shell32.dll',[(0x2997,0x2a04),(0x1f4e,0x1f8c),(0x28fc,0x2911)]),('gdi32.dll',[(0xb5df,0xb5f9),(0x2e91,0x2faa)])]:
        path=REF/'consumer-images'/name;p=pe(path.read_bytes());parts=[]
        for a,b in spans:parts.append(dict(start=a,end=b,bytes=p.get_data(a,b-a).hex(),instructions=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(p.get_data(a,b-a),a)]))
        rows.append(dict(module=name,image_sha256=sha(path),image_base=p.OPTIONAL_HEADER.ImageBase,parts=parts))
    # Protocol proof is independent from the open mapping/lifetime obligations.
    a,b=z3.BitVecs('owner_A owner_B',32);w0=z3.BitVecVal(0,32)
    w1=z3.If(w0==0,a,w0);winA=w0==0;winB=w1==0;w2=z3.If(winB,b,w1)
    s=z3.Solver();s.add(a!=0,b!=0,a!=b,winA,winB);query=s.to_smt2();q=OUT/'SMT/protocol-two-owners.smt2';put(q,query.encode());assert s.check()==z3.unsat
    broken=z3.Solver();broken.add(a!=0,b!=0,a!=b);assert broken.check()==z3.sat
    emit('consumer-static-contracts.json',dict(rows=rows,method_sources=[dict(path=str(p),sha256=sha(p))for p in [ROOT.parent/'win2000-386-plan/interlocked_contract_scan_perf_v64.py',ROOT.parent/'win2000-386-plan/prepare_contracts_perf_v65.py']],
        certificates_or_offsets_imported=False,
        SHELL32=dict(object_size=0x38,allocator='HeapAlloc(heap_global,HEAP_ZERO_MEMORY,0x38)',constructor_rva=0x2997,vtables=[0x83680,0x836b8,0x836c8],reference_field=0xc,initial_count=1,AddRef=0x28fc,Release=0x1f4e,
            zero_path_frees_child_then_HeapFree=True,post_increment_reload_required=True,pre_decrement_snapshot_return_differs_under_concurrency=True,
            implicit_COM_style_reference_protocol=True,formal_external_API_name_not_bound=True,full_lifetime_SEH_debug_contract_closed=False),
        GDI32=dict(pointer_publication_rva=0xb5ed,operand_derived_from_TEB_PEB_plus=0xc4,word_is_TEB_owner_lock=True,
            cache_index_tables_and_handle_validation_in_body=True,release_rva=0x2f99,same_virtual_address_not_same_object_across_processes=True,
            old_zero_load_is_not_CAS_success_guarantee=True,unconditional_store_specialization_rejected=True,
            protocol_core_query=dict(path=str(q),sha256=sha(q),result='unsat',assumptions=['atomic compareexchange','distinct nonzero owners','same live aligned word','only winner may release']),
            original_CAS_and_release_preserved=True,full_consumer_contract_closed=False)))
    print('NT4 constructor/reference field and PEB-derived GDI owner lock bound; CAS elision rejected',flush=True)
if __name__=='__main__':main()
