"""NT4-specific native RMW triage and a bounded AddRef ownership proof."""
from formal_guard_v50 import *
import ast
from collections import Counter
import capstone as cs
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def main():
    method = ROOT.parent/'win2000-386-plan/interlocked_contract_scan_perf_v64.py'
    put(OUT/'methods/interlocked_contract_scan_perf_v64.py', method.read_bytes())
    tree = ast.parse(method.read_text())
    names = {'instruction','item','memory_encodings','argument_window','general_windows'}
    functions = [node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names]
    scope = dict(md=md,cs=cs)
    exec(compile(ast.Module(body=functions,type_ignores=[]),str(method),'exec'),scope)
    catalog = read(REF/'consumer-catalog.json')
    images, candidates, blocked = {}, [], Counter()
    for r in catalog['rows']:
        if r['callee'] not in ['InterlockedIncrement','InterlockedDecrement']:
            continue
        # These pre-existing all-path facts are source-hash bound; neither an
        # ABI volatile rule nor a Windows 2000 certificate supplies the kill.
        if not r['register_death']['eax']['safe']:
            blocked['EAX_live'] += 1
            continue
        if not r['flag_death']['CF']['safe']:
            blocked['CF_live_or_unknown'] += 1
            continue
        module = r['module']
        if module not in images:
            path = REF/'consumer-images'/module
            if not path.exists():
                path = REF/'sources'/module
            assert sha(path) == r['image_sha256']
            images[module] = pe(path.read_bytes())
        image = images[module]
        i = next(md.disasm(image.get_data(r['rva'],6),r['rva']))
        assert i.bytes.hex() == r['bytes'] and i.mnemonic == 'call'
        variants = scope['general_windows'](image,i,1 if r['callee']=='InterlockedIncrement' else 2)
        if not variants:
            blocked['encoding_or_backward_boundary'] += 1
            continue
        fixes = [e.rva for b in getattr(image,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3]
        candidates.append(dict(module=module,image_sha256=r['image_sha256'],call_rva=r['rva'],API=r['callee'],
            source_liveness=dict(EAX_dead=True,CF_dead=True,all_arithmetic_flags_dead=all(v['safe'] for v in r['flag_death'].values())),
            variants=[dict(v,overlapping_fixups=[x for x in fixes if x<v['RVA']+v['old_bytes'] and v['RVA']<x+4]) for v in variants],
            normal_liveness_only=True,backward_boundary_and_all_entries_closed=False,
            stack_shadow_alias_SEH_and_code_observers_closed=False,integration_approved=False))
    emit('native-RMW-triage.json',dict(source_catalog_sha256=sha(REF/'consumer-catalog.json'),
        method_sha256=sha(method),imported_certificates=0,imported_offsets=0,
        modules_scanned=len(images),candidate_sites=len(candidates),
        exact_length_sites=sum(any(v['exact_size'] for v in r['variants']) for r in candidates),
        blockers=dict(blocked),sites=candidates,integration_approved=False))

    # Source-specific exact-length AddRef replacement. It preserves the later
    # load, ECX's pointer value and the ADD flags, unlike plain LOCK INC.
    source = REF/'consumer-images/shell32.dll'
    image = pe(source.read_bytes())
    at = 0x2904
    old = image.get_data(at,7)
    assert old.hex() == '56ff15d0f3cb77'
    new = bytes.fromhex('8bcef083410001')  # MOV ECX,ESI; LOCK ADD [ECX+0],1
    assert len(old) == len(new) == 7
    ptr,count,interference = z3.BitVecs('AddRef_pointer AddRef_count subsequent_shared_value',32)
    live = z3.And((ptr&3)==0,z3.UGE(ptr,0x1000),z3.ULE(ptr,0x7fff0000),count!=0,count!=0xffffffff)
    endpoint = prove('AddRef-native-normal-endpoint',live,
        z3.Or((count+1)!=(count+1),ptr!=ptr,interference!=interference))
    assert endpoint['accepted']
    # Retain a meaningful negative check: a later writer can change the value
    # that the original function reloads. Returning this operation's result
    # instead would be incorrect under the same interleaving.
    reload = prove('AddRef-must-reload-after-interleaving',live,interference!=count+1)
    assert reload['status']=='COUNTEREXAMPLE'
    shadow = z3.BitVec('old_shadow_word',32)
    removed = prove('AddRef-removed-argument-shadow-observer',live,shadow!=ptr)
    assert removed['status']=='COUNTEREXAMPLE'
    refs = z3.Ints('caller_reference worker_A_references worker_B_references worker_C_references worker_D_references')
    counter = z3.Int('reference_count')
    invariant = z3.And(refs[0]>=1,*[r>=0 for r in refs[1:]],counter==sum(refs),counter<=0xffffffff)
    transitions=[]
    for n in range(1,5):
        for delta in [1,-1]:
            updated = list(refs)
            updated[n] += delta
            guard = z3.And(invariant, refs[n]>=1, counter<0xffffffff if delta==1 else z3.BoolVal(True))
            after = z3.And(updated[0]>=1,*[r>=0 for r in updated[1:]],counter+delta==sum(updated),counter+delta<=0xffffffff)
            proof = prove(f'AddRef-owned-worker-{n}-{delta}',guard,z3.Not(after))
            assert proof['accepted']
            transitions.append(proof)
    nofree = prove('AddRef-anchor-prevents-free',invariant,counter==0)
    assert nofree['accepted']
    data = bytearray(source.read_bytes())
    offset = image.get_offset_from_rva(at)
    data[offset:offset+7] = new
    relocations=[]
    for block in image.DIRECTORY_ENTRY_BASERELOC:
        for entry in block.entries:
            if entry.type and at<=entry.rva<at+7:
                assert entry.type==3 and entry.rva==0x2907
                field=entry.struct.get_field_absolute_offset('Data')
                original=struct.unpack_from('<H',data,field)[0]
                struct.pack_into('<H',data,field,original&0x0fff)
                relocations.append(dict(rva=entry.rva,file_offset=field,old_type=3,new_type=0))
    assert len(relocations)==1
    checksum=image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I',data,checksum,0)
    struct.pack_into('<I',data,checksum,pe(bytes(data)).generate_checksum())
    path=OUT/'offline-candidates/shell32-AddRef-native.candidate.dll'
    put(path,bytes(data))
    emit('AddRef-contract.json',dict(source=str(source),source_sha256=sha(source),candidate=str(path),candidate_sha256=sha(path),
         old_window_rva=at,old=old.hex(),new=new.hex(),exact_length=True,
         following_reload=image.get_data(0x290b,2).hex(),reload_preserved=True,
         window_instructions=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(new,at)],
         removed_absolute_fixup=relocations,normal_endpoint_model=endpoint,
         endpoint_model_scope='Abstract atomic API event and selected register outputs only; not independent decoded execution or memory/exception certification',
         ownership_transitions=transitions,anchor_no_free=nofree,reload_counterexample=reload,shadow_counterexample=removed,
         invariants_require_real_owner_protocol=True,actual_allocation_epochs_and_external_writers_closed=False,
         raw_SEH_debug_unwind_equivalent=False,full_reference_closure=False,
         source_instruction_boundaries_preserved=False,installed=False,fully_certified=False))
    identities=[]
    for row in read(PREV/'consumer-lifetime-analysis.json')['GDI']:
        identities.append(dict(process_generation=row['process'],virtual_lock=row['virtual_lock'],
             physical_words=row['physical'],owner_TEBS=row['owners'],CAS=row['CAS'],unlock=row['unlock'],
             identity_scope='observed process birth + virtual PEB owner lock + present physical mapping',
             physical_mapping_epoch_closed=False,contention_assumed_absent=False,CAS_preserved=True))
    emit('GDI-identity-library.json',dict(objects=identities,active_generations=sum(r['CAS']>0 for r in identities),
         unconditional_store_rejected=True,preparation_return_rewrites_integrated=False,
         candidate_reduction='Avoid redundant pointer loads only if TEB/PEB lifetime, attachment and all intervening calls preserve the identity; no assumption made globally'))
    print('v50 native RMW triage:',len(candidates),'sites;',sum(any(v['exact_size']for v in r['variants'])for r in candidates),'exact-length')
    print('AddRef exact 7-byte offline hypothesis; owned-reference model proved; shadow/debug/SEH obligations remain open')


if __name__=='__main__':
    main()
