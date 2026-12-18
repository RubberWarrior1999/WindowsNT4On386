"""Read-only NT4-specific callback/SLIST snapshot binding; no ownership inference."""
from v57_common import *
from audit_runtime_interlocked_v55 import Resident

def main():
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());stock=pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    exports={base+s.address:s.name.decode()for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    records=[]
    for label in ['paint-diagnostic386-r2','paint-startup386-r1']:
        folder=OUT/label/'reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
        cap=Resident.__new__(Resident);cap.data=ram.read_bytes();raw=cap.read(base+0x4f290,76);w=struct.unpack('<19I',raw)
        fields=dict(head=w[0],depth=w[1]&65535,sequence=w[1]>>16,maximum_depth=w[2]&65535,
            total_allocates=w[3],allocate_misses=w[4],total_frees=w[5],free_misses=w[6],pool_type=w[7],tag=w[8],size=w[9],allocate_callback=w[10],free_callback=w[11])
        callbacks=[]
        for role,ptr in [('allocate',fields['allocate_callback']),('free',fields['free_callback'])]:
            item=dict(role=role,address=ptr,export=exports.get(ptr),RVA=ptr-base)
            try:
                actual=cap.read(ptr,64);disk=p.get_data(ptr-base,64);original=stock.get_data(ptr-base,64)
                item.update(resident_bytes=actual.hex(),disk_bytes=disk.hex(),resident_disk_same=actual==disk,original_NT4_window_same=disk==original)
            except(ValueError,struct.error)as error:item['unavailable']=str(error)
            callbacks.append(item)
        nodes=[];seen=set();node=fields['head'];reason=None
        while node and len(nodes)<256:
            if node in seen:reason='cycle_observed_in_non_atomic_snapshot';break
            seen.add(node)
            try:data=cap.read(node,120)
            except(ValueError,struct.error)as error:reason='resident_data_unavailable:'+str(error);break
            nxt=struct.unpack_from('<I',data)[0];nodes.append(dict(address=node,next=nxt,read_bytes=120,sha256=hashlib.sha256(data).hexdigest()));node=nxt
        if node and len(nodes)==256:reason='bounded_traversal_limit'
        records.append(dict(cohort=label,RAM_sha256=sha(ram),lookaside_address=base+0x4f290,raw_bytes=raw.hex(),fields=fields,callbacks=callbacks,
            bounded_nodes=nodes,traversal_reason=reason,ended_at_null=node==0,observed_depth_matches_bounded_count=fields['depth']==len(nodes)and node==0,
            snapshot_consistency_not_atomic_or_generation_certificate=True))
    emit('MDL/lookaside-provider-resident-binding.json',dict(time_UTC=utcnow(),records=records,
        source_contract_sha256=sha(ROOT/'performance-v55/MDL/active-allocation-lifetime-contracts.json'),
        fresh_read_of_new_v57_snapshots_no_accepted_campaign_replay=True,no_VM_guest_write_pagein_or_allocator_call=True,
        original_allocate_call_RVA=0x1172c,original_free_call_RVA=0x1227f,original_pop_entry_RVA=0x3e320,original_push_entry_RVA=0x3e344,
        callback_identity_and_selected_SList_binding_not_actual_capacity_ownership_or_lifetime=True,
        no_new_MDL_optimization_or_system_admission=True))
    print('MDL live lookaside bindings:',[(r['cohort'],r['fields']['size'],[(c['role'],c.get('export'))for c in r['callbacks']],len(r['bounded_nodes']),r['traversal_reason'])for r in records],flush=True)

if __name__=='__main__':main()
