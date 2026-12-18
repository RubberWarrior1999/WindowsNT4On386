from lab import *
import symbolic_physical_alias_general_v58 as e, formal_guard_v58 as g, z3
from audit_runtime_interlocked_v55 import Resident
from prove_atomic_FLAG_merge_v58 import Tail
from derive_atomic_FLAG_gap4_v58 import selected_trace
e.OUT=g.OUT=OUT
e.emit=emit
e.FEASIBILITY_TAG='S30'
start,native,site,target,base=0xf731d,0xf736a,0x356d4,0xf2c40,0x80100000
checks=[]
def prove(tag,domain,diff):
    r=g.prove(tag,domain,z3.Or(*diff),timeout_ms=24000)
    emit('SMT/'+tag+'/result.json',r);print(tag,r['status'],flush=True);checks.append(r['status'])
    assert r['accepted']
def only(body,at,state):
    finish,_=e.execute(Tail(body),at,state,max_steps=40)
    assert len(finish)==1
    return finish[0]
def compare(x,y,d):
    assert (x['kind'],x['width'])==(y['kind'],y['width'])
    d.extend([x['address']!=y['address'],x['value']!=y['value']])
def main():
    require_work_window('new-candidate',100)
    disk=REF/'sources/ntoskrnl.exe'
    assert sha(disk)=='e0cb67065417b53f1592437855a877bf36d78b11c26492e40b003b1732acff07'
    im=pe(disk.read_bytes())
    folder=PARENT/'kernel-prefix-TF-async386-r1/reports/run'
    reader=Resident.__new__(Resident);reader.data=(folder/'guest-ram.bin').read_bytes()
    digest=hashlib.sha256(reader.data).hexdigest()
    assert digest==read(folder/'result.json')['ram_sha256']
    block=reader.read(base+0xf7300,116);raw=block[29:]
    orig=im.get_data(0xf7300,116)
    assert block[:4]==orig[:4] and block[4:9]==bytes.fromhex('e914000000') and block[9:]==orig[9:]
    assert raw==(PARENT/'atomic-EA-fold/original-selected-XADD87.bin').read_bytes()
    helper=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
    assert reader.read(base+target,529)==helper
    assert reader.read(base+site-4,7)==im.get_data(site-4,7)==bytes.fromhex('e92b1c0c009090')
    rel=[x.rva for b in im.DIRECTORY_ENTRY_BASERELOC for x in b.entries if x.type and x.rva<native and x.rva+4>start]
    assert not rel
    steady=(PARENT/'atomic-FLAG-gap4/EA-flags-gap4-selected87.bin').read_bytes()
    # ECX holds the old target, EAX selects the shorter accumulator AND.
    post=bytes.fromhex('8b0f 89ca 03551c 9c 58 894d1c 8917 334520 25d5080000 314520 61 9d')
    assert len(post)==27
    pc=start+10
    assert raw[:10].hex()=='9cfa6089e5e800000000'
    fold=raw[:10]+bytes.fromhex('58 05')+struct.pack('<i',site-pc)+bytes.fromhex('8b7d18 6a04 50 55 57')
    ret=start+len(fold)+5
    fold+=b'\xe8'+struct.pack('<i',target-ret)
    assert ret==0xf7348-14
    layouts={}
    for size,prefix in [(5,steady[:0xf7348-start]),(19,fold)]:
        end=start+len(prefix)+len(post)+2
        assert native-end==size
        cand=prefix+post+bytes([0xeb,0xf736f-end])+raw[end-start:]
        assert len(cand)==87 and cand[native-start:]==raw[native-start:]
        trace=selected_trace(cand);r=start+len(prefix)
        assert [x['RVA'] for x in trace if x['asm'].startswith('call ')]==[start+5,r-5]
        assert [x['target'] for x in trace if 'target' in x]==[0xf736f,site+3]
        assert not any(end<=x['RVA']<native+5 for x in trace)
        path=OUT/f'xadd-gap{size}.bin';put(path,cand)
        layouts[size]=dict(body_sha256=sha(path),helper_return_RVA=hex(r),island=[hex(end),hex(native)],decoded=trace,byte_span=87,skipped=size,instructions=len(trace))
    emit('layout.json',dict(source_sha256=sha(disk),ram_sha256=digest,steady_helper_sha256=hashlib.sha256(helper).hexdigest(),original_selected=selected_trace(raw),disk_guard=orig[4:9].hex(),resident_branch=block[4:9].hex(),relocations_intersecting_selected=rel,layouts=layouts,PE_changed=False))
    a=e.State('S30tail');old=only(raw,0xf7348,a)
    for size,row in layouts.items():
        body=(OUT/f'xadd-gap{size}.bin').read_bytes()
        initial=a.fork()
        if size==19:initial.r['ebx']=z3.BitVec('other_helper_ebx',32)
        new=only(body,int(row['helper_return_RVA'],16),initial)
        diffs=[old.r[k]!=new.r[k] for k in e.REGS]+[old.flags!=new.flags,old.memory!=new.memory,old.return_pc!=new.return_pc]
        for x,y in zip(old.events[:6],new.events[:6]):compare(x,y,diffs)
        assert old.events[5]['pc']==0xf7354
        assert sum(x['kind']=='write' for x in old.events)==1+sum(x['kind']=='write' for x in new.events)
        prove('tail'+str(size),e.valid_flags(a),diffs)
    a=e.State('S30pic');l=only(raw,start,a);r=only(cand,start,a)
    assert l.external_call_boundary==0xf7343 and r.external_call_boundary==ret-5 and l.external_call_target==r.external_call_target==target
    assert len(l.events)==len(r.events)
    diffs=[l.memory!=r.memory,((l.flags^r.flags)&e.bv(~0x8d5))!=0]+[l.r[k]!=r.r[k] for k in e.REGS if k!='ebx']
    for x,y in zip(l.events,r.events):compare(x,y,diffs)
    prove('prefix19',e.valid_flags(a),diffs)
    b=z3.BitVec('module_base',32)
    prove('pic_any_base',z3.BoolVal(True),[b+pc+(site-pc)!=b+site])
    assert read(PARENT/'atomic-EA-fold/normal-compositional-contract.json')['passed']
    emit('proofs.json',dict(status=checks,solver=z3.get_version_string(),guard=sha(ROOT/'formal_guard_v58.py'),engine=sha(ROOT/'symbolic_physical_alias_general_v58.py'),hardware_exceptions=False,integrated=False,saved_EBX_and_return_PC_are_distinct_for_gap19=True,domain='prefix before helper CALL, suffix from helper return with common memory; ordinary flat successful accesses. No claim on arbitrary aliases into changed helper spills.',gap5_prefix_reused=sha(PARENT/'atomic-EA-fold/normal-compositional-contract.json'),tail_target_events=6,one_private_write_eliminated=True,passed=True))
if __name__=='__main__':main()
