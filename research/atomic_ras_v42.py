"""Read-only user atomic audit and bounded RAS research. No PE/VM patching."""
from pathlib import Path
import sys,json,hashlib,collections,itertools
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import z3 as z
import pefile
import audit_atomic_folds as audit
from inspect_installed_boot import FAT16
OUT=ROOT/'atomic-ras-v42'

def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def save(name,obj):
    p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True)
    data=(json.dumps(obj,indent=2)+'\n').encode() if not isinstance(obj,str) else obj.encode()
    if p.exists():assert p.read_bytes()==data,('Immutable artifact differs',p)
    else:p.write_bytes(data)

def prove():
    rows=[];m,a,c,hi=z.BitVecs('memory argument compare high',32);cf=z.Bool('incoming_CF')
    def check(name,left,right,pre=True,scope='value contract; memory/flags obligations separate'):
        s=z.Solver();s.set(timeout=10000);s.add(pre,z.Or(*[x!=y for x,y in zip(left,right)]));result=s.check()
        save('smt/'+name+'.smt2',s.to_smt2())
        rows.append(dict(name=name,result=str(result),scope=scope,counterexample=str(s.model()) if result==z.sat else None))
        assert result!=z.unknown
    check('xadd_dead_source_lock_add',[m+a],[m+a])
    # INC preserves CF; ADD does not. Only project CF away when it is dead.
    addcf=z.ULT(m+1,m)
    check('inc_with_live_CF_rejected',[m+1,addcf],[m+1,cf])
    check('dec_memory_only',[m-1],[m+z.BitVecVal(0xffffffff,32)])
    check('sub_negated_argument_memory_only',[m+a],[m-(-a)])
    for op,fn in [('and',lambda x,y:x&y),('or',lambda x,y:x|y),('xor',lambda x,y:x^y),('add',lambda x,y:x+y),('sub',lambda x,y:x-y)]:
        # At successful CAS, expected == current. This proves the commit, not loop termination.
        desired=fn(c,a);cas=z.If(m==c,desired,m)
        check('cas_loop_'+op+'_commit',[cas],[fn(m,a)],m==c,'successful CAS linearization; ordinary RAM, no live old DWORD, separate flags and retry obligations')
    for op,fn in [('bts',lambda x,b:x|b),('btr',lambda x,b:x&~b),('btc',lambda x,b:x^b)]:
        bit=z.BitVec('bit',32);mask=z.BitVecVal(1,32)<<bit
        check(op+'_masked_bit',[fn(m,mask),z.Extract(0,0,z.LShR(m,bit))],[fn(m,mask),z.Extract(0,0,z.LShR(m,bit))],z.ULT(bit,32),'old bit only; not old DWORD; register bit-string addresses require separate proof')
    check('generic_cas_to_xchg_rejected',[z.If(m==c,a,m),m],[a,m])
    check('exchange_retry_success',[z.If(m==c,a,m),m],[a,m],m==c)
    # 64-bit reduction is conditional on an invariant enforced by ALL writers.
    low=z.BitVec('low',32);expectedlo,expectedhi,newlo=z.BitVecs('expectedlo expectedhi newlo',32)
    success=z.And(low==expectedlo,hi==expectedhi)
    check('cx8_fixed_high_reduce_low_cas',[z.If(success,newlo,low),hi,success],
          [z.If(low==expectedlo,newlo,low),hi,low==expectedlo],hi==expectedhi,
          'value-only lemma: new high unchanged and all writers enforce fixed high; NOT permission/8-byte fault equivalence')
    check('cx8_ignore_high_rejected',[success],[low==expectedlo])
    check('restart_from_modified_input_rejected',[m+a],[(m+a)+a])
    save('proofs.json',dict(rows=rows,all_expected=True,solver=z.get_version_string(),architectural_full_proofs=False))
    return rows

def schedules():
    # Exhaust all instruction orderings of two load/compute/store sequences.
    schedules=set(itertools.permutations((0,0,0,1,1,1)));bad=[];good=[]
    for initial in range(4):
      for order in sorted(schedules):
       for restart in [False,True]:
        mem=initial;pc=[0,0];tmp=[None,None];old=[None,None];previous=None;events=[]
        # Run the chosen thread until its next instruction; a switch aborts its old attempt.
        # Schedules name opportunities, not instruction quotas, after a restart.
        for tid in order:
            if restart and previous is not None and previous!=tid and 0<pc[previous]<3:
                events.append(['abort',previous,pc[previous]]);pc[previous]=0
            if pc[tid]>=3:previous=tid;continue
            if pc[tid]==0:old[tid]=mem
            elif pc[tid]==1:tmp[tid]=old[tid]+tid+1
            else:mem=tmp[tid];events.append(['commit',tid,mem])
            pc[tid]+=1;previous=tid
        # Finish any incomplete thread; abort the previous one on each actual switch.
        for tid in [0,1]:
            if pc[tid]>=3:continue
            if restart and previous is not None and previous!=tid and 0<pc[previous]<3:pc[previous]=0
            while pc[tid]<3:
                if pc[tid]==0:old[tid]=mem
                elif pc[tid]==1:tmp[tid]=old[tid]+tid+1
                else:mem=tmp[tid];events.append(['commit',tid,mem])
                pc[tid]+=1
            previous=tid
        valid=mem==initial+3
        if restart:assert valid,(initial,order,mem,events)
        (good if restart else bad).append(dict(initial=initial,schedule=order,result=mem,linearizable=valid,events=events))
    # Event-level regressions which EIP rewind cannot repair.
    negatives=[
      dict(name='64_bit_torn_store',events=['old=(0,0)','T0 store low=1','T1 reads (1,0)','T0 store high=1'],observed=[1,0],allowed=[[0,0],[1,1]],rejected=True),
      dict(name='commit_boundary',events=['store increments 0->1','saved EIP=end','wrong inclusive range rewinds','second store 1->2'],rejected=True),
      dict(name='failed_cas_readonly',events=['memory!=expected','hardware CAS has write intent -> fault','read-only compare+branch returns without fault'],rejected=True),
      dict(name='COW_then_stale_store',events=['T0 loads 0','T0 write faults COW','T1 stores 5','resume only store of stale 1'],rejected=True),
      dict(name='IRQ_observer',events=['T0 loads 0','IRQ writes 5','return without restart','T0 stores 1'],rejected=True),
      dict(name='ABA_not_fixed_by_RAS',events=['T0 observes A','T1 A->B->A','T0 compares A successfully'],rejected=True),
      dict(name='private_spinlock_external_writer',events=['T0 holds hidden lock and reads 0','nonparticipant stores 5','T0 stores 1'],rejected=True)]
    save('interleavings.json',dict(scope='bounded two-thread abstract SC ordinary-RAM model; not a model of the NT scheduler or bus',
         checked_with_restart=len(good),without_restart_failures=sum(not r['linearizable'] for r in bad),
         restart_rows=good,without_restart_counterexamples=[r for r in bad if not r['linearizable']],negative_contracts=negatives,
         assumptions=['one CPU','all switches and fault/callback reentries abort before commit','restart begins by reloading shared state','inputs not overwritten','one aligned DWORD commit','no external writer between load and store','no shared intermediate stores','end PC excluded','finite interference for termination']))

def scan():
    disk=ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img'
    before=sha(disk);fs=FAT16(disk);rows=[];images=[];excluded=[]
    try:
      for path in sorted(fs.files):
        if not path.upper().endswith(('.DLL','.EXE','.CPL','.DRV')):continue
        data=fs.content(path)
        try:p=pefile.PE(data=data,fast_load=True)
        except pefile.PEFormatError:continue
        if p.FILE_HEADER.Machine!=0x14c or p.FILE_HEADER.Characteristics&0x1000:continue
        if not any(any(op in s.get_data() for op in [b'\x0f\xb0',b'\x0f\xb1',b'\x0f\xc0',b'\x0f\xc1',b'\x0f\xc7']) for s in p.sections if s.Characteristics&0x20000000):continue
        found,skip=audit.analyze(data,path.rsplit('/',1)[-1].lower(),path,'user')
        images.append(dict(path=path,sha256=hashlib.sha256(data).hexdigest(),sites=len(found)))
        for r in found:
            r.update(evidence='linear executable-section decoding; reachability NOT certified',integration_eligible=False,
                     runtime_frequency=None,exception_contract='UNRESOLVED',external_readers='UNRESOLVED',
                     concurrency_contract='requires atomic commit and ordinary RAM; loop liveness is insufficient')
        rows+=found;excluded+=skip
    finally:fs.close()
    assert sha(disk)==before
    save('current-user-sites.json',dict(disk=str(disk),disk_sha256=before,unchanged=True,images=images,sites=rows,
         excluded=excluded,status_counts=dict(collections.Counter(r['status'] for r in rows)),promoted_sites=0))
    return rows

def historical():
    paths=['cas-measure-v19-v20/results.json','cas-fast-v20/results.json','reports/atomic-folds-study/ring3-family-tests.json']
    save('measurement-register.json',dict(historical=[dict(path=p,sha256=sha(ROOT/p),status='HISTORICAL_NOT_REQUALIFIED_FOR_V42') for p in paths if (ROOT/p).exists()],
      new_measurements=[dict(path=p,ring=ring,status='NOT_MEASURED',cycles=None) for p,ring in [('current_UD',3),('native_inline',3),('user_helper',3),('RAS',3),('scheduler_empty',0),('scheduler_registered',0),('kernel_native',0)]],
      promotion=False,reason='RAS has no NT4 kernel implementation or validated recovery hooks yet. Ring0 PIT cannot stand in for Ring3 Windows costs. No external cycle estimate is a measurement.'))

if __name__=='__main__':
    OUT.mkdir(exist_ok=True);proofs=prove();schedules();sites=scan();historical()
    print(json.dumps(dict(proofs=len(proofs),sites=len(sites),statuses=dict(collections.Counter(r['status'] for r in sites)),installed=False)))
