"""Full actual private fast QSI service normal return, warm accepted CPU domain.

Does not certify the surrounding syscall privilege transition or native fallback.
"""
from v56_common import *
import symbolic_scalar_prefix_v56 as e
from prove_preparewrite_fast_v56 import FastRegions,fast_store
from prove_compare64_regions_v55 import region_load
from formal_guard_v56 import prove
import z3

def q(name,domain,bad):
    path=OUT/('private-fast-service/'+name+'.json')
    if path.exists():
        r=read(path);assert r['accepted']
        for f,expr in [('entry_domain',domain),('violation',z3.And(domain,bad))]:
            saved=r[f];assert sha(Path(saved['path']))==saved['sha256']
            assert z3.eq(z3.simplify(z3.And(*z3.parse_smt2_file(saved['path']))),z3.simplify(expr)),(name,f)
        return r
    r=prove(name,domain,bad,timeout_ms=30000);emit('private-fast-service/'+name+'.json',r);assert r['accepted'],(name,r['status']);return r

def main():
    assert read(OUT/'private-fast-service/source-binding.json')['body_bytes']==346
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    class Image:
        actual_base=base
        def get_data(self,a,n):
            candidate=(OUT/'fast-PFN/candidate-service.bin').read_bytes()
            if 0xfa080<=a<0xfa080+len(candidate):return candidate[a-0xfa080:a-0xfa080+n]
            return p.get_data(a,n)
    s=e.State('PrivateFastService');sp=s.r['esp'];frame=s.r['ebp'];s.fs_base=e.bv(0xffdff000)
    ptr=z3.BitVec('FastSvc_target',32);old=z3.BitVec('FastSvc_old',32);desired=z3.BitVec('FastSvc_desired',32);cmp=z3.BitVec('FastSvc_comparand',32)
    thread=z3.BitVec('FastSvc_thread',32);userflags=z3.BitVec('FastSvc_user_flags',32);pde=z3.BitVec('FastSvc_PDE',32);pte=z3.BitVec('FastSvc_PTE',32);limit=z3.BitVec('FastSvc_limit',32)
    pdea=e.bv(0xc0300000)+z3.LShR(ptr,22)*4;ptea=e.bv(0xc0000000)+(z3.LShR(ptr,10)&0x3ffffc)
    regions=[('stack',sp,-24,20),('trap',frame,0x6c,0x74),('target',ptr,0,4),('thread',thread,0x128,0x138),
        ('PCR_thread',e.bv(0xffdff124),0,4),('PCR_IRQL',e.bv(0xffdff024),0,1),('processors',e.bv(base+0x4b440),0,1),
        ('CPU_cache',e.bv(base+0xf9c90),0,1),('user_limit',e.bv(base+0x50c10),0,4),('PDE',pdea,0,4),('PTE',ptea,0,4)]
    s.memory=FastRegions(regions)
    for a,value,n in[(sp+4,e.bv(0x386ca500),4),(sp+8,ptr,4),(sp+12,desired,4),(sp+16,cmp,4),(ptr,old,4),
        (frame+0x6c,e.bv(0x1b),4),(frame+0x70,userflags,4),(thread+0x128,frame,4),(thread+0x137,e.bv(1,8),1),
        (e.bv(0xffdff124),thread,4),(e.bv(0xffdff024),e.bv(0,8),1),(e.bv(base+0x4b440),e.bv(1,8),1),
        (e.bv(base+0xf9c90),e.bv(1,8),1),(e.bv(base+0x50c10),limit,4),(pdea,pde,4),(ptea,pte,4)]:s.memory=fast_store(s.memory,a,value,n)
    pfn=pte&e.bv(0xfffff000)
    pre=z3.And(e.valid_flags(s),(userflags&0x20000)==0,
        *[z3.And(z3.UGE(a,0x80010000),z3.ULE(a,0xfffd0000),(a&3)==0)for a in[sp,frame,thread]],
        z3.UGE(ptr,0x10000),z3.ULE(ptr,0x7ffefffc),z3.ULT(ptr+3,limit),(ptr&0xfff)<=0xffc,
        (pde&0x87)==7,(pte&7)==7,z3.ULT(pfn,0x2000000),z3.Or(z3.ULT(pfn,0xa0000),z3.UGE(pfn,0x100000)))
    for n,(name,a,lo,hi)in enumerate(regions):
        for name2,b,lo2,hi2 in regions[:n]:pre=z3.And(pre,e.disjoint(a+lo,hi-lo,b+lo2,hi2-lo2))
    inject=[]
    for n,(name,a,lo,hi)in enumerate(regions):
        i=z3.BitVec('FastSvc_i_'+name,32);j=z3.BitVec('FastSvc_j_'+name,32)
        if hi-lo>1:inject.append(q('FastSvc-intra-'+name,z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi-lo),i!=j),a+lo+i==a+lo+j))
        for name2,b,lo2,hi2 in regions[:n]:inject.append(q('FastSvc-cross-'+name+'-'+name2,z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi2-lo2)),a+lo+i==b+lo2+j))
    s.condition=pre;before_load,before_store=e.load,e.store
    try:e.load,e.store=region_load,fast_store;paths,decoded=e.execute(Image(),0xfa080,s,max_steps=120)
    finally:e.load,e.store=before_load,before_store
    assert len(paths)==4 and all(not hasattr(o,'external_call_boundary')for o in paths),[(hex(o.pc),getattr(o,'external_call_boundary',None))for o in paths]
    expected=dict(s.r,eax=old,esp=sp+20);spec=fast_store(s.memory,ptr,z3.If(cmp==old,desired,old),4)
    spec=fast_store(spec,frame+0x70,userflags&e.bv(~1),4)
    for off,value in[(-4,s.flags),(-8,s.r['eax']),(-12,s.r['ecx']),(-16,s.r['edx']),(-20,s.r['ebx']),(-24,e.bv(base+0xfa0d1))]:spec=fast_store(spec,sp+off,value,4)
    proofs=[];event_counts=[]
    for index,out in enumerate(paths):
        bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=s.flags,out.return_pc!=region_load(s.memory,sp,4),*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
        proofs.append(q('FastSvc-no-mask-normal-'+str(index),out.condition,bad))
        events=[a for a in out.events if z3.eq(z3.simplify(a['address']),ptr)]
        event_counts.append(dict(path=index,target_reads=sum(a['kind']=='read'for a in events),target_writes=sum(a['kind']=='write'for a in events)))
    emit('fast-PFN/full-normal-contract.json',dict(paths=proofs,injectivity=inject,source_binding_sha256=sha(OUT/'private-fast-service/source-binding.json'),
        all_GPR_defined_entry_kernel_FLAGS_return_and_explicit_memory=True,normal_domain='warm CPUcache1, oneCPU, IRQL0, UserMode withmatching trap frame, userCS1B/VM0, private class, same-page writable user ordinary RAM in allowed PFN ranges',
        full_function_from_FA080_to_RET16=True,target_events=event_counts,comparison_failure_still_writes_old=True,
        saved_user_CF_cleared_but_other_user_bits_preserved=True,entry_kernel_FLAGS_restored_separately=True,
        native_fallback_and_cold_probe_not_stubbed_or_claimed=True,syscall_APC_debug_faults_NMI_DMA_MP_lifetime_and_all_writers_unclosed=True,
        candidate_manifest_sha256=sha(OUT/'fast-PFN/candidate-manifest.json'),staged_not_loaded=True,no_system_patch_or_new_candidate_admission=True))
    print('Staged no-mask service:4 full normal paths from entry toRET16; all GPR/FLAGS/stack/trap/target and write-on-failure closed in warm domain',flush=True)

if __name__=='__main__':main()
