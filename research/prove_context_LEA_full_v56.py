"""Actual resident PrepareWrite: same-page, present/writable, no native-call domain.

No paging, exception, interrupt or lifetime admission follows from this normal model.
"""
from v56_common import *
import symbolic_preparewrite_r2_v56 as e
from prove_compare64_regions_v55 import Regions,region_load,region_store
from formal_guard_v56 import prove
import z3

class FastRegions(Regions):
    def locate(self,address):
        key=z3.simplify(address).sexpr()
        for name,base,lo,hi in self.regions:
            for offset in range(lo,hi):
                if key==z3.simplify(base+e.bv(offset)).sexpr():return name,offset
        return super().locate(address)

def fast_store(memory,address,value,n):
    value=e.fit(value,n*8);cells=dict(memory.cells);writes=list(memory.writes)
    for i in range(n):
        key=memory.locate(address+e.bv(i));cells[key]=z3.Extract(i*8+7,i*8,value);writes.append(key)
    return FastRegions(memory.regions,cells,writes)

def main():
    binding=read(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json')
    body=next(r for r in binding['full_selected_body_bindings']if r['name']=='PrepareWrite')
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());raw=(OUT/'context-LEA/staged-helper-compact.bin').read_bytes();base=image.OPTIONAL_HEADER.ImageBase
    class Image:
        actual_base=base
        def get_data(self,a,n):
            if body['RVA']<=a<body['RVA']+len(raw):return raw[a-body['RVA']:a-body['RVA']+n]
            return image.get_data(a,n)
    s=e.State('PrepareWriteFast');sp=s.r['esp'];ptr=z3.BitVec('PW_target',32);ctx=z3.BitVec('PW_saved_context',32)
    count=z3.BitVec('PW_width',32);pc=z3.BitVec('PW_original_instruction',32);pde=z3.BitVec('PW_PDE',32);pte=z3.BitVec('PW_PTE',32)
    high=z3.BitVec('PW_highest_user_address',32);end=ptr+count-1
    pdea=e.bv(0xc0300000)+z3.LShR(ptr,22)*4;ptea=e.bv(0xc0000000)+(z3.LShR(ptr,10)&e.bv(0x3ffffc));higha=e.bv(base+0x50c10)
    regions=[('stack',sp,-180,20),('context',ctx,0,36),('PDE',pdea,0,4),('PTE',ptea,0,4),('user_limit',higha,0,4)]
    s.memory=FastRegions(regions)
    for a,v in [(sp+4,ptr),(sp+8,ctx),(sp+12,pc),(sp+16,count),(pdea,pde),(ptea,pte),(higha,high)]:s.memory=fast_store(s.memory,a,v,4)
    pre=z3.And(e.valid_flags(s),(s.flags&0x200)==0,z3.UGE(ptr,0x10000),z3.UGE(count,1),z3.ULE(count,4),z3.UGE(end,ptr),
        (ptr&e.bv(0xfffff000))==(end&e.bv(0xfffff000)),(pde&0x83)==3,(pte&3)==3,
        z3.ULT(pte&e.bv(0xfffff000),0x2000000),z3.Or(z3.ULT(pte&e.bv(0xfffff000),0xa0000),z3.UGE(pte&e.bv(0xfffff000),0x100000)),
        z3.If(z3.ULT(ptr,0x80000000),z3.And(z3.ULT(ptr,high),(pde&4)!=0,(pte&4)!=0),(pte&4)==0),
        z3.UGE(sp,0x80010000),z3.ULE(sp,0xffff0000),(sp&3)==0,z3.UGE(ctx,0x10000),z3.ULE(ctx,0xfffe0000),(ctx&3)==0)
    for i,(name,a,lo,hi)in enumerate(regions):
        for name2,b,lo2,hi2 in regions[:i]:pre=z3.And(pre,e.disjoint(a+lo,hi-lo,b+lo2,hi2-lo2))
    # Region bases are expression-addressed; all actual normal accesses resolve
    # syntactically after the decoded frame/argument loads. Injectivity remains a
    # separate theorem, so these cells do not silently assume alias freedom.
    points=[a+e.bv(j)for name,a,lo,hi in regions for j in range(lo,hi)]
    def pair_prove(name,domain,violation):
        suffix=name.removeprefix('PrepareWrite-r2-')
        path=OUT/('PrepareWrite/r2-injectivity-'+suffix+'.json')
        if not path.exists():return prove(name,domain,violation)
        accepted=read(path);assert accepted['accepted'] and accepted['name']==name
        for label,expression in [('entry-domain',domain),('violation',z3.And(domain,violation))]:
            solver=z3.Solver();solver.add(expression)
            saved=accepted['entry_domain'if label=='entry-domain'else'violation']
            assert sha(Path(saved['path']))==saved['sha256'],(name,label,'stored proof hash mismatch')
            parsed=z3.And(*z3.parse_smt2_file(saved['path']))
            assert z3.eq(z3.simplify(parsed),z3.simplify(expression)),(name,label,'proof cache AST mismatch')
        return accepted
    parts=[]
    for n,(name,a,lo,hi)in enumerate(regions):
        i=z3.BitVec('PW_offset_i_'+name,32);j=z3.BitVec('PW_offset_j_'+name,32)
        domain=z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi-lo),i!=j)
        part=pair_prove('PrepareWrite-r2-intra-'+name,domain,a+lo+i==a+lo+j)
        emit('PrepareWrite/r2-injectivity-intra-'+name+'.json',part);assert part['accepted'];parts.append(part)
        for name2,b,lo2,hi2 in regions[:n]:
            domain=z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi2-lo2))
            part=pair_prove('PrepareWrite-r2-cross-'+name+'-'+name2,domain,a+lo+i==b+lo2+j)
            emit('PrepareWrite/r2-injectivity-cross-'+name+'-'+name2+'.json',part);assert part['accepted'];parts.append(part)
    inject=dict(method='All bounded within-region and cross-region offset pairs; implies finite-cell injectivity',parts=parts,
        accepted=all(p['accepted']for p in parts),prior_monolithic_UNKNOWN_preserved=True)
    emit('PrepareWrite/fast-region-injectivity-r2.json',inject)
    s.condition=pre
    before_load,before_store=e.load,e.store
    try:
        e.load,e.store=region_load,fast_store;paths,decoded=e.execute(Image(),0xf2c40,s,max_steps=180)
    finally:e.load,e.store=before_load,before_store
    assert len(paths)==4 and all(not hasattr(p,'external_call_boundary')for p in paths),[(hex(p.pc),getattr(p,'external_call_boundary',None))for p in paths]
    expected=dict(s.r);expected.update(eax=ptr&e.bv(0xfffff000),edx=end&e.bv(0xfffff000),ecx=pte,esp=sp+20)
    flags=(s.flags&e.bv(~(0x8d5|0x400)))|e.bv(0x44)
    spec=s.memory;temp=sp-148
    for n in range(32):spec=fast_store(spec,temp+4*n,e.bv(0),4)
    for dest,src in [(0x44,0x1c),(0x40,0x18),(0x3c,0x14),(0x5c,0x10),(0x60,8),(0x58,4),(0x54,0),(0x70,0x20)]:
        spec=fast_store(spec,temp+dest,region_load(s.memory,ctx+src,4),4)
    for dest,value in [(0x68,pc),(0x6c,e.bv(8)),(0x64,e.bv(3)),(0x74,region_load(s.memory,ctx+12,4)+4)]:spec=fast_store(spec,temp+dest,value,4)
    for offset,value in [(-4,s.r['ebp']),(-168,s.r['ebx']),(-172,s.r['esi']),(-176,s.r['edi']),(-180,e.bv(base+0xf2c52)),(-160,ptr),(-156,end),(-152,e.bv(0))]:
        spec=fast_store(spec,sp+offset,value,4)
    proofs=[]
    for index,out in enumerate(paths):
        bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=flags,out.return_pc!=region_load(s.memory,sp,4),*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
        part=prove('PrepareWrite-compact-LEA-full-normal-path-'+str(index),out.condition,bad,timeout_ms=30000)
        emit('context-LEA/full-normal-path-'+str(index)+'.json',part);assert part['accepted'],part['status'];proofs.append(part)
    q=dict(accepted=all(p['accepted']for p in proofs),paths=proofs,path_count=len(proofs),
        four_feasible_paths='user/kernel permission branch times physical address below VGA hole or above it')
    record=dict(status='PROVED_BOUNDED_NORMAL',theorem=q,address_injectivity=inject,region_bytes=len(points),
        candidate_manifest_sha256=sha(OUT/'context-LEA/full-helper-manifest.json'),source_binding_sha256=sha(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json'),source_sha256=sha(REF/'sources/ntoskrnl.exe'),
        instructions=[dict(RVA=a,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)for a,op in sorted(decoded.items())],
        assumptions=['same virtual page; width1..4; no address overflow','present writable normal PDE/PTE; legal PFN range; correct U/S permissions',
            'disjoint live context, helper frame, PDE/PTE and user-limit regions','entry IF0, valid stack and resident bytes; paging/accesses represented as ordinary memory'],
        all_normal_GPR_defined_FLAGS_return_and_declared_memory=True,temporary_128_bytes_not_MDL=True,
        native_calls_excluded_by_precondition_not_stubbed=True,DF_cleared_and_IF0_preserved=True,
        COW_fault_SEH_NMI_DMA_debug_lifetime_and_MP_not_closed=True,no_patch_or_system_admission=True)
    emit('context-LEA/full-fast-normal-contract.json',record)
    print('Staged complete compact-LEA helper same-page fast return: full GPR/FLAGS/return and 248 declared bytes closed',flush=True)

if __name__=='__main__':main()
