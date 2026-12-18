"""Original NT4 no-APC/no-debug-register ordinary user-return path to IRETD.

Closes restoration before IRET, not privilege transition or pending APC/debug paths.
"""
from v56_common import *
import symbolic_common_return_v56 as e
from prove_compare64_regions_v55 import Regions,region_load,region_store
from prove_native_contracts_v55 import oracle_arithmetic_flags as arithmetic
from formal_guard_v56 import prove
import z3

def q(name,pre,bad):
    result=prove(name,pre,bad,timeout_ms=30000);emit('common-return/'+name+'.json',result);assert result['accepted'],(name,result['status']);return result

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());original=pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes())
    raw=image.get_data(0x3f844,0xab);assert raw==original.get_data(0x3f844,len(raw))
    s=e.State('CommonReturn');frame=s.r['ebp'];s.r['esp']=frame;s.fs_base=e.bv(0xffdff000)
    thread=z3.BitVec('CommonReturn_thread',32);debug=z3.BitVec('CommonReturn_debug_word',32);userflags=z3.BitVec('CommonReturn_user_flags',32)
    userregs={k:z3.BitVec('CommonReturn_saved_'+k,32)for k in ['eax','ecx','edx','ebx','ebp','esi','edi']}
    oldseh=z3.BitVec('CommonReturn_old_SEH',32)
    regions=[('frame',frame,-4,0x7c),('thread',thread,0x2e,0x4b),('PCR_SEH',e.bv(0xffdff000),0,4),('PCR_debug',e.bv(0xffdff050),0,4),('PCR_thread',e.bv(0xffdff124),0,4)]
    s.memory=Regions(regions)
    for off,reg in[(0x44,'eax'),(0x40,'ecx'),(0x3c,'edx'),(0x54,'edi'),(0x58,'esi'),(0x5c,'ebx'),(0x60,'ebp')]:s.memory=region_store(s.memory,frame+off,userregs[reg],4)
    for off,value in[(0x30,e.bv(0)),(0x34,e.bv(0x23)),(0x38,e.bv(0x23)),(0x50,e.bv(0x3b)),(0x4c,oldseh),(0x6c,e.bv(0x1b)),(0x70,userflags)]:s.memory=region_store(s.memory,frame+off,value,4)
    for a,value,n in[(thread+0x4a,e.bv(0,8),1),(e.bv(0xffdff050),debug,4),(e.bv(0xffdff124),thread,4)]:s.memory=region_store(s.memory,a,value,n)
    pre=z3.And(e.valid_flags(s),(s.flags&0x600)==0,(userflags&0x20000)==0,(debug&15)==0,
        z3.UGE(frame,0x80010000),z3.ULE(frame,0xfffe0000),(frame&3)==0,z3.UGE(thread,0x80010000),z3.ULE(thread,0xfffe0000),(thread&3)==0)
    initial_selectors=dict(cs=8,ss=0x10,ds=0x23,es=0x23,fs=0x30,gs=0)
    pre=z3.And(pre,*[s.segments[k]==v for k,v in initial_selectors.items()])
    for n,(name,a,lo,hi)in enumerate(regions):
        for name2,b,lo2,hi2 in regions[:n]:pre=z3.And(pre,e.disjoint(a+lo,hi-lo,b+lo2,hi2-lo2))
    inject=[]
    for n,(name,a,lo,hi)in enumerate(regions):
        i=z3.BitVec('CommonReturn_i_'+name,32);j=z3.BitVec('CommonReturn_j_'+name,32)
        inject.append(q('CommonReturn-intra-'+name,z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi-lo),i!=j),a+lo+i==a+lo+j))
        for name2,b,lo2,hi2 in regions[:n]:inject.append(q('CommonReturn-cross-'+name+'-'+name2,z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi2-lo2)),a+lo+i==b+lo2+j))
    s.condition=pre;before_load,before_store=e.load,e.store
    try:e.load,e.store=region_load,region_store;paths,decoded=e.execute(image,0x3f844,s,max_steps=100)
    finally:e.load,e.store=before_load,before_store
    assert len(paths)==1 and paths[0].iret_frontier==0x3f8ed;out=paths[0]
    expected=dict(userregs,esp=frame+0x68);selectors=dict(initial_selectors,fs=0x3b)
    spec=region_store(s.memory,thread+0x2e,e.bv(0,8),1);spec=region_store(spec,e.bv(0xffdff000),oldseh,4)
    flags=(s.flags&e.bv(~0x8d5))|arithmetic(frame+0x64,e.bv(4))
    bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],*[out.segments[k]!=v for k,v in selectors.items()],out.flags!=flags,*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
    normal=q('CommonReturn-user-no-APC-no-debug-before-IRET',out.condition,bad)
    emit('common-return/normal-contract.json',dict(normal=normal,injectivity=inject,source_sha256=sha(REF/'sources/ntoskrnl.exe'),
        original_kernel_sha256=sha(ROOT/'performance-v55/original-sources/ntoskrnl.exe'),body_sha256=hashlib.sha256(raw).hexdigest(),original_bytes_unchanged=True,
        entry_RVA=0x3f844,stop_before_IRETD_RVA=0x3f8ed,ESP_equals_EBP_at_entry=True,
        all_eight_GPR_before_IRET_restored_except_kernel_ESP_points_at_IRET_frame=True,
        user_segment_selectors_GS_ES_DS_FS_restored=True,segment_hidden_state_and_faults_assumed_not_proved=True,
        descriptor_fetches_and_implicit_accessed_bits_not_modeled=True,already_accessed_valid_descriptors_required_for_ordinary_memory_extension=True,
        memory_effects=['thread byte+2E cleared','PCR SEH chain replaced by saved frame+4C','frame and undeclared bytes unchanged'],
        no_pending_byte_at_thread4A_and_no_PCR_debug_low_nibble_domain=True,user_CS1B_and_VM0=True,
        common_user_APC_calls_and_DR_restore_paths_excluded=True,IRET_privilege_change_debug_faults_MP_and_lifetime_not_closed=True,
        instructions=[dict(RVA=a,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)for a,op in sorted(decoded.items())],no_system_admission=True))
    print('Original common user return: full GPR/selectors and memory effects proved to IRETD frontier; APC, debug-register and privilege transition remain separate',flush=True)

if __name__=='__main__':main()
