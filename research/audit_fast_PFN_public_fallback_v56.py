"""Preserve unknown/public QSI classes at the unchanged native continuation.

No execution or fake-success summary of the native QSI body.
"""
from v56_common import *
from prove_compare64_regions_v55 import Regions,region_load,region_store
from formal_guard_v56 import prove
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import importlib,random,z3

def main():
    source=(ROOT/'symbolic_private_data_trace_v56.py').read_text();old='        if s.pc==0xf9f60:'
    new="""        if s.pc==0x588c2:
            s.public_frontier=s.pc;finished.append(s);continue
        if s.pc==0xf9f60:""";assert old in source
    put(ROOT/'symbolic_private_public_v56.py',source.replace(old,new).encode());e=importlib.import_module('symbolic_private_public_v56')
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;candidate=(OUT/'fast-PFN/candidate-service.bin').read_bytes()
    s=e.State('PublicQSI');sp=s.r['esp'];s.fs_base=e.bv(0xffdff000);cls=z3.BitVec('PublicQSI_class',32);seh=z3.BitVec('PublicQSI_SEH',32)
    s.memory=Regions([('stack',sp,-4,8),('PCR',e.bv(0xffdff000),0,4)])
    for a,value in[(sp+4,cls),(e.bv(0xffdff000),seh)]:s.memory=region_store(s.memory,a,value,4)
    pre=z3.And(e.valid_flags(s),cls!=0x386ca500,z3.UGE(sp,0x80010000),z3.ULE(sp,0xfffe0000),(sp&3)==0,e.disjoint(sp-4,12,e.bv(0xffdff000),4));s.condition=pre
    outputs=[];proofs=[]
    for variant in range(2):
        class Image:
            actual_base=base
            def get_data(self,a,n):
                if variant and 0xfa080<=a<0xfa080+len(candidate):return candidate[a-0xfa080:a-0xfa080+n]
                return p.get_data(a,n)
        old_load,old_store=e.load,e.store
        try:e.load,e.store=region_load,region_store;paths,_=e.execute(Image(),0xfa080,s,max_steps=40)
        finally:e.load,e.store=old_load,old_store
        assert len(paths)==1 and paths[0].public_frontier==0x588c2;out=paths[0];expected=dict(s.r,eax=seh);spec=region_store(s.memory,sp-4,s.flags,4)
        bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=s.flags,*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
        q=prove('FastPFN-public-native-continuation-'+str(variant),out.condition,bad);emit('fast-PFN/public-prefix-'+str(variant)+'.json',q);assert q['accepted'];proofs.append(q);outputs.append(out)
    mapping={v['original_RVA']:v['candidate_RVA']for v in read(OUT/'fast-PFN/candidate-manifest.json')['PC_mapping']};a,b=outputs
    assert len(a.events)==len(b.events)==4
    bad=[]
    for left,right in zip(a.events,b.events):
        assert left['kind']==right['kind']and left['width']==right['width']and mapping[left['pc']]==right['pc']
        bad.extend([left['address']!=right['address'],left['value']!=right['value']])
    trace=prove('FastPFN-public-native-continuation-trace',pre,z3.Or(*bad));emit('fast-PFN/public-prefix-trace.json',trace);assert trace['accepted']
    names=e.REGS;regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names};rng=random.Random(0x56588c2)
    for variant in range(2):
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
        if variant:u.mem_write(base+0xfa080,candidate)
        stack=0x90000000;pcr=0xffdff000;gdt=0x50000
        for at in[stack,pcr,gdt]:u.mem_map(at,4096)
        u.mem_write(gdt+8,struct.pack('<HHBBBB',0xfff,pcr&65535,(pcr>>16)&255,0x93,0x40,(pcr>>24)&255));u.mem_write(gdt+16,bytes.fromhex('ffff00000093cf00'));u.mem_write(gdt+24,bytes.fromhex('ffff0000009bcf00'));u.reg_write(U.UC_X86_REG_GDTR,(0,gdt,0xfff,0))
        for seg,value in [('CS',24),('SS',16),('DS',16),('ES',16),('FS',8)]:u.reg_write(getattr(U,'UC_X86_REG_'+seg),value)
        rng=random.Random(0x56588c2)
        for n in range(128):
            sp=stack+0x800;state={k:rng.getrandbits(32)for k in names};state['esp']=sp;cls=[0,1,2,3,0xffffffff,0x386ca501,0x386ca400][n%7]if n<64 else rng.getrandbits(32)
            if cls==0x386ca500:cls^=1
            flags=2|(rng.getrandbits(12)&0xed5);seh=rng.getrandbits(32);u.mem_write(stack,b'\xa5'*4096);u.mem_write(sp+4,struct.pack('<I',cls));u.mem_write(pcr,struct.pack('<I',seh));before=bytearray(u.mem_read(stack,4096))
            for k,reg in regs.items():u.reg_write(reg,state[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,flags);u.emu_start(base+0xfa080,base+0x588c2,count=20);expected=dict(state,eax=seh)
            assert all(u.reg_read(regs[k])==expected[k]for k in names)and u.reg_read(U.UC_X86_REG_EFLAGS)==flags
            struct.pack_into('<I',before,0x7fc,flags);assert bytes(u.mem_read(stack,4096))==bytes(before)
    emit('fast-PFN/public-fallback-preservation.json',dict(proofs=proofs,trace=trace,paired_byte_cases=128,code_invocations=256,
        arbitrary_nonprivate_class_domain=True,no_CPU_cache_IRQL_thread_or_target_assumption_needed=True,
        all_GPR_FLAGS_stack_and_four_explicit_data_events_equal_at_588C2=True,native_body_not_stubbed_or_executed=True,
        public_unknown_route_preserved_in_normal_domain=True,metadata_fetch_fault_debug_NMI_and_consumers_still_unclosed=True,no_system_admission=True))
    print('Public/unknown QSI classes:reference and staged prefix preserve state and four data events at588C2;128 new paired byte cases; native body not stubbed',flush=True)

if __name__=='__main__':main()
