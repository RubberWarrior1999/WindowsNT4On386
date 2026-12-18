"""Original NT4 post-allocation bytes: descriptor initialization and IRP linkage.

Allocator is an opaque frontier. This verifies owned synthetic handoffs, not
actual allocation, PFN residency, lock/unlock progress or Windows lifetime.
"""
from v57_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UcError
from unicorn import x86_const as U

BASE=0x80100000;START=BASE+0x11777;STOP=0x70000
REGS=['eax','ecx','edx','ebx','esp','ebp','esi','edi']

def machine():
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(BASE,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(BASE,p.get_memory_mapped_image())
    for a,n in [(STOP,4096),(0x80000,0x4000),(0x90000,0x10000),(0xa0000,4096)]:u.mem_map(a,n)
    return u

def w32(u,a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
def r32(u,a):return struct.unpack('<I',u.mem_read(a,4))[0]

def setup(u,length,offset,secondary,chain,quota=False,mdl=0x90000,frame=0x80800,irp=0xa0000):
    va=0x420000+offset;pages=(offset+length+4095)//4096;fixed=pages<=23;flags=(8 if fixed else 0)|(0x4000 if quota else 0)
    u.mem_write(frame-0x800,b'\xa5'*4096);u.mem_write(mdl,b'\x96'*256)
    nodes=[0x91000+n*128 for n in range(chain)]
    for n,node in enumerate(nodes):u.mem_write(node,bytes([0x40+n])*120);w32(u,node,nodes[n+1]if n+1<chain else 0)
    w32(u,irp+4,nodes[0]if nodes else 0)
    for a,v in [(frame-20,0x778899aa),(frame-16,0x66778899),(frame-12,0x44556677),(frame-8,offset),
        (frame-4,flags<<16 if flags==8 else ((8<<16)|0x4000)if flags==0x4008 else flags),
        (frame,0x55667788),(frame+4,STOP),(frame+8,va),(frame+12,length),(frame+16,secondary),(frame+20,0),(frame+24,irp)]:w32(u,a,v)
    # Local words are independent: fixed flag at EBP-2, quota flag at EBP-4.
    u.mem_write(frame-4,struct.pack('<HH',0x4000 if quota else 0,8 if fixed else 0))
    state=dict(eax=0x11223344,ecx=mdl,edx=0x33445566,ebx=length,esp=frame-20,ebp=frame,esi=0x66778899,edi=va)
    for k,v in state.items():u.reg_write(getattr(U,'UC_X86_REG_'+k.upper()),v)
    u.reg_write(U.UC_X86_REG_EFLAGS,2)
    return dict(length=length,offset=offset,secondary=secondary,chain=chain,quota=quota,mdl=mdl,frame=frame,irp=irp,va=va,pages=pages,flags=flags,nodes=nodes)

def main():
    source=read(ROOT/'performance-v55/MDL/active-allocation-lifetime-contracts.json')
    binding=next(r for r in source['function_bindings']if r['name']=='IoAllocateMdl')
    assert binding['original_NT4_body_equal']and binding['resident_disk_equal']
    emit('MDL/chain-handoff-predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        source_binding_sha256=sha(ROOT/'performance-v55/MDL/active-allocation-lifetime-contracts.json'),
        starts_RVA=0x11777,ends='original RET20',opaque_allocator_frontier=True,
        positive_domain='Fresh own256byte descriptor, positive valid length, finite acyclic disjoint own chain, exclusive attachment, SecondaryBuffer implies nonnull head',
        lengths=[1,4095,4096,4097,23*4096,24*4096],offsets=[0,4095],secondary_chain_lengths={'false':[0,1,2,7,23],'true':[1,2,7,23]},quota_modes=[False,True],expected_positive_cases=216,
        checks='Exact256byte descriptor including untouched Process/MappedSystemVa/PFN area; exact chain and IRP writes; saved GPR and RET20 ABI',
        negatives=['SecondaryBuffer with null head','Fresh descriptor aliases existing chain node','Two unsynchronized appenders interleaved immediately before final link store'],
        no_allocation_success_stub_or_capacity_residency_generation_lifetime_or_OS_certificate=True,no_old_accepted_campaign_replay=True))
    u=machine();rows=[]
    for length in [1,4095,4096,4097,23*4096,24*4096]:
        for offset in [0,4095]:
            for secondary in [0,1]:
                for chain in ([0,1,2,7,23]if not secondary else[1,2,7,23]):
                    for quota in [False,True]:
                        s=setup(u,length,offset,secondary,chain,quota);initial=bytes(u.mem_read(s['mdl'],256));expected=bytearray(initial)
                        for a,v in [(0,0),(0x10,s['va']&~4095),(0x14,length),(0x18,offset)]:struct.pack_into('<I',expected,a,v)
                        struct.pack_into('<HH',expected,4,28+4*s['pages'],s['flags'])
                        oldnodes={node:bytes(u.mem_read(node,120))for node in s['nodes']}
                        if secondary:before=bytearray(oldnodes[s['nodes'][-1]]);struct.pack_into('<I',before,0,s['mdl']);oldnodes[s['nodes'][-1]]=bytes(before)
                        u.emu_start(START,STOP,count=1000)
                        assert u.reg_read(U.UC_X86_REG_EIP)==STOP and u.reg_read(U.UC_X86_REG_EAX)==s['mdl']
                        assert u.reg_read(U.UC_X86_REG_ESP)==s['frame']+28
                        for k,v in [('edi',0x778899aa),('esi',0x66778899),('ebx',0x44556677),('ebp',0x55667788)]:assert u.reg_read(getattr(U,'UC_X86_REG_'+k.upper()))==v
                        assert bytes(u.mem_read(s['mdl'],256))==bytes(expected)
                        assert all(bytes(u.mem_read(node,120))==data for node,data in oldnodes.items())
                        assert r32(u,s['irp']+4)==(s['nodes'][0]if secondary else s['mdl'])
                        rows.append(dict(case=len(rows),**{k:s[k]for k in ['length','offset','secondary','chain','quota','pages','flags']},Size=28+4*s['pages']))
    assert len(rows)==216
    # Invalid null-head handoff: preserve exact original fault frontier.
    s=setup(u,1,0,1,0);error=None
    try:u.emu_start(START,STOP,count=1000)
    except UcError as ex:error=str(ex)
    null_head=dict(error=error,EIP=hex(u.reg_read(U.UC_X86_REG_EIP)),original_null_dereference_frontier_observed=error is not None and u.reg_read(U.UC_X86_REG_EIP)==BASE+0x117d3)
    assert null_head['original_null_dereference_frontier_observed']
    # Invalid freshness: reusing an already-linked object yields a self-cycle.
    s=setup(u,1,0,1,1,mdl=0x91000);u.emu_start(START,STOP,count=1000)
    freshness=dict(returned=r32(u,0xa0004),next=r32(u,0x91000),self_cycle=r32(u,0xa0004)==r32(u,0x91000)==0x91000)
    assert freshness['self_cycle']
    # Actual byte interleaving: both traverse the same null terminal Next.
    s=setup(u,1,0,1,1,mdl=0x90000,frame=0x80800);u.emu_start(START,BASE+0x117df,count=1000);assert u.reg_read(U.UC_X86_REG_EIP)==BASE+0x117df;first=u.context_save()
    # Preserve shared old chain; initialize a second caller's own frame/descriptor.
    s2=setup(u,1,0,1,1,mdl=0x90400,frame=0x82800);u.emu_start(START,STOP,count=1000);after_second=r32(u,0x91000)
    u.context_restore(first);u.emu_start(BASE+0x117df,STOP,count=1000);after_first=r32(u,0x91000)
    interleaving=dict(second_returned_mdl=0x90400,link_after_second=after_second,first_returned_mdl=u.reg_read(U.UC_X86_REG_EAX),link_after_first=after_first,
        both_calls_returned_but_second_unreachable=after_second==0x90400 and after_first==0x90000 and r32(u,0x90000)==0)
    assert interleaving['both_calls_returned_but_second_unreachable']
    emit('MDL/chain-handoff-byte-results.json',dict(time_UTC=utcnow(),positive_cases=len(rows),rows=rows,
        descriptor_whole256bytes_saved_GPR_RET20_IRP_and_old_nodes_checked=True,untouched8headerbytes_and_PFNarea_preserved=True,
        null_head_negative=null_head,freshness_negative=freshness,unsynchronized_append_interleaving=interleaving,
        preconditions_necessary_not_removed=True,allocator_thread_safety_not_IRP_chain_serialization=True,
        post_allocator_frontier_not_actual_allocation_capacity_residency_or_generation_lifetime_certificate=True,
        original_NT4_bytes_no_candidate_or_patch=True,protocol_sha256=sha(OUT/'MDL/chain-handoff-predeclared.json')))
    print('MDL original post-allocation handoff:',len(rows),'new cases pass; null-head,freshness,self-cycle and unsynchronized-append negatives preserved',flush=True)

if __name__=='__main__':main()
