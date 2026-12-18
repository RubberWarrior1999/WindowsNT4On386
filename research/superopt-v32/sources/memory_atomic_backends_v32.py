"""Separate bounded research models. These never authorize an OS rewrite.

Permission/COW and interleaving effects are explicit; no memory instruction is
silently treated as a removable pure expression by the register backend.
"""
from superopt_v32 import DEST,z,BV
from dataclasses import dataclass
import itertools,json
@dataclass(frozen=True)
class Page:
 present:bool=True
 user:bool=True
 writable:bool=True
 cow:bool=False
 volatile:bool=False

def access(pages,address,width,write=False,ring=3,segment_base=0,segment_limit=0xffffffff,SS=False):
 if address<0 or width<1 or address+width-1>segment_limit:return dict(ok=False,vector=12 if SS else 13,stage='segment',write=write)
 linear=(segment_base+address)&0xffffffff;trace=[];privatized=[]
 for va in range(linear,linear+width):
  page=pages.get(va>>12,Page(present=False));trace.append(va)
  if not page.present or ring==3 and not page.user:return dict(ok=False,vector=14,address=va,write=write,prior_bytes=trace[:-1],privatized=privatized)
  if write and not page.writable and not page.cow:return dict(ok=False,vector=14,address=va,write=True,prior_bytes=trace[:-1],privatized=privatized)
  if write and page.cow and va>>12 not in privatized:privatized.append(va>>12)
 return dict(ok=True,read_or_write='write' if write else 'read',linear=linear,width=width,privatized=privatized,volatile=any(pages[v>>12].volatile for v in trace))

def single_cas(memory,expected,desired):return (desired if memory==expected else memory,memory)
def interleaved_compare_write(memory,expected,desired,other):
 observed=memory;matches=observed==expected;memory=other
 if matches:memory=desired
 return memory,observed

def main():
 # Memory permission counterexamples are architectural obligations independent
 # from an equality of final integer expressions.
 noaccess=access({},0x1234,4);assert noaccess['vector']==14
 zero_after_load_equals_xor=True;assert not noaccess['ok'] # load;AND 0 cannot disappear
 readonly=access({1:Page(writable=False)},0x1000,4,write=True);assert readonly['vector']==14
 cow=access({1:Page(writable=False,cow=True)},0x1000,4,write=True);assert cow['ok'] and cow['privatized']==[1]
 crossed=access({1:Page()},0x1fff,4,write=True);assert crossed['vector']==14 and crossed['address']==0x2000
 segment=access({},0xffff,4,segment_limit=0xffff,SS=True);assert segment['vector']==12
 volatile=access({1:Page(volatile=True)},0x1000,4);assert volatile['volatile']
 # Removing the second read is not allowed with independently changing memory.
 first,second=z.BitVecs('first_read second_read',32);s=z.Solver();s.add(first!=second);assert s.check()==z.sat
 cas_vs_xchg=[];races=[]
 for memory,expected,desired,other in itertools.product(range(3),repeat=4):
  native=single_cas(memory,expected,desired);exchange=(desired,memory)
  if native!=exchange:cas_vs_xchg.append(dict(memory=memory,expected=expected,desired=desired,CAS=native,XCHG=exchange))
  broken=interleaved_compare_write(memory,expected,desired,other)
  allowed={ (other,single_cas(memory,expected,desired)[1]), single_cas(other,expected,desired)}
  # The other writer either executes after CAS (final memory=other) or before
  # CAS (comparison must observe/recheck other). A split read/write can violate both.
  if broken not in allowed:races.append(dict(memory=memory,expected=expected,desired=desired,other=other,split=broken,linearizable_outcomes=list(allowed)))
 assert cas_vs_xchg and races
 # All read/compare/write inside a UP interrupt-masked commit is an indivisible
 # CAS in this bounded scheduler. Fault resolution happens before it and can
 # change memory, so the comparison must use the post-resolution value.
 revalidation=[]
 for initial,expected,desired,after in itertools.product(range(3),repeat=4):
  after_fault=single_cas(after,expected,desired);stale=interleaved_compare_write(initial,expected,desired,after)
  if stale!=after_fault:revalidation.append(dict(initial=initial,after_fault=after,expected=expected,desired=desired,revalidated=after_fault,stale=stale))
 assert revalidation
 result=dict(passed=True,independent_backends=True,release_enabled=False,scope='Bounded research contracts, not x86/NT full exception or concurrent-machine certification',
  memory=dict(read_fault=noaccess,readonly_failed_CAS_still_has_write_intent=readonly,failed_CAS_COW_privatization=cow,cross_page=crossed,SS_before_PF=segment,volatile=volatile,independent_reads_can_differ=True),
  atomic=dict(CAS_not_XCHG_counterexamples=cas_vs_xchg,split_CAS_non_linearizable=races,fault_resolution_requires_recompare=revalidation,UP_only=True,SMP_CLI_not_a_lock=True),
  pending=['Full memory data/state/flag semantics and NT fault-priority/context mapping','MMIO and access-order model','Concurrent architecture/memory-order proof and native CMPXCHG failure write behavior','CPL/CR0.WP/PDE/PTE/guard/NT COW implementation validation','Physical/new-variant instruction-fetch and fault recovery tests'])
 (DEST/'memory-atomic-research.json').write_text(json.dumps(result,indent=2)+'\n');print('Independent memory/atomic research models: negative permission/COW/race cases retained; OS release disabled',flush=True)
if __name__=='__main__':main()
