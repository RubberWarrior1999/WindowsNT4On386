"""Instrument real live objects with authoritative process-memory queries."""
from v51_common import *
def main():
    source=(ROOT/'SHELL_lifecycle_v51_r2.c').read_text()
    needle='  ULONG added=add(folder);'
    addition='''  MEMORY_BASIC_INFORMATION object_region,stack_region;DWORD stack_base,stack_limit;__asm__ volatile("movl %%fs:4,%0":"=r"(stack_base));__asm__ volatile("movl %%fs:8,%0":"=r"(stack_limit));DWORD object_query=VirtualQuery(folder,&object_region,sizeof(object_region)),stack_query=VirtualQuery(&object_region,&stack_region,sizeof(stack_region));HANDLE shell_heap=*(HANDLE*)((BYTE*)shell+0x8d858);DWORD heap_valid=HeapValidate(shell_heap,0,folder);DWORD row=64+records*16;note(8,(DWORD)folder,gen,object_query,stack_query,heap_valid,(DWORD)object_region.AllocationBase,(DWORD)stack_region.AllocationBase);J[row+8]=(DWORD)object_region.BaseAddress;J[row+9]=object_region.RegionSize;J[row+10]=object_region.State;J[row+11]=object_region.Protect;J[row+12]=stack_base;J[row+13]=stack_limit;J[row+14]=(DWORD)&object_region;J[row+15]=(DWORD)shell_heap;if(!object_query||!stack_query||!heap_valid||object_region.AllocationBase==stack_region.AllocationBase||(((DWORD)folder+12)&3))errors++;
  ULONG added=add(folder);'''
    assert needle in source;source=source.replace(needle,addition)
    put(ROOT/'SHELL_lifecycle_v51_r3.c',source.encode())
    emit('SHELL-lifecycle-r3-contract.json',dict(parent_source_sha256=sha(ROOT/'SHELL_lifecycle_v51_r2.c'),
        source_sha256=sha(ROOT/'SHELL_lifecycle_v51_r3.c'),
        decision='Do actual SHELL allocations satisfy the conditional heap-versus-complete-stack premise?',
        real_heap_handle_source_global_rva=0x8d858,HeapValidate_while_owned=True,
        VirtualQuery_object_and_stack_allocation_identity=True,TEB_StackBase_and_StackLimit_captured=True,
        no_access_after_final_Release=True,local_repeat_index_not_assumed_allocator_generation=True,
        prototype_revisions_r1_r2_not_executed=True))
if __name__=='__main__':main()
