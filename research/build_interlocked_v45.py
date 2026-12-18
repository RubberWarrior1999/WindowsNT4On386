"""A smaller resident-RW prototype, never an export replacement."""
from v45_common import *
import build_component_v44_r3 as previous,inspect

def main():
    old=(ROOT/'interlocked_user_v44_r3.h').read_text();head=old[:old.index('#define SAVE44')];tail=old[old.index('static __attribute__((naked,noinline)) void invoke_api44'):]
    funcs=[]
    for name,desired,finish,args in [('inc','leal 1(%ebx),%edx;','addl $1,%eax;',4),('dec','leal -1(%ebx),%edx;','subl $1,%eax;cmc;',4),('add','movl 16(%esp),%edx;addl %ebx,%edx;','movl %eax,%edx;addl 16(%esp),%edx;',8)]:
        parameters='volatile LONG*p'+(',LONG value'if args==8 else '')
        asm='pushl %ebx;pushl %edx;movl 12(%esp),%ecx;movl (%ecx),%ebx;1:'+desired+'pushl %ebx;pushl %edx;pushl %ecx;call *_cas44;cmpl %ebx,%eax;je 2f;movl %eax,%ebx;movl 12(%esp),%ecx;jmp 1b;2:movl 12(%esp),%ecx;'+finish+'popl %edx;popl %ebx;ret $'+str(args)+';'
        funcs.append('static __attribute__((naked,noinline)) LONG WINAPI fast_'+name+'44('+parameters+'){__asm__ volatile("'+asm+'");}')
    # The fourth timing pair is the same CAS path on both arms: A/A control.
    tail=tail.replace('if(op==0)return', 'if(op==3)return cas44(p,*p+1,*p);if(op==0)return')
    tail=tail.replace('for(op=0;op<3;op++){\n  S[1]=700+op;','for(op=0;op<4;op++){\n  S[1]=700+op;')
    put(ROOT/'interlocked_user_v45.h',(head+'\n'.join(funcs)+'\n'+tail).encode())
    c=(ROOT/'component_atomic_v44_r3.c').read_text();c=c[:c.index('void WINAPI entry(void)')]
    c=c.replace('interlocked_user_v44_r3.h','interlocked_user_v45.h').replace('static __attribute__((naked,noinline)) void invoke44','static __attribute__((naked,noinline,used)) void invoke44')
    c+='''void WINAPI entry(void){HANDLE mapping;BOOL ok;mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x45000001);S=(volatile DWORD*)MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x45000002);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);ok=interlocked44();S[3]=ok?0:0x45000003;S[2]=ok?0x43b0d00d:0x43b0bad0;S[1]=590;Sleep(5000);ExitProcess(ok?0:1);}\n'''
    put(ROOT/'component_atomic_v45.c',c.encode())
    body=inspect.getsource(previous.main);body=body.replace('component-lab-r3','interlocked-lab').replace("ROOT/'component_atomic_v44_r3.c'","ROOT/'component_atomic_v45.c'").replace("OUT/'sources'","REF/'sources'").replace("ROOT/'interlocked_user_v44_r3.h'","ROOT/'interlocked_user_v45.h'")
    body=body.replace("(ROOT/'superopt-v43/workload-lab-r5'/name)","(REF/'component-lab-r3'/name)").replace("OUT/'sources/csrsrv.dll'","REF/'sources/csrsrv.dll'").replace("OUT/'sources/kernel32.dll'","REF/'sources/kernel32.dll'")
    body=body.replace('trials=60','trials=0').replace('source_windows=[0x2179,0x21c6,0x21da]','source_windows=[]')
    scope=dict(previous.__dict__,OUT=OUT,REF=REF,emit=emit);exec(compile(body,'<smaller v45 Interlocked prototype compiler>','exec'),scope);scope['main']()
    emit('interlocked-scope.json',dict(register_saves=2,old_register_saves=5,flag_mask_merge_removed=True,requires_CAS_nonarithmetic_flag_contract=True,operand_must_not_alias_helper_stack=True,old_CSR_component_results_reused=True,global_export_replacement=False))

if __name__=='__main__':main()
