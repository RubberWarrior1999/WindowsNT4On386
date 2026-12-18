"""New actual-NT4 qualification of complete selected XADD bodies, no timing replay."""
from v58_common import *

def main():
    s=(ROOT/'full_helper_kernel_v58.c').read_text()
    s=s.replace('FullPayload58','AtomicPayload58').replace('full_helper_units_v58.h','atomic_kernel_units_v58.h').replace("'F','H','K'","'X','A','K'")
    s=s.replace('if(!Active58||Kind58<4','if(!Active58||Kind58<3')
    s=s.replace('static DWORD KernelTarget58[4];','static DWORD KernelTarget58[4];\nstatic volatile DWORD Value58;\nstatic const DWORD Values58[4]={0,1,0x7fffffff,0xffffffff},Operands58[4]={1,0xffffffff,1,1},InputFlags58[4]={0,0x8d5,0x45,0x890};')
    lo=s.index('static __attribute__((noinline)) void invoke58');hi=s.index('\nNTSTATUS __stdcall DriverEntry',lo)
    s=s[:lo]+'''static __attribute__((noinline)) void invoke58(void){__asm__ __volatile__(
 "pushl %%ebx;pushl %%ebp;pushl %%esi;pushl %%edi;movl %%esp,_SavedSp58;"
 "leal -40(%%esp),%%eax;movl %%eax,_Source58;movl $2f,_RecoverPc58;"
 "movl _Seed58,%%eax;movl _Target58,%%ecx;movl $0x33445566,%%edx;movl $0x44556677,%%ebx;movl $0x55667788,%%ebp;movl $0x66778899,%%esi;movl $0x778899aa,%%edi;"
 "pushl _SourceFlags58;popfl;call *_Fn58;"
 "2:pushfl;pushal;movl %%esp,%%esi;movl $_FinalOut58,%%edi;movl $9,%%ecx;cld;rep movsl;"
 "movl _Source58,%%esi;subl $168,%%esi;movl $_Snapshot58,%%edi;movl $32,%%ecx;rep movsl;"
 "pushl _EntryFlags58;popfl;movl _SavedSp58,%%esp;popl %%edi;popl %%esi;popl %%ebp;popl %%ebx;"
 :::"eax","ecx","edx","memory","cc");}
'''+s[hi:]
    # The selected unit owns PUSHFD/CLI/PUSHAD. On caught failure the native
    # unwind has completed; restore that exact frame before the own caller.
    s=s.replace('cli;movl _Source58,%%esp;jmp *_RecoverPc58','cli;movl _Source58,%%esp;popal;popfl;leal 4(%%esp),%%esp;jmp *_RecoverPc58')
    lo=s.index(' for(DWORD v=0;v<3;v++){');hi=s.index(' frame.Previous=',lo)
    s=s[:lo]+''' for(DWORD v=0;v<3;v++){
  BYTE*p=pool+v*160;for(DWORD k=0;k<160;k++)p[k]=0xcc;
  for(DWORD k=0;k<UnitBytes58[v];k++)p[k]=AtomicPayload58[v][k];p[128]=0xc3;
  *(DWORD*)(p+13)=(DWORD)(p+10)-base;
  *(DWORD*)(p+39)=base+0xf2c40-(DWORD)(p+43);
  *(DWORD*)(p+UnitBytes58[v]-4)=128-UnitBytes58[v];
 }
 J58[29]=480;J58[30]=(DWORD)I386StaticPrepareWrite;
 for(DWORD k=0;k<480;k++)((volatile BYTE*)(J58+8192))[k]=pool[k];
'''+s[hi:]
    s=s.replace('3*544','3*160')
    lo=s.index(' for(DWORD seed=0;');hi=s.index(' __asm__ __volatile__("movl %0,%%fs:0"::"r"(previous)',lo)
    s=s[:lo]+''' for(DWORD arithmetic=0;arithmetic<4&&!Errors58;arithmetic++)for(DWORD kind=0;kind<5&&!Errors58;kind++)for(DWORD version=0;version<3&&!Errors58;version++){
  DWORD id=arithmetic*15+kind*3+version,a=64+id*128;void*user=0;DWORD bytes=8192;NTSTATUS alloc=0,freed=0;
  Kind58=kind;Version58=version;Seed58=Operands58[arithmetic];Value58=Values58[arithmetic];Length58=4;
  if(kind){alloc=ZwAllocateVirtualMemory((void*)-1,&user,0,&bytes,0x3000,kind>=3?2:4);if(alloc<0||!user){Errors58|=8;J58[a+99]=(DWORD)alloc;break;}}
  KernelTarget58[0]=Value58;KernelTarget58[1]=0x87654321;
  Target58=kind==0?(DWORD)KernelTarget58:(DWORD)user+(kind==2?4094:32);
  if(kind==1||kind==2)*(volatile DWORD*)Target58=Value58;
  if(kind>=3){volatile BYTE t=*(volatile BYTE*)Target58;(void)t;}
  DWORD before=*(volatile DWORD*)Target58;
  Fn58=(DWORD)(pool+version*160);SourceFlags58=(EntryFlags58&~(0x8d5|0x400|0x100|0x10000))|2|InputFlags58[arithmetic];
  if(kind==4)SourceFlags58&=~0x200;
  J58[a]=id;J58[a+1]=version;J58[a+2]=Seed58;J58[a+3]=kind;J58[a+4]=Target58;J58[a+5]=Length58;
  J58[a+6]=SourceFlags58;J58[a+7]=before;J58[a+98]=(DWORD)user;J58[a+99]=(DWORD)alloc;J58[25]=a;
  Active58=1;Thrown58=0;invoke58();Active58=0;
  J58[a+8]=Thrown58;J58[a+9]=Source58;J58[a+10]=base+0x356d4;J58[a+11]=Fn58;
  for(DWORD k=0;k<9;k++)J58[a+12+k]=FinalOut58[k];
  for(DWORD k=0;k<32;k++)J58[a+30+k]=Snapshot58[k];
  J58[a+71]=*(volatile DWORD*)Target58;J58[a+72]=KernelTarget58[1];J58[a+73]=KernelTarget58[0];J58[a+75]=Value58;J58[a+76]=arithmetic;
  if(Thrown58!=(kind>=3))Errors58|=16;
  __asm__ __volatile__("movl %%fs:0,%0":"=r"(now));J58[a+74]=now;if(now!=OwnFrame58)Errors58|=32;
  if(user){DWORD z=0;freed=ZwFreeVirtualMemory((void*)-1,&user,&z,0x8000);if(freed<0)Errors58|=64;}
  J58[a+100]=(DWORD)freed;J58[a+101]=(DWORD)user;J58[4]++;J58[1]=Errors58;
 }
'''+s[hi:]
    lo=s.index('  for(DWORD v=0;v<3;v++)for(DWORD k=0;k<529;k++)if');hi=s.index('\n  ExFreePool',lo)
    s=s[:lo]+'  for(DWORD k=0;k<480;k++)if(((volatile BYTE*)pool)[k]!=((volatile BYTE*)(J58+8192))[k])Errors58|=256;'+s[hi:]
    put(ROOT/'atomic_kernel_v58.c',s.encode())
    # Build/link/loader procedures are identical to the callback-qualified
    # owned driver; all source bodies, relocation fields and protocols differ.
    b=(ROOT/'build_full_helper_kernel_r3_v58.py').read_text()
    b=b.replace('full-helper-kernel-probe-r3','atomic-kernel-probe-r1').replace('full_helper_kernel_v58.c','atomic_kernel_v58.c').replace('full_helper_units_v58.h','atomic_kernel_units_v58.h').replace('V58FH.SYS','V58XA.SYS').replace('V58FullHelperR3','V58AtomicR1').replace('V58FHL.BIN','V58XAL.BIN').replace('V58FHK.BIN','V58XAK.BIN')
    lo=b.index('    sources=');hi=b.index('    env=dict(',lo)
    b=b[:lo]+'''    sources=[OUT/'atomic-EA-fold/original-selected-XADD87.bin',OUT/'atomic-EA-fold/candidate-selected-XADD87.bin',OUT/'atomic-FLAG-merge/EA-plus-flags-compact-selected83.bin']
    bodies=[p.read_bytes()for p in sources];assert list(map(len,bodies))==[87,87,83]
    for x in bodies:
        assert x[5:11]==bytes.fromhex('e8000000005b')and x[11:13]==bytes.fromhex('81eb')and x[38]==0xe8 and x[-5]==0xe9
    dest.mkdir();header='static const DWORD UnitBytes58[3]={87,87,83};\\nstatic const BYTE AtomicPayload58[3][160] __attribute__((section(".text$unit"),aligned(16)))={'+','.join('{'+','.join(map(str,x))+'}'for x in bodies)+'};\\n'
    put(dest/'atomic_kernel_units_v58.h',header.encode());put(dest/'atomic_kernel_v58.c',(ROOT/'atomic_kernel_v58.c').read_bytes())
'''+b[hi:]
    b=b.replace("assert linked.get_data(symbols['_FullPayload58'],1587)==b''.join(bodies)","assert linked.get_data(symbols['_AtomicPayload58'],480)==b''.join(x+bytes(160-len(x))for x in bodies)")
    b=b.replace("replace('L58[68]!=6','L58[68]!=48')","replace('L58[68]!=6','L58[68]!=60')")
    b=b.replace("loader=loader.replace('V58PrefixProbeR2M1','V58FullHelperR2')","lo=loader.index(' SC_HANDLE previous58=');hi=loader.index(' DWORD chars58=',lo);loader=loader[:lo]+loader[hi:]")
    lo=b.index('    emit(\'atomic-kernel-probe-r1/predeclared.json\'');b=b[:lo]+'''    emit('atomic-kernel-probe-r1/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),driver_source_sha256=sha(ROOT/'atomic_kernel_v58.c'),driver=str(driver.relative_to(ROOT)),driver_sha256=sha(driver),loader_lab=str(lab.relative_to(OUT)),loader_sha256=built['exe_sha256'],guest_files='atomic-kernel-probe-r1/guest-files.json',journal='V58XAL.BIN',journal_bytes=65792,
        expected_cases=60,versions=['original87','EA87','EA_FLAGS83'],kinds=['kernel resident','user touchedRW','user crosspageRW','userRO_IF1','userRO_IF0'],initial_values=[0,1,0x7fffffff,0xffffffff],addends=[1,0xffffffff,1,1],incoming_arithmetic_FLAGS=[0,0x8d5,0x45,0x890],
        units=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p),bytes=len(x))for p,x in zip(sources,bodies)],typed_rebinding_offsets=[13,39,'len-4'],private_RET_offset=128,unit_stride=160,
        actual_canonical_helper_original529=True,original_MM_and_ExRaiseStatus_and_RtlUnwind=True,expected_noncontinuable_exceptions=24,callback_activation_machine_stores=stores,
        no_new_PIT_measurement_or_accepted_campaign_replay=True,no_IDT_PTE_MSR_or_shared_kernel_code_changes=True,scope='Complete selected XADD fallback components using real canonical NT4 helper and native MM/error unwinding, own RAM only; not complete CPU selector or optimized kernel image.',no_admission=True))
    print('Complete selected XADD NT4 components prepared60newcases; actual helper, native unwind, no timing replay')

if __name__=='__main__':main()
'''
    put(ROOT/'build_atomic_kernel_v58.py',b.encode())
    emit('atomic-kernel-probe-derivation.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),driver_source_sha256=sha(ROOT/'atomic_kernel_v58.c'),builder_sha256=sha(ROOT/'build_atomic_kernel_v58.py'),old_full_helper_sources_and_artifacts_unmodified=True,new_selected_XADD_component_not_previous_helper_campaign_replay=True,no_native_experiment_started=True))
    print('New XADD actual-NT4 component source and builder derived')

if __name__=='__main__':main()
