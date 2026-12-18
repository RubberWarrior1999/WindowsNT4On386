from v56_common import *
from build_guest_v56 import build
s=(ROOT/'sync_desktop_v56.c').read_text().replace('J[1024]','J[2048]').replace('V56SYNC.BIN','V56S2.BIN')
raw=r'''
static volatile DWORD Fn,Kind,SavedSp,Out[9],Desired,Comparand;static volatile LONG Counter;
static const DWORD Inputs[8]={0,1,0xffffffff,0x7fffffff,0x80000000,0xfffffffe,0xffff,0x10000};
static __attribute__((noinline)) void raw56(void){__asm__ __volatile__(
 "pushl %%ebx;pushl %%ebp;pushl %%esi;pushl %%edi;movl %%esp,_SavedSp;"
 "cmpl $3,_Kind;jne 1f;pushl _Comparand;pushl _Desired;jmp 2f;"
 "1:cmpl $2,_Kind;jb 2f;pushl _Desired;2:pushl $_Counter;"
 "movl $0x11223344,%%eax;movl $0x22334455,%%ecx;movl $0x33445566,%%edx;"
 "movl $0x44556677,%%ebx;movl $0x55667788,%%ebp;movl $0x66778899,%%esi;movl $0x778899aa,%%edi;"
 "pushl $0x202;popfl;call *_Fn;pushfl;pushal;movl %%esp,%%esi;movl $_Out,%%edi;movl $9,%%ecx;cld;rep movsl;"
 "addl $36,%%esp;popl %%edi;popl %%esi;popl %%ebp;popl %%ebx;":::"eax","ecx","edx","memory","cc");}
'''
s=s.replace('static void begin56(',raw+'\nstatic void begin56(')
block=r'''
 begin56(23);J[18]=GetTickCount();J[21]=(DWORD)&Counter;
 {static const char*Names[5]={"InterlockedIncrement","InterlockedDecrement","InterlockedExchangeAdd","InterlockedCompareExchange","InterlockedExchange"};
  for(DWORD kind=0;kind<5;kind++){
   Fn=(DWORD)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),Names[kind]);Kind=kind;if(!Fn){J[1]++;break;}
   for(DWORD n=0;n<16;n++){
    DWORD old=Inputs[n%8],delta=Inputs[(n+1)%8],slot=256+(kind*16+n)*16;Counter=(LONG)old;
    Desired=(kind==2)?delta:0xa5000000+n;Comparand=(n<8)?old:old^1;
    raw56();J[slot]=kind;J[slot+1]=old;J[slot+2]=Desired;J[slot+3]=Comparand;J[slot+4]=(DWORD)Counter;J[slot+5]=SavedSp;
    for(DWORD k=0;k<9;k++)J[slot+6+k]=Out[k];J[slot+15]=0x56a00000+kind*16+n;
    DWORD wanted=(kind==0)?old+1:(kind==1)?old-1:(kind==2)?old+Desired:(kind==3)?((Comparand==old)?Desired:old):Desired;
    DWORD returned=(kind<2)?wanted:old;
    if((DWORD)Counter!=wanted||Out[7]!=returned||Out[3]+4!=SavedSp||Out[0]!=0x778899aa||Out[1]!=0x66778899||Out[2]!=0x55667788||Out[4]!=0x44556677)J[1]++;
    J[9]++;}
  }}J[19]=GetTickCount();end56();
'''
needle='J[13]=GetTickCount();end56();';assert s.count(needle)==1;s=s.replace(needle,needle+block)
p=ROOT/'sync_desktop_r2_v56.c';put(p,s.encode());record=build(p,OUT/'sync-desktop-lab-r2');emit('sync-desktop-build-r2.json',record)
protocol=read(OUT/'sync-profile-predeclared.json');protocol.update(revision=2,source_sha256=sha(p),exe_sha256=record['exe_sha256'],journal='V56S2.BIN',journal_bytes=8192,
    raw_API_cases=80,raw_API_case_contract='PUSHFD-visible flags and8GPR snapshots directly after unchanged APIs; RF/VM not observed by PUSHFD; original scalar XADD arithmetic reference separated from adapted CAS/XCHG raw contracts',
    original_scalar_CF_law_sha256=sha(OUT/'XADD/kernel32-carry-contract.json'),prior_unexecuted_profile_retained=True,
    no_previous_accepted_raw_API_architectural_campaign_replayed=True)
protocol['phases']['23']='80 own-buffer raw Interlocked API snapshots across boundary values; new carry-contract hypothesis'
emit('sync-profile-predeclared-r2.json',protocol)
binding=read(OUT/'sync-profile-binding.json');binding['protocol_sha256']=sha(OUT/'sync-profile-predeclared-r2.json');binding['preferred_lab']='sync-desktop-lab-r2';binding['preferred_journal']='V56S2.BIN'
emit('sync-profile-binding-r2.json',binding)
print('Preferred OS profile r2 built: same sync/desktop phases plus80 raw API snapshots; original reference only; no A/A timing repetition')
