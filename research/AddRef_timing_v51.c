#include <windows.h>
void* memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
typedef LONG(WINAPI*ADDREF)(void*);
static LONG(WINAPI*inc51)(volatile LONG*);
static DWORD J[65536],used,errors;static volatile DWORD*S;
static BYTE oldcode[21]={0x56,0x8b,0x74,0x24,8,0x83,0xc6,12,0x56,0xff,0x15,0,0,0,0,0x8b,6,0x5e,0xc2,4,0};
static BYTE newpart[7]={0x8b,0xce,0xf0,0x83,0x41,0,1};
static void fail(DWORD why){if(S){S[11]=why;S[2]=0x43b0bad0;S[21]=2;}ExitProcess(why);}
static void select_code(BYTE*code,DWORD arm){DWORD old,n;if(!VirtualProtect(code,4096,PAGE_EXECUTE_READWRITE,&old))fail(0x51010010);for(n=0;n<21;n++)code[n]=oldcode[n];if(arm)for(n=0;n<7;n++)code[8+n]=newpart[n];if(!VirtualProtect(code,4096,PAGE_EXECUTE_READ,&old)||!FlushInstructionCache(GetCurrentProcess(),code,21))fail(0x51010011);}
void WINAPI entry(void){HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x51010001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x51010002);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
 inc51=(void*)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedIncrement");if(!inc51)fail(0x51010003);*(DWORD*)(oldcode+11)=(DWORD)&inc51;
 BYTE*code=VirtualAlloc((void*)0x62000000,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);BYTE*object=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);if(!code||code!=(void*)0x62000000||!object||!VirtualLock(code,4096)||!VirtualLock(object,4096)||!VirtualLock((void*)S,16384))fail(0x51010004);
 volatile LONG*count=(volatile LONG*)(object+12);ADDREF fn=(ADDREF)code;LARGE_INTEGER frequency,q0,q1;QueryPerformanceFrequency(&frequency);J[0]=0x5101da7a;J[4]=frequency.LowPart;J[5]=frequency.HighPart;J[6]=(DWORD)code;J[7]=GetCurrentThreadId();J[8]=(DWORD)object;J[9]=(DWORD)inc51;J[10]=(DWORD)&inc51;
 DWORD arm,epoch,len,pair,order,group,phase,n,at,i,sum,tick0,tick1,priority,ok;DWORD lengths[4]={64,256,1024,4096};
 /* Functional checks stay outside timed regions. Both images execute at the same address. */
 for(arm=0;arm<2;arm++){select_code(code,arm);*count=256;if(fn(object)!=257||*count!=257)errors++;}
 S[1]=5100;S[20]=0x51aab001;S[22]=0;S[23]=0;S[21]=1;Sleep(60000);S[21]=3;J[11]=GetTickCount();
 for(epoch=0;epoch<2;epoch++){priority=epoch?HIGH_PRIORITY_CLASS:NORMAL_PRIORITY_CLASS;if(!SetPriorityClass(GetCurrentProcess(),priority)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_NORMAL))fail(0x51010005);Sleep(2000);
 for(len=0;len<4;len++)for(pair=0;pair<3;pair++)for(order=0;order<2;order++)for(group=0;group<8;group++)for(phase=0;phase<4;phase++){
  arm=pair==0?(((phase^(phase>>1))&1)^order):pair==1?0:1;n=lengths[len];select_code(code,arm);*count=256;for(i=0;i<32;i++)fn(object);*count=256;sum=0;S[23]=used+1;
  tick0=GetTickCount();QueryPerformanceCounter(&q0);for(i=0;i<n;i++)sum+=(DWORD)fn(object);QueryPerformanceCounter(&q1);tick1=GetTickCount();
  DWORD expected=n*256+n*(n+1)/2;ok=*count==(LONG)(256+n)&&sum==expected;if(!ok)errors++;
  at=64+used*24;if(at+24>=65536)fail(0x51010006);J[at]=epoch;J[at+1]=n;J[at+2]=pair;J[at+3]=order;J[at+4]=group;J[at+5]=phase;J[at+6]=arm;J[at+7]=(DWORD)(q1.QuadPart-q0.QuadPart);J[at+8]=(DWORD)((q1.QuadPart-q0.QuadPart)>>32);J[at+9]=*count;J[at+10]=sum;J[at+11]=expected;J[at+12]=ok;J[at+13]=tick0;J[at+14]=tick1;J[at+15]=(DWORD)fn;J[at+16]=priority;J[at+17]=GetCurrentThreadId();J[at+18]=(DWORD)code&15;J[at+19]=code[8];J[at+20]=code[9];used++;S[22]=used;
 }}J[12]=GetTickCount();J[1]=used;J[2]=errors;J[3]=0x5101d00d;SetPriorityClass(GetCurrentProcess(),NORMAL_PRIORITY_CLASS);
 DWORD written=0;HANDLE file=CreateFileA("C:\\V51REF.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);BOOL written_ok=file!=INVALID_HANDLE_VALUE&&WriteFile(file,J,sizeof(J),&written,0)&&written==sizeof(J)&&FlushFileBuffers(file);if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);
 S[11]=written_ok?errors:0x51010007;S[2]=written_ok&&!errors?0x43b0d00d:0x43b0bad0;S[1]=5190;S[21]=2;Sleep(5000);VirtualUnlock((void*)S,16384);VirtualUnlock(object,4096);VirtualUnlock(code,4096);VirtualFree(object,0,MEM_RELEASE);VirtualFree(code,0,MEM_RELEASE);ExitProcess(S[11]);}
