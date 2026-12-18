#include <windows.h>
void* memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
typedef LONG(WINAPI*UNARY55)(volatile LONG*);
typedef LONG(WINAPI*BINARY55)(volatile LONG*,LONG);
typedef LONG(WINAPI*CAS55)(volatile LONG*,LONG,LONG);
static UNARY55 inc55,dec55;static BINARY55 add55,exchange55;static CAS55 cas55;
static volatile DWORD*S;static DWORD J[16384],records55,errors55,phase55;
static volatile LONG*counter55;static HANDLE start55;static DWORD round55;
static DWORD H55[8][4][4][16];static BYTE IO55[4096],READ55[4096];
static DWORD*note55(DWORD kind){DWORD at=64+records55*32;if(at+32>16384){errors55++;return J+32;}DWORD*p=J+at;p[0]=kind;p[1]=phase55;records55++;S[10]=records55;return p;}
static void phase_begin55(DWORD p){phase55=p;S[20]=0x49aab001;S[21]=p;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+p;DWORD*r=note55(1);r[2]=GetTickCount();}
static void phase_end55(void){DWORD*r=note55(2);r[2]=GetTickCount();S[22]=0;Sleep(10);}
static BOOL save55(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V55SY2.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static BOOL has55(const char*s,const char*word){for(DWORD i=0;s[i];i++){DWORD j=0;while(word[j]&&s[i+j]==word[j])j++;if(!word[j])return TRUE;}return FALSE;}
static BOOL bind55(void){HMODULE k=GetModuleHandleA("KERNEL32.DLL");inc55=(UNARY55)GetProcAddress(k,"InterlockedIncrement");dec55=(UNARY55)GetProcAddress(k,"InterlockedDecrement");add55=(BINARY55)GetProcAddress(k,"InterlockedExchangeAdd");exchange55=(BINARY55)GetProcAddress(k,"InterlockedExchange");cas55=(CAS55)GetProcAddress(k,"InterlockedCompareExchange");return inc55&&dec55&&add55&&exchange55&&cas55;}
static DWORD WINAPI thread55(void*arg){DWORD t=(DWORD)arg;WaitForSingleObject(start55,INFINITE);for(DWORD i=0;i<4;i++){DWORD op=(t+i)%5,desired=op==2?(t+1)*3:op==3?100+t*10+i:1000+t*10+i,comparand=100+((t+1)%4)*10+1;LARGE_INTEGER a,b;BOOL begin=QueryPerformanceCounter(&a);LONG result=op==0?inc55(counter55):op==1?dec55(counter55):op==2?add55(counter55,(LONG)desired):op==3?exchange55(counter55,(LONG)desired):cas55(counter55,(LONG)desired,(LONG)comparand);BOOL end=QueryPerformanceCounter(&b);DWORD*r=H55[round55][t][i];r[0]=round55;r[1]=t;r[2]=i;r[3]=op;r[4]=desired;r[5]=comparand;r[6]=a.LowPart;r[7]=a.HighPart;r[8]=b.LowPart;r[9]=b.HighPart;r[10]=(DWORD)result;r[11]=1;r[12]=GetCurrentThreadId();r[13]=(DWORD)counter55;r[14]=begin;r[15]=end;Sleep(0);}return 0;}
static BOOL histories55(void){for(round55=0;round55<8;round55++){HANDLE threads[4]={0,0,0,0};*counter55=0;start55=CreateEventA(0,TRUE,FALSE,0);if(!start55)return FALSE;for(DWORD t=0;t<4;t++){threads[t]=CreateThread(0,0,thread55,(void*)t,0,0);if(!threads[t])return FALSE;}SetEvent(start55);DWORD wait=WaitForMultipleObjects(4,threads,TRUE,120000);DWORD*r=note55(31);r[2]=round55;r[3]=wait;r[4]=(DWORD)*counter55;r[5]=(DWORD)counter55;if(wait<WAIT_OBJECT_0||wait>=WAIT_OBJECT_0+4)return FALSE;for(DWORD t=0;t<4;t++){DWORD single=WaitForSingleObject(threads[t],0),exitcode=0;BOOL query=GetExitCodeThread(threads[t],&exitcode);r=note55(32);r[2]=round55;r[3]=t;r[4]=single;r[5]=query;r[6]=exitcode;if(single!=WAIT_OBJECT_0||!query||exitcode!=0)return FALSE;CloseHandle(threads[t]);for(DWORD i=0;i<4;i++){r=note55(30);for(DWORD k=0;k<16;k++)r[k+2]=H55[round55][t][i][k];}}CloseHandle(start55);}return TRUE;}
void WINAPI entry(void){
 if(has55(GetCommandLineA(),"/leaf")){if(!bind55())ExitProcess(0x55ee0001);volatile LONG own=0;for(DWORD i=0;i<64;i++){exchange55(&own,0);inc55(&own);dec55(&own);add55(&own,3);if(cas55(&own,0,3)!=3)ExitProcess(0x55ee0002);}ExitProcess(0x55aa0001);}
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x55aa0010);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x55aa0011);
 S[1]=5550;S[2]=0;J[0]=0x55aada7a;SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
 if(!bind55()){errors55++;goto done;}J[4]=(DWORD)inc55;J[5]=(DWORD)dec55;J[6]=(DWORD)add55;J[7]=(DWORD)exchange55;J[8]=(DWORD)cas55;
 {LARGE_INTEGER frequency;if(!QueryPerformanceFrequency(&frequency)){errors55++;goto done;}J[9]=frequency.LowPart;J[10]=frequency.HighPart;if(frequency.QuadPart!=1193182){errors55++;goto done;}}
 /* Phases1-6 already completed and retained in r1; not repeated. */
 counter55=(volatile LONG*)VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!counter55){errors55++;goto done;}
 J[11]=(DWORD)counter55;J[12]=VirtualLock((void*)counter55,4096);J[13]=J[12]?0:GetLastError();
 phase_begin55(7);if(!histories55()){errors55++;goto done;}phase_end55();
 phase_begin55(8);{DWORD oldclass=GetPriorityClass(GetCurrentProcess()),oldpriority=(DWORD)GetThreadPriority(GetCurrentThread());BOOL high=SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)&&SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST);DWORD*r=note55(39);r[2]=high;r[3]=GetPriorityClass(GetCurrentProcess());r[4]=(DWORD)GetThreadPriority(GetCurrentThread());r[5]=J[12];if(!high)errors55++;DWORD lengths[3]={64,1024,4096};
 for(DWORD li=0;li<3;li++)for(DWORD order=0;order<2;order++)for(DWORD group=0;group<8;group++)for(DWORD part=0;part<4;part++){DWORD n=lengths[li],arm=((part^(part>>1))&1)^order;*counter55=0;for(DWORD w=0;w<8;w++)cas55(counter55,0,0);DWORD checksum=0;LARGE_INTEGER a,b,delta;BOOL begin=QueryPerformanceCounter(&a);for(DWORD i=0;i<n;i++)checksum+=(DWORD)cas55(counter55,(LONG)(i+1),(LONG)i);BOOL end=QueryPerformanceCounter(&b);delta.QuadPart=b.QuadPart-a.QuadPart;r=note55(40);r[2]=n;r[3]=order;r[4]=group;r[5]=part;r[6]=arm;r[7]=delta.LowPart;r[8]=delta.HighPart;r[9]=(DWORD)*counter55;r[10]=checksum;r[11]=begin;r[12]=end;r[13]=GetPriorityClass(GetCurrentProcess());r[14]=(DWORD)GetThreadPriority(GetCurrentThread());r[15]=(DWORD)counter55;r[16]=(DWORD)cas55;r[17]=(DWORD)cas55;if(!begin||!end||*counter55!=(LONG)n||checksum!=(n*(n-1))/2)errors55++;}
 if(!SetThreadPriority(GetCurrentThread(),(int)oldpriority)||!SetPriorityClass(GetCurrentProcess(),oldclass))errors55++;}
 phase_end55();if(J[12]&&!VirtualUnlock((void*)counter55,4096))errors55++;if(!VirtualFree((void*)counter55,0,MEM_RELEASE))errors55++;
 done:S[22]=0;J[1]=records55;J[2]=errors55;J[3]=0x55aad00d;if(!save55())errors55++;phase_begin55(99);phase_end55();S[11]=errors55;S[2]=errors55?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(errors55);
}
