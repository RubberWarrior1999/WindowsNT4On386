#define PROBE_MODE58 2
#define LOADER_JOURNAL58 "C:\\V58AL2.BIN"
#define KERNEL_JOURNAL58 "C:\\V58KA2.BIN"
#define SERVICE_NAME58 "V58PrefixAsyncR1M2"
#define DRIVER_BASENAME58 "V58KA2.SYS"
#include <windows.h>
static DWORD L58[16448];static volatile DWORD*S58;static char DriverPath58[260];
static BOOL save58(void){DWORD n=0;HANDLE h=CreateFileA(LOADER_JOURNAL58,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;
 BOOL ok=WriteFile(h,L58,sizeof(L58),&n,0)&&n==sizeof(L58);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
void WINAPI entry(void){
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x58c10010);
 S58=MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S58)ExitProcess(0x58c10011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);L58[0]=0x58c15a7a;L58[2]=0x58c10001;L58[3]=PROBE_MODE58;L58[4]=GetCurrentThreadId();save58();
 SC_HANDLE manager=OpenSCManagerA(0,0,SC_MANAGER_CREATE_SERVICE|SC_MANAGER_CONNECT);SC_HANDLE service=0;HANDLE input=INVALID_HANDLE_VALUE;DWORD count=0;
 if(!manager){L58[1]|=1;L58[8]=GetLastError();goto finish;}
 SC_HANDLE previous58=OpenServiceA(manager,"V58PrefixProbeR2M1",SERVICE_QUERY_STATUS|DELETE);
 if(previous58){SERVICE_STATUS old58;L58[27]=1;L58[28]=QueryServiceStatus(previous58,&old58);L58[29]=L58[28]?old58.dwCurrentState:0;
  if(!L58[28]||L58[29]!=SERVICE_STOPPED){L58[1]|=1024;CloseServiceHandle(previous58);goto finish;}
  L58[30]=DeleteService(previous58);L58[31]=GetLastError();CloseServiceHandle(previous58);if(!L58[30]){L58[1]|=2048;goto finish;}
 }else{L58[31]=GetLastError();if(L58[31]!=ERROR_SERVICE_DOES_NOT_EXIST){L58[1]|=4096;goto finish;}}
 DWORD chars58=GetSystemDirectoryA(DriverPath58,220);L58[24]=chars58;
 if(!chars58||chars58>220){L58[1]|=256;L58[26]=GetLastError();goto finish;}
 if(DriverPath58[chars58-1]!='\\')DriverPath58[chars58++]='\\';
 const char*tail58=DRIVER_BASENAME58;for(DWORD k=0;;k++){DriverPath58[chars58+k]=tail58[k];if(!tail58[k])break;}
 L58[25]=GetFileAttributesA(DriverPath58);L58[26]=GetLastError();
 for(DWORD k=0;k<127&&DriverPath58[k];k++)((BYTE*)(L58+32))[k]=(BYTE)DriverPath58[k];
 if(L58[25]==INVALID_FILE_ATTRIBUTES){L58[1]|=512;goto finish;}
 service=CreateServiceA(manager,SERVICE_NAME58,SERVICE_NAME58,SERVICE_START|SERVICE_QUERY_STATUS|DELETE,SERVICE_KERNEL_DRIVER,SERVICE_DEMAND_START,SERVICE_ERROR_IGNORE,DriverPath58,0,0,0,0,0);
 if(!service){L58[1]|=2;L58[9]=GetLastError();goto finish;}
 S58[20]=0x49aab001;S58[21]=70+PROBE_MODE58;S58[23]=GetCurrentThreadId();S58[22]=1;
 L58[10]=StartServiceA(service,0,0);L58[11]=GetLastError();S58[22]=0;
 SERVICE_STATUS status;L58[12]=QueryServiceStatus(service,&status);L58[13]=L58[12]?status.dwCurrentState:0;
 if(L58[10]||!L58[12]||L58[13]!=SERVICE_STOPPED)L58[1]|=4;
 input=CreateFileA(KERNEL_JOURNAL58,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
 if(input==INVALID_HANDLE_VALUE){L58[1]|=8;L58[14]=GetLastError();goto finish;}
 if(!ReadFile(input,L58+64,65536,&count,0)||count!=65536)L58[1]|=16;L58[15]=count;CloseHandle(input);input=INVALID_HANDLE_VALUE;
 if(L58[64]!=0x58c05a7a||L58[65]||L58[66]!=0x58c0d00d||L58[68]!=6||L58[71]!=PROBE_MODE58)L58[1]|=32;
 finish:if(input!=INVALID_HANDLE_VALUE)CloseHandle(input);
 if(service){L58[16]=DeleteService(service);if(!L58[16]){L58[1]|=64;L58[17]=GetLastError();}CloseServiceHandle(service);}
 if(manager)CloseServiceHandle(manager);L58[2]=0x58c1d00d;if(!save58())L58[1]|=128;
 S58[10]=L58[68];S58[11]=L58[1];S58[2]=L58[1]?0x43b0bad0:0x43b0d00d;S58[1]=5870+PROBE_MODE58;Sleep(5000);ExitProcess(L58[1]);
}
