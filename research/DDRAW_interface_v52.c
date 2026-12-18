#include <windows.h>
void* memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
typedef HRESULT(WINAPI*CREATE)(GUID*,void**,void*);
typedef HRESULT(WINAPI*QUERY)(void*,const GUID*,void**);
typedef ULONG(WINAPI*RELEASE)(void*);
static DWORD J[1024],errors;static volatile DWORD*S;
static const GUID iid0={0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static const GUID iid1={0x6c14db80,0xa733,0x11ce,{0xa5,0x21,0,0x20,0xaf,0x0b,0xe5,0x60}};
static const GUID iid4={0x9c59509a,0x39bd,0x11d1,{0x8c,0x4a,0,0xc0,0x4f,0xd9,0x30,0xc5}};
static void save52(void){DWORD n=0;HANDLE f=CreateFileA("C:\\V52DX.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE){errors++;return;}J[2]=errors;WriteFile(f,J,sizeof(J),&n,0);FlushFileBuffers(f);CloseHandle(f);if(n!=sizeof(J))errors++;}
void WINAPI entry(void){HANDLE m=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!m)ExitProcess(0x52dd0001);S=(volatile DWORD*)MapViewOfFileEx(m,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x52dd0002);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);S[1]=5350;J[0]=0x52ddda7a;save52();HMODULE dll=LoadLibraryA("DDRAW.DLL");CREATE create=dll?(CREATE)GetProcAddress(dll,"DirectDrawCreate"):0;J[4]=(DWORD)dll;J[5]=(DWORD)create;if(!create){errors++;goto done;}GetModuleFileNameA(dll,(char*)&J[128],128);void*object=0;J[6]=create(0,&object,0);J[7]=(DWORD)object;if(J[6]||!object){errors++;goto done;}void**vtable=*(void***)object;J[8]=(DWORD)vtable;J[9]=(DWORD)vtable[0];J[10]=(DWORD)vtable[2];for(DWORD i=0;i<16;i++)((BYTE*)&J[16])[i]=((BYTE*)vtable[0])[i];
 const GUID*ids[3]={&iid0,&iid1,&iid4};for(DWORD n=0;n<3;n++){void*out=0;DWORD r=64+n*16;for(DWORD i=0;i<16;i++)((BYTE*)&J[r])[i]=((const BYTE*)ids[n])[i];SetLastError(0x52525252);J[r+4]=((QUERY)vtable[0])(object,ids[n],&out);J[r+5]=(DWORD)out;J[r+6]=GetLastError();if(out)J[r+7]=((RELEASE)(*(void***)out)[2])(out);if(n<2&&(J[r+4]||!out))errors++;J[1]=n+1;S[10]=n+1;save52();}J[11]=((RELEASE)vtable[2])(object);if(J[11])errors++;
 done:J[3]=0x52ddd00d;save52();S[11]=errors;S[2]=errors?0x43b0bad0:0x43b0d00d;S[1]=5395;Sleep(5000);ExitProcess(errors);}
