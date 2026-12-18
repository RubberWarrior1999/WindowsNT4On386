/* Common ANSI/i386 workload, prepared for NT4 versus Windows 95.
   It measures complete operations, not instruction cycles or boot time. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static DWORD result[256];static DWORD values[1024];static volatile DWORD sink;
static ULONGLONG clock44(void){LARGE_INTEGER n;if(!QueryPerformanceCounter(&n))return 0;return n.QuadPart;}
static BOOL write_result44(void){char dir[MAX_PATH],file[MAX_PATH];DWORD n;HANDLE h;if(!GetTempPathA(MAX_PATH,dir)||!GetTempFileNameA(dir,"N44",0,file))return FALSE;h=CreateFileA(file,GENERIC_WRITE,0,0,OPEN_EXISTING,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;result[0]=0x44c04d50;WriteFile(h,result,sizeof(result),&n,0);FlushFileBuffers(h);CloseHandle(h);return n==sizeof(result);}
void WINAPI entry(void){BYTE*a,*b;DWORD i,j,k,n,checksum=0,got,block;LARGE_INTEGER freq;ULONGLONG begin,end;MEMORYSTATUS mem;OSVERSIONINFOA ver;HDC dc;HBITMAP bitmap,previous;HANDLE f;char dir[MAX_PATH],file[MAX_PATH];
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);mem.dwLength=sizeof(mem);GlobalMemoryStatus(&mem);result[2]=mem.dwTotalPhys;result[3]=mem.dwAvailPhys;ver.dwOSVersionInfoSize=sizeof(ver);GetVersionExA(&ver);result[4]=ver.dwPlatformId;result[5]=ver.dwMajorVersion;result[6]=ver.dwMinorVersion;result[7]=ver.dwBuildNumber;
 if(!QueryPerformanceFrequency(&freq)||freq.QuadPart<=0){result[1]=1;write_result44();ExitProcess(1);}result[8]=freq.LowPart;result[9]=freq.HighPart;
 a=VirtualAlloc(0,1<<20,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);b=VirtualAlloc(0,1<<20,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!a||!b){result[1]=2;write_result44();ExitProcess(2);}for(i=0;i<(1<<20);i++)a[i]=(BYTE)i;
 for(block=0;block<4;block++){
  begin=clock44();for(n=0;n<16;n++)for(i=0;i<(1<<20);i++)b[i]=a[i];end=clock44();i=16+block*32;result[i]=(DWORD)(end-begin);result[i+1]=(DWORD)((end-begin)>>32);for(j=0;j<(1<<20);j++){if(a[j]!=b[j])result[1]=3;checksum+=b[j];}result[i+2]=checksum;
  for(j=0;j<1024;j++)values[j]=(j*2654435761U)^0x5a5a5a5a;begin=clock44();for(j=1;j<1024;j++){k=values[j];n=j;while(n&&values[n-1]>k){values[n]=values[n-1];n--;}values[n]=k;}end=clock44();result[i+3]=(DWORD)(end-begin);result[i+4]=(DWORD)((end-begin)>>32);for(j=1;j<1024;j++)if(values[j-1]>values[j])result[1]=4;
  dc=CreateCompatibleDC(0);bitmap=CreateBitmap(320,200,1,1,0);previous=SelectObject(dc,bitmap);begin=clock44();for(j=0;j<2048;j++){PatBlt(dc,0,0,320,200,WHITENESS);TextOutA(dc,j%100,j%100,"NT4-W95 common GDI",18);Rectangle(dc,8,8,200,150);}GdiFlush();end=clock44();result[i+5]=(DWORD)(end-begin);result[i+6]=(DWORD)((end-begin)>>32);result[i+7]=GetPixel(dc,319,199);SelectObject(dc,previous);DeleteObject(bitmap);DeleteDC(dc);
  if(!GetTempPathA(MAX_PATH,dir)||!GetTempFileNameA(dir,"D44",0,file)){result[1]=5;continue;}f=CreateFileA(file,GENERIC_READ|GENERIC_WRITE,0,0,OPEN_EXISTING,0,0);if(f==INVALID_HANDLE_VALUE){result[1]=6;continue;}begin=clock44();for(j=0;j<16;j++)if(!WriteFile(f,a,65536,&got,0)||got!=65536||!FlushFileBuffers(f))result[1]=7;SetFilePointer(f,0,0,FILE_BEGIN);for(j=0;j<16;j++){if(!ReadFile(f,b,65536,&got,0)||got!=65536)result[1]=8;for(k=0;k<65536;k++)if(a[k]!=b[k])result[1]=9;}end=clock44();result[i+8]=(DWORD)(end-begin);result[i+9]=(DWORD)((end-begin)>>32);CloseHandle(f);DeleteFileA(file);
 }
 sink=checksum;VirtualFree(a,0,MEM_RELEASE);VirtualFree(b,0,MEM_RELEASE);write_result44();ExitProcess(result[1]);
}
